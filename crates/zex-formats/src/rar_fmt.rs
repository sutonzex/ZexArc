//! RAR 读取器。
//!
//! 基于 `unrar-rs`（UnRAR 引擎的 Rust 只读移植），同时支持 RAR4 与 RAR5。
//! 打开时由引擎解析文件头并缓存条目元数据；读取时重新打开归档，按缓存的
//! 成员序号定位目标。非固体条目可以直接解压；固体归档的成员共享同一份
//! 字典，引擎会先解压（并丢弃）目标之前的所有成员，因此读取靠后条目的
//! 代价与归档大小线性相关。
//!
//! RAR5 的文件名按规范是 UTF-8。RAR4 的旧式名称可能是 OEM/ANSI 单字节
//! 编码（如 GBK、CP437），引擎按 UTF-8 前缀解码时会截断甚至得到空串；
//! 因此打开归档时先用 `MemberInfo::raw_name_bytes` 收集原始字节，按 ZIP /
//! TAR 的同一套
//! [`guess_encoding`](zex_core::encoding::guess_encoding) / [`decode_name`]
//! 逻辑解码。RAR4 的可选
//! Unicode 名称使用 NUL 分隔的压缩 Unicode 数据，已由引擎正确解码，仍直接
//! 使用引擎给出的 `String`。
//!
//! 路径统一交给 [`ArcPath::parse`]，由它把 RAR 使用的 `\` 规范化为 `/`，
//! 并拒绝穿越、绝对路径等不安全名称。
//!
//! 本模块只读：`unrar-rs` 不提供 writer，UnRAR 许可也禁止用它创建 RAR
//! 归档或重建 RAR 压缩算法。完整第三方许可与 UnRAR 限制见仓库根目录的
//! `THIRD-PARTY-NOTICES.md`。

use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use unrar_rs::{MemberInfo, RarArchive, RarError};

use zex_core::encoding::{decode_name, Encoding, EncodingHint};
use zex_core::error::{ArchiveError, ErrorKind};
use zex_core::limits::Limits;
use zex_core::path::ArcPath;
use zex_core::progress::CancelToken;
use zex_core::reader::{normalize_password, ArchiveReader, EntrySink, SinkWriter};
use zex_core::{Entry, MtimeKind};

/// 打开归档时缓存的条目元数据。
struct RawEntry {
    /// 已解码的条目名称；RAR 内可能使用 `\` 分隔。
    name: String,
    /// 解压后的大小；多卷归档的成员在最终分卷头到达前可能未知。
    ///
    /// 引擎给出的 `MemberInfo::unpacked_size` 本身就是 `Option`：多卷归档的
    /// 非最终分卷里成员大小可能尚未确定。此时保留 `None`，不再伪造为 0。
    size: Option<u64>,
    /// 压缩后的大小。
    compressed: u64,
    /// 修改时间（Unix 秒）。
    mtime: Option<i64>,
    /// 是否为目录。
    is_dir: bool,
    /// 内容是否加密。
    encrypted: bool,
}

impl RawEntry {
    /// 把缓存的元数据转换为对外条目；路径不安全时返回 `UnsafePath`。
    fn to_entry(&self) -> Result<Entry, ArchiveError> {
        let path = ArcPath::parse(&self.name).map_err(|error| {
            ArchiveError::new(ErrorKind::UnsafePath, format!("path rejected: {error:?}"))
                .with_entry(self.name.clone())
        })?;
        Ok(Entry {
            path,
            size: self.size,
            compressed: Some(self.compressed),
            mtime: self.mtime,
            mtime_kind: MtimeKind::Unix,
            is_dir: self.is_dir,
            encrypted: self.encrypted,
        })
    }
}

/// 基于 `unrar-rs` 的 RAR 读取器。
pub struct RarReader {
    /// 归档文件路径，读取条目时据此重新打开。
    path: PathBuf,
    /// 打开时探测到的文件名编码。
    encoding: Encoding,
    /// 解密密码；`None` 与空字符串都表示未提供。
    ///
    /// 只保存在内存中、只用于解密：不持久化、不写日志、不放进错误 detail。
    password: Option<String>,
    /// 归档是否为 RAR5：决定解密后完整性失败的错误语义，见
    /// [`member_read_error`]。
    rar5: bool,
    /// 打开时缓存的条目元数据，顺序与归档中的成员序号一致。
    files: Vec<RawEntry>,
    /// 规范化路径 → `files` 下标；同名条目保留第一个。
    index: HashMap<ArcPath, usize>,
}

impl RarReader {
    /// 打开一个 RAR 文件。
    ///
    /// 打开时完成文件头解析，因此 [`Self::detected_encoding`] 在任何
    /// `entries` 调用之前即可使用。解析 / 截断 / 校验错误归为
    /// [`ErrorKind::Corrupt`]，文件系统 I/O 错误归为 [`ErrorKind::Io`]，
    /// 加密内容在未提供密码时归为 [`ErrorKind::PasswordRequired`]、提供了
    /// 密码但解密失败时归为 [`ErrorKind::WrongPassword`]，超出资源限额归为
    /// [`ErrorKind::LimitExceeded`]。
    pub fn open(path: &Path) -> Result<Self, ArchiveError> {
        Self::open_with_limits_and_password(path, &Limits::default(), None)
    }

    /// 用解密密码打开一个 RAR 文件。
    ///
    /// 头加密（`-hp`）归档的文件头本身加密，必须在这里提供密码才能解析；
    /// 仅成员加密的归档可以不带密码打开并列出条目。`None` 与空字符串都按
    /// 未提供处理。
    pub fn open_with_password(path: &Path, password: Option<&str>) -> Result<Self, ArchiveError> {
        Self::open_with_limits_and_password(path, &Limits::default(), password)
    }

    /// 打开一个 RAR 文件，并在收集成员时应用资源限额。
    ///
    /// 归档声明超过 `limits.max_entries` 个成员时，在构建完整成员表与做编码
    /// 探测之前返回 [`ErrorKind::LimitExceeded`]。
    pub fn open_with_limits(path: &Path, limits: &Limits) -> Result<Self, ArchiveError> {
        Self::open_with_limits_and_password(path, limits, None)
    }

    /// 打开一个 RAR 文件，同时提供解密密码与资源限额。
    pub fn open_with_limits_and_password(
        path: &Path,
        limits: &Limits,
        password: Option<&str>,
    ) -> Result<Self, ArchiveError> {
        Self::open_with_encoding(path, limits, password, EncodingHint::Auto)
    }

    /// 用解密密码、资源限额与文件名编码覆盖打开一个 RAR 文件。
    ///
    /// `encoding` 为 [`EncodingHint::Fixed`] 时跳过编码探测、直接用指定
    /// 编码解码旧式单字节名称的原始字节；RAR5 UTF-8 / RAR4 Unicode 名称
    /// 仍使用引擎已解码的结果（见 [`decode_entry_name`]）。
    /// [`EncodingHint::Auto`] 与 [`Self::open_with_limits_and_password`]
    /// 行为一致。
    pub fn open_with_encoding(
        path: &Path,
        limits: &Limits,
        password: Option<&str>,
        encoding: EncodingHint,
    ) -> Result<Self, ArchiveError> {
        let password = normalize_password(password);
        let rar5 = {
            let mut file = File::open(path).map_err(io_error)?;
            is_rar5(&mut file)?
        };
        // 头加密（-hp）归档必须带密码打开；无密码时引擎报 `EncryptedArchive`
        // → `PasswordRequired`。头是否封印、以及打开失败的错误分流，统一由
        // [`open_engine`] 判定。
        let archive = open_engine(path, password.as_deref(), rar5)?;

        if archive.len() > limits.max_entries {
            return Err(limit_error(
                archive.len(),
                limits.max_entries,
                "RAR members",
            ));
        }

        // 先收集全部成员，才能对整个归档做一次编码探测；之后逐条解码名称。
        // 引擎已解析头部并持有成员表；这里仍按上限截断收集，避免为异常归档
        // 额外复制一份不受限的元数据。
        let mut members = Vec::with_capacity(archive.len());
        for member in archive.entries() {
            if members.len() >= limits.max_entries {
                return Err(limit_error(
                    members.len() + 1,
                    limits.max_entries,
                    "RAR members",
                ));
            }
            members.push(member);
        }
        let name_encoding = detect_encoding(&members, encoding);
        let mut files = Vec::with_capacity(members.len());
        let mut index = HashMap::with_capacity(members.len());
        for (position, member) in members.into_iter().enumerate() {
            let name = decode_entry_name(
                &member.raw_name,
                member.raw_name_bytes.as_deref(),
                name_encoding,
            );
            // 路径校验留给 `entries()`：与其它 reader 一致，遇到第一条不
            // 安全路径时让整个列表失败，而不是拒绝打开归档。
            if let Ok(parsed) = ArcPath::parse(&name) {
                index.entry(parsed).or_insert(position);
            }
            files.push(RawEntry {
                name,
                size: member.unpacked_size,
                compressed: member.compressed_size,
                mtime: member.mtime.and_then(system_time_to_unix),
                is_dir: member.is_directory,
                encrypted: member.is_encrypted,
            });
        }

        Ok(Self {
            path: path.to_path_buf(),
            encoding: name_encoding,
            password,
            rar5,
            files,
            index,
        })
    }

    /// 返回打开时使用的文件名编码（覆盖时即覆盖值）。
    ///
    /// RAR5 名称是 UTF-8，未覆盖时通常报告 [`Encoding::Utf8`]；RAR4 旧式
    /// 单字节名称按原始字节解析，可能报告 GBK、Big5、Shift_JIS 或 CP437。
    pub fn detected_encoding(&self) -> Encoding {
        self.encoding
    }
}

impl ArchiveReader for RarReader {
    fn set_password(&mut self, password: Option<&str>) {
        self.password = normalize_password(password);
    }

    fn entries(&mut self) -> Result<Vec<Entry>, ArchiveError> {
        self.files.iter().map(RawEntry::to_entry).collect()
    }

    fn read_entry(
        &mut self,
        path: &ArcPath,
        out: &mut dyn std::io::Write,
    ) -> Result<(), ArchiveError> {
        let Some(&position) = self.index.get(path) else {
            return Err(not_found(path));
        };
        let raw = &self.files[position];
        // 加密成员在未提供密码时直接拒绝，避免向引擎发起没有密码的解密尝试。
        // 提供了密码则照常解密，失败按验证信号语义分流（见 [`member_read_error`]）。
        let decrypting = raw.encrypted;
        if decrypting && self.password.is_none() {
            return Err(
                ArchiveError::new(ErrorKind::PasswordRequired, "encrypted entry")
                    .with_entry(path.as_str()),
            );
        }
        if raw.is_dir {
            // 目录没有内容流，读取结果就是零字节。
            return Ok(());
        }

        // `unrar-rs` 的解压状态（固体字典等）随归档实例保存，不能跨条目
        // 复用；每次读取都重新打开归档。非固体归档按成员序号直接定位；
        // 固体归档中靠后的成员需要先解压并丢弃它之前的成员，代价与归档
        // 大小线性相关。头加密（-hp）归档的头解析本身需要密码，重开的
        // 打开与错误分流统一走 [`open_engine`]。
        let mut archive = open_engine(&self.path, self.password.as_deref(), self.rar5)
            .map_err(|error| error.with_entry(path.as_str()))?;
        let entry = archive.by_index(position).map_err(|error| {
            member_read_error(error, decrypting, self.password.is_some(), self.rar5)
                .with_entry(path.as_str())
        })?;
        let written = entry.copy_to(out).map_err(|error| {
            member_read_error(error, decrypting, self.password.is_some(), self.rar5)
                .with_entry(path.as_str())
        })?;

        // 引擎默认校验 CRC；这里再核对文件头声明的大小，防止没有 CRC 的
        // 异常归档静默返回短数据。大小未知时无法核对，交由引擎的 CRC 保证。
        // 加密成员的完整性失败按 [`integrity_failure_kind`] 分流。
        if let Some(expected) = raw.size.filter(|&expected| expected != written) {
            let kind = integrity_failure_kind(decrypting, self.rar5);
            return Err(ArchiveError::new(
                kind,
                format!("entry data truncated: expected {expected} bytes, read {written}"),
            )
            .with_entry(path.as_str()));
        }
        Ok(())
    }

    fn read_entry_bytes(&mut self, path: &ArcPath) -> Result<Vec<u8>, ArchiveError> {
        let mut bytes = Vec::new();
        self.read_entry(path, &mut bytes)?;
        Ok(bytes)
    }

    fn supports_stream_entries(&self) -> bool {
        true
    }

    /// 打开一次归档并按成员序号顺序解压。
    ///
    /// 固体归档的字典状态保存在归档实例内，连续 `by_index` 不会重复解压前序
    /// 成员；非固体归档未请求的成员直接跳过。未请求的固体成员仍需由引擎解码
    /// 推进，但只解压一遍。
    fn stream_entries(
        &mut self,
        sink: &mut dyn EntrySink,
        cancel: &CancelToken,
    ) -> Result<(), ArchiveError> {
        // 重开语义同 `read_entry`：头加密（-hp）归档的头解析需要密码，
        // 打开与错误分流统一走 [`open_engine`]。
        let mut archive = open_engine(&self.path, self.password.as_deref(), self.rar5)?;
        if archive.len() != self.files.len() {
            return Err(archive_changed());
        }

        for position in 0..self.files.len() {
            cancel.check()?;
            let raw = &self.files[position];
            let entry = raw.to_entry()?;
            if !sink.wants_entry(&entry) {
                continue;
            }
            let decrypting = raw.encrypted;

            // 获取成员只解析句柄、不解压；先核对缓存元数据仍与文件一致。
            let member = archive.by_index(position).map_err(|error| {
                member_read_error(error, decrypting, self.password.is_some(), self.rar5)
                    .with_entry(entry.path.as_str())
            })?;
            let decoded = decode_entry_name(
                &member.info().raw_name,
                member.info().raw_name_bytes.as_deref(),
                self.encoding,
            );
            if decoded != raw.name || member.info().is_directory != raw.is_dir {
                return Err(archive_changed().with_entry(entry.path.as_str()));
            }

            // 加密成员在未提供密码时在读取前拒绝，行为与 read_entry 一致：
            // 已开始的目标文件由解压管线回滚清理。提供了密码则照常解密。
            if decrypting && self.password.is_none() {
                sink.begin_entry(&entry)?;
                return Err(
                    ArchiveError::new(ErrorKind::PasswordRequired, "encrypted entry")
                        .with_entry(entry.path.as_str()),
                );
            }
            if raw.is_dir {
                // 目录没有内容流，读取结果就是零字节。
                sink.begin_entry(&entry)?;
                sink.end_entry()?;
                continue;
            }

            sink.begin_entry(&entry)?;
            let mut writer = SinkWriter::new(sink);
            let result = member.copy_to(&mut writer);
            let write_result = writer.finish();
            drop(writer);
            write_result?;
            let written = result.map_err(|error| {
                member_read_error(error, decrypting, self.password.is_some(), self.rar5)
                    .with_entry(entry.path.as_str())
            })?;

            // 引擎默认校验 CRC；这里再核对文件头声明的大小，防止没有 CRC 的
            // 异常归档静默返回短数据。大小未知时无法核对，交由引擎的 CRC 保证。
            // 加密成员的完整性失败按 [`integrity_failure_kind`] 分流。
            if let Some(expected) = raw.size.filter(|&expected| expected != written) {
                let kind = integrity_failure_kind(decrypting, self.rar5);
                return Err(ArchiveError::new(
                    kind,
                    format!("entry data truncated: expected {expected} bytes, read {written}"),
                )
                .with_entry(entry.path.as_str()));
            }
            sink.end_entry()?;
        }
        Ok(())
    }
}

/// 打开后文件被替换时的统一错误。
fn archive_changed() -> ArchiveError {
    ArchiveError::new(ErrorKind::Corrupt, "archive changed since it was opened")
}

/// 解析整个归档文件名使用的编码。
///
/// [`EncodingHint::Fixed`] 覆盖时直接采用指定编码；未覆盖时只有 RAR4 旧式
/// 单字节名称的原始 header 字节参与探测，与 ZIP / TAR 的做法一致。RAR5
/// 名称按规范是 UTF-8、RAR4 Unicode 名称已由引擎解码，都不参与；归档里
/// 没有旧式名称时探测结果恒为 UTF-8。
fn detect_encoding(members: &[MemberInfo], hint: EncodingHint) -> Encoding {
    let names: Vec<Vec<u8>> = members.iter().filter_map(encoding_sample).collect();
    hint.resolve(&names).0
}

/// 选取参与编码探测的原始名称字节。
///
/// 只有“非 UTF-8 且不含 NUL”的原始字节才视为 RAR4 旧式单字节名称，返回它们
/// 参与探测。RAR4 的 Unicode 名称以 NUL 分隔 ASCII 前缀与压缩 Unicode 数据，
/// 不能按单字节代码页猜测；RAR5 名称已是 UTF-8——这两类直接使用引擎给出
/// 的 `raw_name`，不参与探测，返回 `None`。
fn encoding_sample(member: &MemberInfo) -> Option<Vec<u8>> {
    let raw = member.raw_name_bytes.as_deref()?;
    is_legacy_name_bytes(raw).then(|| raw.to_vec())
}

/// 判断原始名称字节是否属于 RAR4 旧式单字节编码。
fn is_legacy_name_bytes(raw: &[u8]) -> bool {
    !raw.is_empty() && !raw.contains(&0) && std::str::from_utf8(raw).is_err()
}

/// 解码一个条目的名称。
///
/// 引擎按 UTF-8 前缀解码旧式单字节名称时可能截断（甚至得到空串）；此时
/// 用归档级探测出的编码重新解码原始字节。其余情况（RAR5 UTF-8、RAR4
/// Unicode、引擎已完整解码的名称）直接使用引擎的 `raw_name`。
fn decode_entry_name(library_name: &str, raw: Option<&[u8]>, encoding: Encoding) -> String {
    match raw {
        Some(bytes) if is_legacy_name_bytes(bytes) => decode_name(bytes, encoding),
        _ => library_name.to_owned(),
    }
}

/// 把 [`std::time::SystemTime`] 转换为 Unix 秒；早于纪元的时间为负数。
fn system_time_to_unix(time: std::time::SystemTime) -> Option<i64> {
    let (negative, duration) = match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => (false, duration),
        Err(error) => (true, error.duration()),
    };
    let seconds = i64::try_from(duration.as_secs()).ok()?;
    Some(if negative { -seconds } else { seconds })
}

/// 未找到目标条目。
fn not_found(path: &ArcPath) -> ArchiveError {
    ArchiveError::new(ErrorKind::Corrupt, "entry not found").with_entry(path.as_str())
}

/// 底层 I/O 错误。
fn io_error(error: std::io::Error) -> ArchiveError {
    ArchiveError::new(ErrorKind::Io, error.to_string())
}

/// 条目数超过限额。
fn limit_error(actual: usize, max: usize, unit: &str) -> ArchiveError {
    ArchiveError::new(
        ErrorKind::LimitExceeded,
        format!("{unit}: {actual} > {max}"),
    )
}

/// 读取签名判定归档是否为 RAR5，然后把文件游标放回开头。
///
/// RAR5 的加密成员带 password check value（WinRAR 默认写入），密码正确性在
/// 解密前就被确认；RAR4 没有验证值，错密码只能在解密后的校验处暴露。这决定
/// 了 [`member_read_error`] 的语义分流。
fn is_rar5(file: &mut File) -> Result<bool, ArchiveError> {
    use std::io::{Read, Seek};

    // RAR5 签名 `Rar!\x1a\x07\x01\x00`（8 字节）；RAR4 是 `Rar!\x1a\x07\x00`。
    const RAR5_SIGNATURE: [u8; 8] = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00];
    let mut head = [0u8; 8];
    file.read_exact(&mut head)
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::UnexpectedEof => {
                ArchiveError::new(ErrorKind::Corrupt, "RAR file shorter than its signature")
            }
            _ => io_error(error),
        })?;
    file.seek(std::io::SeekFrom::Start(0)).map_err(io_error)?;
    Ok(head == RAR5_SIGNATURE)
}

/// 解密中 / 解密后完整性校验失败（CRC / BLAKE2 / 截断 / 结构错）该报的错误类别。
///
/// `decrypting` 表示失败发生在解密归档头 / 成员数据的过程中或之后（蕴含
/// 已提供密码）。RAR5 的 password check value 在解密前确认密码（错密码被
/// [`rar_error`] 的 `WrongPassword { .. }` 精确拦截），之后的完整性失败一定
/// 是数据损坏 → [`ErrorKind::Corrupt`]。RAR4 没有口令验证值，完整性失败与
/// 错密码不可区分 → [`ErrorKind::WrongPassword`]（完整决策表见
/// [`zex_core::error::ErrorKind`]）。
fn integrity_failure_kind(decrypting: bool, rar5: bool) -> ErrorKind {
    if decrypting && !rar5 {
        ErrorKind::WrongPassword
    } else {
        ErrorKind::Corrupt
    }
}

/// 读取 / 解压一个成员的错误映射：[`rar_error`] 的映射表保持原样，仅把
/// 「解密后完整性失败」按 [`integrity_failure_kind`] 细化。
///
/// RAR5 路径**不再**把 CRC / BLAKE2 失败改判 `WrongPassword`：password check
/// value 已在解密前确认密码，这类失败是真损坏（此前的无条件改判会把可证明
/// 的损坏误报成密码错误）。RAR4（无验证信号）保留 `WrongPassword` 改判。
fn member_read_error(
    error: RarError,
    decrypting: bool,
    password_supplied: bool,
    rar5: bool,
) -> ArchiveError {
    // 到达解密阶段必然已提供密码（无密码时调用方在读取前就返回
    // `PasswordRequired`）；`stream_entries` 的 `by_index` 在密码检查之前，
    // 只可能见到「未提供密码」语义的 `EncryptedMember`，此时不解密任何数据。
    let decrypting = decrypting && password_supplied;
    match &error {
        RarError::DataCrcMismatch { .. } | RarError::PackedDataCrcMismatch { .. } => {
            ArchiveError::new(integrity_failure_kind(decrypting, rar5), error.to_string())
        }
        _ => rar_error(error, password_supplied, decrypting, rar5),
    }
}

/// UnRAR 引擎错误的统一映射，按 [`zex_core::error::ErrorKind`] 的决策表分流。
///
/// - `password_supplied`：本次操作携带了解密密码（空串已由
///   [`normalize_password`] 规范为「未提供」）。
/// - `decrypting`：失败发生在解密归档头 / 成员数据的过程中或之后；该值
///   蕴含 `password_supplied`（无密码时引擎在解密开始前就拒绝）。
/// - `rar5`：格式自带口令验证信号（RAR5 password check value；RAR4 没有）。
///
/// 读取阶段的错误已经按结构体类别区分；CRC / 头部 / 截断属于完整性失败，
/// 按 [`integrity_failure_kind`] 分流；需要密码的归档 / 成员按「是否已提供
/// 密码」分为 [`ErrorKind::PasswordRequired`] 与 [`ErrorKind::WrongPassword`]
/// ——提供了密码仍被报告「内容加密」按决策表属于口令验证失败，绝不退回
/// `PasswordRequired`（与 zip / 7z 的「提供密码 + 失败 → `WrongPassword`」
/// 对称）。尚未实现的压缩 / 加密特性归为不支持，资源上限归为超限。
fn rar_error(
    error: RarError,
    password_supplied: bool,
    decrypting: bool,
    rar5: bool,
) -> ArchiveError {
    debug_assert!(!decrypting || password_supplied);
    let kind = match &error {
        RarError::Io(error) => match error.kind() {
            // 归档数据在成员中途结束属于完整性失败；其余宿主 I/O 故障保持 Io。
            std::io::ErrorKind::UnexpectedEof => integrity_failure_kind(decrypting, rar5),
            _ => ErrorKind::Io,
        },
        RarError::Internal { .. } => ErrorKind::Io,
        // 引擎按文档只在未提供密码时报这两个错误；带密码见到它们时按
        // 决策表第 2 行（口令验证失败）处理，而不是「需要密码」。
        RarError::EncryptedArchive | RarError::EncryptedMember { .. } => {
            if password_supplied {
                ErrorKind::WrongPassword
            } else {
                ErrorKind::PasswordRequired
            }
        }
        RarError::UnsupportedFormat { .. }
        | RarError::UnsupportedCompression { .. }
        | RarError::UnsupportedEncryption { .. }
        | RarError::UnsupportedEncryptionKdf { .. }
        | RarError::UnsupportedFilter { .. }
        | RarError::MissingVolume { .. }
        | RarError::VolumeProviderRequired { .. }
        | RarError::ModificationRefused { .. }
        | RarError::UnsupportedLinkType { .. }
        | RarError::UnsafeLinkTarget { .. } => ErrorKind::Unsupported,
        RarError::InvalidPassword | RarError::WrongPassword { .. } => ErrorKind::WrongPassword,
        RarError::DictionaryTooLarge { .. }
        | RarError::ResourceLimit { .. }
        | RarError::AllocationFailed { .. }
        | RarError::WindowAllocatorFailed { .. } => ErrorKind::LimitExceeded,
        // 其余（CRC / 头部 / 截断 / 解码）都是完整性失败，按解密语义分流。
        _ => integrity_failure_kind(decrypting, rar5),
    };
    ArchiveError::new(kind, error.to_string())
}

/// 打开引擎归档：把「归档头是否被封印」的判定与打开错误的分流集中在一处。
///
/// - 无密码：直接打开。头加密（`-hp`）归档由引擎报 `EncryptedArchive`
///   → [`ErrorKind::PasswordRequired`]。
/// - 有密码：先无密码打开，判定头是否被封印。头未加密时密码只服务成员解密
///   （[`RarArchive::set_password`]），打开失败就是归档自身损坏（保持
///   [`ErrorKind::Corrupt`]，绝不把真损坏误报成密码错误、把用户困在密码
///   重试循环里）；头被封印时带密码重开，其失败发生在头解密中 / 之后，按
///   决策表分流：RAR5 的 password check value 精确报出错密码
///   （`InvalidPassword`），RAR4 没有验证信号，解密出垃圾头 / CRC 失败与
///   错密码不可区分，统一按 [`ErrorKind::WrongPassword`] 给出可重试的动作。
///
/// # 无法测试的路径（诚实声明）
///
/// RAR4 `-hp` 错密码可能在 CRC 检查之前就撞上「解出的垃圾头」结构错误
/// （引擎报 `CorruptArchive` / `TruncatedHeader` / `Io(UnexpectedEof)`），
/// 此前它们落进 `rar_error` 的兜底分支被报成 [`ErrorKind::Corrupt`]——
/// 「归档损坏、重新下载」且没有密码重试，正是决策表要防止的误报；本函数
/// 把「头解密中的完整性失败」改判 [`ErrorKind::WrongPassword`] 即为此。
/// 但 WinRAR 7.30 无法生成 RAR4 归档（不接受 `-ma4`），仓库没有 RAR4 `-hp`
/// 夹具，**该路径无法被测试覆盖**；映射依据是引擎的错误语义（`unrar-rs`
/// 的 `rar4/header.rs` 把头加密下的 CRC 失败报为 `InvalidPassword`、垃圾
/// 尺寸报为 `CorruptArchive`）与决策表的人工核对。「RAR4 未加密归档损坏 +
/// 多余的密码」由无密码探测排除，保持 `Corrupt`（该场景有 RAR5 测试锁定）。
fn open_engine(
    path: &Path,
    password: Option<&str>,
    rar5: bool,
) -> Result<RarArchive, ArchiveError> {
    let file = File::open(path).map_err(io_error)?;
    let Some(password) = password else {
        return RarArchive::open(file).map_err(|error| rar_error(error, false, false, rar5));
    };
    match RarArchive::open(file) {
        Ok(mut archive) => {
            // 头未加密：`open_with_password` 的密码对未封印的头没有作用，
            // 这里打开后显式交给成员解密，语义与它一致。
            archive.set_password(password);
            Ok(archive)
        }
        Err(RarError::EncryptedArchive) => {
            // 头被封印：带密码重开，失败发生在头解密中 / 之后。
            let file = File::open(path).map_err(io_error)?;
            RarArchive::open_with_password(file, password)
                .map_err(|error| rar_error(error, true, true, rar5))
        }
        Err(error) => {
            // 归档头未被封印（否则上一臂已接住）：失败是它自身损坏。
            Err(rar_error(error, true, false, rar5))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_legacy_rar4_gbk_name_bytes() {
        let raw = encoding_rs::GBK.encode("会议记录.txt").0.into_owned();
        assert!(std::str::from_utf8(&raw).is_err(), "fixture must be GBK");
        let (encoding, _) = zex_core::encoding::guess_encoding(std::slice::from_ref(&raw));
        assert_eq!(encoding, Encoding::Gbk);

        // 引擎按 UTF-8 解码旧式名称时会得到空串。
        assert_eq!(decode_entry_name("", Some(&raw), encoding), "会议记录.txt");

        // ASCII 前缀会在首个非法 UTF-8 字节处被截断。
        let mut prefixed = b"dir/".to_vec();
        prefixed.extend_from_slice(&raw);
        assert_eq!(
            decode_entry_name("dir/", Some(&prefixed), encoding),
            "dir/会议记录.txt"
        );
    }

    #[test]
    fn keeps_engine_name_for_utf8_and_missing_raw_bytes() {
        let utf8 = "中文名.txt".as_bytes();
        assert_eq!(
            decode_entry_name("中文名.txt", Some(utf8), Encoding::Utf8),
            "中文名.txt"
        );
        assert_eq!(
            decode_entry_name("fallback.txt", None, Encoding::Gbk),
            "fallback.txt"
        );
    }

    #[test]
    fn does_not_treat_rar4_unicode_name_bytes_as_legacy() {
        // RAR4 Unicode 名称以 NUL 分隔 ASCII 与压缩 Unicode 数据。
        let raw = b"name\0\x80\x01\x02";
        assert!(!is_legacy_name_bytes(raw));
        assert_eq!(
            decode_entry_name("中文名.txt", Some(raw), Encoding::Gbk),
            "中文名.txt"
        );
    }
}

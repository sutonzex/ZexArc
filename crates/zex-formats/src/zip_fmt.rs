//! ZIP 读取器。
//!
//! ZIP 文件名以原始字节存储，可能使用 UTF-8（置位 EFS 标志）或本地代码页。
//! 条目可以各用各的编码：EFS 标志可信的条目按 UTF-8 解码，其余条目在
//! [`ZipReader::open`] 时由 [`guess_encoding`] 探测出统一的编码。
//! [`ZipReader::entries`] 逐个解码并用 [`ArcPath`] 校验路径，任何跳逸路径都会
//! 使列表失败。

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use zip::result::ZipError;
use zip::{HasZipMetadata, ZipArchive};

use zex_core::encoding::{decode_name, guess_encoding, Encoding, EncodingHint};
use zex_core::error::{ArchiveError, ErrorKind};
use zex_core::path::ArcPath;
use zex_core::reader::{normalize_password, ArchiveReader};
use zex_core::{Entry, MtimeKind};

/// 流式读取时使用的缓冲区大小。
const READ_BUFFER: usize = 64 * 1024;

/// 加密条目的口令验证状态：决定「解密后完整性失败」的错误语义。
///
/// 完整决策表见 [`zex_core::error::ErrorKind`] 的文档；ZIP 内部的分工：
///
/// - [`CryptoState::PasswordVerified`]（AES，AE-1 / AE-2）：2 字节
///   password verification value 在解密开始前就确认了密码（65535/65536
///   置信），之后的 CRC / 解码 / auth code 失败一定是数据损坏 → `Corrupt`。
/// - [`CryptoState::WeakPasswordCheck`]（ZipCrypto）：PKZIP 的口令检查只有
///   约 1/256 强度，假阳性必然落到 CRC / 解码阶段，完整性失败与错密码不可
///   区分 → `WrongPassword`（用户可重试的动作）。
/// - [`CryptoState::Plain`]：未加密，完整性失败就是损坏 → `Corrupt`。
#[derive(Clone, Copy, PartialEq, Eq)]
enum CryptoState {
    /// 未加密内容。
    Plain,
    /// ZipCrypto：口令检查不可靠，完整性失败语义模糊。
    WeakPasswordCheck,
    /// AES（AE-1 / AE-2）：口令已被验证值确认，完整性失败是真损坏。
    PasswordVerified,
}

impl CryptoState {
    /// 解密后的完整性校验失败该报的错误类别。
    fn integrity_failure(self) -> ErrorKind {
        match self {
            Self::Plain | Self::PasswordVerified => ErrorKind::Corrupt,
            Self::WeakPasswordCheck => ErrorKind::WrongPassword,
        }
    }
}

/// 基于 `zip` crate 的 ZIP 读取器。
pub struct ZipReader {
    archive: ZipArchive<File>,
    /// 没有 EFS 标志（或标志不可信）的条目所用的编码。
    encoding: Encoding,
    /// 打开时的编码覆盖；自动模式下带可信 EFS 标志的条目按 UTF-8 解码。
    hint: EncodingHint,
    /// 解密密码；`None` 与空字符串都表示未提供。
    ///
    /// 只保存在内存中、只用于解密：不持久化、不写日志、不放进错误 detail。
    password: Option<String>,
    /// 解码后路径 →（中央目录索引, 加密标志）。
    ///
    /// `zip` crate 自身按名称折叠同名条目，只保留一个索引；这里沿用相同
    /// 语义，重复名称不会覆盖首个有效路径。
    index: HashMap<ArcPath, (usize, bool)>,
    /// 索引是否可用；直接读取条目而未先调用 `entries()` 时按需建立。
    index_built: bool,
}

impl ZipReader {
    /// 打开一个 ZIP 文件。
    ///
    /// 打开时完成文件名编码解析（未覆盖时是探测），因此
    /// [`Self::detected_encoding`] 在任何 `entries` 调用之前即可使用。`zip`
    /// crate 报告的打开错误一律视为 [`ErrorKind::Corrupt`]，文件系统 I/O
    /// 错误视为 [`ErrorKind::Io`]。
    pub fn open(path: &Path) -> Result<Self, ArchiveError> {
        Self::open_with_password(path, None)
    }

    /// 用解密密码打开一个 ZIP 文件。
    ///
    /// ZIP 的中央目录不加密，打开 / 列表永远不需要密码；密码只在读取
    /// 加密条目时使用。`None` 与空字符串都按未提供处理。
    pub fn open_with_password(path: &Path, password: Option<&str>) -> Result<Self, ArchiveError> {
        Self::open_with_encoding(path, password, EncodingHint::Auto)
    }

    /// 用解密密码与文件名编码覆盖打开一个 ZIP 文件。
    ///
    /// `encoding` 为 [`EncodingHint::Fixed`] 时跳过编码探测、直接用指定
    /// 编码解码中央目录里的原始文件名字节（用户手动覆盖乱码包）；
    /// [`EncodingHint::Auto`] 与 [`Self::open_with_password`] 行为一致。
    pub fn open_with_encoding(
        path: &Path,
        password: Option<&str>,
        encoding: EncodingHint,
    ) -> Result<Self, ArchiveError> {
        let file = File::open(path).map_err(io_error)?;
        let mut archive = ZipArchive::new(file)
            .map_err(|err| ArchiveError::new(ErrorKind::Corrupt, err.to_string()))?;
        let name_encoding = detect_encoding(&mut archive, encoding)?;
        Ok(Self {
            archive,
            encoding: name_encoding,
            hint: encoding,
            password: normalize_password(password),
            index: HashMap::new(),
            index_built: false,
        })
    }

    /// 返回打开时解析出的文件名编码（覆盖时即覆盖值）。
    ///
    /// 未覆盖时返回的是**没有可信 EFS 标志的条目**所用的编码；全部条目都带
    /// 可信标志的归档恒为 [`Encoding::Utf8`]。
    pub fn detected_encoding(&self) -> Encoding {
        self.encoding
    }

    /// 查找解码后等于 `path` 的条目，返回其索引与加密标志。
    ///
    /// 索引在 [`Self::entries`] 中一次性建立，查找为 O(1)，不再为每个候选
    /// 条目做一次 seek。`zip` crate 自身对同名条目只暴露一个，因此重复名称
    /// 的行为与底层一致。
    fn find_entry(&mut self, path: &ArcPath) -> Result<(usize, bool), ArchiveError> {
        if !self.index_built {
            self.build_index()?;
        }
        self.index.get(path).copied().ok_or_else(|| {
            ArchiveError::new(ErrorKind::Corrupt, "entry not found").with_entry(path.as_str())
        })
    }

    /// 只建立路径索引，跳过无法解析的路径。
    ///
    /// 供「未先列目录、直接读取某个条目」的调用方使用；正常列表流程由
    /// [`Self::entries`] 在同一遍扫描中建立索引并在遇到非法路径时失败。
    fn build_index(&mut self) -> Result<(), ArchiveError> {
        let count = self.archive.len();
        let mut index = HashMap::with_capacity(count);
        for position in 0..count {
            let file = self.archive.by_index_raw(position).map_err(zip_error)?;
            let raw = file.name_raw();
            let flagged = file.get_metadata().is_utf8;
            let decoded = decode_name(raw, entry_encoding(self.hint, self.encoding, raw, flagged));
            let encrypted = file.encrypted();
            if let Ok(path) = ArcPath::parse(&decoded) {
                index.entry(path).or_insert((position, encrypted));
            }
        }
        self.index = index;
        self.index_built = true;
        Ok(())
    }

    /// 条目的口令验证状态（见 [`CryptoState`]）。
    ///
    /// AES（AE-1 / AE-2）条目带 AES extra data field，`zip` crate 在解密开始前
    /// 用 2 字节 password verification value 确认密码，公开为
    /// `get_aes_verification_key_and_salt` 的 `Some(_)`；其余加密方式是
    /// ZipCrypto。注意 [`zip::read::ZipFile::compression`] 对 AES 条目返回的
    /// 是**内层**压缩方法（AES extra field 解析时覆盖了 method 99），不能用来
    /// 识别 AES。
    fn crypto_state(&mut self, index: usize, encrypted: bool) -> Result<CryptoState, ArchiveError> {
        if !encrypted {
            return Ok(CryptoState::Plain);
        }
        let is_aes = self
            .archive
            .get_aes_verification_key_and_salt(index)
            .map_err(zip_error)?
            .is_some();
        Ok(if is_aes {
            CryptoState::PasswordVerified
        } else {
            CryptoState::WeakPasswordCheck
        })
    }
}

impl ArchiveReader for ZipReader {
    fn set_password(&mut self, password: Option<&str>) {
        self.password = normalize_password(password);
    }

    fn entries(&mut self) -> Result<Vec<Entry>, ArchiveError> {
        let count = self.archive.len();
        let mut entries = Vec::with_capacity(count);
        let mut index = HashMap::with_capacity(count);
        for position in 0..count {
            let file = self.archive.by_index_raw(position).map_err(zip_error)?;
            let raw = file.name_raw();
            let flagged = file.get_metadata().is_utf8;
            let decoded = decode_name(raw, entry_encoding(self.hint, self.encoding, raw, flagged));
            let path = ArcPath::parse(&decoded).map_err(|error| {
                ArchiveError::new(ErrorKind::UnsafePath, format!("path rejected: {error:?}"))
                    .with_entry(String::from_utf8_lossy(file.name_raw()).into_owned())
            })?;
            index
                .entry(path.clone())
                .or_insert((position, file.encrypted()));
            let entry = Entry {
                path,
                size: Some(file.size()),
                compressed: Some(file.compressed_size()),
                // DOS 时间没有时区，只是写入者本机的墙钟时间；按 UTC 读出
                // 保存原值，前端展示时同样按 UTC 渲染，避免二次偏移。
                mtime: file
                    .last_modified()
                    .and_then(|datetime| time::PrimitiveDateTime::try_from(datetime).ok())
                    .map(|time| time.assume_utc().unix_timestamp()),
                mtime_kind: MtimeKind::WallClock,
                is_dir: file.is_dir(),
                encrypted: file.encrypted(),
            };
            entries.push(entry);
        }
        self.index = index;
        self.index_built = true;
        Ok(entries)
    }

    fn read_entry(
        &mut self,
        path: &ArcPath,
        out: &mut dyn std::io::Write,
    ) -> Result<(), ArchiveError> {
        let (index, encrypted) = self.find_entry(path)?;
        // 加密条目在未提供密码时直接拒绝，不向解密器发起空密码尝试。
        if encrypted && self.password.is_none() {
            return Err(
                ArchiveError::new(ErrorKind::PasswordRequired, "encrypted entry")
                    .with_entry(path.as_str()),
            );
        }

        // 口令验证状态决定解密后完整性失败的错误类别（AES 的验证值已确认
        // 密码 → 损坏报 Corrupt；ZipCrypto 无可靠信号 → 按 WrongPassword），
        // 见 [`CryptoState`] 与 [`zip_read_error`]。
        let crypto = self.crypto_state(index, encrypted)?;
        let password = self.password.clone();
        let mut file = match &password {
            Some(password) => self
                .archive
                .by_index_decrypt(index, password.as_bytes())
                .map_err(|error| zip_read_error(error, crypto))?,
            None => self
                .archive
                .by_index(index)
                .map_err(|error| zip_read_error(error, crypto))?,
        };
        let mut buffer = vec![0u8; READ_BUFFER];
        loop {
            match file.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => out.write_all(&buffer[..read]).map_err(io_error)?,
                Err(error) => {
                    // 解压器把损坏 / 截断的 deflate 流报为 InvalidInput /
                    // UnexpectedEof，CRC 不匹配报为 InvalidData；都表示归档
                    // 数据损坏，而不是宿主 I/O 故障。写入 `out` 的失败仍归为 Io。
                    //
                    // 加密条目按 [`CryptoState`] 分流：AES 的口令验证值已
                    // 确认密码，此处失败是真损坏 → Corrupt；ZipCrypto 的口令
                    // 检查仅约 1/256 强度，假阳性必然落在这里，与密文损坏不可
                    // 区分 → WrongPassword（文档化的格式局限，宁可让用户重试
                    // 密码也不误报 Corrupt）。
                    let kind = match error.kind() {
                        std::io::ErrorKind::InvalidData
                        | std::io::ErrorKind::InvalidInput
                        | std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::Other => crypto.integrity_failure(),
                        _ => ErrorKind::Io,
                    };
                    return Err(
                        ArchiveError::new(kind, error.to_string()).with_entry(path.as_str())
                    );
                }
            }
        }
        Ok(())
    }

    fn read_entry_bytes(&mut self, path: &ArcPath) -> Result<Vec<u8>, ArchiveError> {
        let mut bytes = Vec::new();
        self.read_entry(path, &mut bytes)?;
        Ok(bytes)
    }
}

/// 解析没有可信 EFS 标志的条目所用的编码。
///
/// [`EncodingHint::Fixed`] 覆盖时直接采用指定编码。未覆盖时逐条目看 EFS
/// 标志：标志可信的条目按 UTF-8 处理、不参与探测；其余条目（没置位，或
/// 标志与字节矛盾）的原始字节交给 [`guess_encoding`]。一个归档可以同时有
/// UTF-8 条目和本地代码页条目（不同工具分次写入），两类各按各的解码。
fn detect_encoding(
    archive: &mut ZipArchive<File>,
    hint: EncodingHint,
) -> Result<Encoding, ArchiveError> {
    if let EncodingHint::Fixed(encoding) = hint {
        return Ok(encoding);
    }

    let mut names = Vec::with_capacity(archive.len());
    for index in 0..archive.len() {
        let file = archive
            .by_index_raw(index)
            .map_err(|err| ArchiveError::new(ErrorKind::Corrupt, err.to_string()))?;
        let raw = file.name_raw();
        if !utf8_flag_is_trusted(raw, file.get_metadata().is_utf8) {
            names.push(raw.to_vec());
        }
    }
    Ok(guess_encoding(&names).0)
}

/// EFS（UTF-8）标志是否可信：标志置位，且名称字节确实是合法 UTF-8。
///
/// 有些写入者对本地代码页的名字也置位该标志；字节与标志矛盾时以字节为准。
fn utf8_flag_is_trusted(raw: &[u8], flagged: bool) -> bool {
    flagged && std::str::from_utf8(raw).is_ok()
}

/// 条目实际使用的文件名编码。
///
/// 自动模式下，EFS 标志可信的条目（标志置位且名称字节确实是合法 UTF-8）
/// 按 UTF-8 解码：标志是写入者的显式声明，比字节启发式可靠；其余条目
/// 统一使用打开时探测出的 `fallback`。覆盖模式下所有条目都用覆盖值。
fn entry_encoding(hint: EncodingHint, fallback: Encoding, raw: &[u8], flagged: bool) -> Encoding {
    match hint {
        EncodingHint::Auto if utf8_flag_is_trusted(raw, flagged) => Encoding::Utf8,
        _ => fallback,
    }
}

fn io_error(error: std::io::Error) -> ArchiveError {
    ArchiveError::new(ErrorKind::Io, error.to_string())
}

/// 列表 / 查找阶段的 ZIP 错误：底层 I/O 单独归类，其余视为损坏。
fn zip_error(error: ZipError) -> ArchiveError {
    match error {
        ZipError::Io(io) => io_error(io),
        other => ArchiveError::new(ErrorKind::Corrupt, other.to_string()),
    }
}

/// 读取阶段的 ZIP 错误：不受支持的特性单独归类，密码类错误按语义分流。
///
/// 错误类别决策（完整决策表见 [`zex_core::error::ErrorKind`] 的文档）：
/// - `InvalidPassword`：口令验证失败（AES 验证值或 ZipCrypto 头校验），
///   一定是提供了错误密码 → [`ErrorKind::WrongPassword`]。上游已对
///   「加密条目 + 未提供密码」短路（报 `PasswordRequired`），且未加密条目的
///   密码会被 `zip` crate 丢弃、根本不做口令校验，因此本分支只可能出现在
///   「加密条目 + 已提供密码」的解密上下文中，无须再看 `crypto` 状态。
/// - `UnsupportedArchive(PASSWORD_REQUIRED)`：加密条目没带密码（`zip` crate
///   的固定哨兵串）→ [`ErrorKind::PasswordRequired`]。
/// - 其余 `UnsupportedArchive`：压缩算法等特性不受支持 → [`ErrorKind::Unsupported`]。
/// - 其他错误按 [`CryptoState::integrity_failure`] 分流：AES 的口令验证值
///   已确认密码 → [`ErrorKind::Corrupt`]；ZipCrypto 无可靠信号 →
///   [`ErrorKind::WrongPassword`]；未加密 → [`ErrorKind::Corrupt`]。
fn zip_read_error(error: ZipError, crypto: CryptoState) -> ArchiveError {
    match error {
        ZipError::Io(io) => io_error(io),
        ZipError::InvalidPassword => {
            ArchiveError::new(ErrorKind::WrongPassword, "password verification failed")
        }
        ZipError::UnsupportedArchive(detail) if detail == ZipError::PASSWORD_REQUIRED => {
            ArchiveError::new(ErrorKind::PasswordRequired, detail)
        }
        ZipError::UnsupportedArchive(detail) => ArchiveError::new(ErrorKind::Unsupported, detail),
        other => ArchiveError::new(crypto.integrity_failure(), other.to_string()),
    }
}

//! 7z 读取器。
//!
//! 7z 把条目划分到若干「块（block / folder）」中，同一块里的条目共享一条
//! 压缩流，固体（solid）归档的块内条目只能顺序解压。读取时只重新打开归档并
//! 解码目标条目所在的块：块内目标之前的数据会被排空，其它块（包括目标之前
//! 的块）不会构建解码器。因此解压代价只与目标块的前缀有关，而不是整个归档
//! （头部解析仍需扫描一次元数据）。
//!
//! 7z 文件名一律以 UTF-16 存储，库返回的 `String` 已经完成解码，没有可探测
//! 的原始字节，因此 [`SevenZReader::detected_encoding`] 在未覆盖时固定返回
//! [`Encoding::Utf8`]。

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use sevenz_rust2::{
    Archive, ArchiveEntry, BlockDecoder, EncoderMethod, Error as SevenZError, NtTime, Password,
};

use zex_core::encoding::{redecode_name, Encoding, EncodingHint};
use zex_core::error::{ArchiveError, ErrorKind};
use zex_core::limits::Limits;
use zex_core::path::ArcPath;
use zex_core::progress::CancelToken;
use zex_core::reader::{normalize_password, ArchiveReader, EntrySink, SinkWriter};
use zex_core::{Entry, MtimeKind};

/// 流式读取时使用的缓冲区大小。
const READ_BUFFER: usize = 64 * 1024;
/// 归档头与块解码字典 / 模型的内存上限（256 MiB）。
///
/// 7z 头部允许声明任意大的字典；不设上限时恶意归档可以让解码器申请数 GiB
/// 内存。上限按解码器实例计算，不是进程总内存。
const MAX_DECODER_MEMORY_KB: usize = 256 * 1024;
/// 7z 起始头的固定长度：签名 6 + 版本 2 + 起始头 CRC 4 + 偏移 8 + 大小 8 + CRC 4。
const START_HEADER_SIZE: usize = 32;
/// 允许的最大 next-header 大小；防止损坏头部让依赖分配超大缓冲区。
const MAX_NEXT_HEADER_SIZE: u64 = 64 * 1024 * 1024;
/// Windows FILETIME 每秒的刻度数（100ns）。
const FILETIME_TICKS_PER_SECOND: u64 = 10_000_000;
/// 1601-01-01 到 1970-01-01 的秒数。
const FILETIME_UNIX_EPOCH_SECONDS: i64 = 11_644_473_600;

#[cfg(test)]
thread_local! {
    /// 测试用：`stream_entries` 实际交给块解码回调的条目数。
    static DECODED_ENTRIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// 测试用：`stream_entries` 构建块解码器的次数。
    static DECODERS_BUILT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// 打开归档时缓存的条目元数据。
///
/// 7z 的头部可能压缩甚至加密，但只需要解析一次；条目内容在读取时重新打开
/// 归档并只解码目标块。
struct RawEntry {
    /// 库已从 UTF-16 解码出的条目名。
    name: String,
    /// 解压后的大小。
    size: u64,
    /// 压缩后的大小；只有单 substream 的块才有准确的条目级数值。
    compressed: Option<u64>,
    /// 修改时间（Unix 秒）。
    mtime: Option<i64>,
    /// 是否为目录。
    is_dir: bool,
    /// 条目是否有内容流；目录与空文件没有。
    has_stream: bool,
    /// 条目所在的块下标；无内容流时为 `None`。
    block: Option<usize>,
    /// 条目所在的块是否使用 AES 加密。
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
            size: Some(self.size),
            compressed: self.compressed,
            mtime: self.mtime,
            mtime_kind: MtimeKind::Unix,
            is_dir: self.is_dir,
            encrypted: self.encrypted,
        })
    }
}

/// 基于 `sevenz-rust2` 的 7z 读取器。
pub struct SevenZReader {
    /// 归档文件路径，读取条目时据此重新打开。
    path: PathBuf,
    /// 文件名编码；7z 名称本身是 UTF-16，解码后恒为 UTF-8。
    encoding: Encoding,
    /// 解密密码；`None` 与空字符串都表示未提供。
    ///
    /// 只保存在内存中、只用于解密：不持久化、不写日志、不放进错误 detail。
    password: Option<String>,
    /// 打开时缓存的条目元数据。
    files: Vec<RawEntry>,
    /// 规范化路径 → `files` 下标；同名条目保留第一个。
    index: HashMap<ArcPath, usize>,
}

impl SevenZReader {
    /// 打开一个 7z 文件。
    ///
    /// 打开时完成文件头解析与文件名编码探测，因此
    /// [`Self::detected_encoding`] 在任何 `entries` 调用之前即可使用。解析 /
    /// 截断错误归为 [`ErrorKind::Corrupt`]，文件系统 I/O 错误归为
    /// [`ErrorKind::Io`]，加密内容在未提供密码时归为
    /// [`ErrorKind::PasswordRequired`]、提供了密码但解密失败时归为
    /// [`ErrorKind::WrongPassword`]，超出资源限额归为 [`ErrorKind::LimitExceeded`]。
    pub fn open(path: &Path) -> Result<Self, ArchiveError> {
        Self::open_with_limits_and_password(path, &Limits::default(), None)
    }

    /// 用解密密码打开一个 7z 文件。
    ///
    /// 头加密（`-mhe`）归档的条目表本身加密，必须在这里提供密码才能解析；
    /// 仅内容加密的归档可以不带密码打开并列出条目。`None` 与空字符串都按
    /// 未提供处理。
    pub fn open_with_password(path: &Path, password: Option<&str>) -> Result<Self, ArchiveError> {
        Self::open_with_limits_and_password(path, &Limits::default(), password)
    }

    /// 打开一个 7z 文件，并在收集条目时应用资源限额。
    ///
    /// 归档头声明超过 `limits.max_entries` 个条目时在构建自有条目表之前立即
    /// 返回 [`ErrorKind::LimitExceeded`]；头部与解码字典本身另有固定的内存
    /// 上限（见 [`MAX_DECODER_MEMORY_KB`]）。
    pub fn open_with_limits(path: &Path, limits: &Limits) -> Result<Self, ArchiveError> {
        Self::open_with_limits_and_password(path, limits, None)
    }

    /// 打开一个 7z 文件，同时提供解密密码与资源限额。
    pub fn open_with_limits_and_password(
        path: &Path,
        limits: &Limits,
        password: Option<&str>,
    ) -> Result<Self, ArchiveError> {
        Self::open_with_encoding(path, limits, password, EncodingHint::Auto)
    }

    /// 用解密密码、资源限额与文件名编码覆盖打开一个 7z 文件。
    ///
    /// 7z 名称以 UTF-16 存储、由库解码成 Unicode，没有可直接解码的原始
    /// 字节；[`EncodingHint::Fixed`] 覆盖按 [`EncodingHint::redecode`] 对
    /// 名称做单字节重解读（修复逐字节提升产生的乱码），
    /// [`EncodingHint::Auto`] 与 [`Self::open_with_limits_and_password`]
    /// 行为一致。
    pub fn open_with_encoding(
        path: &Path,
        limits: &Limits,
        password: Option<&str>,
        encoding: EncodingHint,
    ) -> Result<Self, ArchiveError> {
        let password = normalize_password(password);
        let (_source, metadata) = open_archive(path, password.as_deref())?;
        if metadata.files.len() > limits.max_entries {
            return Err(ArchiveError::new(
                ErrorKind::LimitExceeded,
                format!("entries: {} > {}", metadata.files.len(), limits.max_entries),
            ));
        }

        // 每个块包含多少个有内容流的条目（即 substream 数）。只有恰好一个
        // substream 时，库记录的 packed size 才是条目级压缩大小。
        let mut substreams = vec![0usize; metadata.blocks.len()];
        for (position, file) in metadata.files.iter().enumerate() {
            if file.has_stream() {
                if let Some(block) = block_index(&metadata, position) {
                    if let Some(count) = substreams.get_mut(block) {
                        *count += 1;
                    }
                }
            }
        }

        let mut files = Vec::with_capacity(metadata.files.len());
        let mut index = HashMap::with_capacity(metadata.files.len());
        for (position, file) in metadata.files.iter().enumerate() {
            let name = encoding.redecode(file.name());
            let block = block_index(&metadata, position);
            let encrypted = is_encrypted(&metadata, block, file);
            let single_substream = block.is_some_and(|index| substreams.get(index) == Some(&1));
            if let Ok(path) = ArcPath::parse(&name) {
                index.entry(path).or_insert(files.len());
            }
            files.push(RawEntry {
                name,
                size: file.size(),
                compressed: single_substream.then_some(file.compressed_size),
                mtime: file
                    .has_last_modified_date
                    .then(|| nt_time_to_unix_seconds(file.last_modified_date())),
                is_dir: file.is_directory(),
                has_stream: file.has_stream(),
                block,
                encrypted,
            });
        }

        // 未覆盖时 7z 的名称来自 UTF-16，必然已是正确的 Unicode：没有原始
        // 字节可探测，恒为 UTF-8。覆盖时即覆盖值。
        let name_encoding = encoding.or_utf8();
        Ok(Self {
            path: path.to_path_buf(),
            encoding: name_encoding,
            password,
            files,
            index,
        })
    }

    /// 返回打开时使用的文件名编码（覆盖时即覆盖值）。
    ///
    /// 未覆盖时 7z 文件名以 UTF-16 存储且由库解码，恒为 [`Encoding::Utf8`]。
    pub fn detected_encoding(&self) -> Encoding {
        self.encoding
    }
}

impl ArchiveReader for SevenZReader {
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
        // 加密条目在未提供密码时直接拒绝，不向解码器发起空密码尝试。
        // 提供了密码则照常解码，失败按「已提供密码」语义分流（WrongPassword）。
        let decrypting = raw.encrypted;
        if decrypting && self.password.is_none() {
            return Err(
                ArchiveError::new(ErrorKind::PasswordRequired, "encrypted entry")
                    .with_entry(path.as_str()),
            );
        }
        if !raw.has_stream {
            // 目录与空文件都没有内容流，读取结果就是零字节。
            return Ok(());
        }
        let block_index = raw.block.ok_or_else(|| {
            ArchiveError::new(ErrorKind::Corrupt, "entry has no associated block")
                .with_entry(path.as_str())
        })?;

        // 只重新解析头部并解码目标条目所在的块。之前的块被直接跳过，之后的
        // 块不会构建解码器；固体块内目标之前的条目仍需排空以推进共享解码流。
        let (mut source, archive) = open_archive(&self.path, self.password.as_deref())
            .map_err(|error| error.with_entry(path.as_str()))?;

        // TOCTOU 防护：文件可能在 open 与本次读取之间被替换成块数更少的另一个
        // 合法 7z。缓存的块下标不能直接交给依赖索引，否则会越界 panic。
        validate_block(&archive, block_index).map_err(|error| error.with_entry(path.as_str()))?;

        let password = password_object(self.password.as_deref());
        let decoder = BlockDecoder::new_with_memory_limit(
            1,
            MAX_DECODER_MEMORY_KB,
            block_index,
            &archive,
            &password,
            &mut source,
        );

        let mut matched = false;
        let mut expected = 0u64;
        let mut written = 0u64;
        let mut failure: Option<ArchiveError> = None;
        let name_encoding = self.encoding;
        decoder
            .for_each_entries(&mut |entry, reader| {
                if matched || failure.is_some() {
                    // 命中目标或已经失败后立即停止当前块。
                    return Ok(false);
                }
                let decoded_name = redecode_name(entry.name(), name_encoding);
                let is_match =
                    ArcPath::parse(&decoded_name).is_ok_and(|candidate| &candidate == path);
                if !is_match {
                    // 固体块内不能跳过前序条目，必须排空以推进共享解码流。
                    return match std::io::copy(reader, &mut std::io::sink()) {
                        Ok(_) => Ok(true),
                        Err(error) => {
                            failure =
                                Some(read_io_error(&error, decrypting).with_entry(path.as_str()));
                            Ok(false)
                        }
                    };
                }

                matched = true;
                expected = entry.size();
                match write_entry(reader, out, decrypting) {
                    Ok(count) => written = count,
                    Err(error) => failure = Some(error.with_entry(path.as_str())),
                }
                Ok(false)
            })
            .map_err(|error| read_error(error, decrypting).with_entry(path.as_str()))?;

        if let Some(error) = failure {
            return Err(error);
        }
        if !matched {
            return Err(not_found(path));
        }
        if written != expected {
            // 长度不符是内容完整性失败；对加密条目（已提供密码）无法与
            // 错密码解出垃圾后「恰好读完」以外的情况区分，按 WrongPassword
            // 上报，与其它解密失败保持一致。
            let kind = if decrypting {
                ErrorKind::WrongPassword
            } else {
                ErrorKind::Corrupt
            };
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

    /// 按块（folder）解码：每个块只构建一次解码器，块内条目顺序写入 sink。
    ///
    /// 固体归档的全部条目通常共享一个块，因此全量解压由“每条目重开归档并
    /// 从块首排空”的 O(N²) 变为一次解码。没有请求条目的块直接跳过，不构建
    /// 解码器。
    fn stream_entries(
        &mut self,
        sink: &mut dyn EntrySink,
        cancel: &CancelToken,
    ) -> Result<(), ArchiveError> {
        let (mut source, archive) = open_archive(&self.path, self.password.as_deref())?;
        if archive.files.len() != self.files.len() {
            return Err(archive_changed());
        }
        let password = password_object(self.password.as_deref());
        let mut position = 0usize;

        while position < self.files.len() {
            cancel.check()?;
            let raw = &self.files[position];
            let Some(block_index) = raw.block else {
                // 没有内容流（目录 / 空文件）。带内容流却没有块属于头部异常。
                let entry = raw.to_entry()?;
                if raw.has_stream {
                    return Err(ArchiveError::new(
                        ErrorKind::Corrupt,
                        "entry has no associated block",
                    )
                    .with_entry(entry.path.as_str()));
                }
                if sink.wants_entry(&entry) {
                    sink.begin_entry(&entry)?;
                    sink.end_entry()?;
                }
                position += 1;
                continue;
            };

            // 同一块的文件在元数据中连续排列；块内空条目也算在块内。
            let start = position;
            let mut end = position + 1;
            while end < self.files.len() && self.files[end].block == Some(block_index) {
                end += 1;
            }

            let fresh_start = *archive
                .stream_map
                .block_first_file_index
                .get(block_index)
                .ok_or_else(archive_changed)?;
            if fresh_start != start {
                return Err(archive_changed());
            }

            // 停止点 = 块内最后一个被请求的**流**条目；同名路径按 first-wins
            // 只算首个出现。它之后的数据（包括同名重复）一律不解码。
            let mut wanted_in_block: HashSet<String> = HashSet::new();
            let mut last_wanted_stream: Option<usize> = None;
            for (offset, raw) in self.files[start..end].iter().enumerate() {
                let entry = raw.to_entry()?;
                let path = entry.path.as_str();
                if wanted_in_block.contains(path) {
                    continue;
                }
                if sink.wants_entry(&entry) {
                    wanted_in_block.insert(path.to_owned());
                    if raw.has_stream {
                        last_wanted_stream = Some(start + offset);
                    }
                }
            }

            if let Some(stop_after) = last_wanted_stream {
                // 加密块只有在未提供密码时才走「按元数据处理并报
                // PasswordRequired」的短路；提供了密码就用它正常解码，
                // 失败按「已提供密码」语义分流（WrongPassword）。
                let block_encrypted = block_is_encrypted(&archive, block_index);
                if block_encrypted && self.password.is_none() {
                    // 内容加密的块无法用空密码解码；按元数据顺序处理到最后一个
                    // 请求流条目，遇到请求的流条目时返回 PasswordRequired。
                    for raw in &self.files[start..=stop_after] {
                        cancel.check()?;
                        let entry = raw.to_entry()?;
                        if !sink.wants_entry(&entry) {
                            continue;
                        }
                        sink.begin_entry(&entry)?;
                        if raw.has_stream {
                            return Err(ArchiveError::new(
                                ErrorKind::PasswordRequired,
                                "encrypted entry",
                            )
                            .with_entry(entry.path.as_str()));
                        }
                        sink.end_entry()?;
                    }
                } else {
                    validate_block(&archive, block_index)
                        .map_err(|error| error.with_entry(self.files[start].name.clone()))?;
                    #[cfg(test)]
                    DECODERS_BUILT.with(|built| built.set(built.get() + 1));
                    let decoder = BlockDecoder::new_with_memory_limit(
                        1,
                        MAX_DECODER_MEMORY_KB,
                        block_index,
                        &archive,
                        &password,
                        &mut source,
                    );

                    let mut index_in_group = 0usize;
                    let mut failure: Option<ArchiveError> = None;
                    let result = decoder.for_each_entries(&mut |decoded, reader| {
                        #[cfg(test)]
                        DECODED_ENTRIES.with(|decoded| decoded.set(decoded.get() + 1));
                        let current = start + index_in_group;
                        index_in_group += 1;
                        if current > stop_after {
                            failure = Some(archive_changed());
                            return Ok(false);
                        }
                        if let Err(error) = cancel.check() {
                            failure = Some(error);
                            return Ok(false);
                        }

                        let raw = &self.files[current];
                        if redecode_name(decoded.name(), self.encoding) != raw.name {
                            failure = Some(archive_changed().with_entry(raw.name.clone()));
                            return Ok(false);
                        }
                        let entry = match raw.to_entry() {
                            Ok(entry) => entry,
                            Err(error) => {
                                failure = Some(error);
                                return Ok(false);
                            }
                        };
                        if !raw.has_stream {
                            // 空文件 / 目录没有内容流，直接从元数据处理。
                            if sink.wants_entry(&entry) {
                                if let Err(error) = sink.begin_entry(&entry) {
                                    failure = Some(error);
                                    return Ok(false);
                                }
                                if let Err(error) = sink.end_entry() {
                                    failure = Some(error);
                                    return Ok(false);
                                }
                            }
                            return Ok(current < stop_after);
                        }
                        if !sink.wants_entry(&entry) {
                            // 固体块内不能跳过前序流数据；返回 true 让库把未读
                            // 内容排空并继续下一个条目。
                            return Ok(true);
                        }
                        if let Err(error) = sink.begin_entry(&entry) {
                            failure = Some(error);
                            return Ok(false);
                        }

                        let expected = decoded.size();
                        let mut writer = SinkWriter::new(sink);
                        let copy_result = std::io::copy(reader, &mut writer);
                        let write_result = writer.finish();
                        drop(writer);
                        if let Err(error) = write_result {
                            failure = Some(error);
                            return Ok(false);
                        }
                        let written = match copy_result {
                            Ok(written) => written,
                            Err(error) => {
                                failure = Some(
                                    read_io_error(&error, block_encrypted)
                                        .with_entry(entry.path.as_str()),
                                );
                                return Ok(false);
                            }
                        };
                        if written != expected {
                            // 长度不符是内容完整性失败；对加密块（已提供密码）
                            // 与其它解密失败一致按 WrongPassword 上报。
                            let kind = if block_encrypted {
                                ErrorKind::WrongPassword
                            } else {
                                ErrorKind::Corrupt
                            };
                            failure = Some(
                                ArchiveError::new(
                                    kind,
                                    format!(
                                        "entry data truncated: expected {expected} bytes, \
                                         read {written}"
                                    ),
                                )
                                .with_entry(entry.path.as_str()),
                            );
                            return Ok(false);
                        }
                        if let Err(error) = sink.end_entry() {
                            failure = Some(error);
                            return Ok(false);
                        }
                        // 最后一个请求流条目之后立即停止：不排空、不校验后续条目。
                        Ok(current != stop_after)
                    });

                    if let Some(error) = failure {
                        return Err(error);
                    }
                    result.map_err(|error| {
                        read_error(error, block_encrypted)
                            .with_entry(self.files[start].name.clone())
                    })?;
                    if index_in_group != stop_after - start + 1 {
                        return Err(ArchiveError::new(
                            ErrorKind::Corrupt,
                            "block entry count changed since the archive was opened",
                        )
                        .with_entry(self.files[start].name.clone()));
                    }

                    // 停止点之后的请求条目只能是空文件 / 目录，直接按元数据写出。
                    for raw in &self.files[stop_after + 1..end] {
                        cancel.check()?;
                        if raw.has_stream {
                            continue;
                        }
                        let entry = raw.to_entry()?;
                        if !sink.wants_entry(&entry) {
                            continue;
                        }
                        sink.begin_entry(&entry)?;
                        sink.end_entry()?;
                    }
                }
            } else {
                // 块内没有请求的流条目：请求项只能是空文件 / 目录，直接按元数据
                // 顺序写出，不构建解码器。
                for raw in &self.files[start..end] {
                    cancel.check()?;
                    let entry = raw.to_entry()?;
                    if !sink.wants_entry(&entry) {
                        continue;
                    }
                    if raw.has_stream {
                        return Err(archive_changed().with_entry(raw.name.clone()));
                    }
                    sink.begin_entry(&entry)?;
                    sink.end_entry()?;
                }
            }

            position = end;
        }

        Ok(())
    }
}

/// 打开后文件被替换或块布局改变时的统一错误。
fn archive_changed() -> ArchiveError {
    ArchiveError::new(ErrorKind::Corrupt, "archive changed since it was opened")
}

/// 判断指定块是否使用 AES 加密。
fn block_is_encrypted(archive: &Archive, block_index: usize) -> bool {
    archive.blocks.get(block_index).is_some_and(|block| {
        block
            .coders
            .iter()
            .any(|coder| coder.encoder_method_id() == EncoderMethod::ID_AES256_SHA256)
    })
}

/// 打开归档：先做头部边界预校验，再交给依赖解析元数据。
///
/// 头部解析和后续块解码都限制单个字典 / 模型最多申请
/// [`MAX_DECODER_MEMORY_KB`]，避免恶意头部声明触发数 GiB 分配。
/// `password` 用于解密头加密（`-mhe`）归档的头部；`None` 表示未提供。
fn open_archive(path: &Path, password: Option<&str>) -> Result<(File, Archive), ArchiveError> {
    let mut source = File::open(path).map_err(io_error)?;
    validate_start_header(&mut source)?;
    let password = password_object(password);
    let supplied = !password.is_empty();
    let archive = Archive::read_with_memory_limit(&mut source, &password, MAX_DECODER_MEMORY_KB)
        .map_err(|error| open_error(error, supplied))?;
    Ok((source, archive))
}

/// 校验缓存的块下标仍能安全交给依赖解码。
///
/// 除了块下标本身，还核对块的文件跨度与 packed stream 下标；这些量都来自
/// 重新解析的头部，文件被替换后可能与缓存不一致。`sevenz-rust2` 0.27 把
/// `num_unpack_sub_streams` 设为私有，这里用公开的文件 → 块映射还原同一
/// 约束：块必须至少有一个带内容流的条目，且 `first_file + substreams` 不能
/// 越过文件表。
fn validate_block(archive: &Archive, block_index: usize) -> Result<(), ArchiveError> {
    let changed = || ArchiveError::new(ErrorKind::Corrupt, "archive changed since it was opened");
    if block_index >= archive.blocks.len() {
        return Err(changed());
    }
    let Some(&first_file) = archive.stream_map.block_first_file_index.get(block_index) else {
        return Err(changed());
    };
    if first_file >= archive.files.len() {
        return Err(changed());
    }

    let mut substreams = 0usize;
    for (position, mapped) in archive.stream_map.file_block_index.iter().enumerate() {
        if *mapped == Some(block_index)
            && archive
                .files
                .get(position)
                .is_some_and(ArchiveEntry::has_stream)
        {
            substreams += 1;
        }
    }
    if substreams == 0 {
        return Err(changed());
    }
    if first_file
        .checked_add(substreams)
        .is_none_or(|end| end > archive.files.len())
    {
        return Err(changed());
    }

    let Some(&first_pack) = archive
        .stream_map
        .block_first_pack_stream_index()
        .get(block_index)
    else {
        return Err(changed());
    };
    if first_pack >= archive.pack_sizes().len() {
        return Err(changed());
    }
    Ok(())
}

/// 预校验 32 字节起始头，避免损坏的 `next_header_size` 让依赖分配超大缓冲区。
///
/// 只校验有 CRC 的常规起始头；`start_header_crc == 0` 时依赖会扫描文件末尾
/// 重建头部，不存在可校验的 size 字段。
fn validate_start_header(source: &mut File) -> Result<(), ArchiveError> {
    let file_len = source.metadata().map_err(io_error)?.len();
    if file_len < START_HEADER_SIZE as u64 {
        return Err(corrupt("7z file shorter than its start header"));
    }

    let mut header = [0u8; START_HEADER_SIZE];
    source
        .read_exact(&mut header)
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::UnexpectedEof => corrupt("7z start header truncated"),
            _ => io_error(error),
        })?;

    let start_header_crc = u32::from_le_bytes(fixed(&header[8..12]));
    // CRC 为 0 且后 20 字节全 0 是依赖的「扫描文件末尾重建头部」模式；只要
    // 任一字节非 0，依赖会按常规起始头解析并用 0 校验可伪造的 CRC，必须在
    // 进入依赖前拒绝，不能跳过下面的边界检查。
    if start_header_crc == 0 && header[12..32].iter().any(|&byte| byte != 0) {
        return Err(corrupt(
            "7z zero start header CRC with non-zero header fields",
        ));
    }
    let offset = u64::from_le_bytes(fixed(&header[12..20]));
    let size = u64::from_le_bytes(fixed(&header[20..28]));
    if size > MAX_NEXT_HEADER_SIZE {
        return Err(corrupt(format!("7z next header too large: {size} bytes")));
    }
    let end = (START_HEADER_SIZE as u64)
        .checked_add(offset)
        .and_then(|end| end.checked_add(size))
        .ok_or_else(|| corrupt("7z next header range overflows"))?;
    if end > file_len {
        return Err(corrupt(format!(
            "7z next header out of bounds: ends at {end}, file is {file_len} bytes"
        )));
    }
    Ok(())
}

/// 把固定长度的切片转换为数组；调用方保证长度正确。
fn fixed<const N: usize>(bytes: &[u8]) -> [u8; N] {
    bytes.try_into().expect("fixed-size slice")
}

/// 条目在归档中的块下标。
fn block_index(archive: &Archive, position: usize) -> Option<usize> {
    archive
        .stream_map
        .file_block_index
        .get(position)
        .copied()
        .flatten()
}

/// 判断条目内容是否经过 AES 加密。
///
/// 加密是整个块的属性，库不直接在条目上暴露加密标志，因此检查块编码器链。
/// 没有内容流的条目（目录、空文件）不属于任何需要解密的块。
fn is_encrypted(archive: &Archive, block: Option<usize>, file: &ArchiveEntry) -> bool {
    if !file.has_stream() {
        return false;
    }
    let Some(block) = block.and_then(|index| archive.blocks.get(index)) else {
        return false;
    };
    block
        .coders
        .iter()
        .any(|coder| coder.encoder_method_id() == EncoderMethod::ID_AES256_SHA256)
}

/// 把 Windows FILETIME（1601 起的 100ns 计数）转换为 Unix 秒。
fn nt_time_to_unix_seconds(time: NtTime) -> i64 {
    (u64::from(time) / FILETIME_TICKS_PER_SECOND) as i64 - FILETIME_UNIX_EPOCH_SECONDS
}

/// 把条目内容流写入 `out`，返回实际写出的字节数。
///
/// `decrypting` 为真（加密条目且已提供密码）时，读取失败按 [`read_io_error`]
/// 的解密语义归类；写入 `out` 的失败始终是 [`ErrorKind::Io`]。
fn write_entry(
    reader: &mut dyn Read,
    out: &mut dyn std::io::Write,
    decrypting: bool,
) -> Result<u64, ArchiveError> {
    let mut buffer = vec![0u8; READ_BUFFER];
    let mut written = 0u64;
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => return Ok(written),
            Ok(read) => {
                out.write_all(&buffer[..read]).map_err(io_error)?;
                written += read as u64;
            }
            Err(error) => return Err(read_io_error(&error, decrypting)),
        }
    }
}

/// 未找到目标条目。
fn not_found(path: &ArcPath) -> ArchiveError {
    ArchiveError::new(ErrorKind::Corrupt, "entry not found").with_entry(path.as_str())
}

/// 归档数据损坏。
fn corrupt(detail: impl Into<String>) -> ArchiveError {
    ArchiveError::new(ErrorKind::Corrupt, detail)
}

/// 底层 I/O 错误。
fn io_error(error: std::io::Error) -> ArchiveError {
    ArchiveError::new(ErrorKind::Io, error.to_string())
}

/// 把可选密码转换为依赖的 [`Password`]；未提供时是空密码。
fn password_object(password: Option<&str>) -> Password {
    match password {
        Some(password) => Password::new(password),
        None => Password::empty(),
    }
}

/// 打开阶段的错误映射。
///
/// 文件打不开是 [`ErrorKind::Io`]；头部截断（`UnexpectedEof`）与 CRC / 结构
/// 校验失败是 [`ErrorKind::Corrupt`]；超出内存或条目限制是
/// [`ErrorKind::LimitExceeded`]；密码类错误按「是否提供了密码」拆分，见
/// [`read_error`] 中的决策说明。
fn open_error(error: SevenZError, password_supplied: bool) -> ArchiveError {
    let detail = error.to_string();
    match &error {
        SevenZError::Io(io, _) => io_or_truncated(io),
        SevenZError::FileOpen(io, _) => ArchiveError::new(ErrorKind::Io, io.to_string()),
        SevenZError::UnsupportedVersion { .. }
        | SevenZError::ExternalUnsupported
        | SevenZError::UnsupportedCompressionMethod(_)
        | SevenZError::Unsupported(_) => ArchiveError::new(ErrorKind::Unsupported, detail),
        SevenZError::PasswordRequired | SevenZError::MaybeBadPassword(_) => {
            password_error(&error, password_supplied)
        }
        SevenZError::MaxMemLimited { .. }
        | SevenZError::EntryLimitExceeded { .. }
        | SevenZError::TotalSizeLimitExceeded { .. } => {
            ArchiveError::new(ErrorKind::LimitExceeded, detail)
        }
        _ => ArchiveError::new(ErrorKind::Corrupt, detail),
    }
}

/// 读取阶段的错误映射。
///
/// 密码类错误的语义拆分（本模块的核心决策）：
/// - `PasswordRequired`：依赖只在**空密码**遇到 AES 编码器时产生它
///   （未提供密码 → [`ErrorKind::PasswordRequired`]）。
/// - `MaybeBadPassword(_)`：依赖只在**提供了密码**时产生它（解密 / 校验
///   失败，错密码与密文损坏不可区分）→ [`ErrorKind::WrongPassword`]。
///   历史实现把它与 `PasswordRequired` 一并折叠，导致「输错密码」被报成
///   「需要密码」，用户永远看不到可重试的 WrongPassword，这是必须修的。
/// - 其余映射与打开阶段一致。
fn read_error(error: SevenZError, password_supplied: bool) -> ArchiveError {
    let detail = error.to_string();
    match &error {
        SevenZError::Io(io, _) => read_io_error(io, password_supplied),
        SevenZError::UnsupportedCompressionMethod(_) | SevenZError::Unsupported(_) => {
            ArchiveError::new(ErrorKind::Unsupported, detail)
        }
        SevenZError::PasswordRequired | SevenZError::MaybeBadPassword(_) => {
            password_error(&error, password_supplied)
        }
        SevenZError::MaxMemLimited { .. }
        | SevenZError::EntryLimitExceeded { .. }
        | SevenZError::TotalSizeLimitExceeded { .. } => {
            ArchiveError::new(ErrorKind::LimitExceeded, detail)
        }
        _ => ArchiveError::new(ErrorKind::Corrupt, detail),
    }
}

/// 密码类错误按「是否提供了密码」拆分。
///
/// - 提供了密码而解密 / 校验失败（`MaybeBadPassword`）→ [`ErrorKind::WrongPassword`]。
/// - 未提供密码（`PasswordRequired`，或依赖在空密码下报告的 `MaybeBadPassword`）
///   → [`ErrorKind::PasswordRequired`]。
///
/// 两种情况都绝不返回 [`ErrorKind::Corrupt`]：它们与「损坏」是互斥语义。
/// 完整决策表见 [`zex_core::error::ErrorKind`] 的文档；7z 没有口令验证信号
/// （SHA-256 是数据完整性校验），因此解密后的完整性失败一律按 `WrongPassword`
/// 处理——包括「正确密码 + 密文损坏」这一格式无法区分的情形。
///
/// `PasswordRequired` 分支为什么不按 `password_supplied` 分流：依赖只在
/// **空密码**遇到 AES 编码器时产生它（`decoder.rs` / `aes.rs` 的
/// `password.is_empty()` 短路），到达这里必然 `password_supplied == false`，
/// 无条件返回与分流结果等价；保留显式分支是为了对依赖语义变化 fail-safe
/// （宁可报「需要密码」也不误报「密码错误」）。
fn password_error(error: &SevenZError, password_supplied: bool) -> ArchiveError {
    let detail = error.to_string();
    match error {
        SevenZError::PasswordRequired => ArchiveError::new(ErrorKind::PasswordRequired, detail),
        _ => {
            if password_supplied {
                ArchiveError::new(ErrorKind::WrongPassword, detail)
            } else {
                ArchiveError::new(ErrorKind::PasswordRequired, detail)
            }
        }
    }
}

/// 把底层读取错误区分为截断 / 解码失败与真正的宿主 I/O 故障。
fn io_or_truncated(error: &std::io::Error) -> ArchiveError {
    match error.kind() {
        std::io::ErrorKind::UnexpectedEof
        | std::io::ErrorKind::InvalidData
        | std::io::ErrorKind::InvalidInput => {
            ArchiveError::new(ErrorKind::Corrupt, error.to_string())
        }
        _ => ArchiveError::new(ErrorKind::Io, error.to_string()),
    }
}

/// 解压流读取错误：解码器用 `Other` 报告 CRC 校验失败，用 EOF / 非法数据
/// 报告截断或损坏；只有其他类别才可能是真正的宿主 I/O 故障。
///
/// `decrypting` 为真（加密内容且已提供密码）时，前一类是解密结果的完整性
/// 校验失败，与密文损坏 / 错密码不可区分，按 [`ErrorKind::WrongPassword`]
/// 上报（与 [`read_error`] 的密码语义一致）；未加密内容保持
/// [`ErrorKind::Corrupt`]。
fn read_io_error(error: &std::io::Error, decrypting: bool) -> ArchiveError {
    match error.kind() {
        std::io::ErrorKind::Other
        | std::io::ErrorKind::UnexpectedEof
        | std::io::ErrorKind::InvalidData
        | std::io::ErrorKind::InvalidInput => {
            let kind = if decrypting {
                ErrorKind::WrongPassword
            } else {
                ErrorKind::Corrupt
            };
            ArchiveError::new(kind, error.to_string())
        }
        _ => ArchiveError::new(ErrorKind::Io, error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 只记录请求条目的流式 sink，用于验证选择性解压。
    #[derive(Default)]
    struct RecordingSink {
        only: Option<String>,
        current: String,
        data: Vec<u8>,
        entries: Vec<(String, Vec<u8>)>,
    }

    impl EntrySink for RecordingSink {
        fn begin_entry(&mut self, entry: &Entry) -> Result<(), ArchiveError> {
            self.current = entry.path.as_str().to_owned();
            self.data.clear();
            Ok(())
        }

        fn write(&mut self, data: &[u8]) -> Result<(), ArchiveError> {
            self.data.extend_from_slice(data);
            Ok(())
        }

        fn end_entry(&mut self) -> Result<(), ArchiveError> {
            self.entries.push((
                std::mem::take(&mut self.current),
                std::mem::take(&mut self.data),
            ));
            Ok(())
        }

        fn wants_entry(&self, entry: &Entry) -> bool {
            self.only
                .as_ref()
                .is_none_or(|only| entry.path.as_str() == only)
        }
    }

    /// 只请求固体块的首条目时，解码器必须在该条目后停止，不再读取 / 校验块内
    /// 其余条目。
    #[test]
    fn selective_stream_stops_after_last_wanted_entry() {
        use std::io::{Cursor, Write};

        use sevenz_rust2::{ArchiveWriter, SourceReader};

        let payloads = [b"first".to_vec(), b"second".to_vec(), b"third".to_vec()];
        let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        let archive_entries = ["one.txt", "two.txt", "three.txt"]
            .into_iter()
            .map(ArchiveEntry::new_file)
            .collect();
        let readers = payloads
            .iter()
            .map(|data| SourceReader::new(Cursor::new(data.clone())))
            .collect();
        writer
            .push_archive_entries(archive_entries, readers)
            .unwrap();
        let bytes = writer.finish().unwrap().into_inner();

        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(&bytes).unwrap();

        let mut reader = SevenZReader::open(file.path()).unwrap();
        assert_eq!(reader.entries().unwrap().len(), 3);

        let mut sink = RecordingSink {
            only: Some("one.txt".to_owned()),
            ..RecordingSink::default()
        };
        DECODED_ENTRIES.with(|count| count.set(0));
        reader
            .stream_entries(&mut sink, &CancelToken::new())
            .unwrap();

        assert_eq!(
            DECODED_ENTRIES.with(|count| count.get()),
            1,
            "block decoding must stop after the last requested entry"
        );
        assert_eq!(
            sink.entries,
            vec![("one.txt".to_owned(), b"first".to_vec())]
        );
    }

    /// 块内只请求空文件 / 目录时不构建解码器；目录确实位于块内。
    #[test]
    fn block_with_only_no_stream_wanted_entries_skips_decoder() {
        use std::io::{Cursor, Write};

        use sevenz_rust2::{ArchiveWriter, SourceReader};

        let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        let entries = vec![
            ArchiveEntry::new_file("one.txt"),
            ArchiveEntry::new_directory("empty-dir"),
            ArchiveEntry::new_file("two.txt"),
        ];
        let readers = vec![
            SourceReader::new(Cursor::new(b"first".to_vec())),
            // 无内容流的条目必须提供零字节 reader。
            SourceReader::new(Cursor::new(Vec::<u8>::new())),
            SourceReader::new(Cursor::new(b"second".to_vec())),
        ];
        writer.push_archive_entries(entries, readers).unwrap();
        let bytes = writer.finish().unwrap().into_inner();

        // 确认目录位于同一个块内，测试才真正覆盖“块内只有无流请求项”分支。
        let mut cursor = Cursor::new(bytes.clone());
        let parsed = Archive::read(&mut cursor, &Password::empty()).unwrap();
        assert_eq!(
            parsed.stream_map.file_block_index,
            vec![Some(0), Some(0), Some(0)]
        );

        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(&bytes).unwrap();

        let mut reader = SevenZReader::open(file.path()).unwrap();
        let entries = reader.entries().unwrap();
        assert_eq!(entries.len(), 3);
        assert!(entries[1].is_dir);

        let mut sink = RecordingSink {
            only: Some("empty-dir".to_owned()),
            ..RecordingSink::default()
        };
        DECODERS_BUILT.with(|built| built.set(0));
        reader
            .stream_entries(&mut sink, &CancelToken::new())
            .unwrap();

        assert_eq!(DECODERS_BUILT.with(|built| built.get()), 0);
        assert_eq!(sink.entries, vec![("empty-dir".to_owned(), Vec::new())]);
    }

    /// 同名路径按 first-wins：只解码首个出现，后续重复不进入解码回调。
    #[test]
    fn duplicate_paths_only_decode_first_occurrence() {
        use std::io::{Cursor, Write};

        use sevenz_rust2::{ArchiveWriter, SourceReader};

        let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        let entries = vec![
            ArchiveEntry::new_file("same.txt"),
            ArchiveEntry::new_file("same.txt"),
        ];
        let readers = vec![
            SourceReader::new(Cursor::new(b"good".to_vec())),
            SourceReader::new(Cursor::new(b"evil".to_vec())),
        ];
        writer.push_archive_entries(entries, readers).unwrap();
        let bytes = writer.finish().unwrap().into_inner();

        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(&bytes).unwrap();

        let mut reader = SevenZReader::open(file.path()).unwrap();
        assert_eq!(reader.entries().unwrap().len(), 2);

        let mut sink = RecordingSink {
            only: Some("same.txt".to_owned()),
            ..RecordingSink::default()
        };
        DECODED_ENTRIES.with(|count| count.set(0));
        reader
            .stream_entries(&mut sink, &CancelToken::new())
            .unwrap();

        assert_eq!(
            DECODED_ENTRIES.with(|count| count.get()),
            1,
            "the duplicate path must not be decoded"
        );
        assert_eq!(
            sink.entries,
            vec![("same.txt".to_owned(), b"good".to_vec())]
        );
    }

    /// 块的文件跨度越过文件表时拒绝，避免把不一致的缓存下标交给解码器。
    #[test]
    fn validate_block_rejects_span_past_file_table() {
        let mut archive = Archive::default();
        archive.blocks.push(Default::default());
        archive.files = vec![
            ArchiveEntry::new_file("first.txt"),
            ArchiveEntry::new_file("second.txt"),
        ];
        archive.stream_map.block_first_file_index = vec![1];
        archive.stream_map.file_block_index = vec![Some(0), Some(0)];

        let error = validate_block(&archive, 0).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Corrupt);
        assert!(error.detail.contains("changed since it was opened"));
    }

    /// 块没有任何带内容流的条目时拒绝。
    #[test]
    fn validate_block_rejects_empty_substreams() {
        let mut archive = Archive::default();
        archive.blocks.push(Default::default());
        archive.files = vec![ArchiveEntry::new_directory("dir")];
        archive.stream_map.block_first_file_index = vec![0];
        archive.stream_map.file_block_index = vec![Some(0)];

        assert_eq!(
            validate_block(&archive, 0).unwrap_err().kind,
            ErrorKind::Corrupt
        );
    }

    /// 块声明的 packed stream 下标越界时拒绝。
    #[test]
    fn validate_block_rejects_missing_pack_stream() {
        let mut archive = Archive::default();
        archive.blocks.push(Default::default());
        archive.files = vec![ArchiveEntry::new_file("only.txt")];
        archive.stream_map.block_first_file_index = vec![0];
        archive.stream_map.file_block_index = vec![Some(0)];

        assert_eq!(
            validate_block(&archive, 0).unwrap_err().kind,
            ErrorKind::Corrupt
        );
    }
}

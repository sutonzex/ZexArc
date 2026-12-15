//! gzip / bzip2 / xz / zstd 压缩容器读取器。
//!
//! 这些格式都是顺序流，没有可随机访问的中央目录。打开时先按魔数识别外层
//! 压缩算法，再解压出前 512 字节判断内层是否为 TAR。TAR 链在打开时扫描一遍
//! 并缓存条目（文件名编码探测也依赖完整的名字集合）；单文件则只缓存由归档
//! 文件名 stem 推导出的唯一条目。读取条目时重新打开并顺序扫描，符合这些格式
//! 只能顺序解压的特性。

use std::cell::Cell;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use zex_core::detect::{detect, Format};
use zex_core::encoding::{decode_name, Encoding, EncodingHint};
use zex_core::error::{ArchiveError, ErrorKind};
use zex_core::limits::Limits;
use zex_core::path::ArcPath;
use zex_core::progress::CancelToken;
use zex_core::reader::{ArchiveReader, EntrySink, SinkWriter};
use zex_core::{Entry, MtimeKind};

/// 流式读写时使用的缓冲区大小。
const READ_BUFFER: usize = 64 * 1024;
/// 探测内层 TAR 时读取的解压后字节数。
const SNIFF_LEN: usize = 512;
/// xz 解码器的字典 / 内存上限（256 MiB）。
///
/// liblzma 的多流解码器默认使用 `u64::MAX`；恶意 `.xz` 可以在块头声明
/// 4 GiB 字典，让解码器在打开时申请巨量内存。这里按格式规范允许的
/// `LZMA_CONCATENATED` 多流语义保留级联支持，只收紧内存上限。
const XZ_MEMORY_LIMIT: u64 = 256 * 1024 * 1024;
/// TAR 的 `ustar` 签名在 512 字节头部中的偏移。
const TAR_MAGIC_OFFSET: usize = 257;
const TAR_MAGIC: &[u8] = b"ustar";
/// gzip 尾部 ISIZE 字段的长度（小端 u32）。
const GZIP_ISIZE_LEN: usize = 4;
/// gzip 头部（至少 10 字节）与尾部（CRC32 + ISIZE，8 字节）的总长度下限。
const GZIP_MIN_LEN: u64 = 18;
/// 愿意完整解压校验的最大压缩体积；更大的文件不做校验，大小视为未知。
///
/// 只读尾部 4 字节无法区分合法的 `ISIZE` 与「文件被截断后暴露出来的
/// CRC32」——截断 4 字节的文件仍有 ≥18 字节，长度检查不会失败，读到的
/// 4 字节同样是个 32 位整数。因此阈值必须按**压缩体积**判定，不能看那个
/// 待验证的提示值本身。校验代价是打开这类小文件时多解压一遍；更大的文件
/// 保持廉价探测，但**绝不采用未经验证的提示值**——宁可报未知，也不把可能
/// 是 CRC32（最高约 4 GiB）的假大小显示给用户。
const GZIP_MAX_VERIFIABLE_COMPRESSED_SIZE: u64 = 1024 * 1024;
/// 完整性校验允许解压的字节上限（并与调用方的 `max_total_bytes` 取小）；
/// 越过即放弃校验并退化为未知。
///
/// 压缩体积小却解压出巨量数据本身就是高压缩比（会被 `max_ratio` 拦住），
/// 这里不为了给出提示值而无限解码。调用方的限额优先于这个内置上限：
/// 列表操作声明了更小的 `max_total_bytes` 时，探测不得借校验之名解压出
/// 超过该限额的数据。
const GZIP_VERIFY_DECODED_LIMIT: u64 = 64 * 1024 * 1024;
/// zstd 帧头的最大长度，含可选的字典 ID 字段。
const ZSTD_MAX_HEADER: usize = 18;

#[cfg(test)]
thread_local! {
    /// 测试用：`Codec::decoder` 打开源文件的次数，用于断言单遍解压。
    static DECODER_OPENS: Cell<usize> = const { Cell::new(0) };
}

/// 外层压缩算法。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Codec {
    Gzip,
    Bzip2,
    Xz,
    Zstd,
}

impl Codec {
    /// 把 [`Format`] 映射为支持的压缩算法。
    fn from_format(format: Format) -> Option<Self> {
        match format {
            Format::Gzip => Some(Self::Gzip),
            Format::Bzip2 => Some(Self::Bzip2),
            Format::Xz => Some(Self::Xz),
            Format::Zstd => Some(Self::Zstd),
            _ => None,
        }
    }

    /// 打开文件并包上对应解码器。
    ///
    /// 各 `read::*Decoder` 自己会在底层文件外再包一层 `BufReader`，因此这里
    /// 直接传入 [`File`]。
    fn decoder(self, path: &Path) -> Result<Box<dyn Read>, ArchiveError> {
        #[cfg(test)]
        DECODER_OPENS.with(|opens| opens.set(opens.get() + 1));
        let file = File::open(path).map_err(io_error)?;
        Ok(match self {
            // 多成员解码器与常见 gzip / bzip2 工具产出的级联流兼容。
            Self::Gzip => Box::new(flate2::read::MultiGzDecoder::new(file)),
            Self::Bzip2 => Box::new(bzip2::read::MultiBzDecoder::new(file)),
            Self::Xz => {
                let stream = xz2::stream::Stream::new_stream_decoder(
                    XZ_MEMORY_LIMIT,
                    xz2::stream::CONCATENATED,
                )
                .map_err(|error| {
                    ArchiveError::new(ErrorKind::Corrupt, format!("xz decoder init: {error}"))
                })?;
                Box::new(xz2::bufread::XzDecoder::new_stream(
                    std::io::BufReader::new(file),
                    stream,
                ))
            }
            Self::Zstd => Box::new(zstd::stream::read::Decoder::new(file).map_err(decoder_error)?),
        })
    }
}

/// 压缩容器读取器：单文件或压缩的 TAR 链。
pub struct CompressedReader {
    /// 归档文件路径，读取条目时据此重新打开流。
    path: PathBuf,
    /// 外层压缩算法。
    codec: Codec,
    /// 解压后是否为 TAR。
    is_tar: bool,
    /// 文件名编码；单文件模式固定为 UTF-8。
    encoding: Encoding,
    /// 打开时缓存的条目列表。
    entries: Vec<Entry>,
}

impl CompressedReader {
    /// 打开一个压缩容器。
    ///
    /// 先读取原始文件头识别压缩算法，再解压前 512 字节判断内层是否为 TAR。
    /// TAR 链会在此时完整扫描并缓存条目，因此 [`Self::detected_encoding`] 在
    /// 任何 `entries` 调用之前即可使用。解码错误一律视为
    /// [`ErrorKind::Corrupt`]，文件系统 I/O 错误视为 [`ErrorKind::Io`]，
    /// 非四种受支持算法的输入视为 [`ErrorKind::Unsupported`]。
    pub fn open(path: &Path) -> Result<Self, ArchiveError> {
        Self::open_with_limits(path, &Limits::default())
    }

    /// 打开一个压缩容器，并应用资源限额。
    ///
    /// 限额作用于 TAR 链的列表扫描（解压字节数或条目数超出 `limits` 时立即
    /// 返回 [`ErrorKind::LimitExceeded`]）。单文件模式不完整解码用户数据，
    /// 唯一的例外是压缩体积很小的 gzip：为确认尾部 `ISIZE` 不是截断后露出的
    /// CRC32，会完整解压一次做完整性校验（见 `probe_gzip_isize`），且校验
    /// 的解压量以 `limits.max_total_bytes` 为上限，绝不超出调用方预算；
    /// 校验无法完成时大小退化为未知。
    pub fn open_with_limits(path: &Path, limits: &Limits) -> Result<Self, ArchiveError> {
        Self::open_with_encoding(path, limits, EncodingHint::Auto)
    }

    /// 用资源限额与文件名编码覆盖打开一个压缩容器。
    ///
    /// `encoding` 为 [`EncodingHint::Fixed`] 时跳过 TAR 链的编码探测、直接
    /// 用指定编码解码内层原始文件名字节；单文件模式的条目名来自宿主文件
    /// 系统，覆盖只对该名称做单字节重解读（见 [`EncodingHint::redecode`]）。
    /// [`EncodingHint::Auto`] 与 [`Self::open_with_limits`] 行为一致。
    pub fn open_with_encoding(
        path: &Path,
        limits: &Limits,
        encoding: EncodingHint,
    ) -> Result<Self, ArchiveError> {
        let source = File::open(path).map_err(io_error)?;
        // 单文件模式的 `compressed` 就是源文件长度；从同一个句柄取，避免二次
        // 打开产生 TOCTOU 窗口。
        let source_len = source.metadata().map_err(io_error)?.len();
        let mut head = Vec::with_capacity(SNIFF_LEN);
        source
            .take(SNIFF_LEN as u64)
            .read_to_end(&mut head)
            .map_err(io_error)?;
        let format = detect(&head).ok_or_else(|| {
            ArchiveError::new(ErrorKind::Unsupported, "not a supported compressed stream")
        })?;
        let codec = Codec::from_format(format).ok_or_else(|| {
            ArchiveError::new(
                ErrorKind::Unsupported,
                format!("unsupported compression format: {format:?}"),
            )
        })?;

        let mut decoder = codec.decoder(path)?;
        let mut sniff = Vec::with_capacity(SNIFF_LEN);
        read_up_to(&mut decoder, &mut sniff, SNIFF_LEN)?;
        let is_tar =
            sniff.get(TAR_MAGIC_OFFSET..TAR_MAGIC_OFFSET + TAR_MAGIC.len()) == Some(TAR_MAGIC);

        if is_tar {
            let (entries, name_encoding) = scan_tar(path, codec, limits, encoding)?;
            Ok(Self {
                path: path.to_path_buf(),
                codec,
                is_tar,
                encoding: name_encoding,
                entries,
            })
        } else {
            // 单文件模式的条目名来自宿主文件系统，没有归档内原始字节；覆盖
            // 只做单字节重解读，未覆盖时没有可探测的字节，编码报告恒为 UTF-8。
            let name = encoding.redecode(&single_entry_name(path)?);
            let name_encoding = encoding.or_utf8();
            let entry = Entry {
                path: ArcPath::parse(&name).map_err(|error| {
                    ArchiveError::new(ErrorKind::UnsafePath, format!("path rejected: {error:?}"))
                        .with_entry(name.clone())
                })?,
                // 只做廉价的头部 / 尾部探测，且校验解压量受 `limits` 约束；
                // 读不到或未验证就是未知，实际字节数仍由解包层按写入量统计
                // 并核对限额。
                size: probe_uncompressed_size(path, codec, limits),
                // 单文件压缩流没有条目级的压缩大小，唯一的参照是源文件长度。
                compressed: Some(source_len),
                // gzip 的 MTIME 等字段不可靠，统一留空。
                mtime: None,
                mtime_kind: MtimeKind::Unix,
                is_dir: false,
                encrypted: false,
            };
            Ok(Self {
                path: path.to_path_buf(),
                codec,
                is_tar,
                encoding: name_encoding,
                entries: vec![entry],
            })
        }
    }

    /// 返回打开时使用的文件名编码（覆盖时即覆盖值）。
    ///
    /// 单文件模式的条目名来自宿主文件系统，未覆盖时固定返回
    /// [`Encoding::Utf8`]；TAR 链按内层原始文件名字节解析。
    pub fn detected_encoding(&self) -> Encoding {
        self.encoding
    }

    /// 把单文件条目的全部解压数据写入 `out`。
    fn read_single_file(
        &self,
        path: &ArcPath,
        out: &mut dyn std::io::Write,
    ) -> Result<(), ArchiveError> {
        if !self.entries.iter().any(|entry| &entry.path == path) {
            return Err(not_found(path));
        }
        let mut decoder = self.codec.decoder(&self.path)?;
        copy_decoded(&mut decoder, out).map_err(|error| error.with_entry(path.as_str()))
    }

    /// 在 TAR 链中顺序重扫并写出第一个同名条目的数据。
    fn read_tar_entry(
        &self,
        path: &ArcPath,
        out: &mut dyn std::io::Write,
    ) -> Result<(), ArchiveError> {
        let decoder = self.codec.decoder(&self.path)?;
        let mut archive = tar::Archive::new(decoder);
        for entry in archive.entries().map_err(tar_error)? {
            let mut entry = entry.map_err(tar_error)?;
            let is_match = {
                let decoded = decode_name(&entry.path_bytes(), self.encoding);
                ArcPath::parse(&decoded).is_ok_and(|candidate| &candidate == path)
            };
            if !is_match {
                continue;
            }
            return write_tar_entry(&mut entry, path, out);
        }
        Err(not_found(path))
    }

    /// TAR 链：一次解码顺序写出全部请求的条目。
    ///
    /// 压缩流不可 seek，未请求的条目仍会被读取器跳过（`tar` 迭代器在前进时
    /// 排空数据），但整个解压流只打开、只解码一遍。
    fn stream_tar(
        &self,
        sink: &mut dyn EntrySink,
        cancel: &CancelToken,
    ) -> Result<(), ArchiveError> {
        let decoder = self.codec.decoder(&self.path)?;
        let mut archive = tar::Archive::new(decoder);
        for entry in archive.entries().map_err(tar_error)? {
            cancel.check()?;
            let mut entry = entry.map_err(tar_error)?;
            let raw = entry.path_bytes();
            let decoded = decode_name(&raw, self.encoding);
            let header = entry.header();
            let is_dir = header.entry_type().is_dir();
            if is_dir && is_root_marker(&decoded) {
                continue;
            }
            let path = ArcPath::parse(&decoded).map_err(|error| {
                ArchiveError::new(ErrorKind::UnsafePath, format!("path rejected: {error:?}"))
                    .with_entry(String::from_utf8_lossy(&raw).into_owned())
            })?;
            let prepared = Entry {
                path,
                size: Some(entry.size()),
                // 压缩发生在整个 TAR 外层，条目自身不单独压缩。
                compressed: None,
                mtime: header
                    .mtime()
                    .ok()
                    .and_then(|seconds| i64::try_from(seconds).ok()),
                mtime_kind: MtimeKind::Unix,
                is_dir,
                encrypted: false,
            };
            if !sink.wants_entry(&prepared) {
                continue;
            }
            sink.begin_entry(&prepared)?;
            let mut writer = SinkWriter::new(sink);
            let read_result = write_tar_entry(&mut entry, &prepared.path, &mut writer);
            let write_result = writer.finish();
            drop(writer);
            write_result?;
            read_result?;
            sink.end_entry()?;
        }
        Ok(())
    }

    /// 单文件压缩流：一次解码，把全部内容写入唯一条目。
    fn stream_single(
        &self,
        sink: &mut dyn EntrySink,
        cancel: &CancelToken,
    ) -> Result<(), ArchiveError> {
        let Some(entry) = self.entries.first().cloned() else {
            return Ok(());
        };
        cancel.check()?;
        if !sink.wants_entry(&entry) {
            return Ok(());
        }
        sink.begin_entry(&entry)?;
        let mut decoder = self.codec.decoder(&self.path)?;
        let mut writer = SinkWriter::new(sink);
        let read_result = copy_decoded(&mut decoder, &mut writer);
        let write_result = writer.finish();
        drop(writer);
        write_result?;
        read_result?;
        sink.end_entry()?;
        Ok(())
    }
}

/// 单文件压缩流没有加密概念（gzip / bzip2 / xz / zstd 均无密码支持），
/// [`ArchiveReader::set_password`] 保持默认空实现：提供的密码被忽略，
/// 条目也永远不带加密标志。
impl ArchiveReader for CompressedReader {
    fn entries(&mut self) -> Result<Vec<Entry>, ArchiveError> {
        Ok(self.entries.clone())
    }

    fn read_entry(
        &mut self,
        path: &ArcPath,
        out: &mut dyn std::io::Write,
    ) -> Result<(), ArchiveError> {
        if self.is_tar {
            self.read_tar_entry(path, out)
        } else {
            self.read_single_file(path, out)
        }
    }

    fn read_entry_bytes(&mut self, path: &ArcPath) -> Result<Vec<u8>, ArchiveError> {
        let mut bytes = Vec::new();
        self.read_entry(path, &mut bytes)?;
        Ok(bytes)
    }

    fn supports_stream_entries(&self) -> bool {
        true
    }

    fn stream_entries(
        &mut self,
        sink: &mut dyn EntrySink,
        cancel: &CancelToken,
    ) -> Result<(), ArchiveError> {
        if self.is_tar {
            self.stream_tar(sink, cancel)
        } else {
            self.stream_single(sink, cancel)
        }
    }
}

/// 扫描压缩 TAR 链，缓存条目并解析内层文件名编码。
fn scan_tar(
    path: &Path,
    codec: Codec,
    limits: &Limits,
    hint: EncodingHint,
) -> Result<(Vec<Entry>, Encoding), ArchiveError> {
    /// 扫描阶段暂存的原始条目信息，等编码确定后再解码路径。
    struct RawEntry {
        path: Vec<u8>,
        size: u64,
        mtime: Option<i64>,
        is_dir: bool,
    }

    let decoder = codec.decoder(path)?;
    let exceeded = Rc::new(Cell::new(false));
    let reader = LimitedReader::new(decoder, limits.max_total_bytes, Rc::clone(&exceeded));
    let mut archive = tar::Archive::new(reader);
    let mut raw_entries = Vec::new();
    let mut names = Vec::new();
    for entry in archive
        .entries()
        .map_err(|error| scan_error(error, &exceeded))?
    {
        if raw_entries.len() >= limits.max_entries {
            return Err(ArchiveError::new(
                ErrorKind::LimitExceeded,
                format!("entries: {} >= {}", raw_entries.len(), limits.max_entries),
            ));
        }
        let entry = entry.map_err(|error| scan_error(error, &exceeded))?;
        let raw_path = entry.path_bytes().into_owned();
        let header = entry.header();
        names.push(raw_path.clone());
        raw_entries.push(RawEntry {
            path: raw_path,
            size: entry.size(),
            mtime: header
                .mtime()
                .ok()
                .and_then(|seconds| i64::try_from(seconds).ok()),
            is_dir: header.entry_type().is_dir(),
        });
    }

    let encoding = hint.resolve(&names).0;
    let mut entries = Vec::with_capacity(raw_entries.len());
    for raw in raw_entries {
        let decoded = decode_name(&raw.path, encoding);
        // GNU tar 用 `./` 表示归档根目录，并不是可解包条目。
        if raw.is_dir && is_root_marker(&decoded) {
            continue;
        }
        let path = ArcPath::parse(&decoded).map_err(|error| {
            ArchiveError::new(ErrorKind::UnsafePath, format!("path rejected: {error:?}"))
                .with_entry(String::from_utf8_lossy(&raw.path).into_owned())
        })?;
        entries.push(Entry {
            path,
            size: Some(raw.size),
            // 压缩发生在整个 TAR 外层，条目自身不单独压缩。
            compressed: None,
            mtime: raw.mtime,
            mtime_kind: MtimeKind::Unix,
            is_dir: raw.is_dir,
            encrypted: false,
        });
    }
    Ok((entries, encoding))
}

/// 带解压字节预算的流读取器。
///
/// 在发起会越过预算的读取之前返回错误；预算恰好用完时先探测一次 EOF，避免
/// 把刚好等于上限的归档误判为超限。是否超限记录在共享标志中，供调用方把
/// 底层 I/O 错误还原为 [`ErrorKind::LimitExceeded`]。
struct LimitedReader<R> {
    inner: R,
    read: u64,
    limit: u64,
    exceeded: Rc<Cell<bool>>,
}

impl<R> LimitedReader<R> {
    fn new(inner: R, limit: u64, exceeded: Rc<Cell<bool>>) -> Self {
        Self {
            inner,
            read: 0,
            limit,
            exceeded,
        }
    }
}

impl<R: Read> Read for LimitedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let remaining = self.limit.saturating_sub(self.read);
        if remaining == 0 {
            let mut probe = [0u8; 1];
            return match self.inner.read(&mut probe)? {
                0 => Ok(0),
                _ => {
                    self.exceeded.set(true);
                    Err(limit_read_error())
                }
            };
        }
        let want = remaining.min(buf.len() as u64) as usize;
        let read = self.inner.read(&mut buf[..want])?;
        self.read += read as u64;
        Ok(read)
    }
}

/// 计费读取器触发的错误；具体类别由 [`scan_error`] 还原。
fn limit_read_error() -> io::Error {
    io::Error::other("decompressed size limit exceeded")
}

/// 扫描 TAR 时的错误映射：计费读取器超限优先归类为
/// [`ErrorKind::LimitExceeded`]，其余按 TAR / 解码错误处理。
fn scan_error(error: io::Error, exceeded: &Rc<Cell<bool>>) -> ArchiveError {
    if exceeded.get() {
        ArchiveError::new(ErrorKind::LimitExceeded, "decompressed size limit exceeded")
    } else {
        tar_error(error)
    }
}

/// 把 TAR 条目数据写入 `out`，并核对实际写出的字节数。
///
/// `tar` 在底层流提前结束时只返回短读，不报错，因此需要额外核对长度。
fn write_tar_entry<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    path: &ArcPath,
    out: &mut dyn std::io::Write,
) -> Result<(), ArchiveError> {
    let expected = entry.size();
    let mut written = 0u64;
    let mut buffer = vec![0u8; READ_BUFFER];
    loop {
        match entry.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                out.write_all(&buffer[..read])
                    .map_err(|error| io_error(error).with_entry(path.as_str()))?;
                written += read as u64;
            }
            Err(error) => return Err(tar_error(error).with_entry(path.as_str())),
        }
    }
    if written != expected {
        return Err(ArchiveError::new(
            ErrorKind::Corrupt,
            format!("entry data truncated: expected {expected} bytes, read {written}"),
        )
        .with_entry(path.as_str()));
    }
    Ok(())
}

/// 从解压流中读取至多 `limit` 字节，用于嗅探内层格式。
fn read_up_to(
    reader: &mut dyn Read,
    buffer: &mut Vec<u8>,
    limit: usize,
) -> Result<(), ArchiveError> {
    let mut chunk = [0u8; SNIFF_LEN];
    while buffer.len() < limit {
        let want = limit - buffer.len();
        match reader.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
            Err(error) => return Err(decoder_error(error)),
        }
    }
    Ok(())
}

/// 把解压流顺序复制到 `out`。
fn copy_decoded(reader: &mut dyn Read, out: &mut dyn std::io::Write) -> Result<(), ArchiveError> {
    let mut buffer = vec![0u8; READ_BUFFER];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(read) => out.write_all(&buffer[..read]).map_err(io_error)?,
            Err(error) => return Err(decoder_error(error)),
        }
    }
}

/// 尽力探测单文件压缩流的解压后大小。
///
/// 只读取少量头部 / 尾部字节；任何 I/O 或格式问题都退化为 `None`，表示
/// 大小未知，由解包层按实际写出的字节数统计。
///
/// - gzip：文件尾部 4 字节小端 `ISIZE` 是解压后大小对 2^32 取模的结果，
///   但它只是一个提示：gzip 允许多个级联成员，`ISIZE` 只描述最后一个成员。
///   **只有尾部经过完整解压校验确认后才上报大小**；未校验（压缩体积超出
///   [`GZIP_MAX_VERIFIABLE_COMPRESSED_SIZE`]、解压预算不足）或校验失败
///   （截断 / CRC 不符 / 多成员长度不符）一律退化为未知。长度不足 18 字节
///   （10 字节头 + 8 字节尾）时视为不可读。
/// - zstd：帧头可选携带 content size，由 `ZSTD_getFrameContentSize` 读出；
///   未声明大小或帧头不完整时为 `None`。
/// - bzip2 / xz：流内没有可信的长度字段，恒为 `None`。
fn probe_uncompressed_size(path: &Path, codec: Codec, limits: &Limits) -> Option<u64> {
    match codec {
        Codec::Gzip => probe_gzip_isize(path, limits),
        Codec::Zstd => probe_zstd_content_size(path),
        Codec::Bzip2 | Codec::Xz => None,
    }
}

/// 读取 gzip 尾部的 `ISIZE`；见 [`probe_uncompressed_size`] 的注意事项。
fn probe_gzip_isize(path: &Path, limits: &Limits) -> Option<u64> {
    let mut file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    if len < GZIP_MIN_LEN {
        return None;
    }
    file.seek(SeekFrom::End(-(GZIP_ISIZE_LEN as i64))).ok()?;
    let mut tail = [0u8; GZIP_ISIZE_LEN];
    file.read_exact(&mut tail).ok()?;
    let hint = u64::from(u32::from_le_bytes(tail));

    // 只看尾部 4 字节无法区分「合法的 ISIZE」与「文件被截断后暴露出来的
    // CRC32」：截掉 4 字节的文件仍有 ≥18 字节，长度检查不会失败，读到的
    // 4 字节同样是个合法的 32 位整数。因此按**压缩体积**决定是否完整校验，
    // 绝不能用待验证的提示值本身作为开关——被截断时那个值往往是巨大的 CRC。
    if len > GZIP_MAX_VERIFIABLE_COMPRESSED_SIZE {
        // 超出愿意校验的压缩体积：提示值未经验证，不能上报。大 .gz 显示
        // 未知（UI 走破折号 + 不确定进度条）是有意的取舍，好过显示假大小。
        return None;
    }
    // 校验解压量以调用方预算为上限：列表操作声明了小 `max_total_bytes` 时，
    // 探测不得借校验之名解压出超过限额的数据。
    let decoded_limit = GZIP_VERIFY_DECODED_LIMIT.min(limits.max_total_bytes);
    if gzip_round_trip(path, hint, decoded_limit) == GzipCheck::Matches {
        Some(hint)
    } else {
        // 校验失败（截断 / 损坏 / 多成员）或未能完成（解压预算不足）：
        // 提示不可信，一律退化为未知。
        None
    }
}

/// gzip 完整校验的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GzipCheck {
    /// 完整解码成功，且解压后总字节数与提示一致。
    Matches,
    /// 解码失败（截断 / CRC 不符）或总字节数与提示不一致。
    Mismatch,
    /// 解压数据越过校验上限，放弃校验；未经完整校验的提示不可信。
    TooLarge,
}

/// 完整解压一次 gzip 流并核对解压后总字节数。
///
/// 兼作完整性校验：`MultiGzDecoder` 会校验每个成员的 CRC32 与 ISIZE，截断
/// 的流会返回错误。多成员流的尾部 ISIZE 只描述最后一个成员，与总长度不符，
/// 同样判为 [`GzipCheck::Mismatch`]——此时提示不可信，应当视为未知。
/// `decoded_limit` 是本次校验允许解压的字节数（[`GZIP_VERIFY_DECODED_LIMIT`]
/// 与调用方 `max_total_bytes` 的较小者），越过即返回 [`GzipCheck::TooLarge`]。
fn gzip_round_trip(path: &Path, expected: u64, decoded_limit: u64) -> GzipCheck {
    let Ok(file) = File::open(path) else {
        return GzipCheck::Mismatch;
    };
    let mut decoder = flate2::read::MultiGzDecoder::new(file);
    let mut total = 0u64;
    let mut buffer = [0u8; READ_BUFFER];
    loop {
        match decoder.read(&mut buffer) {
            Ok(0) => {
                return if total == expected {
                    GzipCheck::Matches
                } else {
                    GzipCheck::Mismatch
                };
            }
            Ok(read) => {
                total += read as u64;
                if total > decoded_limit {
                    // 合法的超高压缩比文件或预算太小：不为提示值超预算解码。
                    // 校验没有走完，提示未经验证，按未知处理。
                    return GzipCheck::TooLarge;
                }
            }
            Err(_) => return GzipCheck::Mismatch,
        }
    }
}

/// 读取 zstd 帧头声明的 content size。
fn probe_zstd_content_size(path: &Path) -> Option<u64> {
    let mut file = File::open(path).ok()?;
    let mut header = [0u8; ZSTD_MAX_HEADER];
    let mut filled = 0usize;
    while filled < header.len() {
        match file.read(&mut header[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    zstd::zstd_safe::get_frame_content_size(&header[..filled])
        .ok()
        .flatten()
}

/// 单文件条目的名字：去掉压缩扩展名后的归档文件名。
///
/// 只返回原始名称字符串；编码覆盖的重解读与 [`ArcPath`] 校验由调用方完成。
fn single_entry_name(path: &Path) -> Result<String, ArchiveError> {
    let stem = path
        .file_stem()
        .ok_or_else(|| ArchiveError::new(ErrorKind::Corrupt, "compressed file has no file stem"))?;
    Ok(stem.to_string_lossy().into_owned())
}

/// 判断解码后的路径是否只由 `.` 与分隔符组成，即归档根目录的标记。
fn is_root_marker(path: &str) -> bool {
    path.split(['/', '\\'])
        .all(|segment| segment.is_empty() || segment == ".")
}

/// 未找到目标条目。
fn not_found(path: &ArcPath) -> ArchiveError {
    ArchiveError::new(ErrorKind::Corrupt, "entry not found").with_entry(path.as_str())
}

/// 底层 I/O 错误。
fn io_error(error: std::io::Error) -> ArchiveError {
    ArchiveError::new(ErrorKind::Io, error.to_string())
}

/// 解压阶段的错误：解码器用 `InvalidInput` / `InvalidData` / `UnexpectedEof`
/// 或 `Other` 报告损坏、截断或非法数据，统一归为 [`ErrorKind::Corrupt`]；
/// xz 的 `LZMA_MEMLIMIT_ERROR` 归为 [`ErrorKind::LimitExceeded`]；真正的宿主
/// I/O 故障保留为 [`ErrorKind::Io`]。
fn decoder_error(error: std::io::Error) -> ArchiveError {
    if is_xz_mem_limit(&error) {
        return ArchiveError::new(
            ErrorKind::LimitExceeded,
            "xz dictionary exceeds the memory limit",
        );
    }
    match error.kind() {
        io::ErrorKind::InvalidData
        | io::ErrorKind::InvalidInput
        | io::ErrorKind::UnexpectedEof
        | io::ErrorKind::Other => ArchiveError::new(ErrorKind::Corrupt, error.to_string()),
        _ => io_error(error),
    }
}

/// 判断错误是否来自 liblzma 的内存上限。
///
/// `xz2` 把 [`xz2::stream::Error`] 包进 [`io::Error`] 作为 source；直接
/// downcast 比匹配错误文案可靠。
fn is_xz_mem_limit(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<xz2::stream::Error>())
        == Some(&xz2::stream::Error::MemLimit)
}

/// TAR 解析错误：头部校验失败、非法时间戳、截断与底层解压错误都归为
/// [`ErrorKind::Corrupt`]，其余保留为 [`ErrorKind::Io`]。
fn tar_error(error: std::io::Error) -> ArchiveError {
    decoder_error(error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write_temp(bytes: &[u8], name: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        (dir, path)
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    /// 生成带帧 content size 的 zstd 帧（`zstd` 编码器默认不写该字段）。
    fn zstd_with_content_size(data: &[u8]) -> Vec<u8> {
        let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
        encoder
            .set_pledged_src_size(Some(data.len() as u64))
            .unwrap();
        encoder.include_contentsize(true).unwrap();
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn gzip_isize_is_read_from_the_trailer() {
        let payload = b"hello isize";
        let (_dir, path) = write_temp(&gzip(payload), "note.txt.gz");
        assert_eq!(
            probe_uncompressed_size(&path, Codec::Gzip, &Limits::default()),
            Some(payload.len() as u64)
        );
    }

    #[test]
    fn gzip_shorter_than_a_header_and_trailer_has_no_known_size() {
        let mut bytes = gzip(b"hello isize");
        assert!(
            bytes.len() as u64 > GZIP_MIN_LEN,
            "fixture must be longer than the minimum"
        );
        bytes.truncate((GZIP_MIN_LEN - 1) as usize);
        let (_dir, path) = write_temp(&bytes, "cut.txt.gz");
        assert_eq!(
            probe_uncompressed_size(&path, Codec::Gzip, &Limits::default()),
            None
        );
    }

    #[test]
    fn gzip_truncated_trailer_has_no_known_size() {
        // 截掉尾部 4 字节后，文件仍 >=18 字节：只做长度检查会把 CRC32 误当
        // ISIZE，必须靠完整校验识别出来并退化为未知。
        let mut bytes = gzip(b"hello isize");
        assert!(
            bytes.len() as u64 > GZIP_MIN_LEN + GZIP_ISIZE_LEN as u64,
            "fixture must stay above the minimum after truncation"
        );
        bytes.truncate(bytes.len() - GZIP_ISIZE_LEN);
        let (_dir, path) = write_temp(&bytes, "cut-tail.txt.gz");
        assert_eq!(
            probe_uncompressed_size(&path, Codec::Gzip, &Limits::default()),
            None
        );
    }

    #[test]
    fn zstd_frame_content_size_is_read_from_the_header() {
        let payload = b"hello zstd content size";
        let (_dir, path) = write_temp(&zstd_with_content_size(payload), "note.txt.zst");
        assert_eq!(
            probe_uncompressed_size(&path, Codec::Zstd, &Limits::default()),
            Some(payload.len() as u64)
        );
    }

    #[test]
    fn zstd_without_a_declared_content_size_is_unknown() {
        let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
        encoder.write_all(b"no content size").unwrap();
        let bytes = encoder.finish().unwrap();
        let (_dir, path) = write_temp(&bytes, "note.txt.zst");
        assert_eq!(
            probe_uncompressed_size(&path, Codec::Zstd, &Limits::default()),
            None
        );
    }

    /// 生成长度为 `len` 的不可压缩伪随机字节（xorshift64），避免引入 rand 依赖。
    fn incompressible(len: usize) -> Vec<u8> {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push(state as u8);
        }
        out
    }

    #[test]
    fn open_with_limits_declines_the_size_probe_when_the_decode_budget_is_small() {
        // max_total_bytes 小于解压后体积时，完整性校验的解码预算必须随之收紧，
        // 探测放弃并退化为未知；打开本身不报错，实际字节数由解包层按写入量核对。
        let payload = b"payload larger than the caller's byte budget";
        let (_dir, path) = write_temp(&gzip(payload), "note.txt.gz");
        let limits = Limits {
            max_total_bytes: 8,
            ..Limits::default()
        };
        let mut reader = CompressedReader::open_with_limits(&path, &limits).unwrap();
        let entries = reader.entries().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].size, None,
            "probe must decline instead of decoding past the caller's budget"
        );
    }

    #[test]
    fn gzip_over_the_verify_size_with_a_corrupted_trailer_reports_unknown_size() {
        // 用不可压缩数据把压缩体积推过完整校验的上限：此时探测只读尾部 4 字节，
        // 无法再验证。无论尾部是被破坏成一个「CRC32 样」的值，还是被截断后
        // 真的露出 CRC32，都绝不能当成 ISIZE 报出去——那是「大 .gz 显示出一个
        // 最高约 4 GiB 的假大小」的事故形态，只能诚实地报未知。
        let payload = incompressible(GZIP_MAX_VERIFIABLE_COMPRESSED_SIZE as usize + 64 * 1024);
        let mut bytes = gzip(&payload);
        assert!(
            bytes.len() as u64 > GZIP_MAX_VERIFIABLE_COMPRESSED_SIZE,
            "fixture must exceed the verification limit"
        );

        // 形态一：尾部 4 字节被改成伪造值（模拟损坏 / 暴露出的 CRC32）。
        let forged = 0xDEAD_BEEFu32;
        let tail = bytes.len() - GZIP_ISIZE_LEN;
        bytes[tail..].copy_from_slice(&forged.to_le_bytes());
        let (_dir, path) = write_temp(&bytes, "big.bin.gz");
        let mut reader = CompressedReader::open_with_limits(&path, &Limits::default()).unwrap();
        let entries = reader.entries().unwrap();
        assert_eq!(
            entries[0].size, None,
            "unverified trailer must not be reported (forged hint was {forged})"
        );

        // 形态二：下载中断，尾部 4 字节缺失，ISIZE 位置露出 CRC32。
        let mut truncated = gzip(&payload);
        truncated.truncate(truncated.len() - GZIP_ISIZE_LEN);
        let (_dir, path) = write_temp(&truncated, "cut.bin.gz");
        let mut reader = CompressedReader::open_with_limits(&path, &Limits::default()).unwrap();
        let entries = reader.entries().unwrap();
        assert_eq!(
            entries[0].size, None,
            "truncated trailer must not be reported as a size"
        );
    }

    fn make_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for &(name, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, data).unwrap();
        }
        builder.into_inner().unwrap()
    }

    /// 构造一个块头声明指定 LZMA2 字典属性的最小 xz 流。
    ///
    /// 属性 0x28 表示 4 GiB 字典，远超 [`XZ_MEMORY_LIMIT`]；liblzma 在构建
    /// LZMA2 解码器时就应返回 `LZMA_MEMLIMIT_ERROR`，不需要有效的压缩数据。
    fn xz_with_dict_property(property: u8) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"\xFD7zXZ\0");
        let flags = [0u8, 0u8];
        bytes.extend_from_slice(&flags);
        bytes.extend_from_slice(&crc32fast::hash(&flags).to_le_bytes());

        // 大小字节 2 表示块头共 12 字节：(12 / 4) - 1 = 2；随后是 1 个 filter、
        // 不记录压缩 / 解压大小、LZMA2、1 字节字典属性。
        let mut header = vec![2, 0, 0x21, 1, property];
        header.extend_from_slice(&[0, 0, 0]); // 填充到 CRC 之前共 8 字节
        assert_eq!(header.len(), 8);
        bytes.extend_from_slice(&header);
        bytes.extend_from_slice(&crc32fast::hash(&header).to_le_bytes());
        bytes.push(0); // LZMA2 结束标记
        bytes
    }

    #[test]
    fn xz_dictionary_beyond_memory_limit_reports_limit_exceeded() {
        let (_dir, path) = write_temp(&xz_with_dict_property(0x28), "bomb.xz");
        match CompressedReader::open(&path) {
            Ok(_) => panic!("xz dictionary over the memory limit must be rejected"),
            Err(error) => assert_eq!(
                error.kind,
                ErrorKind::LimitExceeded,
                "unexpected error: {}",
                error.detail
            ),
        }
    }

    #[test]
    fn tar_gz_scan_respects_total_byte_limit() {
        let payload = vec![b'A'; 1024 * 1024];
        let tar = make_tar(&[("big.bin", payload.as_slice())]);
        let (_dir, path) = write_temp(&gzip(&tar), "bomb.tar.gz");

        let limits = Limits {
            max_total_bytes: 4096,
            ..Limits::default()
        };
        match CompressedReader::open_with_limits(&path, &limits) {
            Ok(_) => panic!("tar.gz scan exceeded the byte budget but still opened"),
            Err(error) => assert_eq!(error.kind, ErrorKind::LimitExceeded),
        }
    }

    #[derive(Default)]
    struct CountingSink {
        entries: usize,
        bytes: u64,
    }

    impl EntrySink for CountingSink {
        fn begin_entry(&mut self, _entry: &Entry) -> Result<(), ArchiveError> {
            self.entries += 1;
            Ok(())
        }

        fn write(&mut self, data: &[u8]) -> Result<(), ArchiveError> {
            self.bytes += data.len() as u64;
            Ok(())
        }

        fn end_entry(&mut self) -> Result<(), ArchiveError> {
            Ok(())
        }
    }

    #[test]
    fn stream_entries_opens_tar_gz_source_once() {
        let tar = make_tar(&[("a.txt", b"aaa"), ("b.txt", b"bbb"), ("c.txt", b"ccc")]);
        let (_dir, path) = write_temp(&gzip(&tar), "three.tar.gz");
        let mut reader = CompressedReader::open(&path).unwrap();

        // open() 已经为嗅探与列表扫描打开过解码器；从这里开始计数。
        DECODER_OPENS.with(|opens| opens.set(0));
        let mut sink = CountingSink::default();
        reader
            .stream_entries(&mut sink, &CancelToken::new())
            .unwrap();

        assert_eq!(
            DECODER_OPENS.with(|opens| opens.get()),
            1,
            "stream_entries must decode the source exactly once"
        );
        assert_eq!(sink.entries, 3);
        assert_eq!(sink.bytes, 9);
    }

    #[test]
    fn tar_gz_scan_respects_entry_count_limit() {
        let tar = make_tar(&[("a.txt", b"a"), ("b.txt", b"b")]);
        let (_dir, path) = write_temp(&gzip(&tar), "many.tar.gz");

        let limits = Limits {
            max_entries: 1,
            ..Limits::default()
        };
        match CompressedReader::open_with_limits(&path, &limits) {
            Ok(_) => panic!("tar.gz scan exceeded the entry budget but still opened"),
            Err(error) => assert_eq!(error.kind, ErrorKind::LimitExceeded),
        }
    }
}

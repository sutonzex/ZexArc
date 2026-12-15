//! 文件名编码手动覆盖（[`EncodingHint::Fixed`]）与自动探测的端到端测试。
//!
//! 夹具在 `testdata/encoding/`：每种格式一份「GBK 文件名」归档，另有一份
//! EFS 标志误置的 ZIP（自动探测以字节为准，识别为 GBK；覆盖同样能修复）。
//! 重建方式见 `testdata/encoding/README.md`：
//! `cargo test -p zex-formats --test encoding_override -- --ignored regen_fixtures`

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use zex_core::encoding::{Encoding, EncodingHint};
use zex_core::extract::{extract, ConflictPolicy, ExtractOptions};
use zex_core::limits::Limits;
use zex_core::progress::{CancelToken, NoopProgress};
use zex_core::ArchiveReader;
use zex_formats::compressed_fmt::CompressedReader;
use zex_formats::rar_fmt::RarReader;
use zex_formats::sevenz_fmt::SevenZReader;
use zex_formats::tar_fmt::TarReader;
use zex_formats::zip_fmt::ZipReader;

/// `会议记录.docx` 的 GBK 原始字节（所有夹具的中文条目名）。
fn gbk_name() -> Vec<u8> {
    encoding_rs::GBK.encode("会议记录.docx").0.into_owned()
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/encoding")
        .join(name)
}

/// 打开某格式夹具并返回（实际使用的编码, 解码后的条目名）的探针。
type NameProbe = fn(&Path, EncodingHint) -> (Encoding, Vec<String>);

/// 打开 ZIP 并返回（实际使用的编码, 解码后的条目名）。
fn zip_names(path: &Path, hint: EncodingHint) -> (Encoding, Vec<String>) {
    let mut reader = ZipReader::open_with_encoding(path, None, hint).unwrap();
    let names = reader
        .entries()
        .unwrap()
        .iter()
        .map(|entry| entry.path.as_str().to_owned())
        .collect();
    (reader.detected_encoding(), names)
}

fn tar_names(path: &Path, hint: EncodingHint) -> (Encoding, Vec<String>) {
    let mut reader = TarReader::open_with_encoding(path, hint).unwrap();
    let names = reader
        .entries()
        .unwrap()
        .iter()
        .map(|entry| entry.path.as_str().to_owned())
        .collect();
    (reader.detected_encoding(), names)
}

fn compressed_names(path: &Path, hint: EncodingHint) -> (Encoding, Vec<String>) {
    let mut reader = CompressedReader::open_with_encoding(path, &Limits::default(), hint).unwrap();
    let names = reader
        .entries()
        .unwrap()
        .iter()
        .map(|entry| entry.path.as_str().to_owned())
        .collect();
    (reader.detected_encoding(), names)
}

fn sevenz_names(path: &Path, hint: EncodingHint) -> (Encoding, Vec<String>) {
    let mut reader =
        SevenZReader::open_with_encoding(path, &Limits::default(), None, hint).unwrap();
    let names = reader
        .entries()
        .unwrap()
        .iter()
        .map(|entry| entry.path.as_str().to_owned())
        .collect();
    (reader.detected_encoding(), names)
}

fn rar_names(path: &Path, hint: EncodingHint) -> (Encoding, Vec<String>) {
    let mut reader = RarReader::open_with_encoding(path, &Limits::default(), None, hint).unwrap();
    let names = reader
        .entries()
        .unwrap()
        .iter()
        .map(|entry| entry.path.as_str().to_owned())
        .collect();
    (reader.detected_encoding(), names)
}

const README_ENTRY: &str = "readme.txt";
const CHINESE_ENTRY: &str = "会议记录.docx";

/// ZIP（原始 GBK 名字节、无 EFS 标志）：覆盖与探测都解出正确名字。
#[test]
fn zip_gbk_names_decode_with_the_fixed_override() {
    let expected = vec![README_ENTRY.to_owned(), CHINESE_ENTRY.to_owned()];

    let (encoding, names) = zip_names(
        &fixture("gbk-names.zip"),
        EncodingHint::Fixed(Encoding::Gbk),
    );
    assert_eq!(encoding, Encoding::Gbk);
    assert_eq!(names, expected);

    // Auto 与现状一致：探测直接识别出 GBK，解出同样的名字。
    let (encoding, names) = zip_names(&fixture("gbk-names.zip"), EncodingHint::Auto);
    assert_eq!(encoding, Encoding::Gbk);
    assert_eq!(names, expected);
}

/// ZIP（EFS 标志误置 + 原始 GBK 名字节）：标志与字节矛盾时以字节为准，
/// 自动探测识别为 GBK；手动覆盖解出同样的名字。
#[test]
fn zip_utf8_flag_that_contradicts_the_bytes_is_ignored() {
    let expected = vec![README_ENTRY.to_owned(), CHINESE_ENTRY.to_owned()];

    let (encoding, names) = zip_names(
        &fixture("gbk-flagged.zip"),
        EncodingHint::Fixed(Encoding::Gbk),
    );
    assert_eq!(encoding, Encoding::Gbk);
    assert_eq!(names, expected);

    let (encoding, names) = zip_names(&fixture("gbk-flagged.zip"), EncodingHint::Auto);
    assert_eq!(encoding, Encoding::Gbk);
    assert_eq!(names, expected);
}

const MIXED_UTF8_ENTRY: &str = "日本語ファイル.txt";

/// 混装归档：GBK 条目（无标志）与 UTF-8 条目（EFS 标志）并存，不同工具分次
/// 写入时会这样。
fn mixed_zip() -> tempfile::NamedTempFile {
    let bytes = build_zip(&[
        ZipEntry {
            name: README_ENTRY.as_bytes().to_vec(),
            data: b"hello",
            utf8_flag: false,
        },
        ZipEntry {
            name: gbk_name(),
            data: b"report",
            utf8_flag: false,
        },
        ZipEntry {
            name: MIXED_UTF8_ENTRY.as_bytes().to_vec(),
            data: "にほんご".as_bytes(),
            utf8_flag: true,
        },
    ]);
    let file = tempfile::NamedTempFile::new().unwrap();
    fs::write(file.path(), bytes).unwrap();
    file
}

/// 只要有一条目置位 EFS 标志就把整批判成 UTF-8，混装归档里的 GBK 条目全是
/// 乱码；两类条目必须各按各的解码。
#[test]
fn zip_mixed_utf8_and_gbk_entries_each_decode_correctly() {
    let file = mixed_zip();

    let (encoding, names) = zip_names(file.path(), EncodingHint::Auto);
    assert_eq!(encoding, Encoding::Gbk);
    assert_eq!(
        names,
        [
            README_ENTRY.to_owned(),
            CHINESE_ENTRY.to_owned(),
            MIXED_UTF8_ENTRY.to_owned()
        ]
    );
}

/// 覆盖对混装归档的**全部**条目生效，带 EFS 标志的条目也不例外。
#[test]
fn the_fixed_override_applies_to_every_entry_of_a_mixed_archive() {
    let file = mixed_zip();

    let (_, auto_names) = zip_names(file.path(), EncodingHint::Auto);
    let (encoding, names) = zip_names(file.path(), EncodingHint::Fixed(Encoding::Cp437));
    assert_eq!(encoding, Encoding::Cp437);
    assert_eq!(names[0], README_ENTRY);
    assert_ne!(names[1], auto_names[1]);
    assert_ne!(names[2], auto_names[2]);
}

/// 混装归档解压落盘的文件名必须与列表一致：GBK 条目与 UTF-8 条目各按各的。
#[test]
fn extraction_of_a_mixed_archive_writes_the_same_names_as_the_listing() {
    let file = mixed_zip();
    let mut reader = ZipReader::open(file.path()).unwrap();
    let entries = reader.entries().unwrap();

    let dest = tempfile::tempdir().unwrap();
    let options = ExtractOptions {
        dest: dest.path().to_path_buf(),
        conflict: ConflictPolicy::Overwrite,
        password: None,
        limits: Limits::default(),
        preserve_mtime: false,
        encoding: EncodingHint::Auto,
    };
    let mut extraction_reader = ZipReader::open(file.path()).unwrap();
    let report = extract(
        &mut extraction_reader,
        &entries,
        &options,
        &NoopProgress,
        &CancelToken::new(),
    )
    .unwrap();

    assert_eq!(report.written, 3);
    for name in [README_ENTRY, CHINESE_ENTRY, MIXED_UTF8_ENTRY] {
        assert!(dest.path().join(name).is_file(), "{name}");
    }
    assert_eq!(
        fs::read_to_string(dest.path().join(MIXED_UTF8_ENTRY)).unwrap(),
        "にほんご"
    );
}

/// TAR（原始 GBK 名字节）：覆盖解出正确名字，Auto 保持现状。
#[test]
fn tar_gbk_names_decode_with_the_fixed_override() {
    let expected = vec![README_ENTRY.to_owned(), CHINESE_ENTRY.to_owned()];

    let (encoding, names) = tar_names(
        &fixture("gbk-names.tar"),
        EncodingHint::Fixed(Encoding::Gbk),
    );
    assert_eq!(encoding, Encoding::Gbk);
    assert_eq!(names, expected);

    let (encoding, names) = tar_names(&fixture("gbk-names.tar"), EncodingHint::Auto);
    assert_eq!(encoding, Encoding::Gbk);
    assert_eq!(names, expected);
}

/// 压缩 TAR 链（tar.gz，内层原始 GBK 名字节）：覆盖解出正确名字。
#[test]
fn tar_gz_gbk_names_decode_with_the_fixed_override() {
    let expected = vec![README_ENTRY.to_owned(), CHINESE_ENTRY.to_owned()];

    let (encoding, names) = compressed_names(
        &fixture("gbk-names.tar.gz"),
        EncodingHint::Fixed(Encoding::Gbk),
    );
    assert_eq!(encoding, Encoding::Gbk);
    assert_eq!(names, expected);

    let (encoding, names) = compressed_names(&fixture("gbk-names.tar.gz"), EncodingHint::Auto);
    assert_eq!(encoding, Encoding::Gbk);
    assert_eq!(names, expected);
}

/// 7z（名称为 GBK 字节逐码位提升的乱码）：覆盖按单字节重解读还原，
/// Auto 保持现状（名称原样、报告 UTF-8）。
#[test]
fn sevenz_mojibake_names_are_repaired_by_the_fixed_override() {
    let (encoding, names) =
        sevenz_names(&fixture("gbk-names.7z"), EncodingHint::Fixed(Encoding::Gbk));
    assert_eq!(encoding, Encoding::Gbk);
    assert_eq!(names[1], CHINESE_ENTRY);

    let (encoding, names) = sevenz_names(&fixture("gbk-names.7z"), EncodingHint::Auto);
    assert_eq!(encoding, Encoding::Utf8);
    assert_eq!(names[0], README_ENTRY);
    assert_ne!(names[1], CHINESE_ENTRY);
}

/// RAR（旧式单字节名称字节）：覆盖解出正确名字，Auto 保持现状。
#[test]
fn rar_gbk_names_decode_with_the_fixed_override() {
    let (encoding, names) = rar_names(
        &fixture("gbk-names.rar"),
        EncodingHint::Fixed(Encoding::Gbk),
    );
    assert_eq!(encoding, Encoding::Gbk);
    assert_eq!(names[2], CHINESE_ENTRY);

    // Auto 与现状一致：原始字节参与探测，同样识别出 GBK。
    let (encoding, names) = rar_names(&fixture("gbk-names.rar"), EncodingHint::Auto);
    assert_eq!(encoding, Encoding::Gbk);
    assert_eq!(names[2], CHINESE_ENTRY);
}

/// 覆盖必须赢过探测：对探测会得到 GBK 的夹具强制 CP437，名字必须变成
/// CP437 解码结果（与自动探测不同），证明 `Fixed` 真正驱动了解码。
#[test]
fn the_fixed_override_wins_over_the_guess() {
    let cases: [(NameProbe, &str); 3] = [
        (zip_names, "gbk-names.zip"),
        (tar_names, "gbk-names.tar"),
        (rar_names, "gbk-names.rar"),
    ];
    for (open, name) in cases {
        let path = fixture(name);
        let (auto_encoding, auto_names) = open(&path, EncodingHint::Auto);
        assert_eq!(auto_encoding, Encoding::Gbk, "{name}");

        let (encoding, names) = open(&path, EncodingHint::Fixed(Encoding::Cp437));
        assert_eq!(encoding, Encoding::Cp437, "{name}");
        assert_ne!(names, auto_names, "{name}");
        assert!(!names.iter().any(|n| n == CHINESE_ENTRY), "{name}");
    }
}

/// 回归：不传覆盖（`Auto`）时每个夹具的 `detected_encoding()`。
#[test]
fn detected_encoding_without_override() {
    let cases: [(NameProbe, &str, Encoding); 6] = [
        (zip_names, "gbk-names.zip", Encoding::Gbk),
        (zip_names, "gbk-flagged.zip", Encoding::Gbk),
        (tar_names, "gbk-names.tar", Encoding::Gbk),
        (compressed_names, "gbk-names.tar.gz", Encoding::Gbk),
        (sevenz_names, "gbk-names.7z", Encoding::Utf8),
        (rar_names, "gbk-names.rar", Encoding::Gbk),
    ];
    for (open, name, expected) in cases {
        let path = fixture(name);
        let (plain, _) = open(&path, EncodingHint::Auto);
        assert_eq!(plain, expected, "{name}");
    }
}

/// 解压路径必须用与列表相同的覆盖：对标志误置的 GBK 包强制 `Fixed(Gbk)`，
/// 列表解出 `会议记录.docx`，解压落盘也必须是 `会议记录.docx`。
#[test]
fn extraction_writes_the_same_names_as_the_listing_under_an_override() {
    let archive = fixture("gbk-flagged.zip");
    let hint = EncodingHint::Fixed(Encoding::Gbk);

    let mut reader = ZipReader::open_with_encoding(&archive, None, hint).unwrap();
    let entries = reader.entries().unwrap();
    assert_eq!(entries[1].path.as_str(), CHINESE_ENTRY);

    let dest = tempfile::tempdir().unwrap();
    let options = ExtractOptions {
        dest: dest.path().to_path_buf(),
        conflict: ConflictPolicy::Overwrite,
        password: None,
        limits: Limits::default(),
        preserve_mtime: false,
        encoding: hint,
    };
    // 与命令层同构：解压用按 `options.encoding` 重新打开的读取器。
    let mut extraction_reader =
        ZipReader::open_with_encoding(&archive, None, options.encoding).unwrap();
    let report = extract(
        &mut extraction_reader,
        &entries,
        &options,
        &NoopProgress,
        &CancelToken::new(),
    )
    .unwrap();

    assert_eq!(report.written, 2);
    assert_eq!(
        fs::read_to_string(dest.path().join(CHINESE_ENTRY)).unwrap(),
        "report"
    );
    assert_eq!(
        fs::read_to_string(dest.path().join(README_ENTRY)).unwrap(),
        "hello"
    );
}

// ---------------------------------------------------------------------------
// 夹具生成
// ---------------------------------------------------------------------------

/// CRC32。
fn crc32(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}

struct ZipEntry {
    name: Vec<u8>,
    data: &'static [u8],
    utf8_flag: bool,
}

/// 手写一个「存储（不压缩）」ZIP：名称字节与 EFS 标志完全可控。
///
/// `zip` crate 的 writer 只接受 `&str` 名称并统一写 UTF-8 + EFS 标志，
/// 造不出「原始 GBK 名字节」的夹具，因此最小化手写头结构。
fn build_zip(entries: &[ZipEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for entry in entries {
        let offset = out.len() as u32;
        let crc = crc32(entry.data);
        let size = entry.data.len() as u32;
        let name_len = entry.name.len() as u16;
        let flags: u16 = if entry.utf8_flag { 0x0800 } else { 0 };

        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // method: stored
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0x21u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(&entry.name);
        out.extend_from_slice(entry.data);

        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central.extend_from_slice(&flags.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // method
        central.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central.extend_from_slice(&0x21u16.to_le_bytes()); // mod date
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central.extend_from_slice(&0u16.to_le_bytes()); // disk
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(&entry.name);
    }

    let central_offset = out.len() as u32;
    out.extend_from_slice(&central);
    let central_size = out.len() as u32 - central_offset;

    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes()); // disk
    out.extend_from_slice(&0u16.to_le_bytes()); // central dir disk
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out
}

/// 追加一个名字为原始字节的 TAR 条目（同 `tar_fmt` 测试的 `append_raw`）。
fn append_raw_tar(builder: &mut tar::Builder<Vec<u8>>, name: &[u8], data: &[u8]) {
    let mut header = tar::Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.as_old_mut().name[..name.len()].copy_from_slice(name);
    header.set_cksum();
    builder.append(&header, data).unwrap();
}

fn build_tar() -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    append_raw_tar(&mut builder, README_ENTRY.as_bytes(), b"hello");
    append_raw_tar(&mut builder, &gbk_name(), b"report");
    builder.into_inner().unwrap()
}

fn build_targz() -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&build_tar()).unwrap();
    encoder.finish().unwrap()
}

/// 7z：名称以 UTF-16 存储，把 GBK 字节逐码位提升成字符串写入，得到
/// 「GBK 名字节」的乱码形态；`Fixed(Gbk)` 覆盖按单字节重解读还原。
fn build_7z() -> Vec<u8> {
    let mojibake: String = gbk_name().iter().map(|&byte| byte as char).collect();
    let mut writer = sevenz_rust2::ArchiveWriter::new(std::io::Cursor::new(Vec::new())).unwrap();
    for (name, data) in [
        (README_ENTRY, &b"hello"[..]),
        (mojibake.as_str(), &b"report"[..]),
    ] {
        writer
            .push_archive_entry(
                sevenz_rust2::ArchiveEntry::new_file(name),
                Some(std::io::Cursor::new(data.to_vec())),
            )
            .unwrap();
    }
    writer.finish().unwrap().into_inner()
}

/// 读取 RAR5 的 vint（7 位一组、高位续读）。
fn read_vint(data: &[u8], pos: &mut usize) -> u64 {
    let mut value = 0u64;
    let mut shift = 0;
    loop {
        let byte = data[*pos];
        *pos += 1;
        value |= u64::from(byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            return value;
        }
        shift += 7;
    }
}

/// 从 WinRAR 生成的 RAR5 改写出「旧式单字节 GBK 名」夹具。
///
/// WinRAR 7.30 无法生成 RAR4（见 `rar_fmt` 的 `open_engine` 文档），而 RAR5
/// 名称字节走 `decode_entry_name` 的同一解码路径（非 UTF-8 且不含 NUL 的
/// 原始字节按归档级编码解码）。这里把 `中文名.txt` 的名称字节替换为等长的
/// GBK `会议记录.docx`（都是 13 字节）并重算所在块的头部 CRC32。
fn patch_rar5_gbk_name(source: &[u8]) -> Vec<u8> {
    let old_name = "中文名.txt".as_bytes();
    let new_name = gbk_name();
    assert_eq!(old_name.len(), new_name.len(), "改名必须等长");

    let mut out = source.to_vec();
    let mut pos = 8; // 跳过 RAR5 签名
    loop {
        assert!(pos + 5 < out.len(), "未找到目标文件头");
        let block_start = pos;
        pos += 4; // 块头 CRC32
        let vint_start = pos;
        let header_size = read_vint(&out, &mut pos) as usize;
        let body_start = pos;
        let body_end = body_start + header_size;

        let mut cursor = body_start;
        let header_type = read_vint(&out, &mut cursor);
        let flags = read_vint(&out, &mut cursor);
        if flags & 0x0001 != 0 {
            read_vint(&out, &mut cursor); // extra area size
        }
        let mut data_size = 0usize;
        if flags & 0x0002 != 0 {
            data_size = read_vint(&out, &mut cursor) as usize;
        }

        if header_type == 2 {
            // 文件头：file_flags、unpacked_size、attrs、[mtime]、[crc]、
            // compression、host_os、name_len、name（其后是 extra area）。
            let file_flags = read_vint(&out, &mut cursor);
            read_vint(&out, &mut cursor); // unpacked size
            read_vint(&out, &mut cursor); // attrs
            if file_flags & 0x0002 != 0 {
                cursor += 4; // mtime
            }
            if file_flags & 0x0004 != 0 {
                cursor += 4; // crc32
            }
            read_vint(&out, &mut cursor); // compression info
            read_vint(&out, &mut cursor); // host os
            let name_len = read_vint(&out, &mut cursor) as usize;
            if out[cursor..cursor + name_len] == *old_name {
                out[cursor..cursor + name_len].copy_from_slice(&new_name);
                let mut hasher = crc32fast::Hasher::new();
                hasher.update(&out[vint_start..body_end]);
                let crc = hasher.finalize();
                out[block_start..block_start + 4].copy_from_slice(&crc.to_le_bytes());
                return out;
            }
        }

        pos = body_end + data_size;
    }
}

/// 重建 `testdata/encoding/` 下的全部夹具。
///
/// `cargo test -p zex-formats --test encoding_override -- --ignored regen_fixtures`
#[ignore = "regenerates committed fixtures; run explicitly"]
#[test]
fn regen_fixtures() {
    let dir = fixture("");
    fs::create_dir_all(&dir).unwrap();

    let zip_entries = || {
        vec![
            ZipEntry {
                name: README_ENTRY.as_bytes().to_vec(),
                data: b"hello",
                utf8_flag: false,
            },
            ZipEntry {
                name: gbk_name(),
                data: b"report",
                utf8_flag: false,
            },
        ]
    };
    let mut flagged = zip_entries();
    for entry in &mut flagged {
        entry.utf8_flag = true;
    }

    fs::write(dir.join("gbk-names.zip"), build_zip(&zip_entries())).unwrap();
    fs::write(dir.join("gbk-flagged.zip"), build_zip(&flagged)).unwrap();
    fs::write(dir.join("gbk-names.tar"), build_tar()).unwrap();
    fs::write(dir.join("gbk-names.tar.gz"), build_targz()).unwrap();
    fs::write(dir.join("gbk-names.7z"), build_7z()).unwrap();

    let sample_rar = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/rar/sample.rar");
    let patched = patch_rar5_gbk_name(&fs::read(sample_rar).unwrap());
    fs::write(dir.join("gbk-names.rar"), patched).unwrap();

    println!("regenerated fixtures in {}", dir.display());
}

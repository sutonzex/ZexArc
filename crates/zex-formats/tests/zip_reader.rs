use std::io::Write;

use zex_core::encoding::Encoding;
use zex_core::{ArcPath, ArchiveReader, ErrorKind, MtimeKind};
use zex_formats::zip_fmt::ZipReader;

mod support;
use support::{make_truncated_zip, make_zip};

fn write_temp(bytes: &[u8]) -> tempfile::NamedTempFile {
    let mut f = tempfile::NamedTempFile::new().unwrap();
    f.write_all(bytes).unwrap();
    f.as_file().sync_all().unwrap();
    f
}

/// 用 `zip` writer 构造一个只含 deflate 条目的 ZIP。
fn make_deflated_zip() -> Vec<u8> {
    use zip::write::SimpleFileOptions;

    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    writer.start_file("deflate.txt", options).unwrap();
    let content = b"zex-arch deflate regression data. ".repeat(64);
    writer.write_all(&content).unwrap();
    writer.finish().unwrap().into_inner()
}

#[test]
fn lists_entries_in_order() {
    let bytes = make_zip(&[(b"a.txt", b"aaa"), (b"dir/b.bin", &[0u8; 10])]);
    let f = write_temp(&bytes);
    let mut r = ZipReader::open(f.path()).unwrap();
    let entries = r.entries().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].path.as_str(), "a.txt");
    assert_eq!(entries[0].size, Some(3));
    assert_eq!(entries[1].path.as_str(), "dir/b.bin");
}

#[test]
fn dos_mtime_is_marked_as_wall_clock() {
    // support::make_zip 固定写入 DOS 时间 00:00:00、日期 2024-01-01。
    let bytes = make_zip(&[(b"a.txt", b"x")]);
    let f = write_temp(&bytes);
    let mut r = ZipReader::open(f.path()).unwrap();
    let entries = r.entries().unwrap();
    assert_eq!(entries[0].mtime, Some(1_704_067_200));
    assert_eq!(entries[0].mtime_kind, MtimeKind::WallClock);
}

#[test]
fn reads_entry_bytes() {
    let bytes = make_zip(&[(b"a.txt", b"hello")]);
    let f = write_temp(&bytes);
    let mut r = ZipReader::open(f.path()).unwrap();
    let data = r
        .read_entry_bytes(&ArcPath::parse("a.txt").unwrap())
        .unwrap();
    assert_eq!(data, b"hello");
}

#[test]
fn resolves_every_entry_in_a_large_archive_by_path() {
    let names: Vec<String> = (0..300)
        .map(|index| format!("dir/file-{index:03}.bin"))
        .collect();
    let contents: Vec<Vec<u8>> = (0..300)
        .map(|index| format!("content-{index}").into_bytes())
        .collect();
    let pairs: Vec<(&[u8], &[u8])> = names
        .iter()
        .zip(&contents)
        .map(|(name, content)| (name.as_bytes(), content.as_slice()))
        .collect();

    let f = write_temp(&make_zip(&pairs));
    let mut r = ZipReader::open(f.path()).unwrap();
    assert_eq!(r.entries().unwrap().len(), 300);

    for (name, expected) in names.iter().zip(&contents) {
        let path = ArcPath::parse(name).unwrap();
        assert_eq!(&r.read_entry_bytes(&path).unwrap(), expected, "{name}");
    }
}

#[test]
fn gbk_names_are_decoded() {
    let gbk = encoding_rs::GBK.encode("会议记录.docx").0.into_owned();
    let bytes = make_zip(&[(&gbk, b"x")]);
    let f = write_temp(&bytes);
    let mut r = ZipReader::open(f.path()).unwrap();
    assert_eq!(r.detected_encoding(), Encoding::Gbk);
    assert_eq!(r.entries().unwrap()[0].path.as_str(), "会议记录.docx");
}

/// 用 `zip` crate 的 writer 构造 ZIP：非 ASCII 名字会被写成 UTF-8 并置位 EFS
/// 标志，是现代工具（Java、Go、Node、Windows 资源管理器）的常见写法。
fn make_utf8_flagged_zip(names: &[&str]) -> Vec<u8> {
    use zip::write::SimpleFileOptions;

    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for name in names {
        writer.start_file(*name, options).unwrap();
        writer.write_all(b"x").unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn listed_names(reader: &mut ZipReader) -> Vec<String> {
    reader
        .entries()
        .unwrap()
        .iter()
        .map(|entry| entry.path.as_str().to_owned())
        .collect()
}

/// 带 EFS 标志的条目按标志解码。只含 2 字节 UTF-8 序列的名字（`résumé`）与
/// GBK 常用字同形，单凭字节分不出来，必须靠标志。
#[test]
fn utf8_names_with_an_efs_flag_are_decoded_as_utf8() {
    let names = ["résumé.docx", "日本語ファイル.txt", "readme.txt"];
    let f = write_temp(&make_utf8_flagged_zip(&names));
    let mut r = ZipReader::open(f.path()).unwrap();
    assert_eq!(r.detected_encoding(), Encoding::Utf8);
    assert_eq!(listed_names(&mut r), names);
}

/// 单个 GBK 常用字的字节恰好是合法 UTF-8（「图」= `CD BC` = `ͼ`）：没有标志
/// 时不能因此判成 UTF-8。
#[test]
fn gbk_names_that_are_accidentally_valid_utf8_are_still_gbk() {
    let names = ["图1.png", "通知.txt"];
    let encoded: Vec<Vec<u8>> = names
        .iter()
        .map(|name| encoding_rs::GBK.encode(name).0.into_owned())
        .collect();
    assert!(
        encoded.iter().all(|raw| std::str::from_utf8(raw).is_ok()),
        "夹具必须恰好是合法 UTF-8"
    );
    let entries: Vec<(&[u8], &[u8])> = encoded
        .iter()
        .map(|raw| (raw.as_slice(), b"x".as_slice()))
        .collect();

    let f = write_temp(&make_zip(&entries));
    let mut r = ZipReader::open(f.path()).unwrap();
    assert_eq!(r.detected_encoding(), Encoding::Gbk);
    assert_eq!(listed_names(&mut r), names);

    let data = r
        .read_entry_bytes(&ArcPath::parse("图1.png").unwrap())
        .unwrap();
    assert_eq!(data, b"x");
}

#[test]
fn traversal_entry_is_rejected() {
    let bytes = make_zip(&[(b"../evil.txt", b"x")]);
    let f = write_temp(&bytes);
    let mut r = ZipReader::open(f.path()).unwrap();
    let err = r.entries().unwrap_err();
    assert_eq!(err.kind, ErrorKind::UnsafePath);
}

#[test]
fn truncated_zip_reports_corrupt() {
    let f = write_temp(&make_truncated_zip());
    assert!(matches!(ZipReader::open(f.path()), Err(e) if e.kind == ErrorKind::Corrupt));
}

#[test]
fn corrupt_deflate_payload_reports_corrupt() {
    let mut zip = make_deflated_zip();

    // 定位 local header 里的 deflate 数据。deflate 流首字节含 BFINAL/BTYPE 位，
    // 翻转它会让解码器确定性地报 invalid input，而不是落到 CRC 校验。
    assert_eq!(&zip[0..4], b"PK\x03\x04");
    let method = u16::from_le_bytes(zip[8..10].try_into().unwrap());
    assert_eq!(method, 8, "entry must be deflated");
    let compressed_size = u32::from_le_bytes(zip[18..22].try_into().unwrap()) as usize;
    assert!(compressed_size > 4, "deflate payload too small to corrupt");
    let name_len = u16::from_le_bytes(zip[26..28].try_into().unwrap()) as usize;
    let extra_len = u16::from_le_bytes(zip[28..30].try_into().unwrap()) as usize;
    let payload_start = 30 + name_len + extra_len;
    zip[payload_start] ^= 0xFF;

    let f = write_temp(&zip);
    let mut r = ZipReader::open(f.path()).unwrap();
    let err = r
        .read_entry_bytes(&ArcPath::parse("deflate.txt").unwrap())
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::Corrupt);
}

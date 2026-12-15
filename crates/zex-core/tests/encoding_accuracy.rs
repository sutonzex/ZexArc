//! 文件名编码探测的穷举回归：对每种编码的**全部**常用字逐个成名单独探测。
//!
//! 精选用例挡不住系统性的巧合——GB2312 一级字里有 682 个字的字节恰好是
//! 合法 UTF-8，单靠几个手挑的名字发现不了。这里用整张字表守住探测规则。

use encoding_rs::Encoding as RsEncoding;
use zex_core::encoding::{guess_encoding, Encoding};

/// 解出「首字节区间 × 次字节区间」覆盖的全部单字符，升序去重。
fn chars_in(rs: &'static RsEncoding, lead: (u8, u8), trail: (u8, u8)) -> Vec<char> {
    let mut chars = Vec::new();
    for lead in lead.0..=lead.1 {
        for trail in trail.0..=trail.1 {
            let pair = [lead, trail];
            if let Some(text) = rs.decode_without_bom_handling_and_without_replacement(&pair) {
                let mut it = text.chars();
                if let (Some(ch), None) = (it.next(), it.next()) {
                    chars.push(ch);
                }
            }
        }
    }
    chars.sort_unstable();
    chars.dedup();
    chars
}

fn gbk_level1() -> Vec<char> {
    chars_in(encoding_rs::GBK, (0xB0, 0xD7), (0xA1, 0xFE))
}

fn gbk_level2() -> Vec<char> {
    chars_in(encoding_rs::GBK, (0xD8, 0xF7), (0xA1, 0xFE))
}

fn big5_common() -> Vec<char> {
    chars_in(encoding_rs::BIG5, (0xA4, 0xC6), (0x40, 0xFE))
}

fn shift_jis_level1() -> Vec<char> {
    let mut chars = chars_in(encoding_rs::SHIFT_JIS, (0x88, 0x98), (0x40, 0xFC));
    chars.extend(chars_in(encoding_rs::SHIFT_JIS, (0x82, 0x82), (0x9F, 0xF1)));
    chars.extend(chars_in(encoding_rs::SHIFT_JIS, (0x83, 0x83), (0x40, 0x96)));
    chars
}

fn single_name(rs: &'static RsEncoding, ch: char) -> Vec<u8> {
    rs.encode(&format!("{ch}.txt")).0.into_owned()
}

/// 每个字单独成名（字 + ASCII 扩展名）都必须探测为 `expected`。
fn assert_every_single_name(
    chars: &[char],
    rs: &'static RsEncoding,
    expected: Encoding,
    title: &str,
) {
    let wrong: Vec<char> = chars
        .iter()
        .copied()
        .filter(|&ch| guess_encoding(&[single_name(rs, ch)]).0 != expected)
        .collect();
    assert!(
        wrong.is_empty(),
        "{title}：有 {} 个字单独成名时没有判成 {expected:?}：{}",
        wrong.len(),
        wrong.iter().collect::<String>()
    );
}

/// 确定性地用 2–4 个字组成名字，返回（判对数，总数）。
fn multi_hit_rate(
    chars: &[char],
    rs: &'static RsEncoding,
    expected: Encoding,
    total: usize,
) -> usize {
    let mut hit = 0;
    for step in 0..total {
        let len = 2 + step % 3;
        let name: String = (0..len)
            .map(|k| {
                let scrambled = step.wrapping_mul(0x9E37_79B1) ^ k.wrapping_mul(0x85EB_CA6B);
                chars[scrambled % chars.len()]
            })
            .collect();
        let names = vec![rs.encode(&format!("{name}.docx")).0.into_owned()];
        hit += usize::from(guess_encoding(&names).0 == expected);
    }
    hit
}

/// 一级常用字整表：包含全部 682 个「恰好是合法 UTF-8」的字（图、一、通知
/// 的每一个），单独成名都必须判成 GBK。
#[test]
fn every_gbk_level1_character_survives_as_a_single_name() {
    let chars = gbk_level1();
    assert!(chars.len() > 3700, "字表不完整：{}", chars.len());
    assert_every_single_name(&chars, encoding_rs::GBK, Encoding::Gbk, "GBK 一级字");
}

#[test]
fn every_gbk_level2_character_survives_as_a_single_name() {
    let chars = gbk_level2();
    assert!(chars.len() > 3000, "字表不完整：{}", chars.len());
    assert_every_single_name(&chars, encoding_rs::GBK, Encoding::Gbk, "GBK 二级字");
}

/// JIS 第 1 水准汉字与假名整表：GBK 能把它们全部解成汉字，必须靠码位区分。
#[test]
fn every_shift_jis_level1_character_survives_as_a_single_name() {
    let chars = shift_jis_level1();
    assert!(chars.len() > 3200, "字表不完整：{}", chars.len());
    assert_every_single_name(
        &chars,
        encoding_rs::SHIFT_JIS,
        Encoding::ShiftJis,
        "Shift_JIS 第 1 水准",
    );
}

/// Big5 常用字整表，2–4 字名。单字名不做要求：Big5 常用字里约四成同时落在
/// GBK 一级字区，单字名的字节在两种编码下都是「合理的常用字」，无法区分。
#[test]
fn big5_common_characters_are_detected_in_multi_character_names() {
    let chars = big5_common();
    assert!(chars.len() > 5400, "字表不完整：{}", chars.len());
    let total = 6000;
    let hit = multi_hit_rate(&chars, encoding_rs::BIG5, Encoding::Big5, total);
    let rate = 100.0 * hit as f64 / total as f64;
    eprintln!("Big5 多字名判对率 {rate:.1}%");
    assert!(rate > 90.0, "Big5 多字名判对率只有 {rate:.1}%");
}

/// 归档里绝大多数条目是 ASCII 名字、只有一个是中文：ASCII 字符不参与归一化，
/// 不能因为它们稀释了证据就判错。
#[test]
fn a_single_chinese_name_among_many_ascii_names_is_still_detected() {
    let ascii: Vec<Vec<u8>> = (0..200)
        .map(|index| format!("src/module_{index:03}/tests.rs").into_bytes())
        .collect();
    for ch in ['图', '猫', '一', '通', '知'] {
        let mut names = ascii.clone();
        names.push(single_name(encoding_rs::GBK, ch));
        assert_eq!(guess_encoding(&names).0, Encoding::Gbk, "{ch}");
    }
}

/// 反方向：每个 GBK 一级字的 UTF-8 编码（3 字节序列）都必须判成 UTF-8。
#[test]
fn the_utf8_encoding_of_every_gbk_character_is_detected_as_utf8() {
    for ch in gbk_level1() {
        let name = format!("{ch}.txt");
        assert_eq!(
            guess_encoding(&[name.as_bytes().to_vec()]).0,
            Encoding::Utf8,
            "{ch}"
        );
    }
}

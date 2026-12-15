//! 文件名编码探测与解码。
//!
//! ZIP / TAR / RAR4 的文件名以原始字节存储：现代归档通常写入 UTF-8（ZIP 还会
//! 置位 EFS 标志），旧式归档则可能使用本地代码页（GBK、Big5、Shift_JIS、CP437）。
//! [`guess_encoding`] 只凭原始字节按码位证据在候选编码间选择，[`decode_name`]
//! 把原始字节还原为字符串；带 EFS 标志的 ZIP 条目由读取器直接按 UTF-8 处理，
//! 不进入探测。

use std::cmp::Ordering;

use encoding_rs::Encoding as RsEncoding;

/// 文件名可能使用的编码。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    /// UTF-8。
    Utf8,
    /// 简体中文 GBK（GB2312 的超集）。
    Gbk,
    /// 繁体中文 Big5。
    Big5,
    /// 日文 Shift_JIS。
    ShiftJis,
    /// 旧式 DOS 代码页 437。
    Cp437,
}

/// 文件名编码的覆盖提示：自动探测或强制指定。
///
/// 各读取器在 `open` 时解析一批**没有可靠 UTF-8 标志**的原始文件名（ZIP 中
/// 带 EFS 标志且字节确实是合法 UTF-8 的条目不参与），[`EncodingHint::resolve`]
/// 决定该批名称使用的编码：[`EncodingHint::Auto`] 按 [`guess_encoding`] 探测，
/// [`EncodingHint::Fixed`] 直接采用调用方指定的编码（用户手动覆盖）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EncodingHint {
    /// 未覆盖：按 [`guess_encoding`] 探测。
    #[default]
    Auto,
    /// 强制使用指定编码解码文件名。
    Fixed(Encoding),
}

impl EncodingHint {
    /// 解析一批原始文件名应使用的编码，返回编码与 `0.0..=1.0` 置信度。
    ///
    /// [`EncodingHint::Auto`] 未覆盖时走 [`guess_encoding`]；
    /// [`EncodingHint::Fixed`] 覆盖时直接采用（置信度固定 `1.0`）。
    pub fn resolve(&self, names: &[Vec<u8>]) -> (Encoding, f32) {
        match self {
            Self::Auto => guess_encoding(names),
            Self::Fixed(encoding) => (*encoding, 1.0),
        }
    }

    /// 本来就是 Unicode、没有原始字节可探测的名称（7z、单文件压缩流）所报
    /// 的编码：未覆盖即 [`Encoding::Utf8`]，覆盖即覆盖值。
    pub fn or_utf8(self) -> Encoding {
        match self {
            Self::Auto => Encoding::Utf8,
            Self::Fixed(encoding) => encoding,
        }
    }

    /// 对「已经解码成 Unicode」的名称应用覆盖，返回重解读后的名称。
    ///
    /// 语义与影响范围见 [`redecode_name`]：只修复「单字节代码页逐码位
    /// 提升」的乱码，正常的 Latin-1 名会被重解读、受损。
    /// [`EncodingHint::Auto`] 原样返回（名称本身就是自动解码的结果）。
    pub fn redecode(&self, name: &str) -> String {
        match self {
            Self::Auto => name.to_owned(),
            Self::Fixed(encoding) => redecode_name(name, *encoding),
        }
    }
}

/// 对「已经解码成 Unicode」的名称按指定编码重解读，返回解码后的名称。
///
/// 7z 名称以 UTF-16 存储、单文件压缩流的条目名来自宿主文件系统，两者都
/// 没有可直接解码的原始字节。本函数**只修复一种乱码形态**：成型于单字节
/// 代码页的名称被逐字节提升为码位（如 GBK 字节按 Latin-1 显示），且码位
/// 全部 `<= U+00FF`——此时可以还原出原始字节，再按 `encoding` 重新解码。
/// [`Encoding::Utf8`] 原样返回（名称本身就是该编码的解码结果）；本函数
/// 无法校验结果对不对，用户只能换编码重试。
///
/// # 影响范围（务必知晓）
///
/// - **正常 Latin-1 名会被重解读、受损**：正确存储的 `caf\u{00E9}.docx`
///   在 [`Encoding::Gbk`] 覆盖下变成 `caf\u{FFFD}.docx`（`0xE9` 是孤立的
///   GBK 前导字节，有损解码出 `U+FFFD`）。只有纯 ASCII 名不受影响；
///   Latin-1 区间的重音字符会被静默破坏。
/// - **其他乱码形态会得到貌似合理但错误的名字**：「双重编码 UTF-8」的
///   乱码（`ä¼½è®®.docx`）同样落在 `<= U+00FF` 区间，按
///   [`Encoding::Gbk`] 解出会是**看起来像中文、实际错误**的字符；而
///   [`Encoding::Utf8`] 覆盖对这种形态恒等，重解读没有修复路径。
/// - 含超出 `U+00FF` 码位的名称无法还原字节，原样返回（这条才是真正
///   「不动」的分支，例如含 CJK 的名称）。
pub fn redecode_name(name: &str, encoding: Encoding) -> String {
    if encoding == Encoding::Utf8 {
        return name.to_owned();
    }
    let bytes: Option<Vec<u8>> = name
        .chars()
        .map(|ch| u8::try_from(ch as u32).ok())
        .collect();
    match bytes {
        Some(bytes) => decode_name(&bytes, encoding),
        None => name.to_owned(),
    }
}

/// 候选编码，按同分时的决胜优先级排列。
const CANDIDATES: [Encoding; 4] = [
    Encoding::Gbk,
    Encoding::Cp437,
    Encoding::Big5,
    Encoding::ShiftJis,
];

/// CP437 中字节 `0x80..=0xFF` 对应的 Unicode 字符。
///
/// `encoding_rs` 遵循 WHATWG Encoding Standard，不包含 CP437，因此在这里内置
/// 映射表；`0x00..=0x7F` 按 ASCII 处理。
const CP437_HIGH: [char; 128] = [
    // 0x80
    'Ç', 'ü', 'é', 'â', 'ä', 'à', 'å', 'ç', 'ê', 'ë', 'è', 'ï', 'î', 'ì', 'Ä', 'Å',
    // 0x90
    'É', 'æ', 'Æ', 'ô', 'ö', 'ò', 'û', 'ù', 'ÿ', 'Ö', 'Ü', '¢', '£', '¥', '₧', 'ƒ',
    // 0xA0
    'á', 'í', 'ó', 'ú', 'ñ', 'Ñ', 'ª', 'º', '¿', '⌐', '¬', '½', '¼', '¡', '«', '»',
    // 0xB0
    '░', '▒', '▓', '│', '┤', '╡', '╢', '╖', '╕', '╣', '║', '╗', '╝', '╜', '╛', '┐',
    // 0xC0
    '└', '┴', '┬', '├', '─', '┼', '╞', '╟', '╚', '╔', '╩', '╦', '╠', '═', '╬', '╧',
    // 0xD0
    '╨', '╤', '╥', '╙', '╘', '╒', '╓', '╫', '╪', '┘', '┌', '█', '▄', '▌', '▐', '▀',
    // 0xE0
    'α', 'ß', 'Γ', 'π', 'Σ', 'σ', 'µ', 'τ', 'Φ', 'Θ', 'Ω', 'δ', '∞', 'φ', 'ε', '∩',
    // 0xF0
    '≡', '±', '≥', '≤', '⌠', '⌡', '÷', '≈', '°', '∙', '·', '√', 'ⁿ', '²', '■', '\u{00A0}',
];

/// 用 CP437 解码原始字节。
fn decode_cp437(raw: &[u8]) -> String {
    raw.iter()
        .map(|&byte| {
            if byte < 0x80 {
                char::from(byte)
            } else {
                CP437_HIGH[usize::from(byte - 0x80)]
            }
        })
        .collect()
}

/// 用 `encoding_rs` 解码原始字节：优先严格解码，遇到非法序列时退回有损解码。
fn decode_with_rs(raw: &[u8], rs_encoding: &'static RsEncoding) -> String {
    match rs_encoding.decode_without_bom_handling_and_without_replacement(raw) {
        Some(decoded) => decoded.into_owned(),
        None => rs_encoding.decode(raw).0.into_owned(),
    }
}

/// 把原始文件名字节解码为字符串。
///
/// [`Encoding::Utf8`] 非法时使用有损解码并插入 `U+FFFD`；其余编码遇到非法序列
/// 时同样退回有损解码，因此本函数不会 panic。
pub fn decode_name(raw: &[u8], enc: Encoding) -> String {
    match enc {
        Encoding::Utf8 => match std::str::from_utf8(raw) {
            Ok(text) => text.to_owned(),
            Err(_) => String::from_utf8_lossy(raw).into_owned(),
        },
        Encoding::Gbk => decode_with_rs(raw, encoding_rs::GBK),
        Encoding::Big5 => decode_with_rs(raw, encoding_rs::BIG5),
        Encoding::ShiftJis => decode_with_rs(raw, encoding_rs::SHIFT_JIS),
        Encoding::Cp437 => decode_cp437(raw),
    }
}

/// 一个码位在该编码下能提供的证据等级。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tier {
    /// 落在本编码的常用字区。
    Common,
    /// 落在本编码的次常用字区或符号区。
    Minor,
    /// 其余码位：扩展区汉字、私用区、半角片假名等，不构成证据。
    None,
}

/// 一个码位矩形：首字节区间 × 次字节区间，含端点。
struct Block {
    lead: (u8, u8),
    trail: (u8, u8),
}

const fn block(lead: (u8, u8), trail: (u8, u8)) -> Block {
    Block { lead, trail }
}

impl Block {
    fn contains(&self, lead: u8, trail: u8) -> bool {
        (self.lead.0..=self.lead.1).contains(&lead)
            && (self.trail.0..=self.trail.1).contains(&trail)
    }
}

/// 常用字区：GB2312 一级汉字；Big5 常用汉字；Shift_JIS 的平假名、片假名与
/// JIS 第 1 水准汉字。
const GBK_COMMON: [Block; 1] = [block((0xB0, 0xD7), (0xA1, 0xFE))];
const BIG5_COMMON: [Block; 2] = [
    block((0xA4, 0xC5), (0x40, 0xFE)),
    block((0xC6, 0xC6), (0x40, 0x7E)),
];
const SHIFT_JIS_COMMON: [Block; 3] = [
    block((0x82, 0x82), (0x9F, 0xF1)), // 平假名
    block((0x83, 0x83), (0x40, 0x96)), // 片假名
    block((0x88, 0x98), (0x40, 0xFC)), // JIS 第 1 水准汉字
];

/// 次常用字区与符号区：GB2312 二级汉字与 `A1`–`A9` 行的符号 / 拼音字母 /
/// 注音；Big5 的 `A1`–`A3` 行符号、`C6`–`C7` 行假名与 `C940` 起的次常用
/// 汉字；Shift_JIS 的全角符号 / 全角 ASCII 与 JIS 第 2 水准汉字。
const GBK_MINOR: [Block; 2] = [
    block((0xA1, 0xA9), (0xA1, 0xFE)),
    block((0xD8, 0xF7), (0xA1, 0xFE)),
];
const BIG5_MINOR: [Block; 3] = [
    block((0xA1, 0xA3), (0x40, 0xFE)),
    block((0xC6, 0xC7), (0xA1, 0xFE)),
    block((0xC9, 0xF9), (0x40, 0xFE)),
];
const SHIFT_JIS_MINOR: [Block; 3] = [
    block((0x81, 0x87), (0x40, 0xFC)),
    block((0x99, 0x9F), (0x40, 0xFC)),
    block((0xE0, 0xEA), (0x40, 0xFC)),
];

/// 各编码的（常用字区，次常用字区与符号区）。CP437 每个字节独立成字，
/// 没有码位结构可查，返回 `None`。
///
/// 判断依据是**码位**而不是解出的字符：Big5 的 `0x81`–`0xA0` 行重复映射了
/// 一批常用字，按字符判断会让这些码位冒充常用字区。
fn blocks(enc: Encoding) -> Option<(&'static [Block], &'static [Block])> {
    match enc {
        Encoding::Gbk => Some((&GBK_COMMON, &GBK_MINOR)),
        Encoding::Big5 => Some((&BIG5_COMMON, &BIG5_MINOR)),
        Encoding::ShiftJis => Some((&SHIFT_JIS_COMMON, &SHIFT_JIS_MINOR)),
        Encoding::Utf8 | Encoding::Cp437 => None,
    }
}

/// 一个码位按「落在哪个区」得到的证据等级。
fn tier_of(enc: Encoding, lead: u8, trail: u8) -> Tier {
    let Some((common, minor)) = blocks(enc) else {
        return Tier::None;
    };
    if common.iter().any(|block| block.contains(lead, trail)) {
        Tier::Common
    } else if minor.iter().any(|block| block.contains(lead, trail)) {
        Tier::Minor
    } else {
        Tier::None
    }
}

/// 各编码双字节码位的**首字节**区间。
fn lead_ranges(enc: Encoding) -> &'static [(u8, u8)] {
    match enc {
        Encoding::Gbk | Encoding::Big5 => &[(0x81, 0xFE)],
        Encoding::ShiftJis => &[(0x81, 0x9F), (0xE0, 0xFC)],
        Encoding::Utf8 | Encoding::Cp437 => &[],
    }
}

/// 各编码双字节码位的**次字节**区间。
fn trail_ranges(enc: Encoding) -> &'static [(u8, u8)] {
    match enc {
        Encoding::Gbk => &[(0x40, 0x7E), (0x80, 0xFE)],
        Encoding::Big5 => &[(0x40, 0x7E), (0xA1, 0xFE)],
        Encoding::ShiftJis => &[(0x40, 0x7E), (0x80, 0xFC)],
        Encoding::Utf8 | Encoding::Cp437 => &[],
    }
}

/// 字节是否落在任一区间内（含端点）。
fn within(ranges: &[(u8, u8)], byte: u8) -> bool {
    ranges.iter().any(|&(lo, hi)| (lo..=hi).contains(&byte))
}

/// `(lead, trail)` 在该编码下是否构成一个双字节码位。
fn is_pair(enc: Encoding, lead: u8, trail: u8) -> bool {
    within(lead_ranges(enc), lead) && within(trail_ranges(enc), trail)
}

/// 按该编码的双字节结构切分原始字节，把每个码位交给 `on_pair`。
///
/// ASCII 与 Shift_JIS 的半角片假名（`0xA1`–`0xDF` 单字节）不产生码位；前导
/// 字节后面没有合法次字节时按单字节前进，与 `encoding_rs` 的错误恢复大体
/// 一致。GBK 的 4 字节 GB18030 序列整体跳过：它映射到的字符不在任何证据区。
fn walk_pairs(raw: &[u8], enc: Encoding, mut on_pair: impl FnMut(u8, u8)) {
    let mut index = 0;
    while index + 1 < raw.len() {
        let (lead, trail) = (raw[index], raw[index + 1]);
        let is_gbk_four_byte_prefix =
            enc == Encoding::Gbk && (0x81..=0xFE).contains(&lead) && (0x30..=0x39).contains(&trail);
        let wide_follows = matches!(raw.get(index + 2), Some(&b) if (0x81..=0xFE).contains(&b))
            && matches!(raw.get(index + 3), Some(&b) if (0x30..=0x39).contains(&b));

        if is_gbk_four_byte_prefix && wide_follows {
            index += 4;
        } else if is_pair(enc, lead, trail) {
            on_pair(lead, trail);
            index += 2;
        } else {
            index += 1;
        }
    }
}

/// 一批名字在候选编码下的证据计数。
#[derive(Default, Clone, Copy, PartialEq, Eq)]
struct Evidence {
    common: u32,
    minor: u32,
    /// 解码失败（`U+FFFD`）的个数。
    bad: u32,
    /// 非 ASCII 控制字符的个数。
    control: u32,
    /// 非 ASCII 字符总数（含解码失败），是归一化的分母。
    non_ascii: u32,
}

impl Evidence {
    /// 加权总分，放大 10 倍记为整数：常用字 `+10`、次常用字与符号 `+3`、
    /// 解码失败 `-50`、控制字符 `-20`。全程整数运算，同分判定不受浮点
    /// 误差影响。
    fn points(self) -> i64 {
        i64::from(self.common) * 10 + i64::from(self.minor) * 3
            - i64::from(self.bad) * 50
            - i64::from(self.control) * 20
    }

    /// 按非 ASCII 字符数归一化后比较两份证据：`Greater` 表示 `self` 更有
    /// 说服力。
    fn cmp_by_average(self, other: Evidence) -> Ordering {
        (self.points() * i64::from(other.non_ascii))
            .cmp(&(other.points() * i64::from(self.non_ascii)))
    }

    /// 归一化到 `0.0..=1.0` 的置信度。
    fn confidence(self) -> f32 {
        if self.non_ascii == 0 {
            return 0.0;
        }
        (self.points() as f32 / (10.0 * self.non_ascii as f32)).clamp(0.0, 1.0)
    }
}

/// 统计一批名字在候选编码下的证据。
fn gather(names: &[Vec<u8>], enc: Encoding) -> Evidence {
    // CP437 覆盖全部 256 个字节，永远解得出来，也没有「本编码常用字」可数。
    if blocks(enc).is_none() {
        return Evidence::default();
    }

    let mut evidence = Evidence::default();
    for name in names {
        // 解码失败与控制字符按实际解码结果统计，与显示出来的字符一致。
        for ch in decode_name(name, enc).chars() {
            if ch.is_ascii() {
                continue;
            }
            evidence.non_ascii += 1;
            if ch == '\u{FFFD}' {
                evidence.bad += 1;
            } else if ch.is_control() {
                evidence.control += 1;
            }
        }
        walk_pairs(name, enc, |lead, trail| match tier_of(enc, lead, trail) {
            Tier::Common => evidence.common += 1,
            Tier::Minor => evidence.minor += 1,
            Tier::None => {}
        });
    }
    evidence
}

/// 推测一批**没有可靠 UTF-8 标志**的文件名的编码，并给出 `0.0..=1.0` 的
/// 置信度。
///
/// 规则是确定性的，只看原始字节：
///
/// 1. 全部是 ASCII，或全部是合法 UTF-8 且含 3 字节以上的序列（CJK、emoji
///    等）：[`Encoding::Utf8`]，置信度 `1.0`。双字节编码的常规字符凑不出合法
///    的宽序列，这是 UTF-8 的确凿证据。
/// 2. 其余情况在 `GBK`、`Big5`、`Shift_JIS`、`CP437` 之间按**码位证据**打分：
///    按该编码切分出的码位落在本编码的常用字区记 `+1.0`，落在次常用字区或
///    符号区记 `+0.3`，解码失败（`U+FFFD`）记 `-5.0`，非 ASCII 控制字符记
///    `-2.0`；总分按非 ASCII 字符数归一化。取最高分，同分按
///    `GBK > CP437 > Big5 > Shift_JIS`。GBK、Big5、Shift_JIS 互解几乎都能得到
///    汉字，只有「是不是**本编码的**常用字」才分得开。
/// 3. 没有任何候选拿得出证据时：字节本身是合法 UTF-8 就按 [`Encoding::Utf8`]
///    报告（置信度 `0.0`），否则回退 [`Encoding::Cp437`]。
///
/// # 合法 UTF-8 不等于 UTF-8
///
/// 只含 2 字节序列的合法 UTF-8 与 GBK 常用字同形：GB2312 一级常用字里有 682
/// 个字的字节恰好是合法 UTF-8（「图」= `CD BC` = `ͼ`，「一」= `C2 BB` = `»`）。
/// 这类字节无法区分，按第 2 步交给码位证据裁决。代价是：没有 EFS 标志、且
/// 非 ASCII 字符只有拉丁 / 希腊 / 西里尔字母的 UTF-8 名字，可能被解成本地
/// 编码的汉字；整词都落在 GBK 一级字区的短繁体词，也会因同分判给 GBK。
pub fn guess_encoding(names: &[Vec<u8>]) -> (Encoding, f32) {
    if names.iter().all(|name| name.is_ascii()) {
        return (Encoding::Utf8, 1.0);
    }

    let utf8 = names
        .iter()
        .map(|name| std::str::from_utf8(name).ok())
        .collect::<Option<Vec<_>>>();
    if utf8.as_ref().is_some_and(|texts| {
        texts
            .iter()
            .any(|text| text.chars().any(|ch| ch.len_utf8() >= 3))
    }) {
        return (Encoding::Utf8, 1.0);
    }

    let mut best: Option<(Encoding, Evidence)> = None;
    for candidate in CANDIDATES {
        let evidence = gather(names, candidate);
        if best
            .as_ref()
            .is_none_or(|(_, best)| evidence.cmp_by_average(*best) == Ordering::Greater)
        {
            best = Some((candidate, evidence));
        }
    }

    match best {
        Some((encoding, evidence)) if evidence.points() > 0 => (encoding, evidence.confidence()),
        _ if utf8.is_some() => (Encoding::Utf8, 0.0),
        _ => (Encoding::Cp437, 0.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gbk(s: &str) -> Vec<u8> {
        encoding_rs::GBK.encode(s).0.into_owned()
    }

    fn big5(s: &str) -> Vec<u8> {
        encoding_rs::BIG5.encode(s).0.into_owned()
    }

    fn shift_jis(s: &str) -> Vec<u8> {
        encoding_rs::SHIFT_JIS.encode(s).0.into_owned()
    }

    #[test]
    fn pure_ascii_is_utf8() {
        let names = vec![b"readme.txt".to_vec()];
        assert_eq!(guess_encoding(&names), (Encoding::Utf8, 1.0));
        assert_eq!(guess_encoding(&[]), (Encoding::Utf8, 1.0));
    }

    #[test]
    fn gbk_names_without_flag_are_detected() {
        let names = vec![
            gbk("会议记录.docx"),
            gbk("报价单_终版.xlsx"),
            gbk("设计稿/首页.png"),
        ];
        assert_eq!(guess_encoding(&names).0, Encoding::Gbk);
    }

    #[test]
    fn decode_gbk_produces_chinese() {
        assert_eq!(
            decode_name(&gbk("合同扫描件.pdf"), Encoding::Gbk),
            "合同扫描件.pdf"
        );
    }

    #[test]
    fn cp437_fallback_decodes_top_bit_bytes() {
        assert_eq!(
            decode_name(&[0x82, 0x2E, 0x74, 0x78, 0x74], Encoding::Cp437),
            "é.txt"
        );
    }

    #[test]
    fn invalid_utf8_without_hint_falls_back_and_never_panics() {
        let names = vec![vec![0xFF, 0xFE, 0x00]];
        let (enc, _) = guess_encoding(&names);
        let _ = decode_name(&names[0], enc);
    }

    /// GB2312 一级常用字里有 682 个字的字节恰好是合法 UTF-8（「图」= `CD BC`
    /// = `ͼ`，「一」= `C2 BB` = `»`）。只凭「全部是合法 UTF-8」判定，会把
    /// 「图1.png」这类单字名解成乱码或不可见字符。
    #[test]
    fn gbk_names_that_happen_to_be_valid_utf8_are_not_mistaken_for_utf8() {
        let cases = ["图1.png", "猫.jpg", "一.txt", "通知.txt", "学习.pdf"];
        for name in cases {
            let names = vec![gbk(name)];
            assert!(
                std::str::from_utf8(&names[0]).is_ok(),
                "{name}: 夹具必须是恰好合法的 UTF-8"
            );
            assert_eq!(guess_encoding(&names).0, Encoding::Gbk, "{name}");
        }
    }

    /// 含 3 字节以上序列（CJK、emoji）的 UTF-8 名字是确凿的 UTF-8 证据。
    #[test]
    fn utf8_names_with_wide_sequences_are_detected() {
        let names = vec![
            "会议记录.docx".as_bytes().to_vec(),
            "🎉.png".as_bytes().to_vec(),
        ];
        assert_eq!(guess_encoding(&names), (Encoding::Utf8, 1.0));
    }

    /// 只含 2 字节序列、且任何本地编码都给不出证据的合法 UTF-8（如 `Ǝ`），
    /// 仍按 UTF-8 报告，但没有把握。
    #[test]
    fn narrow_utf8_without_local_evidence_stays_utf8_with_low_confidence() {
        let names = vec![b"\xC6\x8E.txt".to_vec()];
        assert_eq!(guess_encoding(&names), (Encoding::Utf8, 0.0));
    }

    /// 非 ASCII 字节只有全角符号时解不出任何汉字，旧规则让全部候选得 0 分并
    /// 回退 CP437，把 `●` 显示成 `í±`；符号应按「本编码符号区」判给 GBK。
    #[test]
    fn symbol_only_gbk_names_prefer_gbk_over_cp437() {
        let names = vec![
            b"\xA1\xF1 Share/Apps/readme.txt".to_vec(),
            gbk("【01】.mp4"),
        ];
        assert_eq!(guess_encoding(&names).0, Encoding::Gbk);
    }

    /// 全角标点与汉字混排：标点记作 GBK 的弱证据，不影响汉字的判定。
    #[test]
    fn fullwidth_punctuation_counts_as_gbk_evidence() {
        let names = vec![gbk("第01讲：绪论.mp4"), gbk("（重要）请先阅读.txt")];
        let (encoding, confidence) = guess_encoding(&names);
        assert_eq!(encoding, Encoding::Gbk);
        assert!(confidence > 0.5, "置信度 {confidence}");
    }

    /// 繁体 Big5 名字：GBK 也能把这些字节解成汉字，旧规则只数汉字个数，
    /// 同分时 GBK 胜出，繁体包因此显示成简体乱码。
    #[test]
    fn big5_names_are_not_mistaken_for_gbk() {
        let names = vec![big5("發票.pdf"), big5("訂單.csv")];
        assert_eq!(guess_encoding(&names).0, Encoding::Big5);
    }

    /// 日文 Shift_JIS 名字：GBK 能把第 1 水准汉字全部解成汉字，同分时 GBK
    /// 胜出，日文包永远显示成中文乱码。
    #[test]
    fn shift_jis_names_are_not_mistaken_for_gbk() {
        let names = vec![shift_jis("会議記録.docx"), shift_jis("ひらがな.txt")];
        assert_eq!(guess_encoding(&names).0, Encoding::ShiftJis);
    }

    /// 哪个候选都给不出证据的非 UTF-8 字节仍回退 CP437。
    #[test]
    fn undecodable_bytes_still_fall_back_to_cp437() {
        let names = vec![vec![0x82, 0x2E, b't', b'x', b't']];
        assert_eq!(guess_encoding(&names), (Encoding::Cp437, 0.0));
    }

    #[test]
    fn auto_hint_resolves_like_guess_encoding() {
        let names = vec![gbk("会议记录.docx"), gbk("报价单_终版.xlsx")];
        assert_eq!(EncodingHint::Auto.resolve(&names), guess_encoding(&names));
    }

    #[test]
    fn fixed_hint_overrides_the_guess_with_full_confidence() {
        // 名字全是 ASCII，探测会得到 UTF-8；覆盖必须赢。
        let names = vec![b"readme.txt".to_vec()];
        assert_eq!(
            EncodingHint::Fixed(Encoding::Gbk).resolve(&names),
            (Encoding::Gbk, 1.0)
        );
    }

    /// 没有原始字节可探测的名称：未覆盖报 UTF-8，覆盖报覆盖值。
    #[test]
    fn names_without_raw_bytes_report_utf8_unless_overridden() {
        assert_eq!(EncodingHint::Auto.or_utf8(), Encoding::Utf8);
        assert_eq!(
            EncodingHint::Fixed(Encoding::Big5).or_utf8(),
            Encoding::Big5
        );
    }

    #[test]
    fn encoding_hint_defaults_to_auto() {
        assert_eq!(EncodingHint::default(), EncodingHint::Auto);
    }

    #[test]
    fn redecode_repairs_single_byte_range_mojibake() {
        // GBK 字节逐字节提升为码位（Latin-1 形态乱码），覆盖后还原。
        let mojibake: String = gbk("会议记录.docx")
            .iter()
            .map(|&byte| byte as char)
            .collect();
        assert_eq!(
            EncodingHint::Fixed(Encoding::Gbk).redecode(&mojibake),
            "会议记录.docx"
        );
    }

    #[test]
    fn redecode_keeps_names_beyond_the_single_byte_range() {
        // 含 CJK 码位的名称无法还原为字节流，原样返回。
        assert_eq!(
            EncodingHint::Fixed(Encoding::Gbk).redecode("会议记录.docx"),
            "会议记录.docx"
        );
    }

    #[test]
    fn redecode_is_identity_for_auto_and_utf8() {
        let mojibake: String = gbk("会议记录.docx")
            .iter()
            .map(|&byte| byte as char)
            .collect();
        assert_eq!(EncodingHint::Auto.redecode(&mojibake), mojibake);
        assert_eq!(
            EncodingHint::Fixed(Encoding::Utf8).redecode(&mojibake),
            mojibake
        );
    }

    /// 钉住文档声明的局限：正常的 Latin-1 名也会被重解读、受损。
    ///
    /// `caf\u{00E9}.docx` 是正确存储的名称，但 `é` 的字节 `0xE9` 在 GBK 里
    /// 是孤立的前导字节，有损解码成 `U+FFFD`；纯 ASCII 名不受影响。这是
    /// [`redecode_name`] 影响范围的一部分（见其文档），不是修复失败。
    #[test]
    fn redecode_reinterprets_plain_latin1_names_a_documented_limitation() {
        assert_eq!(
            EncodingHint::Fixed(Encoding::Gbk).redecode("caf\u{00E9}.docx"),
            "caf\u{FFFD}.docx"
        );
        assert_eq!(
            EncodingHint::Fixed(Encoding::Gbk).redecode("cafe.docx"),
            "cafe.docx"
        );
    }
}

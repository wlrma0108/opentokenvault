//! PII detectors tuned for Korean financial data.
//!
//! Every regex hit is *validated* before it is reported:
//!
//! | kind          | validation                                                         |
//! |---------------|--------------------------------------------------------------------|
//! | `Rrn`         | YYMMDD must be a real calendar date, 7th digit must be 1–8          |
//! | `CardNumber`  | card-like grouping, issuer prefix + length table, Luhn checksum    |
//! | `Phone`       | Korean mobile prefix 010/011/016/017/018/019                       |
//! | `Email`       | RFC-lite local@domain.tld                                          |
//!
//! Note on RRN checksums: since October 2020 the last six digits of newly
//! issued 주민등록번호 are random, so the legacy mod-11 checksum is **not**
//! used as a filter (it would cause false negatives). It is exposed as
//! [`rrn_legacy_checksum_ok`] for callers that want a confidence signal.
//!
//! **Evasion resistance.** Before matching, text is normalized: fullwidth
//! forms (`９００１０１－…`, `ｈｏｎｇ＠…`) become ASCII, every Unicode dash
//! (`‐ ‑ ‒ – — ― −`) becomes `-`, exotic spaces become a plain space, and
//! invisible characters (zero-width space/joiners, soft hyphen, BOM) are
//! dropped. Findings are mapped back to byte ranges of the *original* text,
//! so masking also removes the invisible characters inside a match. An LLM
//! reads `900101–1234567` exactly like `900101-1234567`; so must we.
//!
//! The Rust `regex` crate has no look-around, so digit boundaries are
//! enforced manually: a match that touches another digit is rejected, which
//! prevents e.g. a 13-digit window inside a 20-digit reference number from
//! being reported.

use regex::Regex;
use serde::{Deserialize, Serialize};

/// Kind of personal / financial identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PiiKind {
    /// 주민등록번호 / 외국인등록번호 (resident / alien registration number).
    Rrn,
    /// Payment card primary account number (PAN).
    CardNumber,
    /// Korean mobile phone number.
    Phone,
    /// E-mail address.
    Email,
}

impl PiiKind {
    /// Short uppercase label used in redaction markers, e.g. `[REDACTED:RRN]`.
    pub fn label(self) -> &'static str {
        match self {
            PiiKind::Rrn => "RRN",
            PiiKind::CardNumber => "CARD",
            PiiKind::Phone => "PHONE",
            PiiKind::Email => "EMAIL",
        }
    }

    /// All kinds in detection-priority order.
    pub const ALL: [PiiKind; 4] = [
        PiiKind::Rrn,
        PiiKind::CardNumber,
        PiiKind::Phone,
        PiiKind::Email,
    ];
}

/// A validated detection: byte range `[start, end)` in the scanned string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finding {
    /// What was found.
    pub kind: PiiKind,
    /// Byte offset of the first byte.
    pub start: usize,
    /// Byte offset one past the last byte.
    pub end: usize,
}

/// Compiled set of detectors. Cheap to share (`&Detector` is `Sync`).
#[derive(Debug, Clone)]
pub struct Detector {
    rrn: Regex,
    card: Regex,
    phone: Regex,
    email: Regex,
}

impl Default for Detector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector {
    /// Compile the built-in detectors.
    pub fn new() -> Self {
        Self {
            rrn: Regex::new(r"[0-9]{6}[- ]?[0-9]{7}").expect("valid regex"),
            card: Regex::new(r"[0-9]+(?:[ -][0-9]+)*").expect("valid regex"),
            // 010-1234-5678, 01012345678, +82-10-1234-5678, +82 010 1234 5678
            phone: Regex::new(r"(?:\+82[- ]?0?|0)1[016789][- .]?[0-9]{3,4}[- .]?[0-9]{4}")
                .expect("valid regex"),
            email: Regex::new(
                r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}",
            )
            .expect("valid regex"),
        }
    }

    /// Scan `text` and return non-overlapping findings sorted by position.
    ///
    /// When two candidates overlap, the higher-priority kind wins
    /// (RRN > card > phone > e-mail).
    pub fn scan(&self, original: &str) -> Vec<Finding> {
        let norm = Normalized::new(original);
        let text: &str = &norm.text;
        let mut accepted: Vec<Finding> = Vec::new();
        for kind in PiiKind::ALL {
            if kind == PiiKind::CardNumber {
                self.scan_cards(text, &mut accepted);
                continue;
            }
            let re = match kind {
                PiiKind::Rrn => &self.rrn,
                PiiKind::CardNumber => unreachable!("handled by scan_cards"),
                PiiKind::Phone => &self.phone,
                PiiKind::Email => &self.email,
            };
            for m in re.find_iter(text) {
                let (start, end) = (m.start(), m.end());
                if kind != PiiKind::Email && !digit_boundaries(text, start, end) {
                    continue;
                }
                let ok = kind != PiiKind::Rrn || rrn_structure_ok(m.as_str());
                if ok && !accepted.iter().any(|f| f.start < end && start < f.end) {
                    accepted.push(Finding { kind, start, end });
                }
            }
        }
        accepted.sort_by_key(|f| f.start);
        for f in &mut accepted {
            (f.start, f.end) = norm.original_range(f.start, f.end);
        }
        accepted
    }
}

/// Map one character to its canonical form for matching.
/// `None` = drop it (invisible), `Some(c)` = use `c`.
fn canonical(c: char) -> Option<char> {
    match c {
        // invisible: soft hyphen, zero-width space/non-joiner/joiner, word joiner, BOM
        '\u{00AD}' | '\u{200B}'..='\u{200D}' | '\u{2060}' | '\u{FEFF}' => None,
        // dashes and minus signs
        '\u{2010}'..='\u{2015}' | '\u{2212}' | '\u{FE58}' | '\u{FE63}' => Some('-'),
        // no-break, typographic and ideographic spaces
        '\u{00A0}' | '\u{2000}'..='\u{200A}' | '\u{202F}' | '\u{3000}' => Some(' '),
        // fullwidth ASCII block (digits, letters, @, ., -, +)
        '\u{FF01}'..='\u{FF5E}' => char::from_u32(c as u32 - 0xFEE0),
        _ => Some(c),
    }
}

/// Canonical form of `s` (see module docs). Used by the masker so partial
/// masking and tokenization see the same value the detector validated.
pub fn normalize(s: &str) -> String {
    s.chars().filter_map(canonical).collect()
}

/// Normalized text plus a byte-offset map back to the original.
/// Input with nothing to normalize (the common case, Korean text included)
/// is borrowed as is, with no map.
struct Normalized<'a> {
    text: std::borrow::Cow<'a, str>,
    /// For each byte of `text`: (start, end) byte offsets of the original char.
    map: Option<Vec<(usize, usize)>>,
}

impl<'a> Normalized<'a> {
    fn new(original: &'a str) -> Self {
        if original.is_ascii() || original.chars().all(|c| canonical(c) == Some(c)) {
            return Self {
                text: std::borrow::Cow::Borrowed(original),
                map: None,
            };
        }
        let mut text = String::with_capacity(original.len());
        let mut map = Vec::with_capacity(original.len());
        for (i, c) in original.char_indices() {
            if let Some(n) = canonical(c) {
                let end = i + c.len_utf8();
                for _ in 0..n.len_utf8() {
                    map.push((i, end));
                }
                text.push(n);
            }
        }
        Self {
            text: std::borrow::Cow::Owned(text),
            map: Some(map),
        }
    }

    /// Original byte range covering normalized range `[start, end)`.
    fn original_range(&self, start: usize, end: usize) -> (usize, usize) {
        match &self.map {
            Some(m) => (m[start].0, m[end - 1].1),
            None => (start, end),
        }
    }
}

impl Detector {
    /// Card numbers are found by splitting a chain of digit groups
    /// (`1234 5678-9012 …`) and trying contiguous group ranges with 13–19
    /// digits. Working on whole groups avoids two problems of a plain greedy
    /// regex: swallowing an adjacent number (`900101-1234567 4111…`) and
    /// reporting a window inside a longer reference number.
    fn scan_cards(&self, text: &str, accepted: &mut Vec<Finding>) {
        for chain in self.card.find_iter(text) {
            let base = chain.start();
            let mut groups: Vec<(usize, usize)> = Vec::new();
            let mut cur: Option<usize> = None;
            for (i, b) in chain.as_str().bytes().enumerate() {
                match (b.is_ascii_digit(), cur) {
                    (true, None) => cur = Some(i),
                    (false, Some(st)) => {
                        groups.push((base + st, base + i));
                        cur = None;
                    }
                    _ => {}
                }
            }
            if let Some(st) = cur {
                groups.push((base + st, chain.end()));
            }
            let mut i = 0;
            while i < groups.len() {
                i = match first_card_from(text, &groups, i, accepted) {
                    Some((j, f)) => {
                        accepted.push(f);
                        j + 1
                    }
                    None => i + 1,
                };
            }
        }
    }
}

/// First valid card made of groups `i..=j` (shortest valid range wins, so a
/// following number is never glued on). Returns `(j, finding)`.
fn first_card_from(
    text: &str,
    groups: &[(usize, usize)],
    i: usize,
    accepted: &[Finding],
) -> Option<(usize, Finding)> {
    let mut ndigits = 0;
    for (j, g) in groups.iter().enumerate().skip(i) {
        ndigits += g.1 - g.0;
        if ndigits > 19 {
            return None;
        }
        let (start, end) = (groups[i].0, g.1);
        if ndigits >= 13
            && card_layout_ok(&groups[i..=j])
            && card_ok(&text[start..end])
            && !accepted.iter().any(|f| f.start < end && start < f.end)
        {
            return Some((
                j,
                Finding {
                    kind: PiiKind::CardNumber,
                    start,
                    end,
                },
            ));
        }
    }
    None
}

fn digit_boundaries(text: &str, start: usize, end: usize) -> bool {
    let before = text[..start].chars().next_back();
    let after = text[end..].chars().next();
    !before.is_some_and(|c| c.is_ascii_digit()) && !after.is_some_and(|c| c.is_ascii_digit())
}

fn digits(s: &str) -> Vec<u8> {
    s.bytes()
        .filter(u8::is_ascii_digit)
        .map(|b| b - b'0')
        .collect()
}

/// Structural RRN validation: real birth date and a valid 7th (sex/century) digit.
pub fn rrn_structure_ok(s: &str) -> bool {
    let d = digits(s);
    if d.len() != 13 {
        return false;
    }
    let yy = (d[0] * 10 + d[1]) as u32;
    let mm = (d[2] * 10 + d[3]) as u32;
    let dd = (d[4] * 10 + d[5]) as u32;
    let century = match d[6] {
        9 | 0 => 1800,
        1 | 2 | 5 | 6 => 1900,
        3 | 4 | 7 | 8 => 2000,
        _ => return false,
    };
    if d[6] == 9 || d[6] == 0 {
        return false; // born before 1900: not a realistic live identifier
    }
    let year = century + yy;
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match mm {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=max_day).contains(&dd)
}

/// Legacy (pre-2020-10) 주민등록번호 mod-11 checksum. Informational only.
pub fn rrn_legacy_checksum_ok(s: &str) -> bool {
    let d = digits(s);
    if d.len() != 13 {
        return false;
    }
    const W: [u32; 12] = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5];
    let sum: u32 = d[..12].iter().zip(W).map(|(&x, w)| x as u32 * w).sum();
    (11 - sum % 11) % 10 == d[12] as u32
}

/// Luhn (mod-10) checksum.
pub fn luhn_ok(d: &[u8]) -> bool {
    let sum: u32 = d
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &x)| {
            let x = x as u32;
            if i % 2 == 1 {
                let y = x * 2;
                if y > 9 {
                    y - 9
                } else {
                    y
                }
            } else {
                x
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

/// Separated card numbers are printed in a small set of layouts
/// (4-4-4-4, 4-4-4-4-3, Amex 4-6-5, Diners 4-6-4). Other groupings such as
/// `YYMMDD-NNNNNNN` (RRN shape) or `NNN-NNN-NNNNNN` (bank account) are
/// rejected even if the digits happen to pass Luhn.
fn card_layout_ok(groups: &[(usize, usize)]) -> bool {
    let sizes: Vec<usize> = groups.iter().map(|g| g.1 - g.0).collect();
    matches!(
        sizes.as_slice(),
        [_] | [4, 4, 4, 4]
            | [4, 4, 4, 4, 3]
            | [4, 6, 5]
            | [4, 6, 4]
            | [4, 4, 4, 1]
            | [4, 4, 4, 2]
            | [4, 4, 4, 3]
    )
}

/// Issuer-prefix (IIN) and length table, ISO/IEC 7812 as used by the major
/// networks plus Korean domestic-only cards (prefix 9).
fn iin_ok(d: &[u8]) -> bool {
    let n = d.len();
    let p = |k: usize| d.iter().take(k).fold(0u32, |a, &x| a * 10 + x as u32);
    match d[0] {
        4 => matches!(n, 13 | 16 | 19),                // Visa
        5 => (51..=55).contains(&p(2)) && n == 16,     // Mastercard
        2 => (2221..=2720).contains(&p(4)) && n == 16, // Mastercard 2-series
        3 => match p(2) {
            34 | 37 => n == 15,                                            // Amex
            35 => (3528..=3589).contains(&p(4)) && (16..=19).contains(&n), // JCB
            30 | 36 | 38 | 39 => (14..=19).contains(&n),                   // Diners
            _ => false,
        },
        6 => {
            (p(4) == 6011 || p(2) == 65 || (644..=649).contains(&p(3))) && (16..=19).contains(&n) // Discover
                || p(2) == 62 && (16..=19).contains(&n) // UnionPay
        }
        9 => n == 16, // KR domestic
        _ => false,
    }
}

fn card_ok(s: &str) -> bool {
    let d = digits(s);
    (13..=19).contains(&d.len()) && iin_ok(&d) && luhn_ok(&d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(text: &str) -> Vec<PiiKind> {
        Detector::new()
            .scan(text)
            .into_iter()
            .map(|f| f.kind)
            .collect()
    }

    #[test]
    fn detects_rrn_with_and_without_dash() {
        assert_eq!(kinds("주민번호 900101-1234567 입니다"), vec![PiiKind::Rrn]);
        assert_eq!(kinds("rrn=0402293123456"), vec![PiiKind::Rrn]); // 2004-02-29 leap day
    }

    #[test]
    fn rejects_invalid_rrn_dates() {
        assert!(kinds("901301-1234567").is_empty()); // month 13
        assert!(kinds("050229-3234567").is_empty()); // 2005 not leap
        assert!(kinds("900101-0234567").is_empty()); // invalid sex digit
    }

    #[test]
    fn detects_valid_card_rejects_bad_luhn() {
        assert_eq!(
            kinds("card 4111 1111 1111 1111 ok"),
            vec![PiiKind::CardNumber]
        );
        assert_eq!(kinds("5555-5555-5555-4444"), vec![PiiKind::CardNumber]);
        assert!(kinds("4111 1111 1111 1112").is_empty());
    }

    #[test]
    fn digit_boundary_prevents_partial_matches() {
        // 20 digits: no 13-19 digit window may be reported.
        assert!(kinds("ref 41111111111111110000").is_empty());
        assert!(kinds("ref 90010112345670").is_empty());
    }

    #[test]
    fn non_card_layouts_and_prefixes_are_rejected() {
        // RRN-shaped and account-shaped groupings, even with a valid Luhn digit
        assert!(kinds("500125-0935866")
            .iter()
            .all(|k| *k != PiiKind::CardNumber));
        assert!(!kinds("계좌 4111-111-11111111").contains(&PiiKind::CardNumber));
        // Luhn-valid but no such issuer (prefix 1)
        assert!(kinds("1111111111111117").is_empty());
        // Amex grouping and Mastercard 2-series
        assert_eq!(kinds("3782 822463 10005"), vec![PiiKind::CardNumber]);
        assert_eq!(kinds("2221000000000009"), vec![PiiKind::CardNumber]);
    }

    #[test]
    fn unicode_evasions_are_detected_on_original_spans() {
        let d = Detector::new();
        // en dash, fullwidth digits + fullwidth hyphen, zero-width space inside
        for text in [
            "주민번호 900101\u{2013}1234567 입니다",
            "주민번호 ９００１０１－１２３４５６７ 입니다",
            "주민번호 9001\u{200B}01-1234567 입니다",
        ] {
            let f = d.scan(text);
            assert_eq!(f.len(), 1, "{text:?}");
            assert_eq!(f[0].kind, PiiKind::Rrn);
            let hit = &text[f[0].start..f[0].end];
            assert!(hit.starts_with('9') || hit.starts_with('９'), "{hit:?}");
            assert!(text[f[0].end..].starts_with(" 입니다"));
        }
        assert_eq!(
            kinds("카드 4111\u{00A0}1111\u{00A0}1111\u{00A0}1111"),
            vec![PiiKind::CardNumber]
        );
        assert_eq!(
            kinds("ｈｏｎｇ＠ｂａｎｋ．ｃｏ．ｋｒ"),
            vec![PiiKind::Email]
        );
    }

    #[test]
    fn international_phone_format() {
        for p in [
            "+82-10-1234-5678",
            "+82 10 1234 5678",
            "+821012345678",
            "+82 010-1234-5678",
        ] {
            assert_eq!(kinds(p), vec![PiiKind::Phone], "{p}");
        }
    }

    #[test]
    fn adjacent_numbers_are_not_swallowed() {
        let k = kinds("900101-1234567 4111 1111 1111 1111 5555555555554444");
        assert_eq!(
            k,
            vec![PiiKind::Rrn, PiiKind::CardNumber, PiiKind::CardNumber]
        );
    }

    #[test]
    fn detects_phone_and_email() {
        let k = kinds("연락처 010-1234-5678, mail hong.gildong@example.co.kr");
        assert_eq!(k, vec![PiiKind::Phone, PiiKind::Email]);
    }

    #[test]
    fn findings_are_sorted_and_non_overlapping() {
        let text = "a@b.io 900101-1234567 4111111111111111 01098765432";
        let f = Detector::new().scan(text);
        assert_eq!(f.len(), 4);
        assert!(f.windows(2).all(|w| w[0].end <= w[1].start));
    }

    #[test]
    fn legacy_checksum() {
        // 800101-100000?: weighted sum = 8*2 + 1*5 + 1*7 + 1*8 = 36 -> (11 - 36 % 11) % 10 = 8
        assert!(rrn_legacy_checksum_ok("800101-1000008"));
        assert!(!rrn_legacy_checksum_ok("800101-1000004"));
    }

    #[test]
    fn luhn_vectors() {
        assert!(luhn_ok(&digits("79927398713")));
        assert!(!luhn_ok(&digits("79927398710")));
    }
}

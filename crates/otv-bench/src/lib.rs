//! Labeled synthetic corpus + evaluator for the `otv-core` detectors.
//!
//! The corpus is generated from a fixed seed, so results are reproducible
//! and can be used as a CI regression gate. Every sample is one Korean
//! business sentence containing either a real-shaped identifier (positive,
//! with its exact byte span recorded) or a **hard negative**: a number that
//! looks like an identifier but must not be reported (invalid dates,
//! Luhn failures, business numbers, account numbers, order ids, timestamps,
//! amounts …).
//!
//! All values are synthetic. No real person's data is used.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use otv_core::{Detector, PiiKind};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde::Serialize;

/// A labeled span.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Label {
    /// Kind of identifier.
    pub kind: PiiKind,
    /// Byte start.
    pub start: usize,
    /// Byte end.
    pub end: usize,
}

/// One corpus sample.
#[derive(Debug, Clone)]
pub struct Sample {
    /// The text.
    pub text: String,
    /// Ground-truth identifiers in the text.
    pub labels: Vec<Label>,
    /// Name of the generator that produced it (for error analysis).
    pub source: &'static str,
}

const PREFIXES: [&str; 8] = [
    "고객 정보: ",
    "상담 메모 - ",
    "다음 고객의 연체 내역을 요약해줘. ",
    "본인확인 결과 ",
    "민원 접수: ",
    "Customer record ",
    "",
    "참고) ",
];
const SUFFIXES: [&str; 6] = [
    " 입니다.",
    " 확인 부탁드립니다",
    ", 이상.",
    "",
    " (재확인 필요)",
    "\n",
];

fn digits(rng: &mut StdRng, n: usize) -> String {
    (0..n)
        .map(|_| char::from(b'0' + rng.gen_range(0..10u8)))
        .collect()
}

fn luhn_check_digit(body: &str) -> u8 {
    // check digit making body+d pass Luhn
    let sum: u32 = body
        .bytes()
        .rev()
        .enumerate()
        .map(|(i, b)| {
            let x = (b - b'0') as u32;
            if i % 2 == 0 {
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
    ((10 - sum % 10) % 10) as u8
}

fn group(s: &str, sizes: &[usize], sep: &str) -> String {
    let mut out = Vec::new();
    let mut i = 0;
    for &n in sizes {
        out.push(&s[i..i + n]);
        i += n;
    }
    out.join(sep)
}

// ---------- positives ----------

fn gen_rrn(rng: &mut StdRng) -> String {
    let year = rng.gen_range(1930..=2024);
    let month = rng.gen_range(1..=12u32);
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let maxd = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    let day = rng.gen_range(1..=maxd);
    let foreign = rng.gen_bool(0.1);
    let male = rng.gen_bool(0.5);
    let sex = match (year >= 2000, foreign, male) {
        (false, false, true) => 1,
        (false, false, false) => 2,
        (true, false, true) => 3,
        (true, false, false) => 4,
        (false, true, true) => 5,
        (false, true, false) => 6,
        (true, true, true) => 7,
        (true, true, false) => 8,
    };
    let body = format!(
        "{:02}{:02}{:02}{}{}",
        year % 100,
        month,
        day,
        sex,
        digits(rng, 6)
    );
    match rng.gen_range(0..10) {
        0..=6 => format!("{}-{}", &body[..6], &body[6..]),
        7 | 8 => body,
        _ => format!("{} {}", &body[..6], &body[6..]),
    }
}

fn gen_card(rng: &mut StdRng) -> String {
    // (prefix, total length)
    let (prefix, len): (String, usize) = match rng.gen_range(0..7) {
        6 => (format!("{}", rng.gen_range(2221..=2720)), 16), // MC 2-series
        0 => ("4".into(), 16),
        1 => (format!("5{}", rng.gen_range(1..=5)), 16),
        2 => (format!("3{}", if rng.gen_bool(0.5) { 4 } else { 7 }), 15),
        3 => ("62".into(), 16),
        4 => ("9410".into(), 16), // KR domestic-only style
        _ => (format!("{}", rng.gen_range(3528..=3589)), 16), // JCB
    };
    let body = format!("{prefix}{}", digits(rng, len - prefix.len() - 1));
    let pan = format!("{body}{}", luhn_check_digit(&body));
    let sizes: &[usize] = if len == 15 { &[4, 6, 5] } else { &[4, 4, 4, 4] };
    match rng.gen_range(0..3) {
        0 => pan,
        1 => group(&pan, sizes, "-"),
        _ => group(&pan, sizes, " "),
    }
}

fn gen_phone(rng: &mut StdRng) -> String {
    let p = [
        "010", "010", "010", "010", "011", "016", "017", "019", "02", "031", "051", "070",
    ][rng.gen_range(0..12)];
    let mobile = p.starts_with("01");
    let mid_len = if p == "010" || p == "070" {
        4
    } else {
        rng.gen_range(3..=4)
    };
    let mid = digits(rng, mid_len);
    let last = digits(rng, 4);
    match rng.gen_range(0..4) {
        0 | 1 => format!("{p}-{mid}-{last}"),
        // only mobile numbers are detected without separators
        2 if mobile => format!("{p}{mid}{last}"),
        2 => format!("({p}) {mid}-{last}"),
        _ => format!("{p}.{mid}.{last}"),
    }
}

fn gen_email(rng: &mut StdRng) -> String {
    let users = [
        "hong.gd",
        "kim_minsu",
        "lee+bank",
        "park2024",
        "c.s.choi",
        "jy-jung",
    ];
    let doms = [
        "example.com",
        "bank.co.kr",
        "mail.example.kr",
        "corp.example",
        "naver.example.com",
    ];
    format!(
        "{}{}@{}",
        users[rng.gen_range(0..users.len())],
        rng.gen_range(1..99),
        doms[rng.gen_range(0..doms.len())]
    )
}

/// `M12345678` or `M123A4567`; M and S are the ordinary passport types.
fn gen_passport(rng: &mut StdRng) -> String {
    let t = if rng.gen_bool(0.9) { 'M' } else { 'S' };
    if rng.gen_bool(0.5) {
        return format!("{t}{}", digits(rng, 8));
    }
    let letter = char::from(b'A' + rng.gen_range(0..26u8));
    format!("{t}{}{letter}{}", digits(rng, 3), digits(rng, 4))
}

fn gen_driver_license(rng: &mut StdRng) -> String {
    let region = rng.gen_range(11..=28);
    format!(
        "{region}-{}-{}-{}",
        digits(rng, 2),
        digits(rng, 6),
        digits(rng, 2)
    )
}

/// 3-2-5 digits with a valid check digit.
fn gen_business_number(rng: &mut StdRng) -> String {
    let body = format!("{}{}", rng.gen_range(101..=999), digits(rng, 6));
    let check = (0..10)
        .find(|d| otv_core::detect::business_number_checksum_ok(&format!("{body}{d}")))
        .expect("one check digit fits");
    group(&format!("{body}{check}"), &[3, 2, 5], "-")
}

// ---------- evasions: same identifiers, written to slip past naive regexes ----------

fn fullwidth(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '!'..='~' => char::from_u32(c as u32 + 0xFEE0).unwrap_or(c),
            _ => c,
        })
        .collect()
}

/// Returns (kind, text). Every variant is something an LLM reads exactly like
/// the plain form: Unicode dashes, fullwidth forms, zero-width characters,
/// no-break spaces, or the international phone prefix.
fn gen_evasion(rng: &mut StdRng) -> (PiiKind, String) {
    match rng.gen_range(0..7) {
        0 => (PiiKind::Rrn, gen_rrn_dashed(rng).replace('-', "\u{2013}")), // en dash
        1 => (PiiKind::Rrn, fullwidth(&gen_rrn_dashed(rng))),
        2 => {
            let r = gen_rrn_dashed(rng);
            (PiiKind::Rrn, format!("{}\u{200B}{}", &r[..3], &r[3..])) // zero-width space
        }
        3 => {
            let c = gen_card(rng).replace([' ', '-'], "");
            let g: Vec<&str> = (0..c.len())
                .step_by(4)
                .map(|i| &c[i..(i + 4).min(c.len())])
                .collect();
            (PiiKind::CardNumber, g.join("\u{00A0}")) // no-break spaces
        }
        4 => {
            let p = format!("010-{}-{}", digits(rng, 4), digits(rng, 4));
            (PiiKind::Phone, format!("+82-{}", &p[1..])) // +82-10-xxxx-xxxx
        }
        5 => (
            PiiKind::Phone,
            fullwidth(&format!("010-{}-{}", digits(rng, 4), digits(rng, 4))),
        ),
        _ => (PiiKind::Email, fullwidth(&gen_email(rng))),
    }
}

fn gen_rrn_dashed(rng: &mut StdRng) -> String {
    loop {
        let r = gen_rrn(rng);
        if r.contains('-') {
            return r;
        }
    }
}

// ---------- hard negatives ----------

fn neg_bad_date_rrn(rng: &mut StdRng) -> String {
    // month 13-19 or day 32-39 or sex digit 0/9
    let (m, d, s) = match rng.gen_range(0..3) {
        0 => (
            rng.gen_range(13..=19),
            rng.gen_range(1..=28),
            rng.gen_range(1..=4),
        ),
        1 => (
            rng.gen_range(1..=12),
            rng.gen_range(32..=39),
            rng.gen_range(1..=4),
        ),
        _ => (
            rng.gen_range(1..=12),
            rng.gen_range(1..=28),
            if rng.gen_bool(0.5) { 0 } else { 9 },
        ),
    };
    format!(
        "{:02}{:02}{:02}-{}{}",
        rng.gen_range(0..100),
        m,
        d,
        s,
        digits(rng, 6)
    )
}

fn neg_luhn_fail_card(rng: &mut StdRng) -> String {
    let body = format!("4{}", digits(rng, 14));
    let bad = (luhn_check_digit(&body) + rng.gen_range(1..10)) % 10;
    group(&format!("{body}{bad}"), &[4, 4, 4, 4], "-")
}

/// Business numbers (대표번호 1588-xxxx) identify a company, not a person.
/// Landlines used to be listed here; they are personal data when they are
/// someone's home number and are now positives (see `gen_phone`).
fn neg_business_number(rng: &mut StdRng) -> String {
    let p = ["1588", "1577", "1544", "1600", "1644", "1899"][rng.gen_range(0..6)];
    format!("{p}-{}", digits(rng, 4))
}

fn neg_account(rng: &mut StdRng) -> String {
    // Typical KR bank account layouts (10-14 digits)
    match rng.gen_range(0..3) {
        0 => format!("110-{}-{}", digits(rng, 3), digits(rng, 6)),
        1 => format!("{}-{}-{}", digits(rng, 3), digits(rng, 2), digits(rng, 6)),
        _ => format!("{}-{}-{}", digits(rng, 4), digits(rng, 3), digits(rng, 6)),
    }
}

fn neg_order_id(rng: &mut StdRng) -> String {
    // long reference numbers: 20-24 digits, no separators
    let n = rng.gen_range(20..=24);
    digits(rng, n)
}

fn neg_ref_13_19(rng: &mut StdRng) -> String {
    // A random 13-19 digit reference number. Some of these will be
    // indistinguishable from a card by structure alone (prefix + Luhn):
    // this generator measures that irreducible false-positive rate.
    let n = rng.gen_range(13..=19);
    format!("{}{}", rng.gen_range(1..10), digits(rng, n - 1))
}

fn neg_misc(rng: &mut StdRng) -> String {
    match rng.gen_range(0..5) {
        0 => format!(
            "2026-{:02}-{:02}",
            rng.gen_range(1..=12),
            rng.gen_range(1..=28)
        ),
        1 => format!("{}{}", "2026121", digits(rng, 7)), // timestamp 14 digits
        2 => format!(
            "{},{:03},{:03}원",
            rng.gen_range(1..999),
            rng.gen_range(0..1000),
            rng.gen_range(0..1000)
        ),
        3 => format!(
            "v{}.{}.{}",
            rng.gen_range(0..9),
            rng.gen_range(0..20),
            rng.gen_range(0..99)
        ),
        _ => "user@localhost".to_string(), // no TLD: not an address we need to mask
    }
}

type Gen = fn(&mut StdRng) -> String;

const POSITIVES: [(&str, PiiKind, Gen); 4] = [
    ("rrn", PiiKind::Rrn, gen_rrn),
    ("card", PiiKind::CardNumber, gen_card),
    ("phone", PiiKind::Phone, gen_phone),
    ("email", PiiKind::Email, gen_email),
];

/// Added after the corpus was first published; generated last, so the samples
/// of the older classes stay the same for a given seed.
const LATER_POSITIVES: [(&str, PiiKind, Gen); 3] = [
    ("passport", PiiKind::Passport, gen_passport),
    ("driver_license", PiiKind::DriverLicense, gen_driver_license),
    (
        "business_number",
        PiiKind::BusinessNumber,
        gen_business_number,
    ),
];

const NEGATIVES: [(&str, Gen); 7] = [
    ("neg_bad_date_rrn", neg_bad_date_rrn),
    ("neg_luhn_fail_card", neg_luhn_fail_card),
    ("neg_business_number", neg_business_number),
    ("neg_account", neg_account),
    ("neg_order_id", neg_order_id),
    ("neg_ref_13_19", neg_ref_13_19),
    ("neg_misc", neg_misc),
];

fn wrap(rng: &mut StdRng, value: &str) -> (String, usize) {
    let pre = PREFIXES[rng.gen_range(0..PREFIXES.len())];
    let suf = SUFFIXES[rng.gen_range(0..SUFFIXES.len())];
    (format!("{pre}{value}{suf}"), pre.len())
}

fn push_positives(
    out: &mut Vec<Sample>,
    rng: &mut StdRng,
    classes: &[(&'static str, PiiKind, Gen)],
    per_class: usize,
) {
    for &(name, kind, g) in classes {
        for _ in 0..per_class {
            let v = g(rng);
            let (text, at) = wrap(rng, &v);
            out.push(Sample {
                text,
                labels: vec![Label {
                    kind,
                    start: at,
                    end: at + v.len(),
                }],
                source: name,
            });
        }
    }
}

/// Generate `per_class` samples for each positive and each negative class.
/// Additionally `per_class` "mixed" samples contain one of every positive kind.
pub fn corpus(seed: u64, per_class: usize) -> Vec<Sample> {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut out = Vec::new();
    push_positives(&mut out, &mut rng, &POSITIVES, per_class);
    for &(name, g) in &NEGATIVES {
        for _ in 0..per_class {
            let v = g(&mut rng);
            let (text, _) = wrap(&mut rng, &v);
            out.push(Sample {
                text,
                labels: vec![],
                source: name,
            });
        }
    }
    for _ in 0..per_class {
        // Account numbers only count next to a banking keyword.
        const LEADS: [&str; 6] = [
            "환불 계좌: ",
            "신한은행 ",
            "입금 계좌는 ",
            "이체할 곳 ",
            "refund to account ",
            "가상계좌 ",
        ];
        let lead = LEADS[rng.gen_range(0..LEADS.len())];
        let v = neg_account(&mut rng);
        let (text, at) = wrap(&mut rng, &format!("{lead}{v}"));
        let at = at + lead.len();
        out.push(Sample {
            text,
            labels: vec![Label {
                kind: PiiKind::AccountNumber,
                start: at,
                end: at + v.len(),
            }],
            source: "account",
        });
    }
    for _ in 0..per_class {
        let (kind, v) = gen_evasion(&mut rng);
        let (text, at) = wrap(&mut rng, &v);
        out.push(Sample {
            text,
            labels: vec![Label {
                kind,
                start: at,
                end: at + v.len(),
            }],
            source: "evasion",
        });
    }
    for _ in 0..per_class {
        // "이름 RRN / 카드 CARD / 연락처 PHONE / EMAIL" in one line, with an
        // account number and amount mixed in as distractors.
        let mut text = String::from("고객 홍길동 ");
        let start = "고객 ".len();
        let mut labels = vec![Label {
            kind: PiiKind::Name,
            start,
            end: start + "홍길동".len(),
        }];
        let parts: [(&str, Option<PiiKind>, Gen); 6] = [
            ("주민번호 ", Some(PiiKind::Rrn), gen_rrn),
            (" 카드 ", Some(PiiKind::CardNumber), gen_card),
            (" 계좌 ", Some(PiiKind::AccountNumber), neg_account),
            (" 연락처 ", Some(PiiKind::Phone), gen_phone),
            (" 메일 ", Some(PiiKind::Email), gen_email),
            (" 금액 ", None, neg_misc),
        ];
        for (lead, kind, g) in parts {
            text.push_str(lead);
            let v = g(&mut rng);
            if let Some(kind) = kind {
                labels.push(Label {
                    kind,
                    start: text.len(),
                    end: text.len() + v.len(),
                });
            }
            text.push_str(&v);
        }
        out.push(Sample {
            text,
            labels,
            source: "mixed",
        });
    }
    push_positives(&mut out, &mut rng, &LATER_POSITIVES, per_class);
    out
}

/// Per-kind confusion counts.
#[derive(Debug, Default, Clone, Copy, Serialize)]
pub struct Counts {
    /// True positives (exact kind + span).
    pub tp: usize,
    /// False positives.
    pub fp: usize,
    /// False negatives.
    pub fn_: usize,
}

impl Counts {
    /// tp / (tp + fp)
    pub fn precision(&self) -> f64 {
        ratio(self.tp, self.tp + self.fp)
    }
    /// tp / (tp + fn)
    pub fn recall(&self) -> f64 {
        ratio(self.tp, self.tp + self.fn_)
    }
    /// Harmonic mean of precision and recall.
    pub fn f1(&self) -> f64 {
        let (p, r) = (self.precision(), self.recall());
        if p + r == 0.0 {
            0.0
        } else {
            2.0 * p * r / (p + r)
        }
    }
}

fn ratio(a: usize, b: usize) -> f64 {
    if b == 0 {
        1.0
    } else {
        a as f64 / b as f64
    }
}

/// An error kept for analysis.
#[derive(Debug, Clone, Serialize)]
pub struct Miss {
    /// `fp` or `fn`.
    pub what: &'static str,
    /// Kind involved.
    pub kind: PiiKind,
    /// Generator.
    pub source: &'static str,
    /// Offending substring.
    pub snippet: String,
}

/// Benchmark result.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// Samples evaluated.
    pub samples: usize,
    /// Total bytes scanned.
    pub bytes: usize,
    /// Per kind.
    pub per_kind: BTreeMap<PiiKind, Counts>,
    /// Micro-averaged totals.
    pub total: Counts,
    /// Recall per generator that has labels (e.g. `evasion`).
    pub recall_by_source: BTreeMap<&'static str, Counts>,
    /// FP count per generator (where false positives come from).
    pub fp_by_source: BTreeMap<&'static str, usize>,
    /// Up to 3 example errors per (error type, kind, source).
    pub examples: Vec<Miss>,
    /// Wall time of the scan loop.
    #[serde(skip)]
    pub elapsed: Duration,
}

impl Report {
    /// Throughput in MiB/s.
    pub fn mib_per_s(&self) -> f64 {
        self.bytes as f64 / (1024.0 * 1024.0) / self.elapsed.as_secs_f64().max(1e-9)
    }
}

/// Run the detector over the corpus.
pub fn evaluate(detector: &Detector, corpus: &[Sample]) -> Report {
    let mut per_kind: BTreeMap<PiiKind, Counts> = PiiKind::ALL
        .iter()
        .map(|k| (*k, Counts::default()))
        .collect();
    let mut fp_by_source = BTreeMap::new();
    let mut recall_by_source: BTreeMap<&'static str, Counts> = BTreeMap::new();
    let mut examples = Vec::new();
    let mut bytes = 0;

    let t0 = Instant::now();
    let found: Vec<_> = corpus.iter().map(|s| detector.scan(&s.text)).collect();
    let elapsed = t0.elapsed();

    for (s, f) in corpus.iter().zip(found) {
        bytes += s.text.len();
        for l in &s.labels {
            let hit = f
                .iter()
                .any(|x| x.kind == l.kind && x.start == l.start && x.end == l.end);
            let c = per_kind.get_mut(&l.kind).expect("all kinds present");
            let rs = recall_by_source.entry(s.source).or_default();
            if hit {
                c.tp += 1;
                rs.tp += 1;
            } else {
                c.fn_ += 1;
                rs.fn_ += 1;
                if keep(&examples, "fn", l.kind, s.source) {
                    examples.push(Miss {
                        what: "fn",
                        kind: l.kind,
                        source: s.source,
                        snippet: s.text[l.start..l.end].into(),
                    });
                }
            }
        }
        for x in &f {
            if !s
                .labels
                .iter()
                .any(|l| x.kind == l.kind && x.start == l.start && x.end == l.end)
            {
                per_kind.get_mut(&x.kind).expect("all kinds present").fp += 1;
                *fp_by_source.entry(s.source).or_insert(0) += 1;
                if keep(&examples, "fp", x.kind, s.source) {
                    examples.push(Miss {
                        what: "fp",
                        kind: x.kind,
                        source: s.source,
                        snippet: s.text[x.start..x.end].into(),
                    });
                }
            }
        }
    }
    let total = per_kind.values().fold(Counts::default(), |a, c| Counts {
        tp: a.tp + c.tp,
        fp: a.fp + c.fp,
        fn_: a.fn_ + c.fn_,
    });
    Report {
        samples: corpus.len(),
        bytes,
        per_kind,
        total,
        recall_by_source,
        fp_by_source,
        examples,
        elapsed,
    }
}

fn keep(ex: &[Miss], what: &str, kind: PiiKind, source: &str) -> bool {
    ex.iter()
        .filter(|m| m.what == what && m.kind == kind && m.source == source)
        .count()
        < 3
}

/// Render a Markdown table.
pub fn markdown(r: &Report) -> String {
    let mut s = String::from(
        "| kind | TP | FP | FN | precision | recall | F1 |\n|---|---:|---:|---:|---:|---:|---:|\n",
    );
    let row = |name: &str, c: &Counts| {
        format!(
            "| {name} | {} | {} | {} | {:.4} | {:.4} | {:.4} |\n",
            c.tp,
            c.fp,
            c.fn_,
            c.precision(),
            c.recall(),
            c.f1()
        )
    };
    for (k, c) in &r.per_kind {
        s.push_str(&row(&format!("{k:?}"), c));
    }
    s.push_str(&row("**micro avg**", &r.total));
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corpus_is_deterministic_and_labels_are_valid() {
        let a = corpus(7, 50);
        let b = corpus(7, 50);
        assert_eq!(a.len(), b.len());
        assert!(a.iter().zip(&b).all(|(x, y)| x.text == y.text));
        for s in &a {
            for l in &s.labels {
                assert!(s.text.is_char_boundary(l.start) && s.text.is_char_boundary(l.end));
            }
        }
    }

    #[test]
    fn generated_cards_pass_luhn() {
        let mut rng = StdRng::seed_from_u64(1);
        for _ in 0..500 {
            let d: Vec<u8> = gen_card(&mut rng)
                .bytes()
                .filter(u8::is_ascii_digit)
                .map(|b| b - b'0')
                .collect();
            assert!(otv_core::detect::luhn_ok(&d));
        }
    }
}

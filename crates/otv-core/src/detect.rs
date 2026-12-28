//! PII detectors tuned for Korean financial data.
//!
//! Every regex hit is *validated* before it is reported:
//!
//! | kind          | validation                                                         |
//! |---------------|--------------------------------------------------------------------|
//! | `Rrn`         | YYMMDD must be a real calendar date, 7th digit must be 1–8          |
//! | `Passport`    | type letter + 8 digits, or 3 digits + letter + 4 digits; rare types need a label |
//! | `DriverLicense` | 2-2-6-2 layout with a region code; undashed only next to 면허    |
//! | `BusinessNumber` | 3-2-5 layout with a valid check digit, or a label (사업자)      |
//! | `CardNumber`  | card-like grouping, issuer prefix + length table, Luhn checksum    |
//! | `Phone`       | mobile 01x, landline area codes, 070, 050x; undashed landlines must stand alone |
//! | `Address`     | 시군구 + 도로명/동 + 번호 required                                  |
//! | `Secret`      | known token prefix, PEM or JWT frame, or a label (`password=`); see `secrets` module |
//! | `Name`        | context only (label, honorific/title, age); see `names` module     |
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
//! Hangul split into jamo is joined, and JSON string escapes (`\ud64d`) are
//! read, because tool call arguments and JSONL carry JSON as text.
//!
//! The Rust `regex` crate has no look-around, so digit boundaries are
//! enforced manually: a match that touches another digit is rejected, which
//! prevents e.g. a 13-digit window inside a 20-digit reference number from
//! being reported.

use crate::table;
use regex::Regex;
use serde::{Deserialize, Serialize};

/// Kind of personal / financial identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PiiKind {
    /// 주민등록번호 / 외국인등록번호 (resident / alien registration number).
    Rrn,
    /// 여권번호 (Korean passport number), old `M12345678` or new `M123A4567`.
    Passport,
    /// 운전면허번호 (driver's licence number), `11-20-123456-01`.
    DriverLicense,
    /// Payment card primary account number (PAN).
    CardNumber,
    /// Korean phone number: mobile, landline, internet (070) or 050x.
    Phone,
    /// E-mail address.
    Email,
    /// 사업자등록번호 (business registration number), `120-81-57465`. For a
    /// sole proprietor it points at one person.
    BusinessNumber,
    /// Bank account number. Formats differ per bank and overlap with many
    /// other numbers, so it is only reported next to a context keyword
    /// (계좌, 입금, 이체, a bank name, "account", ...).
    AccountNumber,
    /// Korean road-name or lot-number street address (시군구 + 도로명/동 + 번호).
    Address,
    /// Korean personal name. Names have no checksum, so only names in a
    /// recognisable context are reported: a label before (`성명:`, `예금주`),
    /// a title or honorific after (`님`, `씨`, `고객`, `과장`), or an age in
    /// parentheses (`홍길동(45)`). See [`crate::names`].
    Name,
    /// Credential: API key, access token, private key, password, PIN or
    /// one-time code. Not personal data, but it opens the door to it.
    /// See [`crate::secrets`].
    Secret,
}

impl PiiKind {
    /// Short uppercase label used in redaction markers, e.g. `[REDACTED:RRN]`.
    pub fn label(self) -> &'static str {
        match self {
            PiiKind::Rrn => "RRN",
            PiiKind::Passport => "PASSPORT",
            PiiKind::DriverLicense => "DRIVER_LICENSE",
            PiiKind::BusinessNumber => "BUSINESS_NUMBER",
            PiiKind::CardNumber => "CARD",
            PiiKind::Phone => "PHONE",
            PiiKind::Email => "EMAIL",
            PiiKind::AccountNumber => "ACCOUNT",
            PiiKind::Address => "ADDRESS",
            PiiKind::Name => "NAME",
            PiiKind::Secret => "SECRET",
        }
    }

    /// All kinds in detection-priority order.
    ///
    /// Secrets go first: a password in `postgres://app:pw@db.example.com` must
    /// not become part of an e-mail address. E-mail goes next: an address token such as `01012345678@x.kr` is
    /// masked whole, instead of masking the digits and leaving `@x.kr`.
    pub const ALL: [PiiKind; 11] = [
        PiiKind::Secret,
        PiiKind::Email,
        PiiKind::Passport,
        PiiKind::Rrn,
        PiiKind::DriverLicense,
        PiiKind::CardNumber,
        PiiKind::Phone,
        PiiKind::BusinessNumber,
        PiiKind::AccountNumber,
        PiiKind::Address,
        PiiKind::Name,
    ];

    /// 고유식별정보 (개인정보보호법 시행령 제19조): 주민·외국인등록번호, 여권번호,
    /// 운전면허번호. No part of these may survive masking.
    pub fn is_unique_identifier(self) -> bool {
        matches!(
            self,
            PiiKind::Rrn | PiiKind::Passport | PiiKind::DriverLicense
        )
    }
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

/// Findings so far, never overlapping, ordered by start. Every candidate is
/// checked against them, so the check must not grow with their number.
#[derive(Default)]
struct Accepted(std::collections::BTreeMap<usize, Finding>);

impl Accepted {
    fn push(&mut self, f: Finding) {
        self.0.insert(f.start, f);
    }

    fn overlaps(&self, start: usize, end: usize) -> bool {
        // the last one starting before `end` also ends last
        self.0
            .range(..end)
            .next_back()
            .is_some_and(|(_, f)| start < f.end)
    }

    fn starts_at(&self, at: usize) -> bool {
        self.0.contains_key(&at)
    }

    fn into_sorted(self) -> Vec<Finding> {
        self.0.into_values().collect()
    }
}

/// Compiled set of detectors. Cheap to share (`&Detector` is `Sync`).
#[derive(Debug, Clone)]
pub struct Detector {
    card: Regex,
    phone: Regex,
    email: Regex,
    card_context: Regex,
    account_context: Regex,
    /// is the talk about a card / an account? searched further back
    card_topic: Regex,
    card_after: Regex,
    account_topic: Regex,
    /// labels of numbers that are neither
    other_number: Regex,
    own_number: Regex,
    bank_before: Regex,
    bank_after: Regex,
    /// field names of a time in milliseconds
    time_label: Regex,
    passport_context: Regex,
    license_context: Regex,
    business_context: Regex,
    /// Region name right before an old-style licence number (`서울 12-…`).
    license_region: Regex,
    address: Regex,
    names: crate::names::NameDetector,
    secrets: crate::secrets::SecretDetector,
    /// Current calendar year: RRNs with a future birth date are rejected.
    this_year: u32,
}

/// Characters before a candidate searched for a keyword.
const CONTEXT_CHARS: usize = 24;

/// Characters before a candidate searched for the topic of a conversation.
const TOPIC_CHARS: usize = 150;

impl Default for Detector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector {
    /// Compile the built-in detectors.
    pub fn new() -> Self {
        Self {
            // separators as people type or paste them: `-`, ` - `, `.`, `/`,
            // spaces, and the tab between two spreadsheet cells
            card: Regex::new(
                r"[0-9]+(?:(?:[ \t]{0,2}[-./][ \t]{0,2}|[ \t]{1,3})[0-9]+)*",
            )
            .expect("valid regex"),
            // mobile 010-1234-5678 / 01012345678 / +82-10-1234-5678, landline
            // 02-123-4567 / (031) 123-4567 / +82-2-..., internet phone 070-,
            // personal "safe numbers" 050x-. A home phone number identifies a
            // person as much as a mobile one does (개인정보보호법 제2조).
            phone: Regex::new(
                r"(?:\+82[- ]?\(?0?|\(?0)(?:1[016789]|2|3[1-3]|4[1-4]|5[1-5]|6[1-4]|70|50[2-8])\)?(?:[ \t]{0,2}[-./][ \t]{0,2}|[ \t]{0,2})[0-9]{3,4}(?:[ \t]{0,2}[-./][ \t]{0,2}|[ \t]{0,2})[0-9]{4}",
            )
            .expect("valid regex"),
            email: Regex::new(
                r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}",
            )
            .expect("valid regex"),
            card_context: Regex::new(r"(?i)카드 ?번호|card ?(?:no|num|number)(?-u:\b)").expect("valid regex"),
            account_context: Regex::new(
                // Latin keywords must stand alone: "bank" inside "x@bank.co.kr", our own
                // "[REDACTED:ACCOUNT]" marker is not context.
                r"(?i)계좌|입금|출금|이체|송금|예금|적금|통장|환불|은행|뱅크|국민|신한|우리|하나|농협|기업|산업|수협|새마을|우체국|신협|(?:^|[^a-z0-9@.:_])(?:account|acct|bank)(?-u:\b)",
            )
            .expect("valid regex"),
            card_topic: Regex::new(r"(?i)카드|결제|할부|비씨|비자|마스터|아멕스|(?-u:\b)(?:card|visa|amex)(?-u:\b)").expect("valid regex"),
            card_after: Regex::new(r"^[^\[\]]{0,12}(?:카드|결제)").expect("valid regex"),
            account_topic: Regex::new(r"(?i)계좌|통장|입금|송금|이체|(?:^|[^a-z0-9@.:_])account(?-u:\b)")
                .expect("valid regex"),
            other_number: Regex::new(
                r"번호|금액|일시|일자|날짜|시각|전화|연락|문의|센터|팩스|대표|코드|(?i)(?:fax|tel|phone|order|ref|id|no)(?-u:\b)",
            )
            .expect("valid regex"),
            own_number: Regex::new(r"(?:계좌|카드|통장) ?번호").expect("valid regex"),
            bank_before: Regex::new(r"(?:국민|신한|우리|하나|농협|기업|산업|수협|신협|새마을(?:금고)?|우체국|카카오|카뱅|케이|토스|씨티|시티|SC|제일|부산|대구|광주|전북|경남|제주)(?:은행|뱅크|뱅킹)? ?[:(]? ?$")
                .expect("valid regex"),
            bank_after: Regex::new(
                r"^ ?[(,/]? ?(?:계좌|통장|(?:국민|신한|농협|수협|신협|새마을금고|우체국|카카오|카뱅|케이|토스|씨티|SC제일)(?:은행|뱅크|뱅킹)?|(?:우리|하나|기업|산업|부산|대구|광주|전북|경남|제주|제일|시티)(?:은행|(?:으?로|이요|이야|이에요|입니다)(?:[^가-힣]|$)))",
            )
            .expect("valid regex"),
            time_label: Regex::new(r"(?i)(?:time(?:stamp)?|date|(?-u:\b)ts|_at|expir\w*|epoch|millis)\W{0,4}$")
                .expect("valid regex"),
            passport_context: Regex::new(r"(?i)여권|passport").expect("valid regex"),
            license_context: Regex::new(r"(?i)면허|driver'?s? ?licen[sc]e|driving ?licen[sc]e|licen[sc]e (?:no|num|number)(?-u:\b)")
                .expect("valid regex"),
            business_context: Regex::new(r"(?i)사업자|(?-u:\b)(?:business|biz)(?: reg| registration)? ?(?:number|num|no)(?-u:\b)|(?-u:\b)brn(?-u:\b)")
                .expect("valid regex"),
            license_region: Regex::new(
                r"(?:서울|부산|경기|강원|충북|충남|전북|전남|경북|경남|제주|대구|인천|광주|대전|울산)[ -]?$",
            )
            .expect("valid regex"),
            address: Regex::new(&address_pattern()).expect("valid regex"),
            names: crate::names::NameDetector::new(),
            secrets: crate::secrets::SecretDetector::new(),
            this_year: current_year(),
        }
    }

    /// What the name of a JSON field says about its value, as a label that can
    /// stand before the value: `customerName` -> `customer name`. `None` if
    /// the name does not announce anything that needs context.
    pub(crate) fn field_label(&self, key: &str) -> Option<String> {
        let mut label = String::with_capacity(key.len() + 4);
        let mut lower = false;
        for c in normalize(key).chars() {
            if c.is_ascii_uppercase() && lower {
                label.push(' ');
            }
            lower = c.is_ascii_lowercase();
            label.push(match c {
                '_' | '-' | '.' => ' ',
                c => c.to_ascii_lowercase(),
            });
        }
        if label.len() > 3 && label.ends_with('s') {
            label.pop(); // names, accounts
        }
        // about an account, but not its number
        const OTHER_FIGURE: [&str; 11] = [
            "액",
            "일",
            "일자",
            "일시",
            "잔고",
            " at",
            " time",
            " date",
            "amount",
            "balance",
            "timestamp",
        ];
        let account = self.account_context.is_match(&label)
            && !OTHER_FIGURE.iter().any(|s| label.ends_with(s));
        (account
            || self.passport_context.is_match(&label)
            || self.license_context.is_match(&label)
            || self.business_context.is_match(&label)
            || self.card_context.is_match(&label)
            || self.names.is_label(&label)
            || self.secrets.is_label(&label))
        .then_some(label)
    }

    /// The whole value of a field such as `password`, if it is a secret.
    fn secret_field(&self, label: &str, value: &str) -> Option<Finding> {
        (self.secrets.is_label(label) && self.secrets.is_value(&normalize(value), true)).then_some(
            Finding {
                kind: PiiKind::Secret,
                start: 0,
                end: value.len(),
            },
        )
    }

    /// Secrets only, for a pass that runs before encoded content is decoded:
    /// keys and tokens are base64 themselves.
    pub(crate) fn scan_secrets(&self, label: Option<&str>, value: &str) -> Vec<Finding> {
        if let Some(whole) = label.and_then(|l| self.secret_field(l, value)) {
            return vec![whole];
        }
        let norm = Normalized::new(value);
        let to_finding = |(start, end)| {
            let (start, end) = norm.original_range(start, end);
            Finding {
                kind: PiiKind::Secret,
                start,
                end,
            }
        };
        self.secrets
            .find(&norm.text)
            .into_iter()
            .map(to_finding)
            .collect()
    }

    /// Like [`Detector::scan`] for the value of a field with this
    /// [`Detector::field_label`].
    pub(crate) fn scan_field(&self, label: &str, value: &str) -> Vec<Finding> {
        if let Some(secret) = self.secret_field(label, value) {
            return vec![secret];
        }
        let prefix = format!("{label}: \"");
        let mut found = self.scan(&format!("{prefix}{value}"));
        found.retain(|f| f.start >= prefix.len());
        for f in &mut found {
            f.start -= prefix.len();
            f.end -= prefix.len();
        }
        found
    }

    /// Scan `text` and return non-overlapping findings sorted by position.
    ///
    /// When two candidates overlap, the higher-priority kind wins
    /// (the order of [`PiiKind::ALL`]).
    ///
    /// In a table (cells separated by tabs, commas or `|`) the header of a
    /// column counts as context for every cell below it.
    pub fn scan(&self, text: &str) -> Vec<Finding> {
        let mut found = self.scan_running_text(text);
        // Kept apart until the end: putting each one in its place in `found`
        // takes quadratic time on a table of many rows.
        let mut in_cells = Vec::new();
        for table in table::tables(text, |cell| self.field_label(cell)) {
            // "계좌번호" next to "고객명" is a header, not a customer
            found.retain(|f| f.kind != PiiKind::Name || !table.header.contains(&f.start));
            for (label, cell) in table.cells {
                for mut f in self.scan_field(&label, &text[cell.clone()]) {
                    f.start += cell.start;
                    f.end += cell.start;
                    let at = found.partition_point(|g| g.end <= f.start);
                    if found.get(at).is_none_or(|g| g.start >= f.end) {
                        in_cells.push(f);
                    }
                }
            }
        }
        if !in_cells.is_empty() {
            found.extend(in_cells);
            found.sort_by_key(|f| f.start);
        }
        found
    }

    fn scan_running_text(&self, original: &str) -> Vec<Finding> {
        let norm = Normalized::new(original);
        let text: &str = &norm.text;
        let mut accepted = Accepted::default();
        // Cheap prefilters: every detector but e-mail and name needs a digit,
        // e-mail needs '@', names need Hangul. Most text has none of these.
        let bytes = text.as_bytes();
        let has_digit = bytes.iter().any(u8::is_ascii_digit);
        let has_at = bytes.contains(&b'@');
        // Hangul syllables U+AC00..U+D7A3 start with UTF-8 lead byte EA..ED
        let has_hangul = bytes.iter().any(|b| (0xEA..=0xED).contains(b));
        // Digit-group chains (`1234 5678-9012`), found once and shared by the
        // RRN, card and account scanners.
        let chains: Vec<Vec<(usize, usize)>> = if has_digit {
            self.card
                .find_iter(text)
                .map(|c| digit_groups(c.start(), c.as_str()))
                .collect()
        } else {
            Vec::new()
        };
        for kind in PiiKind::ALL {
            let possible = match kind {
                PiiKind::Secret => true,
                PiiKind::Email => has_at,
                PiiKind::Name => has_hangul,
                _ => has_digit,
            };
            if !possible {
                continue;
            }
            if kind == PiiKind::Rrn {
                self.scan_rrns(text, &chains, &mut accepted);
                continue;
            }
            if kind == PiiKind::Passport {
                self.scan_passports(text, &chains, &mut accepted);
                continue;
            }
            if kind == PiiKind::DriverLicense {
                scan_layouts(kind, text, &chains, &mut accepted, |g, start, _| {
                    self.license_ok(text, g, start)
                });
                continue;
            }
            if kind == PiiKind::BusinessNumber {
                scan_layouts(kind, text, &chains, &mut accepted, |g, start, end| {
                    self.business_number_ok(text, g, start, end)
                });
                continue;
            }
            if kind == PiiKind::CardNumber {
                self.scan_cards(text, &chains, &mut accepted);
                continue;
            }
            if kind == PiiKind::AccountNumber {
                self.scan_accounts(text, &chains, &mut accepted);
                continue;
            }
            if kind == PiiKind::Email {
                // between the secrets: `a@b.kr.ghp_…` is an address and a token
                let taken: Vec<(usize, usize)> =
                    accepted.0.values().map(|f| (f.start, f.end)).collect();
                let mut from = 0;
                for (start, end) in taken.into_iter().chain([(text.len(), text.len())]) {
                    for m in self.email.find_iter(&text[from..start]) {
                        accepted.push(Finding {
                            kind,
                            start: from + m.start(),
                            end: from + m.end(),
                        });
                    }
                    from = end;
                }
                continue;
            }
            if kind == PiiKind::Name || kind == PiiKind::Secret {
                let found = match kind {
                    PiiKind::Name => self.names.find(text),
                    _ => self.secrets.find(text),
                };
                for (start, end) in found {
                    if !accepted.overlaps(start, end) {
                        accepted.push(Finding { kind, start, end });
                    }
                }
                continue;
            }
            let re = match kind {
                PiiKind::Rrn => unreachable!("handled by scan_rrns"),
                PiiKind::CardNumber => unreachable!("handled by scan_cards"),
                PiiKind::Phone => &self.phone,
                PiiKind::AccountNumber => unreachable!("handled by scan_accounts"),
                PiiKind::Name | PiiKind::Secret | PiiKind::Email => unreachable!("handled above"),
                PiiKind::Passport | PiiKind::DriverLicense | PiiKind::BusinessNumber => {
                    unreachable!("handled above")
                }
                PiiKind::Address => &self.address,
            };
            // A rejected match restarts one character later (not after the
            // match), so a greedy false candidate cannot swallow the start of
            // a real identifier that overlaps it.
            let mut pos = 0;
            while let Some(m) = re.find_at(text, pos) {
                // "홍길동(010-…)": that bracket is not part of the number
                let open = kind == PiiKind::Phone
                    && m.as_str().starts_with('(')
                    && !m.as_str().contains(')');
                let (start, end) = (m.start() + usize::from(open), m.end());
                let ok = digit_boundaries(text, start, end)
                    && (kind != PiiKind::Address || address_edges_ok(text, start, end))
                    && (kind != PiiKind::Phone
                        || phone_shape_ok(text, start, end, &accepted)
                            && !chained(text, start, end))
                    && !accepted.overlaps(start, end);
                if ok {
                    accepted.push(Finding { kind, start, end });
                    pos = end;
                } else {
                    pos = start + text[start..].chars().next().map_or(1, char::len_utf8);
                }
                if pos >= text.len() {
                    break;
                }
            }
        }
        let mut accepted = accepted.into_sorted();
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
        // invisible: soft hyphen, combining grapheme joiner, zero-width and
        // direction marks, word joiner, invisible operators, variation
        // selectors, BOM, tag characters
        '\u{00AD}'
        | '\u{034F}'
        | '\u{061C}'
        | '\u{180E}'
        | '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{206F}'
        | '\u{FE00}'..='\u{FE0F}'
        | '\u{FEFF}'
        | '\u{E0000}'..='\u{E01EF}' => None,
        // dashes and minus signs
        '\u{2010}'..='\u{2015}' | '\u{2212}' | '\u{FE58}' | '\u{FE63}' => Some('-'),
        // no-break, typographic and ideographic spaces
        '\u{00A0}' | '\u{2000}'..='\u{200A}' | '\u{202F}' | '\u{3000}' => Some(' '),
        // fullwidth ASCII block (digits, letters, @, ., -, +)
        '\u{FF01}'..='\u{FF5E}' => char::from_u32(c as u32 - 0xFEE0),
        // bold, double-struck, monospace … digits
        '\u{1D7CE}'..='\u{1D7FF}' => char::from_digit((c as u32 - 0x1D7CE) % 10, 10),
        _ => Some(c),
    }
}

/// Join a Hangul jamo with what precedes it: consonant + vowel, or an open
/// syllable + final consonant (Unicode 3.12). macOS writes file names split.
fn join_jamo(prev: char, c: char) -> Option<char> {
    let (p, c) = (prev as u32, c as u32);
    match (p, c) {
        (0x1100..=0x1112, 0x1161..=0x1175) => {
            char::from_u32(0xAC00 + ((p - 0x1100) * 21 + (c - 0x1161)) * 28)
        }
        (0xAC00..=0xD7A3, 0x11A8..=0x11C2) if (p - 0xAC00).is_multiple_of(28) => {
            char::from_u32(p + (c - 0x11A7))
        }
        _ => None,
    }
}

/// Read a JSON string escape at the start of `s`, which begins with `\`:
/// `\uXXXX` (surrogate pairs too), `\t`, `\n`, `\r`, `\"`, `\/`. JSON inside
/// a JSON string doubles the backslashes, so any number of them is accepted.
/// Returns the character and the bytes read.
fn json_escape(s: &str) -> Option<(char, usize)> {
    let unit = |s: &str| -> Option<(u32, usize)> {
        let slashes = s.bytes().take_while(|b| *b == b'\\').count();
        let hex = s.get(slashes + 1..slashes + 5)?;
        (slashes > 0 && s.as_bytes()[slashes] == b'u' && hex.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| (u32::from_str_radix(hex, 16).unwrap_or(0), slashes + 5))
    };
    if let Some((hi, n)) = unit(s) {
        if let (0xD800..=0xDBFF, Some((lo @ 0xDC00..=0xDFFF, m))) = (hi, unit(&s[n..])) {
            let c = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
            return Some((char::from_u32(c)?, n + m));
        }
        return Some((char::from_u32(hi).unwrap_or('\u{FFFD}'), n));
    }
    let slashes = s.bytes().take_while(|b| *b == b'\\').count();
    let c = match s.as_bytes().get(slashes)? {
        b't' => '\t',
        b'n' => '\n',
        b'r' => '\r',
        b'"' => '"',
        b'/' => '/',
        _ => return None,
    };
    Some((c, slashes + 1))
}

/// Canonical form of `s` (see module docs). Used by the masker so partial
/// masking sees the same value the detector validated.
pub fn normalize(s: &str) -> String {
    Normalized::new(s).text.into_owned()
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
        let plain = |c: char| canonical(c) == Some(c) && !('\u{1161}'..='\u{11C2}').contains(&c);
        if !original.as_bytes().contains(&b'\\')
            && (original.is_ascii() || original.chars().all(plain))
        {
            return Self {
                text: std::borrow::Cow::Borrowed(original),
                map: None,
            };
        }
        let mut text = String::with_capacity(original.len());
        let mut map: Vec<(usize, usize)> = Vec::with_capacity(original.len());
        let mut i = 0;
        while let Some(c) = original[i..].chars().next() {
            let (c, len) = match c {
                '\\' => json_escape(&original[i..]).unwrap_or((c, 1)),
                _ => (c, c.len_utf8()),
            };
            let mut start = i;
            i += len;
            let Some(mut n) = canonical(c) else {
                continue;
            };
            if let Some(joined) = text.chars().next_back().and_then(|p| join_jamo(p, n)) {
                text.pop();
                start = map[text.len()].0;
                map.truncate(text.len());
                n = joined;
            }
            map.extend(std::iter::repeat_n((start, i), n.len_utf8()));
            text.push(n);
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

/// Where a topic comes up in a text. Looked up once, when first needed: one
/// search per number would make a text full of numbers slow.
struct Topic<'a> {
    regex: &'a Regex,
    text: &'a str,
    at: std::cell::OnceCell<Vec<(usize, usize)>>,
}

impl<'a> Topic<'a> {
    fn new(regex: &'a Regex, text: &'a str) -> Self {
        Self {
            regex,
            text,
            at: std::cell::OnceCell::new(),
        }
    }

    fn within(&self, from: usize, to: usize) -> bool {
        let at = self.at.get_or_init(|| {
            let found = self.regex.find_iter(self.text);
            found.map(|m| (m.start(), m.end())).collect()
        });
        let i = at.partition_point(|m| m.0 < from);
        at.get(i).is_some_and(|m| m.1 <= to)
    }
}

impl Detector {
    /// `keyword` must appear within [`CONTEXT_CHARS`] characters before the
    /// candidate, with no other number (or masking marker) in between, so the
    /// keyword belongs to *this* number. The cut also keeps masking
    /// idempotent: a marker never lends context.
    fn has_context(keyword: &Regex, text: &str, start: usize) -> bool {
        let before = &text[..start];
        let from = before
            .char_indices()
            .rev()
            .nth(CONTEXT_CHARS - 1)
            .map_or(0, |(i, _)| i);
        let window = &before[from..];
        let window = match window.rfind(|c: char| c.is_ascii_digit() || c == ']') {
            Some(i) => &window[i + 1..],
            None => window,
        };
        keyword.is_match(window)
    }

    /// Is the conversation about `topic`? Looks back [`TOPIC_CHARS`]
    /// characters, past other numbers, since a number is often the answer to
    /// a question ("계좌번호 알려 주세요" / "110 123 456789요"). A label of
    /// another kind right before the number wins (참고번호, 고객센터).
    fn about(&self, topic: &Topic, text: &str, start: usize) -> bool {
        let tail = |chars: usize| {
            let before = &text[..start];
            let from = before.char_indices().rev().nth(chars - 1);
            &before[from.map_or(0, |(i, _)| i)..]
        };
        // a cell of a table takes its meaning from the header of its column
        let cell = text[..start].trim_end_matches([' ', '"']);
        if cell.ends_with(['\t', '|'])
            || cell
                .strip_suffix(',')
                .is_some_and(|b| !b.ends_with(is_hangul))
        {
            return false;
        }
        let wide = tail(TOPIC_CHARS);
        // a masking marker lends no context, so masking stays idempotent
        let wide = wide.rsplit(']').next().unwrap_or(wide);
        if !topic.within(start - wide.len(), start) {
            return false;
        }
        let near = tail(CONTEXT_CHARS);
        if near.contains(']') {
            return false;
        }
        let near = near.rsplit('\n').next().unwrap_or(near);
        !self.other_number.is_match(near) || self.own_number.is_match(near)
    }

    /// Passport numbers: a type letter followed by 8 digits (`M12345678`) or,
    /// since 2021, by 3 digits, a letter and 4 digits (`M123A4567`). M and S
    /// are ordinary passports; the other types, and a letter split off by a
    /// space or dash, are only reported next to 여권 / "passport".
    ///
    /// Right to left, so that in two numbers written back to back the first
    /// one sees that the letter after it starts another passport number.
    fn scan_passports(&self, text: &str, chains: &[Vec<(usize, usize)>], accepted: &mut Accepted) {
        let b = text.as_bytes();
        let word = |c: Option<&u8>| c.is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_');
        for &(from, to) in chains.iter().rev().flat_map(|c| c.iter().rev()) {
            let end = match to - from {
                8 => to,
                3 if b.get(to).is_some_and(u8::is_ascii_alphabetic)
                    && b.len() >= to + 5
                    && b[to + 1..to + 5].iter().all(u8::is_ascii_digit)
                    && !b.get(to + 5).is_some_and(u8::is_ascii_digit) =>
                {
                    to + 5
                }
                _ => continue,
            };
            let split = from > 0 && matches!(b[from - 1], b' ' | b'-');
            let Some(start) = from.checked_sub(1 + usize::from(split)) else {
                continue;
            };
            let labelled_only = match b[start].to_ascii_uppercase() {
                b'M' | b'S' => split,
                b'R' | b'O' | b'D' | b'G' => true,
                _ => continue,
            };
            let glued_before = start > 0 && word(b.get(start - 1));
            let glued_after = word(b.get(end)) && !accepted.starts_at(end);
            if !glued_before
                && !glued_after
                && !accepted.overlaps(start, end)
                && (!labelled_only || Self::has_context(&self.passport_context, text, start))
            {
                accepted.push(Finding {
                    kind: PiiKind::Passport,
                    start,
                    end,
                });
            }
        }
    }

    /// Driver's licence: region (11–28), year, serial, check digits. The
    /// check digit algorithm is not public. Next to 면허 the region is not
    /// checked and the separators may be missing. Licences issued under the
    /// old scheme print the region as a name: `서울 12-123456-01`.
    fn license_ok(&self, text: &str, groups: &[usize], start: usize) -> bool {
        let labelled = || Self::has_context(&self.license_context, text, start);
        match groups {
            [2, 2, 6, 2] => ("11"..="28").contains(&&text[start..start + 2]) || labelled(),
            [2, 6, 2] => self.license_region.is_match(&text[..start]) || labelled(),
            [12] => labelled(),
            _ => false,
        }
    }

    /// Business registration number: office (3), type (2), serial and check
    /// digit (5). Next to 사업자 the check digit is not required and the
    /// separators may be missing.
    fn business_number_ok(&self, text: &str, groups: &[usize], start: usize, end: usize) -> bool {
        let labelled = || Self::has_context(&self.business_context, text, start);
        match groups {
            [3, 2, 5] => business_number_checksum_ok(&text[start..end]) || labelled(),
            [10] => labelled(),
            _ => false,
        }
    }

    /// "카뱅 3333 01 …", "110-123-456789 신한이요"
    fn next_to_bank(&self, text: &str, start: usize, end: usize) -> bool {
        let mut from = start.saturating_sub(32);
        while !text.is_char_boundary(from) {
            from += 1;
        }
        self.bank_after.is_match(&text[end..]) || self.bank_before.is_match(&text[from..start])
    }

    /// Account numbers. Digit groups separated by single spaces must be the
    /// whole number; within a chain of dash-separated groups, take
    /// the longest run of 1–4 whole groups with 10–14 digits that does not
    /// overlap an earlier finding. Needs banking context right before it, a
    /// bank name right after it, or a conversation about an account.
    /// Whole groups only, so a digit is never split from its neighbours.
    fn scan_accounts(&self, text: &str, chains: &[Vec<(usize, usize)>], accepted: &mut Accepted) {
        let topic = &Topic::new(&self.account_topic, text);
        let bytes = text.as_bytes();
        self.scan_spaced_accounts(text, topic, chains, accepted);
        // the rest are dash-separated: split chains elsewhere
        let runs = chains
            .iter()
            .flat_map(|c| c.split_inclusive(|g| !plain_dash(bytes, g.1)));
        for groups in runs {
            let mut i = 0;
            while i < groups.len() {
                let mut best = None;
                let mut n = 0;
                for (j, g) in groups.iter().enumerate().skip(i).take(4) {
                    n += g.1 - g.0;
                    if n > 14 {
                        break;
                    }
                    let (start, end) = (groups[i].0, g.1);
                    if accepted.overlaps(start, end) {
                        break;
                    }
                    if n >= 10 {
                        best = Some((j, start, end));
                    }
                }
                match best {
                    Some((j, start, end))
                        if !text[..start].ends_with('+')
                            && (Self::has_context(&self.account_context, text, start)
                                || self.next_to_bank(text, start, end)
                                || (j > i || end - start > 10 && !is_date(&text[start..end]))
                                    && !chained(text, start, end)
                                    && self.about(topic, text, start)) =>
                    {
                        accepted.push(Finding {
                            kind: PiiKind::AccountNumber,
                            start,
                            end,
                        });
                        i = j + 1;
                    }
                    _ => i += 1,
                }
            }
        }
        // what is left next to a dash-separated number may be one of its own
        self.scan_spaced_accounts(text, topic, chains, accepted);
    }

    /// Runs of digit groups separated by single spaces (dashes may mix).
    fn scan_spaced_accounts(
        &self,
        text: &str,
        topic: &Topic,
        chains: &[Vec<(usize, usize)>],
        accepted: &mut Accepted,
    ) {
        let bytes = text.as_bytes();
        let runs: Vec<_> = chains
            .iter()
            .flat_map(|c| {
                c.split_inclusive(|g| bytes.get(g.1) != Some(&b' ') || !digit_at(bytes, g.1 + 1))
            })
            // digits that belong to an earlier finding are not part of a run
            .flat_map(|run| run.split(|g| accepted.overlaps(g.0, g.1)))
            .filter(|run| !run.is_empty())
            .collect();
        for groups in runs {
            let (start, end) = (groups[0].0, groups[groups.len() - 1].1);
            let n: usize = groups.iter().map(|g| g.1 - g.0).sum();
            // amounts and years in a row are no account number
            let figures = groups.iter().all(|g| text[g.0..g.1].ends_with("00"))
                || groups.iter().filter(|g| is_year(&text[g.0..g.1])).count() > 1;
            if (2..=5).contains(&groups.len())
                && (10..=14).contains(&n)
                && !figures
                && !text[..start].ends_with('+')
                && !chained(text, start, end)
                && !accepted.overlaps(start, end)
                && (self.next_to_bank(text, start, end) || self.about(topic, text, start))
            {
                accepted.push(Finding {
                    kind: PiiKind::AccountNumber,
                    start,
                    end,
                });
            }
        }
    }

    /// Is this unseparated digit run a piece of something else: the decimals of
    /// a number, a hash or key, a chat channel ID (`-100…`), a time in
    /// milliseconds?
    fn part_of_figure(&self, text: &str, start: usize, end: usize) -> bool {
        // a fixed window: a long hash holds many digit runs
        let mut from = start.saturating_sub(64);
        while !text.is_char_boundary(from) {
            from += 1;
        }
        let mut to = text.len().min(end + 64);
        while !text.is_char_boundary(to) {
            to -= 1;
        }
        let (before, after) = (&text[from..start], &text[end..to]);
        if let Some(whole) = before.strip_suffix('.') {
            let int = &whole[whole.trim_end_matches(|c: char| c.is_ascii_digit()).len()..];
            let rest = &whole[..whole.len() - int.len()];
            // "1.4111…" at the start of a line may be a list number
            let line = rest.trim_end_matches([' ', '\t']);
            let list = (line.is_empty() || line.ends_with('\n'))
                && int.len() <= 2
                && !int.starts_with('0');
            let glued = rest.ends_with(|c: char| c.is_ascii_alphabetic());
            // `]`: a masking marker that replaced the digits
            if !int.is_empty() && !list && !glued || whole.ends_with(']') {
                return true;
            }
        }
        if text[start..end].starts_with("100")
            && before
                .strip_suffix('-')
                .is_some_and(|b| !b.ends_with(|c: char| c.is_alphanumeric() || c == '-'))
        {
            return true;
        }
        let word = |c: char| c.is_ascii_alphanumeric();
        let left = &before[before.trim_end_matches(word).len()..];
        let right = &after[..after.len() - after.trim_start_matches(word).len()];
        let digit = |s: &str| s.contains(|c: char| c.is_ascii_digit());
        // a marker next to it replaced more of the same string
        let marker = before[..before.len() - left.len()].ends_with(']')
            || after[right.len()..].starts_with('[');
        let glued = left.len() + right.len();
        if glued >= 12 && (digit(left) || digit(right)) || glued > 0 && marker {
            return true;
        }
        matches!(&text[start..start + 2], "15" | "16" | "17" | "18" | "19")
            && end - start == 13
            && self.time_label.is_match(before)
    }

    /// Card numbers are found by splitting a chain of digit groups
    /// (`1234 5678-9012 …`) and trying contiguous group ranges with 13–19
    /// digits. Working on whole groups avoids two problems of a plain greedy
    /// regex: swallowing an adjacent number (`900101-1234567 4111…`) and
    /// reporting a window inside a longer reference number.
    fn scan_cards(&self, text: &str, chains: &[Vec<(usize, usize)>], accepted: &mut Accepted) {
        let topic = Topic::new(&self.card_topic, text);
        for groups in chains {
            let mut i = 0;
            while i < groups.len() {
                i = match self.first_card_from(&topic, text, groups, i, accepted) {
                    Some((j, f)) => {
                        accepted.push(f);
                        j + 1
                    }
                    None => i + 1,
                };
            }
        }
    }

    /// First valid card made of groups `i..=j` (shortest valid range wins, so a
    /// following number is never glued on). Returns `(j, finding)`.
    fn first_card_from(
        &self,
        topic: &Topic,
        text: &str,
        groups: &[(usize, usize)],
        i: usize,
        accepted: &Accepted,
    ) -> Option<(usize, Finding)> {
        let finding = |j: usize| Finding {
            kind: PiiKind::CardNumber,
            start: groups[i].0,
            end: groups[j].1,
        };
        if let Some(j) = self.valid_card_from(text, groups, i, accepted) {
            return Some((j, finding(j)));
        }
        // the longest range that only looks like one, unless a valid number
        // begins inside it ("2024 4111 1111 1111 1111")
        let j = (i..groups.len().min(i + 5))
            .rev()
            .find(|&j| self.looks_like_card(topic, text, &groups[i..=j]))?;
        ((i + 1..=j).all(|k| self.valid_card_from(text, groups, k, accepted).is_none())
            && !accepted.overlaps(groups[i].0, groups[j].1))
        .then(|| (j, finding(j)))
    }

    /// Smallest `j` for which groups `i..=j` are a card number with a correct
    /// check digit.
    fn valid_card_from(
        &self,
        text: &str,
        groups: &[(usize, usize)],
        i: usize,
        accepted: &Accepted,
    ) -> Option<usize> {
        let mut ndigits = 0;
        for (j, g) in groups.iter().enumerate().skip(i) {
            ndigits += g.1 - g.0;
            if ndigits > 19 {
                return None;
            }
            let (start, end) = (groups[i].0, g.1);
            if ndigits >= 12
                && card_layout_ok(&groups[i..=j])
                && one_number(text, &groups[i..=j])
                && (j > i || !self.part_of_figure(text, start, end))
                && (card_ok(&text[start..end])
                    // behind "카드번호" the issuer prefix need not be a known one
                    || luhn_ok(&digits(&text[start..end]))
                        && Self::has_context(&self.card_context, text, start))
                && !accepted.overlaps(start, end)
            {
                return Some(j);
            }
        }
        None
    }

    /// A number typed or misheard wrong still tells most of a card number: in a
    /// conversation about a card, the printed layout is enough.
    fn looks_like_card(&self, topic: &Topic, text: &str, groups: &[(usize, usize)]) -> bool {
        let (start, end) = (groups[0].0, groups[groups.len() - 1].1);
        let len = |i: usize| groups[i].1 - groups[i].0;
        let layout = match groups.len() {
            4 | 5 => (0..4).all(|i| len(i) == 4) && (groups.len() == 4 || len(4) == 3),
            3 => len(0) == 4 && len(1) == 6 && matches!(len(2), 4 | 5),
            1 => len(0) == 16 && Self::has_context(&self.card_context, text, start),
            _ => false,
        };
        layout
            && one_number(text, groups)
            && !text[start..].starts_with('0')
            && !chained(text, start, end)
            && !groups.iter().all(|g| text[g.0..g.1].ends_with("00"))
            && groups.iter().filter(|g| is_year(&text[g.0..g.1])).count() < 2
            && (self.about(topic, text, start) || self.card_after.is_match(&text[end..]))
    }

    /// RRNs are one 13-digit group or a 6-digit group followed by a
    /// 7-digit group after any separator (`900101-1234567`), taken from the
    /// shared digit chains.
    fn scan_rrns(&self, text: &str, chains: &[Vec<(usize, usize)>], accepted: &mut Accepted) {
        for groups in chains {
            let mut i = 0;
            while i < groups.len() {
                let g = groups[i];
                let cand = match (g.1 - g.0, groups.get(i + 1)) {
                    (13, _) => Some((g.0, g.1, i)),
                    (6, Some(h)) if h.1 - h.0 == 7 => Some((g.0, h.1, i + 1)),
                    _ => None,
                };
                match cand {
                    Some((start, end, j))
                        if rrn_plausible(&text[start..end], self.this_year)
                            && (j > i || !self.part_of_figure(text, start, end))
                            && !accepted.overlaps(start, end) =>
                    {
                        accepted.push(Finding {
                            kind: PiiKind::Rrn,
                            start,
                            end,
                        });
                        i = j + 1;
                    }
                    _ => i += 1,
                }
            }
        }
    }
}

/// Report runs of 1–4 whole digit groups that `ok(group lengths, start, end)`
/// accepts, longest first. A run glued to more digits by `-` or `.` is part
/// of a longer number and is skipped.
fn scan_layouts(
    kind: PiiKind,
    text: &str,
    chains: &[Vec<(usize, usize)>],
    accepted: &mut Accepted,
    ok: impl Fn(&[usize], usize, usize) -> bool,
) {
    for groups in chains {
        let mut i = 0;
        while i < groups.len() {
            let mut lens = [0usize; 4];
            let n = groups.len().min(i + 4) - i;
            for (l, g) in lens.iter_mut().zip(&groups[i..i + n]) {
                *l = g.1 - g.0;
            }
            let start = groups[i].0;
            let hit = (1..=n).rev().find(|&k| {
                let end = groups[i + k - 1].1;
                ok(&lens[..k], start, end)
                    && one_number(text, &groups[i..i + k])
                    && !chained(text, start, end)
                    && !accepted.overlaps(start, end)
            });
            if let Some(k) = hit {
                accepted.push(Finding {
                    kind,
                    start,
                    end: groups[i + k - 1].1,
                });
            }
            i += hit.unwrap_or(1);
        }
    }
}

/// The separator at `at` is a single `-` between two digits.
fn plain_dash(bytes: &[u8], at: usize) -> bool {
    bytes.get(at) == Some(&b'-') && bytes.get(at + 1).is_some_and(u8::is_ascii_digit)
}

fn is_hangul(c: char) -> bool {
    ('가'..='힣').contains(&c)
}

fn digit_at(bytes: &[u8], at: usize) -> bool {
    bytes.get(at).is_some_and(u8::is_ascii_digit)
}

/// `20261214150203`: begins with a date, as times and order numbers do.
fn is_date(digits: &str) -> bool {
    let part = |r| digits.get(r).and_then(|d: &str| d.parse::<u32>().ok());
    is_year(&digits[..4])
        && part(4..6).is_some_and(|m| (1..=12).contains(&m))
        && part(6..8).is_some_and(|d| (1..=31).contains(&d))
}

/// `2024`: a year, as in a list of years.
fn is_year(group: &str) -> bool {
    group.len() == 4 && (group.starts_with("19") || group.starts_with("20"))
}

/// Are the separators between `groups` those of one number? Plain spaces and
/// dashes may mix; anything wider must be the same throughout, and a tab
/// separates cells of a table.
fn one_number(text: &str, groups: &[(usize, usize)]) -> bool {
    let mut seps = groups.windows(2).map(|w| &text[w[0].1..w[1].0]);
    let Some(first) = seps.clone().next() else {
        return true;
    };
    seps.clone().all(|s| matches!(s, " " | "-"))
        || !first.contains('\t') && seps.all(|s| s == first)
}

/// Byte ranges (offset by `base`) of the digit runs in `chain`.
fn digit_groups(base: usize, chain: &str) -> Vec<(usize, usize)> {
    let mut groups = Vec::new();
    let mut cur: Option<usize> = None;
    for (i, b) in chain.bytes().enumerate() {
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
        groups.push((base + st, base + chain.len()));
    }
    groups
}

/// Province / metropolitan city names, long and short forms.
const SIDO: &str = "서울특별시|부산광역시|대구광역시|인천광역시|광주광역시|대전광역시|울산광역시|세종특별자치시|\
경기도|강원특별자치도|강원도|충청북도|충청남도|전북특별자치도|전라북도|전라남도|경상북도|경상남도|제주특별자치도|제주도|\
서울시|부산시|대구시|인천시|광주시|대전시|울산시|세종시|서울|부산|대구|인천|광주|대전|울산|세종|\
경기|강원|충북|충남|전북|전남|경북|경남|제주";

/// Korean street address: `[시도] 시군구 [구] (도로명 건물번호 | 동/리 지번)
/// [동·호] [(참고항목)]`. A 시군구 *and* a number are required, so place
/// names alone (`서울`, `강남구 일대`) are not reported.
fn address_pattern() -> String {
    // one-syllable stems exist only for 중구, 동구, 서구, 남구, 북구
    let sgg = r"(?:[가-힣]{2,4}(?:시|군|구)|[중동서남북]구)(?: [가-힣]{2,4}구)?";
    let road = r"[가-힣A-Za-z0-9·]{1,12}(?:로|길)(?: ?[0-9]{1,4}번?(?:길|가))?";
    let lot = r"[가-힣0-9]{1,8}(?:동|읍|면|리|가)";
    let num = r" ?(?:지하 ?)?[0-9]{1,5}(?:-[0-9]{1,5})?(?:번지)?";
    let detail = r"(?:,? ?[0-9]{1,5}동)?(?:,? ?[0-9]{1,5}호)?(?: ?\([가-힣0-9,· ]{1,20}\))?";
    format!(
        r"(?:(?:{SIDO}) )?{sgg} (?:{road}|{lot}(?: {road})?){num}{detail}|(?:{SIDO}) (?:{road}){num}{detail}"
    )
}

/// An address must not start in the middle of a Hangul word, and its
/// number must not be a quantity (`사고로 16명`, `대로 7점`).
fn address_edges_ok(text: &str, start: usize, end: usize) -> bool {
    let starts_word = !text[..start]
        .chars()
        .next_back()
        .is_some_and(|c| ('가'..='힣').contains(&c));
    let unit = text[end..]
        .chars()
        .next()
        .is_some_and(|c| "점분명개세년월일원회차배초%위등대권편".contains(c));
    starts_word && !unit
}

/// Separator check for phone numbers. Mobile numbers need no separators.
/// Undashed landlines (`0212345678`) look much like other numbers, so they
/// must stand alone, and have an exchange that exists (it begins with 2–9) or
/// a word like 전화 nearby.
fn phone_shape_ok(text: &str, start: usize, end: usize, accepted: &Accepted) -> bool {
    let s = &text[start..end];
    let rest = s.strip_prefix("+82").unwrap_or(s);
    let rest = rest.trim_start_matches([' ', '-', '(']);
    let rest = rest.strip_prefix('0').unwrap_or(rest);
    if rest.starts_with('1') || s.contains(['-', ' ', '.', ')', '/', '\t']) {
        return true;
    }
    let glued = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
    // "0.029208915"
    let decimals = text[..start]
        .strip_suffix('.')
        .is_some_and(|b| b.ends_with(|c: char| c.is_ascii_digit() || c == ']'));
    let exchange = match rest.as_bytes() {
        [b'2', n @ ..] => n.first(),
        [b'5', b'0', _, n @ ..] | [_, _, n @ ..] => n.first(),
        _ => None,
    };
    let mut from = start.saturating_sub(36);
    while !text.is_char_boundary(from) {
        from += 1;
    }
    let after = &text[end..];
    let after = &after[..after.char_indices().nth(10).map_or(after.len(), |(i, _)| i)];
    let called = |s: &str| {
        // a masking marker nearby lends no context
        !s.contains(['[', ']'])
            && ["전화", "연락", "번호", "팩스"]
                .iter()
                .any(|w| s.contains(w))
    };
    exchange
        .is_some_and(|b| (b'2'..=b'9').contains(b) || called(&text[from..start]) || called(after))
        && !decimals
        && (s.starts_with('+')
            || start > 0 && accepted.overlaps(start - 1, start)
            || !glued(text[..start].chars().next_back()))
        && (accepted.starts_at(end) || !glued(text[end..].chars().next()))
}

/// `1.` or `12.` at the start of a word: a list number, not part of what
/// follows.
fn list_number_before(before: &str) -> bool {
    let Some(rest) = before.strip_suffix('.') else {
        return false;
    };
    let number = rest.trim_end_matches(|c: char| c.is_ascii_digit());
    (1..=2).contains(&(rest.len() - number.len()))
        && number.chars().next_back().is_none_or(char::is_whitespace)
}

/// True if `[start, end)` is glued to more digit groups by a separator
/// (`4111-0508-3809-0366`): then it is part of a longer number, not a phone.
fn chained(text: &str, start: usize, end: usize) -> bool {
    let mut before = text[..start].chars().rev();
    let mut after = text[end..].chars();
    let sep = |c: Option<char>| matches!(c, Some('-' | '.'));
    // `]` / `[` = a masking marker that replaced digits, so masking stays idempotent
    let digit_before = |c: Option<char>| c.is_some_and(|c| c.is_ascii_digit() || c == ']');
    let digit_after = |c: Option<char>| c.is_some_and(|c| c.is_ascii_digit() || c == '[');
    (sep(before.next()) && digit_before(before.next()) && !list_number_before(&text[..start]))
        || (sep(after.next()) && digit_after(after.next()))
}

fn current_year() -> u32 {
    u32::try_from(time::OffsetDateTime::now_utc().year()).unwrap_or(2026)
}

/// [`rrn_structure_ok`] plus: the birth date must not lie in the future.
/// `4709227397942` (a 13-digit Visa number) reads as a 2047 birth date.
fn rrn_plausible(s: &str, this_year: u32) -> bool {
    if !rrn_structure_ok(s) {
        return false;
    }
    let d = digits(s);
    let yy = (d[0] * 10 + d[1]) as u32;
    !matches!(d[6], 3 | 4 | 7 | 8) || 2000 + yy <= this_year
}

fn digit_boundaries(text: &str, start: usize, end: usize) -> bool {
    // Only a digit touching a digit glues two numbers together; a match that
    // starts with "+" (as in "+82") is delimited by the "+" itself.
    let m = &text[start..end];
    let before = text[..start].chars().next_back();
    let after = text[end..].chars().next();
    let glued_before =
        m.starts_with(|c: char| c.is_ascii_digit()) && before.is_some_and(|c| c.is_ascii_digit());
    let glued_after =
        m.ends_with(|c: char| c.is_ascii_digit()) && after.is_some_and(|c| c.is_ascii_digit());
    !glued_before && !glued_after
}

/// Up to 32 digit values of `s`, on the stack (the validators only accept
/// 12–19 digits, so a longer run is simply "too long", never truncated into
/// a valid length: 33+ digits keep `len() == 32`, which no check accepts).
struct Digits {
    buf: [u8; 32],
    n: usize,
}

impl std::ops::Deref for Digits {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.buf[..self.n]
    }
}

fn digits(s: &str) -> Digits {
    let mut d = Digits { buf: [0; 32], n: 0 };
    for b in s.bytes().filter(u8::is_ascii_digit) {
        if d.n == d.buf.len() {
            break;
        }
        d.buf[d.n] = b - b'0';
        d.n += 1;
    }
    d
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

/// 사업자등록번호 check digit (국세청): weights 1 3 7 1 3 7 1 3 5, plus the tens
/// digit of the last product.
pub fn business_number_checksum_ok(s: &str) -> bool {
    let d = digits(s);
    if d.len() != 10 {
        return false;
    }
    const W: [u32; 9] = [1, 3, 7, 1, 3, 7, 1, 3, 5];
    let sum: u32 = d[..9].iter().zip(W).map(|(&x, w)| x as u32 * w).sum();
    (sum + d[8] as u32 * 5 / 10 + d[9] as u32).is_multiple_of(10)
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
    if groups.len() > 5 {
        return false;
    }
    let mut buf = [0usize; 5];
    for (b, g) in buf.iter_mut().zip(groups) {
        *b = g.1 - g.0;
    }
    matches!(
        &buf[..groups.len()],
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
    // Maestro: 12-19 digits on its own prefixes
    let maestro = matches!(p(4), 5018 | 5020 | 5038 | 5893 | 6304 | 6759 | 6761..=6763)
        && (12..=19).contains(&n);
    maestro
        || match d[0] {
            1 => p(4) == 1800 && n == 15,              // JCB (legacy)
            4 => matches!(n, 13 | 16 | 19),            // Visa
            5 => (51..=55).contains(&p(2)) && n == 16, // Mastercard
            2 => (2221..=2720).contains(&p(4)) && n == 16 || p(4) == 2131 && n == 15, // MC 2-series, JCB (legacy)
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
    (12..=19).contains(&d.len()) && iin_ok(&d) && luhn_ok(&d)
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
    fn account_numbers_need_context() {
        assert_eq!(
            kinds("환불 계좌: 110-123-456789"),
            vec![PiiKind::AccountNumber]
        );
        assert_eq!(
            kinds("국민은행 123456-01-234567 로 입금"),
            vec![PiiKind::AccountNumber]
        );
        assert_eq!(
            kinds("refund to account 3333012345678"),
            vec![PiiKind::AccountNumber]
        );
        // same digits without any banking keyword nearby: not reported
        assert!(kinds("주문번호 110-123-456789").is_empty());
        // keyword too far away (more than 24 chars before)
        assert!(
            kinds("계좌 관련 문의는 고객센터로 부탁드리며 참고번호는 110-123-456789").is_empty()
        );
        // a phone number next to a keyword stays a phone number
        assert_eq!(kinds("입금 확인 연락 010-1234-5678"), vec![PiiKind::Phone]);
        // "bank" inside an e-mail domain is not banking context
        assert_eq!(kinds("kim@bank.co.kr 20261214150203"), vec![PiiKind::Email]);
    }

    #[test]
    fn account_numbers_as_people_say_them() {
        for text in [
            "계좌번호 알려 주세요.\n네 잠시만요.\n110 123 456789 입니다",
            "카뱅 3333 01 2345678로 보내 줘",
            "110-123-456789 신한이요",
            "이건 110 123 456789 농협이에요",
            "어디로 입금할까요? 음 352 1234 5678 91",
        ] {
            assert_eq!(kinds(text), vec![PiiKind::AccountNumber], "{text}");
        }
        for text in [
            "110 123 456789",
            "신한은행 해외 고객센터 전화번호는 +82-1577-8000입니다",
            "입금 내역 2021 2022 2023",
            "송금 100000 200000 300",
            "계좌 문의는 고객센터, 접수번호 110 123 456789",
        ] {
            assert!(
                !kinds(text).contains(&PiiKind::AccountNumber),
                "{text}: {:?}",
                kinds(text)
            );
        }
    }

    #[test]
    fn a_card_number_with_a_typo_is_found_next_to_the_word_card() {
        for text in [
            "카드 번호 불러 드릴게요, 5151-9316-7468-6203",
            "결제할 카드 알려 주세요.\n9409 4967 5206 5772요",
            "4553-2139-4443-5599 카드로 결제",
            "체크카드 6250 9420 2040 2653 541 해외 이용",
        ] {
            assert_eq!(kinds(text), vec![PiiKind::CardNumber], "{text}");
        }
        for text in [
            "5151-9316-7468-6203",
            "카드 매출 2021 2022 2023 2024",
            "카드 한도 3000 4000 5000 6000",
            "카드사 접수번호 5151-9316-7468-6203",
        ] {
            assert!(kinds(text).is_empty(), "{text}: {:?}", kinds(text));
        }
    }

    #[test]
    fn a_valid_card_wins_over_one_that_only_looks_like_it() {
        let text = "카드 2024 4111 1111 1111 1111";
        let f = Detector::new().scan(text);
        assert_eq!(f.len(), 1);
        assert_eq!(&text[f[0].start..f[0].end], "4111 1111 1111 1111");
    }

    #[test]
    fn landlines_without_separators() {
        for p in ["0221234567", "025551234", "03198765432", "07079991234"] {
            assert_eq!(kinds(p), vec![PiiKind::Phone], "{p}");
        }
        for p in ["0201234567", "A0221234567", "0.029208915", "0221234567F"] {
            assert!(kinds(p).is_empty(), "{p}: {:?}", kinds(p));
        }
    }

    #[test]
    fn digits_inside_other_figures_are_not_identifiers() {
        for text in [
            "0.4111111111111111",
            "점수 398.9001011234567",
            "chat_id = -1002046113496",
            "42c3b93b26540b0f4080e1909241770486cb9b4bcd",
            "\"timestamp\": 1701234567890",
        ] {
            assert!(kinds(text).is_empty(), "{text}: {:?}", kinds(text));
        }
        for text in [
            "카드4111111111111111",
            "1.9001011234567",
            "주민번호-9001011234567",
            "rrn9001011234567",
        ] {
            assert_eq!(kinds(text).len(), 1, "{text}");
        }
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

    /// (text, exact substring reported) for a single finding of `kind`.
    fn assert_found(kind: PiiKind, cases: &[(&str, &str)]) {
        let d = Detector::new();
        for (text, want) in cases {
            let f = d.scan(text);
            assert_eq!(f.len(), 1, "{text:?} -> {f:?}");
            assert_eq!(
                (f[0].kind, &text[f[0].start..f[0].end]),
                (kind, *want),
                "{text:?}"
            );
        }
    }

    #[test]
    fn detects_passports() {
        assert_found(
            PiiKind::Passport,
            &[
                ("M12345678", "M12345678"),
                ("여권번호는 M789C1234입니다", "M789C1234"),
                ("S87654321 확인", "S87654321"),
                ("고객여권m123a4567", "m123a4567"),
                // types that are rare or no longer issued need the word 여권
                ("여권 D11223344", "D11223344"),
                ("passport no. R123A4567", "R123A4567"),
                ("여권번호 M 12345678", "M 12345678"),
                ("Ｍ１２３Ａ４５６７", "Ｍ１２３Ａ４５６７"),
            ],
        );
    }

    #[test]
    fn rejects_passport_lookalikes() {
        for text in [
            "A123B4567",
            "M12A4567",
            "M1234A567",
            "M123AB567",
            "M123A45678",
            "M123456789",
            "MM123A4567",
            "M123A4567B",
            "D11223344",       // rare type without the word 여권
            "부품 M 12345678", // split without the word 여권
        ] {
            assert!(!kinds(text).contains(&PiiKind::Passport), "{text:?}");
        }
    }

    #[test]
    fn detects_driver_licenses() {
        assert_found(
            PiiKind::DriverLicense,
            &[
                ("11-20-123456-01", "11-20-123456-01"),
                ("면허 28 22 123456 12 입니다", "28 22 123456 12"),
                // without separators only next to 면허
                ("운전면허번호: 112012345601", "112012345601"),
                ("driver's license 112012345601", "112012345601"),
                // a mistyped region is still a licence number when labelled
                ("운전면허 99-20-123456-01", "99-20-123456-01"),
                // old form: region name instead of the region code
                ("서울 12-123456-01", "12-123456-01"),
                ("면허번호 12-123456-01", "12-123456-01"),
            ],
        );
    }

    #[test]
    fn rejects_driver_license_lookalikes() {
        for text in [
            "99-20-123456-01",    // no such region
            "11-20-12345-01",     // short serial
            "111-20-123456-01",   // longer first group
            "11-20-123456-01-02", // part of a longer number
            "261223135512",       // timestamp YYMMDDhhmmss
            "모델 12-123456-01",  // old form without region or 면허
        ] {
            assert!(!kinds(text).contains(&PiiKind::DriverLicense), "{text:?}");
        }
    }

    #[test]
    fn detects_business_numbers() {
        // checksum-valid values are the public examples of python-stdnum
        assert_found(
            PiiKind::BusinessNumber,
            &[
                ("120-81-57465", "120-81-57465"),
                ("(220 88 69974)", "220 88 69974"),
                ("사업자등록번호 1208200052", "1208200052"),
                // labelled: masked even if the check digit is wrong
                ("사업자번호 123-45-67890", "123-45-67890"),
            ],
        );
    }

    #[test]
    fn rejects_business_number_lookalikes() {
        for text in [
            "120-81-57464",         // bad check digit
            "1208200052",           // no separators, no label
            "120-81-574655",        // too long
            "120-81-57465-1",       // part of a longer number
            "사업자 010-1234-5678", // a phone number stays a phone number
        ] {
            assert!(!kinds(text).contains(&PiiKind::BusinessNumber), "{text:?}");
        }
    }

    #[test]
    fn labels_belong_to_the_nearest_number() {
        assert_eq!(
            kinds("여권 M123A4567 면허 11-20-123456-01 계좌 110-123-456789"),
            vec![
                PiiKind::Passport,
                PiiKind::DriverLicense,
                PiiKind::AccountNumber
            ]
        );
        // the label belongs to the first number only
        assert_eq!(kinds("여권 M12345678, D11223344"), vec![PiiKind::Passport]);
    }

    #[test]
    fn separators_people_actually_use() {
        for sep in ["\t", ".", "/", " - ", "- ", "  "] {
            let rrn = format!("900101{sep}1234567");
            assert_eq!(kinds(&rrn), vec![PiiKind::Rrn], "{rrn:?}");
            let phone = format!("010{sep}1234{sep}5678");
            assert_eq!(kinds(&phone), vec![PiiKind::Phone], "{phone:?}");
        }
        for sep in [".", "/", " - "] {
            let card = ["4111", "1111", "1111", "1111"].join(sep);
            assert_eq!(kinds(&card), vec![PiiKind::CardNumber], "{card:?}");
        }
        // list numbers
        assert_eq!(kinds("1.010-1234-5678"), vec![PiiKind::Phone]);
        assert_eq!(kinds("12.900101-1234567"), vec![PiiKind::Rrn]);
        // two spreadsheet columns, two rows
        assert_eq!(
            kinds("900101-1234567\t010-1234-5678\n800101-2234567\t010-8765-4321"),
            vec![PiiKind::Rrn, PiiKind::Phone, PiiKind::Rrn, PiiKind::Phone]
        );
    }

    #[test]
    fn wider_separators_do_not_turn_figures_into_identifiers() {
        for text in [
            "2026.12.23 14:20",
            "2026/12/23 - 2027/01/05",
            "1,234.56\t7,890.12",
            "2024\t4111\t1111\t1111\t1111", // cells of a table, not one card
            "192.168.010.123",
            "3.14159265\t2.71828182",
            "환율 1.385 - 1.402",
        ] {
            assert!(kinds(text).is_empty(), "{text:?} -> {:?}", kinds(text));
        }
    }

    #[test]
    fn column_headers_are_context_for_the_cells_below() {
        for sep in ["\t", ",", " | ", "|"] {
            let rows = [
                ["고객명", "계좌번호", "비고"],
                ["김민수", "110-234-567890", "정상"],
                ["남궁민수", "333120456789", "\"연체, 2회\""],
                ["Kim", "", "110-234-567890"],
            ];
            let text = rows.map(|r| r.join(sep)).join("\n") + "\n\n1, 333120456789, 1";
            let found: Vec<&str> = Detector::new()
                .scan(&text)
                .iter()
                .map(|f| &text[f.start..f.end])
                .collect();
            assert_eq!(
                found,
                ["김민수", "110-234-567890", "남궁민수", "333120456789"],
                "{sep:?}"
            );
        }
        // a sentence is not a header
        let text = "이름, 계좌번호 순서로 적어 주세요\n네, 내일 드릴게요";
        assert_eq!(kinds(text), vec![]);
    }

    #[test]
    fn decomposed_hangul_is_read_as_syllables() {
        // "예금주 홍길동" with every syllable split into jamo, as macOS file names are
        let nfd = "\u{110B}\u{1168}\u{1100}\u{1173}\u{11B7}\u{110C}\u{116E} \
                   \u{1112}\u{1169}\u{11BC}\u{1100}\u{1175}\u{11AF}\u{1103}\u{1169}\u{11BC} 확인";
        let f = Detector::new().scan(nfd);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, PiiKind::Name);
        assert_eq!(normalize(&nfd[f[0].start..f[0].end]), "홍길동");
        assert_eq!(&nfd[f[0].end..], " 확인");
    }

    #[test]
    fn json_escapes_in_text_are_read() {
        let d = Detector::new();
        for (text, kind, plain) in [
            // python json.dumps of {"name": "홍길동"}, as in tool call arguments
            (r#"{"name": "\ud64d\uae38\ub3d9"}"#, PiiKind::Name, "홍길동"),
            (
                r#"{\"name\": \"\\ud64d\\uae38\\ub3d9\"}"#,
                PiiKind::Name,
                "홍길동",
            ),
            (
                r#"{"\uacc4\uc88c": "110-123-456789"}"#,
                PiiKind::AccountNumber,
                "110-123-456789",
            ),
            (r"9\u00300101\u002d1234567", PiiKind::Rrn, "900101-1234567"),
            (r"900101\t1234567", PiiKind::Rrn, "900101\t1234567"),
        ] {
            let f = d.scan(text);
            assert_eq!(f.len(), 1, "{text}");
            assert_eq!(f[0].kind, kind);
            assert_eq!(normalize(&text[f[0].start..f[0].end]), plain);
        }
    }

    #[test]
    fn invisible_marks_and_styled_digits_do_not_hide_a_number() {
        assert_eq!(kinds("900101\u{200E}-1234567"), vec![PiiKind::Rrn]);
        assert_eq!(kinds("9\u{FE0F}00101-1234567"), vec![PiiKind::Rrn]);
        assert_eq!(kinds("\u{1D7D7}00101-1234567"), vec![PiiKind::Rrn]); // bold 9
    }

    #[test]
    fn dense_input_is_scanned_in_linear_time() {
        // quadratic overlap checks took minutes on this in a debug build
        let text: String = (0..40_000).map(|i| format!("u{i}@example.com\n")).collect();
        let started = std::time::Instant::now();
        assert_eq!(Detector::new().scan(&text).len(), 40_000);
        for part in [
            "4111111111111112a",
            "0.4111111111111111,",
            "계좌 110 123 45678 9, ",
            "5151-9316-7468-6203 ",
        ] {
            Detector::new().scan(&part.repeat(20_000));
        }
        assert!(started.elapsed().as_secs() < 10, "{:?}", started.elapsed());
    }

    #[test]
    fn long_tables_take_linear_time() {
        let rows = |n: usize| "고객명,이메일\n".to_owned() + &"홍길동,a@b.kr\n".repeat(n);
        let d = Detector::new();
        let time = |n: usize| {
            let text = rows(n);
            let started = std::time::Instant::now();
            assert_eq!(d.scan(&text).len(), 2 * n);
            started.elapsed()
        };
        let best = |n| time(n).min(time(n));
        // linear: 10 times as long; one insertion at a time: 26
        let (small, large) = (best(16_000), best(160_000));
        assert!(large < small * 16, "{small:?} {large:?}");
    }
}

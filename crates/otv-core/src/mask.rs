//! Policy-driven masking of text and JSON.
//!
//! The **default policy is irreversible redaction** for every kind. Under the
//! 2026 Korean financial-sector rules that open SaaS/LLM use from internal
//! networks, sending pseudonymised data outside is *not* automatically exempt.
//! [`MaskMode::Restore`] numbers the markers so that a model can tell two
//! customers apart. The number means nothing outside the one request, and the
//! originals stay in the proxy's memory until it is answered.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::detect::{Detector, Finding, PiiKind};
use crate::restore::Markers;

/// How a detected value is transformed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaskMode {
    /// Replace with `[REDACTED:<KIND>]`. Irreversible. Default.
    Redact,
    /// Keep a small, non-identifying part (e.g. card last-4). Irreversible.
    Partial,
    /// Replace with a marker numbered within the request,
    /// `[REDACTED:<KIND>_1]`, and put the original back into the answer.
    /// Where no answer is awaited, the same as `Redact`.
    Restore,
}

/// Per-kind masking policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// Mode applied to kinds not listed in `overrides`.
    pub default: MaskMode,
    /// Per-kind exceptions.
    #[serde(default)]
    pub overrides: BTreeMap<PiiKind, MaskMode>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            default: MaskMode::Redact,
            overrides: BTreeMap::new(),
        }
    }
}

impl Policy {
    /// Policy applying `mode` to every kind.
    pub fn uniform(mode: MaskMode) -> Self {
        Self {
            default: mode,
            overrides: BTreeMap::new(),
        }
    }

    /// Mode for `kind`.
    pub fn mode_for(&self, kind: PiiKind) -> MaskMode {
        self.overrides.get(&kind).copied().unwrap_or(self.default)
    }

    /// Is any kind put back into the answer?
    pub fn restores(&self) -> bool {
        PiiKind::ALL
            .iter()
            .any(|k| self.mode_for(*k) == MaskMode::Restore)
    }
}

/// Count of masked values per kind.
pub type MaskStats = BTreeMap<PiiKind, usize>;

/// Error constructing a [`Masker`].
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    /// `partial` would leave part of a 고유식별정보 (for an RRN, birth date and
    /// sex: `900101-1******`), so it is not allowed for egress.
    #[error("partial masking is not allowed for {0}: part of a unique identifier would remain; use redact or restore")]
    UniqueIdPartial(&'static str),
}

/// Applies a [`Policy`] using a [`Detector`].
pub struct Masker {
    detector: Detector,
    policy: Policy,
}

impl Masker {
    /// Build a masker. Fails if the policy asks for partial masking of a
    /// 고유식별정보.
    pub fn new(policy: Policy) -> Result<Self, PolicyError> {
        if let Some(kind) = PiiKind::ALL
            .into_iter()
            .find(|k| k.is_unique_identifier() && policy.mode_for(*k) == MaskMode::Partial)
        {
            return Err(PolicyError::UniqueIdPartial(kind.label()));
        }
        Ok(Self {
            detector: Detector::new(),
            policy,
        })
    }

    /// The active policy.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// The detector behind this masker.
    pub fn detector(&self) -> &Detector {
        &self.detector
    }

    /// Mask all findings in `text`, accumulating counts into `stats`.
    pub fn mask_text(&self, text: &str, stats: &mut MaskStats) -> String {
        self.mask_value(None, text, stats, None)
    }

    /// [`Masker::mask_text`] for the value of a JSON field, whose name
    /// ([`Masker::field_label`]) counts as context.
    pub(crate) fn mask_value(
        &self,
        label: Option<&str>,
        text: &str,
        stats: &mut MaskStats,
        markers: Option<&mut Markers>,
    ) -> String {
        let findings = match label {
            Some(label) => self.detector.scan_field(label, text),
            None => self.detector.scan(text),
        };
        self.replace_all(text, findings, stats, markers)
    }

    /// Mask the credentials in `text` and nothing else.
    pub(crate) fn mask_secrets(
        &self,
        label: Option<&str>,
        text: &str,
        stats: &mut MaskStats,
        markers: Option<&mut Markers>,
    ) -> String {
        let findings = self.detector.scan_secrets(label, text);
        self.replace_all(text, findings, stats, markers)
    }

    /// Is all of `text` one credential, and nothing else?
    pub fn is_secret(&self, text: &str) -> bool {
        matches!(self.detector.scan(text)[..], [f]
            if f.kind == PiiKind::Secret && f.start == 0 && f.end == text.len())
    }

    fn replace_all(
        &self,
        text: &str,
        findings: Vec<Finding>,
        stats: &mut MaskStats,
        mut markers: Option<&mut Markers>,
    ) -> String {
        if findings.is_empty() {
            return text.to_owned();
        }
        let mut out = String::with_capacity(text.len());
        let mut last = 0;
        for f in findings {
            out.push_str(&text[last..f.start]);
            let original = &text[f.start..f.end];
            out.push_str(&self.replace(f.kind, original, markers.as_deref_mut()));
            *stats.entry(f.kind).or_default() += 1;
            last = f.end;
        }
        out.push_str(&text[last..]);
        out
    }

    pub(crate) fn field_label(&self, key: &str) -> Option<String> {
        self.detector.field_label(key)
    }

    /// Mask a JSON document in place, recursively:
    ///
    /// * string values, with the name of their field as context
    ///   (`{"계좌번호": "110-…"}`);
    /// * **object keys** (`{"900101-1234567": {...}}` must not leak either);
    ///   if two masked keys collide, later ones get a `#2`, `#3` … suffix so
    ///   no entry is silently dropped;
    /// * **numbers** that contain an identifier (a card number sent as
    ///   `4111111111111111` rather than `"4111…"`): the number is replaced by
    ///   the masked string, so the type changes from number to string.
    pub fn mask_json(&self, value: &mut Value, stats: &mut MaskStats) {
        self.mask_json_field(None, value, stats, None);
    }

    pub(crate) fn mask_json_field(
        &self,
        label: Option<&str>,
        value: &mut Value,
        stats: &mut MaskStats,
        mut markers: Option<&mut Markers>,
    ) {
        match value {
            Value::String(s) => {
                let masked = self.mask_value(label, s, stats, markers);
                *s = masked;
            }
            Value::Number(n) => {
                let text = n.to_string();
                let masked = self.mask_value(label, &text, stats, markers);
                if masked != text {
                    *value = Value::String(masked);
                }
            }
            Value::Array(items) => items
                .iter_mut()
                .for_each(|v| self.mask_json_field(label, v, stats, markers.as_deref_mut())),
            Value::Object(map) => {
                let old = std::mem::take(map);
                let mut taken = KeyCounter::new();
                for (k, mut v) in old {
                    let label = self.field_label(&k);
                    self.mask_json_field(label.as_deref(), &mut v, stats, markers.as_deref_mut());
                    let key = self.mask_value(None, &k, stats, markers.as_deref_mut());
                    insert_unique(map, &mut taken, key, v);
                }
            }
            Value::Null | Value::Bool(_) => {}
        }
    }

    fn replace(&self, kind: PiiKind, original: &str, markers: Option<&mut Markers>) -> String {
        let raw = crate::detect::normalize(original);
        match (self.policy.mode_for(kind), markers) {
            (MaskMode::Partial, _) => partial(kind, &raw),
            (MaskMode::Restore, Some(m)) => m.marker(kind, &normalize(kind, &raw), original),
            (MaskMode::Redact | MaskMode::Restore, _) => format!("[REDACTED:{}]", kind.label()),
        }
    }
}

/// Next suffix to try for each key that collided, so that inserting many
/// equal keys does not start over at `#2` every time.
pub(crate) type KeyCounter = std::collections::HashMap<String, usize>;

/// Insert under `key`, or `key#2`, `key#3` … if masking made it collide.
pub(crate) fn insert_unique(
    map: &mut serde_json::Map<String, Value>,
    taken: &mut KeyCounter,
    key: String,
    v: Value,
) {
    if !map.contains_key(&key) {
        map.insert(key, v);
        return;
    }
    let next = taken.entry(key.clone()).or_insert(2);
    while map.contains_key(&format!("{key}#{next}")) {
        *next += 1;
    }
    map.insert(format!("{key}#{next}"), v);
    *next += 1;
}

/// Canonical form, so that `4111-1111-…` and `4111 1111 …`
/// get the same number.
fn normalize(kind: PiiKind, raw: &str) -> String {
    match kind {
        PiiKind::Email => raw.to_ascii_lowercase(),
        PiiKind::Secret => raw.to_owned(),
        PiiKind::Name | PiiKind::Address => raw.split_whitespace().collect::<Vec<_>>().join(" "),
        PiiKind::Passport => raw
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_uppercase())
            .collect(),
        _ => raw.chars().filter(char::is_ascii_digit).collect(),
    }
}

fn partial(kind: PiiKind, raw: &str) -> String {
    match kind {
        // Unreachable through `Masker::new` (partial is rejected for unique
        // identifiers); kept total so the function stays safe if called directly.
        PiiKind::Rrn | PiiKind::Passport | PiiKind::DriverLicense | PiiKind::Secret => {
            format!("[REDACTED:{}]", kind.label())
        }
        // 120-**-***** : tax office code only
        PiiKind::BusinessNumber => mask_digits_where(raw, |i| i >= 3),
        // keep last 4 digits only (PCI DSS allows BIN+last4, we keep less)
        PiiKind::CardNumber => {
            let total = raw.chars().filter(char::is_ascii_digit).count();
            mask_digits_where(raw, |i| i < total.saturating_sub(4))
        }
        // ***-***-**6789
        PiiKind::AccountNumber => {
            let total = raw.chars().filter(char::is_ascii_digit).count();
            mask_digits_where(raw, |i| i < total.saturating_sub(4))
        }
        // 010-****-5678
        PiiKind::Phone => {
            let total = raw.chars().filter(char::is_ascii_digit).count();
            mask_digits_where(raw, |i| i >= 3 && i < total.saturating_sub(4))
        }
        // h***@example.com
        PiiKind::Email => match raw.split_once('@') {
            Some((local, domain)) => {
                let first: String = local.chars().take(1).collect();
                format!("{first}***@{domain}")
            }
            None => "[REDACTED:EMAIL]".into(),
        },
        // 홍** : surname only
        PiiKind::Name => {
            let mut it = raw.chars();
            let first: String = it.next().into_iter().collect();
            format!("{first}{}", "*".repeat(it.count()))
        }
        // 서울특별시 강남구 *** : keep the first two words (시도, 시군구)
        PiiKind::Address => {
            let kept: Vec<&str> = raw
                .split_whitespace()
                .take(2)
                .take_while(|w| w.ends_with(['시', '도', '군', '구']) || w.chars().count() == 2)
                .collect();
            format!("{} ***", kept.join(" "))
        }
    }
}

fn mask_digits_where(raw: &str, mask: impl Fn(usize) -> bool) -> String {
    let mut i = 0;
    raw.chars()
        .map(|c| {
            if c.is_ascii_digit() {
                let m = mask(i);
                i += 1;
                if m {
                    '*'
                } else {
                    c
                }
            } else {
                c
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SAMPLE: &str =
        "고객 홍길동 900101-1234567, 카드 4111-1111-1111-1111, 010-1234-5678, hong@bank.co.kr";

    #[test]
    fn default_policy_redacts_everything() {
        let m = Masker::new(Policy::default()).unwrap();
        let mut st = MaskStats::new();
        let out = m.mask_text(SAMPLE, &mut st);
        assert_eq!(
            out,
            "고객 [REDACTED:NAME] [REDACTED:RRN], 카드 [REDACTED:CARD], [REDACTED:PHONE], [REDACTED:EMAIL]"
        );
        assert_eq!(st.values().sum::<usize>(), 5);
    }

    #[test]
    fn partial_masking_formats() {
        assert!(matches!(
            Masker::new(Policy::uniform(MaskMode::Partial)),
            Err(PolicyError::UniqueIdPartial(_))
        ));
        let mut policy = Policy::uniform(MaskMode::Partial);
        for kind in PiiKind::ALL {
            if kind.is_unique_identifier() {
                policy.overrides.insert(kind, MaskMode::Redact);
            }
        }
        let m = Masker::new(policy).unwrap();
        let out = m.mask_text(SAMPLE, &mut MaskStats::new());
        assert_eq!(
            out,
            "고객 홍** [REDACTED:RRN], 카드 ****-****-****-1111, 010-****-5678, h***@bank.co.kr"
        );
    }

    #[test]
    fn partial_is_rejected_for_every_unique_identifier() {
        for kind in [PiiKind::Rrn, PiiKind::Passport, PiiKind::DriverLicense] {
            let mut policy = Policy::default();
            policy.overrides.insert(kind, MaskMode::Partial);
            assert!(
                matches!(Masker::new(policy), Err(PolicyError::UniqueIdPartial(l)) if l == kind.label())
            );
        }
    }

    #[test]
    fn partial_business_number_keeps_the_office_code_only() {
        let mut policy = Policy::default();
        policy
            .overrides
            .insert(PiiKind::BusinessNumber, MaskMode::Partial);
        let m = Masker::new(policy).unwrap();
        assert_eq!(
            m.mask_text("사업자 120-81-57465", &mut MaskStats::new()),
            "사업자 120-**-*****"
        );
    }

    #[test]
    fn json_strings_are_masked_recursively() {
        let m = Masker::new(Policy::default()).unwrap();
        let mut doc = json!({
            "model": "some-llm",
            "messages": [{"role": "user", "content": SAMPLE}],
            "metadata": {"n": 3, "tags": ["010-9999-8888"]},
            "900101-1234567": true,
            "800101-2234567": false,
            "pan_as_number": 4111111111111111u64
        });
        let mut st = MaskStats::new();
        m.mask_json(&mut doc, &mut st);
        let s = doc.to_string();
        assert!(!s.contains("4111-1111"));
        assert!(!s.contains("010-9999-8888"));
        assert_eq!(doc["metadata"]["n"], 3);
        assert_eq!(st[&PiiKind::Phone], 2);
        assert!(
            !s.contains("900101") && !s.contains("800101"),
            "keys must be masked: {s}"
        );
        let mut both = [
            doc["[REDACTED:RRN]"].as_bool(),
            doc["[REDACTED:RRN]#2"].as_bool(),
        ];
        both.sort();
        assert_eq!(
            both,
            [Some(false), Some(true)],
            "colliding keys are kept, not dropped"
        );
        assert_eq!(doc["pan_as_number"], "[REDACTED:CARD]");
    }
}

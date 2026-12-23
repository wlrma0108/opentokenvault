//! Policy-driven masking of text and JSON.
//!
//! The **default policy is irreversible redaction** for every kind. Under the
//! 2026 Korean financial-sector rules that open SaaS/LLM use from internal
//! networks, sending reversible tokens (pseudonymised data) outside is *not*
//! automatically exempt, so [`MaskMode::Tokenize`] must be chosen explicitly
//! per kind after a policy / legal review.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::detect::{Detector, Finding, PiiKind};
use crate::vault::Vault;

/// How a detected value is transformed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaskMode {
    /// Replace with `[REDACTED:<KIND>]`. Irreversible. Default.
    Redact,
    /// Keep a small, non-identifying part (e.g. card last-4). Irreversible.
    Partial,
    /// Replace with a random vault token. Reversible by the vault owner.
    Tokenize,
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

    fn needs_vault(&self) -> bool {
        self.default == MaskMode::Tokenize
            || self.overrides.values().any(|m| *m == MaskMode::Tokenize)
    }
}

/// Count of masked values per kind.
pub type MaskStats = BTreeMap<PiiKind, usize>;

/// Error constructing a [`Masker`].
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    /// The policy tokenizes but no vault was given.
    #[error("policy uses tokenize mode but no vault was configured")]
    MissingVault,
    /// `partial` would leave part of a 고유식별정보 (for an RRN, birth date and
    /// sex: `900101-1******`), so it is not allowed for egress.
    #[error("partial masking is not allowed for {0}: part of a unique identifier would remain; use redact or tokenize")]
    UniqueIdPartial(&'static str),
}

/// Applies a [`Policy`] using a [`Detector`] (and optionally a [`Vault`]).
pub struct Masker {
    detector: Detector,
    policy: Policy,
    vault: Option<Arc<Vault>>,
}

impl Masker {
    /// Build a masker. Fails if the policy tokenizes but no vault is given,
    /// or asks for partial masking of a 고유식별정보.
    pub fn new(policy: Policy, vault: Option<Arc<Vault>>) -> Result<Self, PolicyError> {
        if policy.needs_vault() && vault.is_none() {
            return Err(PolicyError::MissingVault);
        }
        if let Some(kind) = PiiKind::ALL
            .into_iter()
            .find(|k| k.is_unique_identifier() && policy.mode_for(*k) == MaskMode::Partial)
        {
            return Err(PolicyError::UniqueIdPartial(kind.label()));
        }
        Ok(Self {
            detector: Detector::new(),
            policy,
            vault,
        })
    }

    /// The active policy.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Mask all findings in `text`, accumulating counts into `stats`.
    pub fn mask_text(&self, text: &str, stats: &mut MaskStats) -> String {
        self.mask_value(None, text, stats)
    }

    /// [`Masker::mask_text`] for the value of a JSON field, whose name
    /// ([`Masker::field_label`]) counts as context.
    pub(crate) fn mask_value(
        &self,
        label: Option<&str>,
        text: &str,
        stats: &mut MaskStats,
    ) -> String {
        let findings = match label {
            Some(label) => self.detector.scan_field(label, text),
            None => self.detector.scan(text),
        };
        self.replace_all(text, findings, stats)
    }

    /// Mask the credentials in `text` and nothing else.
    pub(crate) fn mask_secrets(
        &self,
        label: Option<&str>,
        text: &str,
        stats: &mut MaskStats,
    ) -> String {
        self.replace_all(text, self.detector.scan_secrets(label, text), stats)
    }

    /// Is all of `text` one credential, and nothing else?
    pub fn is_secret(&self, text: &str) -> bool {
        matches!(self.detector.scan(text)[..], [f]
            if f.kind == PiiKind::Secret && f.start == 0 && f.end == text.len())
    }

    fn replace_all(&self, text: &str, findings: Vec<Finding>, stats: &mut MaskStats) -> String {
        if findings.is_empty() {
            return text.to_owned();
        }
        let mut out = String::with_capacity(text.len());
        let mut last = 0;
        for f in findings {
            out.push_str(&text[last..f.start]);
            let raw = crate::detect::normalize(&text[f.start..f.end]);
            out.push_str(&self.replace(f.kind, &raw));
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
        self.mask_json_field(None, value, stats);
    }

    pub(crate) fn mask_json_field(
        &self,
        label: Option<&str>,
        value: &mut Value,
        stats: &mut MaskStats,
    ) {
        match value {
            Value::String(s) => {
                let masked = self.mask_value(label, s, stats);
                *s = masked;
            }
            Value::Number(n) => {
                let text = n.to_string();
                let masked = self.mask_value(label, &text, stats);
                if masked != text {
                    *value = Value::String(masked);
                }
            }
            Value::Array(items) => items
                .iter_mut()
                .for_each(|v| self.mask_json_field(label, v, stats)),
            Value::Object(map) => {
                let old = std::mem::take(map);
                let mut taken = KeyCounter::new();
                for (k, mut v) in old {
                    self.mask_json_field(self.field_label(&k).as_deref(), &mut v, stats);
                    let key = self.mask_text(&k, stats);
                    insert_unique(map, &mut taken, key, v);
                }
            }
            Value::Null | Value::Bool(_) => {}
        }
    }

    fn replace(&self, kind: PiiKind, raw: &str) -> String {
        match self.policy.mode_for(kind) {
            MaskMode::Redact => format!("[REDACTED:{}]", kind.label()),
            MaskMode::Partial => partial(kind, raw),
            MaskMode::Tokenize => {
                let vault = self.vault.as_ref().expect("checked in Masker::new");
                vault.tokenize(kind, &normalize(kind, raw))
            }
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

/// Canonical form used for tokenization so `4111-1111-…` and `4111 1111 …`
/// map to the same token.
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
    use crate::vault::Kek;
    use serde_json::json;

    const SAMPLE: &str =
        "고객 홍길동 900101-1234567, 카드 4111-1111-1111-1111, 010-1234-5678, hong@bank.co.kr";

    #[test]
    fn default_policy_redacts_everything() {
        let m = Masker::new(Policy::default(), None).unwrap();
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
            Masker::new(Policy::uniform(MaskMode::Partial), None),
            Err(PolicyError::UniqueIdPartial(_))
        ));
        let mut policy = Policy::uniform(MaskMode::Partial);
        for kind in PiiKind::ALL {
            if kind.is_unique_identifier() {
                policy.overrides.insert(kind, MaskMode::Redact);
            }
        }
        let m = Masker::new(policy, None).unwrap();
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
                matches!(Masker::new(policy, None), Err(PolicyError::UniqueIdPartial(l)) if l == kind.label())
            );
        }
    }

    #[test]
    fn partial_business_number_keeps_the_office_code_only() {
        let mut policy = Policy::default();
        policy
            .overrides
            .insert(PiiKind::BusinessNumber, MaskMode::Partial);
        let m = Masker::new(policy, None).unwrap();
        assert_eq!(
            m.mask_text("사업자 120-81-57465", &mut MaskStats::new()),
            "사업자 120-**-*****"
        );
    }

    #[test]
    fn tokenize_requires_vault_and_normalizes() {
        assert!(Masker::new(Policy::uniform(MaskMode::Tokenize), None).is_err());
        let vault = Arc::new(Vault::new(Kek::generate(), [1u8; 32]));
        let mut policy = Policy::default();
        policy
            .overrides
            .insert(PiiKind::CardNumber, MaskMode::Tokenize);
        let m = Masker::new(policy, Some(vault.clone())).unwrap();
        let a = m.mask_text("4111-1111-1111-1111", &mut MaskStats::new());
        let b = m.mask_text("4111 1111 1111 1111", &mut MaskStats::new());
        assert_eq!(a, b);
        assert_eq!(vault.detokenize(&a).unwrap().as_str(), "4111111111111111");
        // other kinds still follow the (redact) default
        assert_eq!(
            m.mask_text("a@b.io", &mut MaskStats::new()),
            "[REDACTED:EMAIL]"
        );
    }

    #[test]
    fn json_strings_are_masked_recursively() {
        let m = Masker::new(Policy::default(), None).unwrap();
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

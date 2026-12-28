//! Inspection of base64 content and `data:` URLs carried inside text or JSON.
//!
//! LLM APIs take attachments as base64 strings *inside* a JSON body, where
//! plain text matching sees nothing. The rule here is the proxy's general one:
//! what can be decoded to text is masked like any other text, and what cannot
//! be inspected is refused.
//!
//! * Declared attachments (`{"type":"base64","media_type":…,"data":…}`,
//!   `file_data`, `b64_json`) and `data:` URLs must decode to UTF-8 text.
//! * Undeclared base64 runs anywhere in a string are decoded too. Binary ones
//!   are refused when they carry a known file signature or are long enough to
//!   be a file; short ones are ordinary IDs and hashes.
//! * Values the model provider issued itself and wants back unchanged
//!   (`signature`, `encrypted_content`, …) are passed through and counted.
//!
//! * PDF attachments in a known field are replaced by their text, which is then
//!   masked, if the caller supplied a [`PdfReader`]. The file itself never
//!   leaves: what was inspected and what is sent are the same characters.
//!
//! Not covered: hex or other encodings, and text inside images.

use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::Engine;
use regex::Regex;
use serde_json::{Map, Value};

use crate::mask::{MaskStats, Masker};
use crate::restore::Markers;

/// Encodings nested deeper than this are refused.
const MAX_DEPTH: usize = 4;
/// Undeclared binary base64 at least this long is treated as a file.
const BLOB_LEN: usize = 512;
/// Provider-issued opaque values are longer than any identifier; shorter
/// values in those fields go through normal masking.
const OPAQUE_MIN_LEN: usize = 64;
/// Time to read the PDFs of one request; the ones after that are refused. Small
/// files can take long to read, and a body has room for hundreds.
const PDF_TIME: Duration = Duration::from_secs(20);

const LENIENT: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// The content holds something that cannot be inspected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("content contains an encoded attachment that cannot be inspected")]
pub struct Uninspectable;

/// Reads the text of a PDF; `None` if it has none that can be read.
#[derive(Clone)]
pub struct PdfReader(Arc<ReadPdf>);

type ReadPdf = dyn Fn(&[u8]) -> Option<String> + Send + Sync;

impl PdfReader {
    /// Wrap a function that turns the bytes of a PDF into its text.
    pub fn new(read: impl Fn(&[u8]) -> Option<String> + Send + Sync + 'static) -> Self {
        Self(Arc::new(read))
    }
}

impl std::fmt::Debug for PdfReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PdfReader")
    }
}

/// Options and running totals for one inspected request.
#[derive(Debug, Default)]
pub struct Inspection {
    /// Let binary attachments (images, unread PDFs) through uninspected. Off by default.
    pub allow_binary: bool,
    /// Masked identifiers, including those found in decoded content.
    pub stats: MaskStats,
    /// Encoded texts that were decoded and inspected.
    pub decoded: usize,
    /// Values forwarded without inspection.
    pub opaque: usize,
    /// Set to number the markers of kinds in restore mode; `None` where no
    /// answer will be restored.
    pub markers: Option<Markers>,
    /// Set to replace PDF attachments by their text instead of refusing them.
    pub pdf_reader: Option<PdfReader>,
    /// PDF attachments replaced by their text.
    pub pdfs: usize,
    pdf_time: Duration,
    depth: usize,
}

impl Inspection {
    /// Start an inspection; `allow_binary` as in the field of that name.
    pub fn new(allow_binary: bool) -> Self {
        Self {
            allow_binary,
            ..Default::default()
        }
    }
}

/// What a JSON string's position says about its content.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    Plain,
    /// Declared to be base64.
    Attachment,
    /// Issued by the model provider.
    ProviderOpaque,
}

fn slot(map: &Map<String, Value>, key: &str) -> Slot {
    let ty = map.get("type").and_then(Value::as_str);
    let has_media_type = ["media_type", "mime_type", "mimeType", "mediaType"]
        .iter()
        .any(|k| map.contains_key(*k));
    match key {
        // Only where a provider puts them: under any other type these names
        // would let a binary through.
        "signature" if ty == Some("thinking") => Slot::ProviderOpaque,
        "encrypted_content"
            if ty.is_some_and(|t| {
                ["reasoning", "web_search", "compaction"]
                    .iter()
                    .any(|p| t.starts_with(p))
            }) =>
        {
            Slot::ProviderOpaque
        }
        "thoughtSignature" | "thought_signature"
            if map.len() == 1
                || [
                    "functionCall",
                    "function_call",
                    "text",
                    "thought",
                    "inlineData",
                ]
                .iter()
                .any(|k| map.contains_key(*k)) =>
        {
            Slot::ProviderOpaque
        }
        "data" if ty == Some("redacted_thinking") => Slot::ProviderOpaque,
        "data" if ty == Some("base64") || (has_media_type && ty != Some("text")) => {
            Slot::Attachment
        }
        "file_data" | "b64_json" => Slot::Attachment,
        _ => Slot::Plain,
    }
}

/// The PDF in `value`, if it is the base64 of one (or a `data:` URL).
fn pdf_bytes(value: Option<&Value>) -> Option<Vec<u8>> {
    let s = value?.as_str()?;
    let payload = match s.get(..5) {
        Some(p) if p.eq_ignore_ascii_case("data:") => s.split_once(',')?.1,
        _ => s,
    };
    // "%PDF" in base64, so that other attachments are not decoded twice
    let bytes = payload
        .trim_start()
        .starts_with("JVBER")
        .then(|| decode(payload))??;
    bytes.starts_with(b"%PDF-").then_some(bytes)
}

fn pdf_as_text(name: Option<&Value>, text: &str) -> String {
    let name = name
        .and_then(Value::as_str)
        .map(|n| format!(" {n}"))
        .unwrap_or_default();
    format!("[PDF attachment{name}: text only, pictures and annotations left out]\n{text}")
}

/// Replace a PDF attachment by its text, in the form the same API takes text.
/// Leaves `map` alone if it is none, or if no text can be read from it.
fn pdf_to_text(map: &mut Map<String, Value>, read: &PdfReader, spent: &mut Duration) -> bool {
    let ty = map.get("type").and_then(Value::as_str);
    let mut text_of = |v| {
        let bytes = pdf_bytes(v).filter(|_| *spent < PDF_TIME)?;
        let started = Instant::now();
        let text = (read.0)(&bytes);
        *spent += started.elapsed();
        text
    };
    match ty {
        // Anthropic: the `source` of a document block
        Some("base64") => {
            let Some(text) = text_of(map.get("data")) else {
                return false;
            };
            map.insert("type".into(), "text".into());
            map.insert("media_type".into(), "text/plain".into());
            map.insert("data".into(), pdf_as_text(None, &text).into());
        }
        // OpenAI chat completions
        Some("file") => {
            let Some(file) = map.get("file").and_then(Value::as_object) else {
                return false;
            };
            let Some(text) = text_of(file.get("file_data")) else {
                return false;
            };
            let text = pdf_as_text(file.get("filename"), &text);
            map.shift_remove("file");
            map.insert("type".into(), "text".into());
            map.insert("text".into(), text.into());
        }
        // OpenAI responses
        Some("input_file") => {
            let Some(text) = text_of(map.get("file_data")) else {
                return false;
            };
            let text = pdf_as_text(map.get("filename"), &text);
            map.shift_remove("file_data");
            map.shift_remove("filename");
            map.insert("type".into(), "input_text".into());
            map.insert("text".into(), text.into());
        }
        // Gemini
        _ => {
            let Some(key) = ["inline_data", "inlineData"]
                .into_iter()
                .find(|k| map.contains_key(*k))
            else {
                return false;
            };
            let Some(text) = text_of(map[key].get("data")) else {
                return false;
            };
            map.shift_remove(key);
            map.insert("text".into(), pdf_as_text(None, &text).into());
        }
    }
    true
}

fn data_url() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)data:(?:[\w.+-]+/[\w.+-]+)?((?:;[^,;\s"]*)*),([^\s"'<>)]*)"#)
            .expect("valid regex")
    })
}

/// A base64 run, possibly wrapped over several lines (MIME, PEM style).
fn base64_run() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"[A-Za-z0-9+/_-]{16,}(?:\r?\n[A-Za-z0-9+/_-]{4,})*={0,2}").expect("valid regex")
    })
}

/// Cheap pre-check: most text has neither a long enough run nor a data URL.
fn may_hold_encoded(text: &str) -> bool {
    let mut run = 0;
    text.bytes().any(|b| {
        run = match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' | b'_' | b'-' => run + 1,
            _ => 0,
        };
        run >= 16
    }) || text
        .as_bytes()
        .windows(5)
        .any(|w| w.eq_ignore_ascii_case(b"data:"))
}

/// Decode standard or URL-safe base64, ignoring whitespace and padding.
fn decode(s: &str) -> Option<Vec<u8>> {
    let clean: String = s
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            c => c,
        })
        .collect();
    LENIENT.decode(clean).ok()
}

/// Encode with the alphabet and padding style of `like`.
fn encode_like(like: &str, bytes: &[u8]) -> String {
    let mut out = LENIENT.encode(bytes);
    if like.contains(['-', '_']) {
        out = out.replace('+', "-").replace('/', "_");
    }
    if !like.trim_end().ends_with('=') && !like.trim_end().len().is_multiple_of(4) {
        out.truncate(out.trim_end_matches('=').len());
    }
    out
}

fn has_file_signature(b: &[u8]) -> bool {
    const MAGIC: [&[u8]; 9] = [
        b"\x89PNG",
        b"\xff\xd8\xff",
        b"GIF8",
        b"%PDF-",
        b"PK\x03\x04",
        b"\x1f\x8b\x08",
        b"RIFF",
        b"\xd0\xcf\x11\xe0",
        b"7z\xbc\xaf",
    ];
    MAGIC.iter().any(|m| b.starts_with(m))
}

/// UTF-8 without control characters; anything else counts as binary.
fn as_text(bytes: &[u8]) -> Option<&str> {
    let s = std::str::from_utf8(bytes).ok()?;
    let binary = |c: char| c.is_control() && !matches!(c, '\t' | '\n' | '\r' | '\u{c}');
    (!has_file_signature(bytes) && !s.contains(binary)).then_some(s)
}

/// Long, and varied enough not to be a ruler line or a hex dump.
fn looks_like_blob(run: &str) -> bool {
    if run.len() < BLOB_LEN {
        return false;
    }
    let mut seen = [false; 128];
    run.bytes()
        .filter(|b| b.is_ascii_alphanumeric())
        .for_each(|b| seen[b as usize] = true);
    seen.iter().filter(|s| **s).count() > 24
}

impl Masker {
    /// Like [`Masker::mask_text`], and also looks inside base64 runs and
    /// `data:` URLs. Fails if part of the text cannot be inspected.
    pub fn inspect_text(&self, text: &str, ins: &mut Inspection) -> Result<String, Uninspectable> {
        self.inspect_labelled(None, text, ins)
    }

    /// [`Masker::inspect_text`] for the value of the field named `label`.
    fn inspect_labelled(
        &self,
        label: Option<&str>,
        text: &str,
        ins: &mut Inspection,
    ) -> Result<String, Uninspectable> {
        if !may_hold_encoded(text) {
            return Ok(self.mask_value(label, text, &mut ins.stats, ins.markers.as_mut()));
        }
        // Keys and tokens are base64 themselves: take them out first, or a
        // private key would count as an attachment.
        let text = &self.mask_secrets(label, text, &mut ins.stats, ins.markers.as_mut());
        // Pieces are either text still to be masked, or bytes to leave alone.
        let mut out = String::with_capacity(text.len());
        let mut pending = String::new();
        let mut last = 0;
        for c in data_url().captures_iter(text) {
            let whole = c.get(0).expect("match");
            let payload = c.get(2).expect("group");
            self.inspect_runs(&text[last..whole.start()], &mut pending, &mut out, ins)?;
            last = whole.end();

            let raw = percent_encoding::percent_decode_str(payload.as_str()).collect::<Vec<u8>>();
            let is_b64 = c[1].to_ascii_lowercase().ends_with(";base64");
            let bytes = if is_b64 {
                std::str::from_utf8(&raw).ok().and_then(decode)
            } else {
                Some(raw)
            };
            match bytes.as_deref().and_then(as_text) {
                Some(inner) => {
                    pending.push_str(&text[whole.start()..payload.start()]);
                    match self.inspect_decoded(inner, ins)? {
                        None => pending.push_str(payload.as_str()),
                        Some(m) if is_b64 => {
                            pending.push_str(&encode_like(payload.as_str(), m.as_bytes()))
                        }
                        Some(m) => pending.extend(percent_encoding::utf8_percent_encode(
                            &m,
                            percent_encoding::NON_ALPHANUMERIC,
                        )),
                    }
                }
                None => self.pass_binary(whole.as_str(), &mut pending, &mut out, ins)?,
            }
        }
        self.inspect_runs(&text[last..], &mut pending, &mut out, ins)?;
        out.push_str(&self.mask_value(label, &pending, &mut ins.stats, ins.markers.as_mut()));
        Ok(out)
    }

    /// Like [`Masker::mask_json`], and also looks inside encoded content.
    /// Fails if part of the document cannot be inspected.
    pub fn inspect_json(
        &self,
        value: &mut Value,
        ins: &mut Inspection,
    ) -> Result<(), Uninspectable> {
        self.inspect_value(value, Slot::Plain, None, ins)
    }

    fn inspect_value(
        &self,
        value: &mut Value,
        at: Slot,
        label: Option<&str>,
        ins: &mut Inspection,
    ) -> Result<(), Uninspectable> {
        match value {
            Value::String(s) => *s = self.inspect_string(s, at, label, ins)?,
            Value::Array(items) => {
                for v in items {
                    self.inspect_value(v, Slot::Plain, label, ins)?;
                }
            }
            Value::Object(map) => {
                if let Some(reader) = &ins.pdf_reader {
                    ins.pdfs += usize::from(pdf_to_text(map, reader, &mut ins.pdf_time));
                }
                let slots: Vec<Slot> = map.keys().map(|k| slot(map, k)).collect();
                let old = std::mem::take(map);
                let mut taken = crate::mask::KeyCounter::new();
                for ((k, mut v), at) in old.into_iter().zip(slots) {
                    self.inspect_value(&mut v, at, self.field_label(&k).as_deref(), ins)?;
                    let key = self.inspect_text(&k, ins)?;
                    crate::mask::insert_unique(map, &mut taken, key, v);
                }
            }
            Value::Number(_) | Value::Null | Value::Bool(_) => {
                self.mask_json_field(label, value, &mut ins.stats, ins.markers.as_mut())
            }
        }
        Ok(())
    }

    fn inspect_string(
        &self,
        s: &str,
        at: Slot,
        label: Option<&str>,
        ins: &mut Inspection,
    ) -> Result<String, Uninspectable> {
        let is_data_url = s.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("data:"));
        match at {
            Slot::Attachment if !is_data_url && !s.is_empty() => {
                let bytes = decode(s);
                match bytes.as_deref().and_then(as_text) {
                    Some(inner) => Ok(match self.inspect_decoded(inner, ins)? {
                        Some(m) => encode_like(s, m.as_bytes()),
                        None => s.to_owned(),
                    }),
                    // Only real base64 may use the opt-out; anything else in
                    // this field is readable and gets masked as text.
                    None if ins.allow_binary && bytes.is_some() => {
                        ins.opaque += 1;
                        Ok(s.to_owned())
                    }
                    None if ins.allow_binary => self.inspect_text(s, ins),
                    None => Err(Uninspectable),
                }
            }
            Slot::ProviderOpaque if s.len() >= OPAQUE_MIN_LEN => match decode(s) {
                Some(b) if as_text(&b).is_none() && !has_file_signature(&b) => {
                    ins.opaque += 1;
                    Ok(s.to_owned())
                }
                _ => self.inspect_text(s, ins),
            },
            _ => self.inspect_labelled(label, s, ins),
        }
    }

    /// Append `text` to `pending` with the content of its base64 runs masked.
    fn inspect_runs(
        &self,
        text: &str,
        pending: &mut String,
        out: &mut String,
        ins: &mut Inspection,
    ) -> Result<(), Uninspectable> {
        let mut last = 0;
        for m in base64_run().find_iter(text) {
            pending.push_str(&text[last..m.start()]);
            last = m.end();
            let run = m.as_str();
            let joined = decode(run);
            if joined.as_deref().and_then(as_text).is_none() && run.contains('\n') {
                // Unrelated lines may have been joined: judge each on its own
                // unless the whole is a file.
                let file = joined.as_deref().is_some_and(has_file_signature);
                if !file && !looks_like_blob(run) {
                    for line in run.split_inclusive('\n') {
                        let body = line.trim_end();
                        self.inspect_run(body, decode(body), pending, out, ins)?;
                        pending.push_str(&line[body.len()..]);
                    }
                    continue;
                }
            }
            self.inspect_run(run, joined, pending, out, ins)?;
        }
        pending.push_str(&text[last..]);
        Ok(())
    }

    fn inspect_run(
        &self,
        run: &str,
        bytes: Option<Vec<u8>>,
        pending: &mut String,
        out: &mut String,
        ins: &mut Inspection,
    ) -> Result<(), Uninspectable> {
        if let Some(inner) = bytes.as_deref().and_then(as_text) {
            match self.inspect_decoded(inner, ins)? {
                Some(m) => pending.push_str(&encode_like(run, m.as_bytes())),
                None => pending.push_str(run),
            }
            return Ok(());
        }
        if looks_like_blob(run) || bytes.as_deref().is_some_and(has_file_signature) {
            return self.pass_binary(run, pending, out, ins);
        }
        // Not UTF-8, but EUC-KR and UTF-16 keep digits readable as ASCII.
        let ascii: String = bytes
            .unwrap_or_default()
            .iter()
            .filter(|b| **b != 0)
            .map(|b| if b.is_ascii() { *b as char } else { ' ' })
            .collect();
        let mut found = MaskStats::new();
        self.mask_text(&ascii, &mut found);
        if !found.is_empty() {
            return Err(Uninspectable);
        }
        pending.push_str(run);
        Ok(())
    }

    /// Forward `raw` untouched if the operator allowed it, else refuse.
    fn pass_binary(
        &self,
        raw: &str,
        pending: &mut String,
        out: &mut String,
        ins: &mut Inspection,
    ) -> Result<(), Uninspectable> {
        if !ins.allow_binary {
            return Err(Uninspectable);
        }
        ins.opaque += 1;
        out.push_str(&self.mask_value(None, pending, &mut ins.stats, ins.markers.as_mut()));
        pending.clear();
        out.push_str(raw);
        Ok(())
    }

    /// Inspect decoded text; `Some` holds the masked version if it changed.
    fn inspect_decoded(
        &self,
        inner: &str,
        ins: &mut Inspection,
    ) -> Result<Option<String>, Uninspectable> {
        if ins.depth >= MAX_DEPTH {
            return Err(Uninspectable);
        }
        ins.depth += 1;
        ins.decoded += 1;
        // Parse JSON so `\uXXXX` escapes cannot hide an identifier.
        let masked = match serde_json::from_str::<Value>(inner) {
            Ok(mut v) if v.is_object() || v.is_array() => {
                let before = v.clone();
                self.inspect_json(&mut v, ins)?;
                (v != before).then(|| v.to_string())
            }
            _ => {
                let m = self.inspect_text(inner, ins)?;
                (m != inner).then_some(m)
            }
        };
        ins.depth -= 1;
        Ok(masked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PiiKind, Policy};
    use serde_json::json;

    const PII: &str = "고객 900101-1234567 카드 4111 1111 1111 1111";
    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR";

    fn b64(b: impl AsRef<[u8]>) -> String {
        LENIENT.encode(b)
    }

    /// Deterministic bytes that look random.
    fn noise(n: usize) -> Vec<u8> {
        let mut x = 0x9e37_79b9_u32;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 24) as u8
            })
            .collect()
    }

    fn masker() -> Masker {
        Masker::new(Policy::default()).unwrap()
    }

    fn text(s: &str) -> Result<(String, Inspection), Uninspectable> {
        let mut ins = Inspection::default();
        masker().inspect_text(s, &mut ins).map(|t| (t, ins))
    }

    fn doc(v: Value, allow_binary: bool) -> Result<(Value, Inspection), Uninspectable> {
        let (mut v, mut ins) = (v, Inspection::new(allow_binary));
        masker().inspect_json(&mut v, &mut ins).map(|()| (v, ins))
    }

    fn attachment(media: &str, data: String) -> Value {
        json!({"type": "document", "source": {"type": "base64", "media_type": media, "data": data}})
    }

    #[test]
    fn text_attachment_is_decoded_and_masked() {
        let (v, ins) = doc(attachment("text/plain", b64(PII)), false).unwrap();
        let sent = decode(v["source"]["data"].as_str().unwrap()).unwrap();
        assert_eq!(
            String::from_utf8(sent).unwrap(),
            "고객 [REDACTED:RRN] 카드 [REDACTED:CARD]"
        );
        assert_eq!((ins.decoded, ins.stats[&PiiKind::Rrn]), (1, 1));
    }

    #[test]
    fn clean_attachment_is_forwarded_byte_for_byte() {
        let original = attachment("text/plain", b64("분기 보고서 초안"));
        assert_eq!(doc(original.clone(), false).unwrap().0, original);
    }

    #[test]
    fn binary_attachments_are_refused_unless_allowed() {
        for v in [
            attachment("image/png", b64(PNG)),
            attachment("application/pdf", b64("%PDF-1.7 plain ascii")),
            attachment("text/plain", "not base64!".into()),
            json!({"image_url": {"url": format!("data:image/png;base64,{}", b64(PNG))}}),
            json!({"inline_data": {"mime_type": "image/jpeg", "data": b64(noise(40))}}),
            json!({"images": [b64(PNG)]}),
            json!({"input_audio": {"format": "wav", "data": b64(noise(600))}}),
        ] {
            assert!(doc(v.clone(), false).is_err(), "{v}");
        }
        let img = attachment("image/png", b64(PNG));
        let (v, ins) = doc(img.clone(), true).unwrap();
        assert_eq!((v, ins.opaque), (img, 1));
        // The opt-out covers binaries, not readable text next to them.
        let mixed = format!("010-1234-5678 data:image/png;base64,{}", b64(PNG));
        let (v, _) = doc(json!([mixed]), true).unwrap();
        assert!(v[0].as_str().unwrap().starts_with("[REDACTED:PHONE] data:"));
    }

    #[test]
    fn undeclared_base64_is_inspected() {
        for s in [
            b64("900101-1234567"),
            format!("해독해줘: {} 끝", b64(PII)),
            b64(PII)
                .trim_end_matches('=')
                .replace('+', "-")
                .replace('/', "_"),
            b64(b64(PII)),
            b64(json!({"a": 1})
                .to_string()
                .replace('1', r#""\u0039\u0030\u0030101-1234567""#)),
            format!("data:text/plain;base64,{}", b64(PII)),
            "data:text/plain,%39%30%30101-1234567".to_owned(),
        ] {
            let (out, ins) = text(&s).unwrap();
            assert_eq!(ins.stats.get(&PiiKind::Rrn), Some(&1), "{s} -> {out}");
            assert_ne!(out, s);
        }
        // Line-wrapped as in e-mail.
        let long = b64(format!("{PII} {PII} {PII}"));
        let wrapped = long
            .as_bytes()
            .chunks(76)
            .map(|c| std::str::from_utf8(c).unwrap());
        let (_, ins) = text(&wrapped.collect::<Vec<_>>().join("\r\n")).unwrap();
        assert_eq!(ins.stats[&PiiKind::Rrn], 3);
    }

    #[test]
    fn legacy_encodings_and_deep_nesting_are_refused() {
        // "고객 900101-1234567" in EUC-KR, and ASCII digits in UTF-16LE.
        assert!(text(&b64(b"\xb0\xed\xb0\xb4 900101-1234567")).is_err());
        let utf16: Vec<u8> = "900101-1234567"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert!(text(&b64(utf16)).is_err());
        let nested = (0..=MAX_DEPTH).fold(PII.to_owned(), |s, _| b64(s));
        assert!(text(&nested).is_err());
    }

    #[test]
    fn ordinary_values_are_untouched() {
        for s in [
            "claude-sonnet-4-20250514".to_owned(),
            "3f2a9c1e-5b7d-4e8a-9c21-7d4e5f6a8b90".to_owned(),
            "f60d80c511966dfc06f9ed53f662f3a3aaef8adc94a4abf0ba5c7e75af7d4ec8".repeat(10),
            "-".repeat(800),
            "=".repeat(800),
            "https://example.com/docs/some/long/path_to/page-one".to_owned(),
            b64(noise(48)),
            "data: 이건 그냥 문장, 끝".to_owned(),
        ] {
            assert_eq!(text(&s).unwrap().0, s);
        }
    }

    #[test]
    fn provider_issued_values_pass_but_cannot_hide_text() {
        let v = json!({"type": "thinking", "thinking": "", "signature": b64(noise(900))});
        let (out, ins) = doc(v.clone(), false).unwrap();
        assert_eq!((out, ins.opaque), (v, 1));
        let (out, _) = doc(json!({"signature": b64(format!("{PII} {PII}"))}), false).unwrap();
        assert!(!out.to_string().contains(&b64(PII)[..20]));
        let (out, _) = doc(json!({"signature": "4111111111111111"}), false).unwrap();
        assert_eq!(out["signature"], "[REDACTED:CARD]");
        let mut png = PNG.to_vec();
        png.extend(noise(600));
        assert!(doc(json!({"signature": b64(png)}), false).is_err());
        // the name alone is not enough
        assert!(doc(json!({"signature": b64(noise(900))}), false).is_err());
    }

    #[test]
    fn field_names_give_context_to_their_values() {
        for (key, value) in [
            ("name", json!("홍길동")),
            ("customerName", json!("홍길동")),
            ("고객명", json!("홍길동")),
            ("names", json!(["홍길동", "김민지"])),
            ("고객명", json!("강서준")), // 강서 is a stop word
            ("cardNumber", json!("3594416405701917")), // no known issuer
            ("계좌번호", json!("110-123-456789")),
            ("계좌번호", json!(110123456789u64)),
            ("bankAccount", json!("110-123-456789")),
            ("운전면허번호", json!("112012345601")),
            ("driver_license", json!("112012345601")),
            ("사업자등록번호", json!("1208157465")),
            ("bizNo", json!("1208157465")),
            ("passport_no", json!("D12345678")),
        ] {
            let (out, ins) = doc(json!({ key: value.clone() }), false).unwrap();
            let masked = out[key].to_string();
            let n = value.as_array().map_or(1, Vec::len);
            assert_eq!(ins.stats.values().sum::<usize>(), n, "{key}: {out}");
            assert_eq!(masked.matches("[REDACTED:").count(), n, "{key}: {out}");
        }
    }

    #[test]
    fn field_names_do_not_mask_ordinary_values() {
        let v = json!({
            "name": "신용조회",
            "고객명": "이상 없음",
            "orderNumber": "3594416405701918",
            "tool_name": "get_weather",
            "function": {"name": "이자율계산", "description": "계좌 안내"},
            "account": {"id": 12, "type": "예금"},
            "license": "Apache-2.0",
            "model": "any-llm-2026-12-23",
            "max_tokens": 1024
        });
        let (out, ins) = doc(v.clone(), false).unwrap();
        assert_eq!(out, v);
        assert!(ins.stats.is_empty());
    }

    #[test]
    fn colliding_keys_are_numbered_in_linear_time() {
        let map: Map<String, Value> = (0..10_000)
            .map(|i| (format!("010-{:04}-{i:04}", 2000 + i % 7), json!(i)))
            .collect();
        let n = map.len();
        let started = std::time::Instant::now();
        let (out, _) = doc(Value::Object(map), false).unwrap();
        assert_eq!(out.as_object().unwrap().len(), n);
        assert!(started.elapsed().as_secs() < 10, "{:?}", started.elapsed());
    }

    #[test]
    fn secrets_are_masked_before_base64_is_judged() {
        let body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\n".repeat(26);
        let pem = format!("-----BEGIN PRIVATE KEY-----\n{body}-----END PRIVATE KEY-----");
        let v = json!({"messages": [{"content": format!("이 키 왜 안 되죠?\n{pem}\n감사")}],
            "password": "hunter", "비밀번호": 8520, "note": "password"});
        let (out, ins) = doc(v, false).unwrap();
        assert_eq!(
            out,
            json!({"messages": [{"content": "이 키 왜 안 되죠?\n[REDACTED:SECRET]\n감사"}],
                "password": "[REDACTED:SECRET]", "비밀번호": "[REDACTED:SECRET]", "note": "password"})
        );
        assert_eq!(ins.stats[&PiiKind::Secret], 3);
    }

    #[test]
    fn restore_mode_numbers_values_across_the_whole_request() {
        let m = Masker::new(Policy::uniform(crate::MaskMode::Restore)).unwrap();
        let mut v = json!({"messages": [
            {"content": "고객 홍길동(010-1234-5678)과 차주 김민지"},
            {"content": "홍길동 고객에게 010 1234 5678로 안내"}]});
        let mut ins = Inspection {
            markers: Some(Markers::default()),
            ..Default::default()
        };
        m.inspect_json(&mut v, &mut ins).unwrap();
        assert_eq!(
            v,
            json!({"messages": [
                {"content": "고객 [REDACTED:NAME_1]([REDACTED:PHONE_2])과 차주 [REDACTED:NAME_3]"},
                {"content": "[REDACTED:NAME_1] 고객에게 [REDACTED:PHONE_2]로 안내"}]})
        );
        // a second pass finds nothing new
        let before = v.clone();
        m.inspect_json(&mut v, &mut ins).unwrap();
        assert_eq!(v, before);
        assert_eq!(ins.markers.unwrap().len(), 3);
        // without a table (URL, headers) there are no numbers
        assert_eq!(
            m.mask_text("고객 홍길동", &mut MaskStats::new()),
            "고객 [REDACTED:NAME]"
        );
    }

    #[test]
    fn pdf_attachments_become_masked_text() {
        let pdf = b64("%PDF-1.7 a scan of nothing");
        let url = format!("data:application/pdf;base64,{pdf}");
        let run = |v: Value, text: Option<&'static str>| {
            let (mut v, mut ins) = (v, Inspection::new(false));
            ins.pdf_reader = Some(PdfReader::new(move |b| {
                assert!(b.starts_with(b"%PDF-1.7"));
                text.map(str::to_owned)
            }));
            let m = Masker::new(Policy::default()).unwrap();
            m.inspect_json(&mut v, &mut ins).map(|()| (v, ins))
        };
        let note = "text only, pictures and annotations left out]\n주민번호 [REDACTED:RRN]";
        for (sent, expected) in [
            (
                json!({"type": "document", "title": "a", "source":
                    {"type": "base64", "media_type": "application/pdf", "data": pdf}}),
                json!({"type": "document", "title": "a", "source":
                    {"type": "text", "media_type": "text/plain", "data": format!("[PDF attachment: {note}")}}),
            ),
            (
                json!({"type": "file", "file": {"filename": "010-1234-5678.pdf", "file_data": url}}),
                json!({"type": "text", "text": format!("[PDF attachment [REDACTED:PHONE].pdf: {note}")}),
            ),
            (
                json!({"type": "input_file", "filename": "b.pdf", "file_data": url}),
                json!({"type": "input_text", "text": format!("[PDF attachment b.pdf: {note}")}),
            ),
            (
                json!({"inlineData": {"mimeType": "application/pdf", "data": pdf}}),
                json!({"text": format!("[PDF attachment: {note}")}),
            ),
        ] {
            let (v, ins) = run(sent.clone(), Some("주민번호 900101-1234567")).unwrap();
            assert_eq!(v, expected);
            assert_eq!((ins.pdfs, ins.stats[&PiiKind::Rrn]), (1, 1));
            // no text to read, and no reader: refused like any other binary
            assert!(run(sent.clone(), None).is_err());
            assert!(doc(sent, false).is_err());
        }
    }
}

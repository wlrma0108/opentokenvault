//! Credentials that must not leave with a prompt: people paste configuration
//! files, logs and code into an LLM, and those carry keys.
//!
//! Four things are reported:
//!
//! 1. **tokens with a published prefix** (`AKIA…`, `ghp_…`, `sk-ant-…`) and JWTs;
//! 2. **private keys** in PEM form, whole;
//! 3. **passwords in URLs** (`postgres://app:pw@db`), without the rest of the URL;
//! 4. **labelled values**: `DB_PASSWORD=…`, `"apiKey": "…"`, `비밀번호는 …`.
//!    A label alone is weak evidence, so the value has to look like one:
//!    code such as `password = get_password()` and form hints such as
//!    `비밀번호: 영문 8자 이상` stay.
//!
//! A bare random string without prefix or label is not reported: hashes and
//! IDs look the same.

use regex::Regex;

/// Published token formats: prefix, then a body whose shape is checked in
/// [`looks_random`]. Lengths are left open, because issuers change them.
/// The list follows the vendor formats collected by gitleaks (MIT).
const PREFIXES: &str = r"(?:sk-|gh[oprsu]_|github_pat_|gl(?:pat|rt|dt|ptt|soat|cbt|ffct|ft|imt|agent|oas)-|GR1348941|_gitlab_session=|xox[abeoprs]-|xoxe\.xox[bp]-|xapp-|hooks\.slack\.com/(?:services|workflows|triggers)/|npm_|hf_|api_org_|pypi-|rubygems_|CLOJARS_|AIza|ya29\.|ABSK|bedrock-api-key-|LTAI|AKCp|cmVmd|EAA[ACM]|EZ[AT]K|SG\.|hv[bs]\.|ops_eyJ|do[opr]_v1_|dapi|dt0c01\.|duffel_(?:live|test)_|fio-u-|fm[12][ar]?_|fo1_|FLW(?:PUBK|SECK)_TEST-|glc_|glsa_|eyJrIjoi|HRKU-|ico-|lin_api_|ntn_|pnu_|pplx-|PMAK-|pscale_(?:tkn|oauth|pw)_|pul-|rdme_|sgp_|shp(?:at|ca|pa|ss)_|shippo_(?:live|test)_|sm_(?:aat|pat|sat)_|sntry[su]_|sq0(?:atp|csp)-|s-s4t2(?:ud|af)-|tk-us-|xkeysib-|dp\.pt\.|sha256~|AGE-SECRET-KEY-|(?:live|test)_g?sk_|[rs]k_(?:live|test|prod)_|whsec_|NRAK-|4b1d)";

/// Formats that are fixed throughout.
const SHAPES: &str = r"(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}|SK[0-9a-fA-F]{32}|A3-[A-Z0-9]{6}-[A-Z0-9-]{11,12}(?:-[A-Z0-9]{5}){3}|API-[A-Z0-9]{26}|v1\.0-[a-f0-9]{24}-[a-f0-9]{146}|pat[A-Za-z0-9]{14}\.[a-f0-9]{64}|[ps]at\.[\w-]{22}\.[A-Za-z0-9]{24}\.[A-Za-z0-9]{20}";

/// Fixed formats recognised by something in their middle, with that part:
/// these are slow to search for, so the part is looked up first.
const INNER_SHAPES: [(&str, &str); 3] = [
    ("_mmk", r"[A-Za-z0-9]{6}_[A-Za-z0-9]{29}_mmk"),
    (".atlasv1.", r"[a-z0-9]{14}\.atlasv1\.[a-z0-9=_-]{60,70}"),
    ("Q~", r"[A-Za-z0-9_~.]{3}[0-9]Q~[A-Za-z0-9_~.-]{31,34}"),
];

/// Labels in English, any case, words joined by a space, `_`, `-` or nothing.
const LABELS_EN: &str = r"passwords?|passwd|pwd|pass[ _-]?(?:phrase|code)|secret(?:[ _-]?access)?(?:[ _-]?key)?|(?:api|access|private|encryption|auth|service|master|account)[ _-]?key|(?:access|refresh|auth|api|bearer|session|bot)[ _-]?token|(?:^|[^a-z])(?:pin|otp)(?:[ _-]?(?:code|number))?";

/// Labels in Korean.
const LABELS_KO: &str = r"비밀 ?번호|비번|패스워드|암호|시크릿(?: ?키)?|(?:인증|비밀|개인|(?i:api)) ?키|인증 ?번호|핀 ?번호|(?i:pin|otp) ?번호";

/// Longest value read behind a label.
const VALUE_MAX: usize = 512;

/// Finds credentials in normalized text.
#[derive(Debug, Clone)]
pub struct SecretDetector {
    token: Regex,
    shape: Regex,
    inner_shapes: Vec<(&'static str, Regex)>,
    jwt: Regex,
    pem_begin: Regex,
    pem_end: Regex,
    /// What is left of a key that was cut off.
    pem_body: Regex,
    url_password: Regex,
    label: Regex,
    field: Regex,
    /// Stands where a value would be, but refers to one or hides it.
    placeholder: Regex,
    /// An expression rather than a literal; only asked outside quotes.
    code: Regex,
}

impl Default for SecretDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretDetector {
    /// Compile the rules.
    pub fn new() -> Self {
        let re = |s: &str| Regex::new(s).expect("valid regex");
        Self {
            // the start of the word is part of the pattern: a match rejected
            // afterwards would have swallowed a token that starts inside it
            token: re(&format!(
                "(?:^|[^A-Za-z])({PREFIXES}([A-Za-z0-9_.=+/-]{{16,}}))"
            )),
            shape: re(&format!("(?-u:{SHAPES})")),
            inner_shapes: INNER_SHAPES.map(|(part, shape)| (part, re(shape))).into(),
            jwt: re(r"(?:^|[^A-Za-z])(ey[A-Za-z0-9_-]{10,}\.ey[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*)"),
            pem_begin: re(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----"),
            pem_end: re(r"-----END [A-Z0-9 ]{0,40}-----"),
            pem_body: re(r"^(?:\s*[A-Za-z0-9+/=]{16,})*"),
            url_password: re(
                r#"(?i)[a-z][a-z0-9+.-]{1,20}://[^\s:/@"'<>]{0,64}:([^\s/"'<>]{1,256})@"#,
            ),
            // group 1: Korean label with nothing but a particle or a space
            // before the value; group 2: a token after its scheme name
            label: re(&format!(
                r#"(?:(?i:{LABELS_EN})["'`\]]{{0,2}}(?:[ \t]?:[ \t]?(?:str|[Ss]tring|&str)[ \t]?=|[ \t]{{0,4}}(?:=>|:=|->|={{1,2}}|[:：>])|[ \t]is[ \t])[ \t]{{0,4}}|(?:{LABELS_KO})["'`\]]{{0,2}}(?:[은는이가을를]?[ \t]{{0,3}}(?:=>|={{1,2}}|[:：])[ \t]{{0,4}}|([은는이가을를]?[ \t]{{0,3}}))|((?i:bearer|authorization["']?[ \t]?[:=][ \t]?["']?(?:basic|token))[ \t]{{1,3}}))"#
            )),
            field: re(&format!(r"(?:(?i:{LABELS_EN})|{LABELS_KO})$")),
            placeholder: re(
                r"^(?::.*|\$[{(].*|\$[A-Za-z_]+|\{.*|<.*|%[A-Za-z_]+%|[*•xX.#_-]+|tok_[a-z_]+_.*|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+|(?:/[\w.-]+){2,}/?|https?://.*)$",
            ),
            code: re(
                r"^(?:[A-Za-z_][A-Za-z_.:]{3,}\([\w.,:&*]*\)*|&(?:mut|str|self|'|\[).*|&[A-Za-z_]+[0-9]?|&?[A-Z]\w*<.*|__\w+|_[a-z]+(?:_[a-z0-9]+)+|\w*\[.*|[A-Za-z_]\w*(?:(?:\.|::)[A-Za-z_]\w*)+(?:\W.*)?|(?:process|os|env|System|self|this|config|settings)\..*)$",
            ),
        }
    }

    /// Byte ranges of credentials in `text`, sorted, non-overlapping.
    pub fn find(&self, text: &str) -> Vec<(usize, usize)> {
        let mut found = Vec::new();
        // Cheap checks first: most text has none of these.
        if text.contains("-----BEGIN") {
            self.find_private_keys(text, &mut found);
        }
        if has_long_ascii_run(text) {
            self.find_tokens(text, &mut found);
        }
        if text.contains("://") {
            for c in self.url_password.captures_iter(text) {
                let m = c.get(1).expect("group");
                if !m.as_str().contains("[REDACTED:") && !self.placeholder.is_match(m.as_str()) {
                    found.push((m.start(), m.end()));
                }
            }
        }
        for c in self.label.captures_iter(text) {
            let label = c.get(0).expect("match");
            if text[..label.start()].ends_with("[REDACTED:") {
                continue; // our own marker is not a label
            }
            let at = label.end();
            let scheme = c.get(2).is_some();
            if let Some((start, end)) = self.value_at(text, at, c.get(1).is_some()) {
                if !scheme || end - start >= 16 {
                    found.push((start, end));
                }
            }
        }
        // one secret can be found in two ways: report the union once
        found.sort_unstable();
        let mut out: Vec<(usize, usize)> = Vec::with_capacity(found.len());
        for (start, end) in found {
            match out.last_mut() {
                Some(last) if start < last.1 => last.1 = last.1.max(end),
                _ => out.push((start, end)),
            }
        }
        out
    }

    fn find_tokens(&self, text: &str, found: &mut Vec<(usize, usize)>) {
        for c in self.token.captures_iter(text) {
            // the sentence goes on after the token
            let token = c[1].trim_end_matches(['.', '/', '-', '+']);
            if looks_random(&c[2]) {
                let start = c.get(1).expect("group").start();
                found.push((start, start + token.len()));
            }
        }
        for c in self.jwt.captures_iter(text) {
            let m = c.get(1).expect("group");
            found.push((m.start(), m.end()));
        }
        let inner = self.inner_shapes.iter();
        let inner = inner.filter(|(part, _)| text.contains(part));
        for re in inner.map(|(_, re)| re).chain([&self.shape]) {
            let mut pos = 0;
            while let Some(m) = re.find_at(text, pos) {
                pos = if starts_word(text, m.start()) {
                    found.push((m.start(), m.end()));
                    m.end()
                } else {
                    m.start() + 1 // formats are ASCII
                };
            }
        }
    }

    fn find_private_keys(&self, text: &str, found: &mut Vec<(usize, usize)>) {
        let mut from = 0;
        let mut has_end = true;
        while let Some(begin) = self.pem_begin.find_at(text, from) {
            let end = if has_end {
                self.pem_end.find_at(text, begin.end()).map(|m| m.end())
            } else {
                None
            };
            has_end = end.is_some();
            from = end.unwrap_or_else(|| {
                let body = self.pem_body.find(&text[begin.end()..]);
                begin.end() + body.map_or(0, |m| m.end())
            });
            found.push((begin.start(), from));
        }
    }

    /// The value at `at`, right behind a label. `loose`: the label is not
    /// followed by a separator, so only something with a digit counts.
    fn value_at(&self, text: &str, at: usize, loose: bool) -> Option<(usize, usize)> {
        let rest = &text[at..];
        let first = rest.chars().next()?;
        if matches!(first, '"' | '\'' | '`') {
            let start = at + 1;
            let len = text[start..]
                .bytes()
                .take(VALUE_MAX)
                .position(|b| b == first as u8 || b == b'\n')?;
            let value = &text[start..start + len];
            return self.is_value(value, true).then_some((start, start + len));
        }
        // 인증번호 [482913]
        let digit_next = rest[first.len_utf8()..].starts_with(|c: char| c.is_ascii_digit());
        let bracket = digit_next
            && (first == '[' || first == '(')
            && rest[1..]
                .trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '-')
                .starts_with([']', ')']);
        let start = at + usize::from(bracket);
        let rest = &text[start..];
        let len = rest
            .bytes()
            .take(VALUE_MAX)
            .position(|b| !b.is_ascii_graphic() || matches!(b, b'"' | b'`'))
            .unwrap_or(rest.len().min(VALUE_MAX));
        let mut value = &rest[..len];
        if let Some(tag) = value.find("</") {
            value = &value[..tag];
        }
        let value = value.trim_end_matches([',', ';', '.', ')', ']', '}', '\'']);
        // 비밀번호 2024년, 인증번호 1000건: a figure, not a value
        let unit =
            rest[value.len()..].starts_with(['년', '월', '일', '개', '회', '건', '명', '원', '자']);
        let ok = self.is_value(value, false) && !(loose && unit);
        ok.then_some((start, start + value.len()))
    }

    /// Does the name of a field say that its value is a secret?
    pub(crate) fn is_label(&self, label: &str) -> bool {
        self.field.is_match(label)
    }

    /// Could `v` be a secret, given a label that says so? `quoted`: written as
    /// a literal, so a plain word counts too.
    pub(crate) fn is_value(&self, v: &str, quoted: bool) -> bool {
        const WORDS: [&str; 16] = [
            "string",
            "password",
            "passwd",
            "secret",
            "token",
            "required",
            "optional",
            "null",
            "none",
            "true",
            "false",
            "text",
            "hidden",
            "undefined",
            "object",
            "number",
        ];
        // Something with our marker in it was judged when it was still whole.
        if v.len() < 4
            || v.contains("[REDACTED:")
            || !v.bytes().all(|b| b.is_ascii_graphic())
            || self.placeholder.is_match(v)
        {
            return false;
        }
        if !quoted && self.code.is_match(v) {
            return false;
        }
        let has = |f: fn(&u8) -> bool| v.as_bytes().iter().any(f);
        has(u8::is_ascii_digit)
            || (quoted && !WORDS.contains(&v.to_ascii_lowercase().as_str()))
            || (has(u8::is_ascii_uppercase)
                && has(u8::is_ascii_lowercase)
                && has(|b| b"!@#$%^&*+~?|".contains(b)))
    }
}

/// Every token is at least this many ASCII characters in a row.
fn has_long_ascii_run(text: &str) -> bool {
    let mut run = 0;
    text.bytes().any(|b| {
        run = if b.is_ascii_graphic() { run + 1 } else { 0 };
        run >= 18
    })
}

/// `[start]` does not continue a word. A digit may precede: it could belong to
/// a number that is about to be masked.
fn starts_word(text: &str, start: usize) -> bool {
    !text[..start].ends_with(|c: char| c.is_ascii_alphabetic())
}

/// Has a digit, both cases, or no word breaks over a long stretch:
/// `sk-loading-indicator-wrapper` has none of these.
fn looks_random(body: &str) -> bool {
    let has = |f: fn(&u8) -> bool| body.as_bytes().iter().any(f);
    has(u8::is_ascii_digit)
        || (has(u8::is_ascii_uppercase) && has(u8::is_ascii_lowercase))
        || (body.len() >= 30 && body.bytes().all(|b| b.is_ascii_alphabetic()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(text: &str) -> Vec<String> {
        let d = SecretDetector::new();
        d.find(text)
            .into_iter()
            .map(|(s, e)| text[s..e].to_owned())
            .collect()
    }

    // Prefix and body are written apart so that secret scanners do not
    // mistake this file for a leak.
    fn tokens() -> Vec<String> {
        let mixed = "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0";
        vec![
            format!("AKIA{}", "Z7QK2MNP4RST6UVW"),
            format!("sk-ant-api03-{mixed}{mixed}"),
            format!("sk-proj-{mixed}{mixed}"),
            format!("ghp_{}", &mixed[..36]),
            format!("github_pat_{mixed}{mixed}"),
            format!("glpat-{}", &mixed[..20]),
            format!("xoxb-1234567890-1234567890123-{}", &mixed[..24]),
            format!("AIza{}", &mixed[..35]),
            format!("sk_live_{}", &mixed[..24]),
            format!("npm_{}", &mixed[..36]),
            format!("hf_{}", "abCDefGHijKLmnOPqrSTuvWXyzABcdEFgh"),
            format!("eyJ{}.eyJ{}.{}", &mixed[..20], &mixed[..30], &mixed[..32]),
        ]
    }

    #[test]
    fn tokens_with_a_known_prefix() {
        for t in tokens() {
            assert_eq!(found(&t), [t.as_str()]);
            assert_eq!(found(&format!("키는 {t}입니다.")), [t.as_str()]);
            assert_eq!(found(&format!("curl -H 'X-Key: {t}' x")), [t.as_str()]);
            assert_eq!(found(&format!("x{t}")), [""; 0], "{t}");
        }
    }

    #[test]
    fn private_keys_are_taken_whole() {
        let body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\nBKcwggSjAgEAAoIBAQC7\n";
        for kind in ["", "RSA ", "EC ", "OPENSSH ", "ENCRYPTED "] {
            let pem =
                format!("-----BEGIN {kind}PRIVATE KEY-----\n{body}-----END {kind}PRIVATE KEY-----");
            assert_eq!(found(&format!("키:\n{pem}\n끝")), [pem.as_str()]);
        }
        // cut off, as in a log line
        let cut = format!("-----BEGIN PRIVATE KEY-----\n{body}");
        assert_eq!(found(&cut), [cut.trim_end()]);
        assert!(found("-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----").is_empty());
        // many openings and no end: linear, not quadratic
        let started = std::time::Instant::now();
        found(&"-----BEGIN PRIVATE KEY-----!".repeat(40_000));
        assert!(started.elapsed().as_secs() < 5);
    }

    #[test]
    fn passwords_in_urls() {
        assert_eq!(
            found("DB=postgres://app:s3cr3t@db.example.com:5432/x"),
            ["s3cr3t"]
        );
        assert_eq!(found("redis://:pw!word@10.0.0.1"), ["pw!word"]);
        assert!(found("https://example.com:8080/a@b").is_empty());
        assert!(found("postgres://app:${DB_PASSWORD}@db/x").is_empty());
    }

    #[test]
    fn labelled_values() {
        for (text, secret) in [
            ("DB_PASSWORD=Tr0ub4dor&3", "Tr0ub4dor&3"),
            ("password: hunter2", "hunter2"),
            ("password = \"hunter\"", "hunter"),
            ("{\"apiKey\": \"0f8e2c1b9a7d\"}", "0f8e2c1b9a7d"),
            ("client_secret => 'ab12cd34'", "ab12cd34"),
            (
                "aws_secret_access_key = wJalrXUtnFEMIK7MDENGbPxRfiCY",
                "wJalrXUtnFEMIK7MDENGbPxRfiCY",
            ),
            ("my password is Summer2026!", "Summer2026!"),
            ("비밀번호는 qwer1234!입니다", "qwer1234!"),
            ("비밀번호 : 8520", "8520"),
            ("계좌 비밀번호 8520이에요", "8520"),
            ("인증번호 [482913]를 입력", "482913"),
            ("OTP: 482913", "482913"),
            (
                "Authorization: Bearer 9f8e7d6c5b4a3f2e1d0c",
                "9f8e7d6c5b4a3f2e1d0c",
            ),
            ("password: (3Y4OhG+rTMe", "(3Y4OhG+rTMe"),
            ("password: w(Fqf&VkF1Ay", "w(Fqf&VkF1Ay"),
            ("\"password\": \"_e8LKigz\"", "_e8LKigz"),
            ("mysql://u:W@Oh(Dn@db.example.com", "W@Oh(Dn"),
            ("<password>hunter2</password>", "hunter2"),
        ] {
            assert_eq!(found(text), [secret], "{text}");
        }
    }

    #[test]
    fn code_and_instructions_are_not_secrets() {
        for text in [
            "password = get_password()",
            "password: str = None",
            "api_key=os.environ[\"API_KEY_2\"]",
            "apiKey: process.env.KEY_1",
            "password=${DB_PASSWORD_1}",
            "PASSWORD=<your-password-1>",
            "password: ********",
            "비밀번호: 영문, 숫자 포함 8자 이상",
            "비밀번호 2024년 변경",
            "비밀번호 오류 5회",
            "{\"password\": \"string\"}",
            "{\"required\": [\"password\"], \"type\": \"object\"}",
            "password reset link expires in 2026",
            "max_tokens: 1024",
            "the secret of success is 10 years of work",
            "password=[REDACTED:SECRET]",
            "commit 3f786850e387550fdab836ed7e6dc881de23001b",
            "class=\"sk-circle\"",
            "self: std::pin::Pin<&mut Self>, password: &'a str1",
            "password = password[:127]",
            "secret: &OkmBlock1, let secret = [0x42u8; 32]",
            "log_passwd: __u32, secret: Zeroizing<PayloadU8>",
            "[REDACTED:SECRET] : abcd1234",
            "private_key: ed25519.Ed25519PrivateKey",
        ] {
            assert_eq!(found(text), [""; 0], "{text}");
        }
    }
}

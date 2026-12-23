//! Property tests: the detector and masker must never panic on arbitrary
//! input, must report spans on UTF-8 boundaries, and masked output must not
//! contain the digits of any identifier that was found.

use std::sync::OnceLock;

use otv_core::{Detector, MaskStats, Masker, Policy};
use proptest::prelude::*;

/// Compiling the rules takes longer than using them: share one instance.
fn masker() -> &'static Masker {
    static M: OnceLock<Masker> = OnceLock::new();
    M.get_or_init(|| Masker::new(Policy::default(), None).unwrap())
}

fn detector() -> &'static Detector {
    static D: OnceLock<Detector> = OnceLock::new();
    D.get_or_init(Detector::new)
}

fn tricky_text() -> impl Strategy<Value = String> {
    // Mix of digits, separators, look-alikes, invisible chars, Hangul and emoji.
    let atoms = prop::sample::select(vec![
        "0",
        "1",
        "4",
        "9",
        "-",
        " ",
        "@",
        ".",
        "+82",
        "010",
        "900101",
        "1234567",
        "4111",
        "\u{2013}",
        "\u{FF10}",
        "\u{FF19}",
        "\u{FF0D}",
        "\u{200B}",
        "\u{00A0}",
        "\u{FEFF}",
        "계좌",
        "주민",
        "\t",
        "/",
        " - ",
        "\\u0030",
        "\\ud64d\\uae38\\ub3d9",
        "\\",
        "\"name\": \"",
        "\u{1112}\u{1169}\u{11BC}",
        "\u{200E}",
        "1.",
        "password=",
        "비밀번호 ",
        "Bearer ",
        "ghp_",
        "aB3dE6gH9jK2",
        "://a:",
        "-----BEGIN PRIVATE KEY-----",
        "-----END PRIVATE KEY-----",
        "\n",
        "'",
        "[",
        "여권",
        "면허",
        "사업자",
        "서울",
        "M",
        "D",
        "123A4567",
        "12345678",
        "11-20-123456-01",
        "12-123456-01",
        "120-81-57465",
        "홍길동",
        "😀",
        "a",
        "x.kr",
        "\u{0301}",
    ]);
    prop::collection::vec(atoms, 0..60).prop_map(|v| v.concat())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn scan_never_panics_and_spans_are_char_boundaries(text in tricky_text()) {
        for f in detector().scan(&text) {
            prop_assert!(f.start < f.end && f.end <= text.len());
            prop_assert!(text.is_char_boundary(f.start) && text.is_char_boundary(f.end));
        }
    }

    #[test]
    fn masking_is_idempotent(text in tricky_text()) {
        let m = masker();
        let once = m.mask_text(&text, &mut MaskStats::new());
        let mut st = MaskStats::new();
        let twice = m.mask_text(&once, &mut st);
        prop_assert_eq!(&once, &twice, "masked output still contained detectable identifiers");
        prop_assert!(st.is_empty());
    }

    #[test]
    fn arbitrary_unicode_never_panics(text in "\\PC{0,200}") {
        let m = masker();
        let _ = m.mask_text(&text, &mut MaskStats::new());
    }
}

/// Minimal failing inputs proptest found during review, kept as fixed cases.
#[test]
fn regressions_found_by_proptest() {
    let m = masker();
    for text in [
        "계좌9001010900101\u{2013}+82+82+82+82900101010", // marker lent account context
        "계좌123456700\u{FF10}-041110주민411100\u{a0}900101900101", // window shifted after masking
        "\u{FF0D}0101234567-@x.kr",                       // phone inside an e-mail token
        "계좌900101900101+820104111010",                  // "+82" right after digits
        "계좌900101\u{2013}900101-01012345670",           // greedy account swallowed by phone
        "password=@-----BEGIN PRIVATE KEY-----0",         // marker lent the rest a digit
        "010900101\u{FF10}-9001011234567-",               // greedy RRN candidate hid a real one
    ] {
        let once = m.mask_text(text, &mut MaskStats::new());
        let mut st = MaskStats::new();
        assert_eq!(m.mask_text(&once, &mut st), once, "{text:?}");
        assert!(st.is_empty(), "{text:?} -> {once:?}");
    }
}

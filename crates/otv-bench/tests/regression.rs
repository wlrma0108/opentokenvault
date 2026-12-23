//! CI gate: detector quality must not regress on the fixed-seed corpus.

use otv_bench::{corpus, evaluate};
use otv_core::{Detector, PiiKind};

#[test]
fn precision_and_recall_floors() {
    let r = evaluate(&Detector::new(), &corpus(20261214, 1000));
    for (kind, c) in &r.per_kind {
        assert!(
            c.recall() >= 0.995,
            "{kind:?} recall {:.4} < 0.995",
            c.recall()
        );
        assert!(
            c.precision() >= 0.98,
            "{kind:?} precision {:.4} < 0.98",
            c.precision()
        );
    }
    // structural hard negatives must produce zero false positives
    for src in [
        "neg_bad_date_rrn",
        "neg_luhn_fail_card",
        "neg_business_number",
        "neg_account",
        "neg_order_id",
        "neg_misc",
        "mixed",
    ] {
        assert_eq!(
            r.fp_by_source.get(src).copied().unwrap_or(0),
            0,
            "false positives from {src}"
        );
    }
    assert!(r.per_kind[&PiiKind::Phone].fp == 0);
    // Unicode look-alikes (dashes, fullwidth, zero-width, NBSP, +82) must not bypass detection
    assert!(
        r.recall_by_source["evasion"].recall() >= 0.995,
        "evasion recall {:.4}",
        r.recall_by_source["evasion"].recall()
    );
}

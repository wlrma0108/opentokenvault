//! `otv-bench [per_class] [seed] [--json]`

use otv_bench::{corpus, evaluate, markdown};
use otv_core::Detector;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let json = args.iter().any(|a| a == "--json");
    let nums: Vec<u64> = args.iter().filter_map(|a| a.parse().ok()).collect();
    let per_class = nums.first().copied().unwrap_or(2000) as usize;
    let seed = nums.get(1).copied().unwrap_or(20261214);

    let c = corpus(seed, per_class);
    let d = Detector::new();
    let _warmup = evaluate(&d, &c[..c.len().min(500)]);
    let r = evaluate(&d, &c);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&r).expect("serializable")
        );
        return;
    }
    println!(
        "corpus: {} samples, {} KiB, seed {seed}\n",
        r.samples,
        r.bytes / 1024
    );
    print!("{}", markdown(&r));
    println!("\nthroughput: {:.1} MiB/s ({:?})", r.mib_per_s(), r.elapsed);
    println!("\nrecall by source:\n");
    for (src, c) in &r.recall_by_source {
        println!("- {src}: {:.4} ({}/{})", c.recall(), c.tp, c.tp + c.fn_);
    }
    println!("\nfalse positives by source: `{:?}`\n", r.fp_by_source);
    for m in &r.examples {
        println!("- {} {:?} [{}] `{}`", m.what, m.kind, m.source, m.snippet);
    }
}

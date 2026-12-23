//! `otv-scan`: run the detectors over JSON Lines, for evaluation against
//! external datasets (see `bench/external/`).
//!
//! stdin: one JSON object per line with a `"text"` string (other fields are
//! echoed back). stdout: the same object plus `"findings"`, each
//! `{kind, start, end}` with **character** (Unicode scalar) offsets, so
//! Python and other tools can compare spans without byte arithmetic.

use std::io::{self, BufRead, BufWriter, Write};

use otv_core::Detector;
use serde_json::{json, Value};

fn main() -> io::Result<()> {
    let d = Detector::new();
    let stdin = io::stdin();
    let mut out = BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let mut obj: Value = serde_json::from_str(&line)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let text = obj["text"].as_str().unwrap_or_default().to_owned();
        let findings: Vec<Value> = d
            .scan(&text)
            .into_iter()
            .map(|f| {
                let start = text[..f.start].chars().count();
                let end = start + text[f.start..f.end].chars().count();
                json!({ "kind": f.kind, "start": start, "end": end })
            })
            .collect();
        obj["findings"] = Value::Array(findings);
        serde_json::to_writer(&mut out, &obj)?;
        out.write_all(b"\n")?;
    }
    out.flush()
}

"""Name recall split by the shape of the gold name (KLUE dev).

  python name_breakdown.py <phase> [--otv PATH]

KLUE `PS` spans include foreign names in Hangul (디카프리오), groups
(소녀시대), single letters (A, B) and bare surnames (박 대통령). A detector
aimed at Korean customer records should be judged mostly on Korean-shaped
names, but both numbers are reported.
"""

import argparse
import json
import re

from evaluate import HERE, load, overlaps, run_otv, run_presidio

SRC = (HERE.parents[1] / "crates/otv-core/src/names.rs").read_text()
SURNAMES = set(re.search(r'const SURNAMES: &str = "(.*?)";', SRC, re.S).group(1).replace("\\\n", "").split("|"))


def shape(name):
    if not all("가" <= c <= "힣" for c in name):
        return "non-Hangul (A, SG워너비, 벤 애플렉)"
    if len(name) == 1:
        return "surname only (박 대통령)"
    if len(name) in (2, 3) and name[0] in SURNAMES or len(name) == 4 and name[:2] in SURNAMES:
        return "Korean-shaped (surname + given)"
    return "other Hangul (디카프리오, 보아)"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("phase")
    ap.add_argument("--otv", default=str(HERE.parents[1] / "target/release/otv-scan"))
    ap.add_argument("--systems", default="otv,presidio")
    a = ap.parse_args()
    rows = load(HERE / "out" / a.phase / "names.jsonl")
    table = {}
    for sysname in a.systems.split(","):
        preds = run_otv(rows, a.otv)[0] if sysname == "otv" else run_presidio(rows)[0]
        for r, pred in zip(rows, preds):
            p = [x for x in pred if x["kind"] == "name"]
            for g in r["gold"]:
                k = shape(r["text"][g["start"] : g["end"]])
                c = table.setdefault(k, {}).setdefault(sysname, [0, 0])
                c[0] += any(overlaps(g, x) for x in p)
                c[1] += 1
    print("| gold name shape | n | " + " | ".join(a.systems.split(",")) + " |")
    print("|---|---:|" + "---:|" * len(a.systems.split(",")))
    for k, v in sorted(table.items(), key=lambda kv: -next(iter(kv[1].values()))[1]):
        n = next(iter(v.values()))[1]
        print(f"| {k} | {n} | " + " | ".join(f"{v[s][0] / v[s][1]:.3f}" for s in a.systems.split(",")) + " |")
    (HERE / "out" / a.phase / "name_breakdown.json").write_text(json.dumps(table, ensure_ascii=False))


if __name__ == "__main__":
    main()

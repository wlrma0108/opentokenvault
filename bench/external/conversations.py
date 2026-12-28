"""Score OTV on text that looks like what a bank would send: Korean dialogues
with annotated personal data (KDPII) and a card issuer's financial Q&A.

  python conversations.py dev|blind [--otv PATH] [--out FILE] [--show] [--check]

Even-numbered documents are `dev`: rules may be tuned on them. Odd ones are
`blind` and are only scored.

  KDPII      share of values with every digit (names: every letter) masked, and
             the precision of `name` (people, nicknames and IDs count as names)
  BC Card    precision of `name`: a finding counts as a person if it is in
             bccard_people.txt, which was judged by hand from OTV's findings
"""

import argparse
import json
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATA = HERE / "data"
PEOPLE = {"PS_NAME", "PS_NICKNAME", "PS_ID"}
NUMBERS = ["QT_ACCOUNT_NUMBER", "QT_CARD_NUMBER", "QT_PHONE", "QT_MOBILE", "QT_RESIDENT_NUMBER",
           "QT_ALIEN_NUMBER", "QT_DRIVER_NUMBER", "QT_PASSPORT_NUMBER"]

# a little under the blind numbers in RESULTS.md
FLOORS = {"QT_ACCOUNT_NUMBER": 0.97, "QT_CARD_NUMBER": 0.92, "QT_MOBILE": 0.99, "PS_NAME": 0.38, "KDPII name precision": 0.76, "BC Card name precision": 0.76}


def kdpii(parity):
    """Whole dialogues, one turn per line. Yield (text, [(start, end, label)])."""
    for doc in json.load(open(DATA / "kdpii.json", encoding="utf-8"))[parity::2]:
        text, gold = "", []
        for s in doc["sentence"]:
            text += f"{s['pid']}: "
            for p in s["PNE"]:
                at = p["begin"] if s["form"][p["begin"] : p["end"]] == p["form"] else s["form"].find(p["form"])
                if at >= 0:
                    gold.append((len(text) + at, len(text) + at + len(p["form"]), p["label"]))
            text += s["form"] + "\n"
        yield text, gold


def bccard(parity):
    with open(DATA / "bccard_qna.jsonl", encoding="utf-8") as f:
        for r in [json.loads(line) for line in f][parity::2]:
            yield r["instruction"] + "\n" + r["output"]


def scan(binary, texts):
    payload = "".join(json.dumps({"text": t}, ensure_ascii=False) + "\n" for t in texts)
    p = subprocess.run([binary], input=payload.encode(), capture_output=True, check=True)
    # not splitlines(): the texts contain U+2028
    return [json.loads(line)["findings"] for line in p.stdout.decode().split("\n") if line]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("phase", choices=["dev", "blind"])
    ap.add_argument("--otv", default=str(HERE.parents[1] / "target/release/otv-scan"))
    ap.add_argument("--out")
    ap.add_argument("--check", action="store_true", help="fail if a score is under its floor (CI)")
    ap.add_argument("--show", action="store_true", help="print misses and false positives (dev only)")
    a = ap.parse_args()
    if a.show and a.phase == "blind":
        ap.error("--show would spoil the blind half")
    parity = int(a.phase == "blind")
    results = {}

    rows = list(kdpii(parity))
    n, hit, tp, fp = Counter(), Counter(), 0, Counter()
    missed = defaultdict(list)
    for (text, gold), found in zip(rows, scan(a.otv, [t for t, _ in rows]), strict=True):
        covered = {i for f in found for i in range(f["start"], f["end"])}
        for s, e, label in gold:
            if label not in NUMBERS and label != "PS_NAME":
                continue
            need = [i for i in range(s, e) if (text[i].isdigit() if label in NUMBERS else text[i].isalnum())]
            n[label] += 1
            if all(i in covered for i in need):
                hit[label] += 1
            else:
                missed[label].append(text[max(0, s - 30) : e + 12].replace("\n", "/"))
        for f in found:
            if f["kind"] == "name":
                if any(s < f["end"] and f["start"] < e and label in PEOPLE for s, e, label in gold):
                    tp += 1
                else:
                    fp[text[f["start"] : f["end"]]] += 1
    results["kdpii_recall"] = {k: hit[k] / n[k] for k in n}
    results["kdpii_name_precision"] = tp / (tp + fp.total())

    people = set((HERE / "bccard_people.txt").read_text(encoding="utf-8").split())
    texts = list(bccard(parity))
    kinds, names, changed = Counter(), Counter(), 0
    for text, found in zip(texts, scan(a.otv, texts), strict=True):
        changed += bool(found)
        for f in found:
            kinds[f["kind"]] += 1
            if f["kind"] == "name":
                names[text[f["start"] : f["end"]]] += 1
    real = sum(c for w, c in names.items() if w in people)
    results["bccard"] = {"name_precision": real / max(1, names.total()), "people": real, "names": names.total(),
                         "changed": changed / len(texts), "kinds": dict(kinds)}
    print(json.dumps(results, ensure_ascii=False, indent=1))
    if a.show:
        for k, v in missed.items():
            print(k, len(v), v[:12])
        print("KDPII", fp.most_common(80))
        print("BC", [(w, c) for w, c in names.most_common(200) if w not in people])
    if a.check:
        got = {**results["kdpii_recall"], "KDPII name precision": results["kdpii_name_precision"],
               "BC Card name precision": results["bccard"]["name_precision"]}
        bad = [f"{k}: {got[k]:.3f} (floor {floor})" for k, floor in FLOORS.items() if got[k] < floor]
        print("\n".join(bad) or "conversation floors OK")
        raise SystemExit(bool(bad))
    if a.out:
        Path(a.out).write_text(json.dumps(results, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()

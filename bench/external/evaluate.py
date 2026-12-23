"""Score OpenTokenVault and baselines on the sets made by build_sets.py.

  python evaluate.py <phase> [--otv PATH] [--systems otv,presidio,koreanpii]
                     [--label NAME]

Writes out/<phase>/results-<label>.json and prints a Markdown summary.

Matching is span overlap within a category: a prediction of category c is a
true positive if it overlaps a gold span of category c. "leak-free" counts a
gold span as protected only if every one of its characters is covered by
some prediction of ANY category, which is what matters for a masking proxy.
"""

import argparse
import json
import subprocess
import sys
import time
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
IDS = ["passport", "driver_license", "business_number"]
# korean-pii detection type -> our category
KOREANPII_MAP = {k: k for k in ["rrn", "card", "phone", "email", "account", "passport", "driver_license"]}
KOREANPII_MAP["business"] = "business_number"

# ---------------------------------------------------------------- systems


def run_otv(rows, binary):
    payload = "".join(json.dumps({"i": i, "text": r["text"]}, ensure_ascii=False) + "\n" for i, r in enumerate(rows))
    t = time.perf_counter()
    p = subprocess.run([binary], input=payload.encode(), capture_output=True, check=True)
    dt = time.perf_counter() - t
    out = [None] * len(rows)
    for line in p.stdout.decode().splitlines():
        o = json.loads(line)
        out[o["i"]] = [
            {"kind": {"card_number": "card", "account_number": "account"}.get(f["kind"], f["kind"]), "start": f["start"], "end": f["end"]}
            for f in o["findings"]
        ]
    return out, dt


PRESIDIO_MAP = {
    "KR_RRN": "rrn",
    "KR_FRN": "rrn",
    "CREDIT_CARD": "card",
    "PHONE_NUMBER": "phone",
    "EMAIL_ADDRESS": "email",
    "PERSON": "name",
    "LOCATION": "address",
    "KR_PASSPORT": "passport",
    "KR_DRIVER_LICENSE": "driver_license",
    "KR_BRN": "business_number",
}


def presidio_engine():
    from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
    from presidio_analyzer.nlp_engine import NlpEngineProvider
    from presidio_analyzer.predefined_recognizers import (
        CreditCardRecognizer,
        EmailRecognizer,
        PhoneRecognizer,
    )

    nlp = NlpEngineProvider(
        nlp_configuration={
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "ko", "model_name": "ko_core_news_sm"}],
            "ner_model_configuration": {
                "model_to_presidio_entity_mapping": {"PS": "PERSON", "LC": "LOCATION"},
                "low_confidence_score_multiplier": 1.0,
                "low_score_entity_names": [],
            },
        }
    ).create_engine()
    reg = RecognizerRegistry(supported_languages=["ko"])
    reg.load_predefined_recognizers(languages=["ko"], nlp_engine=nlp)
    # Korea-specific recognizers ship with Presidio but are not enabled by
    # default; enable them so the baseline gets its best shot.
    from presidio_analyzer.predefined_recognizers import (
        KrBrnRecognizer,
        KrDriverLicenseRecognizer,
        KrFrnRecognizer,
        KrPassportRecognizer,
        KrRrnRecognizer,
    )

    for recognizer in (KrRrnRecognizer, KrFrnRecognizer, KrPassportRecognizer, KrDriverLicenseRecognizer, KrBrnRecognizer):
        reg.add_recognizer(recognizer())
    reg.add_recognizer(EmailRecognizer(supported_language="ko"))
    reg.add_recognizer(CreditCardRecognizer(supported_language="ko"))
    reg.add_recognizer(PhoneRecognizer(supported_language="ko", supported_regions=("KR",)))
    return AnalyzerEngine(registry=reg, nlp_engine=nlp, supported_languages=["ko"])


def run_presidio(rows, threshold=0.0):
    eng = presidio_engine()
    out = []
    t = time.perf_counter()
    for r in rows:
        res = eng.analyze(text=r["text"], language="ko", score_threshold=threshold)
        out.append(
            [{"kind": PRESIDIO_MAP[x.entity_type], "start": x.start, "end": x.end} for x in res if x.entity_type in PRESIDIO_MAP]
        )
    return out, time.perf_counter() - t


def run_koreanpii(rows):
    import korean_pii

    out = []
    t = time.perf_counter()
    for r in rows:
        out.append(
            [
                {"kind": KOREANPII_MAP[d.type], "start": d.start, "end": d.end}
                for d in korean_pii.detect(r["text"])
                if d.type in KOREANPII_MAP
            ]
        )
    return out, time.perf_counter() - t


# ---------------------------------------------------------------- scoring


def overlaps(a, b):
    return a["start"] < b["end"] and b["start"] < a["end"]


def score(rows, preds, categories):
    """Per-category TP/FP/FN plus leak-free recall and per-`sub` recall."""
    c = {k: Counter() for k in categories}
    sub = defaultdict(Counter)
    fps = defaultdict(list)
    misses = defaultdict(list)
    for r, pred in zip(rows, preds):
        for k in categories:
            gold = [g for g in r["gold"] if g["kind"] == k]
            p = [x for x in pred if x["kind"] == k]
            for g in gold:
                hit = any(overlaps(g, x) for x in p)
                covered = all(any(x["start"] <= i < x["end"] for x in pred) for i in range(g["start"], g["end"]))
                c[k]["tp" if hit else "fn"] += 1
                c[k]["leakfree"] += covered
                s = g.get("sub", k)
                sub[s]["n"] += 1
                sub[s]["hit"] += hit
                if not hit and len(misses[k]) < 15:
                    misses[k].append(r["text"][g["start"] : g["end"]])
            for x in p:
                if not any(overlaps(x, g) for g in gold):
                    c[k]["fp"] += 1
                    if len(fps[k]) < 40:
                        fps[k].append({"id": r["id"], "span": r["text"][x["start"] : x["end"]], "text": r["text"][:160]})
    return {
        "counts": {k: dict(v) for k, v in c.items()},
        "sub_recall": {k: dict(v) for k, v in sub.items()},
        "fp_examples": dict(fps),
        "miss_examples": dict(misses),
    }


def prf(cnt):
    tp, fp, fn = cnt.get("tp", 0), cnt.get("fp", 0), cnt.get("fn", 0)
    p = tp / (tp + fp) if tp + fp else float("nan")
    r = tp / (tp + fn) if tp + fn else float("nan")
    return p, r


def leaks(rows, binary):
    """Per form and kind: how many values are still readable in what the proxy
    would send. Undoes escapes and jamo first, as the receiver would."""
    payload = "".join(json.dumps(r["body"], ensure_ascii=False) + "\n" for r in rows)
    p = subprocess.run([binary, "--json"], input=payload.encode(), capture_output=True, check=True)
    out = {}
    for r, line in zip(rows, p.stdout.decode().splitlines(), strict=True):
        sent = json.loads(line)
        for m in (sent or {}).get("messages", []):
            for c in m.get("tool_calls", []):
                c["function"]["arguments"] = json.loads(c["function"]["arguments"])
        sent = unicodedata.normalize("NFC", json.dumps(sent, ensure_ascii=False))
        for kind, value in r["gold"].items():
            c = out.setdefault(r["form"], {}).setdefault(kind, {"n": 0, "leaked": 0})
            c["n"] += 1
            c["leaked"] += json.dumps(value, ensure_ascii=False)[1:-1] in sent
    return out


def load(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(l) for l in f]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("phase")
    ap.add_argument("--otv", default=str(HERE.parents[1] / "target/release/otv-scan"))
    ap.add_argument("--systems", default="otv,presidio,koreanpii")
    ap.add_argument("--label", default="run")
    ap.add_argument("--sets", default="inject,ids,names,nsmc,forms,secrets,roles")
    a = ap.parse_args()
    d = HERE / "out" / a.phase
    results = {}
    for setname in a.sets.split(","):
        rows = load(d / f"{setname}.jsonl")
        if setname == "forms":  # the proxy's own path, so OTV only
            results["forms/otv"] = leaks(rows, a.otv)
            print(f"\n## forms / otv: share of values still readable ({len(rows)} bodies)")
            for form, kinds in results["forms/otv"].items():
                print(f"  {form:12s}", {k: round(c["leaked"] / c["n"], 3) for k, c in kinds.items()})
            continue
        cats = {
            "inject": ["rrn", "phone", "card", "email", "address"],
            "ids": IDS,
            "secrets": ["secret"],
            "names": ["name"],
            "roles": ["name"],
            # names are everywhere in movie reviews and NSMC has no labels for
            # them; name quality is measured on KLUE (which also contains
            # NSMC-sourced sentences, annotated)
            "nsmc": ["rrn", "phone", "card", "email", "account", "address", "secret", *IDS],
        }[setname.split("_")[0]]
        for sysname in a.systems.split(","):
            if sysname == "otv":
                preds, dt = run_otv(rows, a.otv)
            elif sysname == "presidio":
                preds, dt = run_presidio(rows)
            elif sysname == "koreanpii":
                preds, dt = run_koreanpii(rows)
            else:
                sys.exit(f"unknown system {sysname}")
            s = score(rows, preds, cats)
            s["seconds"] = dt
            s["rows"] = len(rows)
            s["chars"] = sum(len(r["text"]) for r in rows)
            results[f"{setname}/{sysname}"] = s
            print(f"\n## {setname} / {sysname}  ({len(rows)} rows, {dt:.1f}s)")
            for k, v in s["counts"].items():
                p, r = prf(v)
                n = v.get("tp", 0) + v.get("fn", 0)
                lf = v.get("leakfree", 0) / n if n else float("nan")
                print(f"  {k:8s} P={p:.4f} R={r:.4f} leak-free={lf:.4f} tp={v.get('tp',0)} fp={v.get('fp',0)} fn={v.get('fn',0)}")
            if setname == "secrets":
                missed = {k: f"{v['hit']}/{v['n']}" for k, v in s["sub_recall"].items() if v["hit"] < v["n"]}
                print(f"  {len(s['sub_recall']) - len(missed)} of {len(s['sub_recall'])} kinds always found; others:", missed)
            if setname in ("inject", "ids"):
                print("  sub-recall:", {k: round(v["hit"] / v["n"], 4) for k, v in s["sub_recall"].items()})
    out = d / f"results-{a.label}.json"
    out.write_text(json.dumps(results, ensure_ascii=False, indent=1))
    print(f"\nwrote {out}")


if __name__ == "__main__":
    main()

"""Learn the name detector's data tables from the KLUE-NER *train* split
(and, for KNOWN_WORDS, the NSMC *train* split).

  python tune_names.py [--half a|b|all] [--otv PATH]

Writes crates/otv-core/src/names_data.rs with

  GIVEN_NAMES  two-syllable given names seen in train PS spans of the form
               surname + given name (e.g. 김태희 -> 태희), count >= 2
  LEFT_WORDS   words right before a candidate that mark it as a person
               (배우, 가수, ...): >= 6 candidates, >= 85% of them PS
  SYL_FIRST / SYL_SECOND / SYL_BIAS / SYL_UNSEEN
               naive-Bayes log-odds that a bare 3-syllable word starting
               with a surname is a person, from its 2nd and 3rd syllable
  KNOWN_WORDS  surname-initial words of ordinary text, so that "고객 정보를" is
               not read as a customer called 정보를: >= 2 uses in KLUE and
               NSMC, at most 25% of the KLUE ones in a person name
  STOP_WORDS   strings the context rules reported on train that the KLUE
               annotators never tagged as a person (count >= 2)

--half a learns from even-numbered train sentences only, so the effect can
be measured on the odd half (names_b) without the dev split. The committed
tables use --half all. The KLUE *dev* split is never read here.
"""

import argparse
import json
import math
import re
import subprocess
from collections import Counter
from pathlib import Path

from build_sets import DATA, read_klue

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = ROOT / "crates/otv-core/src/names_data.rs"

MIN_GIVEN = 2
SURNAMES_2 = {"남궁", "황보", "제갈", "선우", "독고", "사공", "서문", "동방"}


def is_hangul(s):
    return all("가" <= c <= "힣" for c in s)


# single source of truth: the Rust constants
_SRC = (ROOT / "crates/otv-core/src/names.rs").read_text()
SURNAMES = set(re.search(r'const SURNAMES: &str = "(.*?)";', _SRC, re.S).group(1).replace("\\\n", "").split("|"))
PARTICLES = set(re.search(r'const PARTICLES: &str = "(.*?)";', _SRC).group(1))
LEFT_MIN, LEFT_PREC = 6, 0.85
ROLE_THRESHOLD = float(re.search(r"const ROLE_THRESHOLD: f32 = (.*?);", _SRC).group(1))
SYL_ALPHA, SYL_VOCAB = 1.0, 3000


def tokens(text):
    return [(m.start(), m.group()) for m in re.finditer(r"\S+", text)]


def ps_starts(spans):
    return {s for s, e, t in spans if t == "PS"}


def learn_left(sentences):
    """Previous word -> share of surname-initial candidates that are PS."""
    seen, pos = Counter(), Counter()
    for text, spans in sentences:
        starts = ps_starts(spans)
        toks = tokens(text)
        for k in range(1, len(toks)):
            (ps, pw), (st, tok) = toks[k - 1], toks[k]
            if ps + len(pw) + 1 != st or not is_hangul(tok[:2]) or len(tok) < 2 or tok[0] not in SURNAMES:
                continue
            seen[pw] += 1
            pos[pw] += st in starts
    return sorted(w for w, c in seen.items() if c >= LEFT_MIN and pos[w] / c >= LEFT_PREC)


def learn_syllables(sentences):
    """Bare 3-syllable candidates (surname + 2, then end/space/particle)."""
    p1, p2, n1, n2 = Counter(), Counter(), Counter(), Counter()
    np_ = nn = 0
    for text, spans in sentences:
        gold = [(s, e) for s, e, t in spans if t == "PS"]
        for st, tok in tokens(text):
            if len(tok) < 3 or not is_hangul(tok[:3]) or tok[0] not in SURNAMES:
                continue
            if len(tok) > 3 and is_hangul(tok[3]) and tok[3] not in PARTICLES:
                continue
            if any(s <= st < e for s, e in gold):
                p1[tok[1]] += 1
                p2[tok[2]] += 1
                np_ += 1
            else:
                n1[tok[1]] += 1
                n2[tok[2]] += 1
                nn += 1
    a, v = SYL_ALPHA, SYL_VOCAB
    lo = lambda pc, pn: math.log((pc + a) / (np_ + a * v)) - math.log((pn + a) / (nn + a * v))
    first = {c: lo(p1[c], n1[c]) for c in set(p1) | set(n1) if p1[c] + n1[c] >= 3}
    second = {c: lo(p2[c], n2[c]) for c in set(p2) | set(n2) if p2[c] + n2[c] >= 3}
    return first, second, math.log(np_ / nn), lo(0, 0)


ENDINGS = sorted(
    "으로 에서 에게 까지 부터 처럼 보다 이나 이고 이다 입니다 하고 라고 에는 에도 으로는 에서는 이라 만 도 는 은 이 가 을 를 의 에 와 과 로 "
    "들 들이 들은 들의 적 적인 하는 한 할 된 되는 하여 해 했다 합니다".split(),
    key=len, reverse=True)


def learn_known(sentences, reviews, score):
    """Two- and three-syllable words, with and without a particle."""
    used, ps = Counter(), Counter()

    def add(text, gold):
        for st, tok in tokens(text):
            m = re.match("[가-힣]+", tok)
            if not m or tok[0] not in SURNAMES:
                continue
            word = m.group()
            forms = {word} | {word[: -len(e)] for e in ENDINGS if word.endswith(e)}
            for w in forms:
                if len(w) in (2, 3):
                    (ps if any(s <= st < e for s, e in gold) else used)[w] += 1

    for text, spans in sentences:
        add(text, [(s, e) for s, e, t in spans if t == "PS"])
    for text in reviews:
        add(text, [])
    known = {w for w, c in used.items() if c >= 2 and ps[w] <= c / 4}
    # words the syllable model rejects by itself (names.rs ROLE_THRESHOLD)
    # need no entry
    return sorted(w for w in known if len(w) == 2 or score(w[1:]) > ROLE_THRESHOLD)


def cargo_build():
    subprocess.run(["cargo", "build", "--release", "-q", "-p", "otv-bench"], cwd=ROOT, check=True)


def write(t, half):
    q = lambda xs: "&[\n" + "".join(f'    "{x}",\n' for x in xs) + "]"
    w = lambda d: "&[\n" + "".join(f"    ('{c}', {v:.4f}),\n" for c, v in sorted(d.items())) + "]"
    OUT.write_text(
        "// @generated by bench/external/tune_names.py from the KLUE-NER v1.1 train split\n"
        f"// (CC BY-SA 4.0, https://github.com/KLUE-benchmark/KLUE), half={half}. Do not edit.\n\n"
        "/// Two-syllable Korean given names observed in annotated person names.\n"
        f"pub(crate) const GIVEN_NAMES: &[&str] = {q(t['names'])};\n\n"
        "/// Words that, right before a surname-initial word, mark it as a person.\n"
        f"pub(crate) const LEFT_WORDS: &[&str] = {q(t['left'])};\n\n"
        "/// Log-odds contribution of the 2nd syllable of a bare 3-syllable candidate.\n"
        f"pub(crate) const SYL_FIRST: &[(char, f32)] = {w(t['first'])};\n\n"
        "/// Log-odds contribution of the 3rd syllable.\n"
        f"pub(crate) const SYL_SECOND: &[(char, f32)] = {w(t['second'])};\n\n"
        "/// Prior log-odds and the contribution of a syllable not in the tables.\n"
        f"pub(crate) const SYL_BIAS: f32 = {t['bias']:.4f};\n"
        f"pub(crate) const SYL_UNSEEN: f32 = {t['unseen']:.4f};\n\n"
        "/// Words of ordinary text (KLUE and NSMC train) that begin like a surname.\n"
        f"pub(crate) const KNOWN_WORDS: &[&str] = {q(t['known'])};\n\n"
        "/// Strings the context rules matched that annotators never tagged as a person.\n"
        f"pub(crate) const STOP_WORDS: &[&str] = {q(t['stop'])};\n"
    )


def learn(sentences, otv, half):
    gold_strings = Counter()
    given = Counter()
    for text, spans in sentences:
        for s, e, t in spans:
            if t != "PS":
                continue
            name = text[s:e]
            gold_strings[name] += 1
            if not is_hangul(name):
                continue
            if len(name) == 4 and name[:2] in SURNAMES_2:
                given[name[2:]] += 1
            elif len(name) == 3:
                given[name[1:]] += 1
    names = sorted(g for g, c in given.items() if c >= MIN_GIVEN)
    first, second, bias, unseen = learn_syllables(sentences)
    with open(DATA / "nsmc_train.txt", encoding="utf-8") as f:
        reviews = [c[1] for c in (line.rstrip("\n").split("\t") for line in f) if len(c) > 1]
    score = lambda g: bias + first.get(g[0], unseen) + second.get(g[1], unseen)
    t = {"known": learn_known(sentences, reviews, score), "names": names, "left": learn_left(sentences), "first": first, "second": second,
         "bias": bias, "unseen": unseen, "stop": []}
    # false positives of the rules with an empty stop list
    write(t, half)
    cargo_build()
    payload = "".join(json.dumps({"i": i, "text": t}, ensure_ascii=False) + "\n" for i, (t, _) in enumerate(sentences))
    p = subprocess.run([otv], input=payload.encode(), capture_output=True, check=True)
    fp = Counter()
    for line in p.stdout.decode().splitlines():
        o = json.loads(line)
        text, spans = sentences[o["i"]]
        gold = [(s, e) for s, e, t in spans if t == "PS"]
        for f in o["findings"]:
            if f["kind"] != "name":
                continue
            if not any(f["start"] < e and s < f["end"] for s, e in gold):
                fp[text[f["start"] : f["end"]]] += 1
    stop = sorted(w for w, c in fp.items() if c >= 2 and gold_strings[w] == 0 and len(w) >= 2)
    t["stop"] = stop
    write(t, half)
    cargo_build()
    return t


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--half", default="all", choices=["a", "b", "all"])
    ap.add_argument("--otv", default=str(ROOT / "target/release/otv-scan"))
    a = ap.parse_args()
    train = list(read_klue(DATA / "klue_ner_train.tsv"))
    if a.half == "a":
        train = train[0::2]
    elif a.half == "b":
        train = train[1::2]
    t = learn(train, a.otv, a.half)
    print(f"{len(t['names'])} given names, {len(t['left'])} left words {t['left']}, "
          f"{len(t['first'])}+{len(t['second'])} syllable weights, {len(t['stop'])} stop words -> {OUT}")


if __name__ == "__main__":
    main()

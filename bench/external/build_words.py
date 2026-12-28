"""Build crates/otv-core/src/words.txt: ordinary words that begin like a surname.

  python build_words.py

Source: mecab-ko-dic 2.1.1 (Apache-2.0), a morphological dictionary. The name
detector uses the list to tell "부동산 시장" (a market) from "박원순 시장" (a
mayor). One word of two or three syllables per line, sorted.
endings.txt has the two-syllable particles and verb endings, and nouns.txt the
words that are nouns in everyday use, so that "조정은" (an adjustment is) is not
read as a person called 정은.
"""

import csv
import io
import re
import tarfile
from collections import Counter
from pathlib import Path

from build_sets import DATA, read_klue
from conversations import bccard

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = ROOT / "crates/otv-core/src/words.txt"
_SRC = (ROOT / "crates/otv-core/src/names.rs").read_text()
SURNAMES = set(re.search(r'const SURNAMES: &str = "(.*?)";', _SRC, re.S).group(1).replace("\\\n", "").split("|"))
OLDER = set(re.search(r'const OLDER_GIVEN: &str = "(.*?)";', _SRC).group(1).split("|"))
GIVEN = set(re.findall(r'"(..)"', re.search(r"GIVEN_NAMES.*?\];", (ROOT / "crates/otv-core/src/names_data.rs").read_text(), re.S).group()))
PERSONS = ["Person", "Person-actor"]
# particles and verb endings: "하잖아" and "형이라" are no names
ENDINGS = ["J", "EC", "EF"]
NOUNS = ROOT / "crates/otv-core/src/nouns.txt"
END = ROOT / "crates/otv-core/src/endings.txt"
FILES = ["NNG", "NNB", "NNBC", "NP", "NR", "MAG", "MAJ", "MM", "IC", "XR", "CoinedWord", "Foreign", "Place", "Inflect", "VA", "VV"]


def common_nouns(words):
    """Two-syllable dictionary words that running text uses as nouns: seen at
    least five times before 을/를/의/에서/으로, and at least five times as often
    as a KLUE annotator tagged a person beginning with them. Read from tuning
    data only (KLUE train, NSMC train, the even half of the BC Card Q&A)."""
    noun, person = Counter(), Counter()
    use = re.compile("(?<![가-힣])([가-힣]{2})(?:을|를|의|에서|으로)(?![가-힣])")
    for text, spans in read_klue(DATA / "klue_ner_train.tsv"):
        noun.update(m[1] for m in use.finditer(text) if not any(s <= m.start() < e and t == "PS" for s, e, t in spans))
        person.update(text[s : s + 2] for s, e, t in spans if t == "PS" and e - s == 3)
    for text in [*bccard(0), (DATA / "nsmc_train.txt").read_text(encoding="utf-8")]:
        noun.update(m[1] for m in use.finditer(text))
    return {w for w, n in noun.items() if w in words and n >= 5 and n >= 5 * person[w]}


def main():
    words, persons, endings = set(), set(), set()
    with tarfile.open(HERE / "data/mecab-ko-dic.tar.gz") as tar:
        for m in tar:
            stem = Path(m.name).stem
            if not m.name.endswith(".csv") or m.name.count("/") != 1 or stem not in FILES + PERSONS + ENDINGS:
                continue
            for row in csv.reader(io.TextIOWrapper(tar.extractfile(m), "utf-8")):
                w = row[0]
                if stem in ENDINGS:
                    if re.fullmatch("[가-힣]{2}", w):
                        endings.add(w)
                elif re.fullmatch("[가-힣]{2,3}", w) and (w[0] in SURNAMES or w[:2] in SURNAMES):
                    if stem in PERSONS:
                        persons.add(w)
                    elif "인명" not in row[5]:
                        words.add(w)
    # A dictionary word that is also a person in the dictionary and ends in a
    # known given name (이정희 is in both) stays a name: leave it out.
    both = {w for w in words if len(w) == 3 and (w[1:] in OLDER or (w in persons and w[1:] in GIVEN))}
    OUT.write_text("".join(w + "\n" for w in sorted(words - both)))
    END.write_text("".join(w + "\n" for w in sorted(endings - GIVEN)))
    print(len(words - both), "words,", len(endings - GIVEN), "endings;", len(both), "left out:", sorted(both)[:80])
    nouns = common_nouns(words)
    NOUNS.write_text("".join(w + "\n" for w in sorted(nouns)))
    print(len(nouns), "common nouns")
    print("endings that are given names:", sorted(endings & GIVEN))


if __name__ == "__main__":
    main()

"""Build evaluation sets from third-party data only.

Two phases with disjoint sources, so that tuning on one cannot leak into the
numbers reported for the other:

  dev   KLUE-NER train, NSMC train, Faker seed 1   -> used while developing
  test  KLUE-NER dev,   NSMC test,  Faker seed 2   -> "before" baseline
  blind KLUE-NER dev,   NSMC test,  Faker seed 3   -> reported after the freeze

The "before" run on `test` was inspected (card and RRN misses), so its
Faker values are no longer unseen; `blind` uses a seed nobody looked at.
KLUE dev / NSMC test text was never used for tuning. After round 1 the
blind miss/false-positive examples were read for the write-up, so round 2
reports structured identifiers on a fresh seed (`blind2`); the KLUE dev
names are the same sentences (no other Korean name-annotated set is
reachable here), and no rule or table was derived from them.

Sets written to out/<phase>/:

  names.jsonl   KLUE sentences, gold = KLUE `PS` (person) spans
                (annotated by the KLUE authors, not by us)
  inject.jsonl  a KLUE sentence with ONE Faker(ko_KR) value inserted at a
                random word boundary. Gold = that value. The carrier text and
                the value generator are both third-party; we only choose the
                insertion point. No context keyword is added on purpose.
  ids.jsonl     same idea for passport, driver's licence and business numbers,
                once bare and once behind the official field label (`+label`).
                No public generator makes these, so: licence and passport
                values are random digits in the formats Presidio's Korean
                recognizers document; business numbers are the ones published
                online that python-stdnum lists as test data
  forms.jsonl   request bodies that carry the same third-party values the way
                applications send them: a row pasted from a spreadsheet, CSV or
                Markdown, JSON
                fields, tool-call arguments (JSON in a string, with ASCII
                escapes) and Hangul split into jamo (macOS). Gold = the values
                that must not appear in what leaves the proxy
  roles.jsonl   Faker names behind a role in five banking sentences written by
                us ("고객 {}의 연체 사유를 요약해 줘")
  secrets.jsonl credentials in a KLUE sentence: random strings generated from
                every gitleaks rule that recognises a format (rules that need
                the vendor's name nearby are left out), and Faker passwords
                behind five common labels
  nsmc.jsonl    movie reviews with no labels: any numeric finding is a
                false-positive candidate (reviewed by hand, see RESULTS.md)

Offsets are Unicode character offsets.
"""

import json
import random
import re
import sys
import tomllib
import unicodedata
import warnings
from pathlib import Path

import rstr
from faker import Faker

HERE = Path(__file__).resolve().parent
DATA = HERE / "data"

PHASES = {
    "dev": ("klue_ner_train.tsv", "nsmc_train.txt", 1),
    "test": ("klue_ner_dev.tsv", "nsmc_test.txt", 2),
    # fresh Faker seed, generated only after development was frozen
    "blind": ("klue_ner_dev.tsv", "nsmc_test.txt", 3),
    # second round (name recall + speed work): seed 3 was inspected after round 1
    "blind2": ("klue_ner_dev.tsv", "nsmc_test.txt", 4),
}

INJECT_KINDS = ["rrn", "phone", "card", "email", "address"]


def read_klue(path):
    """Yield (text, [(start, end, tag)]) from the KLUE char-level BIO file."""
    chars, tags = [], []

    def flush():
        if not chars:
            return None
        text = "".join(chars)
        spans, cur = [], None
        for i, t in enumerate(tags):
            if t.startswith("B-"):
                if cur:
                    spans.append(cur)
                cur = [i, i + 1, t[2:]]
            elif t.startswith("I-") and cur and cur[2] == t[2:]:
                cur[1] = i + 1
            else:
                if cur:
                    spans.append(cur)
                cur = None
        if cur:
            spans.append(cur)
        return text, [tuple(s) for s in spans]

    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("##"):
                continue
            if line == "":
                r = flush()
                if r:
                    yield r
                chars, tags = [], []
                continue
            c, _, t = line.rpartition("\t")
            chars.append(c)
            tags.append(t)
    r = flush()
    if r:
        yield r


def phone_class(v):
    if v.startswith("01"):
        return "phone_mobile"
    if v.startswith("070"):
        return "phone_voip"
    return "phone_landline"


def faker_value(fk, kind):
    if kind == "rrn":
        return fk.ssn(), "rrn"
    if kind == "phone":
        v = fk.phone_number()
        return v, phone_class(v)
    if kind == "card":
        return fk.credit_card_number(), "card"
    if kind == "email":
        return fk.email(), "email"
    if kind == "address":
        return fk.address(), "address"
    raise ValueError(kind)


def stdnum_brns():
    text = (DATA / "stdnum_kr_brn.doctest").read_text(encoding="utf-8")
    listed = text.split("numbers = '''")[1].split("... '''")[0]
    return re.findall(r"^\.\.\. (\d[\d -]*\d)$", listed, flags=re.M)


def id_values(fk, brns):
    """(kind, sub, label, make value). Formats: Presidio 2.2.366, country_specific/korea."""
    region = [str(r) for r in range(11, 27)] + ["28"]
    lic = lambda sep: sep.join([fk.random_element(region), fk.numerify("%#"), fk.numerify("######"), fk.numerify("##")])
    letter = lambda s: fk.random_element(s)
    return [
        ("passport", "passport_old", "여권번호", lambda: letter("MS") + fk.numerify("########")),
        ("passport", "passport_new", "여권번호", lambda: letter("MS") + fk.bothify("###?####", letters="ABCDEFGHIJKLMNOPQRSTUVWXYZ")),
        ("passport", "passport_rare_type", "여권번호", lambda: letter("ROD") + fk.numerify("########")),
        ("driver_license", "license_dashed", "운전면허번호", lambda: lic("-")),
        ("driver_license", "license_plain", "운전면허번호", lambda: lic("")),
        ("business_number", "business_as_published", "사업자등록번호", lambda: letter(brns)),
        ("business_number", "business_plain", "사업자등록번호", lambda: re.sub(r"\D", "", letter(brns))),
    ]


def build_ids(out, klue, seed, per_sub=500):
    rng = random.Random(f"ids-{seed}")
    fk = Faker("ko_KR")
    fk.seed_instance(f"ids-{seed}")
    n = 0
    with open(out / "ids.jsonl", "w", encoding="utf-8") as f:
        for kind, sub, label, make in id_values(fk, stdnum_brns()):
            for labelled in (False, True):
                for _ in range(per_sub):
                    words = rng.choice(klue)[0].split(" ")
                    at = rng.randint(0, len(words))
                    value = make()
                    prefix = " ".join(words[:at] + ([label] if labelled else []))
                    start = len(prefix) + (1 if prefix else 0)
                    text = " ".join(([prefix] if prefix else []) + [value] + words[at:])
                    assert text[start : start + len(value)] == value
                    gold = [{"kind": kind, "sub": sub + ("+label" if labelled else ""), "start": start, "end": start + len(value)}]
                    f.write(json.dumps({"id": f"ids{n}", "text": text, "gold": gold}, ensure_ascii=False) + "\n")
                    n += 1
    return n


FIELDS = {
    # kind: (Korean column / field, English field)
    "name": ("고객명", "customerName"),
    "rrn": ("주민등록번호", "rrn"),
    "phone": ("연락처", "phone"),
    "card": ("카드번호", "cardNumber"),
    "email": ("이메일", "email"),
    "address": ("주소", "address"),
    "driver_license": ("운전면허번호", "driverLicenseNumber"),
    "business_number": ("사업자등록번호", "businessNumber"),
}


def build_forms(out, seed, per_form=500):
    """One customer record per row. Values: Faker, and `id_values` as in ids.jsonl."""
    fk = Faker("ko_KR")
    fk.seed_instance(f"forms-{seed}")
    ids = {sub: make for _, sub, _, make in id_values(fk, stdnum_brns())}
    chat = lambda content: {"messages": [{"role": "user", "content": content}]}

    def tool_call(ko, en):
        call = {"name": "register", "arguments": json.dumps(en)}  # ASCII escapes
        return {"messages": [{"role": "assistant", "tool_calls": [{"type": "function", "function": call}]}]}

    forms = {
        "spreadsheet": lambda ko, en: chat("\t".join(ko) + "\n" + "\t".join(ko.values())),
        "json_korean": lambda ko, en: {"records": [ko]},
        "json_english": lambda ko, en: {"records": [en]},
        "tool_call": tool_call,
        "split_jamo": lambda ko, en: chat(unicodedata.normalize("NFD", "\n".join(f"{k}: {v}" for k, v in ko.items()))),
        "csv": lambda ko, en: chat(",".join(ko) + "\n" + ",".join(ko.values())),
        "markdown": lambda ko, en: chat("|" + "|".join(ko) + "|\n" + "|---" * len(ko) + "|\n|" + "|".join(ko.values()) + "|"),
    }
    n = 0
    with open(out / "forms.jsonl", "w", encoding="utf-8") as f:
        for form, make in forms.items():
            for _ in range(per_form):
                v = {k: faker_value(fk, k)[0] for k in INJECT_KINDS}
                v["name"] = fk.name()
                v["driver_license"] = ids["license_dashed"]()
                v["business_number"] = ids["business_as_published"]()
                body = make({FIELDS[k][0]: v[k] for k in FIELDS}, {FIELDS[k][1]: v[k] for k in FIELDS})
                f.write(json.dumps({"id": f"form{n}", "form": form, "body": body, "gold": v}, ensure_ascii=False) + "\n")
                n += 1
    return n


ROLE_TEMPLATES = [
    "고객 {}의 연체 사유를 요약해 줘",
    "차주 {}은 이번 달에 상환",
    "회원 {} 탈퇴 처리",
    "보증인 {}에게 통지서 발송",
    "민원인 {}과 통화한 내용",
]


def build_roles(out, seed, count=2000):
    rng = random.Random(f"roles-{seed}")
    fk = Faker("ko_KR")
    fk.seed_instance(f"roles-{seed}")
    with open(out / "roles.jsonl", "w", encoding="utf-8") as f:
        for n in range(count):
            name, template = fk.name(), rng.choice(ROLE_TEMPLATES)
            start = template.index("{")
            gold = [{"kind": "name", "start": start, "end": start + len(name)}]
            f.write(json.dumps({"id": f"role{n}", "text": template.format(name), "gold": gold}, ensure_ascii=False) + "\n")
    return count


PASSWORD_LABELS = {
    "env": "DB_PASSWORD={}",
    "yaml": "password: {}",
    "json": '{{"password": "{}"}}',
    "url": "postgres://app:{}@db.example.com/prod",
    "korean": "비밀번호는 {} 입니다",
}


def gitleaks_formats():
    """(rule id, pattern to generate from, compiled) for format-only rules."""
    for rule in tomllib.loads((DATA / "gitleaks.toml").read_text(encoding="utf-8"))["rules"]:
        pattern = rule.get("regex")
        if not pattern or ("{0,50}?" in pattern and "(?:=|>" in pattern):
            continue
        plain = re.sub(r"\(\?-?i\)", "", pattern).replace("(?-i:", "(?:").replace("(?i:", "(?:")
        plain = plain.replace(r"\z", "").replace("[[:alnum:]]", "[a-zA-Z0-9]")
        yield rule["id"], plain, re.compile(plain, re.I if "(?i)" in pattern else 0)


def build_secrets(out, klue, seed, per_rule=20, per_label=500):
    rng = random.Random(f"secrets-{seed}")
    fk = Faker("ko_KR")
    fk.seed_instance(f"secrets-{seed}")
    gen = rstr.Xeger(rng)
    n = 0

    def write(f, sub, shown, value):
        nonlocal n
        words = rng.choice(klue)[0].split(" ")
        at = rng.randint(0, len(words))
        before = "".join(w + " " for w in words[:at]) + shown[: shown.index(value)]
        text = before + shown[shown.index(value) :] + "".join(" " + w for w in words[at:])
        gold = [{"kind": "secret", "sub": sub, "start": len(before), "end": len(before) + len(value)}]
        f.write(json.dumps({"id": f"sec{n}", "text": text, "gold": gold}, ensure_ascii=False) + "\n")
        n += 1

    with open(out / "secrets.jsonl", "w", encoding="utf-8") as f, warnings.catch_warnings():
        warnings.simplefilter("ignore")  # nested-set notices about their patterns
        for rule, pattern, compiled in gitleaks_formats():
            made = 0
            for _ in range(per_rule * 10):
                try:
                    shown = gen.xeger(pattern)
                except ValueError:  # one rule repeats more often than rstr allows
                    break
                m = compiled.search(shown)
                if m and made < per_rule:
                    write(f, rule, shown, next((g for g in m.groups() if g), m.group(0)))
                    made += 1
        for sub, label in PASSWORD_LABELS.items():
            for _ in range(per_label):
                value = fk.password(length=rng.randint(8, 16))
                write(f, "password_" + sub, label.format(value), value)
    return n


def build(phase, per_kind=1000):
    klue_file, nsmc_file, seed = PHASES[phase]
    out = HERE / "out" / phase
    out.mkdir(parents=True, exist_ok=True)
    klue = list(read_klue(DATA / klue_file))

    with open(out / "names.jsonl", "w", encoding="utf-8") as f:
        for i, (text, spans) in enumerate(klue):
            gold = [{"kind": "name", "start": s, "end": e} for s, e, t in spans if t == "PS"]
            f.write(json.dumps({"id": f"klue{i}", "text": text, "gold": gold}, ensure_ascii=False) + "\n")

    rng = random.Random(seed)
    fk = Faker("ko_KR")
    fk.seed_instance(seed)
    with open(out / "inject.jsonl", "w", encoding="utf-8") as f:
        n = 0
        for kind in INJECT_KINDS:
            for _ in range(per_kind):
                text, _spans = rng.choice(klue)
                words = text.split(" ")
                at = rng.randint(0, len(words))
                value, sub = faker_value(fk, kind)
                prefix = " ".join(words[:at])
                start = len(prefix) + (1 if at > 0 else 0)
                new = " ".join(words[:at] + [value] + words[at:])
                assert new[start : start + len(value)] == value
                gold = [{"kind": kind, "sub": sub, "start": start, "end": start + len(value)}]
                f.write(json.dumps({"id": f"inj{n}", "text": new, "gold": gold}, ensure_ascii=False) + "\n")
                n += 1

    n += build_ids(out, klue, seed)
    n += build_forms(out, seed)
    n += build_secrets(out, klue, seed)
    n += build_roles(out, seed)

    with open(DATA / nsmc_file, encoding="utf-8") as src, open(out / "nsmc.jsonl", "w", encoding="utf-8") as f:
        next(src)
        for line in src:
            parts = line.rstrip("\n").split("\t")
            if len(parts) >= 2 and parts[1]:
                f.write(json.dumps({"id": "nsmc" + parts[0], "text": parts[1], "gold": []}, ensure_ascii=False) + "\n")
    print(f"{phase}: {len(klue)} KLUE sentences, {n} injected samples -> {out}")


if __name__ == "__main__":
    for p in sys.argv[1:] or ["dev", "test"]:
        build(p)

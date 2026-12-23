"""CI gate on the external blind set (OTV only). Floors sit a little under
the numbers recorded in RESULTS.md; they catch regressions, not prove quality."""

import json
import sys

r = json.load(open(sys.argv[1]))
inj, names, nsmc = r["inject/otv"]["counts"], r["names/otv"]["counts"]["name"], r["nsmc/otv"]["counts"]


def pr(c):
    tp, fp, fn = c.get("tp", 0), c.get("fp", 0), c.get("fn", 0)
    return tp / max(tp + fp, 1), tp / max(tp + fn, 1)


floors = {"rrn": 0.99, "phone": 0.99, "email": 0.99, "address": 0.95, "card": 0.85}
bad = []
for k, f in floors.items():
    p, rec = pr(inj[k])
    if rec < f or p < 0.98:
        bad.append(f"{k}: P={p:.3f} R={rec:.3f} (floor R>={f}, P>=0.98)")
p, rec = pr(names)
if p < 0.90 or rec < 0.38:
    bad.append(f"name: P={p:.3f} R={rec:.3f} (floor P>=0.90, R>=0.38)")
p, rec = pr(r["roles/otv"]["counts"]["name"])
if p < 0.98 or rec < 0.94:
    bad.append(f"name behind a role: P={p:.3f} R={rec:.3f} (floor P>=0.98, R>=0.94)")
# labelled values must always be found; bare ones where the shape is enough
ids = r["ids/otv"]
for k, c in ids["counts"].items():
    p, _ = pr(c)
    if p < 0.98:
        bad.append(f"{k}: P={p:.3f} (floor 0.98)")
bare = {"passport_old": 0.99, "passport_new": 0.99, "license_dashed": 0.99, "business_as_published": 0.95}
for sub, c in ids["sub_recall"].items():
    floor = 0.99 if sub.endswith("+label") else bare.get(sub, 0.0)
    if c["hit"] / c["n"] < floor:
        bad.append(f"{sub}: R={c['hit'] / c['n']:.3f} (floor {floor})")
fp = sum(c.get("fp", 0) for c in nsmc.values())
if fp > 10:  # the 5 known hits are real e-mails / an address in reviews
    bad.append(f"nsmc findings {fp} > 10")
subs = r["secrets/otv"]["sub_recall"]
passwords = {k: c["hit"] / c["n"] for k, c in subs.items() if k.startswith("password_")}
formats = [c["hit"] / c["n"] for k, c in subs.items() if k not in passwords]
bad += [f"{k}: R={v:.3f} (floor 0.95)" for k, v in passwords.items() if v < 0.95]
if sum(formats) / len(formats) < 0.84:
    bad.append(f"secret formats: R={sum(formats) / len(formats):.3f} (floor 0.84)")
# request bodies: share of values still readable in what leaves the proxy
ceilings = {"name": 0.05, "card": 0.0, "business_number": 0.0}
for form, kinds in r["forms/otv"].items():
    for k, c in kinds.items():
        ceiling = ceilings.get(k, 0.0)
        if form == "spreadsheet":  # no field name next to the value
            ceiling = {"name": 0.25, "card": 0.12, "business_number": 0.05}.get(k, 0.0)
        if c["leaked"] / c["n"] > ceiling:
            bad.append(f"{form} {k}: leaked {c['leaked'] / c['n']:.3f} (ceiling {ceiling})")
print("\n".join(bad) or "external floors OK")
sys.exit(1 if bad else 0)

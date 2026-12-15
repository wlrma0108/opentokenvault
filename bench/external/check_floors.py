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
if p < 0.90 or rec < 0.30:
    bad.append(f"name: P={p:.3f} R={rec:.3f} (floor P>=0.90, R>=0.30)")
fp = sum(c.get("fp", 0) for c in nsmc.values())
if fp > 10:  # the 5 known hits are real e-mails / an address in reviews
    bad.append(f"nsmc findings {fp} > 10")
print("\n".join(bad) or "external floors OK")
sys.exit(1 if bad else 0)

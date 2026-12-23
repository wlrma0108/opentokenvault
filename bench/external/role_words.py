"""How often is a word behind a role ("고객 {}의 …") taken for a name?

  python role_words.py SEED      (4 = blind2)

Names: Faker ko_KR. Words: the surname-initial words of wordfreq's Korean list.
That list also holds real names and bare verb stems, and most of its words would
never follow a role, so its rate is an upper bound on false positives.
"""

import json
import random
import re
import subprocess
import sys

import wordfreq
from faker import Faker

from build_sets import ROLE_TEMPLATES
from tune_names import ROOT, SURNAMES

seed = int(sys.argv[1])
rng = random.Random(seed)
fk = Faker("ko_KR")
fk.seed_instance(f"roles-{seed}")
names = [fk.name() for _ in range(3000)]
words = [w for w in wordfreq.top_n_list("ko", 50000) if re.fullmatch("[가-힣]{2,4}", w) and w[0] in SURNAMES]
for title, values in (("names", names), ("words", words)):
    rows = "".join(json.dumps({"text": rng.choice(ROLE_TEMPLATES).format(v)}) + "\n" for v in values)
    p = subprocess.run([ROOT / "target/release/otv-scan"], input=rows.encode(), capture_output=True, check=True)
    hits = sum('"kind":"name"' in line for line in p.stdout.decode().splitlines())
    print(f"{title}: {hits} of {len(values)} ({hits / len(values):.3f})")

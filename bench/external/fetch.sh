#!/usr/bin/env bash
# Download the third-party datasets used by the external evaluation and
# verify them against pinned SHA-256 digests. Nothing here is written by
# the OpenTokenVault authors.
#
#   KLUE-NER v1.1 (CC BY-SA 4.0)  https://github.com/KLUE-benchmark/KLUE
#   NSMC (CC0 1.0)                https://github.com/e9t/nsmc
#   python-stdnum 2.2 (LGPL-2.1+) https://github.com/arthurdejong/python-stdnum
#     (a test file listing business registration numbers published online)
#   gitleaks v8.30.0 (MIT)       https://github.com/gitleaks/gitleaks
#     (its default rules: the formats of API keys and tokens)
#   KDPII v3 (CC BY 4.0)          https://zenodo.org/records/16759166
#     (Korean dialogues with annotated personal data)
#   BCCard-Finance-Kor-QnA (Apache-2.0)
#     https://huggingface.co/datasets/BCCard/BCCard-Finance-Kor-QnA
#
# `./fetch.sh words` also gets mecab-ko-dic 2.1.1 (Apache-2.0,
# https://bitbucket.org/eunjeon/mecab-ko-dic), which only build_words.py reads.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p data
fetch() {
  local url=$1 out=data/$2 sum=$3
  [ -f "$out" ] || curl -fsSL --retry 3 -o "$out" "$url"
  echo "$sum  $out" | sha256sum -c --quiet -
}
K=https://raw.githubusercontent.com/KLUE-benchmark/KLUE/main/klue_benchmark/klue-ner-v1.1
N=https://raw.githubusercontent.com/e9t/nsmc/master
fetch $K/klue-ner-v1.1_train.tsv klue_ner_train.tsv 34b9d3d9f9ce9e064abc6ba4c27af43b4b70f2d6cde62c076a28e8aaa17cc544
fetch $K/klue-ner-v1.1_dev.tsv   klue_ner_dev.tsv   0f4d5e818f7b82d299c3a87856fc40a706f5943207580ddb252397e387050a54
fetch $N/ratings_train.txt       nsmc_train.txt     e03b7d14e9e41be8d464a28057cd25d7396c53e67aa7fd5f7e552c59b0ee2940
fetch $N/ratings_test.txt        nsmc_test.txt      8ac9f64052f11dbf6ae0acb5e038f03d90a76f0eda7820cfb3a92d02edfcebda
fetch https://raw.githubusercontent.com/arthurdejong/python-stdnum/2.2/tests/test_kr_brn.doctest stdnum_kr_brn.doctest 8a61e01a19059ffcd3d764a2091fe1562f507bd25ccbf9e301f53de725bc8207
fetch https://raw.githubusercontent.com/gitleaks/gitleaks/v8.30.0/config/gitleaks.toml gitleaks.toml e163e53b9e7e8a8511e77271e2b323ed057759542a6d988258afe3a1fa329caf
fetch https://zenodo.org/api/records/16759166/files/PII_dataset_V3.json/content kdpii.json 4017f68284596ffc357dd23363fb9ab9eb2eb730f01973af8beded54430d3e74
fetch https://huggingface.co/datasets/BCCard/BCCard-Finance-Kor-QnA/resolve/cd803e0bc1e88b56001fad130dc67f5a9b5d9238/bccard-finance-qna.jsonl bccard_qna.jsonl 55282ff913a7a43bacf9273d2fcdb5d8ba066263fe4414431cd6a2ef8e633792
if [ "${1:-}" = words ]; then
  fetch https://bitbucket.org/eunjeon/mecab-ko-dic/downloads/mecab-ko-dic-2.1.1-20180720.tar.gz mecab-ko-dic.tar.gz fd62d3d6d8fa85145528065fabad4d7cb20f6b2201e71be4081a4e9701a5b330
fi
echo "datasets OK"

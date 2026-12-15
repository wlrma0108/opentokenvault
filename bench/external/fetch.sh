#!/usr/bin/env bash
# Download the third-party datasets used by the external evaluation and
# verify them against pinned SHA-256 digests. Nothing here is written by
# the OpenTokenVault authors.
#
#   KLUE-NER v1.1 (CC BY-SA 4.0)  https://github.com/KLUE-benchmark/KLUE
#   NSMC (CC0 1.0)                https://github.com/e9t/nsmc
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
echo "datasets OK"

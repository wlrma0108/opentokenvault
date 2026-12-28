# 외부 데이터 평가 (bench/external)

`otv-bench`는 탐지 규칙을 만든 사람이 같이 만든 합성 코퍼스라, 거기서 나온 재현율 1.0은 "우리가 상상한
형식은 다 잡는다"는 뜻일 뿐입니다. 이 디렉터리는 **우리가 만들지 않은 데이터**로 OTV를 재고, 같은
데이터에서 다른 도구와 비교합니다. 결과와 해석은 [RESULTS.md](RESULTS.md)에 있습니다.

## 데이터

| 출처 | 라이선스 | 쓰는 곳 |
|---|---|---|
| [KLUE-NER v1.1](https://github.com/KLUE-benchmark/KLUE) train / dev | CC BY-SA 4.0 | 문장(뉴스·위키·영화평)과 인명(`PS`) 정답 |
| [NSMC](https://github.com/e9t/nsmc) train / test | CC0 1.0 | 실제 사용자 글에서의 오탐 |
| [Faker](https://github.com/joke2k/faker) `ko_KR` | MIT | 주민번호·전화·카드·이메일·주소 값 |
| [python-stdnum 2.2](https://github.com/arthurdejong/python-stdnum) 테스트 데이터 | LGPL-2.1+ | 온라인에 공개된 실제 사업자등록번호 목록 |
| [Presidio 2.2.366](https://github.com/microsoft/presidio) 한국 인식기 | MIT | 여권·운전면허번호의 **형식** 정의(값은 Faker 난수) |
| [gitleaks 8.30.0](https://github.com/gitleaks/gitleaks) 기본 규칙 | MIT | API 키·토큰의 **형식** 정의(값은 난수) |
| [KDPII](https://zenodo.org/records/16759166) | CC BY 4.0 | 사람이 쓴 대화 속 개인정보(계좌·카드·전화·이름) |
| [BCCard-Finance-Kor-QnA](https://huggingface.co/datasets/BCCard/BCCard-Finance-Kor-QnA) | Apache-2.0 | 실제 금융 문답에서의 오탐 |
| [mecab-ko-dic](https://bitbucket.org/eunjeon/mecab-ko-dic) | Apache-2.0 | 평가가 아니라 보통 낱말 목록(`build_words.py`) |
| [pdf.js 5.4.296](https://github.com/mozilla/pdf.js) 시험용 PDF | Apache-2.0(파일마다 다름) | PDF 글자 읽기와 깨진 파일 견디기 |

데이터는 저장소에 넣지 않고 `fetch.sh`가 받아서 SHA-256을 대조합니다(PDF는 `compare_pdf.py`가 태그 고정으로 받고 대조는 하지 않습니다).

## 실행

```console
$ cd bench/external
$ python -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
$ ./fetch.sh
$ cargo build --release -p otv-bench           # target/release/otv-scan
$ python build_sets.py                         # out/{dev,test,blind}/*.jsonl
$ python evaluate.py blind2 --label after      # OTV + Presidio + korean-pii
$ python evaluate.py blind2 --systems otv      # OTV만 (Faker만 있으면 됨)
$ python evaluate.py blind2 --sets forms       # 요청 본문 형태별 유출률(OTV만)
$ python name_breakdown.py blind2              # 이름 모양별 재현율
$ python conversations.py blind               # 대화 속 번호와 금융 문답의 이름 오탐
$ python compare_pdf.py                        # 공개 PDF를 pdftotext와 비교
```

`otv-scan`은 JSON Lines를 읽어 탐지 결과를 문자 단위 위치로 돌려주는 작은 바이너리입니다.
`--json`을 주면 각 줄을 요청 본문으로 보고, 프록시가 밖으로 내보낼 본문을 돌려줍니다.

## 과적합을 막는 규칙

- 단계를 나눴습니다. `dev`(KLUE train, NSMC train, Faker seed 1)로만 개발하고, 숫자는 코드를 고정한 뒤
  `blind`(KLUE dev, NSMC test, Faker seed 3)에서 냅니다. `test`(seed 2)는 보완 전 기준선을 잴 때 열어
  봤기 때문에 보고용으로 쓰지 않습니다. 1차 보고 뒤 `blind`의 예시도 읽었으므로 2차 숫자는 새 시드의
  `blind2`로 냅니다.
- `conversations.py`는 한 줄씩 건너 반으로 나눕니다. `dev` 절반만 `--show`로 예시를 볼 수 있고 숫자는 `blind`에서 냅니다.
- 이름 사전·불용어는 사람이 고르지 않고 [`tune_names.py`](tune_names.py)가 KLUE train에서 뽑아
  `crates/otv-core/src/names_data.rs`를 생성합니다. KLUE dev는 읽지 않습니다.
- Faker 값을 끼울 때 "계좌", "주민번호" 같은 키워드를 붙이지 않습니다. 문맥 없이도 잡히는지 봅니다.
- 베이스라인은 버전을 고정하고, 가능한 한 유리하게 설정합니다(Presidio의 한국 인식기 활성화, 한국어
  spaCy 모델 사용).

## 한계

- 주소·카드·전화의 **값**은 Faker 한 생성기에서 나옵니다. 다른 생성기나 실제 데이터에서는 형식 분포가
  다릅니다.
- 계좌번호는 KDPII 대화로만 잽니다. 번호는 지어낸 값이고 카드번호는 대부분 검증번호가 틀립니다.
- 금융 문답의 이름 정밀도는 한 명이 판정한 사람 이름 목록(`bccard_people.txt`)이 기준입니다.
- 여권·운전면허번호는 공개 생성기가 없어 형식만 외부 정의를 따른 난수입니다. 발급 분포나 오타는 반영하지 못합니다.
- 끼워 넣기 방식은 실제 고객 상담 문장과 다릅니다. 금융권 실제 로그(비식별화된 것)로 재는 것이 다음
  단계입니다.
- 사람이 판정한 오탐 분류(RESULTS.md의 "판정")는 한 명이 했습니다.

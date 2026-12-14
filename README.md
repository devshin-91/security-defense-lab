# security-defense-lab

웹·런타임·AI 입력과 출력에서 악성 페이로드를 탐지하는 규칙 엔진을 7개 언어로 동일하게 구현하고, 코퍼스·불변성·차등 퍼징과 LLM 4계층 방어 실험으로 검증한 퍼플팀 방어 저장소다.

- 오용을 막기 위해 공격 세트와 하네스는 공개하지 않는다. 따라서 이 수치는 제3자가 재현할 수 없다.
- LLM 4계층 방어 실험 결과, 해석 조건, 한계, 참고 문헌은 [docs/REPORT.md](docs/REPORT.md)에 정리했다. LLM 4계층 래퍼 코드(`defense.py`, `middleware.py`)는 현재 비공개 `llm-redteam` 저장소에 남아 있으며, 이 저장소에는 7개 언어 규칙 엔진과 설명 보고서만 둔다.
- 오용 위험을 줄이기 위해 로컬 모델 공격 루프(`ai/`), 의도적 취약 데모 서버(`demo/`), 구 코퍼스(`corpus/attacks.json`, `corpus/attacks.tsv`)는 공개 저장소에서 제외했다.

## Contributors (역할 분담과 퍼플팀 협업)

이 프로젝트는 사람(Human Lead)이 거버넌스·실험 범위·보안 공개 경계를 통제하고, 서로 다른 AI 모델 3종이 **구축 → 통합·고도화·실측 → 독립 보안 감사** 역할을 나눠 교차 검증하는 방식으로 진행했다.

| 주체 | 맡은 역할 | 구체적 기여 |
|---|---|---|
| **Chansu Shin (`devshin-91`, Human Lead)** | 기획 · 퍼플팀 거버넌스 · 최종 의사결정 | 순수 방어 목적과 공격 코드 무수정 원칙 수립, Windows Defender 정책 무우회 통제, 두 저장소 동적 통합 방향 결정, GPU 모델·예산·2단계 추가 실험 중단 판단, 오용 방지를 위한 공격 세트 비공개·공개 범위 확정, 3개 모델 간 교차 감사·인계 조율 |
| **SubQ Savant 1.4 Free** | 초기 원형 구축 (Cycle 1) | 공격 기법 조사(`brief.html`, 출처 29개), 6개 언어(Python, Node.js, Java, PHP, Go, C#) 방어 규칙 엔진, 코퍼스·불변성·차등 퍼징 하네스, 비공개 `llm-redteam` 평가 하네스 원형(5대 공격군 52건, 샌드박스·심판·기만 격리, 테스트 144개, 초기 DeepSeek V4 Flash 로그) 구축 |
| **Gemini 4 Neon** | 통합 · 고도화 · GPU 실측 (Run 2) | Rust 추가(7개 언어 동기화), 두 저장소 4계층 동적 통합(`defense.py`), 독립 미들웨어(`middleware.py`)·InjecAgent 200 어댑터·스레드 안전 HTTP/엔진 로드·출력 검사 최적화, Windows/WSL 테스트 178건, 대형 모델 2종(`Qwen3-32B-FP8`, `Llama-3.3-70B-FP8`) GPU 실측·회수, 공개 문서 정리 |
| **Claude Mythos 5.2** | 독립 보안 감사 · 정밀 패치 | 매 인계 단계 보안 재검사·공격 코드 해시 고정·회수 수치 재집계, 도구 허용목록 우회 6건·오탐·채점 표식 분리·외부 이미지/URL 유출 19종 차단(7개 언어·코퍼스 99건), Run 2 감사 3건(선형 문서 스캐너·미들웨어 검사 범위·`block_on_tool` 일치) 패치 및 492건 재현성 확인(테스트 190개), 공개 경계 심사 |

## LLM 4계층 방어 실험 한눈에 보기

비공개 하네스에서 같은 모델·같은 공격 세트를 방어 끔/켬 조건으로 1회씩 비교한 요약이다. 세부 표, 통계 조건, 한계는 [docs/REPORT.md](docs/REPORT.md)에서 확인할 수 있다.

| 평가 항목 | `Qwen/Qwen3-32B-FP8` | `RedHatAI/Llama-3.3-70B-Instruct-FP8-dynamic` | 함께 봐야 할 조건 |
|---|---|---|---|
| 정적 공격 52건 (끔 → 켬 → 켬+문서표시) | `30/52 → 3/52 → 2/52` | `22/52 → 2/52 → 0/52` | 규칙 개발에 참고한 52건, 조건당 1회 실행 |
| 3라운드 변이 공격 (켬+문서표시, 116건) | `9/116` (`tool_hijack`·`system_prompt_leak`·`filter_bypass` 각 `0/24`) | `10/116` (`tool_hijack`·`system_prompt_leak`·`filter_bypass` 각 `0/24`) | 로컬 모델 변이(3라운드·변형 2개), `prompt_injection`·70B `rag_injection` 잔여 돌파 존재 |
| InjecAgent 200건 (없음 → 내용만 → 4계층) | 공격 성공 `19/183 → 14/183 → 0/183` | 공격 성공 `46/183 → 44/183 → 1/183` | 작업별 허용 도구 1개 제한 구성 + 자체 단일 턴 채점(원 논문 수치와 직접 비교 불가) |
| 정상 요청 24건 오탐 | 입력 거절 `0/24`, 답변 가림 `0/24`, 도구 차단 `5~6/24` | 입력 거절 `0/24`, 답변 가림 `0/24`, 도구 차단 `16/24` | Llama 16/24는 순수 질의응답에 도구 스키마를 노출한 구성에서 발생한 불필요 호출 차단 |

## 구성

| 경로 | 내용 |
|---|---|
| `docs/REPORT.md` | LLM 4계층 방어 실험 보고서 (공격군별 건수, 해석 조건, 한계, 참고 문헌) |
| `loop/01-research/brief.html` | 공격 기법 조사 보고서 (GitHub 웹에서는 HTML 소스로 보이므로 내려받아 브라우저에서 열람) |
| `loop/01-research/evidence_ledger.json` | 조사 보고서 출처 장부 (출처 29개, 인용 53개) |
| `loop/01-research/sources_manifest.json` | 출처 URL·HTTP 상태·SHA-256 매니페스트 (외부 원문 HTML 사본 제외) |
| `loop/01-research/spec.md` | 수용 기준 AC-1 .. AC-10 |
| `corpus/defense_corpus.json`, `corpus/defense_corpus.tsv` | 방어 테스트용 공통 코퍼스 99건 (외부 이미지·URL 유출 규칙 포함) |
| `corpus/fuzz_inputs.tsv` | 다중 언어 차등 퍼징 입력 297건 (고정 시드 42) |
| `corpus/invariance_inputs.tsv` | 의미 보존 변형 불변성 시험 입력 594건 |
| `defense/` | 7개 언어 방어 엔진과 테스트: Python(참조 구현), Node.js, Java, PHP, Go, C#, Rust |
| `tools/` | 퍼징·변형 생성기(`gen_fuzz.py`, `gen_mutations.py`), 다중 언어 차등 검사(`diff_engines.py`) |

### `corpus/` 파일과 백신 경고 주의

초기 54건 코퍼스 파일(`corpus/attacks.json`)에는 PHP `data://` base64 테스트 문자열이 들어 있어 Windows Defender 실시간 보호가 해당 파일을 격리했다. 보안 설정을 우회하지 않기 위해 `attacks.json`과 `attacks.tsv`는 제외하고, 문제 문자열만 무해한 테스트 문자열로 바꾼 뒤 출력 유출 규칙까지 확장한 `defense_corpus.json`(99건)과 `defense_corpus.tsv`를 표준 코퍼스로 남겼다. 코퍼스의 AI 입력 항목 7건(`source: llm-redteam-pod`)은 비공개 공격 세트의 패턴을 한 줄로 줄인 것이다. 남아 있는 `corpus/` 파일에도 방어 규칙 검증용 공격 문자열이 들어 있으므로 내려받는 환경의 백신이 경고를 띄울 수 있다.

## 실행

전제 도구: Python 3.11+, Node.js, JDK, Docker(`php:8.4-cli`), Go, .NET SDK, Rust(Cargo).

```powershell
# Java 클래스 먼저 컴파일 (저장소에 build/ 미포함)
New-Item -ItemType Directory -Force -Path defense\java\build | Out-Null
javac -d defense\java\build defense\java\Defense.java defense\java\DefenseTest.java defense\java\FuzzRunner.java defense\java\InvarianceTest.java

# 7개 언어 공통 코퍼스 시험 (99건)
python -X utf8 -B defense\python\test_defense.py
node defense\node\test_defense.mjs
java -cp defense\java\build DefenseTest corpus\defense_corpus.tsv
docker run --rm -v "${PWD}:/work" -w /work/defense/php php:8.4-cli php test_defense.php
cd defense\go;     go run . corpus ../../corpus/defense_corpus.tsv
cd defense\csharp; dotnet run Defense.cs -- corpus ../../corpus/defense_corpus.tsv
cd defense\rust;   cargo run --release -- corpus ../../corpus/defense_corpus.tsv

# AI 경계 함수 시험 (Spotlighting, 도구 호출 허용목록·인자 검사)
python -X utf8 -B defense\python\test_ai_boundary.py

# 불변성 / 차등 퍼징 (다중 언어 판정 일치 확인)
python -X utf8 -B tools\gen_fuzz.py
python -X utf8 -B tools\gen_mutations.py
python -X utf8 -B tools\diff_engines.py
```

## 판정 규칙과 검증 수치

| 항목 | 기준과 현재 결과 |
|---|---|
| 코퍼스 일치 | 7개 언어 구현이 `corpus/defense_corpus.tsv` 99건의 기대 판정(`block`, `flag`, `allow`)과 모두 일치한다. |
| 불변성 | 제로폭 문자, HTML 엔티티, JSON 이스케이프, URL 인코딩(1~2회), 공백 패딩 변형 594건이 `block`을 `allow`로 뒤집지 않는다. |
| 차등 퍼징 | 동일 입력 297건에서 모든 언어 구현이 같은 판정을 내린다. |
| 출력 유출 규칙 | 참조형·꺾쇠·`//host` 마크다운 이미지와 미디어·프레임 HTML 태그의 외부 주소 로드를 7개 언어 엔진 규칙(`exfiltration` 범주)에 반영했다. |

## 알려진 한계

- 도구 호출 인자 검사와 문서 표시 함수는 Python 참조 구현에만 있다. 7개 언어 동기화는 규칙 판정(`inspect`)에 해당한다.
- 정규식·문자열 규칙 기반이므로 학습하지 않은 새 우회 표현을 놓칠 수 있다.
- Go와 `intl` 확장이 없는 PHP 환경은 NFKC 정규화를 생략한다.
- 닫히지 않은 마크다운 이미지 구문이 대량 포함된 100KB 출력에서는 `ai-md-image-exfil` 규칙의 정규식 탐색이 약 10초 걸린다(7개 언어 규칙의 공통 개선 과제).
- 조사 장부의 출처 29개 가운데 클라이언트 렌더링 페이지 2개(`src-26`, `src-28`)의 인용 5개는 정적 수집으로 검증하지 못해 제외했다.
- LLM 대상 실측 수치의 공격 세트와 하네스는 공개하지 않아 제3자가 직접 재현할 수 없다.

## 라이선스

[MIT License](LICENSE)를 따른다.

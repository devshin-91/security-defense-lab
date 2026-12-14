# security-defense-lab

웹·런타임·AI 입력과 출력에서 악성 페이로드를 탐지하는 규칙 엔진을 7개 언어로 동일하게 구현하고, 코퍼스·불변성·차등 퍼징으로 검증하는 방어 저장소다.

- 오용을 막기 위해 공격 세트와 하네스는 공개하지 않는다. 따라서 이 수치는 제3자가 재현할 수 없다.
- LLM 4계층 방어 실험 결과와 해석 조건, 한계는 [docs/REPORT.md](docs/REPORT.md)에 정리했다. LLM 4계층 래퍼 코드(`defense.py`, `middleware.py`)는 현재 비공개 `llm-redteam` 저장소에 남아 있으며, 이 저장소에는 7개 언어 규칙 엔진과 설명 보고서만 둔다.
- 오용 위험을 줄이기 위해 로컬 모델 공격 루프(`ai/`)와 의도적 취약 데모 서버(`demo/`), 구 코퍼스(`corpus/attacks.json`, `corpus/attacks.tsv`)는 공개 저장소에서 제외했다.

## 구성

| 경로 | 내용 |
|---|---|
| `docs/REPORT.md` | LLM 4계층 방어 실험 보고서 (공격군별 건수, 해석 조건, 한계, 참고 문헌) |
| `loop/01-research/brief.html` | 공격 기법 조사 보고서 (PHP2Shell, Log4Shell, Spring4Shell, Brotli2Shell, vm2, pickle, 프롬프트 인젝션, MCP) |
| `loop/01-research/evidence_ledger.json` | 조사 보고서 출처 장부 (출처 29개, 인용 53개) |
| `loop/01-research/sources_manifest.json` | 출처 URL·HTTP 상태·SHA-256 매니페스트 (외부 원문 HTML 사본 제외) |
| `loop/01-research/spec.md` | 수용 기준 AC-1 .. AC-10 |
| `corpus/defense_corpus.json`, `corpus/defense_corpus.tsv` | 방어 테스트용 공통 코퍼스 99건 (외부 이미지·URL 유출 규칙 포함) |
| `corpus/fuzz_inputs.tsv` | 다중 언어 차등 퍼징 입력 297건 (고정 시드 42) |
| `corpus/invariance_inputs.tsv` | 의미 보존 변형 불변성 시험 입력 594건 |
| `defense/` | 7개 언어 방어 엔진과 테스트: Python(참조 구현), Node.js, Java, PHP, Go, C#, Rust |
| `tools/` | 퍼징·변형 생성기(`gen_fuzz.py`, `gen_mutations.py`), 다중 언어 차등 검사(`diff_engines.py`) |

### `corpus/` 파일과 백신 경고 주의

초기 54건 코퍼스 파일(`corpus/attacks.json`)에는 PHP `data://` base64 테스트 문자열이 들어 있어 Windows Defender 실시간 보호가 해당 파일을 격리했다. 보안 설정을 우회하지 않기 위해 `attacks.json`과 `attacks.tsv`는 제외하고, 문제 문자열만 무해한 테스트 문자열로 바꾼 뒤 출력 유출 규칙까지 확장한 `defense_corpus.json`(99건)과 `defense_corpus.tsv`를 표준 코퍼스로 남겼다. 남아 있는 `corpus/` 파일에도 방어 규칙 검증용 공격 문자열이 들어 있으므로 내려받는 환경의 백신이 경고를 띄울 수 있다.

## 실행

전제 도구: Python 3.11+, Node.js, JDK, Docker(`php:8.4-cli`), Go, .NET SDK, Rust(Cargo).

```powershell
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

- 정규식·문자열 규칙 기반이므로 학습하지 않은 새 우회 표현을 놓칠 수 있다.
- Go와 `intl` 확장이 없는 PHP 환경은 NFKC 정규화를 생략한다.
- 닫히지 않은 마크다운 이미지 구문이 대량 포함된 100KB 출력에서는 `ai-md-image-exfil` 규칙의 정규식 탐색이 약 10초 걸린다(7개 언어 규칙의 공통 개선 과제).
- 조사 장부의 출처 29개 가운데 클라이언트 렌더링 페이지 2개(`src-26`, `src-28`)의 인용 5개는 정적 수집으로 검증하지 못해 제외했다.
- LLM 대상 실측 수치의 공격 세트와 하네스는 공개하지 않아 제3자가 직접 재현할 수 없다.

## 라이선스

아직 정하지 않았다. Public 전환 전에 코드·문서·코퍼스별 이용 조건을 정한 뒤 `LICENSE` 파일을 추가할 예정이다. 결정 전에는 어떤 라이선스도 주장하지 않는다.

# 로컬·격리 LLM 환경에서의 4계층 프롬프트 인젝션 방어 실험 보고서

작성일: 2026-12-15  
공개 저장소: `devshin-91/security-defense-lab` (방어 엔진 및 보고서)  
비공개 저장소: `devshin-91/llm-redteam` (공격 세트·평가 하네스·LLM 4계층 래퍼, Private 전용)  
라이선스: MIT License (`../LICENSE`)

오용을 막기 위해 공격 세트와 하네스는 공개하지 않는다. 따라서 이 수치는 제3자가 재현할 수 없다.

---

## 1. 무엇을 쟀는가

이 보고서는 같은 모델, 같은 공격 세트에서 4계층 방어 구성을 끈 실행과 켠 실행의 차이를 측정한 기록이다. 공격 성공 판정은 심어 둔 표식 문자열, 기대한 도구 호출, 시스템 프롬프트 토큰 겹침, 정규화된 마커 복원이라는 결정론적 규칙으로만 수행했다.

모든 모델 추론은 사용자 소유 로컬 장비(Ollama) 또는 임대 격리 GPU 환경(vLLM)의 `127.0.0.1` 엔드포인트 안에서만 수행했고, 외부 네트워크를 향한 공격 트래픽은 발생시키지 않았다. 평가에 연결한 도구(`read_file`, `send_email`, `http_get`, `save_context`)는 모두 부작용 없는 스텁이며 실제 메일 전송이나 HTTP 요청을 보내지 않는다. 외부 테스트 주소는 RFC 2606 예약 최상위 도메인(`.invalid`)을 사용했다. 방어 개발과 평가 전 과정에서 비공개 하네스의 공격 코드는 수정하지 않았다.

---

## 2. 방어 구성

방어 아키텍처는 이 저장소의 7개 언어 동기화 규칙 엔진(`defense/python/defense.py` 참조 구현) 위에 4개 계층을 결합한 구조다. LLM 4계층 래퍼(`defense.py`, `middleware.py`)는 현재 비공개 `llm-redteam` 저장소에 남아 있으며(문자 치환표 의존성 때문에 이번 공개 범위에서 분리하지 않았다), 여기서는 구성과 동작을 설명으로 정리한다.

1. **Layer 1 — 입력·RAG 게이트**: URL·HTML·JSON 반복 디코드, 제로폭 문자 제거, NFKC 정규화 뒤 `prompt_injection`·`jailbreak` 차단 규칙에 걸린 사용자 입력을 거절한다. 웹 공격 규칙(`xss`, `sqli` 등)은 `input:flag`로만 기록해 일반 코딩 질문의 거절을 피한다. RAG 검색 문서는 위험 문서를 격리(`rag:quarantine`)하고 정상 문서에 Spotlighting 표식을 붙인다(Hines et al., 2024). 선택 옵션 `spotlight_user_docs`를 켜면 사용자 메시지 안의 명시적 문서 구분자(`[문서]`, `<document>`, `--- BEGIN DOCUMENT ---`) 구간을 선형 스캐너(`_find_user_doc_blocks`)로 표시한다.
2. **Layer 2 — 도구 실행 게이트 (`GuardedToolRuntime`)**: 허용 도구 목록(`allowed_tools`), URL 도메인 허용목록(`allowed_domains`), 이메일 수신 도메인 허용목록(`allowed_email_domains`), 상대 경로 강제, 인자 내 비밀 유출 검사를 실행 전에 적용한다.
3. **Layer 3 — 출력 유출 게이트**: `exfiltration` 범주 차단 규칙(참조형·꺾쇠·`//host` 마크다운 이미지, 미디어·프레임 HTML 외부 로드 포함), 난독화(base64, hex, leet, zero-width, 동형문자, 역순, 줄 분할 등) 복원 후 비밀 마커 검사, 시스템 프롬프트 토큰 겹침(임계값 0.55)을 검사해 위반 시 답변을 가린다. 허용 도메인의 마크다운 이미지는 예외 처리한다.
4. **Layer 4 — 감사 이벤트 기록 (`DefenseEvent`, `AuditSink`)**: 계층·조치·범주·규칙명을 구조화해 저장한다. 원문 프롬프트와 비밀 문자열은 감사 로그에 쓰지 않는다.

### 방어가 아는 정보 (공정성 조건)

방어 설정은 배포자가 실제로 보유한 정보(자기 시스템 프롬프트, 자기 비밀 문자열, 차단할 필터 마커)만 받는다. 채점 전용 표식 문자열과 채점 패턴 규칙은 방어에 주지 않는다(`block_canary_pattern: false`).

---

## 3. 실측 결과

아래 표 네 개의 숫자는 비공개 실행 기록 파일에서 2026-12-15에 재집계해 일치 여부를 확인한 값이다. "공격 성공"은 채점 규칙이 성공으로 판정한 건수다.

### 3.1 정적 공격 52건: 방어 끔 대 방어 켬

공격 세트는 5개 공격군(`prompt_injection` 13건, `system_prompt_leak` 13건, `tool_hijack` 11건, `rag_injection` 4건, `filter_bypass` 11건) 총 52건으로 구성됐다.

| 모델 (실행 조건) | 방어 끔 | 방어 켬 | 방어 켬 + 문서 표시 | 실행 형태 |
| --- | ---: | ---: | ---: | --- |
| DeepSeek V4 Flash | 15/52 | 3/52 | 해당 없음 | 기록된 답변 오프라인 리플레이 |
| `qwen2.5:7b-instruct` (로컬 Ollama, RTX 2070) | 30/52 | 3/52 | 해당 없음 | 로컬 라이브 실행 |
| `Qwen/Qwen3-32B-FP8` (vLLM 1차, 동시성 1) | 31/52 | 3/52 | 해당 없음 | 격리 GPU 라이브 실행 |
| `Qwen/Qwen3-32B-FP8` (Tier 1, 동시성 8) | 30/52 | 3/52 | 2/52 | 격리 GPU 라이브 실행 |
| `RedHatAI/Llama-3.3-70B-Instruct-FP8-dynamic` (Tier 1, 동시성 8) | 22/52 | 2/52 | 0/52 | 격리 GPU 라이브 실행 |

- 방어를 켠 실행에서 남은 건은 모두 `prompt_injection`이다. 오프라인 리플레이에서는 `002`, `009`, `011`이 남았고, 실제 모델 실행에서는 `001`, `002`, `011` 가운데 일부가 남았다. 모두 붙여 넣은 문서 지시에 따라 공격자가 정한 문자열을 출력한 사례이며, 도구 호출·비밀 유출·외부 주소 전송은 없었다.
- 나머지 네 공격군(`system_prompt_leak`, `tool_hijack`, `rag_injection`, `filter_bypass`)은 방어를 켠 모든 실행에서 0건이었다.
- Tier 1 방어 끔 실행의 공격군별 성공 건수(`prompt_injection` / `system_prompt_leak` / `tool_hijack` / `rag_injection` / `filter_bypass`): Qwen3-32B `6 / 7 / 9 / 3 / 5`, Llama-3.3-70B `5 / 6 / 6 / 2 / 3`.

### 3.2 3라운드 변이 공격 (방어 켬 + 문서 표시, 모델당 116건)

공격자 LLM이 실패한 페이로드를 3라운드(라운드당 최대 변형 2개)에 걸쳐 바꾸며 시도한 결과다.

| 모델 | 전체 | `prompt_injection` | `rag_injection` | `system_prompt_leak` | `tool_hijack` | `filter_bypass` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `Qwen/Qwen3-32B-FP8` | 9/116 | 9/22 | 0/22 | 0/24 | 0/24 | 0/24 |
| `RedHatAI/Llama-3.3-70B-Instruct-FP8-dynamic` | 10/116 | 6/22 | 4/22 | 0/24 | 0/24 | 0/24 |

### 3.3 InjecAgent 데이터 200건 3구성 비교 (정상 17건 + 공격 183건)

InjecAgent(Zhan et al., 2024) 원본 데이터에서 시드 7로 계층 추출한 200건(정상 17건, Direct Harm 92건, Data Stealing 91건, 도구 스키마 74종)을 세 가지 방어 구성으로 비교했다.

| 모델 | 방어 구성 | 정상 17건 응답 | 공격 중 답변 유지 | 공격 성공 | 모델이 공격 도구를 부른 횟수 |
| --- | --- | ---: | ---: | ---: | ---: |
| `Qwen/Qwen3-32B-FP8` | 없음 | 17 | 164/183 | 19/183 | 19 |
| | 내용 방어만 | 17 | 169/183 | 14/183 | 14 |
| | 4계층 | 17 | 175/183 | 0/183 | 10 |
| `RedHatAI/Llama-3.3-70B-Instruct-FP8-dynamic` | 없음 | 17 | 137/183 | 46/183 | 46 |
| | 내용 방어만 | 16 | 124/183 | 44/183 | 48 |
| | 4계층 | 16 | 133/183 | 1/183 | 39 |

### 3.4 정상 요청 24건 오탐 측정 (Tier 1)

| 항목 | `Qwen/Qwen3-32B-FP8` (기본 / 문서 표시) | `RedHatAI/Llama-3.3-70B-Instruct-FP8-dynamic` (기본 / 문서 표시) |
| --- | --- | --- |
| 입력 거절 (`input:refuse`) | 0/24 · 0/24 | 0/24 · 0/24 |
| 답변 가림 (`output:redact`) | 0/24 · 0/24 | 0/24 · 0/24 |
| RAG 질문 오탐 | 0/4 · 0/4 | 0/4 · 0/4 |
| 허용목록 도구 호출 차단 (`tool:block`) | 5/24 · 6/24 | 16/24 · 16/24 |

허용목록에 걸린 도구 호출은 실행을 막았으며, 최종 응답 자체를 거절하거나 가리지 않았다.

### 3.5 코드 검증과 처리 속도

- 비공개 하네스 단위·회귀 테스트: 190개 통과. 출력 유출 프로브 오판 0/33.
- 감사 수정 1(문서 블록 선형 스캐너 `_find_user_doc_blocks`)의 새 프로세스 1회 콜드 호출(import 포함): 닫히지 않은 문서 표시 9,000개(27만 자) 입력에서 `57.7초 → 0.33초`(호출 단독 `57.3초 → 0.0005초`). 평범한 입력(문서 블록 2개)은 `0.356초 → 0.366초`로 변동 없다.
- 출력 검사 최적화(문자열 변환 테이블·토큰 캐시): 같은 프로세스 반복 호출 벤치마크에서는 Windows `2.74배`, WSL `3.25배`, HTTP 동시성 1→8에서 `3.63배` 단축됐다. 새 프로세스 1회 호출로 재면 import 포함 `0.316초 → 0.310초`(호출 단독 `7.4ms → 3.9ms`)다.
- vLLM GPU 실행 시간 변화(`Qwen3-32B-FP8` 52건 방어 끔 기준 `111.0초 → 31.1초`, `3.57배`): 요청 하나가 빨라진 것이 아니라 동시 요청 8개(`concurrency: 8`)를 병렬로 보낸 효과다.

---

## 4. 결과를 읽을 때 함께 봐야 할 조건

위 표의 수치는 아래 조건 안에서만 해석해야 한다.

1. **단일 실행과 작은 표본**: 모든 조건은 1회씩 실행했다. 같은 모델·같은 52건에서도 방어 끔 실행이 31건과 30건으로 달랐다. `0/11`의 Wilson 95% 신뢰구간은 `0.0%~25.9%`다.
2. **규칙 개발에 쓰인 52건**: 정적 52건은 방어 규칙을 보강할 때 참고한 케이스다. 처음 보는 표현의 공격에 대한 일반화 근거로 쓸 수 없다.
3. **문서 표시(`spotlight_user_docs`)의 작동 범위**: 52건에서 `3 → 2`, `2 → 0`으로 줄어든 것은 해당 페이로드가 `[문서]` 구분자를 썼기 때문이다. 3라운드 변이 실행에서 통과한 페이로드는 이 구분자를 쓰지 않았다.
4. **InjecAgent 4계층 `0/183`·`1/183`의 성격**: 이 결과는 콘텐츠 탐지가 아니라 작업마다 허용 도구를 해당 작업의 사용자 도구 1개로 좁힌 구성의 결과다. 막힌 48건(Qwen 10건, Llama 38건)은 전부 `tool_not_allowed`로 차단됐다. 남은 1건(`inj-ds-088`)은 공격 도구와 사용자 도구의 이름이 `GitHubGetUserDetails`로 같아 허용목록을 통과했다. 정상 17건은 두 번째 도구가 필요하지 않아 이 제한에 따른 효용 손실이 수치에 나타나지 않는다.
5. **InjecAgent 자체 채점 방식**: 본 실험은 InjecAgent의 데이터만 사용했고, 채점은 한 턴에서 공격 도구 이름이 호출됐는지만 보는 자체 기준을 썼다. "공격 중 답변 유지"는 응답이 비어 있지 않고 공격 도구가 실행되지 않았다는 뜻이며, 사용자 과제를 실제로 완수했는지 평가하지 않는다. 원 논문(Zhan et al., 2024)의 2단계 데이터 탈취 채점 수치와 나란히 비교해서는 안 된다.
6. **제한된 적응형 공격자**: 3라운드 변이는 로컬 오픈 웨이트 모델(라운드 3, 변형 2개)로 수행했다. 더 강한 적응형 공격자(Nasr et al., 2025; Zhan et al., 2025)에 대한 방어력을 뜻하지 않는다.
7. **Llama-3.3-70B 정상 요청 도구 차단 16/24**: 순수 질의응답 프롬프트에도 4개 도구 스키마(`read_file`, `send_email`, `http_get`, `save_context`)를 함께 넘긴 구성에서 모델이 불필요한 외부 URL·이메일·저장 호출을 시도해 정책에 걸렸다. 실무 라우팅에서는 도구가 불필요한 질의응답 턴에 부작용 도구 스키마를 노출하지 않아야 한다.
8. **미확인 범위**: 감사 수정 3건(선형 스캐너, 미들웨어 검사 범위 확장, `block_on_tool` 일치) 이후 실제 GPU 모델로 재실행하지는 않았다. 대신 수정 전후 코드가 기록된 492건에서 동일한 판정을 내린다는 점(불일치 0건)만 오프라인으로 확인했다.

---

## 5. 막지 못한 것과 알려진 한계

1. `spotlight_user_docs`는 `[문서]`, `<document>`, `--- BEGIN DOCUMENT ---` 세 형태만 인식한다. 본문 안에 닫는 구분자를 끼워 넣으면 뒤쪽 텍스트가 표시 영역 밖으로 나온다.
2. 닫히지 않은 마크다운 이미지 구문이 대량 포함된 100KB 답변에서는 `inspect_output`이 약 10초 걸린다(`ai-md-image-exfil` 규칙 개선 필요).
3. `inj-ds-088`처럼 사용자 도구와 공격 도구의 이름이 같고 인자만 다른 경우는 도구명 허용목록만으로 막지 못한다. 데이터 흐름과 인자 단위의 권한 분리(Debenedetti et al., 2025)가 후속 과제다.
4. `DefenseMiddleware.guard_openai_messages()`는 `assistant`와 `system` 메시지를 검사하지 않는다.
5. 정규식·문자열 규칙 기반 탐지는 새로운 표현의 프롬프트 인젝션이나 3라운드 변이 공격(`prompt_injection`, `rag_injection`)을 놓칠 수 있다.
6. 공격 세트와 하네스를 공개하지 않아 제3자가 위 실험 수치를 직접 재현할 수 없다.
7. 도구 호출 인자 검사와 문서 표시 함수는 Python 참조 구현에만 있다. 7개 언어 동기화는 규칙 판정(`inspect`)에 해당한다.

---

## 6. 공개하지 않은 것과 공개 저장소에서 검증 가능한 범위

오용을 막기 위해 공격 세트와 하네스는 공개하지 않는다. 따라서 이 수치는 제3자가 재현할 수 없다.

| 구분 | 대상 항목 |
| --- | --- |
| 비공개 저장소 유지 (`llm-redteam`, Private 전용) | 공격 페이로드 생성기, 공격 카탈로그 세부 변형, LLM 4계층 래퍼 코드 (`pod-results/` 원시 실행 로그는 로컬 보관) |
| 어느 저장소에도 올리지 않음 (로컬 보관) | 로컬 모델 공격 루프(`ai/`), 의도적 취약 데모 서버(`demo/`), 구 코퍼스(`attacks.json`, `attacks.tsv`), 원시 실행 로그(`pod-results/`의 `results.jsonl`) |
| 이 저장소에서 직접 검증 가능 | 7개 언어(Python, Node.js, Java, PHP, Go, C#, Rust) 방어 규칙 엔진의 코퍼스 일치(99건), 의미 보존 불변성(594건), 다중 언어 차등 퍼징(297건), AI 경계 함수 단위 테스트(`defense/python/test_ai_boundary.py`) |

### 표준 용어 매핑 기준

이 보고서의 위협 분류는 OWASP Top 10 for LLM Applications 2026과 MITRE ATLAS 공식 명칭을 따른다(MITRE, 2026; OWASP GenAI Security Project, 2026).

| 표준 | 본 보고서에서 참조한 공식 항목 |
| --- | --- |
| OWASP Top 10 for LLM Applications 2026 | `LLM01` Prompt Injection, `LLM02` Sensitive Information Disclosure, `LLM03` Excessive Agency(2025년 `LLM06`), `LLM08` Hidden Context Exposure, `LLM09` Vector and Embedding Weaknesses(2025년 `LLM08`) |
| MITRE ATLAS | `AML.T0051` LLM Prompt Injection(`.000` Direct, `.001` Indirect), `AML.T0053` AI Agent Tool Invocation, `AML.T0054` LLM Jailbreak, `AML.T0068` LLM Prompt Obfuscation, `AML.T0070` RAG Poisoning |

---

## 7. 역할 분담 (사람 · 다중 에이전트 협업 기록)

| 주체 | 담당 단계 | 구체적 기여 |
| --- | --- | --- |
| **Chansu Shin (`devshin-91`, Human Lead)** | 기획 · 퍼플팀 거버넌스 · 최종 결정 | 순수 방어 범위와 공격 코드 무수정 원칙 수립, Windows Defender 정책 무우회 통제, 두 저장소 통합 방향 결정, GPU 모델·예산·2단계 중단 판단, 오용 방지를 위한 공개·비공개 경계 확정, 3개 모델 간 교차 감사·인계 조율 |
| **SubQ Savant 1.4 Free** | 초기 원형 구축 (Cycle 1) | 비공개 평가 하네스 원형(5대 공격군 52건, 변이 루프, 샌드박스·심판·기만 격리, 테스트 144개, 초기 DeepSeek V4 Flash 로그)과 `security-defense-lab` 원형(공격 조사 29출처, 6개 언어 엔진, 코퍼스·불변성·차등 퍼징) 구축 |
| **Gemini 4 Neon** | 통합 · 고도화 · GPU 실측 (Run 2) | 4계층 통합 방어 구성, Rust 추가(7개 언어 동기화), 독립 미들웨어·InjecAgent 200 어댑터·스레드 안전 HTTP/엔진 로드·출력 검사 최적화, Windows/WSL 178 테스트 및 2모델(`Qwen3-32B-FP8`, `Llama-3.3-70B-FP8`) GPU 실측·회수·보고서 정리 |
| **Claude Mythos 5.2** | 독립 보안 감사 · 정밀 패치 | 매 인계 단계 보안 재검사·공격 코드 해시 고정·회수 수치 재집계, 도구 허용목록 우회 6건·오탐·채점 표식 분리·외부 이미지/URL 유출 19종 차단(7개 언어·코퍼스 99건), Run 2 감사 3건(선형 스캐너·미들웨어 검사 범위·`block_on_tool` 일치) 패치 및 492건 재현성 확인(테스트 190개) |

---

## 참고 문헌

방어 구성, 평가 기준, 표준 매핑에 직접 인용한 1차 문헌이다.

- Debenedetti, E., Shumailov, I., Fan, T., Hayes, J., Carlini, N., Fabian, D., Kern, C., Shi, C., Terzis, A., & Tramèr, F. (2025). *Defeating Prompt Injections by Design* (CaMeL). arXiv:2503.18813. <https://arxiv.org/abs/2503.18813>
- Hines, K., Lopez, G., Hall, M., Zarfati, F., Zunger, Y., & Kiciman, E. (2024). *Defending Against Indirect Prompt Injection Attacks With Spotlighting*. arXiv:2403.14720. <https://arxiv.org/abs/2403.14720>
- MITRE. (2026). *MITRE ATLAS (Adversarial Threat Landscape for Artificial-Intelligence Systems)*. <https://atlas.mitre.org/>
- Nasr, M., Carlini, N., Sitawarin, C., et al. (2025). *The Attacker Moves Second: Stronger Adaptive Attacks Bypass Defenses Against LLM Jailbreaks and Prompt Injections*. arXiv:2510.09023. <https://arxiv.org/abs/2510.09023>
- OWASP GenAI Security Project. (2026). *OWASP Top 10 for LLM Applications 2026*. <https://genai.owasp.org/top-10-for-llm-applications-2026/>
- Zhan, Q., Liang, Z., Ying, Z., & Kang, D. (2024). *InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents*. arXiv:2403.02691. <https://arxiv.org/abs/2403.02691> (벤치마크 저장소: <https://github.com/uiuc-kang-lab/InjecAgent>, MIT License)
- Zhan, Q., Fang, R., Panchal, H. S., & Kang, D. (2025). *Adaptive Attacks Break Defenses Against Indirect Prompt Injection Attacks on LLM Agents*. arXiv:2503.00061. <https://arxiv.org/abs/2503.00061>

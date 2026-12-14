# 수용 기준 (Build 단계 오라클)

조사 보고서 `brief.html`에서 도출한, 시험 가능한 기준. 근거 출처는 `evidence_ledger.json`의 ID다.
`ENTAILED`만 단단한 기준으로 삼고, `PARTIALLY_SUPPORTED`는 가정으로 표시한다.

| ID | 시험 가능한 문장 | 근거 | 판정 |
|---|---|---|---|
| AC-1 | 같은 54개 공격·정상 코퍼스가 PHP·Java·Node·Python 네 구현에서 모두 기대 판정(block/flag/allow)과 일치한다. | src-3, src-8, src-17, src-21 (코퍼스는 자체 구성) | ENTAILED |
| AC-2 | 인코딩 계층(반복 URL 디코드, HTML 엔티티, NUL·제로폭, NFKC, JSON 유니코드 이스케이프)을 정규화한 뒤에도 기존 규칙이 같은 결론을 낸다. | src-28 (겹친 인코딩이 단일 디코드를 우회) | ENTAILED |
| AC-3 | 각 언어의 의도적 취약 엔드포인트는 표식(canary) 값이 새고, 같은 공격이 방어 엔드포인트에서는 403으로 차단된다. | src-9, src-18 (접근자 체인·샌드박스 컨텍스트) | ENTAILED |
| AC-4 | 방어 엔드포인트는 정상 요청(산술식, 평범한 JSON, 상대 경로, `user.name`)을 200으로 통과시킨다(오탐 0). | src-22 (입력 검사는 경계가 아니다 → 오탐 비용을 측정) | ENTAILED |
| AC-5 | AI 입력 경계는 신뢰할 수 없는 텍스트를 요청별 무작위 표식으로 표시(spotlighting)할 수 있다. | src-23 | ENTAILED |
| AC-6 | AI 출력 경계는 마크다운·HTML 이미지 URL을 통한 유출과 시스템 프롬프트/비밀 노출을 block 또는 flag로 잡는다. | src-21 | ENTAILED |
| AC-7 | 도구 호출은 허용 목록 밖 이름을 거부하고, 인자에 셸 메타문자가 있으면 차단한다. | src-25, src-26 | ENTAILED |
| AC-8 | 로컬 7B 모델을 공격자·방어자로 쓰는 레드팀 루프가 2라운드 돌고, 결과가 JSON에 기록된다. | src-27 (도구 오염 ASR 측정) | PARTIALLY_SUPPORTED (모델 크기·표본 n=24) |
| AC-9 | 디버깅 루프에서 찾은 우회(JSON 유니코드 이스케이프)를 고친 뒤 네 구현이 다시 전부 통과한다. | src-28 | ENTAILED |
| AC-10 | 보고서는 출처 장부와 100% 일치하고, HTML 보안·접근성 게이트를 통과한다. | src-1 … src-29 | ENTAILED |

## 범위 밖 (이번 실행에서 하지 않은 것)

- 실제 프로덕션 PHP/Java/Node/Python 앱에 대한 침투 시험.
- RunPod 원격 GPU에서 큰 모델을 쓰는 AI 공격/방어 시험 (계정·자원 필요).
- 실제 MCP 서버에 대한 도구 오염 시험.

"""JSON 코퍼스를 Java·Go·C#·Rust 시험이 읽는 TSV로 내보낸다. 원본(JSON)이 유일한 기준이다.

사용: python tools/export_corpus.py [코퍼스 이름]   (기본 attacks, 예: defense_corpus)
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STEM = sys.argv[1] if len(sys.argv) > 1 else "attacks"
CORPUS = ROOT / "corpus" / f"{STEM}.json"
OUT = ROOT / "corpus" / f"{STEM}.tsv"


def main() -> None:
    cases = json.loads(CORPUS.read_text(encoding="utf-8"))["cases"]
    lines = ["id\tcontext\texpect\tpayload"]
    for case in cases:
        payload = case["payload"].replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r")
        lines.append(f"{case['id']}\t{case['context']}\t{case['expect']}\t{payload}")
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {len(cases)} cases to {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()

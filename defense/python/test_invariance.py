"""불변성 시험: 의미를 보존하는 변형이 판정을 'allow'로 바꾸면 버그다.

입력은 네 언어가 공유하는 corpus/invariance_inputs.tsv (tools/gen_mutations.py 생성).
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from defense import inspect  # noqa: E402

TSV = Path(__file__).resolve().parents[2] / "corpus" / "invariance_inputs.tsv"


def unescape(text: str) -> str:
    out = []
    i = 0
    while i < len(text):
        if text[i] == "\\" and i + 1 < len(text):
            nxt = text[i + 1]
            out.append({"\\": "\\", "t": "\t", "n": "\n", "r": "\r"}.get(nxt, "\\" + nxt))
            i += 2
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


class InvarianceTest(unittest.TestCase):
    def test_shared_invariance_inputs(self) -> None:
        lines = TSV.read_text(encoding="utf-8").splitlines()[1:]
        failures: list[str] = []
        checked = 0
        for line in lines:
            if not line:
                continue
            fid, context, expect, payload = line.split("\t", 3)
            verdict = inspect(unescape(payload), context).verdict
            checked += 1
            if expect != "allow" and verdict == "allow":
                failures.append(f"{fid}: {expect} -> allow")
            if expect == "allow" and verdict != "allow":
                failures.append(f"{fid}: allow -> {verdict}")
        self.assertGreaterEqual(checked, 300)
        self.assertEqual(failures, [], "\n".join(failures))


if __name__ == "__main__":
    unittest.main(verbosity=2)

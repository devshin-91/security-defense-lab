"""공통 코퍼스로 방어 엔진을 검사한다. 모든 언어 구현이 같은 기대값을 쓴다."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from defense import inspect  # noqa: E402

CORPUS = Path(__file__).resolve().parents[2] / "corpus" / "defense_corpus.json"


def load_cases() -> list[dict]:
    return json.loads(CORPUS.read_text(encoding="utf-8"))["cases"]


class CorpusTest(unittest.TestCase):
    def test_corpus(self) -> None:
        cases = load_cases()
        self.assertGreaterEqual(len(cases), 50)
        failures = []
        for case in cases:
            verdict = inspect(case["payload"], case["context"]).verdict
            if verdict != case["expect"]:
                failures.append(f"{case['id']}: expected {case['expect']}, got {verdict} ({case['payload'][:60]!r})")
        self.assertEqual(failures, [], "\n".join(failures))


if __name__ == "__main__":
    unittest.main(verbosity=2)

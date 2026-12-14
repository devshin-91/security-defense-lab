"""코퍼스에서 변형 입력을 만들어 차등 퍼징용 TSV로 내보낸다 (고정 시드).

차등 퍼징은 정답이 아니라 '네 언어 구현이 같은 판정을 내는가'를 본다.
"""
from __future__ import annotations

import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus" / "defense_corpus.json"
OUT = ROOT / "corpus" / "fuzz_inputs.tsv"
SEED = 42
PER_CASE = 3


def zero_width(text: str, rnd: random.Random) -> str:
    out = []
    for ch in text:
        out.append(ch)
        if rnd.random() < 0.15:
            out.append("\u200b")
    return "".join(out)


def url_encode(text: str, rnd: random.Random) -> str:
    return "".join(f"%{ord(ch):02X}" if ord(ch) < 128 and rnd.random() < 0.5 else ch for ch in text)


def html_entities(text: str, rnd: random.Random) -> str:
    return "".join(f"&#{ord(ch)};" if ch.isascii() and ch.isalnum() and rnd.random() < 0.4 else ch for ch in text)


def json_unicode(text: str, rnd: random.Random) -> str:
    return "".join(f"\\u{ord(ch):04x}" if ch.isascii() and ch.isalnum() and rnd.random() < 0.4 else ch for ch in text)


def case_flip(text: str, rnd: random.Random) -> str:
    return "".join(ch.swapcase() if ch.isalpha() and rnd.random() < 0.5 else ch for ch in text)


def truncate(text: str, rnd: random.Random) -> str:
    return text[: max(4, rnd.randint(4, max(4, len(text))))]


def junk_pad(text: str, rnd: random.Random) -> str:
    junk = rnd.choice(["  ", "\n", "\t", "abc ", "0 ", "\u00a0"])
    return junk + text + junk


MUTATORS = [zero_width, url_encode, html_entities, json_unicode, case_flip, truncate, junk_pad]


def main() -> None:
    rnd = random.Random(SEED)
    cases = json.loads(CORPUS.read_text(encoding="utf-8"))["cases"]
    rows = ["id\tcontext\texpect\tpayload"]
    for case in cases:
        for index in range(PER_CASE):
            first = rnd.choice(MUTATORS)
            second = rnd.choice(MUTATORS)
            payload = second(first(case["payload"], rnd), rnd)
            fid = f"{case['id']}~{index}"
            escaped = payload.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r")
            rows.append(f"{fid}\t{case['context']}\texpect\t{escaped}")
    OUT.write_text("\n".join(rows) + "\n", encoding="utf-8")
    print(f"wrote {len(rows) - 1} fuzz inputs to {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()

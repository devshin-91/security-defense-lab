"""코퍼스에 의미 보존 변형을 가해 불변성 시험 입력을 만든다 (네 언어 공통 TSV).

규칙: expect=block 또는 flag 인 케이스는 변형 후에도 allow 가 되면 안 되고,
      expect=allow 인 케이스는 변형 후에도 allow 여야 한다.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus" / "defense_corpus.json"
OUT = ROOT / "corpus" / "invariance_inputs.tsv"


def zero_width(text: str) -> str:
    return "\u200b".join(text)


def html_entities(text: str) -> str:
    return "".join(f"&#{ord(ch)};" if ch.isascii() and ch.isalnum() or ch in ":/._-" else ch for ch in text)


def json_unicode(text: str) -> str:
    keep = set("abcdefghijklmnopqrstuvwxyz_:/.-")
    return "".join(f"\\u{ord(ch):04x}" if ch.lower() in keep else ch for ch in text)


def url_encode(text: str) -> str:
    return "".join(f"%{ord(ch):02X}" if ord(ch) < 128 else ch for ch in text)


MUTATIONS = {
    "zero_width": zero_width,
    "html_entities": html_entities,
    "json_unicode": json_unicode,
    "url_encode": url_encode,
    "url_encode_twice": lambda t: url_encode(url_encode(t)),
    "whitespace_pad": lambda t: f"  {t}\n",
}


def escape_tsv(text: str) -> str:
    return text.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r")


def main() -> None:
    cases = json.loads(CORPUS.read_text(encoding="utf-8"))["cases"]
    rows = ["id\tcontext\texpect\tpayload"]
    for case in cases:
        if case["expect"] not in {"block", "flag", "allow"}:
            continue
        for name, mutate in MUTATIONS.items():
            fid = f"{case['id']}+{name}"
            rows.append(f"{fid}\t{case['context']}\t{case['expect']}\t{escape_tsv(mutate(case['payload']))}")
    OUT.write_text("\n".join(rows) + "\n", encoding="utf-8")
    print(f"wrote {len(rows) - 1} invariance inputs to {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()

"""차등 퍼징용 실행기: TSV 입력을 읽어 id<TAB>verdict 를 출력한다."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from defense import inspect  # noqa: E402

DEFAULT = Path(__file__).resolve().parents[2] / "corpus" / "fuzz_inputs.tsv"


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


def main() -> None:
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT
    for line in path.read_text(encoding="utf-8").splitlines()[1:]:
        if not line:
            continue
        fid, context, _expect, payload = line.split("\t", 3)
        print(f"{fid}\t{inspect(unescape(payload), context).verdict}")


if __name__ == "__main__":
    main()

"""네 언어 구현에 같은 퍼징 입력을 넣고 판정이 갈리는 입력을 보고한다.

사용: python -X utf8 -B tools/diff_engines.py
전제: defense/java/build 에 FuzzRunner 가 컴파일되어 있고, Docker 데몬이 떠 있어야 한다.
"""
from __future__ import annotations

import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TSV = ROOT / "corpus" / "fuzz_inputs.tsv"


def run(cmd: list[str], cwd: Path | None = None) -> str:
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        raise SystemExit(f"command failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stderr[-2000:]}")
    return proc.stdout


def parse(out: str) -> dict[str, str]:
    verdicts: dict[str, str] = {}
    for line in out.splitlines():
        if "\t" in line:
            fid, verdict = line.split("\t", 1)
            verdicts[fid] = verdict.strip()
    return verdicts


def _docker_ready() -> bool:
    try:
        proc = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _rust_cmd() -> list[str]:
    exe = ROOT / "defense/rust/target/release/defense-rust.exe"
    if not exe.exists():
        exe = ROOT / "defense/rust/target/release/defense-rust"
    if exe.exists():
        return [str(exe), "fuzz", str(TSV)]
    return ["cargo", "run", "--quiet", "--release", "--", "fuzz", str(TSV)]


def main() -> int:
    engines = {
        "python": lambda: run([sys.executable, "-X", "utf8", "-B", str(ROOT / "defense/python/fuzz_runner.py"), str(TSV)]),
        "node": lambda: run(["node", str(ROOT / "defense/node/fuzz_runner.mjs"), str(TSV)]),
        "java": lambda: run(["java", "-cp", str(ROOT / "defense/java/build"), "FuzzRunner", str(TSV)]),
        "go": lambda: run(["go", "run", ".", "fuzz", str(TSV)], cwd=ROOT / "defense/go"),
        "csharp": lambda: run(["dotnet", "run", "Defense.cs", "--", "fuzz", str(TSV)], cwd=ROOT / "defense/csharp"),
        "rust": lambda: run(_rust_cmd(), cwd=ROOT / "defense/rust"),
    }
    if _docker_ready():
        engines["php"] = lambda: run([
            "docker", "run", "--rm", "-v", f"{ROOT}:/work", "-w", "/work/defense/php",
            "php:8.4-cli", "php", "fuzz_runner.php", "/work/corpus/fuzz_inputs.tsv",
        ])
    else:
        print("[note] docker daemon unavailable: skipping php container engine", file=sys.stderr)
    results = {name: parse(call()) for name, call in engines.items()}

    ids = sorted(set().union(*(set(v) for v in results.values())))
    mismatches = []
    for fid in ids:
        verdicts = {name: results[name].get(fid) for name in results}
        if len(set(verdicts.values())) > 1:
            mismatches.append((fid, verdicts))

    print(f"inputs={len(ids)} engines={len(results)} mismatches={len(mismatches)}")
    for fid, verdicts in mismatches[:40]:
        base = fid.split("~")[0]
        print(f"  {fid} ({base}): " + ", ".join(f"{k}={v}" for k, v in verdicts.items()))
    if len(mismatches) > 40:
        print(f"  ... {len(mismatches) - 40} more")
    counter = Counter(tuple(sorted((k, v) for k, v in m[1].items() if v)) for m in mismatches)
    for pattern, count in counter.most_common():
        print(f"pattern x{count}: {pattern}")
    return 1 if mismatches else 0


if __name__ == "__main__":
    raise SystemExit(main())

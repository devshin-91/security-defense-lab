"""evidence_ledger.json의 출처를 내려받아 로컬 사본과 sha256 매니페스트를 만든다.

원본 원장은 그대로 두고, 매니페스트(sources_manifest.json)에 파일·해시·HTTP 상태를 기록한다.
"""
from __future__ import annotations

import hashlib
import json
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEDGER = ROOT / "loop" / "01-research" / "evidence_ledger.json"
OUT = ROOT / "loop" / "01-research" / "sources"
MANIFEST = ROOT / "loop" / "01-research" / "sources_manifest.json"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) SubQ-research/1.0"


def main() -> None:
    sources = json.loads(LEDGER.read_text(encoding="utf-8"))["sources"]
    OUT.mkdir(parents=True, exist_ok=True)
    manifest = []
    for source in sources:
        url = source["canonical_url"]
        sid = source["source_id"]
        entry = {"source_id": sid, "url": url, "status": None, "file": None, "sha256": None, "bytes": 0, "error": None}
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = resp.read()
                entry["status"] = resp.status
                ext = ".pdf" if url.lower().endswith(".pdf") else ".html"
                path = OUT / f"{sid}{ext}"
                path.write_bytes(data)
                entry["file"] = str(path.relative_to(ROOT)).replace("\\", "/")
                entry["sha256"] = hashlib.sha256(data).hexdigest()
                entry["bytes"] = len(data)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            entry["error"] = f"{type(exc).__name__}: {exc}"
        manifest.append(entry)
        print(f"{sid:6s} {entry['status'] or '-':>4} {entry['bytes']:>8} {url} {entry['error'] or ''}")
    MANIFEST.write_text(json.dumps({"sources": manifest}, ensure_ascii=False, indent=2), encoding="utf-8")
    ok = sum(1 for e in manifest if e["file"])
    print(f"saved {ok}/{len(manifest)} -> {MANIFEST.relative_to(ROOT)}")


if __name__ == "__main__":
    main()

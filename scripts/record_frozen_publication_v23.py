#!/usr/bin/env python3
"""Create a cross-platform, canonical-text publication manifest."""
from __future__ import annotations

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
previous = ROOT / "FROZEN_PUBLICATION_SHA256_V22.txt"
output = ROOT / "FROZEN_PUBLICATION_SHA256_V23.txt"
if output.exists():
    raise SystemExit("Refusing to overwrite FROZEN_PUBLICATION_SHA256_V23.txt")

def canonical_bytes(path: Path) -> bytes:
    data = path.read_bytes()
    if b"\x00" not in data:
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            pass
        else:
            data = data.replace(b"\r\n", b"\n")
    return data

paths = set()
for line in previous.read_text(encoding="utf-8").splitlines():
    if line.strip():
        _digest, relative = line.split(None, 1)
        paths.add(relative.strip())
paths.update({
    "FROZEN_PUBLICATION_SHA256_V22.txt",
    "scripts/record_frozen_publication_v23.py",
    "scripts/verify_frozen_protocol_v23.py",
})
missing = sorted(relative for relative in paths if not (ROOT / relative).is_file())
if missing:
    raise SystemExit(f"Manifest inputs are missing: {missing}")
rows = []
for relative in sorted(paths):
    digest = hashlib.sha256(canonical_bytes(ROOT / relative)).hexdigest()
    rows.append(f"{digest}  {relative}")
output.write_bytes(("\n".join(rows) + "\n").encode("utf-8"))
print(f"FROZEN_PUBLICATION_PROTOCOL_V23_FILES={len(rows)}")


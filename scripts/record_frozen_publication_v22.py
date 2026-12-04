#!/usr/bin/env python3
"""Create the next immutable publication manifest without rewriting v21."""
from __future__ import annotations

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
previous = ROOT / "FROZEN_PUBLICATION_SHA256_V21.txt"
output = ROOT / "FROZEN_PUBLICATION_SHA256_V22.txt"
if output.exists():
    raise SystemExit("Refusing to overwrite FROZEN_PUBLICATION_SHA256_V22.txt")

paths = set()
for line in previous.read_text(encoding="utf-8").splitlines():
    if line.strip():
        _digest, relative = line.split(None, 1)
        paths.add(relative.strip())
paths.update({
    "FROZEN_PUBLICATION_SHA256_V21.txt",
    "scripts/record_frozen_publication_v22.py",
    "scripts/verify_frozen_protocol_v22.py",
})
missing = sorted(relative for relative in paths if not (ROOT / relative).is_file())
if missing:
    raise SystemExit(f"Manifest inputs are missing: {missing}")
rows = []
for relative in sorted(paths):
    digest = hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()
    rows.append(f"{digest}  {relative}")
output.write_text("\n".join(rows) + "\n", encoding="utf-8")
print(f"FROZEN_PUBLICATION_PROTOCOL_V22_FILES={len(rows)}")


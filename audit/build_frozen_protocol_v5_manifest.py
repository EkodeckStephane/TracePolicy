#!/usr/bin/env python3
"""Create an immutable v5 hash snapshot from v4 paths plus the v5 verifier."""
from __future__ import annotations

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
source = ROOT / "FROZEN_PUBLICATION_SHA256_V4.txt"
target = ROOT / "FROZEN_PUBLICATION_SHA256_V5.txt"
paths = {
    line.split(None, 1)[1].strip()
    for line in source.read_text(encoding="utf-8").splitlines()
    if line.strip()
}
paths.add("scripts/verify_frozen_protocol_v5.py")
lines = []
for relative in sorted(paths):
    digest = hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()
    lines.append(f"{digest}  {relative}")
target.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"Wrote {target.name}: {len(lines)} files")

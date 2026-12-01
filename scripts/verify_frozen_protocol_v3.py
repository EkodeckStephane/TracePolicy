#!/usr/bin/env python3
"""Verify the v3 publication snapshot without rewriting the historical v2 manifest."""
from pathlib import Path
import hashlib

ROOT = Path(__file__).resolve().parents[1]
manifest = ROOT / "FROZEN_PUBLICATION_SHA256_V3.txt"
if not manifest.exists():
    raise SystemExit("Missing FROZEN_PUBLICATION_SHA256_V3.txt")
bad = []
count = 0
for line in manifest.read_text(encoding="utf-8").splitlines():
    if not line.strip():
        continue
    expected, relative = line.split(None, 1)
    relative = relative.strip()
    path = ROOT / relative
    count += 1
    if not path.is_file():
        bad.append((relative, "MISSING", expected))
        continue
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual != expected:
        bad.append((relative, actual, expected))
print(f"PUBLICATION_PROTOCOL_V3_FILES={count} MISMATCHES={len(bad)}")
for item in bad:
    print("MISMATCH", *item)
if bad:
    raise SystemExit(2)

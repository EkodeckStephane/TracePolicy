#!/usr/bin/env python3
"""Verify the v23 frozen revision snapshot across platform line endings."""
from pathlib import Path
import hashlib

ROOT = Path(__file__).resolve().parents[1]
manifest = ROOT / "FROZEN_PUBLICATION_SHA256_V23.txt"
if not manifest.exists():
    raise SystemExit("Missing FROZEN_PUBLICATION_SHA256_V23.txt")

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
    actual = hashlib.sha256(canonical_bytes(path)).hexdigest()
    if actual != expected:
        bad.append((relative, actual, expected))
print(f"PUBLICATION_PROTOCOL_V23_FILES={count} MISMATCHES={len(bad)}")
for item in bad:
    print("MISMATCH", *item)
if bad:
    raise SystemExit(2)


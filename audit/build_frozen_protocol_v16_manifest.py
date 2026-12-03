"""Create the v16 frozen publication snapshot for distributed input validation."""
from __future__ import annotations

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "FROZEN_PUBLICATION_SHA256_V15.txt"
TARGET = ROOT / "FROZEN_PUBLICATION_SHA256_V16.txt"
ALLOWED = {
    ".github/workflows/revision-tests.yml",
    "src/revision_distributed.py",
    "tests/test_revision_distributed.py",
}
ADDED = {
    "audit/G2_DISTRIBUTED_INGESTION_BOUNDARY_AUDIT_2026-12-02.md",
    "audit/build_frozen_protocol_v16_manifest.py",
    "scripts/verify_frozen_protocol_v16.py",
}

previous = {}
for line in SOURCE.read_text(encoding="utf-8").splitlines():
    if line.strip():
        digest, relative = line.split(None, 1)
        previous[relative.strip()] = digest

for relative, expected in previous.items():
    actual = hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()
    if relative not in ALLOWED and actual != expected:
        raise SystemExit(f"Unexpected change outside v16 scope: {relative}")

paths = set(previous) | ADDED
missing = sorted(path for path in paths if not (ROOT / path).is_file())
if missing:
    raise SystemExit(f"Missing v16 publication files: {missing}")
lines = [f"{hashlib.sha256((ROOT / path).read_bytes()).hexdigest()}  {path}"
         for path in sorted(paths)]
TARGET.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
print(f"Wrote {TARGET.name}: {len(lines)} files; scoped updates={len(ALLOWED)}")

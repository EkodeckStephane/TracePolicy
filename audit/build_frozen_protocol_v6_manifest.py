#!/usr/bin/env python3
"""Create v6 from v5, admitting only the API verifier fix and its guardrails."""
from __future__ import annotations

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "FROZEN_PUBLICATION_SHA256_V5.txt"
TARGET = ROOT / "FROZEN_PUBLICATION_SHA256_V6.txt"
ALLOWED = {
    "src/trace_policy_engine.py",
    "tests/test_revision_explanations.py",
    ".github/workflows/revision-tests.yml",
}
ADDED = {
    "scripts/verify_frozen_protocol_v6.py",
    "audit/build_frozen_protocol_v6_manifest.py",
}

previous = {}
for line in SOURCE.read_text(encoding="utf-8").splitlines():
    if line.strip():
        digest, relative = line.split(None, 1)
        previous[relative.strip()] = digest

for relative, expected in previous.items():
    actual = hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()
    if relative not in ALLOWED and actual != expected:
        raise SystemExit(f"Unexpected change outside v6 scope: {relative}")

paths = set(previous) | ADDED
lines = [f"{hashlib.sha256((ROOT / p).read_bytes()).hexdigest()}  {p}"
         for p in sorted(paths)]
TARGET.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"Wrote {TARGET.name}: {len(lines)} files; scoped updates={len(ALLOWED)}")

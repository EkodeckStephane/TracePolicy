from __future__ import annotations

import hashlib
from pathlib import Path

root = Path(__file__).resolve().parents[1]
old = root / "FROZEN_PUBLICATION_SHA256_V3.txt"
new = root / "FROZEN_PUBLICATION_SHA256_V4.txt"
allowed_updates = {".github/workflows/revision-tests.yml", "src/trace_policy_engine.py",
                   "tests/test_semantics.py"}
rows = []
updates = set()
included = set()
for line in old.read_text(encoding="utf-8").splitlines():
    if not line.strip():
        continue
    expected, relative = line.split(None, 1)
    relative = relative.strip()
    path = root / relative
    if not path.is_file():
        raise FileNotFoundError(relative)
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual != expected:
        updates.add(relative)
    included.add(relative)
    rows.append(f"{actual}  {relative}")
if updates != allowed_updates:
    raise SystemExit(f"Unexpected v3-to-v4 file changes: {sorted(updates)}")
for relative in ("audit/build_frozen_protocol_v4_manifest.py", "scripts/verify_frozen_protocol_v4.py"):
    if relative not in included:
        path = root / relative
        rows.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {relative}")
new.write_text("\n".join(rows) + "\n", encoding="utf-8")
print(f"V3_RETAINED={old.name}; V4_FILES={len(rows)}; UPDATED={sorted(updates)}")

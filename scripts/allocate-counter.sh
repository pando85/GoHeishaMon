#!/bin/sh
# scripts/allocate-counter.sh — monotonic release counter ledger.
#
# The ledger (release-counters.json at the repo root) records every allocated
# counter as a historical fact. Counters are strictly increasing across distinct
# releases. Historical collisions (e.g. rc1/rc2/rc3 all at 2000000) are recorded
# as-is and never rewritten.
#
# Subcommands:
#   validate          Check ledger schema and integrity (fail closed).
#   next              Print max(counter)+1 (the next available counter).
#   add VERSION CNT   Record a new allocation. Refuses duplicate versions and
#                     non-increasing counters (idempotent if same version+counter).
#
# Usage:
#   scripts/allocate-counter.sh validate
#   scripts/allocate-counter.sh next
#   scripts/allocate-counter.sh add 2.0.0-rc4 2000001
#
# Environment:
#   COUNTER_LEDGER    path to the ledger file (default: release-counters.json
#                     relative to the repo root).

set -eu

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)
LEDGER="${COUNTER_LEDGER:-$REPO_ROOT/release-counters.json}"

die() { printf 'allocate-counter: %s\n' "$1" >&2; exit 1; }

# --- validate ---------------------------------------------------------------
cmd_validate() {
    [ -f "$LEDGER" ] || die "ledger not found: $LEDGER"
    python3 - "$LEDGER" <<'PYEOF'
import json
import sys

path = sys.argv[1]
try:
    with open(path, "r") as f:
        data = json.load(f)
except (json.JSONDecodeError, OSError) as e:
    print(f"validate: corrupt ledger: {e}", file=sys.stderr)
    sys.exit(1)

if not isinstance(data, dict):
    print("validate: top-level must be an object", file=sys.stderr)
    sys.exit(1)
if data.get("schema") != 1:
    print(f"validate: unsupported schema {data.get('schema')!r}", file=sys.stderr)
    sys.exit(1)
entries = data.get("entries")
if not isinstance(entries, list):
    print("validate: entries must be an array", file=sys.stderr)
    sys.exit(1)

seen_versions = set()
for i, e in enumerate(entries):
    if not isinstance(e, dict):
        print(f"validate: entry {i} is not an object", file=sys.stderr)
        sys.exit(1)
    v = e.get("version")
    c = e.get("counter")
    if not isinstance(v, str) or not v:
        print(f"validate: entry {i} has invalid version", file=sys.stderr)
        sys.exit(1)
    if not isinstance(c, int) or c <= 0:
        print(f"validate: entry {i} has invalid counter {c!r}", file=sys.stderr)
        sys.exit(1)
    if v in seen_versions:
        print(f"validate: duplicate version {v!r}", file=sys.stderr)
        sys.exit(1)
    seen_versions.add(v)

print("validate: ok")
PYEOF
}

# --- next -------------------------------------------------------------------
cmd_next() {
    cmd_validate >/dev/null
    python3 - "$LEDGER" <<'PYEOF'
import json
import sys

with open(sys.argv[1], "r") as f:
    data = json.load(f)
entries = data.get("entries", [])
if not entries:
    print(1)
else:
    print(max(e["counter"] for e in entries) + 1)
PYEOF
}

# --- add --------------------------------------------------------------------
cmd_add() {
    [ "$#" -ge 2 ] || die "usage: allocate-counter.sh add VERSION COUNTER"
    version="$1"
    counter="$2"

    case "$version" in
        *[!0-9A-Za-z.-]*|'') die "invalid version: $version" ;;
    esac
    case "$counter" in
        ''|*[!0-9]*) die "counter must be a positive integer: $counter" ;;
    esac
    [ "$counter" -gt 0 ] || die "counter must be > 0"

    cmd_validate >/dev/null

    python3 - "$LEDGER" "$version" "$counter" <<'PYEOF'
import json
import os
import sys
import tempfile

path, version, counter_str = sys.argv[1:4]
counter = int(counter_str)

with open(path, "r") as f:
    data = json.load(f)

entries = data["entries"]

# Check for duplicate version.
for e in entries:
    if e["version"] == version:
        # Idempotent: same version + same counter is OK (re-run safety).
        if e["counter"] == counter:
            print(f"add: idempotent — {version} already at counter {counter}")
            sys.exit(0)
        print(f"add: version {version} already exists with counter {e['counter']}",
              file=sys.stderr)
        sys.exit(1)

# Check counter is strictly increasing over all existing entries.
max_counter = max((e["counter"] for e in entries), default=0)
if counter <= max_counter:
    print(f"add: counter {counter} is not greater than max existing {max_counter}",
          file=sys.stderr)
    sys.exit(1)

# Append and write atomically.
entries.append({"version": version, "counter": counter})
data["entries"] = entries

dir_name = os.path.dirname(path) or "."
fd, tmp = tempfile.mkstemp(dir=dir_name, prefix=".ledger-", suffix=".json")
try:
    with os.fdopen(fd, "w") as f:
        json.dump(data, f)
        f.write("\n")
    os.replace(tmp, path)
except BaseException:
    os.unlink(tmp)
    raise

print(f"add: allocated counter {counter} for {version}")
PYEOF
}

# --- dispatch ---------------------------------------------------------------
case "${1:-}" in
    validate) shift; cmd_validate ;;
    next)     shift; cmd_next ;;
    add)      shift; cmd_add "$@" ;;
    *)        die "usage: allocate-counter.sh {validate|next|add VERSION COUNTER}" ;;
esac

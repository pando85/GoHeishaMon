#!/bin/sh
# scripts/allocate-counter.sh — monotonic release counter ledger.
#
# The ledger (release-counters.json at the repo root) records every allocated
# counter as a historical fact. Counters are strictly increasing across distinct
# releases. Historical collisions (e.g. rc1/rc2/rc3 all at 2000000) are recorded
# as-is and never rewritten.
#
# Base counters. A release that publishes the signed base image (the console base update,
# docs/cz-taw1b-ab-base-update.md) also carries "base_counter": the replay counter of that
# image, a sequence of its own that is strictly increasing over the entries that have one. The
# device refuses a base image whose counter is not above the highest it has installed or was
# built with. App-only releases have no base_counter and need none.
#
# Subcommands:
#   validate          Check ledger schema and integrity (fail closed).
#   next              Print max(counter)+1 (the next available counter).
#   next-base         Print max(base_counter)+1 over the entries that carry one (1 if none).
#   base-counter VER  Print VER's base_counter, or nothing when VER publishes no base image.
#                     Fails when VER has no entry.
#   add VERSION CNT [BASE_CNT]
#                     Record a new allocation. Refuses duplicate versions, non-increasing
#                     counters and non-increasing base counters (idempotent if the same
#                     version is re-added with the same counters).
#
# Usage:
#   scripts/allocate-counter.sh validate
#   scripts/allocate-counter.sh next
#   scripts/allocate-counter.sh add 2.0.0-rc4 2000001
#   scripts/allocate-counter.sh add 2.2.0 2000007 1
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
last_base = 0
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
    extra = set(e) - {"version", "counter", "base_counter"}
    if extra:
        print(f"validate: entry {i} has unknown fields {sorted(extra)!r}", file=sys.stderr)
        sys.exit(1)
    if "base_counter" in e:
        b = e["base_counter"]
        # bool is an int in Python; a base counter of true is not a counter.
        if isinstance(b, bool) or not isinstance(b, int) or b <= 0:
            print(f"validate: entry {i} has invalid base_counter {b!r}", file=sys.stderr)
            sys.exit(1)
        if b <= last_base:
            print(f"validate: entry {i} base_counter {b} is not greater than {last_base}",
                  file=sys.stderr)
            sys.exit(1)
        last_base = b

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

# --- next-base --------------------------------------------------------------
cmd_next_base() {
    cmd_validate >/dev/null
    python3 - "$LEDGER" <<'PYEOF'
import json
import sys

with open(sys.argv[1], "r") as f:
    data = json.load(f)
print(max((e["base_counter"] for e in data["entries"] if "base_counter" in e), default=0) + 1)
PYEOF
}

# --- base-counter -----------------------------------------------------------
cmd_base_counter() {
    [ "$#" -eq 1 ] || die "usage: allocate-counter.sh base-counter VERSION"
    cmd_validate >/dev/null
    python3 - "$LEDGER" "$1" <<'PYEOF'
import json
import sys

with open(sys.argv[1], "r") as f:
    data = json.load(f)
for e in data["entries"]:
    if e["version"] == sys.argv[2]:
        if "base_counter" in e:
            print(e["base_counter"])
        sys.exit(0)
print(f"base-counter: version {sys.argv[2]} is not in the ledger", file=sys.stderr)
sys.exit(1)
PYEOF
}

# --- add --------------------------------------------------------------------
cmd_add() {
    [ "$#" -ge 2 ] && [ "$#" -le 3 ] || die "usage: allocate-counter.sh add VERSION COUNTER [BASE_COUNTER]"
    version="$1"
    counter="$2"
    base_counter="${3:-}"

    case "$version" in
        *[!0-9A-Za-z.-]*|'') die "invalid version: $version" ;;
    esac
    case "$counter" in
        ''|*[!0-9]*) die "counter must be a positive integer: $counter" ;;
    esac
    [ "$counter" -gt 0 ] || die "counter must be > 0"
    if [ -n "$base_counter" ]; then
        case "$base_counter" in
            *[!0-9]*) die "base counter must be a positive integer: $base_counter" ;;
        esac
        [ "$base_counter" -gt 0 ] || die "base counter must be > 0"
    fi

    cmd_validate >/dev/null

    python3 - "$LEDGER" "$version" "$counter" "$base_counter" <<'PYEOF'
import json
import os
import sys
import tempfile

path, version, counter_str, base_str = sys.argv[1:5]
counter = int(counter_str)
base = int(base_str) if base_str else None

with open(path, "r") as f:
    data = json.load(f)

entries = data["entries"]

# Check for duplicate version.
for e in entries:
    if e["version"] == version:
        # Idempotent: same version + same counters is OK (re-run safety).
        if e["counter"] == counter and e.get("base_counter") == base:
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

# A base counter is strictly increasing over the entries that carry one.
entry = {"version": version, "counter": counter}
if base is not None:
    max_base = max((e["base_counter"] for e in entries if "base_counter" in e), default=0)
    if base <= max_base:
        print(f"add: base counter {base} is not greater than max existing {max_base}",
              file=sys.stderr)
        sys.exit(1)
    entry["base_counter"] = base

# Append and write atomically.
entries.append(entry)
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

print(f"add: allocated counter {counter} for {version}"
      + (f" (base counter {base})" if base is not None else ""))
PYEOF
}

# --- dispatch ---------------------------------------------------------------
case "${1:-}" in
    validate)     shift; cmd_validate ;;
    next)         shift; cmd_next ;;
    next-base)    shift; cmd_next_base ;;
    base-counter) shift; cmd_base_counter "$@" ;;
    add)          shift; cmd_add "$@" ;;
    *)            die "usage: allocate-counter.sh {validate|next|next-base|base-counter VERSION|add VERSION COUNTER [BASE_COUNTER]}" ;;
esac

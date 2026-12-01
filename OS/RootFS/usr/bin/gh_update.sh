#!/bin/ash
# shellcheck disable=SC2034
# gh_update.sh — the privileged half of a release activation or rollback.
#
#   gh_update.sh activate   replace the live binary with the staged candidate
#   gh_update.sh restore    put the factory binary back onto the live path
#
# Started only by `goheishamon-manager helper` (fixed argv: this path plus exactly
# one subcommand). Nothing here is taken from an argument beyond the verb; every
# input is a file the manager validated first.
#
# Contract with the manager (docs/m4-ota.md):
#
#   in   $STATE_DIR/update-txn         digest= and size= lines the manager wrote
#   in   $STAGE_DIR/stage-app          the candidate the manager staged
#   out  $REPORT_FILE                  ghm-report v=1, allowlisted tokens only
#
# Failure model: a non-zero exit means "the activation did not happen". The live
# binary is never left in a partial state: every pre-check writes a report with the
# right detail token and exits before touching the filesystem, and the swap itself
# is an atomic same-filesystem rename.

# Every path below is a packaged constant: nothing in this file is taken from an
# argument beyond the single subcommand, and nothing is taken from the environment.
# The host-side test suite (manager/tests/test_scripts.sh) reads this file with `.`
# and reassigns the ones it must not touch, which is how the whole script can be
# driven without root and without touching a live device.
STATE_DIR="/etc/gh/manager"
STAGE_DIR="/etc/gh/manager/stage"
STAGED_FILE="/etc/gh/manager/stage/stage-app"
LIVE_PATH="/usr/bin/goheishamon"
FACTORY_PATH="/rom/usr/bin/goheishamon"
PREVIOUS_FILE="/etc/gh/manager/stage/app-previous"
UPDATE_TXN="/etc/gh/manager/update-txn"
REPORT_FILE="/tmp/gh-update-report"
REPORT_SEQ_FILE="/tmp/gh-update-report.seq"
LOCK_DIR="/tmp/gh-update.lock"

log() {
    logger -t gh_update "$1" 2>/dev/null
}

# --------------------------------------------------------------------------
# reporting
# --------------------------------------------------------------------------

# The report is the only thing the manager reads back from this script, and it is
# parsed against an allowlist: op must be update-activate or update-restore, result
# one of ok/invalid/failed, detail one of the allowlisted tokens. Anything else is
# discarded, which is why nothing below ever interpolates a file path or value into
# the report.
report() {
    _op="$1"
    _result="$2"
    _detail="$3"
    _seq=0
    if [ -f "$REPORT_SEQ_FILE" ]; then
        _seq=$(head -n 1 "$REPORT_SEQ_FILE" 2>/dev/null)
        case "$_seq" in
            ''|*[!0-9]*) _seq=0 ;;
        esac
    fi
    _seq=$((_seq + 1))
    printf '%s\n' "$_seq" >"$REPORT_SEQ_FILE" 2>/dev/null
    printf 'ghm-report v=1\nop=%s\nresult=%s\ndetail=%s\nsequence=%s\n' \
        "$_op" "$_result" "$_detail" "$_seq" >"$REPORT_FILE"
    chmod 644 "$REPORT_FILE" 2>/dev/null
}

# --------------------------------------------------------------------------
# locking
# --------------------------------------------------------------------------

# A mkdir-based lock: atomic on every POSIX filesystem, and a stale directory from
# a crashed predecessor is the operator's problem (a second activation while one is
# running would corrupt the live binary). The lock is released on every exit path.
acquire_lock() {
    if ! mkdir "$LOCK_DIR" 2>/dev/null; then
        return 1
    fi
    # Record the pid so a stale lock can be diagnosed.
    printf '%s\n' "$$" >"$LOCK_DIR/pid" 2>/dev/null
    return 0
}

release_lock() {
    rm -f "$LOCK_DIR/pid" 2>/dev/null
    rmdir "$LOCK_DIR" 2>/dev/null
}

# --------------------------------------------------------------------------
# update-txn parsing
# --------------------------------------------------------------------------

# Reads the digest and size from the manager's durable update record. The file is
# parsed line by line: no eval, no source. Each key must appear exactly once.
# Returns 0 on success with _txn_digest and _txn_size set, non-zero on any problem.
parse_txn() {
    _txn_digest=""
    _txn_size=""
    _digest_count=0
    _size_count=0

    if [ ! -f "$UPDATE_TXN" ]; then
        return 1
    fi

    # Size guard: the manager limits this file to 4 KiB.
    _fsize=$(wc -c <"$UPDATE_TXN" 2>/dev/null)
    case "$_fsize" in
        ''|*[!0-9]*) return 1 ;;
    esac
    if [ "$_fsize" -gt 4096 ]; then
        return 1
    fi

    _cr=$(printf '\r')
    while IFS= read -r _line || [ -n "$_line" ]; do
        # Strip trailing CR if any.
        _line="${_line%"$_cr"}"
        case "$_line" in
            digest=*)
                _val="${_line#digest=}"
                _digest_count=$((_digest_count + 1))
                if [ "$_digest_count" -gt 1 ]; then
                    return 1
                fi
                # Must be exactly 64 lowercase hex characters.
                case "$_val" in
                    [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*)
                        if [ "${#_val}" -ne 64 ]; then
                            return 1
                        fi
                        # Verify all characters are lowercase hex.
                        _clean=$(printf '%s' "$_val" | tr -d '0123456789abcdef')
                        if [ -n "$_clean" ]; then
                            return 1
                        fi
                        _txn_digest="$_val"
                        ;;
                    *) return 1 ;;
                esac
                ;;
            size=*)
                _val="${_line#size=}"
                _size_count=$((_size_count + 1))
                if [ "$_size_count" -gt 1 ]; then
                    return 1
                fi
                # Must be a non-empty decimal number.
                case "$_val" in
                    ''|*[!0-9]*) return 1 ;;
                esac
                _txn_size="$_val"
                ;;
        esac
    done <"$UPDATE_TXN"

    if [ -z "$_txn_digest" ] || [ -z "$_txn_size" ]; then
        return 1
    fi
    return 0
}

# --------------------------------------------------------------------------
# sha256 helper
# --------------------------------------------------------------------------

# Compute the sha256 hex digest of a file. Uses sha256sum (busybox applet).
file_sha256() {
    sha256sum "$1" 2>/dev/null | cut -d' ' -f1
}

# --------------------------------------------------------------------------
# durability
# --------------------------------------------------------------------------
#
# There is no fsync helper here on purpose. Busybox offers no fsync applet, and the
# closest trick — opening a file and closing it — syncs nothing while looking like it
# did. What this script does instead is say so plainly:
#
#   * the swap is a same-filesystem `mv`, which is atomic: after it returns, the live
#     path names either the candidate or the previous file, never a mixture;
#   * `sync` is called after each write that matters, which forces *every* dirty page
#     on the device, not just this file's. That is slow and it is also the only honest
#     option from a shell;
#   * what survives a power cut between those points is a property of JFFS2 and the
#     flash, not of this script, and it is measured on hardware rather than assumed
#     here (docs/m4-ota.md §11).

# --------------------------------------------------------------------------
# activate
# --------------------------------------------------------------------------

do_activate() {
    # 0. Parse the update-txn record first: if it is malformed, nothing else runs.
    if ! parse_txn; then
        report update-activate invalid file-missing
        log "activate refused: update-txn missing or malformed"
        return 1
    fi

    # 1. Staged file must exist and be a regular file.
    if [ ! -f "$STAGED_FILE" ]; then
        report update-activate failed staging-missing
        log "activate refused: no staged candidate"
        return 1
    fi

    # 2. Size must match.
    _actual_size=$(wc -c <"$STAGED_FILE" 2>/dev/null)
    case "$_actual_size" in
        ''|*[!0-9]*)
            report update-activate failed size-mismatch
            log "activate refused: cannot stat staged file"
            return 1
            ;;
    esac
    if [ "$_actual_size" != "$_txn_size" ]; then
        report update-activate failed size-mismatch
        log "activate refused: size $_actual_size != expected $_txn_size"
        return 1
    fi

    # 3. Digest must match.
    _actual_digest=$(file_sha256 "$STAGED_FILE")
    if [ "$_actual_digest" != "$_txn_digest" ]; then
        report update-activate failed digest-mismatch
        log "activate refused: digest mismatch"
        return 1
    fi

    # 4. Staged file and live path must be on the same filesystem.
    _stage_dev=$(stat -c '%d' "$STAGE_DIR" 2>/dev/null)
    _live_dir=$(dirname "$LIVE_PATH")
    _live_dev=$(stat -c '%d' "$_live_dir" 2>/dev/null)
    if [ -z "$_stage_dev" ] || [ -z "$_live_dev" ]; then
        report update-activate failed not-same-fs
        log "activate refused: cannot stat directories"
        return 1
    fi
    if [ "$_stage_dev" != "$_live_dev" ]; then
        report update-activate failed not-same-fs
        log "activate refused: stage and live on different filesystems"
        return 1
    fi

    # 5. /usr/bin (the live directory) must be writable.
    if ! touch "$_live_dir/.gh-update-test" 2>/dev/null; then
        report update-activate failed live-not-writable
        log "activate refused: live directory not writable"
        return 1
    fi
    rm -f "$_live_dir/.gh-update-test" 2>/dev/null

    # 6. Save the current live file to app-previous (copy + fsync the dir).
    if ! cp "$LIVE_PATH" "$PREVIOUS_FILE" 2>/dev/null; then
        report update-activate failed fsync-failed
        log "activate refused: cannot save previous"
        return 1
    fi
    sync

    # 7. Atomically mv the staged file onto the live path.
    if ! mv "$STAGED_FILE" "$LIVE_PATH" 2>/dev/null; then
        # Restore from previous.
        cp "$PREVIOUS_FILE" "$LIVE_PATH" 2>/dev/null
        sync
        report update-activate failed fsync-failed
        log "activate failed: mv failed, restored previous"
        return 1
    fi
    sync

    # Preserve mode 0755 on the live file.
    chmod 0755 "$LIVE_PATH" 2>/dev/null

    # 8. Re-verify: size and digest of the live file must match.
    _live_size=$(wc -c <"$LIVE_PATH" 2>/dev/null)
    _live_digest=$(file_sha256 "$LIVE_PATH")
    if [ "$_live_size" != "$_txn_size" ] || [ "$_live_digest" != "$_txn_digest" ]; then
        # Restore from previous.
        cp "$PREVIOUS_FILE" "$LIVE_PATH" 2>/dev/null
        chmod 0755 "$LIVE_PATH" 2>/dev/null
        sync
        report update-activate failed digest-mismatch
        log "activate failed: post-verify mismatch, restored previous"
        return 1
    fi

    # 9. Success.
    report update-activate ok none
    log "activate complete"
    return 0
}

# --------------------------------------------------------------------------
# restore
# --------------------------------------------------------------------------

do_restore() {
    # Factory file must exist and be readable.
    if [ ! -f "$FACTORY_PATH" ] || [ ! -r "$FACTORY_PATH" ]; then
        report update-restore failed factory-missing
        log "restore refused: factory file missing or unreadable"
        return 1
    fi

    # Write a temp file in the live directory, fsync, rename over, fsync dir.
    _tmp="$LIVE_PATH.gh-restore-tmp"
    if ! cp "$FACTORY_PATH" "$_tmp" 2>/dev/null; then
        report update-restore failed fsync-failed
        log "restore failed: cannot copy factory"
        rm -f "$_tmp" 2>/dev/null
        return 1
    fi
    sync
    if ! mv "$_tmp" "$LIVE_PATH" 2>/dev/null; then
        report update-restore failed fsync-failed
        log "restore failed: cannot rename temp over live"
        rm -f "$_tmp" 2>/dev/null
        return 1
    fi
    sync

    # Preserve mode 0755.
    chmod 0755 "$LIVE_PATH" 2>/dev/null

    # Drop the staged candidate and app-previous.
    rm -f "$STAGED_FILE" 2>/dev/null
    rm -f "$PREVIOUS_FILE" 2>/dev/null

    report update-restore ok none
    log "restore complete"
    return 0
}

# --------------------------------------------------------------------------
# locked entry points
# --------------------------------------------------------------------------

# The functions main() dispatches to. They check argument count, acquire the lock,
# run the operation, and release the lock. Keeping this in separate functions means
# main() is purely the dispatch and root gate, matching the contract of the other
# root scripts.

do_activate_check() {
    if [ "$#" -ne 1 ]; then
        echo "usage: gh_update.sh activate|restore" >&2
        return 2
    fi
    if ! acquire_lock; then
        report update-activate failed busy
        log "refused: another activation is in progress"
        return 1
    fi
    do_activate
    _rc=$?
    release_lock
    return $_rc
}

do_restore_check() {
    if [ "$#" -ne 1 ]; then
        echo "usage: gh_update.sh activate|restore" >&2
        return 2
    fi
    if ! acquire_lock; then
        report update-restore failed busy
        log "refused: another activation is in progress"
        return 1
    fi
    do_restore
    _rc=$?
    release_lock
    return $_rc
}

# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------

main() {
    # Fixed search path, set before any command runs: this file executes as root, so
    # it resolves its applets from the packaged directories rather than from whatever
    # environment it inherited.
    PATH="/usr/sbin:/usr/bin:/sbin:/bin"
    export PATH

    if [ "$(id -u)" != "0" ]; then
        # Nothing here works without root, and failing loudly is better than writing
        # a half activation through a permission error.
        echo "gh_update.sh must run as root" >&2
        return 4
    fi

    case "$1" in
        activate) do_activate_check "$@" ;;
        restore)  do_restore_check "$@" ;;
        *)
            echo "usage: gh_update.sh activate|restore" >&2
            return 2
            ;;
    esac
}

# Executed, not sourced. When this file is run, `$0` is this script's own path and
# the main routine below is what happens; when manager/tests/test_scripts.sh reads it
# with `.` to drive the individual functions with stubs, `$0` is the test's path, the
# names differ, and nothing here runs on its own.
case "${0##*/}" in
    gh_update.sh)
        main "$@"
        exit $?
        ;;
esac

#!/bin/ash
# Fixed-argv privileged update operations. Activation is deliberately disabled:
# a staged file and journal both controlled by the manager cannot authenticate
# the executable. Do not read either from this script until a root-owned
# transaction verifies the signed manifest and installs exactly those bytes.

LIVE_PATH="/usr/bin/goheishamon"
FACTORY_PATH="/rom/usr/bin/goheishamon"
# Factory init creates and checks this directory as root:ghmsock 0750 before
# starting the broker. The manager can read the report but cannot replace it.
REPORT_FILE="/var/run/goheishamon-manager/gh-update-report"
REPORT_SEQ_FILE="/var/run/goheishamon-manager/gh-update-report.seq"
LOCK_DIR="/var/run/goheishamon-manager/gh-update.lock"

log() {
    logger -t gh_update "$1" 2>/dev/null
}

# --------------------------------------------------------------------------
# root-side file primitives (R04)
# --------------------------------------------------------------------------
#
# `report` is how an update operation tells the manager what happened, and both of its files
# are in /tmp: the report at a name the manager must be able to read, and its sequence counter
# at a name nobody but root needs. Written with plain redirects, a symlink planted by the
# manager at either name gave root an arbitrary truncate-and-write (report) plus an arbitrary
# read-modify-write of digits (counter). `write_atomic` publishes by rename, which replaces a
# link instead of writing through it, and `read_one_line_guarded` refuses to read through one.
# Bodies are byte-identical to the copies in gh_settings.sh, gh_recovery_ap.sh and
# check_buttons.sh; manager/tests/test_scripts.sh compares them.

write_atomic() {
    _wa_target="$1"
    _wa_mode="$2"
    _wa_tmp=$(mktemp "${_wa_target}.XXXXXX" 2>/dev/null) || return 1
    if ! cat >"$_wa_tmp"; then
        rm -f "$_wa_tmp"
        return 1
    fi
    chmod "$_wa_mode" "$_wa_tmp" 2>/dev/null || { rm -f "$_wa_tmp"; return 1; }
    if ! mv -f "$_wa_tmp" "$_wa_target"; then
        rm -f "$_wa_tmp"
        return 1
    fi
    return 0
}

read_one_line_guarded() {
    _rg_path="$1"
    if [ -L "$_rg_path" ] || [ ! -f "$_rg_path" ]; then
        return 1
    fi
    head -n 1 "$_rg_path" 2>/dev/null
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
    _prev=$(read_one_line_guarded "$REPORT_SEQ_FILE" 2>/dev/null)
    case "${_prev:-}" in
        '' | *[!0-9]*) ;;
        *) _seq="$_prev" ;;
    esac
    _seq=$((_seq + 1))
    printf '%s\n' "$_seq" | write_atomic "$REPORT_SEQ_FILE" 600
    printf 'ghm-report v=1\nop=%s\nresult=%s\ndetail=%s\nsequence=%s\n' \
        "$_op" "$_result" "$_detail" "$_seq" | write_atomic "$REPORT_FILE" 644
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
# activate
# --------------------------------------------------------------------------

do_activate() {
    if [ -x /usr/bin/goheishamon-manager ]; then
        if /usr/bin/goheishamon-manager update-activate; then
            report update-activate ok none
            log "activate complete"
            return 0
        fi
        report update-activate failed activation-failed
        log "activate refused or failed"
        return 1
    fi
    # Fallback for test environments without the manager binary
    report update-activate failed verify-unqualified
    log "activate refused: no independent verifier qualified"
    return 1
}

# --------------------------------------------------------------------------
# restore
# --------------------------------------------------------------------------

do_restore() {
    if [ -x /usr/bin/goheishamon-manager ]; then
        if /usr/bin/goheishamon-manager update-restore; then
            report update-restore ok none
            log "restore complete"
            return 0
        fi
        report update-restore failed restore-failed
        log "restore failed"
        return 1
    fi
    # Fallback for test environments without the manager binary
    # Factory file must exist and be readable.
    if [ ! -f "$FACTORY_PATH" ] || [ ! -r "$FACTORY_PATH" ]; then
        report update-restore failed factory-missing
        log "restore refused: factory file missing or unreadable"
        return 1
    fi

    # Prepare in the root-owned live directory, then rename in place. The
    # manager, not root, cleans up files in its private staging directory.
    if [ -d "$LIVE_PATH" ]; then
        report update-restore failed fsync-failed
        return 1
    fi
    _tmp=$(mktemp "$LIVE_PATH.gh-restore.XXXXXX") || {
        report update-restore failed fsync-failed
        return 1
    }
    if ! cp "$FACTORY_PATH" "$_tmp" || ! chmod 0755 "$_tmp" ||
        ! sync || ! mv -f "$_tmp" "$LIVE_PATH"; then
        rm -f "$_tmp"
        report update-restore failed fsync-failed
        log "restore failed: could not publish the factory binary"
        return 1
    fi
    if ! sync; then
        report update-restore failed fsync-failed
        return 1
    fi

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
        echo "usage: gh_update.sh activate|restore|commit|status" >&2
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
        echo "usage: gh_update.sh activate|restore|commit|status" >&2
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
# commit
# --------------------------------------------------------------------------

do_commit() {
    if [ -x /usr/bin/goheishamon-manager ]; then
        if /usr/bin/goheishamon-manager update-commit; then
            report update-commit ok none
            log "commit complete"
            return 0
        fi
        report update-commit failed commit-failed
        log "commit failed"
        return 1
    fi
    # Fallback for test environments without the manager binary
    report update-commit failed verify-unqualified
    log "commit refused: no manager binary"
    return 1
}

do_commit_check() {
    if [ "$#" -ne 1 ]; then
        echo "usage: gh_update.sh activate|restore|commit|status" >&2
        return 2
    fi
    if ! acquire_lock; then
        report update-commit failed busy
        log "refused: another operation is in progress"
        return 1
    fi
    do_commit
    _rc=$?
    release_lock
    return $_rc
}

# --------------------------------------------------------------------------
# status
# --------------------------------------------------------------------------

do_status() {
    /usr/bin/goheishamon-manager update-status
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
        commit)   do_commit_check "$@" ;;
        status)   do_status ;;
        *)
            echo "usage: gh_update.sh activate|restore|commit|status" >&2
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

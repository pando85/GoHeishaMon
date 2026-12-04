#!/bin/ash
# Fixed-argv privileged update operations.
#
# R03: one root-owned transaction is the whole activation. It verifies the signed manifest and the
# candidate against its own copies, installs exactly those bytes, restarts the application, watches
# it, and then commits or restores and restarts again. That sequence lives in one process that holds
# a transaction lock and a journal root owns, so it survives the helper exiting, the manager
# restarting, and the browser tab being closed.
#
# There is deliberately no `activate` verb and no `commit` verb here, and they are removed rather
# than left disabled. They used to be two requests the unprivileged manager made in order, which put
# the ordering — the part that could be interrupted, replayed or skipped — on the wrong side of the
# privilege boundary. An operation the manager can call in pieces is an operation the manager can get
# halfway through.
#
# `trial` therefore only dispatches, and answers with the acknowledgement root durably recorded.
# `restore` puts the factory application back and restarts for it, as one operation. `status` asks
# root to re-derive the transaction state from its own records and republish it; it moves nothing.

LIVE_PATH="/usr/bin/goheishamon"
FACTORY_PATH="/rom/usr/bin/goheishamon"
MANAGER="/rom/usr/bin/goheishamon-updater"
# The service definition the transaction restarts the application through. A rollback that replaced
# the file and left the old process running rolled back nothing, so the restart is part of the
# operation rather than a follow-up request.
APP_INIT="/etc/init.d/goheishamon"
# Factory init creates and checks this directory as root:ghmsock 0750 before
# starting the broker. The manager can read the report but cannot replace it.
REPORT_FILE="/var/run/goheishamon-manager/gh-update-report"
REPORT_SEQ_FILE="/var/run/goheishamon-manager/gh-update-report.seq"
LOCK_DIR="/var/run/goheishamon-manager/gh-update.lock"
USAGE="usage: gh_update.sh trial|restore|status"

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
    if [ -n "${3:-}" ] && ! chgrp "$3" "$_wa_tmp" 2>/dev/null; then
        rm -f "$_wa_tmp"
        return 1
    fi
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
# parsed against an allowlist: op must be one of the update operations helper.zig knows,
# result one of ok/invalid/failed, detail one of the allowlisted tokens. Anything else is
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
# a crashed predecessor is the operator's problem. This serialises the script's own
# verbs; the transaction's authority is the flock inside the updater binary, which is
# what refuses a second transaction while one owns the device. The lock is released on
# every exit path.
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
# trial: dispatch the transaction
# --------------------------------------------------------------------------

# Exit codes are the updater's own acknowledgement of what it recorded: 0 accepted (or already
# finished), 10 refused because a transaction owns the device, 12 refused because there is nothing
# to supervise the candidate, 1 for anything else. `trial` never waits for the transaction: it waits
# only long enough to know the request was durably recorded, and the answer that matters is the one
# root publishes afterwards.
do_trial() {
    if [ ! -x "$MANAGER" ]; then
        report update-trial failed dispatch-failed
        log "trial refused: no updater binary"
        return 1
    fi
    "$MANAGER" update-trial
    _rc=$?
    case "$_rc" in
        0 | 20)
            report update-trial ok none
            log "trial acknowledged"
            _rc=0
            ;;
        10)
            report update-trial failed busy
            log "trial refused: another transaction owns the device"
            ;;
        12)
            report update-trial failed not-supervised
            log "trial refused: the application is not supervised"
            ;;
        *)
            # Nothing was acknowledged. That is not a failed update, it is an update that never
            # started, and the difference is what the operator acts on.
            report update-trial failed dispatch-failed
            log "trial not acknowledged"
            _rc=1
            ;;
    esac
    return "$_rc"
}

# --------------------------------------------------------------------------
# restore
# --------------------------------------------------------------------------

# One operation, both halves of it: the bytes and the process. When the updater binary is present it
# does the work, because that is where the transaction lock, the journal and the published state
# live. When it is not, this script is all the device has, and it still may not do half a rollback.
do_restore() {
    if [ -x "$MANAGER" ]; then
        "$MANAGER" update-restore
        _rc=$?
        case "$_rc" in
            0)
                report update-restore ok none
                log "restore complete"
                ;;
            10)
                report update-restore failed busy
                log "restore refused: a transaction owns the device"
                ;;
            *)
                report update-restore failed restore-failed
                log "restore failed"
                _rc=1
                ;;
        esac
        return "$_rc"
    fi

    # Fallback for test environments, and for a device whose manager binary has been damaged.
    # Factory file must exist and be readable.
    if [ ! -f "$FACTORY_PATH" ] || [ ! -r "$FACTORY_PATH" ]; then
        report update-restore failed factory-missing
        log "restore refused: factory file missing or unreadable"
        return 1
    fi
    if [ ! -x "$APP_INIT" ]; then
        # Without the service script there is no way to put the restored bytes in charge of anything:
        # the collector would keep running the candidate from memory. Refuse instead of publishing
        # factory bytes under a process that ignores them.
        report update-restore failed app-restart-failed
        log "restore refused: the application cannot be restarted"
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
    if ! "$APP_INIT" restart; then
        # The bytes are back and the service was not restarted: that is not a completed rollback, and
        # reporting it as one is the exact failure R03 exists to remove.
        report update-restore failed app-restart-failed
        log "restore incomplete: the application was not restarted"
        return 1
    fi

    report update-restore ok none
    log "restore complete"
    return 0
}

# --------------------------------------------------------------------------
# status
# --------------------------------------------------------------------------

# Asks root to re-derive the transaction state from its own records and republish the mirror the
# manager displays. It writes no report of its own: a poll is not an operation, and a status request
# must not be able to be mistaken for the acknowledgement of one.
do_status() {
    "$MANAGER" update-status
}

# --------------------------------------------------------------------------
# locked entry points
# --------------------------------------------------------------------------

# The functions main() dispatches to. They check argument count, acquire the lock,
# run the operation, and release the lock. Keeping this in separate functions means
# main() is purely the dispatch and root gate, matching the contract of the other
# root scripts.

do_trial_check() {
    if [ "$#" -ne 1 ]; then
        echo "$USAGE" >&2
        return 2
    fi
    if ! acquire_lock; then
        report update-trial failed busy
        log "refused: another update operation is in progress"
        return 1
    fi
    do_trial
    _rc=$?
    release_lock
    return $_rc
}

do_restore_check() {
    if [ "$#" -ne 1 ]; then
        echo "$USAGE" >&2
        return 2
    fi
    if ! acquire_lock; then
        report update-restore failed busy
        log "refused: another update operation is in progress"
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
        trial)   do_trial_check "$@" ;;
        restore) do_restore_check "$@" ;;
        status)  do_status ;;
        *)
            echo "$USAGE" >&2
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

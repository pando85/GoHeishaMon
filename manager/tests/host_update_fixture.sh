#!/bin/sh
# Host transaction fixture for manager/tests/run_update.sh.
#
# The packaged gh_update.sh dispatches one root-owned transaction (R03): it records the request,
# installs the verified snapshot, restarts it, judges the candidate itself (R12) and then publishes
# either a commit or a restore. This fixture simulates that same shape using only test scratch
# paths. It treats the manager as a simulation oracle and does not execute files on a device or
# elevate privileges. It is not proof of privileged activation or candidate identity.
#
# Sourced by the test wrappers after gh_update_source.sh; the wrappers install fixture_trial and
# fixture_restore as do_trial and do_restore so that do_trial_check and do_restore_check still
# provide locking and argument validation.
#
# What is simulated faithfully, and what is not:
#   * the shape - a short acknowledged dispatch, a durable journal written before the bytes change,
#     a terminal state published afterwards, and the authoritative counter bumped only once the
#     candidate is proven. The manager therefore sees exactly the surface it sees on a device:
#     a mirror it may read and must never write.
#   * the decision - the candidate is judged by whether the collector the restart was supposed to
#     bring up is there and stays the same process. The real sampler is the one in
#     manager/src/update_progress.zig; its socket credentials, executable inode, start-ticks and
#     advancing-progress checks are qualified by manager/tests/run_update_progress.sh and the
#     fsync/recovery paths by manager/tests/run_root_transaction.sh. Neither fixture power-cycles
#     storage, and a host-wide sync here would tie helper timeouts to unrelated I/O.
#   * not the supervision - the transaction here is a child shell function, not the setsid process
#     root detaches on a device. A helper call that times out therefore takes the fixture's decision
#     with it, and the record stays `running`. That is the state manager/src/update_trial.zig settles
#     on real hardware, and run_root_transaction.sh is where that is qualified.
sync() { :; }

# The tokens this fixture publishes. They are the wire names from manager/src/update_trial.zig, and
# the contract case in manager/tests/test_scripts.sh checks every one of them against the tables that
# file generates: an entry the codec cannot parse reads to the manager as "root has no journal", so
# a token introduced here by mistake would otherwise turn a rollback into a phantom.
S_RUNNING=running
S_COMMITTED=committed
S_RESTORED=restored
S_RECOVERY=recovery-required
R_NONE=none
R_HEALTH=health-check-failed
R_OPERATOR=operator-requested
R_IO=storage-error
R_RESTART=restart-failed

# Root's two published files: its own journal, and the mirror the manager is given. The suite
# points --update-status-path at the mirror; nothing here lets the manager reach the journal.
#
# Resolved when an operation runs rather than when this file is sourced: the wrapper that reads it
# assigns its paths after the sourcing line, and `$WORK/trial-journal` with WORK unset is a
# root-owned absolute path that a fixture would then try to write.
fixture_paths() {
    TRIAL_JOURNAL="${TRIAL_JOURNAL:-$WORK/trial-journal}"
    TRIAL_MIRROR="${TRIAL_MIRROR:-$WORK/trial-mirror}"
    TRIAL_HOLD="${TRIAL_HOLD:-$WORK/trial-hold}"
    TRIAL_GO="${TRIAL_GO:-$WORK/trial-go}"
    TRIAL_RUNNER="${TRIAL_RUNNER:-$WORK/trial-runner.pid}"
}

# Monotonic milliseconds, from the kernel's boot-relative clock: the journal carries it so a reader
# can tell two entries from the same boot apart. `date +%s%3N` would be shorter and is a GNU
# extension, and the transaction's own reader does not depend on it.
mono_ms() {
    _u=$(cut -d. -f1 /proc/uptime 2>/dev/null) || _u=''
    case "$_u" in
        '' | *[!0-9]*) _u=0 ;;
    esac
    printf '%s000\n' "$_u"
}

# Field 22 of /proc/<pid>/stat is the task's start time in ticks, which identifies a process across
# a pid reuse. comm can hold spaces and parentheses, so the line is cut after its closing paren:
# the field that follows is number 3.
start_ticks() {
    [ -r "$1" ] || return 1
    _line=$(cat "$1" 2>/dev/null) || return 1
    _rest=${_line#*) }
    [ "$_rest" != "$_line" ] || return 1
    set -- $_rest
    [ $# -ge 20 ] || return 1
    printf '%s\n' "${20}"
}

# The process the transaction is judging. On the device the runner is handed the collector's pid by
# the verification step; here the suite's fake collector is found the way any supervisor would, by
# its task name.
collector_pid() {
    for _p in /proc/[0-9]*; do
        [ -r "$_p/comm" ] || continue
        [ "$(cat "$_p/comm" 2>/dev/null)" = goheishamon ] || continue
        printf '%s\n' "${_p#/proc/}"
        return 0
    done
    return 1
}

# R12's criterion as far as a host fixture can judge it: a collector exists, and the one that existed
# a moment ago is still running - same pid, same start ticks. A candidate that dies on boot, or that
# restarts in a loop, fails this. Nothing here is authenticated by uid or executable inode; that is
# the real sampler's job and run_update_progress.sh qualifies it.
fixture_healthy() {
    _pid=$(collector_pid) || return 1
    _t1=$(start_ticks "/proc/$_pid/stat") || return 1
    sleep 2
    _t2=$(start_ticks "/proc/$_pid/stat") || return 1
    [ "$_t1" = "$_t2" ]
}

# journal_write SEQ STATE REASON PID COUNTER SIZE DIGEST VERSION
#
# One record, written twice: the journal is root's, the mirror is what the manager reads. Both are
# written to a temporary file and renamed, so a reader either sees a whole record or the previous
# one. The boot id is this host's real one because the manager refuses a record published for a
# different boot - monotonic time restarts at zero, and a transaction that "ran" three days ago in
# clock terms may have died here.
journal_write() {
    _now=$(mono_ms)
    _tmp="$TRIAL_JOURNAL.tmp.$$"
    {
        printf 'ghm-root-trial v=1\n'
        printf 'seq=%s\n' "$1"
        printf 'state=%s\n' "$2"
        printf 'reason=%s\n' "$3"
        printf 'pid=%s\n' "$4"
        printf 'mono_ms=%s\n' "$_now"
        printf 'deadline_ms=%s\n' "$((_now + 120000))"
        printf 'retries=%s\n' 0
        printf 'counter=%s\n' "$5"
        printf 'size=%s\n' "$6"
        printf 'sha256=%s\n' "$7"
        printf 'version=%s\n' "$8"
        printf 'boot=%s\n' "$(cat /proc/sys/kernel/random/boot_id)"
    } >"$_tmp" || return 1
    mv -f "$_tmp" "$TRIAL_JOURNAL" || return 1
    cp -f "$TRIAL_JOURNAL" "$TRIAL_MIRROR.tmp.$$" || return 1
    mv -f "$TRIAL_MIRROR.tmp.$$" "$TRIAL_MIRROR"
}

# The last sequence this fixture published, so every later record is higher: the manager treats an
# entry that does not advance as evidence of nothing.
journal_seq() {
    [ -f "$TRIAL_JOURNAL" ] || { printf '0\n'; return; }
    _s=$(sed -n 's/^seq=//p' "$TRIAL_JOURNAL" | head -1)
    case "$_s" in
        '' | *[!0-9]*) _s=0 ;;
    esac
    printf '%s\n' "$_s"
}

# The authoritative committed-counter record, in the format update_verify.parseRecord accepts and the
# manager treats as the last word on what is installed. Written before the journal claims a commit,
# because a claim the counter cannot support is one the manager must refuse.
counter_write() {
    _tmp="${UPDATE_TXN}.committed.tmp.$$"
    {
        printf 'ghm-root-update v=1\n'
        printf 'counter=%s\n' "$1"
        printf 'size=%s\n' "$2"
        printf 'sha256=%s\n' "$3"
        printf 'version=%s\n' "$4"
    } >"$_tmp" || return 1
    mv -f "$_tmp" "${UPDATE_TXN}.committed"
}

# The half that runs after the dispatch is acknowledged: the same decision the device's transaction
# makes on its own clock, with the manager free to die and come back while it is being made.
fixture_decide() {
    _seq=$1
    _counter=$2
    _size=$3
    _digest=$4
    _version=$5
    # The dispatcher creates the go file only after the candidate is installed and restarted, so
    # this cannot publish a verdict on bytes that were never there.
    _n=0
    while [ ! -f "$TRIAL_GO" ] && [ "$_n" -lt 200 ]; do sleep 0.05; _n=$((_n + 1)); done
    # Outlived by the dispatcher: the script that started this process died mid-request, so nothing
    # here knows what was installed. Publishing a verdict would be inventing one. Leaving the record
    # at `running` is what the real transaction is built for - manager/src/update_trial.zig settles a
    # journal whose owner is gone - and run_root_transaction.sh qualifies that path.
    [ -f "$TRIAL_GO" ] || exit 1
    rm -f "$TRIAL_GO"
    # A test that wants to restart the manager mid-transaction holds the decision here. Bounded, so
    # a forgotten hold file ends the trial rather than hanging the helper.
    _n=0
    while [ -f "$TRIAL_HOLD" ] && [ "$_n" -lt 1200 ]; do sleep 0.1; _n=$((_n + 1)); done
    if fixture_healthy; then
        counter_write "$_counter" "$_size" "$_digest" "$_version" || exit 1
        journal_write "$((_seq + 1))" "$S_COMMITTED" "$R_NONE" 0 "$_counter" "$_size" "$_digest" "$_version"
        exit 0
    fi
    # Unproven: the candidate goes away and the factory application comes back, in this one process,
    # with the restart that makes it the running one. The counter is not written: nothing was proven,
    # and the release stays acceptable for a deliberate retry.
    if [ -f "$FACTORY_PATH" ] && cp -- "$FACTORY_PATH" "$LIVE_PATH" && chmod 0755 "$LIVE_PATH"; then
        sync
        "$APP_INIT" restart
        journal_write "$((_seq + 1))" "$S_RESTORED" "$R_HEALTH" 0 0 0 "" ""
        exit 0
    fi
    # No way back on this device. Saying so is the only honest remaining answer: `recovery-required`
    # keeps the candidate named in the record, which is what the console then shows.
    journal_write "$((_seq + 1))" "$S_RECOVERY" "$R_HEALTH" 0 "$_counter" "$_size" "$_digest" "$_version"
}

# Simulate the dispatch: install the verified snapshot, restart it, and record the transaction as
# running under a process that is not this one. Returns as soon as that record exists, which is the
# whole point of R03 - the answer the manager acts on is published afterwards, not in this reply.
fixture_trial() {
    fixture_paths
    if [ ! -f "$STAGED_FILE" ]; then
        report update-trial failed staging-missing
        return 1
    fi

    # Read the update-txn record to extract counter/version/digest.
    if [ ! -f "$UPDATE_TXN" ]; then
        report update-trial failed staging-missing
        return 1
    fi
    _counter=$(sed -n 's/^counter=//p' "$UPDATE_TXN" | head -1)
    _version=$(sed -n 's/^version=//p' "$UPDATE_TXN" | head -1)
    _digest=$(sed -n 's/^digest=//p' "$UPDATE_TXN" | head -1)
    case "$_counter" in
        '' | *[!0-9]*) _counter=0 ;;
    esac
    case "$_digest" in
        [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*)
            if [ "${#_digest}" -ne 64 ]; then
                report update-trial failed digest-mismatch
                return 1
            fi
            ;;
        *)
            report update-trial failed digest-mismatch
            return 1
            ;;
    esac
    _size=$(wc -c <"$STAGED_FILE" | tr -d ' ')
    _seq=$(journal_seq)

    # The record exists before anything changes. A transaction that is interrupted after this point
    # is one root can still account for; one that installed bytes and then failed to write anything
    # is the state R03 exists to make impossible.
    rm -f "$TRIAL_GO" "$TRIAL_RUNNER"
    fixture_decide "$((_seq + 1))" "$_counter" "$_size" "$_digest" "$_version" &
    _runner=$!
    printf '%s\n' "$_runner" >"$TRIAL_RUNNER"
    if ! journal_write "$((_seq + 1))" "$S_RUNNING" "$R_NONE" "$_runner" "$_counter" "$_size" "$_digest" "$_version"; then
        # Nothing was installed and nothing is owed: stop the process that would have decided, and
        # say the dispatch failed rather than leaving it looking like a trial in flight.
        kill -9 "$_runner" 2>/dev/null
        rm -f "$TRIAL_GO" "$TRIAL_RUNNER"
        report update-trial failed fsync-failed
        return 1
    fi

    # Backup the current live binary so a restore can reach it.
    if [ -f "$LIVE_PATH" ]; then
        cp -- "$LIVE_PATH" "$PREVIOUS_FILE" || {
            kill -9 "$_runner" 2>/dev/null
            journal_write "$((_seq + 2))" "$S_RECOVERY" "$R_IO" 0 "$_counter" "$_size" "$_digest" "$_version"
            report update-trial failed fsync-failed
            return 1
        }
    fi

    # Publish the candidate as the live application.
    if ! cp -- "$STAGED_FILE" "$LIVE_PATH" || ! chmod 0755 "$LIVE_PATH"; then
        kill -9 "$_runner" 2>/dev/null
        journal_write "$((_seq + 2))" "$S_RECOVERY" "$R_IO" 0 "$_counter" "$_size" "$_digest" "$_version"
        report update-trial failed fsync-failed
        return 1
    fi
    sync

    # The staged file is consumed; the manager cleans its own staging area.
    rm -f "$STAGED_FILE"

    # The runner restarts the application under the new bytes; simulate that so the init stub records
    # it exactly as the device would, and so the process the transaction judges exists by the time it
    # starts judging. A service that will not come back is not a candidate on trial: it is a
    # transaction that has to say it could not get there.
    if ! "$APP_INIT" restart; then
        kill -9 "$_runner" 2>/dev/null
        journal_write "$((_seq + 2))" "$S_RECOVERY" "$R_RESTART" 0 "$_counter" "$_size" "$_digest" "$_version"
        report update-trial failed app-restart-failed
        return 1
    fi

    # Acknowledged: the request is durable and the candidate is running. What it turns into is
    # published by the transaction, and the manager reads that rather than this reply.
    : >"$TRIAL_GO"
    report update-trial ok none
    return 0
}

# Simulate an operator-requested rollback: the bytes and the process, as one operation.
fixture_restore() {
    fixture_paths
    if [ ! -f "$FACTORY_PATH" ]; then
        report update-restore failed factory-missing
        return 1
    fi

    if ! cp -- "$FACTORY_PATH" "$LIVE_PATH" || ! chmod 0755 "$LIVE_PATH"; then
        report update-restore failed fsync-failed
        return 1
    fi
    sync

    # The restore restarts the factory application; the transaction never leaves a rollback half
    # done, and neither does this.
    "$APP_INIT" restart

    _seq=$(journal_seq)
    journal_write "$((_seq + 1))" "$S_RESTORED" "$R_OPERATOR" 0 0 0 "" "" || {
        report update-restore failed fsync-failed
        return 1
    }

    report update-restore ok none
    return 0
}

# The status verb the manager calls to ask root what the transaction did. It is a read: it
# republishes root's journal as the mirror and writes no report of its own, because a poll must not
# be mistaken for the acknowledgement of an operation. Deciding that an owner is gone and putting
# the fallback back belongs to the transaction itself (manager/src/update_trial.zig), which
# run_root_transaction.sh exercises directly against the real files.
fixture_status() {
    fixture_paths
    [ -f "$TRIAL_JOURNAL" ] || return 0
    cp -f "$TRIAL_JOURNAL" "$TRIAL_MIRROR.tmp.$$" && mv -f "$TRIAL_MIRROR.tmp.$$" "$TRIAL_MIRROR"
    return 0
}

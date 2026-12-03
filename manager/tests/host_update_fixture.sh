#!/bin/sh
# Host transaction fixture for manager/tests/run_update.sh.
#
# The packaged gh_update.sh now dispatches one root-owned transaction (R03).
# This fixture simulates that transaction using only test scratch paths.
# It treats the manager as a simulation oracle and does not execute files on a
# device or elevate privileges. It is not proof of privileged activation or
# candidate identity.
#
# Sourced by the test wrappers after gh_update_source.sh; the wrappers
# install fixture_trial as do_trial so that do_trial_check still
# provides locking and argument validation. The separate root transaction suite
# exercises fsync and recovery logic; neither fixture power-cycles storage.
# A host-wide sync here would tie helper timeouts to unrelated I/O.
sync() { :; }

# Simulate the transaction: copy staged→live, publish committed counter + mirror.
# The transaction's journal is root's own file; the manager reads the mirror.
fixture_trial() {
    if [ ! -f "$STAGED_FILE" ]; then
        report update-trial failed staged-missing
        return 1
    fi

    # Read the update-txn record to extract counter/version/digest.
    if [ ! -f "$UPDATE_TXN" ]; then
        report update-trial failed staged-missing
        return 1
    fi
    _counter=$(sed -n 's/^counter=//p' "$UPDATE_TXN" | head -1)
    _version=$(sed -n 's/^version=//p' "$UPDATE_TXN" | head -1)
    _digest=$(sed -n 's/^digest=//p' "$UPDATE_TXN" | head -1)
    case "$_counter" in
        ''|*[!0-9]*) _counter=0 ;;
    esac
    case "$_digest" in
        [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*)
            if [ "${#_digest}" -ne 64 ]; then
                report update-trial failed invalid-digest
                return 1
            fi
            ;;
        *)
            report update-trial failed invalid-digest
            return 1
            ;;
    esac

    # Backup the current live binary so a restore can reach it.
    if [ -f "$LIVE_PATH" ]; then
        cp -- "$LIVE_PATH" "$PREVIOUS_FILE" || {
            report update-trial failed fsync-failed
            return 1
        }
    fi

    # Publish the candidate as the live application.
    if ! cp -- "$STAGED_FILE" "$LIVE_PATH" || ! chmod 0755 "$LIVE_PATH"; then
        report update-trial failed fsync-failed
        return 1
    fi
    sync

    # The staged file is consumed; the manager cleans its own staging area.
    rm -f "$STAGED_FILE"

    # Publish the committed counter record (authoritative). The format is the root
    # counter's own: header, counter, size, sha256, version — exactly what
    # update_verify.parseRecord accepts, because the manager reads this as root evidence.
    _size=$(wc -c <"$LIVE_PATH" | tr -d ' ')
    {
        printf 'ghm-root-update v=1\n'
        printf 'counter=%s\n' "$_counter"
        printf 'size=%s\n' "$_size"
        printf 'sha256=%s\n' "$_digest"
        printf 'version=%s\n' "$_version"
    } > "${UPDATE_TXN}.committed"

    # The runner restarts the application under the new bytes; simulate that so the
    # init stub records it exactly as the device would.
    "$APP_INIT" restart

    # Publish the mirror the manager reads (trial state = committed).
    # The journal is root's own file; this is the copy the manager displays.
    # The boot id must be this host's real one: the manager refuses a mirror
    # published for a different boot (monotonic time restarts at zero).
    _boot=$(cat /proc/sys/kernel/random/boot_id)
    {
        printf 'ghm-root-trial v=1\n'
        printf 'seq=1\n'
        printf 'state=committed\n'
        printf 'reason=none\n'
        printf 'pid=0\n'
        printf 'mono_ms=0\n'
        printf 'deadline_ms=0\n'
        printf 'retries=0\n'
        printf 'counter=%s\n' "$_counter"
        printf 'size=%s\n' "$_size"
        printf 'sha256=%s\n' "$_digest"
        printf 'version=%s\n' "$_version"
        printf 'boot=%s\n' "$_boot"
    } > "$WORK/trial-mirror"

    report update-trial ok none
    return 0
}

# Simulate restore: copy factory→live, publish restored mirror.
fixture_restore() {
    if [ ! -f "$FACTORY_PATH" ]; then
        report update-restore failed factory-missing
        return 1
    fi

    if ! cp -- "$FACTORY_PATH" "$LIVE_PATH" || ! chmod 0755 "$LIVE_PATH"; then
        report update-restore failed fsync-failed
        return 1
    fi
    sync

    # The restore restarts the factory application; simulate the runner's restart.
    "$APP_INIT" restart

    # Publish the restored mirror (real boot id: the manager refuses foreign boots).
    _boot=$(cat /proc/sys/kernel/random/boot_id)
    {
        printf 'ghm-root-trial v=1\n'
        printf 'seq=2\n'
        printf 'state=restored\n'
        printf 'reason=operator_requested\n'
        printf 'pid=0\n'
        printf 'mono_ms=0\n'
        printf 'deadline_ms=0\n'
        printf 'retries=0\n'
        printf 'counter=0\n'
        printf 'size=0\n'
        printf 'sha256=\n'
        printf 'version=\n'
        printf 'boot=%s\n' "$_boot"
    } > "$WORK/trial-mirror"

    report update-restore ok none
    return 0
}

# Report the fixture's committed state for update-status.
fixture_status() {
    if [ -f "${UPDATE_TXN}.committed" ]; then
        printf 'status=committed\n'
        sed -n 's/^counter=/counter=/p; s/^version=/version=/p; s/^sha256=/digest=/p' "${UPDATE_TXN}.committed"
    else
        printf 'status=factory\n'
    fi
    return 0
}

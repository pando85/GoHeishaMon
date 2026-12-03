#!/bin/sh
# Host activation fixture for manager/tests/run_update.sh.
#
# The packaged gh_update.sh now delegates to the manager binary for activate/restore/commit.
# This fixture simulates the privileged operations using only test scratch paths.
# It treats the manager as a simulation oracle and does not execute files on a device
# or elevate privileges. It is not proof of privileged activation or candidate identity.
#
# Sourced by the test wrappers after gh_update_source.sh; the wrappers
# install fixture_activate as do_activate so that do_activate_check still
# provides locking and argument validation. The separate root transaction suite
# exercises fsync and recovery logic; neither fixture power-cycles storage.
# A host-wide sync here would tie helper timeouts to unrelated I/O.
sync() { :; }

fixture_activate() {
    if [ ! -f "$STAGED_FILE" ]; then
        report update-activate failed staged-missing
        return 1
    fi

    # Backup the current live binary so a restore can reach it.
    if [ -f "$LIVE_PATH" ]; then
        cp -- "$LIVE_PATH" "$PREVIOUS_FILE" || {
            report update-activate failed fsync-failed
            return 1
        }
    fi

    # Publish the candidate as the live application.
    if ! cp -- "$STAGED_FILE" "$LIVE_PATH" || ! chmod 0755 "$LIVE_PATH"; then
        report update-activate failed fsync-failed
        return 1
    fi
    sync

    # The staged file is consumed; the manager cleans its own staging area.
    rm -f "$STAGED_FILE"

    report update-activate ok none
    return 0
}

# Simulate root commit: write the committed state to the fixture's scratch.
# The fixture keeps its own committed file so fixture_status can report it.
fixture_commit() {
    # Read the current update-txn record to extract counter/version/digest.
    if [ ! -f "$UPDATE_TXN" ]; then
        report update-commit failed no-pending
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
                report update-commit failed invalid-digest
                return 1
            fi
            ;;
        *)
            report update-commit failed invalid-digest
            return 1
            ;;
    esac
    # Write the committed state.
    printf 'counter=%s\nversion=%s\ndigest=%s\n' "$_counter" "$_version" "$_digest" > "${UPDATE_TXN}.committed"
    report update-commit ok none
    return 0
}

# Report the fixture's committed state for update-status.
fixture_status() {
    if [ -f "${UPDATE_TXN}.committed" ]; then
        printf 'status=committed\n'
        sed -n 's/^counter=/counter=/p; s/^version=/version=/p; s/^digest=/digest=/p' "${UPDATE_TXN}.committed"
    else
        printf 'status=factory\n'
    fi
    return 0
}

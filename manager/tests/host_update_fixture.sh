#!/bin/sh
# Host activation fixture for manager/tests/run_update.sh.
#
# The packaged gh_update.sh no longer performs the privileged file switch:
# do_activate always reports verify-unqualified.  This fixture simulates
# the switch a qualified activation would carry out, using only test scratch
# paths.  It treats the manager as a simulation oracle and does not execute
# files on a device or elevate privileges.  It is not proof of privileged
# activation or candidate identity.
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

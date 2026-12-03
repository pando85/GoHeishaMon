#!/bin/ash
# gh_factory_reset.sh — the privileged half of a secure factory reset.
#
#   gh_factory_reset.sh run
#
# Started only by `goheishamon-manager helper` (fixed argv: this path plus "run"),
# after the manager has already verified the operator — an authenticated session plus
# a typed ERASE plus the password again, or a button witness plus a physically present
# USB bundle for the owner who has nothing left to authenticate with.
#
# What it destroys (the owner's half of the device):
#
#   /etc/dropbear/authorized_keys     the keys the manager installed for SSH
#   the SSH server                    stopped, so a reset device offers no shell
#   /etc/config/wireless              the Wi-Fi passphrase, in the copy root keeps
#   /etc/config/network               the static address block, in the copy root keeps
#   /etc/config/system                the hostname the owner chose
#   /etc/config/goheishamon.toml      broker host, credentials, certificate paths
#   /tmp/gh-recovery-*                the AP, its configuration, the witness, the reports
#
# What it does NOT touch (and this is the difference between a reset and a brick):
#
#   the stock kernel/rootfs partitions, the bootloader, fw_env — no partition is
#   written and `firstboot`/`jffs2reset` are never called from here;
#   the verified collector binary and its init script, so the device still runs the
#   application it was updated to;
#   /etc/gh/identity — the device key and certificate are the device's identity, not
#   an owner's credential. Enrollment reuses them, so the pinned certificate the
#   operator already accepted keeps meaning something after a reset;
#   /etc/gh/manager/state, which belongs to the manager itself (it wipes that file
#   before asking for this one, and a reset must not be able to undo an enrollment
#   that happened after it started);
#   /etc/gh/trial-state, /etc/gh/trial-window and /etc/gh/trial-revert-env, which are
#   carried across the wipe so a reset device can still fall back to vendor firmware
#   on its own. Destroying them would strand an uncommitted trial with no owner left
#   to commit it and no serial console to fix it by hand.
#
# The device comes back as "needs enrollment": DHCP client on the wired port, no
# Wi-Fi configuration, no credentials, no secrets in any root-owned file. It is never
# returned to an unmanaged vendor firmware, and it is never left on an open network.

# Every path below is a packaged constant: nothing in this file is taken from an
# argument beyond the single subcommand, and nothing is taken from the environment.
# The host-side test suite (manager/tests/test_scripts.sh) reads this file with `.`
# and reassigns the ones it must not touch, which is how the whole script can be
# driven without root and without touching a live device.
# The file the collector reads (src/taw2mqtt.go, and the packaged init script refuses to
# start a service without it). Resetting any other path would leave the owner's broker
# credentials and certificate references exactly where they were, and report success.
COLLECTOR_CONFIG="/etc/config/goheishamon.toml"
COLLECTOR_GID=422
COLLECTOR_INIT="/etc/init.d/goheishamon"
MQTT_TLS_DIR="/etc/gh/mqtt-tls"
DROPBEAR_KEYS="/etc/dropbear/authorized_keys"
REPORT_FILE="/tmp/gh-op-report"
RECOVERY_AP_SCRIPT=/usr/bin/gh_recovery_ap.sh
# The scratch files the recovery paths leave on tmpfs. They are named here for the
# same reason the others are: one place to look at, and a test can point them at a
# directory it owns instead of the real /tmp.
AP_TMP_DIR=/tmp/gh-recovery-ap
AP_HOSTAPD_CONF=/tmp/gh-recovery-hostapd.conf
AP_DHCP_CONF=/tmp/gh-recovery-udhcpd.conf
WITNESS_FILE=/tmp/gh-recovery-witness
EFFECTIVE_FILE=/tmp/gh-effective-network
REPORT_SEQ_FILE=/tmp/gh-op-report.seq
UPLOAD_TMP_DIR=/tmp
RUN_WPA_CONF=/var/run/wpa_supplicant-wlan0.conf

MANAGED_KEYS='^[[:space:]]*\(MqttServer\|MqttPort\|MqttLogin\|MqttPass\|MqttClientID\|MqttKeepalive\|MqttUseTLS\|MqttTLSInsecure\|MqttCaCertFile\|MqttClientCertFile\|MqttClientKeyFile\|Mqtt_topic_base\|Mqtt_set_base\|Readonly\|EnableCommand\)[[:space:]]*='

log() {
    logger -t gh_factory_reset "$1" 2>/dev/null
}

report() {
    _result="$1"
    _detail="$2"
    printf 'ghm-report v=1\nop=factory-reset\nresult=%s\ndetail=%s\nsequence=1\n' \
        "$_result" "$_detail" >"$REPORT_FILE"
    chmod 644 "$REPORT_FILE" 2>/dev/null
}

# --------------------------------------------------------------------------

stop_recovery_ap() {
    # The access point is the one service on this device whose secret is about to
    # stop existing. Stopping it first means there is never a window where a running
    # network advertises a passphrase that no longer unlocks anything.
    if [ -x "$RECOVERY_AP_SCRIPT" ]; then
        "$RECOVERY_AP_SCRIPT" stop confirmed >/dev/null 2>&1
    fi
    rm -f "$AP_HOSTAPD_CONF" "$AP_DHCP_CONF"
    rm -rf "$AP_TMP_DIR"
}

wipe_ssh() {
    # Truncate, do not delete: dropbear holds the path open, and a missing file can
    # make the init script recreate it with whatever the vendor default was. The mode
    # is restored to what dropbear expects.
    if [ -f "$DROPBEAR_KEYS" ]; then
        : >"$DROPBEAR_KEYS" 2>/dev/null || return 1
        chmod 600 "$DROPBEAR_KEYS" 2>/dev/null
    fi
    for _init in /etc/init.d/dropbear /etc/init.d/sshd; do
        if [ -x "$_init" ]; then
            "$_init" stop >/dev/null 2>&1
        fi
    done
    return 0
}

# Back to the physical configuration: the wired interface takes its address from the
# network it is plugged into, wireless is off, and the hostname is the documented
# default. This is the same state a device is in on the bench with a cable attached,
# which is exactly what the next owner is expected to have.
#
# The wireless half cannot name a section. This image ships the station as an anonymous
# wifi-iface (usr/bin/wifi_startup.sh writes `wireless.@wifi-iface[0]`, and there is no
# `wireless.wlan`), and a reset that only deleted `wireless.wlan.*` would create that
# orphan section, leave the previous owner's passphrase in the real one, and report a
# destroyed credential that is still on the device. So every wireless section that exists
# is turned off and stripped of its material, whichever name it was written under: an
# access point the owner made goes too, because a factory reset returns the whole radio.
WLAN_MAX_SECTIONS=8

reset_wireless() {
    _rc=0
    _sections=0
    _i=0
    while [ "$_i" -lt "$WLAN_MAX_SECTIONS" ]; do
        _sel="wireless.@wifi-iface[$_i]"
        if [ "$(uci -q get "$_sel" 2>/dev/null)" = "wifi-iface" ]; then
            _sections=$((_sections + 1))
            uci set "$_sel.disabled=1" || _rc=1
            uci delete "$_sel.ssid" 2>/dev/null
            uci delete "$_sel.key" 2>/dev/null
            uci delete "$_sel.encryption" 2>/dev/null
            uci delete "$_sel.psk" 2>/dev/null
        fi
        _i=$((_i + 1))
    done
    # Counts only: which section it was is not information a reset needs to leave behind.
    log "wireless: $_sections section(s) disabled and stripped"
    return "$_rc"
}

reset_network_config() {
    if ! command -v uci >/dev/null 2>&1; then
        return 1
    fi
    uci set network.lan.proto=dhcp
    uci delete network.lan.ipaddr 2>/dev/null
    uci delete network.lan.netmask 2>/dev/null
    uci delete network.lan.gateway 2>/dev/null
    uci delete network.lan.dns 2>/dev/null
    # Disabled and stripped, never re-created: a reset device has no station configuration,
    # and adding a `network.wlan` interface it does not need would have netifd wait for a
    # radio that is switched off.
    reset_wireless || return 1
    uci set system.@system[0].hostname=goheishamon
    uci commit network || return 1
    uci commit wireless 2>/dev/null
    uci commit system 2>/dev/null
    # The supplicant's runtime copy holds the passphrase in plaintext; the vendor
    # scripts put it there and nothing else removes it.
    rm -f "$RUN_WPA_CONF"
    return 0
}

# The collector's TOML: the keys this manager owns are reset to their unconfigured
# values, everything else (device path, log level, intervals, Home Assistant
# discovery) stays exactly as it is, because those are not credentials and a reset
# that lost an operator's topic layout would be a worse device.
reset_collector_config() (
    umask 077
    [ ! -L "$COLLECTOR_CONFIG" ] || return 1
    if [ ! -f "$COLLECTOR_CONFIG" ]; then
        return 0
    fi
    _tmp=$(mktemp "$COLLECTOR_CONFIG.reset.XXXXXX") || return 1
    trap 'rm -f -- "$_tmp"' 0
    trap 'exit 1' HUP INT TERM
    # Exit 1 from grep -v just means the file held nothing but managed keys.
    grep -iv "$MANAGED_KEYS" "$COLLECTOR_CONFIG" >"$_tmp" 2>/dev/null
    _rc=$?
    [ "$_rc" -le 1 ] || return 1
    {
        printf 'MqttServer = ""\n'
        printf 'MqttTLSInsecure = false\n'
        printf 'MqttCaCertFile = ""\n'
        printf 'MqttClientCertFile = ""\n'
        printf 'MqttClientKeyFile = ""\n'
        # Pinned, not merely absent. The strip above already removed whatever the
        # previous owner had, and Go's zero values would be off too — but a reset is the
        # one operation that must not be able to hand the next owner an open root shell
        # because the two lists drifted apart. `EnableCommand` is the collector's
        # subscription to `<set_base>/OSCommand`, which execs its payload as root; a
        # factory-reset device does not have that channel, and `Readonly` goes back to
        # the documented default (the manager's own default too, manager/src/settings.zig)
        # so the heat pump is not writable before the new owner asks for it.
        printf 'Readonly = true\n'
        printf 'EnableCommand = false\n'
    } >>"$_tmp" || return 1
    chgrp "$COLLECTOR_GID" "$_tmp" && chmod 0640 "$_tmp" || return 1
    sync && mv -f "$_tmp" "$COLLECTOR_CONFIG" && sync
)

reload_reset_collector() {
    [ -x "$COLLECTOR_INIT" ] || return 0
    if [ "$1" -ne 0 ]; then
        "$COLLECTOR_INIT" stop >/dev/null 2>&1
    else
        "$COLLECTOR_INIT" restart >/dev/null 2>&1
    fi
}

wipe_uploads() {
    # The uploaded certificate material lives in the manager's own directory and the
    # manager removes it. Anything that escaped into a world-readable path goes here.
    for _n in upload-ca.pem upload-client.pem upload-client-key.pem \
        goheishamon-recovery.txt ghm-recovery-handout.txt; do
        rm -f "$UPLOAD_TMP_DIR/$_n"
    done
    return 0
}

# --------------------------------------------------------------------------
# The trial gate's files.
#
# A factory reset is an owner reset, not a firmware revert. The gate's state, its
# window, and the 1.2.0 bootcmd/bootargs it captured are the only way a device
# that was never committed gets back to vendor firmware, and after a reset there
# is no owner left to write them by hand and nobody holding a serial cable. So
# they survive: they are copied off the block being scrubbed before the wipe and
# written back after it, whether or not the wipe reached them.
#
# They are kept out of the wipe by name, not by luck: `/etc/gh/mqtt-tls` is the
# only thing under /etc/gh that goes away, and today the three files are its
# siblings. If a future edit widens that wipe, the copy-and-restore below is what
# keeps a reset from becoming a brick.
TRIAL_STATE_DIR="/etc/gh"
TRIAL_PRESERVE_DIR="/tmp/gh-trial-preserve"
TRIAL_FILES="trial-state trial-revert-env trial-window"

trial_files_preserve() {
    _rc=0
    rm -rf -- "$TRIAL_PRESERVE_DIR" 2>/dev/null
    mkdir -p -m 700 -- "$TRIAL_PRESERVE_DIR" 2>/dev/null || return 1
    for _n in $TRIAL_FILES; do
        _f="$TRIAL_STATE_DIR/$_n"
        [ -f "$_f" ] || continue
        cp -p -- "$_f" "$TRIAL_PRESERVE_DIR/$_n" 2>/dev/null || _rc=1
    done
    return "$_rc"
}

trial_files_restore() {
    # Idempotent, and it only ever writes back a file the wipe destroyed: a
    # restore that ran against an intact file could roll the gate back to a
    # state older than the one it is in.
    _rc=0
    [ -d "$TRIAL_PRESERVE_DIR" ] || return 0
    for _n in $TRIAL_FILES; do
        _saved="$TRIAL_PRESERVE_DIR/$_n"
        [ -f "$_saved" ] || continue
        _f="$TRIAL_STATE_DIR/$_n"
        if [ -s "$_f" ]; then
            continue
        fi
        mkdir -p -- "$TRIAL_STATE_DIR" 2>/dev/null || continue
        if cp -- "$_saved" "$_f" 2>/dev/null; then
            chmod 0600 -- "$_f" 2>/dev/null
            log "restored trial-gate file destroyed by the reset: $_n"
        else
            _rc=1
        fi
    done
    rm -rf -- "$TRIAL_PRESERVE_DIR" 2>/dev/null
    sync
    return "$_rc"
}

do_reset() {
    stop_recovery_ap
    _net_rc=0
    reset_network_config || _net_rc=$?
    _ssh_rc=0
    wipe_ssh || _ssh_rc=$?
    _toml_rc=0
    reset_collector_config || _toml_rc=$?
    # Wipe both published TLS slots, not just the manager's upload inbox.
    # The trial-gate files are carried across the wipe: an owner reset is not a
    # firmware revert (see trial_files_preserve above).
    _trial_rc=0
    trial_files_preserve || _trial_rc=$?
    rm -rf -- "$MQTT_TLS_DIR" && sync || _toml_rc=1
    trial_files_restore || _trial_rc=1
    if [ "$_trial_rc" -ne 0 ]; then
        log "WARNING: trial-gate files could not be carried across the reset"
    fi
    # A running collector can still hold the previous owner's broker credentials.
    # Restart only with scrubbed settings; otherwise stop it.
    _collector_rc=0
    reload_reset_collector "$_toml_rc" || _collector_rc=$?
    wipe_uploads
    # The witness is removed with the network it unlocked: after a reset, the next
    # destructive operation has to be a new physical gesture, not one left over from
    # the previous owner's visit.
    rm -f "$WITNESS_FILE" "$EFFECTIVE_FILE" "$REPORT_SEQ_FILE"
    # A failed reload is still a destroyed device: the credentials are gone whether or
    # not UCI took the rollback. Reporting that honestly matters more than reporting
    # success, so the operator learns which half to look at.
    if [ "$_net_rc" -ne 0 ]; then
        report failed uci-validation-failed
        log "reset destroyed the credentials; the network configuration was not rewritable (rc $_net_rc)"
        return 0
    fi
    if [ "$_ssh_rc" -ne 0 ] || [ "$_toml_rc" -ne 0 ]; then
        report failed file-missing
        log "reset destroyed the credentials; ssh_rc=$_ssh_rc toml_rc=$_toml_rc"
        return 0
    fi
    if [ "$_collector_rc" -ne 0 ]; then
        report failed app-restart-failed
        log "reset scrubbed the collector settings but could not reload the service"
        return 0
    fi
    report ok none
    log "factory reset complete: device needs enrollment"
    return 0
}

main() {
    PATH="/usr/sbin:/usr/bin:/sbin:/bin"
    export PATH

    if [ "$(id -u)" != "0" ]; then
        echo "gh_factory_reset.sh must run as root" >&2
        return 4
    fi

    case "$1" in
        run) do_reset ;;
        *)
            echo "usage: gh_factory_reset.sh run" >&2
            return 2
            ;;
    esac
}
# Executed, not read. When this file is run, `$0` is this script's own path and the
# main routine below is what happens; when manager/tests/test_scripts.sh reads it with
# `.` to drive the individual functions with stubs, `$0` is the test's path, the names
# differ, and nothing here runs on its own. The hook can only skip work, never point
# this file at a different path, and the executed case is covered by its own check in
# that suite (a wrong subcommand must still print usage).
case "${0##*/}" in
    gh_factory_reset.sh)
        main "$@"
        exit $?
        ;;
esac


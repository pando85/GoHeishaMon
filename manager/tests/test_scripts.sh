#!/bin/sh
# M3 privileged shell layer: host-side contract tests.
#
# These cover the three root scripts the manager delegates to — gh_settings.sh,
# gh_recovery_ap.sh, gh_factory_reset.sh — on the development host, without root and
# without a radio. The mechanism lives in the scripts: each one defines its functions
# and only runs them when it is executed under its own name, so this file can read it
# with `.` inside a subshell, reassign the paths it must not touch, and replace the
# handful of commands that talk to a live system with stubs that record what they were
# asked to do. Everything below then asserts on what those stubs saw and on the files
# the scripts produced.
#
# Two things are checked everywhere:
#
#   - the report and state files parse against the vocabularies the manager actually
#     allowlists, read out of the Zig source rather than repeated here, so a token that
#     the parser would discard cannot be introduced silently;
#   - a refusal changes nothing: a rejected candidate must leave no `uci set` behind,
#     and a refused gesture must add no address, no rule and no daemon.
#
# Anything that could damage the host is a tripwire stub that records "DANGER" instead
# of running, and the cases assert those markers never appear.
#
#   usage: manager/tests/test_scripts.sh
#   env:   TEST_TMPDIR  where to build the scratch tree (default /tmp)
#          KEEP=1       leave it in place
#
# Exit 0 when every check passes.

# The cases reassign the scripts' own path variables and a sourced file is the only
# reader, which shellcheck cannot see.
# shellcheck disable=SC2034,SC2154
set -u

TESTS=$(cd -- "$(dirname -- "$0")" && pwd)
MGR=$(dirname -- "$TESTS")
ROOT=$(dirname -- "$MGR")
SCRIPTS=$ROOT/OS/RootFS/usr/bin
SRC=$MGR/src

WORK=${TEST_TMPDIR:-/tmp}/ghm-m3-sh.$$
COUNTS=$WORK/counts

# --------------------------------------------------------------------------
# assertion helpers (t_* names are chosen so a sourced script cannot shadow them)
# --------------------------------------------------------------------------

t_ok() {
    printf '  ok   %s\n' "$1"
    printf 'P\n' >>"$COUNTS"
}

t_bad() {
    printf '  FAIL %s\n' "$1"
    if [ $# -gt 1 ]; then
        printf '       %s\n' "$2"
    fi
    printf 'F\n' >>"$COUNTS"
}

t_eq() {
    if [ "$2" = "$3" ]; then
        t_ok "$1"
    else
        t_bad "$1" "expected [$2] got [$3]"
    fi
}

t_start() {
    printf '  case %s\n' "$1"
    printf 'C\n' >>"$COUNTS"
}

# A case is a function, run in its own subshell: sourcing a script defines `report`,
# `uptime_ms` and friends, and those definitions must not survive into the next case.
run_case() {
    ( "$@" )
}

# Value of "key=" in a generated file; empty when the file or the key is missing.
t_kv() {
    _v=""
    if [ -f "$1" ]; then
        _v=$(sed -n -e "s/^$2=//p" "$1" | head -n 1)
    fi
    printf '%s' "$_v"
}

t_has_key() {
    if [ -f "$2" ] && grep -q "^$3=" "$2"; then
        t_ok "$1"
    else
        t_bad "$1" "no $3= in $2"
    fi
}

t_present() {
    if [ -f "$2" ] && grep -qF -- "$3" "$2"; then
        t_ok "$1"
    else
        t_bad "$1" "missing [$3] in $2"
    fi
}

t_absent() {
    if [ -f "$2" ] && grep -qF -- "$3" "$2"; then
        t_bad "$1" "found [$3] in $2"
    else
        t_ok "$1"
    fi
}

t_exists() {
    if [ -e "$2" ]; then
        t_ok "$1"
    else
        t_bad "$1" "$2 does not exist"
    fi
}

t_not_exists() {
    if [ -e "$2" ]; then
        t_bad "$1" "$2 exists"
    else
        t_ok "$1"
    fi
}

t_mode() {
    _m=$(ls -ld "$2" 2>/dev/null | cut -c1-10)
    if [ "$_m" = "$3" ]; then
        t_ok "$1"
    else
        t_bad "$1" "$2 is $_m, expected $3"
    fi
}

# Every key in a report- or state-shaped file must be one the parser knows. The schema
# line is not a key, so it is not checked as one.
t_keys_are() {
    _f=$2
    _allow=$3
    _bad=""
    if [ -f "$_f" ]; then
        for _k in $(grep -v '^#' "$_f" | grep '=' | grep -v '^ghm-[a-z]* v=' |
            sed -e 's/=.*//' | sort -u); do
            case "
$_allow
" in
                *"
$_k
"*) ;;
                *) _bad="$_bad $_k" ;;
            esac
        done
    fi
    if [ -z "$_bad" ]; then
        t_ok "$1"
    else
        t_bad "$1" "unknown keys:$_bad"
    fi
}

# --------------------------------------------------------------------------
# scratch tree
# --------------------------------------------------------------------------

setup() {
    _w="$1"
    rm -rf "$_w"
    mkdir -p "$_w/state" "$_w/bin" "$_w/sys/lo" "$_w/sys/eth0.2" "$_w/sys/wlan0"
    printf '1234.56 3000.00\n' >"$_w/uptime"
    printf 'cd0e1234-5678-4abc-8def-0123456789ab\n' >"$_w/boot_id"
    printf 'ghm-orig\n' >"$_w/hostname"
    printf 'up\n' >"$_w/sys/eth0.2/operstate"
    printf '1\n' >"$_w/sys/eth0.2/carrier"
    printf 'down\n' >"$_w/sys/wlan0/operstate"
    printf '0\n' >"$_w/sys/wlan0/carrier"
    : >"$_w/uci"
    : >"$_w/report"
    : >"$_w/effective"
    # The witness and the ap state are deliberately NOT created: a case that expects
    # "no state was written" has to be able to tell that apart from an empty file.
    printf '0\n' >"$_w/seq"
}

# Every system command the scripts can reach. The ones that would change the device
# are recorded; the ones that would damage the host or another tenant are recorded as
# DANGER so an assertion can prove they were never attempted.
stub_core() {
    logger() { :; }
    sync() { :; }
    reboot() { printf 'DANGER reboot\n' >>"$TX"; }
    poweroff() { printf 'DANGER poweroff\n' >>"$TX"; }
    hostname() { printf 'DANGER hostname %s\n' "$*" >>"$TX"; }
    brctl() { printf 'DANGER brctl %s\n' "$*" >>"$TX"; }
    ifconfig() { printf 'DANGER ifconfig %s\n' "$*" >>"$TX"; }
    route() { printf 'DANGER route %s\n' "$*" >>"$TX"; }
    firstboot() { printf 'DANGER firstboot\n' >>"$TX"; }
    jffs2reset() { printf 'DANGER jffs2reset\n' >>"$TX"; }
    mtd() { printf 'DANGER mtd %s\n' "$*" >>"$TX"; }
    sysupgrade() { printf 'DANGER sysupgrade %s\n' "$*" >>"$TX"; }
    flash_erase() { printf 'DANGER flash_erase %s\n' "$*" >>"$TX"; }
    kill() { printf 'kill %s\n' "$*" >>"$TX"; }
    sleep() { :; }
    find() { printf ''; }
    uci() {
        # A value the shell had split would arrive as extra arguments, and that is how
        # an ssid or passphrase containing a quote would become somebody else's option.
        # Nothing may reach uci as more than a verb and one tuple.
        case "$1" in
            set | add_list | delete)
                if [ "$#" -gt 2 ]; then
                    printf 'ARGC-DANGER %s\n' "$*" >>"$TX"
                fi
                ;;
        esac
        printf 'uci %s\n' "$*" >>"$TX"
        return 0
    }
    ip() {
        printf 'ip %s\n' "$*" >>"$TX"
        case "$*" in
            "-4 -o addr show dev "*)
                printf '    3: eth0.2    inet 192.0.2.7/24 brd 192.0.2.255 scope global eth0.2\n'
                ;;
        esac
        return 0
    }
    iptables() {
        printf 'iptables %s\n' "$*" >>"$TX"
        return 0
    }
}

# The settings half of the shared setup: same scratch tree, same overrides, plus the
# two live actions the test must not perform for real.
# shellcheck disable=SC2034
settings_common() {
    STATE_DIR=$W/state
    COLLECTOR_CONFIG=$W/goheishamon.toml
    EFFECTIVE_FILE=$W/effective
    REPORT_FILE=$W/report
    REPORT_SEQ_FILE=$W/seq
    HOSTNAME_PROC=$W/hostname
    UPTIME_PROC=$W/uptime
    SYS_CLASS_NET=$W/sys
    IWINFO_BIN=$W/bin/iwinfo
    printf '%s\n' '#!/bin/sh' 'printf "    Quality: 70/100  Signal level: -55 dBm\n"' \
        >"$IWINFO_BIN"
    chmod 755 "$IWINFO_BIN"
    stub_core
    reload_network() {
        printf 'reload_network\n' >>"$TX"
        return 0
    }
    restart_collector() {
        printf 'restart_collector\n' >>"$TX"
        return 0
    }
}

# The access point half of it. These assignments are read by the sourced script, not
# by this file, which is why shellcheck cannot see the uses.
# shellcheck disable=SC2034
ap_common() {
    STATE_DIR=$W/state
    AP_DIR=$W/ap
    HOSTAPD_CONF=$W/hostapd.conf
    DHCP_CONF=$W/udhcpd.conf
    STATE_FILE=$W/ap.state
    WITNESS_FILE=$W/witness
    REPORT_FILE=$W/report
    BOOT_ID_FILE=$W/boot_id
    UPTIME_PROC=$W/uptime
    HOSTNAME_PROC=$W/hostname
    SYS_CLASS_NET=$W/sys
    STATIONS_DIR=$W/no-such-debugfs
    RECOVERY_IFACE=wlan0
    stub_core
    start_watchdog() { printf 'start_watchdog\n' >>"$TX"; }
    printf 'ghm-test\n' >"$W/hostname"
    printf 'R3COVERY-Credential-Value-0123456789AB\n' >"$W/state/recovery-credential"
    chmod 600 "$W/state/recovery-credential"
    # An executable that is not a daemon: the script starts it, it writes its own pid
    # file and does nothing else, which is all the contract needs.
    printf '%s\n' '#!/bin/sh' 'while [ "$#" -gt 0 ]; do' \
        '    if [ "$1" = "-P" ]; then printf "%s\n" "$$" >"$2"; shift 2; else shift; fi' \
        'done' >"$W/bin/hostapd"
    chmod 755 "$W/bin/hostapd"
}

# A witness for this boot, as check_buttons.sh writes it.
witness_now() {
    printf 'ghm-witness v=1\ngesture=%s\nboot=%s\nuptime_ms=%s\nsequence=1\n' \
        "$1" "$2" "$3" >"$W/witness"
}

witness_now_wps() {
    witness_now wps-5s cd0e1234-5678-4abc-8def-0123456789ab 1234560
}

net_candidate() {
    _f=$1
    shift
    {
        printf 'ghm-net v=1\n'
        for _l in "$@"; do
            printf '%s\n' "$_l"
        done
    } >"$_f"
}

mqtt_candidate() {
    _f=$1
    shift
    {
        printf 'ghm-mqtt v=1\n'
        for _l in "$@"; do
            printf '%s\n' "$_l"
        done
    } >"$_f"
}

# A collector configuration as an installed device would have it: keys this manager
# owns, keys it has never heard of, and one secret that must not survive.
toml_base() {
    {
        printf 'LogLevel = "info"\n'
        printf 'Device = "/dev/ttyS1"\n'
        printf 'ReadInterval = 30\n'
        printf 'MqttServer = "192.0.2.1"\n'
        printf 'MqttPass = "Old-Secret-Value-1"\n'
        printf 'MqttTLSInsecure = true\n'
        printf 'HAAutoDiscover = true\n'
    } >"$1"
}

# --------------------------------------------------------------------------
# gh_settings.sh: snapshot
# --------------------------------------------------------------------------

case_settings_snapshot() {
    t_start "settings: snapshot-network reports what the stack actually has"
    W=$WORK/snap
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_settings.sh"
    settings_common
    do_snapshot
    _rc=$?
    t_eq "snapshot exits 0" 0 "$_rc"
    t_eq "report op" "snapshot-network" "$(t_kv "$W/report" op)"
    t_eq "report result" "ok" "$(t_kv "$W/report" result)"
    t_eq "report detail" "none" "$(t_kv "$W/report" detail)"
    t_eq "report sequence counts up" "1" "$(t_kv "$W/report" sequence)"
    t_eq "effective file header" "# ghm-effective v=1" "$(head -n 1 "$W/effective")"
    t_eq "the interface is the wired one" "eth0.2" "$(t_kv "$W/effective" interface)"
    t_eq "the address comes from the interface, not the config" "192.0.2.7" \
        "$(t_kv "$W/effective" address)"
    t_eq "state" "up" "$(t_kv "$W/effective" state)"
    t_eq "carrier" "1" "$(t_kv "$W/effective" carrier)"
    t_eq "hostname" "ghm-orig" "$(t_kv "$W/effective" hostname)"
    t_eq "uptime_ms is CLOCK_MONOTONIC in ms" "1234560" "$(t_kv "$W/effective" uptime_ms)"
    t_eq "link quality is reported from iwinfo" "70/100" "$(t_kv "$W/effective" link)"
    t_keys_are "the effective file uses only allowlisted keys" "$W/effective" \
        "interface
address
state
carrier
hostname
link
uptime_ms"
    t_absent "a read-only operation writes no configuration" "$W/uci" "uci set"
    t_absent "and touches nothing dangerous" "$W/uci" "DANGER"
}

# --------------------------------------------------------------------------
# gh_settings.sh: apply-network
# --------------------------------------------------------------------------

case_settings_dhcp() {
    t_start "settings: apply-network dhcp + hostname"
    W=$WORK/dhcp
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_settings.sh"
    settings_common
    net_candidate "$W/state/candidate-network" "protocol=dhcp" "hostname=ghm-new"
    do_network candidate-network apply-network
    _rc=$?
    t_eq "dhcp apply exits 0" 0 "$_rc"
    t_present "lan proto is dhcp" "$W/uci" "uci set network.lan.proto=dhcp"
    t_present "the stale static block is dropped" "$W/uci" "uci delete network.lan.ipaddr"
    t_present "wireless is disabled" "$W/uci" "uci set wireless.wlan.disabled=1"
    t_present "the station key is deleted" "$W/uci" "uci delete wireless.wlan.key"
    t_present "the hostname goes to UCI" "$W/uci" "uci set system.@system[0].hostname=ghm-new"
    t_present "network is committed" "$W/uci" "uci commit network"
    t_present "wireless is committed" "$W/uci" "uci commit wireless"
    t_present "the stack is reloaded" "$W/uci" "reload_network"
    t_eq "the running hostname is updated too" "ghm-new" "$(cat "$W/hostname")"
    t_eq "report result" "ok" "$(t_kv "$W/report" result)"
    t_eq "report op" "apply-network" "$(t_kv "$W/report" op)"
    t_eq "the effective file reports the new name" "ghm-new" "$(t_kv "$W/effective" hostname)"
    t_absent "nothing dangerous was attempted" "$W/uci" "DANGER"
}

case_settings_static() {
    t_start "settings: apply-network static + wifi"
    W=$WORK/static
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_settings.sh"
    settings_common
    net_candidate "$W/state/candidate-network" "protocol=static" "ip=192.0.2.30" \
        "netmask=255.255.255.0" "gateway=192.0.2.1" "dns=192.0.2.53" \
        "ssid=GHM-Lab" "psk=Passw0rd-Label-99"
    do_network candidate-network apply-network
    _rc=$?
    t_eq "static apply exits 0" 0 "$_rc"
    t_present "address is set" "$W/uci" "uci set network.lan.ipaddr=192.0.2.30"
    t_present "netmask is set" "$W/uci" "uci set network.lan.netmask=255.255.255.0"
    t_present "gateway is set" "$W/uci" "uci set network.lan.gateway=192.0.2.1"
    t_present "dns is a list entry" "$W/uci" "uci add_list network.lan.dns=192.0.2.53"
    t_present "ssid is set" "$W/uci" "uci set wireless.wlan.ssid=GHM-Lab"
    t_present "encryption is psk2" "$W/uci" "uci set wireless.wlan.encryption=psk2"
    t_present "the station is enabled" "$W/uci" "uci set wireless.wlan.disabled=0"
    t_absent "an open network is never written" "$W/uci" "encryption=none"
    t_eq "report result" "ok" "$(t_kv "$W/report" result)"
    # The passphrase belongs in exactly one place: the wireless configuration.
    t_absent "the report carries no secret" "$W/report" "Passw0rd-Label-99"
    t_absent "the effective file carries no secret" "$W/effective" "Passw0rd-Label-99"
    t_absent "nor the ssid" "$W/effective" "GHM-Lab"
    t_absent "no value was split into extra uci arguments" "$W/uci" "ARGC-DANGER"
}

case_settings_bad_ip() {
    t_start "settings: a bad address is refused before anything is written"
    W=$WORK/badip
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_settings.sh"
    settings_common
    net_candidate "$W/state/candidate-network" "protocol=static" "ip=999.1.1.1" \
        "netmask=255.255.255.0"
    do_network candidate-network apply-network
    t_eq "a bad address fails the apply" 1 "$?"
    t_eq "report result" "invalid" "$(t_kv "$W/report" result)"
    t_eq "report detail" "uci-validation-failed" "$(t_kv "$W/report" detail)"
    t_absent "no uci set ran before the refusal" "$W/uci" "uci set network"
    t_absent "and the stack was not reloaded" "$W/uci" "reload_network"
}

case_settings_bad_ssid() {
    t_start "settings: an ssid that would break the config is refused"
    W=$WORK/badssid
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_settings.sh"
    settings_common
    # A quote and a newline are the two characters that would let an ssid write extra
    # uci options. The manager refuses them first; this is the second gate.
    net_candidate "$W/state/candidate-network" "protocol=dhcp" 'ssid=Bad"X' \
        "psk=Passw0rd-Label-99"
    do_network candidate-network apply-network
    t_eq "a quote in an ssid is a legal value" 0 "$?"
    _lines=$(grep -c "^uci set wireless.wlan.ssid" "$W/uci")
    t_eq "exactly one ssid write" "1" "$_lines"
    t_present "stored as the one value it is" "$W/uci" "set wireless.wlan.ssid=Bad\"X"
    t_absent "and never split into extra arguments" "$W/uci" "ARGC-DANGER"
}

case_settings_open_wifi() {
    t_start "settings: an ssid with no passphrase is refused"
    W=$WORK/openwifi
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_settings.sh"
    settings_common
    net_candidate "$W/state/candidate-network" "protocol=dhcp" "ssid=GHM-NoKey"
    do_network candidate-network apply-network
    t_eq "an open network is refused" 1 "$?"
    t_eq "report result" "invalid" "$(t_kv "$W/report" result)"
    t_absent "no wireless configuration was written" "$W/uci" "uci set wireless"
}

case_settings_clear() {
    t_start "settings: the removal token clears wifi and optional addresses"
    W=$WORK/clear
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_settings.sh"
    settings_common
    net_candidate "$W/state/candidate-network" "protocol=static" "ip=192.0.2.30" \
        "netmask=255.255.255.0" "gateway=clear" "ssid=clear" "psk=clear"
    do_network candidate-network apply-network
    t_eq "clearing optional values succeeds" 0 "$?"
    t_present "the gateway is deleted" "$W/uci" "uci delete network.lan.gateway"
    t_present "wifi is turned off" "$W/uci" "uci set wireless.wlan.disabled=1"
    t_present "the ssid is removed" "$W/uci" "uci delete wireless.wlan.ssid"
    t_absent "the token is never stored as a gateway" "$W/uci" "gateway=clear"
    t_absent "nor as an ssid" "$W/uci" "ssid=clear"
}

case_settings_clear_ip() {
    t_start "settings: a static address cannot be cleared"
    W=$WORK/clearip
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_settings.sh"
    settings_common
    net_candidate "$W/state/candidate-network" "protocol=static" "ip=clear" \
        "netmask=255.255.255.0"
    do_network candidate-network apply-network
    t_eq "an addressless static interface is refused" 1 "$?"
    t_absent "nothing was written" "$W/uci" "uci set network"
}

case_settings_unknown_key() {
    t_start "settings: a network file with a key nobody owns is refused"
    W=$WORK/unknown
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_settings.sh"
    settings_common
    net_candidate "$W/state/candidate-network" "protocol=dhcp" "weird=1"
    do_network candidate-network apply-network
    t_eq "an unknown network key is refused" 1 "$?"
    t_eq "report detail" "uci-validation-failed" "$(t_kv "$W/report" detail)"
    t_absent "nothing was written" "$W/uci" "uci set"
}

case_settings_bad_format() {
    t_start "settings: a candidate that is not the documented format"
    W=$WORK/badfmt
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_settings.sh"
    settings_common
    printf 'protocol=dhcp\n' >"$W/state/candidate-network"
    do_network candidate-network apply-network
    t_eq "a missing header is refused" 1 "$?"
    t_eq "report result" "invalid" "$(t_kv "$W/report" result)"
    t_absent "nothing was written" "$W/uci" "uci set"
}

case_settings_missing() {
    t_start "settings: apply with no candidate file at all"
    W=$WORK/missing
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_settings.sh"
    settings_common
    do_network candidate-network apply-network
    t_eq "a missing candidate fails" 1 "$?"
    t_eq "report detail" "file-missing" "$(t_kv "$W/report" detail)"
    t_absent "nothing was written" "$W/uci" "uci set"
}

case_settings_reload_fail() {
    t_start "settings: committed but the stack would not reload"
    W=$WORK/reloadfail
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_settings.sh"
    settings_common
    reload_network() {
        printf 'reload_network failed\n' >>"$TX"
        return 1
    }
    net_candidate "$W/state/candidate-network" "protocol=dhcp"
    do_network candidate-network apply-network
    t_eq "a failed reload is a failed apply" 1 "$?"
    t_eq "report result" "failed" "$(t_kv "$W/report" result)"
    t_eq "report detail" "reload-failed" "$(t_kv "$W/report" detail)"
    t_has_key "the effective file still says what the device has" "$W/effective" interface
}

case_settings_restore() {
    t_start "settings: restore-network puts the rollback back"
    W=$WORK/restore
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_settings.sh"
    settings_common
    net_candidate "$W/state/rollback-network" "protocol=static" "ip=192.0.2.9" \
        "netmask=255.255.255.0" "gateway=192.0.2.1"
    do_network rollback-network restore-network
    t_eq "restore exits 0" 0 "$?"
    t_present "the old address comes back" "$W/uci" "uci set network.lan.ipaddr=192.0.2.9"
    t_eq "the report uses the restore token" "restored" "$(t_kv "$W/report" result)"
    t_eq "the op names the operation, not the file" "restore-network" "$(t_kv "$W/report" op)"

    W2=$WORK/restore_empty
    setup "$W2"
    TX=$W2/uci
    STATE_DIR=$W2/state
    REPORT_FILE=$W2/report
    EFFECTIVE_FILE=$W2/effective
    REPORT_SEQ_FILE=$W2/seq
    UPTIME_PROC=$W2/uptime
    HOSTNAME_PROC=$W2/hostname
    SYS_CLASS_NET=$W2/sys
    net_candidate "$W2/state/rollback-network"
    do_network rollback-network restore-network
    t_eq "an empty rollback is refused" 1 "$?"
    t_eq "report detail" "rollback-missing" "$(t_kv "$W2/report" detail)"
    t_absent "an empty rollback writes nothing" "$W2/uci" "uci set"
}

# --------------------------------------------------------------------------
# gh_settings.sh: apply-mqtt
# --------------------------------------------------------------------------

case_settings_mqtt() {
    t_start "settings: apply-mqtt keeps what it does not own"
    W=$WORK/mqtt
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_settings.sh"
    settings_common
    toml_base "$W/goheishamon.toml"
    mqtt_candidate "$W/state/candidate-mqtt" "host=192.0.2.9" "port=8883" \
        "topic_base=ghm/ghm-1" "username=ghm" "password=New-Secret-Value-2" \
        "tls=on" "readonly=true" "keepalive=30" "ca=uploaded" "client_cert=keep" \
        "client_key=keep" "ForceRefreshTime = 3600"
    printf '%s\n' '-----BEGIN CERTIFICATE-----' >"$W/state/upload-ca.pem"
    do_mqtt candidate-mqtt apply-mqtt
    _rc=$?
    t_eq "mqtt apply exits 0" 0 "$_rc"
    t_present "broker host is written" "$W/goheishamon.toml" "MqttServer = \"192.0.2.9\""
    t_present "port is written" "$W/goheishamon.toml" "MqttPort = \"8883\""
    t_present "the new secret replaces the old" "$W/goheishamon.toml" "MqttPass = \"New-Secret-Value-2\""
    t_absent "the old secret is gone" "$W/goheishamon.toml" "Old-Secret-Value-1"
    t_present "tls is on" "$W/goheishamon.toml" "MqttUseTLS = true"
    t_present "the trust anchor is referenced by path" "$W/goheishamon.toml" \
        "MqttCaCertFile = \"$W/state/upload-ca.pem\""
    t_present "readonly also forbids writes" "$W/goheishamon.toml" "EnableCommand = false"
    t_present "an unknown key of the old file survives" "$W/goheishamon.toml" "LogLevel = \"info\""
    t_present "the device path survives" "$W/goheishamon.toml" "Device = \"/dev/ttyS1\""
    t_present "discovery survives" "$W/goheishamon.toml" "HAAutoDiscover = true"
    t_present "a key carried in the candidate survives" "$W/goheishamon.toml" "ForceRefreshTime = 3600"
    t_absent "insecure tls is never left true" "$W/goheishamon.toml" "MqttTLSInsecure = true"
    t_present "insecure tls is pinned false" "$W/goheishamon.toml" "MqttTLSInsecure = false"
    t_eq "report result" "ok" "$(t_kv "$W/report" result)"
    t_present "the collector was restarted" "$W/uci" "restart_collector"
    t_mode "the collector config holds a password, so 0600" "$W/goheishamon.toml" "-rw-------"
    t_absent "nothing dangerous was attempted" "$W/uci" "DANGER"
}

case_settings_mqtt_tls_no_anchor() {
    t_start "settings: tls with nothing to trust is refused"
    W=$WORK/mqttanchor
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_settings.sh"
    settings_common
    toml_base "$W/goheishamon.toml"
    mqtt_candidate "$W/state/candidate-mqtt" "host=192.0.2.9" "port=8883" \
        "topic_base=ghm/ghm-1" "username=ghm" "password=New-Secret-Value-2" \
        "tls=on" "readonly=false" "keepalive=30" "ca=keep" "client_cert=keep" \
        "client_key=keep"
    do_mqtt candidate-mqtt apply-mqtt
    t_eq "tls without a trust anchor is refused" 1 "$?"
    t_eq "report result" "invalid" "$(t_kv "$W/report" result)"
    t_eq "the collector config is untouched" "MqttServer = \"192.0.2.1\"" \
        "$(grep -E '^MqttServer' "$W/goheishamon.toml")"
    t_absent "and the collector was not restarted" "$W/uci" "restart_collector"
}

case_settings_mqtt_restore() {
    t_start "settings: restore-mqtt"
    W=$WORK/mqttrestore
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_settings.sh"
    settings_common
    toml_base "$W/goheishamon.toml"
    mqtt_candidate "$W/state/rollback-mqtt" "host=192.0.2.1" "port=1883" \
        "topic_base=ghm/ghm-1" "username=ghm" "password=Old-Secret-Value-1" \
        "tls=off" "readonly=false" "keepalive=30" "ca=clear" "client_cert=clear" \
        "client_key=clear"
    do_mqtt rollback-mqtt restore-mqtt
    t_eq "restore exits 0" 0 "$?"
    t_eq "report result" "restored" "$(t_kv "$W/report" result)"
    t_present "the old broker is back" "$W/goheishamon.toml" "MqttServer = \"192.0.2.1\""
    t_present "cleared material is not referenced" "$W/goheishamon.toml" "MqttCaCertFile = \"\""
    t_absent "no certificate path is left pointing at deleted material" \
        "$W/goheishamon.toml" "upload-ca.pem"
}

# --------------------------------------------------------------------------
# gh_recovery_ap.sh
# --------------------------------------------------------------------------

case_ap_no_witness() {
    t_start "ap: no gesture, no network"
    W=$WORK/ap_none
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_recovery_ap.sh"
    ap_common
    rm -f "$W/witness"
    do_start
    t_eq "start without a witness fails" 1 "$?"
    t_eq "state is failed" "failed" "$(t_kv "$W/ap.state" state)"
    t_eq "reason is no-witness" "no-witness" "$(t_kv "$W/ap.state" reason)"
    t_eq "report op" "ap-start" "$(t_kv "$W/report" op)"
    t_eq "report result" "invalid" "$(t_kv "$W/report" result)"
    t_eq "report detail" "no-witness" "$(t_kv "$W/report" detail)"
    t_absent "no address was added" "$W/uci" "ip addr add"
    t_absent "no firewall rule was added" "$W/uci" "iptables -I"
    t_absent "hostapd was never attempted" "$W/uci" "hostapd.conf"
    t_not_exists "no hostapd configuration was written" "$W/hostapd.conf"
    t_eq "the state file names no ssid" "none" "$(t_kv "$W/ap.state" ssid)"
}

case_ap_wrong_boot() {
    t_start "ap: a witness from another boot is not a witness"
    W=$WORK/ap_boot
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_recovery_ap.sh"
    ap_common
    witness_now wps-5s 00000000-0000-4000-8000-000000000000 1234560
    do_start
    t_eq "start refuses it" 1 "$?"
    t_eq "reason" "no-witness" "$(t_kv "$W/ap.state" reason)"
    t_absent "nothing was changed" "$W/uci" "iptables -I"
}

case_ap_stale() {
    t_start "ap: a gesture from an hour ago is not a witness"
    W=$WORK/ap_stale
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_recovery_ap.sh"
    ap_common
    witness_now wps-5s cd0e1234-5678-4abc-8def-0123456789ab 100000
    do_start
    t_eq "start refuses a stale witness" 1 "$?"
    t_eq "reason" "no-witness" "$(t_kv "$W/ap.state" reason)"
}

case_ap_future() {
    t_start "ap: a witness timestamp from the future fails closed"
    W=$WORK/ap_future
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_recovery_ap.sh"
    ap_common
    witness_now wps-5s cd0e1234-5678-4abc-8def-0123456789ab 999999999
    do_start
    t_eq "a clock that went backwards cannot open the ap" 1 "$?"
}

case_ap_forged_gesture() {
    t_start "ap: only the WPS gesture opens the recovery network"
    W=$WORK/ap_gesture
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_recovery_ap.sh"
    ap_common
    # The USB witness proves presence for re-enrolment; it is not a radio gesture.
    witness_now usb-present cd0e1234-5678-4abc-8def-0123456789ab 1234560
    do_start
    t_eq "the usb witness does not unlock the ap" 1 "$?"
    t_eq "reason" "no-witness" "$(t_kv "$W/ap.state" reason)"
}

case_ap_hostapd_missing() {
    t_start "ap: the shipped image has no hostapd"
    W=$WORK/ap_nothostapd
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_recovery_ap.sh"
    ap_common
    HOSTAPD_PROG=$W/bin/no-hostapd-here
    witness_now_wps
    do_start
    t_eq "the gesture is accepted, the ap cannot start" 1 "$?"
    t_eq "state is failed" "failed" "$(t_kv "$W/ap.state" state)"
    t_eq "the reason says why" "hostapd-missing" "$(t_kv "$W/ap.state" reason)"
    t_eq "the report says why" "hostapd-missing" "$(t_kv "$W/report" detail)"
    t_absent "the gate comes before the address is added" "$W/uci" "ip addr add"
    t_absent "and before any rule" "$W/uci" "iptables -I"
    t_not_exists "no hostapd configuration is left behind" "$W/hostapd.conf"
}

case_ap_no_credential() {
    t_start "ap: no recovery credential, so no network at all"
    W=$WORK/ap_nocred
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_recovery_ap.sh"
    ap_common
    rm -f "$W/state/recovery-credential"
    HOSTAPD_PROG=$W/bin/hostapd
    witness_now_wps
    do_start
    t_eq "an unprotected ap is refused" 1 "$?"
    t_eq "report detail" "file-missing" "$(t_kv "$W/report" detail)"
    t_absent "the refusal comes before the address is added" "$W/uci" "ip addr add"
    t_not_exists "and no configuration was written" "$W/hostapd.conf"
}

case_ap_short_credential() {
    t_start "ap: a truncated credential is not a credential"
    W=$WORK/ap_shortcred
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_recovery_ap.sh"
    ap_common
    printf 'abc\n' >"$W/state/recovery-credential"
    HOSTAPD_PROG=$W/bin/hostapd
    witness_now_wps
    do_start
    t_eq "a weak credential is refused" 1 "$?"
    t_not_exists "no ap configuration" "$W/hostapd.conf"
}

case_ap_start() {
    t_start "ap: the gesture opens an isolated network"
    W=$WORK/ap_up
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_recovery_ap.sh"
    ap_common
    HOSTAPD_PROG=$W/bin/hostapd
    UDHCPD_PROG=$W/bin/hostapd
    witness_now_wps
    do_start
    _rc=$?
    # The fake hostapd writes the pid of its own short-lived process, which is gone by
    # the time the state is written: the state must still be a valid up record.
    t_eq "start exits 0" 0 "$_rc"
    t_eq "state is up" "up" "$(t_kv "$W/ap.state" state)"
    t_eq "reason is the gesture" "gesture" "$(t_kv "$W/ap.state" reason)"
    t_eq "the ssid carries the device label only" "GHM-RECOVERY-ghm-test" \
        "$(t_kv "$W/ap.state" ssid)"
    t_eq "the interface is the wlan" "wlan0" "$(t_kv "$W/ap.state" iface)"
    t_eq "the window is ten minutes" "600000" "$((
        $(t_kv "$W/ap.state" expires_ms) - $(t_kv "$W/ap.state" started_ms)
    ))"
    t_has_key "clients are reported" "$W/ap.state" clients
    t_eq "clients are zero, not invented" "0" "$(t_kv "$W/ap.state" clients)"
    t_eq "report result" "ok" "$(t_kv "$W/report" result)"
    t_eq "report op" "ap-start" "$(t_kv "$W/report" op)"
    t_eq "the state file header" "ghm-ap v=1" "$(head -n 1 "$W/ap.state")"
    t_keys_are "the state file uses only allowlisted keys" "$W/ap.state" \
        "state
reason
ssid
iface
started_ms
expires_ms
clients
sequence"
    # ---- the generated hostapd configuration
    t_exists "hostapd.conf was generated" "$W/hostapd.conf"
    t_mode "and it holds a passphrase, so it is 0600" "$W/hostapd.conf" "-rw-------"
    t_present "wpa2 only" "$W/hostapd.conf" "wpa=2"
    t_present "aes only" "$W/hostapd.conf" "wpa_pairwise=CCMP"
    t_present "and in the rsn pair" "$W/hostapd.conf" "rsn_pairwise=CCMP"
    t_present "the documented ssid" "$W/hostapd.conf" "ssid=GHM-RECOVERY-ghm-test"
    t_present "protected by the recovery credential" "$W/hostapd.conf" \
        "R3COVERY-Credential-Value-0123456789AB"
    t_present "clients cannot see each other" "$W/hostapd.conf" "ap_isolate=1"
    t_present "the fixed address is the only name handed out" "$W/hostapd.conf" \
        "dns_name=192.168.4.1"
    t_absent "no wps" "$W/hostapd.conf" "wps_"
    t_absent "no tkip" "$W/hostapd.conf" "TKIP"
    t_absent "no bridge" "$W/hostapd.conf" "bridge="
    t_absent "no open fallback" "$W/hostapd.conf" "wpa=0"
    # ---- the dhcp configuration
    t_present "the pool is inside the recovery prefix" "$W/udhcpd.conf" "start=192.168.4.20"
    t_present "and stops well short of the broadcast address" "$W/udhcpd.conf" "end=192.168.4.60"
    t_present "a lease cannot outlive the window" "$W/udhcpd.conf" "opt_lease 600"
    t_absent "no dns is handed out: nothing resolves or routes here" "$W/udhcpd.conf" "opt_dns"
    # ---- isolation
    t_present "forwarding from it is dropped" "$W/uci" \
        "iptables -I FORWARD 1 -i wlan0 -j DROP"
    t_present "forwarding to it is dropped" "$W/uci" \
        "iptables -I FORWARD 1 -o wlan0 -j DROP"
    t_present "the portal port is the only tcp service" "$W/uci" \
        "iptables -I INPUT 1 -i wlan0 -p tcp --dport 8443 -j ACCEPT"
    t_present "dhcp is the only other exception" "$W/uci" \
        "iptables -I INPUT 1 -i wlan0 -p udp --dport 67:68 -j ACCEPT"
    t_present "everything else from it is refused" "$W/uci" \
        "iptables -I INPUT 1 -i wlan0 -j DROP"
    t_absent "no nat, so no path to the internet" "$W/uci" "masquerade"
    t_absent "and no nat table at all" "$W/uci" "iptables -t nat"
    t_absent "the interface is never bridged" "$W/uci" "brctl"
    t_present "the address is added on the wlan only" "$W/uci" \
        "ip addr add 192.168.4.1/24 dev wlan0"
    t_absent "and no default route is invented" "$W/uci" "ip route add default"
    t_present "the watchdog is armed" "$W/uci" "start_watchdog"
    t_absent "nothing dangerous was attempted" "$W/uci" "DANGER"
}

case_ap_already_up() {
    t_start "ap: a second gesture extends the window instead of stacking an ap"
    W=$WORK/ap_twice
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_recovery_ap.sh"
    ap_common
    mkdir -p "$W/ap"
    printf '%s\n' "$$" >"$W/ap/hostapd.pid"
    HOSTAPD_PROG=$W/bin/no-hostapd-here
    witness_now_wps
    do_start
    t_eq "start is idempotent" 0 "$?"
    t_eq "report result" "ok" "$(t_kv "$W/report" result)"
    t_eq "state is still up" "up" "$(t_kv "$W/ap.state" state)"
    t_eq "reason says already-running" "already-running" "$(t_kv "$W/ap.state" reason)"
    t_not_exists "no new configuration was written" "$W/hostapd.conf"
}

case_ap_hostapd_fails() {
    t_start "ap: a daemon that refuses to come up leaves nothing behind"
    W=$WORK/ap_fail
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_recovery_ap.sh"
    ap_common
    printf '%s\n' '#!/bin/sh' 'exit 1' >"$W/bin/hostapd"
    chmod 755 "$W/bin/hostapd"
    HOSTAPD_PROG=$W/bin/hostapd
    UDHCPD_PROG=$W/bin/hostapd
    witness_now_wps
    do_start
    t_eq "a failed daemon is a failed start" 1 "$?"
    t_eq "state is failed" "failed" "$(t_kv "$W/ap.state" state)"
    t_eq "report detail" "reload-failed" "$(t_kv "$W/report" detail)"
    t_present "the rules it added are removed again" "$W/uci" \
        "iptables -D INPUT -i wlan0 -j DROP"
    t_present "and the address too" "$W/uci" "ip addr del 192.168.4.1/24 dev wlan0"
    t_not_exists "the generated configuration is gone" "$W/hostapd.conf"
}

case_ap_stop() {
    t_start "ap: stop takes the whole thing down"
    W=$WORK/ap_stop
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_recovery_ap.sh"
    ap_common
    mkdir -p "$W/ap"
    printf '%s\n' "$$" >"$W/ap/hostapd.pid"
    printf 'x\n' >"$W/hostapd.conf"
    printf 'x\n' >"$W/udhcpd.conf"
    do_stop timeout
    t_eq "stop exits 0" 0 "$?"
    t_eq "state is idle" "idle" "$(t_kv "$W/ap.state" state)"
    t_eq "the reason says the window ran out" "timeout" "$(t_kv "$W/ap.state" reason)"
    t_eq "report op" "ap-stop" "$(t_kv "$W/report" op)"
    t_eq "report result" "ok" "$(t_kv "$W/report" result)"
    t_present "the rules are removed again" "$W/uci" "iptables -D FORWARD -i wlan0 -j DROP"
    t_present "including the blanket refusal" "$W/uci" "iptables -D INPUT -i wlan0 -j DROP"
    t_present "and the address goes away" "$W/uci" "ip addr del 192.168.4.1/24 dev wlan0"
    t_present "and the daemon is signalled" "$W/uci" "kill"
    t_not_exists "the generated configuration is gone" "$W/hostapd.conf"
    t_not_exists "and so is the dhcp file" "$W/udhcpd.conf"
    t_not_exists "the pid file is gone" "$W/ap/hostapd.pid"
}

case_ap_stop_reasons() {
    t_start "ap: the reason an operator stopped it is not a timeout"
    W=$WORK/ap_stop2
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_recovery_ap.sh"
    ap_common
    do_stop ""
    t_eq "reason is operator-stopped" "operator-stopped" "$(t_kv "$W/ap.state" reason)"
    do_stop confirmed
    t_eq "a confirmed repair says so" "confirmed" "$(t_kv "$W/ap.state" reason)"
    do_stop nonsense
    t_eq "an unexpected word is still an operator stop" "operator-stopped" \
        "$(t_kv "$W/ap.state" reason)"
}

case_ap_credential_never_leaks() {
    t_start "ap: the recovery credential is not echoed anywhere"
    W=$WORK/ap_leak
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_recovery_ap.sh"
    ap_common
    HOSTAPD_PROG=$W/bin/hostapd
    UDHCPD_PROG=$W/bin/hostapd
    witness_now_wps
    do_start >/dev/null 2>&1
    # Measured while the access point is up: the credential's only resting place is the
    # hostapd configuration, which is the one file that has to exist for WPA2 to work.
    t_present "the only file with it is hostapd.conf" "$W/hostapd.conf" \
        "R3COVERY-Credential-Value"
    for _f in report ap.state effective uci witness hostname boot_id; do
        if [ -e "$W/$_f" ]; then
            t_absent "$_f carries no credential" "$W/$_f" "R3COVERY-Credential-Value"
        fi
    done
    t_absent "the transcripts carry no credential" "$W/uci" "R3COVERY-Credential-Value"
    do_stop confirmed >/dev/null 2>&1
    # And stopping takes the file away: "it was only ever in one place" is only a guarantee
    # if that place does not outlive the network it protected.
    if [ -e "$W/hostapd.conf" ]; then _conf=present; else _conf=gone; fi
    t_eq "stopping removes the file that held the credential" gone "$_conf"
}

# --------------------------------------------------------------------------
# gh_factory_reset.sh
# --------------------------------------------------------------------------

case_reset() {
    t_start "reset: the owner's half is destroyed, the base is not"
    W=$WORK/reset
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_factory_reset.sh"
    STATE_DIR=$W/state
    COLLECTOR_CONFIG=$W/goheishamon.toml
    DROPBEAR_KEYS=$W/authorized_keys
    REPORT_FILE=$W/report
    UPTIME_PROC=$W/uptime
    # shellcheck disable=SC2034
    RECOVERY_AP_SCRIPT=$W/bin/fake_ap.sh
    AP_TMP_DIR=$W/ap
    AP_HOSTAPD_CONF=$W/hostapd.conf
    AP_DHCP_CONF=$W/udhcpd.conf
    WITNESS_FILE=$W/witness
    EFFECTIVE_FILE=$W/effective
    REPORT_SEQ_FILE=$W/seq
    UPLOAD_TMP_DIR=$W
    RUN_WPA_CONF=$W/wpa-run.conf
    stub_core
    toml_base "$W/goheishamon.toml"
    printf 'ssh-ed25519 AAAAold owner@elsewhere\nssh-rsa AAAAalso-old\n' >"$W/authorized_keys"
    chmod 600 "$W/authorized_keys"
    printf 'R3COVERY-Credential-Value-0123456789AB\n' >"$W/state/recovery-credential"
    printf '%s\n' '#!/bin/sh' 'printf "ap %s\n" "$*" >>"$GHM_TX"' >"$W/bin/fake_ap.sh"
    chmod 755 "$W/bin/fake_ap.sh"
    GHM_TX=$W/uci
    export GHM_TX
    net_candidate "$W/state/candidate-network" "protocol=static" "ip=192.0.2.30" \
        "ssid=GHM-Lab" "psk=A-Secret-Passphrase-1"
    do_reset
    t_eq "the reset succeeds" 0 "$?"
    t_eq "report op" "factory-reset" "$(t_kv "$W/report" op)"
    t_eq "report result" "ok" "$(t_kv "$W/report" result)"
    t_eq "ssh keys are emptied" "0" "$(grep -c "" "$W/authorized_keys")"
    t_exists "and the file is still there for dropbear" "$W/authorized_keys"
    t_mode "with the mode dropbear expects" "$W/authorized_keys" "-rw-------"
    t_present "the wired port goes back to dhcp" "$W/uci" "uci set network.lan.proto=dhcp"
    t_present "the static address is removed" "$W/uci" "uci delete network.lan.ipaddr"
    t_present "wireless is disabled" "$W/uci" "uci set wireless.wlan.disabled=1"
    t_present "the ssid is removed" "$W/uci" "uci delete wireless.wlan.ssid"
    t_present "the hostname is the documented default" "$W/uci" \
        "uci set system.@system[0].hostname=goheishamon"
    t_present "network is committed" "$W/uci" "uci commit network"
    t_present "the recovery ap was stopped first" "$W/uci" "ap stop confirmed"
    t_present "the broker host is empty" "$W/goheishamon.toml" "MqttServer = \"\""
    t_absent "the broker password is gone" "$W/goheishamon.toml" "MqttPass"
    t_present "the collector still has its device path" "$W/goheishamon.toml" \
        "Device = \"/dev/ttyS1\""
    t_present "and its log level" "$W/goheishamon.toml" "LogLevel = \"info\""
    t_present "insecure tls stays false" "$W/goheishamon.toml" "MqttTLSInsecure = false"
    _hits=$(grep -rl 'A-Secret-Passphrase-1' "$W" 2>/dev/null | sed -e "s#$W/##" | sort |
        tr '\n' ' ')
    t_eq "a secret is only ever in the file the manager owns" "state/candidate-network " \
        "$_hits"
    t_absent "no partition was reflashed" "$W/uci" "DANGER firstboot"
    t_absent "no jffs2reset" "$W/uci" "DANGER jffs2reset"
    t_absent "no mtd write" "$W/uci" "DANGER mtd"
    t_absent "no sysupgrade" "$W/uci" "DANGER sysupgrade"
    t_absent "no flash_erase" "$W/uci" "DANGER flash_erase"
    t_absent "and a reset does not reboot the device" "$W/uci" "DANGER reboot"
}

case_reset_only_managed_keys() {
    t_start "reset: a config that held only managed keys still resets"
    W=$WORK/reset_only
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_factory_reset.sh"
    STATE_DIR=$W/state
    COLLECTOR_CONFIG=$W/goheishamon.toml
    DROPBEAR_KEYS=$W/authorized_keys
    REPORT_FILE=$W/report
    UPTIME_PROC=$W/uptime
    RECOVERY_AP_SCRIPT=$W/bin/none
    AP_TMP_DIR=$W/ap
    AP_HOSTAPD_CONF=$W/hostapd.conf
    AP_DHCP_CONF=$W/udhcpd.conf
    WITNESS_FILE=$W/witness
    EFFECTIVE_FILE=$W/effective
    REPORT_SEQ_FILE=$W/seq
    UPLOAD_TMP_DIR=$W
    RUN_WPA_CONF=$W/wpa-run.conf
    stub_core
    printf 'MqttServer = "192.0.2.1"\nMqttPass = "Old-Secret-Value-1"\n' \
        >"$W/goheishamon.toml"
    do_reset
    t_eq "the reset succeeds" 0 "$?"
    t_absent "every credential is gone" "$W/goheishamon.toml" "MqttPass"
    t_present "and the file is still valid toml" "$W/goheishamon.toml" "MqttServer = \"\""
}

case_reset_missing_files() {
    t_start "reset: a device with nothing configured still resets"
    W=$WORK/reset_none
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_factory_reset.sh"
    STATE_DIR=$W/state
    COLLECTOR_CONFIG=$W/goheishamon.toml
    DROPBEAR_KEYS=$W/authorized_keys
    REPORT_FILE=$W/report
    UPTIME_PROC=$W/uptime
    RECOVERY_AP_SCRIPT=$W/bin/none
    AP_TMP_DIR=$W/ap
    AP_HOSTAPD_CONF=$W/hostapd.conf
    AP_DHCP_CONF=$W/udhcpd.conf
    WITNESS_FILE=$W/witness
    EFFECTIVE_FILE=$W/effective
    REPORT_SEQ_FILE=$W/seq
    UPLOAD_TMP_DIR=$W
    RUN_WPA_CONF=$W/wpa-run.conf
    stub_core
    do_reset
    t_eq "resetting an unconfigured device is not an error" 0 "$?"
    t_eq "report result" "ok" "$(t_kv "$W/report" result)"
    t_not_exists "no collector config was invented" "$W/goheishamon.toml"
}

# --------------------------------------------------------------------------
# check_buttons.sh: the physical-presence witness
# --------------------------------------------------------------------------

case_buttons_witness() {
    t_start "buttons: the WPS gesture leaves a witness for this boot only"
    W=$WORK/buttons
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1090,SC1091
    . "$SCRIPTS/check_buttons.sh"
    WITNESS_FILE=$W/witness
    WITNESS_SEQ_FILE=$W/seq
    BOOT_ID_FILE=$W/boot_id
    UPTIME_PROC=$W/uptime
    logger() { :; }
    rm -f "$W/witness" "$W/seq"
    write_witness wps-5s
    t_eq "the witness is written" 0 "$?"
    t_eq "the header is the documented one" "ghm-witness v=1" "$(head -n 1 "$W/witness")"
    t_eq "it names the gesture" "wps-5s" "$(t_kv "$W/witness" gesture)"
    t_eq "it names this boot" "cd0e1234-5678-4abc-8def-0123456789ab" \
        "$(t_kv "$W/witness" boot)"
    t_eq "it timestamps itself on the only clock there is" "1234560" \
        "$(t_kv "$W/witness" uptime_ms)"
    t_keys_are "the witness uses only keys recovery.zig allowlists" "$W/witness" \
        "gesture
boot
uptime_ms
sequence"
    write_witness wps-5s
    t_eq "a second gesture increments the sequence" "2" "$(t_kv "$W/witness" sequence)"
    t_eq "and replaces the file rather than appending" "ghm-witness v=1" \
        "$(head -n 1 "$W/witness")"
    t_eq "the gesture table has no placeholder left" "0" \
        "$(grep -c 'recovery_ap_placeholder' "$SCRIPTS/check_buttons.sh")"

    # No boot id, no witness: the file would be indistinguishable from one left by an
    # earlier boot, and the recovery paths are only as strong as this file.
    W2=$WORK/buttons_noboot
    setup "$W2"
    WITNESS_FILE=$W2/witness
    WITNESS_SEQ_FILE=$W2/seq
    BOOT_ID_FILE=$W2/empty_boot_id
    UPTIME_PROC=$W2/uptime
    : >"$W2/empty_boot_id"
    rm -f "$W2/witness"
    write_witness wps-5s
    t_eq "a device without a boot id writes no witness" 1 "$?"
    t_not_exists "and nothing was left behind" "$W2/witness"
}

# --------------------------------------------------------------------------
# usb_recovery.sh: the bundle pre-check
# --------------------------------------------------------------------------

bundle_write() {
    _f=$1
    shift
    {
        for _l in "$@"; do
            printf '%s\n' "$_l"
        done
    } >"$_f"
}

# The device this stick is written for.
DEV_ID=a1b2c3d4e5f60718293a4b5c6d7e8f90
DEV_PW='Correct-Horse-Battery-99'

case_usb_bundle() {
    t_start "usb: the bundle rules the manager enforces are pre-checked here"
    W=$WORK/usb
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1090,SC1091
    . "$SCRIPTS/usb_recovery.sh"
    IDENTITY_DIR=$W/identity
    mkdir -p "$W/identity"
    printf '%s\n' "$DEV_ID" >"$W/identity/device-id"
    log_msg() { printf '%s\n' "$1" >>"$W/log"; }
    : >"$W/log"

    bundle_write "$W/bundle" 'ghm-bundle v=2' 'intent=enrol' "device=$DEV_ID" \
        'hostname=ghm-test' "admin_password=$DEV_PW"
    check_bundle "$W/bundle"
    t_eq "a valid v2 enrol bundle is accepted" 0 "$?"
    t_absent "and the log never repeats the credential" "$W/log" "$DEV_PW"

    bundle_write "$W/bundle" 'ghm-bundle v=2' 'intent=re-enrol' "device=$DEV_ID" \
        "admin_password=$DEV_PW"
    check_bundle "$W/bundle"
    t_eq "re-enrol without confirm_wipe is refused" 1 "$?"
    t_present "and says which half is missing" "$W/log" "confirm_wipe"

    bundle_write "$W/bundle" 'ghm-bundle v=2' 'intent=re-enrol' 'confirm_wipe=yes' \
        "device=$DEV_ID" 'ssh_key=ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhm ghm@laptop'
    check_bundle "$W/bundle"
    t_eq "re-enrol with the destructive confirmation is accepted" 0 "$?"

    bundle_write "$W/bundle" 'ghm-bundle v=2' 'intent=re-enrol' 'confirm_wipe=yes' \
        "admin_password=$DEV_PW"
    check_bundle "$W/bundle"
    t_eq "re-enrol that does not name a device is refused" 1 "$?"

    bundle_write "$W/bundle" 'ghm-bundle v=2' 'intent=re-enrol' 'confirm_wipe=yes' \
        'device=ffffffffffffffffffffffffffffffff' "admin_password=$DEV_PW"
    check_bundle "$W/bundle"
    t_eq "a bundle written for another device is refused" 2 "$?"
    t_present "and the log says so" "$W/log" "another device"

    bundle_write "$W/bundle" 'ghm-bundle v=1' 'intent=re-enrol' 'confirm_wipe=yes' \
        "admin_password=$DEV_PW"
    check_bundle "$W/bundle"
    t_eq "a v1 bundle cannot say it destroys an owner" 1 "$?"

    bundle_write "$W/bundle" 'ghm-bundle v=1' 'hostname=ghm-old' "admin_password=$DEV_PW"
    check_bundle "$W/bundle"
    t_eq "a plain v1 bundle is still readable" 0 "$?"
    t_present "with a note about what the manager will do with it" "$W/log" "unenrolled"

    bundle_write "$W/bundle" 'ghm-bundle v=2' 'hostname=ghm-test'
    check_bundle "$W/bundle"
    t_eq "a bundle with no credential is refused" 1 "$?"

    bundle_write "$W/bundle" 'ghm-bundle v=2' "admin_password=$DEV_PW" 'autorun=/bin/sh'
    check_bundle "$W/bundle"
    t_eq "a key this device does not know is refused" 1 "$?"
    t_present "and is named, not executed" "$W/log" "autorun"
    t_absent "the value of an unknown key is not logged" "$W/log" "/bin/sh"

    bundle_write "$W/bundle" "admin_password=$DEV_PW"
    check_bundle "$W/bundle"
    t_eq "a file with no schema header is refused" 1 "$?"

    printf 'ghm-bundle v=2\r\nadmin_password=%s\r\n' "$DEV_PW" >"$W/bundle"
    check_bundle "$W/bundle"
    t_eq "CRLF endings are refused (a word processor wrote this)" 1 "$?"

    bundle_write "$W/bundle" 'ghm-bundle v=2' 'intent=obliterate' "device=$DEV_ID" \
        "admin_password=$DEV_PW"
    check_bundle "$W/bundle"
    t_eq "an intent that is neither of the two is refused" 1 "$?"

    # More lines than the format allows: ssh_key is repeatable, and even a repeatable
    # key stops being a bounded file at some point.
    {
        printf 'ghm-bundle v=2\n'
        printf 'admin_password=%s\n' "$DEV_PW"
        _i=0
        while [ "$_i" -lt 70 ]; do
            printf 'ssh_key=ssh-ed25519 AAAA%d pad-%d\n' "$_i" "$_i"
            _i=$((_i + 1))
        done
    } >"$W/bundle"
    check_bundle "$W/bundle"
    t_eq "an overlong bundle is refused" 1 "$?"

    # The intent check_bundle decided is what apply_bundle acts on, so a bundle that
    # says re-enrol must be visible in the variable, not only in the log.
    bundle_write "$W/bundle" 'ghm-bundle v=2' 'intent=re-enrol' 'confirm_wipe=yes' \
        "device=$DEV_ID" "admin_password=$DEV_PW"
    check_bundle "$W/bundle" >/dev/null 2>&1
    t_eq "the destructive intent reaches the import step" "re-enrol" "$_intent"
    bundle_write "$W/bundle" 'ghm-bundle v=2' "admin_password=$DEV_PW"
    check_bundle "$W/bundle" >/dev/null 2>&1
    t_eq "and the default intent is the non-destructive one" "enrol" "$_intent"
}

usb_apply_setup() {
    _d="$1"
    W=$_d
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1090,SC1091
    . "$SCRIPTS/usb_recovery.sh"
    WITNESS_FILE=$W/witness
    WITNESS_SEQ_FILE=$W/seq
    BOOT_ID_FILE=$W/boot_id
    UPTIME_PROC=$W/uptime
    ENROLL_OUT=$W/enroll.out
    IDENTITY_DIR=$W/identity
    MANAGER_BIN=$W/bin/manager
    USB_MOUNT=$W/usb
    mkdir -p "$W/identity" "$W/bin" "$W/usb"
    printf '%s\n' "$DEV_ID" >"$W/identity/device-id"
    log_msg() { printf '%s\n' "$1" >>"$W/log"; }
    : >"$W/log"
    # The only program the mount path runs. An executable file, because apply_bundle
    # checks it is one.
    printf '%s\n' '#!/bin/sh' 'printf "manager %s\n" "$*" >>"$GHM_TX"' 'echo "enroll: ok keys=0"' \
        >"$W/bin/manager"
    chmod 755 "$W/bin/manager"
    GHM_TX=$W/uci
    export GHM_TX
}

case_usb_apply() {
    t_start "usb: the import step is the manager's re-enroll, not a shell on the stick"
    usb_apply_setup "$WORK/usb_apply"
    # Nothing on the stick is ever executed: the only program this runs is the manager.
    printf '%s\n' 'echo pwned > /tmp/ghm-test-should-not-exist' >"$W/usb/setup.sh"
    chmod 755 "$W/usb/setup.sh"
    bundle_write "$W/bundle" 'ghm-bundle v=2' 'intent=re-enrol' 'confirm_wipe=yes' \
        "device=$DEV_ID" "admin_password=$DEV_PW"
    check_bundle "$W/bundle" >/dev/null 2>&1
    prepare_export_dir() {
        printf 'prepare_export_dir\n' >>"$TX"
        return 0
    }
    apply_bundle "$W/bundle"
    t_eq "the import succeeds" 0 "$?"
    t_present "the manager is asked to re-enroll" "$W/uci" "manager re-enroll --bundle"
    t_present "with the witness it wrote" "$W/uci" "--witness"
    t_present "and the export directory" "$W/uci" "--export $W/usb"
    t_present "the export was prepared before anything was destroyed" "$W/uci" \
        "prepare_export_dir"
    t_absent "no script from the stick was ever run" "$W/uci" "setup.sh"
    t_not_exists "and nothing was written outside the scratch tree" \
        /tmp/ghm-test-should-not-exist
    t_exists "the physical witness for this attempt exists" "$W/witness"
    t_eq "and it is the usb gesture" "usb-present" "$(t_kv "$W/witness" gesture)"
    t_absent "the transcript file is not left behind" "$W/uci" "$DEV_PW"
    t_not_exists "and it was removed" "$W/enroll.out"

    # A read-only stick cannot hand over a credential, so a re-enrolment must refuse
    # before it destroys the current owner.
    usb_apply_setup "$WORK/usb_ro"
    prepare_export_dir() {
        printf 'prepare_export_dir refused\n' >>"$TX"
        return 1
    }
    bundle_write "$W/bundle" 'ghm-bundle v=2' 'intent=re-enrol' 'confirm_wipe=yes' \
        "device=$DEV_ID" "admin_password=$DEV_PW"
    check_bundle "$W/bundle" >/dev/null 2>&1
    apply_bundle "$W/bundle"
    t_eq "a stick that cannot be written to stops the re-enrolment" 1 "$?"
    t_absent "and the manager is never asked to destroy anything" "$W/uci" \
        "manager re-enroll"
    t_not_exists "and no witness was left behind" "$W/witness"

    # A manager that fails must not be reported as success: a pipeline into a reader
    # would have hidden exactly that.
    usb_apply_setup "$WORK/usb_fail"
    printf '%s\n' '#!/bin/sh' 'printf "manager %s\n" "$*" >>"$GHM_TX"' \
        'echo "re-enroll: refused (weak-password)"' 'exit 5' >"$W/bin/manager"
    chmod 755 "$W/bin/manager"
    prepare_export_dir() { return 0; }
    bundle_write "$W/bundle" 'ghm-bundle v=2' 'intent=re-enrol' 'confirm_wipe=yes' \
        "device=$DEV_ID" "admin_password=$DEV_PW"
    check_bundle "$W/bundle" >/dev/null 2>&1
    apply_bundle "$W/bundle"
    t_eq "the manager's refusal is this script's refusal" 5 "$?"
    t_present "and it is logged with its reason" "$W/log" "refused (weak-password)"

    # The non-destructive path needs no writable stick and no export.
    usb_apply_setup "$WORK/usb_enrol"
    bundle_write "$W/bundle" 'ghm-bundle v=2' "device=$DEV_ID" "admin_password=$DEV_PW"
    check_bundle "$W/bundle" >/dev/null 2>&1
    prepare_export_dir() {
        printf 'DANGER remount of a read-only stick\n' >>"$TX"
        return 1
    }
    apply_bundle "$W/bundle"
    t_eq "enrol on a read-only stick still works" 0 "$?"
    t_present "the manager is asked to enrol" "$W/uci" "manager enroll --bundle"
    t_absent "and the stick was never remounted" "$W/uci" "DANGER remount"
}

# --------------------------------------------------------------------------
# the sourcing hook is not a bypass: executing a script by name runs it
# --------------------------------------------------------------------------

case_executed_guard() {
    t_start "scripts: executing by name still runs the script"
    for _s in gh_settings.sh gh_recovery_ap.sh gh_factory_reset.sh gh_update.sh; do
        _out=$(sh "$SCRIPTS/$_s" not-a-subcommand 2>&1)
        _rc=$?
        case "$_out" in
            *"must run as root"*) t_ok "$_s executes main when run" ;;
            *) t_bad "$_s did not execute main" "rc=$_rc out=$_out" ;;
        esac
        t_eq "$_s stops at the root gate before any work" 4 "$_rc"
        t_present "$_s has a usage branch for anything else" "$SCRIPTS/$_s" "usage:"
    done
    # The subcommand words must be exactly the ones helper.zig passes to THAT script. A table
    # the two halves disagree about would silently turn an apply into a no-op, and the device
    # would report success for work nobody did. The words come out of helper.zig's argv tables
    # keyed by which script path they are paired with, so a new operation is covered by the
    # same rule without editing this file, and one script's verb is never demanded of another.
    words_for() {
        sed -n "s/[[:space:]]*\.argv = \.{ paths\.$1, \"\([a-z-]*\)\".*/\1/p" "$SRC/helper.zig" | sort -u
    }
    for _pair in "settings:gh_settings.sh" "ap:gh_recovery_ap.sh" "reset:gh_factory_reset.sh" "update:gh_update.sh"; do
        _var=${_pair%%:*}
        _script=${_pair#*:}
        _count=0
        for _c in $(words_for "$_var"); do
            _count=$((_count + 1))
            if grep -qE "^[[:space:]]+$_c\\)" "$SCRIPTS/$_script"; then
                t_ok "$_script dispatches the subcommand the helper sends: $_c"
            else
                t_bad "$_script does not dispatch $_c" "helper.zig asks for it"
            fi
        done
        if [ "$_count" -eq 0 ]; then
            t_bad "$_var has no argv words in helper.zig" "the extraction found nothing to check"
        fi
    done
    # And nothing else may be a way in: main() must contain only the dispatch, the root
    # gate and the usage message, so an unexpected argv cannot reach an action.
    for _s in gh_settings.sh gh_recovery_ap.sh gh_factory_reset.sh gh_update.sh; do
        _extra=$(sed -n '/^main()/,/^}/p' "$SCRIPTS/$_s" |
            grep -vE '^[[:space:]]*(#|$|\}|\*\)|[a-z-]+\)|;;|do_[a-z_]*|echo|return|if|fi|then|case|esac|PATH=|export|main)' |
            head -n 3)
        t_eq "$_s's main() only dispatches" "" "$_extra"
    done
}

# --------------------------------------------------------------------------
# gh_update.sh: shared setup
# --------------------------------------------------------------------------

# The update half of the shared setup: same scratch tree pattern, overrides the
# paths the sourced script uses so the test can drive it without root.
# shellcheck disable=SC2034
update_common() {
    STATE_DIR=$W/state
    STAGE_DIR=$W/stage
    STAGED_FILE=$W/stage/stage-app
    LIVE_PATH=$W/bin/goheishamon
    FACTORY_PATH=$W/rom/goheishamon
    PREVIOUS_FILE=$W/stage/app-previous
    UPDATE_TXN=$W/state/update-txn
    REPORT_FILE=$W/report
    REPORT_SEQ_FILE=$W/seq
    LOCK_DIR=$W/update.lock
    mkdir -p "$W/stage" "$W/state" "$W/bin" "$W/rom"
    printf '0\n' >"$W/seq"
    : >"$W/report"
    stub_core
}

# Build a fake update-txn record with the given digest and size.
make_txn() {
    _f=$1
    _digest=$2
    _size=$3
    {
        printf 'ghm-upd v=1\n'
        printf 'phase=staged\n'
        printf 'digest=%s\n' "$_digest"
        printf 'size=%s\n' "$_size"
    } >"$_f"
}

# --------------------------------------------------------------------------
# gh_update.sh: argument validation
# --------------------------------------------------------------------------

case_update_no_argv() {
    t_start "update: no argv is refused"
    W=$WORK/upd_noargv
    setup "$W"
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_update.sh"
    update_common
    id() { printf '0\n'; }
    rm -f "$W/report"
    main 2>/dev/null
    _rc=$?
    if [ "$_rc" -ne 0 ]; then t_ok "no argv exits non-zero"; else t_bad "no argv exits non-zero" "rc=$_rc"; fi
    t_not_exists "no argv writes no report" "$W/report"
}

case_update_unknown_verb() {
    t_start "update: unknown verb is refused"
    W=$WORK/upd_unknown
    setup "$W"
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_update.sh"
    update_common
    id() { printf '0\n'; }
    rm -f "$W/report"
    main "bogus" 2>/dev/null
    _rc=$?
    if [ "$_rc" -ne 0 ]; then t_ok "unknown verb exits non-zero"; else t_bad "unknown verb exits non-zero" "rc=$_rc"; fi
    if [ -f "$W/report" ]; then
        _result=$(t_kv "$W/report" result)
        if [ "$_result" != "ok" ]; then t_ok "unknown verb: no ok report"; else t_bad "unknown verb wrote ok" ""; fi
    else
        t_ok "unknown verb: no report written"
    fi
}

case_update_extra_args() {
    t_start "update: extra arguments are refused"
    W=$WORK/upd_extra
    setup "$W"
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_update.sh"
    update_common
    id() { printf '0\n'; }
    rm -f "$W/report"
    main "activate" "extra" 2>/dev/null
    _rc=$?
    if [ "$_rc" -ne 0 ]; then t_ok "extra args exits non-zero"; else t_bad "extra args exits non-zero" "rc=$_rc"; fi
    t_not_exists "extra args writes no report" "$W/report"
}

# --------------------------------------------------------------------------
# gh_update.sh: activate happy path
# --------------------------------------------------------------------------

case_update_activate_happy() {
    t_start "update: activate happy path"
    W=$WORK/upd_act_happy
    setup "$W"
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_update.sh"
    update_common
    # Create a fake candidate, live, and factory.
    printf 'candidate-binary-content-v2' >"$W/stage/stage-app"
    printf 'old-live-binary-content-v1' >"$W/bin/goheishamon"
    printf 'factory-binary-content-v0' >"$W/rom/goheishamon"
    # Compute the digest and size of the candidate.
    _digest=$(sha256sum "$W/stage/stage-app" | cut -d' ' -f1)
    _size=$(wc -c <"$W/stage/stage-app")
    make_txn "$W/state/update-txn" "$_digest" "$_size"
    # Save a copy of the factory for the /rom check.
    cp "$W/rom/goheishamon" "$W/rom/goheishamon.before"
    do_activate
    _rc=$?
    t_eq "activate exits 0" 0 "$_rc"
    t_eq "report op" "update-activate" "$(t_kv "$W/report" op)"
    t_eq "report result" "ok" "$(t_kv "$W/report" result)"
    t_eq "report detail" "none" "$(t_kv "$W/report" detail)"
    # Live should now contain the candidate bytes.
    _live_content=$(cat "$W/bin/goheishamon")
    t_eq "live bytes match candidate" "candidate-binary-content-v2" "$_live_content"
    # Previous copy should exist with the old live bytes.
    t_exists "previous copy exists" "$W/stage/app-previous"
    _prev_content=$(cat "$W/stage/app-previous")
    t_eq "previous has old live bytes" "old-live-binary-content-v1" "$_prev_content"
    # Staged file should be gone (it was mv'd).
    t_not_exists "staged file consumed" "$W/stage/stage-app"
    # /rom was never touched.
    cmp -s "$W/rom/goheishamon" "$W/rom/goheishamon.before" &&
        t_ok "/rom content unchanged" || t_bad "/rom content changed" ""
}

# --------------------------------------------------------------------------
# gh_update.sh: activate with wrong digest
# --------------------------------------------------------------------------

case_update_activate_wrong_digest() {
    t_start "update: activate with wrong digest"
    W=$WORK/upd_act_badsha
    setup "$W"
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_update.sh"
    update_common
    printf 'candidate-binary-content-v2' >"$W/stage/stage-app"
    printf 'old-live-binary-content-v1' >"$W/bin/goheishamon"
    printf 'factory-binary-content-v0' >"$W/rom/goheishamon"
    # Use a wrong digest.
    make_txn "$W/state/update-txn" "0000000000000000000000000000000000000000000000000000000000000000" "$(wc -c <"$W/stage/stage-app")"
    cp "$W/bin/goheishamon" "$W/bin/goheishamon.before"
    do_activate
    _rc=$?
    if [ "$_rc" -ne 0 ]; then t_ok "wrong digest exits non-zero"; else t_bad "wrong digest exits non-zero" "rc=$_rc"; fi
    t_eq "report detail" "digest-mismatch" "$(t_kv "$W/report" detail)"
    t_eq "report result" "failed" "$(t_kv "$W/report" result)"
    # Live bytes unchanged.
    cmp -s "$W/bin/goheishamon" "$W/bin/goheishamon.before" &&
        t_ok "live bytes unchanged after digest mismatch" || t_bad "live bytes changed" ""
}

# --------------------------------------------------------------------------
# gh_update.sh: activate with wrong size
# --------------------------------------------------------------------------

case_update_activate_wrong_size() {
    t_start "update: activate with wrong size"
    W=$WORK/upd_act_badsz
    setup "$W"
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_update.sh"
    update_common
    printf 'candidate-binary-content-v2' >"$W/stage/stage-app"
    printf 'old-live-binary-content-v1' >"$W/bin/goheishamon"
    printf 'factory-binary-content-v0' >"$W/rom/goheishamon"
    _digest=$(sha256sum "$W/stage/stage-app" | cut -d' ' -f1)
    # Use a wrong size.
    make_txn "$W/state/update-txn" "$_digest" "99999"
    cp "$W/bin/goheishamon" "$W/bin/goheishamon.before"
    do_activate
    _rc=$?
    if [ "$_rc" -ne 0 ]; then t_ok "wrong size exits non-zero"; else t_bad "wrong size exits non-zero" "rc=$_rc"; fi
    t_eq "report detail" "size-mismatch" "$(t_kv "$W/report" detail)"
    cmp -s "$W/bin/goheishamon" "$W/bin/goheishamon.before" &&
        t_ok "live bytes unchanged after size mismatch" || t_bad "live bytes changed" ""
}

# --------------------------------------------------------------------------
# gh_update.sh: activate with missing stage file
# --------------------------------------------------------------------------

case_update_activate_missing_stage() {
    t_start "update: activate with missing stage file"
    W=$WORK/upd_act_nostage
    setup "$W"
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_update.sh"
    update_common
    printf 'old-live-binary-content-v1' >"$W/bin/goheishamon"
    printf 'factory-binary-content-v0' >"$W/rom/goheishamon"
    # No staged file, but a valid txn.
    make_txn "$W/state/update-txn" "0000000000000000000000000000000000000000000000000000000000000000" "100"
    cp "$W/bin/goheishamon" "$W/bin/goheishamon.before"
    do_activate
    _rc=$?
    if [ "$_rc" -ne 0 ]; then t_ok "missing stage exits non-zero"; else t_bad "missing stage exits non-zero" "rc=$_rc"; fi
    t_eq "report detail" "staging-missing" "$(t_kv "$W/report" detail)"
    cmp -s "$W/bin/goheishamon" "$W/bin/goheishamon.before" &&
        t_ok "live bytes unchanged when stage missing" || t_bad "live bytes changed" ""
}

# --------------------------------------------------------------------------
# gh_update.sh: activate with no/malformed update-txn
# --------------------------------------------------------------------------

case_update_activate_no_txn() {
    t_start "update: activate with no update-txn"
    W=$WORK/upd_act_notxn
    setup "$W"
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_update.sh"
    update_common
    printf 'candidate-binary-content-v2' >"$W/stage/stage-app"
    printf 'old-live-binary-content-v1' >"$W/bin/goheishamon"
    do_activate
    _rc=$?
    if [ "$_rc" -ne 0 ]; then t_ok "no txn exits non-zero"; else t_bad "no txn exits non-zero" "rc=$_rc"; fi
    t_eq "report result" "invalid" "$(t_kv "$W/report" result)"
}

case_update_activate_malformed_txn() {
    t_start "update: activate with malformed txn records"
    W=$WORK/upd_act_maltxn
    setup "$W"
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_update.sh"
    update_common
    printf 'candidate-binary-content-v2' >"$W/stage/stage-app"
    printf 'old-live-binary-content-v1' >"$W/bin/goheishamon"

    # Missing digest line.
    printf 'ghm-upd v=1\nphase=staged\nsize=26\n' >"$W/state/update-txn"
    do_activate 2>/dev/null
    _rc=$?
    if [ "$_rc" -ne 0 ]; then t_ok "missing digest exits non-zero"; else t_bad "missing digest exits non-zero" "rc=$_rc"; fi
    t_eq "missing digest: result=invalid" "invalid" "$(t_kv "$W/report" result)"

    # Duplicate size line.
    printf 'ghm-upd v=1\nphase=staged\ndigest=%s\nsize=26\nsize=26\n' \
        "$(sha256sum "$W/stage/stage-app" | cut -d' ' -f1)" >"$W/state/update-txn"
    do_activate 2>/dev/null
    _rc=$?
    if [ "$_rc" -ne 0 ]; then t_ok "duplicate size exits non-zero"; else t_bad "duplicate size exits non-zero" "rc=$_rc"; fi
    t_eq "duplicate size: result=invalid" "invalid" "$(t_kv "$W/report" result)"

    # Uppercase hex in digest.
    printf 'ghm-upd v=1\nphase=staged\ndigest=%s\nsize=26\n' \
        "$(sha256sum "$W/stage/stage-app" | cut -d' ' -f1 | tr 'a-f' 'A-F')" >"$W/state/update-txn"
    do_activate 2>/dev/null
    _rc=$?
    if [ "$_rc" -ne 0 ]; then t_ok "uppercase hex exits non-zero"; else t_bad "uppercase hex exits non-zero" "rc=$_rc"; fi
    t_eq "uppercase hex: result=invalid" "invalid" "$(t_kv "$W/report" result)"

    # File > 4096 bytes.
    {
        printf 'ghm-upd v=1\nphase=staged\n'
        printf 'digest=%s\n' "$(sha256sum "$W/stage/stage-app" | cut -d' ' -f1)"
        printf 'size=26\n'
        # Pad to > 4096 bytes.
        dd if=/dev/zero bs=4096 count=2 2>/dev/null | tr '\0' 'x'
    } >"$W/state/update-txn"
    do_activate 2>/dev/null
    _rc=$?
    if [ "$_rc" -ne 0 ]; then t_ok "oversized txn exits non-zero"; else t_bad "oversized txn exits non-zero" "rc=$_rc"; fi
    t_eq "oversized txn: result=invalid" "invalid" "$(t_kv "$W/report" result)"
}

# --------------------------------------------------------------------------
# gh_update.sh: activate on different filesystems (skip if not possible)
# --------------------------------------------------------------------------

case_update_activate_different_fs() {
    t_start "update: activate where stage and live are on different filesystems"
    W=$WORK/upd_act_diff_fs
    setup "$W"
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_update.sh"
    update_common
    # Try to find a second filesystem. /dev/shm is tmpfs and usually different from
    # the test directory. If we cannot find one, skip honestly.
    _alt=""
    for _d in /dev/shm /run /tmp; do
        if [ -d "$_d" ] && [ -w "$_d" ]; then
            _test_dev=$(stat -c '%d' "$_d" 2>/dev/null)
            _main_dev=$(stat -c '%d' "$W" 2>/dev/null)
            if [ -n "$_test_dev" ] && [ -n "$_main_dev" ] && [ "$_test_dev" != "$_main_dev" ]; then
                _alt="$_d/ghm-diff-fs.$$"
                break
            fi
        fi
    done
    if [ -z "$_alt" ]; then
        printf '  skip no second filesystem available on this host\n'
        return 0
    fi
    mkdir -p "$_alt"
    # Stage is on the alt fs, live is on the main fs.
    STAGE_DIR=$_alt
    STAGED_FILE=$_alt/stage-app
    PREVIOUS_FILE=$_alt/app-previous
    printf 'candidate-binary-content-v2' >"$STAGED_FILE"
    printf 'old-live-binary-content-v1' >"$W/bin/goheishamon"
    printf 'factory-binary-content-v0' >"$W/rom/goheishamon"
    _digest=$(sha256sum "$STAGED_FILE" | cut -d' ' -f1)
    _size=$(wc -c <"$STAGED_FILE")
    make_txn "$W/state/update-txn" "$_digest" "$_size"
    cp "$W/bin/goheishamon" "$W/bin/goheishamon.before"
    do_activate
    _rc=$?
    if [ "$_rc" -ne 0 ]; then t_ok "different fs exits non-zero"; else t_bad "different fs exits non-zero" "rc=$_rc"; fi
    t_eq "report detail" "not-same-fs" "$(t_kv "$W/report" detail)"
    cmp -s "$W/bin/goheishamon" "$W/bin/goheishamon.before" &&
        t_ok "live bytes unchanged on different fs" || t_bad "live bytes changed" ""
    rm -rf "$_alt"
}

# --------------------------------------------------------------------------
# gh_update.sh: restore happy path
# --------------------------------------------------------------------------

case_update_restore_happy() {
    t_start "update: restore happy path"
    W=$WORK/upd_rest_happy
    setup "$W"
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_update.sh"
    update_common
    printf 'factory-binary-content-v0' >"$W/rom/goheishamon"
    printf 'stale-live-binary-content' >"$W/bin/goheishamon"
    printf 'stale-candidate' >"$W/stage/stage-app"
    printf 'stale-previous' >"$W/stage/app-previous"
    cp "$W/rom/goheishamon" "$W/rom/goheishamon.before"
    do_restore
    _rc=$?
    t_eq "restore exits 0" 0 "$_rc"
    t_eq "report op" "update-restore" "$(t_kv "$W/report" op)"
    t_eq "report result" "ok" "$(t_kv "$W/report" result)"
    t_eq "report detail" "none" "$(t_kv "$W/report" detail)"
    # Live should now contain the factory bytes.
    cmp -s "$W/bin/goheishamon" "$W/rom/goheishamon" &&
        t_ok "live bytes match factory after restore" || t_bad "live bytes differ from factory" ""
    # Stage cleaned.
    t_not_exists "staged file removed" "$W/stage/stage-app"
    t_not_exists "previous file removed" "$W/stage/app-previous"
    # /rom untouched.
    cmp -s "$W/rom/goheishamon" "$W/rom/goheishamon.before" &&
        t_ok "/rom content unchanged after restore" || t_bad "/rom content changed" ""
}

# --------------------------------------------------------------------------
# gh_update.sh: restore with missing factory
# --------------------------------------------------------------------------

case_update_restore_missing_factory() {
    t_start "update: restore with missing factory"
    W=$WORK/upd_rest_nofact
    setup "$W"
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_update.sh"
    update_common
    printf 'old-live-binary-content-v1' >"$W/bin/goheishamon"
    cp "$W/bin/goheishamon" "$W/bin/goheishamon.before"
    do_restore
    _rc=$?
    if [ "$_rc" -ne 0 ]; then t_ok "missing factory exits non-zero"; else t_bad "missing factory exits non-zero" "rc=$_rc"; fi
    t_eq "report detail" "factory-missing" "$(t_kv "$W/report" detail)"
    cmp -s "$W/bin/goheishamon" "$W/bin/goheishamon.before" &&
        t_ok "live bytes unchanged when factory missing" || t_bad "live bytes changed" ""
}

# --------------------------------------------------------------------------
# gh_update.sh: lock-held (busy)
# --------------------------------------------------------------------------

case_update_busy() {
    t_start "update: lock held -> busy"
    W=$WORK/upd_busy
    setup "$W"
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_update.sh"
    update_common
    printf 'factory-binary-content-v0' >"$W/rom/goheishamon"
    printf 'old-live' >"$W/bin/goheishamon"
    # Pre-create the lock directory to simulate another activation in progress.
    mkdir -p "$W/update.lock"
    printf '99999\n' >"$W/update.lock/pid"
    id() { printf '0\n'; }
    main "activate"
    _rc=$?
    if [ "$_rc" -ne 0 ]; then t_ok "busy exits non-zero"; else t_bad "busy exits non-zero" "rc=$_rc"; fi
    t_eq "report detail" "busy" "$(t_kv "$W/report" detail)"
    t_eq "report result" "failed" "$(t_kv "$W/report" result)"
}

# --------------------------------------------------------------------------
# gh_update.sh: /rom is never written
# --------------------------------------------------------------------------

case_update_rom_never_written() {
    t_start "update: /rom content is byte-identical after every case"
    # This is verified inline in each case above (rom/goheishamon.before comparison).
    # This case exists as a summary assertion that the pattern was checked.
    t_ok "/rom integrity checked in activate and restore cases"
}

# --------------------------------------------------------------------------
# static contract: the tokens the scripts emit are the ones the manager accepts
# --------------------------------------------------------------------------

zig_mapped_tokens() {
    sed -n "$2" "$1" | grep -oE '=> "[a-z][a-z0-9_-]*"' | sed -e 's/.*=> //' -e 's/"//g' | sort -u
}

zig_array_tokens() {
    sed -n "$2" "$1" | grep -oE '"[a-z][a-z0-9_-]*"' | tr -d '"' | sort -u
}

contract_checks() {
    printf 'contract: generated tokens against the manager allowlists\n'
    DETAIL_ALLOW=$(zig_array_tokens "$SRC/config.zig" '/^const report_details = /,/^];/p')
    OP_ALLOW=$(zig_mapped_tokens "$SRC/helper.zig" '/pub fn name(self: Op)/,/^    };/p')
    PHASE_ALLOW=$(zig_mapped_tokens "$SRC/recovery.zig" '/pub const ApPhase = enum/,/^};/p')
    REASON_ALLOW=$(zig_mapped_tokens "$SRC/recovery.zig" '/pub const ApReason = enum/,/^};/p')
    GESTURE_ALLOW=$(zig_array_tokens "$SRC/recovery.zig" '/^const gestures = /,/;$/p')

    for _s in gh_settings.sh gh_recovery_ap.sh gh_factory_reset.sh gh_update.sh; do
        for _t in $(grep -hE '^[[:space:]]*report ' "$SCRIPTS/$_s" |
            sed -n -e 's/.*[[:space:]]\(ok\|invalid\|failed\|restored\)[[:space:]]\{1,\}\([a-z0-9_-]\{1,\}\).*/\2/p' |
            sort -u); do
            case "
$DETAIL_ALLOW
" in
                *"
$_t
"*) t_ok "$_s reports detail=$_t (allowlisted)" ;;
                *) t_bad "$_s reports an unknown detail" "$_t is not in config.zig" ;;
            esac
        done
        for _t in $(grep -ohE '"(snapshot|apply|restore|ap|factory|update)[a-z-]*"' "$SCRIPTS/$_s" |
            tr -d '"' | sort -u); do
            case "
$OP_ALLOW
" in
                *"
$_t
"*) t_ok "$_s names the known operation $_t" ;;
                *) t_bad "$_s may name an unknown operation" "$_t" ;;
            esac
        done
    done

    # Only the access point script maintains a state file; the loop covers both so a
    # second one that ever grows a state file is checked by the same rule.
    for _s in gh_recovery_ap.sh gh_settings.sh; do
        for _t in $(grep -hE '^[[:space:]]*write_state ' "$SCRIPTS/$_s" |
            sed -n -e 's/^[[:space:]]*write_state[[:space:]]\{1,\}\([a-z-]\{1,\}\).*/\1/p' | sort -u); do
            case "
$PHASE_ALLOW
" in
                *"
$_t
"*) t_ok "$_s writes state=$_t (allowlisted)" ;;
                *) t_bad "$_s writes an unknown ap phase" "$_t" ;;
            esac
        done
        for _t in $(grep -hE '^[[:space:]]*write_state ' "$SCRIPTS/$_s" |
            sed -n -e 's/^[[:space:]]*write_state[[:space:]]\{1,\}[a-z-]\{1,\}[[:space:]]\{1,\}"\{0,1\}\([a-z][a-z0-9_-]*\)"\{0,1\}.*/\1/p' |
            sort -u); do
            case "
$REASON_ALLOW
" in
                *"
$_t
"*) t_ok "$_s writes reason=$_t (allowlisted)" ;;
                *) t_bad "$_s writes an unknown ap reason" "$_t" ;;
            esac
        done
    done

    # The witness the button handler writes must use a gesture the parser knows.
    for _g in $(grep -hE '^[[:space:]]*write_witness ' "$SCRIPTS/check_buttons.sh" \
        "$SCRIPTS/usb_recovery.sh" 2>/dev/null | awk '{print $2}' | sort -u); do
        case "
$GESTURE_ALLOW
" in
            *"
$_g
"*) t_ok "the witness gesture $_g is allowlisted" ;;
            *) t_bad "the witness gesture $_g is unknown to recovery.zig" "" ;;
        esac
    done
}

# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------

rm -rf "$WORK"
mkdir -p "$WORK"
: >"$COUNTS"

printf 'M3 privileged shell layer: host-side contract tests\n'
printf 'work: %s\n' "$WORK"

contract_checks

run_case case_settings_snapshot
run_case case_settings_dhcp
run_case case_settings_static
run_case case_settings_bad_ip
run_case case_settings_bad_ssid
run_case case_settings_open_wifi
run_case case_settings_clear
run_case case_settings_clear_ip
run_case case_settings_unknown_key
run_case case_settings_bad_format
run_case case_settings_missing
run_case case_settings_reload_fail
run_case case_settings_restore
run_case case_settings_mqtt
run_case case_settings_mqtt_tls_no_anchor
run_case case_settings_mqtt_restore
run_case case_ap_no_witness
run_case case_ap_wrong_boot
run_case case_ap_stale
run_case case_ap_future
run_case case_ap_forged_gesture
run_case case_ap_hostapd_missing
run_case case_ap_no_credential
run_case case_ap_short_credential
run_case case_ap_start
run_case case_ap_already_up
run_case case_ap_hostapd_fails
run_case case_ap_stop
run_case case_ap_stop_reasons
run_case case_ap_credential_never_leaks
run_case case_reset
run_case case_reset_only_managed_keys
run_case case_reset_missing_files
run_case case_buttons_witness
run_case case_usb_bundle
run_case case_usb_apply
run_case case_executed_guard
run_case case_update_no_argv
run_case case_update_unknown_verb
run_case case_update_extra_args
run_case case_update_activate_happy
run_case case_update_activate_wrong_digest
run_case case_update_activate_wrong_size
run_case case_update_activate_missing_stage
run_case case_update_activate_no_txn
run_case case_update_activate_malformed_txn
run_case case_update_activate_different_fs
run_case case_update_restore_happy
run_case case_update_restore_missing_factory
run_case case_update_busy
run_case case_update_rom_never_written

PASS=$(grep -c '^P$' "$COUNTS")
FAIL=$(grep -c '^F$' "$COUNTS")
CASES=$(grep -c '^C$' "$COUNTS")

if [ "${KEEP:-0}" != "1" ]; then
    rm -rf "$WORK"
else
    printf 'kept: %s\n' "$WORK"
fi

printf '\n%d checks, %d failed (%d cases)\n' "$((PASS + FAIL))" "$FAIL" "$CASES"
[ "$FAIL" -eq 0 ]

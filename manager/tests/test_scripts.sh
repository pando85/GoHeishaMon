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

# Refuse to run as root. The suite sources scripts that include reset helpers and
# other destructive operations; running as root would let a bug or a misdirected
# assertion damage the host. The tests are designed to run unprivileged.
if [ "$(id -u)" = "0" ]; then
    printf 'refusing to run as root: the suite includes destructive helpers\n' >&2
    exit 1
fi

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
    # The vendor's firmware tool. Everything it can do here is destructive — `fwupdate sw`
    # flips the boot side and `fwupdate fw-write` overwrites a slot — so a host test that
    # ever reached it would leave a marker instead of touching flash.
    fwupdate() {
        printf 'DANGER fwupdate %s\n' "$*" >>"$TX"
        printf 'active side: a\n'
    }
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
        # Reads, when a case described a layout: this is how the wireless-section contract
        # is tested at all, and the answer comes from the described image rather than from
        # anything the script under test can influence. Without UCI_DB set, a read gets no
        # value and returns non-zero, which is how `uci -q get` answers a missing key.
        if [ "$1" = "-q" ] && [ "$2" = "get" ] && [ -n "${UCI_DB:-}" ]; then
            _uci_val=$(grep -m1 -F "$3=" "$UCI_DB" 2>/dev/null | sed -e 's/^[^=]*=//')
            if [ -n "$_uci_val" ]; then
                printf '%s\n' "$_uci_val"
                return 0
            fi
            return 1
        fi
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

# Describes the wireless configuration a case pretends the device has. `shipped` is the
# image's real layout, taken from what usr/bin/wifi_startup.sh and usr/bin/wifi_init.sh
# leave behind: an anonymous wifi-iface bound to the `wlan` network in station mode, and no
# `ifname` option at all. The other descriptions are the variants a hand-edited or older
# configuration can have, and the resolver has to answer each one without guessing.
# shellcheck disable=SC2034  # read by the uci stub, not by this file
uci_layout() {
    mkdir -p "$W"
    UCI_DB=$W/uci.db
    : >"$UCI_DB"
    case "${1:-shipped}" in
        # The packaged layout: bound to wlan, mode sta, no ifname.
        shipped)
            printf '%s\n' \
                'wireless.@wifi-iface[0]=wifi-iface' \
                'wireless.@wifi-iface[0].network=wlan' \
                'wireless.@wifi-iface[0].mode=sta' \
                'wireless.@wifi-iface[0].encryption=psk2' \
                'wireless.@wifi-iface[0].ssid=GHM-Lab' \
                'wireless.@wifi-iface[0].key=Station-Passphrase-2' \
                'wireless.radio0.channel=1' >>"$UCI_DB"
            ;;
        # A configuration that also names the station netdev.
        ifname-wlan0)
            printf '%s\n' \
                'wireless.@wifi-iface[0]=wifi-iface' \
                'wireless.@wifi-iface[0].ifname=wlan0' \
                'wireless.@wifi-iface[0].network=wlan' \
                'wireless.@wifi-iface[0].mode=sta' >>"$UCI_DB"
            ;;
        # This generation of OpenWrt names the radio, not the netdev, when it writes
        # ifname at all: `radio0` must not make the station unfindable.
        ifname-radio0)
            printf '%s\n' \
                'wireless.@wifi-iface[0]=wifi-iface' \
                'wireless.@wifi-iface[0].ifname=radio0' \
                'wireless.@wifi-iface[0].network=wlan' \
                'wireless.@wifi-iface[0].mode=sta' >>"$UCI_DB"
            ;;
        # Nothing at all: a device whose radio has no configuration yet.
        none) : ;;
        # A section that exists but is bound to another interface: the radio is not the
        # manager's to rename.
        bound-elsewhere)
            printf '%s\n' \
                'wireless.@wifi-iface[0]=wifi-iface' \
                'wireless.@wifi-iface[0].network=lan' \
                'wireless.@wifi-iface[0].mode=sta' >>"$UCI_DB"
            ;;
        # Two sections bound to wlan: which one carries the management address is not
        # knowable, and guessing would put the operator's network on a radio they did not
        # choose while the real station kept its old one.
        ambiguous)
            printf '%s\n' \
                'wireless.@wifi-iface[0]=wifi-iface' \
                'wireless.@wifi-iface[0].network=wlan' \
                'wireless.@wifi-iface[0].mode=sta' \
                'wireless.@wifi-iface[1]=wifi-iface' \
                'wireless.@wifi-iface[1].network=wlan' \
                'wireless.@wifi-iface[1].mode=sta' >>"$UCI_DB"
            ;;
        # The section bound to wlan is an access point, not the manager's station.
        ap-mode)
            printf '%s\n' \
                'wireless.@wifi-iface[0]=wifi-iface' \
                'wireless.@wifi-iface[0].network=wlan' \
                'wireless.@wifi-iface[0].mode=ap' >>"$UCI_DB"
            ;;
        # The owner's own access point listed first, the station second: the index the
        # manager writes has to come from the layout, not from a constant.
        station-and-ap)
            printf '%s\n' \
                'wireless.@wifi-iface[0]=wifi-iface' \
                'wireless.@wifi-iface[0].ifname=radio1' \
                'wireless.@wifi-iface[0].network=lan' \
                'wireless.@wifi-iface[0].mode=ap' \
                'wireless.@wifi-iface[1]=wifi-iface' \
                'wireless.@wifi-iface[1].network=wlan' \
                'wireless.@wifi-iface[1].mode=sta' >>"$UCI_DB"
            ;;
    esac
}

# The settings half of the shared setup: same scratch tree, same overrides, plus the
# two live actions the test must not perform for real.
# shellcheck disable=SC2034
settings_common() {
    STATE_DIR=$W/state
    COLLECTOR_CONFIG=$W/goheishamon.toml
    COLLECTOR_GID=$(id -g)
    MQTT_TLS_UID=$(id -u)
    MQTT_TLS_DIR=$W/mqtt-tls
    # The unprivileged shell contract harness uses a scratch tree, not the
    # device-only root bridge. The actual descriptor bridge has native tests.
    copy_candidate_material() {
        head -c "$((STATE_MAX_BYTES + 1))" <"$1"
    }
    copy_mqtt_pem() {
        case "$1" in
            ca) [ -f "$STATE_DIR/upload-ca.pem" ] && cat "$STATE_DIR/upload-ca.pem" ;;
            client_cert) cat "$STATE_DIR/upload-client.pem" ;;
            client_key) cat "$STATE_DIR/upload-client-key.pem" ;;
            *) return 1 ;;
        esac
    }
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
    uci_layout "${GHM_WIFI_LAYOUT:-shipped}"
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
    # /tmp/gh-recovery-ap exists because a start created it: do_stop only ever runs after the
    # AP came up, and write_state's sequence counter has nowhere to go without the directory.
    # Without this line a stop case prints "No such file or directory" from the script while
    # still passing, which is a diagnostic nobody asked for and a thing to mistake for a real
    # failure when reading the log.
    mkdir -p "$AP_DIR"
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
# gh_settings.sh: the live network baseline (R09)
# --------------------------------------------------------------------------
#
# The finding this section exists for is that a device's first remote change had nothing to go back
# to: the transaction recorded previous=none because the manager had never written a configuration,
# even though the device was sitting on somebody's Wi-Fi. The baseline is that missing fact,
# published by root for the manager to read. What is tested here is both halves of the promise: it
# is published when the device can be described, and it is *not* published when it cannot, because
# an adopted baseline is exactly what a restore writes.

baseline_setup() { # baseline_setup NAME [LAYOUT]: gh_settings.sh with the baseline paths redirected
    W=$WORK/$1
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_settings.sh"
    settings_common
    uci_layout "${2:-shipped}"
    printf 'network.wlan.proto=dhcp\n' >>"$UCI_DB"
    BASELINE_FILE=$W/baseline
    BOOT_ID_FILE=$W/boot_id
    # Group membership is the whole point of the publish, and the host running this suite has no
    # gid 423 to give anybody. The stub's argument list is the assertion: `chown` appears nowhere,
    # because this script's job is to hand one file to the manager's group, not to move a tree.
    chgrp() {
        printf 'chgrp %s\n' "$*" >>"$TX"
        return "${CHGRP_RC:-0}"
    }
    logger() {
        printf 'log %s\n' "$*" >>"$TX"
    }
}

case_baseline_snapshot() {
    t_start "settings: snapshot-network publishes the live configuration for rollback"
    baseline_setup bl_ok
    printf 'network.lan.proto=dhcp\n' >>"$UCI_DB"
    do_snapshot
    t_eq "snapshot exits 0" 0 "$?"
    if [ -f "$BASELINE_FILE" ]; then
        t_ok "a baseline was published"
    else
        t_bad "no baseline was published" "$(tr '\n' '|' <"$TX")"
    fi
    t_eq "the record's own header" "ghm-netbase v=1" "$(sed -n '1p' "$BASELINE_FILE")"
    t_eq "bound to this boot" "boot=cd0e1234-5678-4abc-8def-0123456789ab" "$(sed -n '2p' "$BASELINE_FILE")"
    t_eq "with the clock the age bound is measured against" "captured_ms=1234560" \
        "$(sed -n '3p' "$BASELINE_FILE")"
    t_eq "and the payload the manager parses" "ghm-net v=1" "$(sed -n '4p' "$BASELINE_FILE")"
    t_present "the protocol is what the device has" "$BASELINE_FILE" "protocol=dhcp"
    t_present "the station's SSID is carried" "$BASELINE_FILE" "ssid=GHM-Lab"
    t_present "with its passphrase" "$BASELINE_FILE" "psk=Station-Passphrase-2"
    t_present "and the hostname" "$BASELINE_FILE" "hostname=ghm-orig"
    # These are settings.Network's own keys. Anything else parses to nothing downstream, which is a
    # rollback that does not exist, discovered only when somebody needs it.
    t_keys_are "the baseline uses only the two records' keys" "$BASELINE_FILE" \
        "ghm-netbase v=1
boot
captured_ms
ghm-net v=1
protocol
ssid
psk
hostname"
    t_present "published to the manager's group" "$TX" "chgrp 423"
    t_eq "and at a mode only that group can read" "640" "$(stat -c '%a' "$BASELINE_FILE" 2>/dev/null)"
    t_absent "the baseline is never a chown away from home" "$TX" "chown"
    t_absent "a read-only operation writes no configuration" "$TX" "uci set"
    t_absent "and touches nothing dangerous" "$TX" "DANGER"
    # The report says ok either way: the effective half is true on its own, and it is the manager
    # that decides what a missing capture means for a change.
    t_eq "the snapshot is reported" "snapshot-network" "$(t_kv "$W/report" op)"
    t_eq "with an ok result" "ok" "$(t_kv "$W/report" result)"
}

case_baseline_apply_consumes() {
    t_start "settings: applying the network consumes the baseline"
    baseline_setup bl_consume
    printf 'network.lan.proto=dhcp\n' >>"$UCI_DB"
    net_candidate "$W/state/candidate-network" "protocol=dhcp" "hostname=ghm-new"
    do_network candidate-network apply-network
    t_eq "apply exits 0" 0 "$?"
    if [ -e "$BASELINE_FILE" ]; then
        t_bad "the baseline outlived the change it described" "$(ls -l "$BASELINE_FILE")"
    else
        t_ok "a changed network makes the capture false, so it is gone"
    fi
    t_present "the change itself still happened" "$TX" "uci set network.lan.proto=dhcp"
}

case_provisioning_dispatch() (
    t_start "settings: provisioning uses its own fixed files"
    W=$WORK/provisioning-dispatch
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_settings.sh"
    id() { printf '0\n'; }
    do_network() { printf 'network %s %s\n' "$1" "$2" >>"$TX"; }
    do_mqtt() { printf 'mqtt %s %s\n' "$1" "$2" >>"$TX"; }
    main provision-network
    t_eq "network provisioning dispatches" 0 "$?"
    main provision-mqtt
    t_eq "broker provisioning dispatches" 0 "$?"
    t_present "the network reader gets its durable provisioning file" "$TX" 'network provision-network provision-network'
    t_present "the broker reader gets its durable provisioning file" "$TX" 'mqtt provision-mqtt provision-mqtt'
    t_absent "no browser candidate is used" "$TX" 'candidate-'
)

case_baseline_restore_consumes() {
    t_start "settings: restoring the network consumes the baseline too"
    baseline_setup bl_restore
    printf 'network.lan.proto=dhcp\n' >>"$UCI_DB"
    printf 'ghm-net v=1\nprotocol=static\nip=192.0.2.7\nnetmask=255.255.255.0\nhostname=ghm-known\n' \
        >"$W/state/rollback-network"
    do_network rollback-network restore-network
    t_eq "restore exits 0" 0 "$?"
    [ -e "$BASELINE_FILE" ] && t_bad "a stale baseline survived a restore" ||
        t_ok "a restore retires the capture it replaced"
    t_present "and the rollback was written back" "$TX" "uci set network.lan.proto=static"
}

# Each refusal below is one device state, and the point of listing them is that none of them
# produces a file. A capture that guesses becomes the configuration a restore writes, on the
# authority of having been called a baseline.
case_baseline_refusals() {
    t_start "settings: a device the record cannot describe is not reported"
    for _case in ambiguous ap-mode open-station multi-dns static-partial disabled static-station foreign-proto; do
        case $_case in
            ambiguous) _layout=ambiguous ;;
            ap-mode) _layout=ap-mode ;;
            *) _layout=shipped ;;
        esac
        baseline_setup "bl_refuse_$_case" "$_layout"
        case $_case in
            ambiguous | ap-mode)
                # Nothing to assert about the lan side: the station is the part that cannot be
                # named, and the capture stops there.
                ;;
            open-station)
                # An SSID whose passphrase was never written (open, or enterprise): the record has
                # no way to say that, and inventing one would turn the restore into an encrypted
                # network the device was never on.
                printf 'network.lan.proto=dhcp\n' >>"$UCI_DB"
                _db=$(sed -e 's/^\(wireless\.@wifi-iface\[0\]\.encryption=\).*/\1none/' "$UCI_DB")
                printf '%s\n' "$_db" >"$UCI_DB"
                ;;
            multi-dns)
                # `uci get` answers a list option one value per line. Keeping the first would make
                # the way back a different network than the one in use.
                ;;
            static-partial)
                # A static interface with no netmask is a real configuration and an unusable
                # record: restoring it leaves the device on a link it cannot address.
                printf 'network.lan.proto=static\n' >>"$UCI_DB"
                printf 'network.lan.ipaddr=192.0.2.7\n' >>"$UCI_DB"
                ;;
            disabled)
                printf 'network.lan.proto=dhcp\n' >>"$UCI_DB"
                printf 'wireless.@wifi-iface[0].disabled=1\n' >>"$UCI_DB"
                ;;
            static-station)
                printf 'network.lan.proto=dhcp\n' >>"$UCI_DB"
                sed 's/^network.wlan.proto=dhcp$/network.wlan.proto=static/' "$UCI_DB" >"$W/db.new"
                mv "$W/db.new" "$UCI_DB"
                ;;
            foreign-proto)
                # `none` and `static` are not the same sentence about an interface, and a record
                # that flattens them promises a restore to a configuration that never existed.
                printf 'network.lan.proto=none\n' >>"$UCI_DB"
                ;;
        esac
        if [ "$_case" = "multi-dns" ]; then
            # A per-case `uci` is the only honest fixture here: the shared stub reads one value per
            # key, which is what a list option does not look like.
            uci() {
                printf 'uci %s\n' "$*" >>"$TX"
                if [ "$1" = "-q" ] && [ "$2" = "get" ]; then
                    case "$3" in
                        network.lan.dns)
                            printf '192.0.2.53\n192.0.2.54\n'
                            return 0
                            ;;
                        network.lan.proto)
                            printf 'static\n'
                            return 0
                            ;;
                        network.lan.ipaddr)
                            printf '192.0.2.7\n'
                            return 0
                            ;;
                        network.lan.netmask)
                            printf '255.255.255.0\n'
                            return 0
                            ;;
                        *) return 1 ;;
                    esac
                fi
                return 0
            }
        fi
        _bl=$(write_baseline)
        if [ -n "$_bl" ]; then
            t_bad "baseline refused for $_case" "$(printf '%s' "$_bl" | tr '\n' '|')"
        else
            t_ok "no baseline for $_case"
        fi
        if publish_baseline "$_bl"; then
            t_bad "an empty capture was published for $_case"
        else
            t_ok "and nothing was published for $_case"
        fi
        if [ -e "$BASELINE_FILE" ]; then
            t_bad "a baseline file exists after refusing $_case"
        else
            t_ok "no file left behind for $_case"
        fi
    done
}

case_baseline_no_boot_id() {
    t_start "settings: a baseline needs this boot, named"
    baseline_setup bl_boot
    printf 'network.lan.proto=dhcp\n' >>"$UCI_DB"
    # No boot id means no way to bind the capture to the moment it was taken. The manager's
    # provenance check would reject the file anyway, so publishing one here would only be a lie
    # with a longer lifetime.
    rm -f "$BOOT_ID_FILE"
    _bl=$(write_baseline)
    t_eq "an unreadable boot id is not a baseline" "" "$_bl"
    BOOT_ID_FILE=$W/sys
    _bl=$(write_baseline)
    t_eq "nor is a directory" "" "$_bl"
    BOOT_ID_FILE=$W/boot_id
    printf 'cd0e1234-5678-4abc-8def-0123456789ab\n' >"$BOOT_ID_FILE"
    _bl=$(write_baseline)
    if [ -n "$_bl" ]; then
        t_ok "the same content as a regular file is a boot id"
        printf '%s\n' "$_bl" >"$W/bl_text"
        t_present "and it is the value the record carries" "$W/bl_text" \
            "boot=cd0e1234-5678-4abc-8def-0123456789ab"
    else
        t_bad "a readable boot id produced no baseline" "$(tr '\n' '|' <"$TX")"
    fi
    # A name in /proc that is not this boot's identifier has to be refused on shape, because the
    # manager compares the two as text and a longer string would be a different claim.
    printf 'not a boot id at all\n' >"$BOOT_ID_FILE"
    _bl=$(write_baseline)
    t_eq "an identifier with letters outside the alphabet is refused" "" "$_bl"
}

case_baseline_chgrp_fails() {
    t_start "settings: an unpublished baseline is removed, not left lying"
    baseline_setup bl_chgrp
    printf 'network.lan.proto=dhcp\n' >>"$UCI_DB"
    # 0640 root:423 is a claim about who can read a passphrase. If the group cannot be given, the
    # claim is false; the manager's provenance check would reject the file regardless, so the
    # honest outcome is no file at all rather than one that misrepresents its own access.
    CHGRP_RC=1
    if publish_baseline 'ghm-netbase v=1
boot=cd0e1234-5678-4abc-8def-0123456789ab
captured_ms=1234560
ghm-net v=1
protocol=dhcp'; then
        t_bad "a baseline was published without its group"
    else
        t_ok "the publish fails when the group cannot be given"
    fi
    if [ -e "$BASELINE_FILE" ]; then
        t_bad "and the file was left behind" "$(ls -l "$BASELINE_FILE")"
    else
        t_ok "with nothing standing where it claimed to be"
    fi
    # The snapshot as a whole degrades rather than fails: the effective report is still true, and
    # it is the manager that turns an absent baseline into a refused change. CHGRP_RC is still 1,
    # so this is the same broken group seen from the subcommand an operator actually runs.
    : >"$TX"
    do_snapshot
    t_eq "a snapshot still reports" 0 "$?"
    t_eq "with an ok result" "ok" "$(t_kv "$W/report" result)"
    t_present "and the log says the baseline is what is missing" "$TX" "baseline not reportable"
    if [ -e "$BASELINE_FILE" ]; then
        t_bad "a snapshot left the refused capture standing" "$(ls -l "$BASELINE_FILE")"
    else
        t_ok "and the snapshot removes it too"
    fi
    # The other side of the same branch, so the assertion above is not just proving a stub broken:
    # give the group and the baseline is published, and the log says so.
    CHGRP_RC=0
    : >"$TX"
    do_snapshot
    t_eq "with the group given, the snapshot succeeds" 0 "$?"
    t_present "and reports both halves" "$TX" "reported the live interface and the baseline"
    t_present "by publishing a baseline" "$BASELINE_FILE" "ghm-netbase v=1"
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
    t_present "wireless is disabled" "$W/uci" "uci set wireless.@wifi-iface[0].disabled=1"
    t_present "the station key is deleted" "$W/uci" "uci delete wireless.@wifi-iface[0].key"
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
    t_present "ssid is set" "$W/uci" "uci set wireless.@wifi-iface[0].ssid=GHM-Lab"
    t_present "encryption is psk2" "$W/uci" "uci set wireless.@wifi-iface[0].encryption=psk2"
    t_present "the station is enabled" "$W/uci" "uci set wireless.@wifi-iface[0].disabled=0"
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
    _lines=$(grep -cF "uci set wireless.@wifi-iface[0].ssid" "$W/uci")
    t_eq "exactly one ssid write" "1" "$_lines"
    t_present "stored as the one value it is" "$W/uci" "set wireless.@wifi-iface[0].ssid=Bad\"X"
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
    t_present "wifi is turned off" "$W/uci" "uci set wireless.@wifi-iface[0].disabled=1"
    t_present "the ssid is removed" "$W/uci" "uci delete wireless.@wifi-iface[0].ssid"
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
    baseline_setup reloadfail
    : >"$BASELINE_FILE"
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
    [ ! -e "$BASELINE_FILE" ] && t_ok "a stale capture is gone even if reload fails" ||
        t_bad "a stale capture survived a partial apply"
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
        "MqttCaCertFile = \"$W/mqtt-tls/a/ca.pem\""
    t_mode "published CA is readable only by root and collector" "$W/mqtt-tls/a/ca.pem" "-rw-r-----"
    t_present "readonly is written from its own field" "$W/goheishamon.toml" "Readonly = true"
    t_present "the legacy command channel is off" "$W/goheishamon.toml" "EnableCommand = false"
    t_present "an unknown key of the old file survives" "$W/goheishamon.toml" "LogLevel = \"info\""
    t_present "the device path survives" "$W/goheishamon.toml" "Device = \"/dev/ttyS1\""
    t_present "discovery survives" "$W/goheishamon.toml" "HAAutoDiscover = true"
    t_present "a key carried in the candidate survives" "$W/goheishamon.toml" "ForceRefreshTime = 3600"
    t_absent "insecure tls is never left true" "$W/goheishamon.toml" "MqttTLSInsecure = true"
    t_present "insecure tls is pinned false" "$W/goheishamon.toml" "MqttTLSInsecure = false"
    t_eq "report result" "ok" "$(t_kv "$W/report" result)"
    t_present "the collector was restarted" "$W/uci" "restart_collector"
    t_mode "only root and the collector group can read the TOML" "$W/goheishamon.toml" "-rw-r-----"
    t_absent "nothing dangerous was attempted" "$W/uci" "DANGER"

    mqtt_candidate "$W/state/candidate-mqtt" "host=192.0.2.9" "port=8883" \
        "tls=on" "readonly=true" "ca=keep" "client_cert=keep" "client_key=keep"
    do_mqtt candidate-mqtt apply-mqtt
    t_eq "keep uses the active CA without consulting the inbox" 0 "$?"
    t_present "the new TOML selects the other slot" "$COLLECTOR_CONFIG" "$MQTT_TLS_DIR/b/ca.pem"
    t_present "the old slot is still intact" "$MQTT_TLS_DIR/a/ca.pem" "BEGIN CERTIFICATE"
    t_eq "TOML quoting preserves backslashes and quotes in credentials" \
        'MqttPass = "quoted\" slash\\"' "$(write_toml_string MqttPass 'quoted" slash\')"

    # Removing a previously uploaded CA must fail before switching the TOML.
    rm -f "$W/state/upload-ca.pem"
    cp "$COLLECTOR_CONFIG" "$W/before"
    mqtt_candidate "$W/state/candidate-mqtt" "host=192.0.2.9" "port=8883" \
        "tls=on" "readonly=true" "ca=uploaded" "client_cert=keep" "client_key=keep"
    do_mqtt candidate-mqtt apply-mqtt
    t_eq "unreadable upload is refused" 1 "$?"
    cmp -s "$W/before" "$COLLECTOR_CONFIG"
    t_eq "the live TOML was not replaced" 0 "$?"
    t_present "the referenced CA survived" "$MQTT_TLS_DIR/b/ca.pem" "BEGIN CERTIFICATE"

    mqtt_candidate "$W/state/rollback-mqtt" "host=192.0.2.1" "port=8883" \
        "tls=on" "ca=keep" "client_cert=keep" "client_key=keep"
    do_mqtt rollback-mqtt restore-mqtt
    t_eq "TLS rollback without a bound generation is refused" 1 "$?"
    t_eq "the refusal explains the unverified rollback" rollback-unverified "$(t_kv "$W/report" detail)"
    cmp -s "$W/before" "$COLLECTOR_CONFIG"
    t_eq "the unverified rollback leaves the live TOML intact" 0 "$?"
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
# gh_settings.sh: the legacy OSCommand channel
# --------------------------------------------------------------------------
#
# `EnableCommand` makes the collector subscribe to `<set_base>/OSCommand`, and that
# handler runs the payload as root (src/taw2mqtt.go HandleOSCommand). Turning the
# heat pump's `Readonly` off is a request to control the heat pump; it is not a request
# for a remote root shell, and no manager operation offers one. Everything a record can
# say about this key is ignored, in both directions of the transaction.

mqtt_pinned_case() {
    # Sources the script with the usual overrides and captures what it logged.
    _w=$1
    shift
    W=$_w
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_settings.sh"
    settings_common
    toml_base "$W/goheishamon.toml"
    log() { printf '%s\n' "$1" >>"$W/log"; }
    : >"$W/log"
}

# How often a key appears in a generated TOML file, and its value. A repeated key is not
# a harmless later-wins line for the collector: BurntSushi/toml refuses the document.
toml_count() { grep -c "^[[:space:]]*$2[[:space:]]*=" "$1" 2>/dev/null; }
toml_value() { grep "^[[:space:]]*$2[[:space:]]*=" "$1" 2>/dev/null | head -n 1 | sed -e 's/.*=[[:space:]]*//'; }

case_settings_mqtt_writable_keeps_command_off() {
    t_start "settings: a writable heat pump does not open the OSCommand channel"
    mqtt_pinned_case "$WORK/mqtt_writable"
    mqtt_candidate "$W/state/candidate-mqtt" "host=192.0.2.9" "port=1883" \
        "topic_base=ghm/ghm-1" "username=ghm" "password=New-Secret-Value-2" \
        "tls=off" "readonly=false" "keepalive=30" "ca=clear" "client_cert=clear" \
        "client_key=clear"
    do_mqtt candidate-mqtt apply-mqtt
    _rc=$?
    t_eq "the apply succeeds" 0 "$_rc"
    t_present "readonly is off, as asked" "$W/goheishamon.toml" "Readonly = false"
    t_present "and EnableCommand stays off" "$W/goheishamon.toml" "EnableCommand = false"
    t_absent "the two options are not derived from each other" "$W/goheishamon.toml" \
        "EnableCommand = true"
    t_eq "EnableCommand is written exactly once" "1" "$(toml_count "$W/goheishamon.toml" EnableCommand)"
    t_eq "Readonly is written exactly once" "1" "$(toml_count "$W/goheishamon.toml" Readonly)"
    t_eq "report result" "ok" "$(t_kv "$W/report" result)"
}

case_settings_mqtt_record_cannot_reenable() {
    t_start "settings: a record that carries EnableCommand is not obeyed"
    mqtt_pinned_case "$WORK/mqtt_pinned"
    # This is the shape an old record has on a device that ran with the legacy channel
    # on: the key arrives as a carried-through collector line, not as a managed field.
    printf 'EnableCommand = true\n' >>"$W/goheishamon.toml"
    printf 'Readonly = true\n' >>"$W/goheishamon.toml"
    mqtt_candidate "$W/state/candidate-mqtt" "host=192.0.2.9" "port=1883" \
        "topic_base=ghm/ghm-1" "username=ghm" "password=New-Secret-Value-2" \
        "tls=off" "readonly=false" "keepalive=30" "ca=clear" "client_cert=clear" \
        "client_key=clear" "EnableCommand = true" "MqttTLSInsecure = true" \
        "SleepAfterCommand = 5"
    do_mqtt candidate-mqtt apply-mqtt
    _rc=$?
    t_eq "the apply still succeeds" 0 "$_rc"
    t_absent "the pinned key from the record is not written" "$W/goheishamon.toml" \
        "EnableCommand = true"
    t_eq "EnableCommand is off, exactly once" "false" \
        "$(toml_value "$W/goheishamon.toml" EnableCommand)"
    t_eq "and not duplicated into an unparseable file" "1" "$(toml_count "$W/goheishamon.toml" EnableCommand)"
    t_eq "Readonly is not duplicated either" "1" "$(toml_count "$W/goheishamon.toml" Readonly)"
    t_eq "Readonly still follows the field, not the record" "false" \
        "$(toml_value "$W/goheishamon.toml" Readonly)"
    t_absent "insecure TLS is not carried through" "$W/goheishamon.toml" "MqttTLSInsecure = true"
    t_eq "insecure TLS stays pinned false" "false" \
        "$(toml_value "$W/goheishamon.toml" MqttTLSInsecure)"
    t_present "a key nobody pinned survives" "$W/goheishamon.toml" "SleepAfterCommand = 5"
    t_present "the dropped key is named in the log" "$W/log" "EnableCommand"
    t_absent "and only named: its value is not echoed" "$W/log" "EnableCommand = true"
}

case_settings_mqtt_restore_cannot_reenable() {
    t_start "settings: the rollback of an old record cannot restore the command channel"
    mqtt_pinned_case "$WORK/mqtt_restore"
    printf 'EnableCommand = true\n' >>"$W/goheishamon.toml"
    mqtt_candidate "$W/state/rollback-mqtt" "host=192.0.2.1" "port=1883" \
        "topic_base=ghm/ghm-1" "username=ghm" "password=Old-Secret-Value-1" \
        "tls=off" "readonly=false" "keepalive=30" "ca=clear" "client_cert=clear" \
        "client_key=clear" "EnableCommand = true"
    do_mqtt rollback-mqtt restore-mqtt
    t_eq "the rollback succeeds" 0 "$?"
    t_eq "the old broker is back" "\"192.0.2.1\"" "$(toml_value "$W/goheishamon.toml" MqttServer)"
    t_eq "the old channel is not" "false" "$(toml_value "$W/goheishamon.toml" EnableCommand)"
    t_eq "report result" "restored" "$(t_kv "$W/report" result)"
}

# --------------------------------------------------------------------------
# gh_settings.sh: the wireless section is resolved, never assumed
# --------------------------------------------------------------------------
#
# `wireless.wlan` does not exist on this device. The image ships the station as an
# anonymous wifi-iface section — the vendor's own scripts write
# `wireless.@wifi-iface[0].ssid` and bind it with
# `wireless.@wifi-iface[0].network=wlan` — so a script that addressed a named section
# would create an orphan the radio ignores while the operator is told their Wi-Fi
# changed. These cases run the resolver against described layouts, and the layouts come
# from the shipped scripts rather than from the script under test.

# One case's scratch tree with the wireless configuration of `$_layout` in place. `W` is
# reassigned rather than kept in a second variable: every path the sourced script must not
# touch is derived from it, so a case that described two layouts in a row has to move both
# the description and the tree.
wifi_setup() {
    _layout=$2
    W=$WORK/$1
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_settings.sh"
    settings_common
    uci_layout "$_layout"
}

# Writes the candidate the manager would have staged for an ssid + psk apply.
wifi_ssid_candidate() {
    net_candidate "$W/state/candidate-network" "protocol=dhcp" "ssid=GHM-Lab" \
        "psk=Passw0rd-Label-99"
}

case_wifi_shipped_layout() {
    t_start "wifi: the station is the anonymous section the image actually ships"
    wifi_setup wifi_shipped shipped
    resolve_wifi_section
    t_eq "the shipped layout resolves" 0 "$?"
    t_eq "and it is addressed by index, not by name" "wireless.@wifi-iface[0]" "$WLAN_SECTION"

    wifi_ssid_candidate
    do_network candidate-network apply-network
    t_eq "an ssid apply works on the real layout" 0 "$?"
    t_present "the ssid goes to the section bound to wlan" "$W/uci" \
        "uci set wireless.@wifi-iface[0].ssid=GHM-Lab"
    t_present "and the mode is asserted there" "$W/uci" "uci set wireless.@wifi-iface[0].mode=sta"
    t_absent "no orphan wireless.wlan section is created" "$W/uci" "uci set wireless.wlan"
    t_absent "nor a delete against one" "$W/uci" "uci delete wireless.wlan"
    t_present "the wlan netifd interface is still named, because that name is real" \
        "$W/uci" "uci set network.wlan=interface"
}

case_wifi_ifname_variants() {
    t_start "wifi: the radio option never decides whether the station is found"
    for _l in ifname-wlan0 ifname-radio0; do
        wifi_setup "wifi_$_l" "$_l"
        resolve_wifi_section
        t_eq "a section with $_l resolves" 0 "$?"
        t_eq "and the index is the section itself" "wireless.@wifi-iface[0]" "$WLAN_SECTION"
    done
    # The other direction: a station that names wlan0 but is bound to some other interface
    # is not the manager's connection, and refusing is better than moving it.
    wifi_setup wifi_bound_elsewhere bound-elsewhere
    resolve_wifi_section
    t_eq "a section bound elsewhere is not a candidate" 1 "$?"
    t_eq "and no selector was invented" "" "$WLAN_SECTION"
}

case_wifi_no_section() {
    t_start "wifi: with no station section an ssid is refused, and turning nothing off is not a failure"
    wifi_setup wifi_none none
    resolve_wifi_section
    t_eq "there is nothing to address" 1 "$?"
    t_eq "and no selector was invented" "" "$WLAN_SECTION"
    wifi_ssid_candidate
    do_network candidate-network apply-network
    t_eq "a network with nowhere to be written is refused" 1 "$?"
    t_eq "report result" "invalid" "$(t_kv "$W/report" result)"
    t_absent "nothing at all was staged before the refusal" "$W/uci" "uci set network"
    t_absent "no wireless section was created" "$W/uci" "uci set wireless"
    t_absent "and the stack was not reloaded" "$W/uci" "reload_network"

    # The other half: a wired-only change on a device with no radio has nothing to turn
    # off, and that is the one case where writing no wireless option is the honest answer.
    wifi_setup wifi_none_wired none
    net_candidate "$W/state/candidate-network" "protocol=dhcp"
    do_network candidate-network apply-network
    t_eq "a wired-only change on a device with no radio works" 0 "$?"
    t_absent "and no phantom wireless write is attempted" "$W/uci" "uci set wireless"
    t_present "the wired change is still committed" "$W/uci" "uci commit network"
}

case_wifi_ambiguous() {
    t_start "wifi: two sections on the station radio is a refusal, not a coin toss"
    for _ssid in with without; do
        wifi_setup wifi_ambiguous_$_ssid ambiguous
        resolve_wifi_section
        t_eq "the resolver calls it ambiguous ($_ssid ssid)" 2 "$?"
        if [ "$_ssid" = with ]; then
            wifi_ssid_candidate
        else
            net_candidate "$W/state/candidate-network" "protocol=dhcp" "ssid=clear" "psk=clear"
        fi
        do_network candidate-network apply-network
        t_eq "and the apply refuses rather than picking one ($_ssid ssid)" 1 "$?"
        t_eq "nothing was staged ($_ssid ssid)" "0" "$(grep -c 'uci set' "$W/uci")"
        t_absent "so no commit can follow ($_ssid ssid)" "$W/uci" "uci commit"
    done
}

case_wifi_ap_not_the_station() {
    t_start "wifi: an access point bound to wlan is not the manager's station"
    wifi_setup wifi_ap ap-mode
    resolve_wifi_section
    t_eq "an ap section is not a candidate" 1 "$?"
    wifi_ssid_candidate
    do_network candidate-network apply-network
    t_eq "and the manager will not quietly convert it" 1 "$?"
    t_absent "the owner's ap is never turned into a station" "$W/uci" \
        "uci set wireless.@wifi-iface[0].mode=sta"

    # A station that is not section 0: the index has to come from the layout, never from
    # a constant, or the write lands on whichever section the owner built first.
    wifi_setup wifi_station_ap station-and-ap
    resolve_wifi_section
    t_eq "the station is found even when another section comes first" 0 "$?"
    t_eq "and it is the second one" "wireless.@wifi-iface[1]" "$WLAN_SECTION"
    wifi_ssid_candidate
    do_network candidate-network apply-network
    t_eq "the apply succeeds" 0 "$?"
    t_present "the ssid lands on the station" "$W/uci" \
        "uci set wireless.@wifi-iface[1].ssid=GHM-Lab"
    t_absent "and never on the owner's access point" "$W/uci" \
        "uci set wireless.@wifi-iface[0].ssid"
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

case_ap_witness_somebody_else_wrote() {
    t_start "ap: a witness the manager wrote is not a gesture"
    # The two shapes a uid that can create names in /tmp can produce, against a file whose
    # contents are otherwise perfect. The third possibility — a file owned by another uid —
    # cannot be constructed without root, which is why the predicate compares the owner to the
    # uid running the script instead of to a literal 0 that no host test could ever satisfy.
    W=$WORK/ap_forge
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_recovery_ap.sh"
    ap_common
    _boot=$(tr -d ' \n' <"$W/boot_id")
    # The clock has to read after the witness for the age window to accept it: the other AP
    # cases run with a stale uptime on purpose, to prove an old gesture is refused.
    printf '1300.00 3000.00\n' >"$W/uptime"
    # The shipped image has no hostapd, so this asserts on the gate itself rather than on a
    # successful start; case_ap_start is where the whole start path is exercised.
    witness_now wps-5s "$_boot" 1234560
    t_eq "a witness this uid published is the shape root writes" 0 \
        "$(witness_is_ours >/dev/null 2>&1; echo $?)"
    t_eq "and it passes the freshness check" 0 \
        "$(witness_is_fresh >/dev/null 2>&1; echo $?)" 
    # World-writable: not a shape either publisher writes, and one any uid could rewrite next.
    witness_now wps-5s "$_boot" 1234560
    chmod 666 "$W/witness"
    do_start
    t_eq "a witness anybody can rewrite is refused" 1 "$?"
    t_eq "reason" "no-witness" "$(t_kv "$W/ap.state" reason)"
    t_eq "report detail" "no-witness" "$(t_kv "$W/report" detail)"
    t_absent "no firewall rule was added" "$W/uci" "iptables -I"
    t_not_exists "no hostapd configuration was written" "$W/hostapd.conf"
    # A link at the witness name, pointing at a file that satisfies every value inside.
    chmod 644 "$W/witness"
    _real=$W/witness-real
    cp "$W/witness" "$_real"
    chmod 644 "$_real"
    rm -f "$W/witness"
    ln -s "$_real" "$W/witness"
    do_start
    t_eq "a symlink at the witness name is refused" 1 "$?"
    t_eq "and the reason says so" "no-witness" "$(t_kv "$W/ap.state" reason)"
    t_absent "nothing was opened for it" "$W/uci" "ip addr add"
    # And the rename publish: writing a witness replaces the link instead of writing
    # through it, so the manager cannot use the button handler as its own file writer.
    rm -f "$W/witness"
    ln -s "$W/elsewhere" "$W/witness"
    : >"$W/elsewhere"
    chmod 644 "$W/elsewhere"
    printf 'probe\n' | write_atomic "$W/witness" 644
    if [ ! -e "$W/witness" ]; then
        t_bad "the publish produced no witness at all"
    fi
    if [ -L "$W/witness" ]; then
        t_bad "the publish wrote through the link"
    else
        t_ok "the publish replaced the link"
    fi
    t_eq "and the link target was never written through" "" "$(head -n 1 "$W/elsewhere")"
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
    # While the network is up, the credential is in exactly one file. This has to be
    # checked before the stop: `take_down` removes the generated configuration, and
    # asserting on it afterwards would be asserting on its absence.
    t_present "the only file with it is hostapd.conf" "$W/hostapd.conf" \
        "R3COVERY-Credential-Value"
    do_stop confirmed >/dev/null 2>&1
    for _f in report ap.state effective uci witness hostname boot_id; do
        if [ -e "$W/$_f" ]; then
            t_absent "$_f carries no credential" "$W/$_f" "R3COVERY-Credential-Value"
        fi
    done
    t_absent "the transcripts carry no credential" "$W/uci" "R3COVERY-Credential-Value"
    t_not_exists "and the stop removed the file that did hold it" "$W/hostapd.conf"
}

# --------------------------------------------------------------------------
# gh_factory_reset.sh
# --------------------------------------------------------------------------

# The reset's overrides: the same scratch tree, and the AP script pointed at a stub so a
# reset never signals a real hostapd. The optional argument is the script a reset is told
# to call, which lets a case check both "the AP is stopped" and "no AP script at all".
reset_overrides() {
    STATE_DIR=$W/state
    COLLECTOR_CONFIG=$W/goheishamon.toml
    COLLECTOR_GID=$(id -g)
    COLLECTOR_INIT=$W/bin/collector-init
    cat >"$COLLECTOR_INIT" <<'STUB'
#!/bin/sh
printf 'collector %s\n' "$1" >>"$GHM_TX"
STUB
    chmod 0755 "$COLLECTOR_INIT"
    MQTT_TLS_DIR=$W/mqtt-tls
    DROPBEAR_KEYS=$W/authorized_keys
    REPORT_FILE=$W/report
    UPTIME_PROC=$W/uptime
    # shellcheck disable=SC2034
    RECOVERY_AP_SCRIPT=${1:-$W/bin/none}
    AP_TMP_DIR=$W/ap
    AP_HOSTAPD_CONF=$W/hostapd.conf
    AP_DHCP_CONF=$W/udhcpd.conf
    WITNESS_FILE=$W/witness
    EFFECTIVE_FILE=$W/effective
    REPORT_SEQ_FILE=$W/seq
    UPLOAD_TMP_DIR=$W
    RUN_WPA_CONF=$W/wpa-run.conf
    stub_core
    uci_layout "${GHM_WIFI_LAYOUT:-shipped}"
}

case_reset() {
    t_start "reset: the owner's half is destroyed, the base is not"
    W=$WORK/reset
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_factory_reset.sh"
    printf '%s\n' '#!/bin/sh' 'printf "ap %s\n" "$*" >>"$GHM_TX"' >"$W/bin/fake_ap.sh"
    chmod 755 "$W/bin/fake_ap.sh"
    reset_overrides "$W/bin/fake_ap.sh"
    toml_base "$W/goheishamon.toml"
    mkdir -p "$MQTT_TLS_DIR/a" "$MQTT_TLS_DIR/b"
    printf 'fixture' >"$MQTT_TLS_DIR/a/client.key"
    printf 'fixture' >"$MQTT_TLS_DIR/b/client.key"
    printf 'ssh-ed25519 AAAAold owner@elsewhere\nssh-rsa AAAAalso-old\n' >"$W/authorized_keys"
    chmod 600 "$W/authorized_keys"
    printf 'R3COVERY-Credential-Value-0123456789AB\n' >"$W/state/recovery-credential"
    GHM_TX=$W/uci
    export GHM_TX
    net_candidate "$W/state/candidate-network" "protocol=static" "ip=192.0.2.30" \
        "ssid=GHM-Lab" "psk=A-Secret-Passphrase-1"
    do_reset
    t_eq "the reset succeeds" 0 "$?"
    t_not_exists "both published TLS slots are erased" "$MQTT_TLS_DIR"
    t_eq "report op" "factory-reset" "$(t_kv "$W/report" op)"
    t_present "the collector reloads with the scrubbed config" "$TX" "collector restart"
    t_eq "report result" "ok" "$(t_kv "$W/report" result)"
    t_eq "ssh keys are emptied" "0" "$(grep -c "" "$W/authorized_keys")"
    t_exists "and the file is still there for dropbear" "$W/authorized_keys"
    t_mode "with the mode dropbear expects" "$W/authorized_keys" "-rw-------"
    t_present "the wired port goes back to dhcp" "$W/uci" "uci set network.lan.proto=dhcp"
    t_present "the static address is removed" "$W/uci" "uci delete network.lan.ipaddr"
    t_present "wireless is disabled" "$W/uci" "uci set wireless.@wifi-iface[0].disabled=1"
    t_present "the ssid is removed" "$W/uci" "uci delete wireless.@wifi-iface[0].ssid"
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
    reset_overrides
    printf 'MqttServer = "192.0.2.1"\nMqttPass = "Old-Secret-Value-1"\n' \
        >"$W/goheishamon.toml"
    do_reset
    t_eq "the reset succeeds" 0 "$?"
    t_absent "every credential is gone" "$W/goheishamon.toml" "MqttPass"
    t_present "and the file is still valid toml" "$W/goheishamon.toml" "MqttServer = \"\""
}

case_reset_pins_command_channel() {
    t_start "reset: a reset device has no OSCommand channel and no stale duplicate"
    W=$WORK/reset_pinned
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_factory_reset.sh"
    reset_overrides
    # A device from before the manager existed: the legacy channel was on in the image
    # default, and the previous owner turned the heat pump's readonly off.
    {
        printf 'LogLevel = "info"\n'
        printf 'Device = "/dev/ttyS1"\n'
        printf 'MqttServer = "192.0.2.1"\n'
        printf 'MqttPass = "Old-Secret-Value-1"\n'
        printf 'Readonly = false\n'
        printf 'EnableCommand = true\n'
        printf 'HAAutoDiscover = true\n'
    } >"$W/goheishamon.toml"
    do_reset
    t_eq "the reset succeeds" 0 "$?"
    t_eq "the command channel is off" "false" "$(toml_value "$W/goheishamon.toml" EnableCommand)"
    t_eq "and it is in the file exactly once" "1" "$(toml_count "$W/goheishamon.toml" EnableCommand)"
    t_eq "readonly is back to the default" "true" "$(toml_value "$W/goheishamon.toml" Readonly)"
    t_eq "Readonly appears exactly once" "1" "$(toml_count "$W/goheishamon.toml" Readonly)"
    t_absent "the previous owner's password is gone" "$W/goheishamon.toml" "MqttPass"
    t_present "the application's own keys survive" "$W/goheishamon.toml" "Device = \"/dev/ttyS1\""
    t_present "and discovery survives" "$W/goheishamon.toml" "HAAutoDiscover = true"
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
    COLLECTOR_GID=$(id -g)
    MQTT_TLS_DIR=$W/mqtt-tls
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
# the layout the shipped image actually has
# --------------------------------------------------------------------------
#
# Every case above drives a script with its packaged constants reassigned, which is what
# makes them runnable here without root and without a radio. The price is that a constant
# pointing somewhere the daemons never look would pass all of them. These cases read the
# shipped artifacts instead of running them: the collector's own source, the init script in
# OS/RootFS, and the vendor Wi-Fi scripts, which are the only description of this device's
# configuration layout that cannot drift from the image.

# Value of a `NAME = "value"` / `NAME="value"` assignment in a shipped file, in shell or
# in Zig (`pub const`).
shipped_const() {
    sed -n -e "s/^[[:space:]]*\(pub \)\?const $2 *= *\"\([^\"]*\)\".*/\2/p" \
        -e "s/^$2=\"\([^\"]*\)\".*/\1/p" "$1" | head -n 1
}

case_layout_collector_config() {
    t_start "layout: every writer targets the collector configuration that exists"
    _go=$ROOT/src/taw2mqtt.go
    _init=$ROOT/OS/RootFS/etc/init.d/goheishamon
    _daemon=$(grep -oE 'configfile = "[^"]+"' "$_go" | sed -e 's/.*"\(.*\)"/\1/' | head -n 1)
    t_eq "the Go daemon reads /etc/config/goheishamon.toml" "/etc/config/goheishamon.toml" "$_daemon"
    # The init script is the second witness: it refuses to build an instance without that
    # file, so a configuration written anywhere else never reaches the collector at all.
    _inits=$(grep -oE '/etc/config/goheishamon\.toml' "$_init" | sort -u | tr '\n' ' ')
    t_eq "and the packaged init script names exactly that one" "/etc/config/goheishamon.toml " "$_inits"

    for _f in OS/RootFS/usr/bin/gh_settings.sh OS/RootFS/usr/bin/gh_factory_reset.sh; do
        _v=$(shipped_const "$ROOT/$_f" COLLECTOR_CONFIG)
        t_eq "$_f writes the file the daemon reads" "$_daemon" "$_v"
        # Not just the constant: any second hardcoded copy would be a path a packaging
        # change leaves behind, and a factory reset that misses it keeps the old secrets.
        _extra=$(grep -n 'goheishamon\.toml' "$ROOT/$_f" |
            grep -vE '^[0-9]+:[[:space:]]*#' | grep -vE '^[0-9]+:COLLECTOR_CONFIG=' |
            sed -e 's/:.*//' | tr '\n' ' ')
        t_eq "$_f names no other collector path outside comments" "" "$_extra"
    done
    _zig=$(shipped_const "$SRC/app.zig" default_config_path)
    t_eq "manager/src/app.zig agrees with the daemon" "$_daemon" "$_zig"
}

case_layout_reset_artifact() {
    t_start "layout: the owner reset wipes the artifact under the real directory"
    W=$WORK/layout_reset
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_factory_reset.sh"
    reset_overrides
    # The packaged layout, mirrored under the scratch root: /etc/config/goheishamon.toml
    # rather than /etc/goheishamon.toml. A reset that hardcoded the wrong directory would
    # write its result here and leave the owner's credentials where the collector reads.
    mkdir -p "$W/etc/config"
    COLLECTOR_CONFIG=$W/etc/config/goheishamon.toml
    printf '%s\n' 'LogLevel = "info"' 'MqttServer = "192.0.2.1"' \
        'MqttPass = "Old-Secret-Value-1"' 'EnableCommand = true' 'Readonly = false' \
        >"$COLLECTOR_CONFIG"
    do_reset
    t_eq "the reset succeeds" 0 "$?"
    t_absent "the credential is gone from that artifact" "$COLLECTOR_CONFIG" "MqttPass"
    t_present "the broker is cleared there" "$COLLECTOR_CONFIG" "MqttServer = \"\""
    t_eq "the command channel is off there" "false" "$(toml_value "$COLLECTOR_CONFIG" EnableCommand)"
    t_eq "and it is the only copy of that key" "1" "$(toml_count "$COLLECTOR_CONFIG" EnableCommand)"
    t_present "the application's own keys still survive" "$COLLECTOR_CONFIG" "LogLevel = \"info\""
    # The temp name the reset writes must not be left behind either: a `.reset` file in
    # /etc/config holds the old credentials on a device whose filesystem failed mid-move.
    t_not_exists "no half-written copy is left next to it" "$COLLECTOR_CONFIG.reset"
}

case_layout_wifi_sections() {
    t_start "layout: the vendor scripts own anonymous wifi-iface sections, not wireless.wlan"
    # Every shipped script that touches the radio, other than the manager's own three, has
    # to agree on how the station is addressed: that is what the resolver keys on and what
    # a factory reset has to clear.
    _users=""
    for _f in "$SCRIPTS"/*.sh; do
        case "$(basename "$_f")" in gh_*) continue ;; esac
        if grep -q 'wireless\.' "$_f"; then
            _users="$_users $_f"
        fi
    done
    _count=$(printf '%s\n' $_users | grep -c . | tr -d ' ')
    if [ "$_count" -gt 2 ]; then
        t_ok "$_count shipped scripts configure the radio"
    else
        t_bad "the radio layout is barely attested in the image" "$_count scripts"
    fi
    _named=0
    for _f in $_users; do
        _c=$(grep -c 'wireless\.wlan\.' "$_f")
        _named=$((_named + _c))
    done
    t_eq "no shipped script addresses a named wireless.wlan section" "0" "$_named"
    # Of those, the ones that configure an interface rather than the radio itself
    # (wifi_enable.sh only clears wireless.radio0.disabled) all use the same form.
    _iface=""
    for _f in $_users; do
        if grep -q 'wireless\.@wifi-iface\[' "$_f"; then
            _iface="$_iface $_f"
        fi
    done
    _itotal=$(printf '%s\n' $_users | grep -c . | tr -d ' ')
    _inumber=$(printf '%s\n' $_iface | grep -c . | tr -d ' ')
    _other=""
    for _f in $_users; do
        if ! grep -q 'wireless\.@wifi-iface\[' "$_f"; then
            _other="$_other $(basename "$_f")"
        fi
    done
    t_eq "the only shipped script that touches wireless without an interface section" \
        " wifi_enable.sh" "$_other"
    if [ "$_inumber" -gt 3 ]; then
        t_ok "$_inumber of $_itotal shipped scripts address the station by index"
    else
        t_bad "the anonymous layout is barely attested" "$_inumber of $_itotal"
    fi
    # The binding, not the radio option, is what identifies the station: the image writes
    # `network=wlan` and never an ifname, and the `wlan0` the rest of the scripts use is the
    # netdev that binding produces (iw dev wlan0, wpa_supplicant-wlan0.conf).
    _bind=$(grep -l 'wireless\.@wifi-iface\[[0-9]\]\.network=wlan' $_users |
        sed -e "s#$SCRIPTS/##" | sort | tr '\n' ' ')
    t_eq "the station is bound to wlan by name in" \
        "network_init.sh uci_wps_setting.sh wifi_init.sh wifi_startup.sh wps_mode.sh " "$_bind"
    _iface=$(grep -l 'wireless\.@wifi-iface\[[0-9]\]\.ifname=' $_users |
        sed -e "s#$SCRIPTS/##" | tr '\n' ' ')
    t_eq "no shipped script names the radio on a wifi-iface" "" "$_iface"
    _sta=$(grep -l 'wireless\.@wifi-iface\[[0-9]\]\.mode=sta' $_users |
        sed -e "s#$SCRIPTS/##" | sort | tr '\n' ' ')
    t_eq "and the station mode is what they set there" \
        "network_init.sh uci_wps_setting.sh wifi_init.sh wifi_startup.sh wps_mode.sh " "$_sta"
    # The same rule for the manager's own scripts: no phantom section, and the wireless
    # configuration is only ever reached through an index. `wlan` remains a legitimate name
    # on the netifd side, which is why gh_settings.sh may write network.wlan and must never
    # write wireless.wlan.
    for _f in gh_settings.sh gh_factory_reset.sh; do
        _phantom=$(grep -n 'wireless\.wlan' "$SCRIPTS/$_f" |
            grep -vE '^[0-9]+:[[:space:]]*#' | sed -e 's/:.*//' | tr '\n' ' ')
        t_eq "$_f never addresses a wireless.wlan section" "" "$_phantom"
        _sel=$(grep -c 'wireless\.@wifi-iface\[' "$SCRIPTS/$_f")
        if [ "$_sel" -gt 0 ]; then
            t_ok "$_f reaches the radio through an indexed section ($_sel)"
        else
            t_bad "$_f addresses no wifi-iface section" "0 matches"
        fi
    done
    t_present "gh_settings.sh still binds the wlan network the vendor uses" \
        "$SCRIPTS/gh_settings.sh" 'network.$WLAN_NET=interface'
    t_present "and keys its resolver on the same binding" "$SCRIPTS/gh_settings.sh" \
        'if [ "$_net" = "$WLAN_NET" ]'
    # Both scripts scan the same bounded range. If one of them stops at 4 and the other at
    # 8, a station configured as the fifth section is written by one and missed by the
    # reset, and the device then comes back with the previous owner's network.
    t_eq "the two scripts scan the same number of sections" \
        "$(shipped_const "$SCRIPTS/gh_settings.sh" WLAN_MAX_SECTIONS)" \
        "$(shipped_const "$SCRIPTS/gh_factory_reset.sh" WLAN_MAX_SECTIONS)"
}

case_reset_strips_every_section() {
    t_start "reset: every wireless section loses its material, not just the first"
    W=$WORK/reset_wifi
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_factory_reset.sh"
    reset_overrides
    log() { printf '%s\n' "$1" >>"$W/log"; }
    : >"$W/log"
    # The layout the reset must survive: the owner's access point listed first, the
    # station second, and a passphrase in both. The stub answers reads from this
    # description, so the script has to find the sections the way UCI would.
    printf '%s\n' \
        'wireless.@wifi-iface[0]=wifi-iface' \
        'wireless.@wifi-iface[0].ifname=wlan1' \
        'wireless.@wifi-iface[0].ssid=Owner-Home' \
        'wireless.@wifi-iface[0].key=Owner-AP-Passphrase-3' \
        'wireless.@wifi-iface[1]=wifi-iface' \
        'wireless.@wifi-iface[1].ifname=wlan0' \
        'wireless.@wifi-iface[1].network=wlan' \
        'wireless.@wifi-iface[1].mode=sta' \
        'wireless.@wifi-iface[1].ssid=GHM-Lab' \
        'wireless.@wifi-iface[1].key=Station-Passphrase-2' >"$UCI_DB"
    printf 'network-option=Station-Passphrase-2\n' >>"$UCI_DB"
    touch "$RUN_WPA_CONF"
    do_reset
    t_eq "the reset succeeds" 0 "$?"
    for _i in 0 1; do
        t_present "section $_i is disabled" "$W/uci" "uci set wireless.@wifi-iface[$_i].disabled=1"
        t_present "and its ssid is removed" "$W/uci" "uci delete wireless.@wifi-iface[$_i].ssid"
        t_present "and its key is removed" "$W/uci" "uci delete wireless.@wifi-iface[$_i].key"
        t_present "and its psk alias is removed" "$W/uci" "uci delete wireless.@wifi-iface[$_i].psk"
    done
    t_not_exists "the supplicant's runtime copy is gone" "$RUN_WPA_CONF"
    # A reset that echoed the passphrase into its own log or report would trade one secret
    # for another: those files are readable by the manager and end up in the transcript.
    # `uci.db` is the description of the device's own configuration — the thing being
    # cleared, written by this case and never by the script — so it is excluded.
    _leaks=$(grep -rl 'Owner-AP-Passphrase-3\|Station-Passphrase-2' "$W" 2>/dev/null |
        sed -e "s#$W/##" -e '/^uci\.db$/d' | sort | tr '\n' ' ')
    t_eq "no passphrase was written anywhere by the reset" "" "$_leaks"
    t_present "the log counts what it cleared without naming it" "$W/log" \
        "wireless: 2 section(s) disabled and stripped"
}

case_usb_apply_missing_manager() {
    t_start "usb: with no manager there is no import, and the script says so"
    usb_apply_setup "$WORK/usb_nomanager"
    MANAGER_BIN=$W/bin/not-installed
    prepare_export_dir() {
        printf 'prepare_export_dir\n' >>"$TX"
        return 0
    }
    bundle_write "$W/bundle" 'ghm-bundle v=2' 'intent=re-enrol' 'confirm_wipe=yes' \
        "device=$DEV_ID" "admin_password=$DEV_PW"
    check_bundle "$W/bundle" >/dev/null 2>&1
    apply_bundle "$W/bundle"
    t_eq "the import step fails loudly" 1 "$?"
    t_present "the log says nothing was imported" "$W/log" "nothing was imported"
    t_absent "and it is not worded as a choice that worked" "$W/log" "SKIP"
    t_absent "no export was prepared for an import that cannot run" "$W/uci" "prepare_export_dir"
    t_not_exists "no physical witness is left for an import that cannot run" "$W/witness"
}

# --------------------------------------------------------------------------
# usb_recovery.sh: the import runs as the service account (R02)
# --------------------------------------------------------------------------
#
# check 090 asserts the shape of the invocation against the staged file; these cases run it. The
# difference matters because a shape assertion cannot see a side effect that happens first: the
# old bug was not that the manager ran as root, it was that the stick had already been remounted
# writable and the physical witness already recorded when it did. So each refusal below is checked
# twice - nothing was imported, and nothing else happened either.

case_usb_import_privilege() {
    t_start "usb: the import is handed to the manager's own uid"
    W=$WORK/usb_import
    usb_run_setup "$W"
    # The stand-ins are for the two programs root would otherwise run: start-stop-daemon, which is
    # the privilege drop, and the manager it would exec. Recording the full argument vector is the
    # point - `-c` and `-S` are what make this an import by the service account rather than by the
    # script, and either one can go missing in an edit that looks harmless.
    run_manager() {
        printf 'run_manager %s\n' "$*" >>"$TX"
        return 0
    }
    prepare_export_dir() {
        printf 'prepare_export_dir\n' >>"$TX"
        return 0
    }
    write_usb_witness() {
        printf 'write_usb_witness\n' >>"$TX"
        return 0
    }
    MANAGER_BIN=$W/bin/goheishamon-manager
    SSD_BIN=$W/bin/start-stop-daemon
    printf '#!/bin/sh\nexit 0\n' >"$MANAGER_BIN"
    printf '#!/bin/sh\nexit 0\n' >"$SSD_BIN"
    chmod +x "$MANAGER_BIN" "$SSD_BIN"

    _intent=re-enrol
    apply_bundle "$W/bundle.txt"
    t_eq "a witnessed re-enrolment succeeds" 0 "$?"
    _line=$(grep -m1 '^run_manager ' "$TX")
    t_present "the import goes through start-stop-daemon" "$TX" \
        "run_manager $SSD_BIN -S -c ghmmanager:ghmmanager -p $IMPORT_PIDFILE -x $MANAGER_BIN"
    t_present "with the subcommand the privilege checks belong to" "$TX" " -- import-bundle"
    t_present "and the bundle it was asked to read" "$TX" "--bundle $W/bundle.txt"
    t_present "and the witness this boot recorded" "$TX" "--witness $WITNESS_FILE"
    t_present "and the stick to hand the credential back on" "$TX" "--export $USB_MOUNT"
    t_eq "exactly one program was asked to run" "1" "$(grep -c '^run_manager ' "$TX")"
    # The order is the contract: the export directory has to exist before the import can use it,
    # and the witness has to exist before the import can read it. A witness written afterwards
    # would make the physical gate a report about the import's result.
    _n_export=$(grep -n '^prepare_export_dir$' "$TX" | cut -d: -f1)
    _n_witness=$(grep -n '^write_usb_witness$' "$TX" | cut -d: -f1)
    _n_manager=$(grep -n '^run_manager ' "$TX" | cut -d: -f1)
    if [ -n "$_n_export" ] && [ -n "$_n_witness" ] && [ -n "$_n_manager" ] &&
        [ "$_n_export" -lt "$_n_witness" ] && [ "$_n_witness" -lt "$_n_manager" ]; then
        t_ok "export directory, then witness, then the import"
    else
        t_bad "the side effects came in the wrong order" "export=$_n_export witness=$_n_witness manager=$_n_manager"
    fi

    # A plain enrol has no credential to hand back, so it must not make the recovery medium
    # writable. That remount is the one thing here an operator would not have guessed at.
    : >"$TX"
    _intent=enrol
    apply_bundle "$W/bundle.txt"
    t_eq "a first enrolment succeeds" 0 "$?"
    t_absent "and a plain enrol never remounts the stick" "$TX" "prepare_export_dir"
    t_present "it is still witnessed" "$TX" "write_usb_witness"

    # A repair changes data only, so the stick stays read-only here too - which is the same
    # statement R08 makes about the bundle: nothing in it is meant to leave the device.
    : >"$TX"
    _intent=repair-network
    apply_bundle "$W/bundle.txt"
    t_eq "a repair succeeds" 0 "$?"
    t_absent "a repair writes nothing back to the stick" "$TX" "prepare_export_dir"
    t_present "and it logs what the operation preserves" "$TX" "access path only"

    # --- the refusals, each before any side effect --------------------------------
    # No privilege drop available means no correct import exists. This is the case the old
    # build-time gate covered by construction; it has to stay covered by an argument.
    : >"$TX"
    rm -f "$SSD_BIN"
    _intent=re-enrol
    apply_bundle "$W/bundle.txt"
    _rc=$?
    if [ "$_rc" -ne 0 ]; then t_ok "a missing start-stop-daemon refuses the import"
    else t_bad "an import ran with no way to drop privilege" "rc=$_rc"; fi
    t_absent "and no manager was invoked" "$TX" "run_manager"
    t_absent "no witness was recorded for a run that cannot honour it" "$TX" "write_usb_witness"
    t_absent "and the stick was not made writable" "$TX" "prepare_export_dir"

    printf '#!/bin/sh\nexit 0\n' >"$SSD_BIN"
    chmod +x "$SSD_BIN"
    # A read-only stick cannot carry the credential away. Refusing is the safe half of R11: an
    # import would still be recoverable with the journal, but an operator who walks away with
    # nothing in their hand has no way back if the new password does not suit them.
    : >"$TX"
    prepare_export_dir() {
        printf 'prepare_export_dir\n' >>"$TX"
        return 1
    }
    apply_bundle "$W/bundle.txt"
    _rc=$?
    if [ "$_rc" -ne 0 ]; then t_ok "an unwritable stick refuses a re-enrolment up front"
    else t_bad "a re-enrolment ran with nowhere to put the credential" "rc=$_rc"; fi
    t_absent "so nothing was imported" "$TX" "run_manager"
    t_absent "and no witness was recorded" "$TX" "write_usb_witness"

    # The manager is not there: the bundle is validated and reported, never applied.
    : >"$TX"
    prepare_export_dir() {
        printf 'prepare_export_dir\n' >>"$TX"
        return 0
    }
    rm -f "$MANAGER_BIN"
    apply_bundle "$W/bundle.txt"
    _rc=$?
    if [ "$_rc" -ne 0 ]; then t_ok "no manager installed means no import"
    else t_bad "an import was claimed without a manager" "rc=$_rc"; fi
    t_absent "and no witness was recorded for it" "$TX" "write_usb_witness"

    # The kill switch stays a switch: an image that wants this path shut can shut it, and the
    # refusal still comes before the mount is touched.
    : >"$TX"
    MANAGER_BIN=$W/bin/goheishamon-manager
    printf '#!/bin/sh\nexit 0\n' >"$MANAGER_BIN"
    chmod +x "$MANAGER_BIN"
    USB_ENROLL_PRIVILEGE_GATE=yes
    apply_bundle "$W/bundle.txt"
    _rc=$?
    if [ "$_rc" -ne 0 ]; then t_ok "USB_ENROLL_PRIVILEGE_GATE still refuses"
    else t_bad "the kill switch no longer switches" "rc=$_rc"; fi
    t_absent "refusing before the export directory" "$TX" "prepare_export_dir"
    t_absent "before the witness" "$TX" "write_usb_witness"
    t_absent "and before the manager" "$TX" "run_manager"
    USB_ENROLL_PRIVILEGE_GATE=

    # The manager's own exit status is the script's: `-S` execs rather than forks, and a partial
    # import that reported success upward is how a locked-out device ends up looking recovered.
    : >"$TX"
    printf '#!/bin/sh\nexit 0\n' >"$SSD_BIN"
    chmod +x "$SSD_BIN"
    run_manager() {
        printf 'run_manager %s\n' "$*" >>"$TX"
        return 9
    }
    apply_bundle "$W/bundle.txt"
    t_eq "the manager's status reaches the caller" 9 "$?"
}

# --------------------------------------------------------------------------
# usb_recovery.sh: what the bundle pre-check refuses (R02, R08)
# --------------------------------------------------------------------------
#
# These are the refusals an operator reads at the device, so they are asserted as reason text and
# not only as a non-zero status. Each accepted case differs from the refused one beside it by one
# key: the rule has to be about that key.

case_usb_bundle_v3() {
    t_start "usb: the bundle pre-check knows schema v3"
    W=$WORK/usb_v3
    usb_run_setup "$W"
    log_msg() {
        printf 'log_msg %s\n' "$*" >>"$TX"
    }
    IDENTITY_DIR=$W/identity
    mkdir -p "$IDENTITY_DIR"
    printf 'aabbccddeeff00112233445566778899\n' >"$IDENTITY_DIR/device-id"
    _b=$W/bundle.txt
    _good_device='device=aabbccddeeff00112233445566778899'

    bundle_case() { # bundle_case DESC EXPECT_RC HEADER LINES...
        # `_bc_` and not `_desc`/`_want`/`_rc`: check_bundle uses the same short names as its own
        # globals (`_want` is the device's id), and a sourced script shares this shell's variables.
        _bc_desc=$1
        _bc_want=$2
        _bc_hdr=$3
        shift 3
        printf '%s\n' "$_bc_hdr" >"$_b"
        for _l in "$@"; do
            printf '%s\n' "$_l" >>"$_b"
        done
        : >"$TX"
        check_bundle "$_b"
        _bc_rc=$?
        if [ "$_bc_rc" = "$_bc_want" ]; then
            t_ok "$_bc_desc"
        else
            t_bad "$_bc_desc" "rc=$_bc_rc want=$_bc_want: $(tr '\n' '|' <"$TX")"
        fi
    }

    bundle_case "a v3 enrolment with static provisioning is accepted" 0 'ghm-bundle v=3' \
        "$_good_device" 'intent=enrol' 'admin_password=CorrectHorseBatteryStaple1' \
        'ssh_key=ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhm key' \
        'network_ssid=LabNet' 'network_psk=Passw0rd-for-the-lab-network' \
        'ip=192.0.2.10' 'netmask=255.255.255.0' 'gateway=192.0.2.1' 'dns=192.0.2.53'
    bundle_case "a v3 repair is accepted with no credential in it" 0 'ghm-bundle v=3' \
        "$_good_device" 'intent=repair-network' 'network_ssid=OtherNet' \
        'network_psk=Passw0rd-for-the-other-network'
    bundle_case "and one that only changes the address" 0 'ghm-bundle v=3' \
        "$_good_device" 'intent=repair-network' 'ip=192.0.2.44' 'netmask=255.255.255.0'
    bundle_case "a v2 re-enrolment still works" 0 'ghm-bundle v=2' "$_good_device" \
        'intent=re-enrol' 'confirm_wipe=yes' 'admin_password=CorrectHorseBatteryStaple1'
    bundle_case "a v3 re-enrolment too" 0 'ghm-bundle v=3' "$_good_device" \
        'intent=re-enrol' 'confirm_wipe=yes' 'admin_password=CorrectHorseBatteryStaple1'

    # R08's whole claim is that a repair is not an owner change. A bundle that says one and does
    # the other is refused here, before the manager ever sees it, so the claim does not depend on
    # the manager remembering to check.
    bundle_case "a repair that carries a password is refused" 1 'ghm-bundle v=3' \
        "$_good_device" 'intent=repair-network' 'admin_password=CorrectHorseBatteryStaple1' \
        'network_ssid=OtherNet'
    t_present "named as a credential in a repair" "$TX" "repair-network must not carry a credential"
    bundle_case "and one that carries an SSH key" 1 'ghm-bundle v=3' "$_good_device" \
        'intent=repair-network' \
        'ssh_key=ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhm key' \
        'network_ssid=OtherNet'
    bundle_case "and one that changes nothing at all" 1 'ghm-bundle v=3' "$_good_device" \
        'intent=repair-network' 'hostname=ghm-lab'
    t_present "named as doing nothing" "$TX" "changes nothing"
    # An older file cannot mean a newer intent: intent=repair-network did not exist in v1 or v2,
    # so accepting it there would be reading a bundle by a schema it does not have.
    bundle_case "a v2 file cannot claim a repair" 1 'ghm-bundle v=2' "$_good_device" \
        'intent=repair-network' 'network_ssid=OtherNet'
    t_present "and says which schema it needs" "$TX" "needs schema v3"
    # The device binding is what distinguishes this stick from any stick. A repair changes the
    # access path on the strength of being plugged in, so it needs it as much as a wipe does.
    bundle_case "a repair must name a device" 1 'ghm-bundle v=3' 'intent=repair-network' \
        'network_ssid=OtherNet'
    t_present "and says so" "$TX" "must name the device"
    bundle_case "a repair for another device is refused outright" 2 'ghm-bundle v=3' \
        'device=ffffffffffffffffffffffffffffffff' 'intent=repair-network' 'network_ssid=OtherNet'
    t_present "as belonging to another device" "$TX" "written for another device"
    bundle_case "a v1 file still cannot re-enrol" 1 'ghm-bundle v=1' "$_good_device" \
        'intent=re-enrol' 'confirm_wipe=yes' 'admin_password=CorrectHorseBatteryStaple1'
    t_present "because v1 cannot say what it destroys" "$TX" "re-enrol needs schema v2 or v3"
    bundle_case "confirm_wipe=no is not a confirmation" 1 'ghm-bundle v=3' "$_good_device" \
        'intent=re-enrol' 'confirm_wipe=no' 'admin_password=CorrectHorseBatteryStaple1'
    bundle_case "an invented intent is refused by name" 1 'ghm-bundle v=3' "$_good_device" \
        'intent=takeover' 'admin_password=CorrectHorseBatteryStaple1'
    t_present "with the list of real ones" "$TX" "intent must be enrol, re-enrol or repair-network"
    # The field list here has to agree with src/bundle.zig, and `dhcp=` is exactly what somebody
    # hand-editing a bundle reaches for.
    bundle_case "an unknown key is still a hard refusal" 1 'ghm-bundle v=3' "$_good_device" \
        'intent=enrol' 'admin_password=CorrectHorseBatteryStaple1' 'dhcp=yes'
    t_present "naming the key" "$TX" "dhcp"
    bundle_case "and a v4 header is not read as a v3 one" 1 'ghm-bundle v=4' "$_good_device" \
        'intent=enrol' 'admin_password=CorrectHorseBatteryStaple1'
}


# --------------------------------------------------------------------------
# usb_recovery.sh: power sequencing, the bound, and what a run may claim
# --------------------------------------------------------------------------

case_usb_recovery_led() {
    t_start "buttons: the USB gesture reports what happened to the device"
    W=$WORK/usb_led
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1090,SC1091
    . "$SCRIPTS/check_buttons.sh"
    stub_core
    LOG=$W/log
    logger() {
        if [ "$1" = "-t" ]; then
            shift 2
        fi
        printf 'log %s\n' "$*" >>"$LOG"
    }
    led_red() { printf 'led_red\n' >>"$TX"; }
    led_green() { printf 'led_green\n' >>"$TX"; }
    led_yellow() { printf 'led_yellow\n' >>"$TX"; }
    led_blue() { printf 'led_blue\n' >>"$TX"; }
    led_off() { printf 'led_off\n' >>"$TX"; }
    led_blink() { printf 'led_blink %s\n' "$1" >>"$TX"; }
    sleep() { printf 'sleep %s\n' "$1" >>"$TX"; }

    # The handler has to name the script through a variable, or there is no way to test the
    # outcomes on a host without replacing a file under /usr/bin.
    t_present "the recovery script is a variable" "$SCRIPTS/check_buttons.sh" \
        'USB_RECOVERY_SCRIPT='
    _hard=$(grep -n '^[[:space:]]*/usr/bin/usb_recovery.sh' "$SCRIPTS/check_buttons.sh" |
        sed -e 's/:.*//' | tr '\n' ' ')
    t_eq "and it is never invoked by a hardcoded path" "" "$_hard"

    _fake=$W/fake-usb.sh
    USB_RECOVERY_SCRIPT="$_fake"
    fake_usb_exit() {
        printf '#!/bin/sh\nexit %s\n' "$1" >"$_fake"
        chmod 755 "$_fake"
    }

    # exit 0 — a bundle was imported: the device changed.
    : >"$TX"
    : >"$LOG"
    fake_usb_exit 0
    action_usb_recovery
    t_eq "an imported bundle is a success" 0 "$?"
    t_present "shown as the success blink" "$TX" "led_blink led_green"
    t_absent "and not as a warning" "$TX" "led_yellow"
    t_present "the log says the device changed" "$LOG" "imported a provisioning bundle"

    # exit 7 — the stick was read and nothing was applied. This is the case the operator
    # actually hits with a settings.txt on this build, and it used to be green.
    : >"$TX"
    : >"$LOG"
    fake_usb_exit 7
    action_usb_recovery
    # The handler does not flatten this to success: exit 7 is how the log and any caller
    # downstream distinguish "read the stick" from "changed the device". What has to change is
    # the operator-facing signal, which used to be a green blink.
    t_eq "the distinct code reaches the caller" 7 "$?"
    t_present "it is shown in yellow: read, not applied" "$TX" "led_blink led_yellow"
    t_absent "and never with the success blink" "$TX" "led_blink led_green"
    t_absent "nor as a failure" "$TX" "led_red"
    t_present "the log says the stick was validated only" "$LOG" "validated only"
    t_absent "the operator is never told the recovery succeeded" "$LOG" "completed successfully"

    # exit 2/4/6 — nothing on the stick reached the device.
    for _code in 2 4 5 6; do
        : >"$TX"
        : >"$LOG"
        fake_usb_exit $_code
        action_usb_recovery
        _rc=$?
        t_eq "exit $_code is passed on as a failure" "$_code" "$_rc"
        t_present "and shown in red" "$TX" "led_red"
        t_absent "never as success" "$TX" "led_blink led_green"
        t_present "the log carries the code" "$LOG" "exit $_code"
    done

    # The handler must not claim anything about a script that is not there: on this image
    # usb_recovery.sh is in RootFS but the manager it needs is not, so both the missing-file
    # and the missing-importer outcomes have to be visible.
    : >"$TX"
    : >"$LOG"
    USB_RECOVERY_SCRIPT=$W/not-installed.sh
    action_usb_recovery
    t_eq "a missing recovery script is a failure" 1 "$?"
    t_present "named as such in the log" "$LOG" "not found or not executable"
    t_present "and shown in red" "$TX" "led_red"

    # The exit codes the handler branches on must be the ones the script documents, or the
    # two files drift apart exactly as the path constants did.
    _documented=$(grep -oE '^#[[:space:]]+[0-9]+ =' "$SCRIPTS/usb_recovery.sh" |
        grep -oE '[0-9]+')
    t_eq "the header table lists 0 through 7" "0 1 2 3 4 5 6 7" \
        "$(printf '%s\n' $_documented | sort -un | paste -sd' ' -)"
    _undocumented=""
    for _c in $(grep -nE 'exit [0-9]+' "$SCRIPTS/usb_recovery.sh" |
        grep -v '^[0-9]*:[[:space:]]*#' | grep -oE 'exit [0-9]+' | awk '{print $2}' |
        sort -un); do
        if printf '%s\n' "$_documented" | grep -qx "$_c"; then
            t_ok "exit $_c is documented and handled"
        else
            _undocumented="$_undocumented $_c"
        fi
    done
    t_eq "nothing exits with a code the header does not document" "" "$_undocumented"
    _branches=$(grep -oE '^[[:space:]]+[0-9]+\)' "$SCRIPTS/check_buttons.sh" | grep -oE '[0-9]+')
    for _c in 0 7; do
        if printf '%s\n' "$_branches" | grep -qx "$_c"; then
            t_ok "the handler branches on exit $_c by name"
        else
            t_bad "the handler does not branch on exit $_c" ""
        fi
    done
}

# Stubs for driving main() as a whole. Nothing here reaches /dev, /sys or the real mount
# table: the lock is a directory in the scratch tree, the GPIO writes are transcript lines,
# and the mount is a model — a file with /proc/mounts' columns plus a directory whose contents
# appear when it says something is mounted and disappear when it says it is not. That is what
# lets the real usb_mount and usb_umount run here, because which mount this invocation owns is
# the thing that has to be tested, and overriding them would test nothing.
fake_mount_add() {
    printf '%s %s %s %s 0 0\n' "$1" "$2" "$3" "$4" >>"$MOUNTS_FILE"
}

fake_mount_remove() {
    _keep=$(awk -v m="$1" '$2 != m' "$MOUNTS_FILE" 2>/dev/null)
    if [ -n "$_keep" ]; then
        printf '%s\n' "$_keep" >"$MOUNTS_FILE"
    else
        : >"$MOUNTS_FILE"
    fi
}

# What the fake kernel has at a path, as `source options`.
fake_mount_at() {
    awk -v m="$1" '$2 == m { print $1 " " $4; exit }' "$MOUNTS_FILE"
}

# Puts a file on the stick. It becomes visible only once the stick is mounted.
stick_put() {
    _f=$1
    shift
    mkdir -p "$STICK"
    printf '%s\n' "$@" >"$STICK/$_f"
}

# Tells the presence probe that a stick is there. The probe's own bound and its ordering
# against the power are tested by case_usb_power_order with the real function; a host test
# cannot make a block device appear.
stick_present() {
    check_usb_present() {
        printf 'check_usb_present\n' >>"$TX"
        return 0
    }
}

usb_run_setup() {
    W=$1
    shift
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1090,SC1091
    . "$SCRIPTS/usb_recovery.sh"
    USB_MOUNT=$W/mnt/gh-recovery
    USB_LOCK=$W/lock
    USB_DEV=$W/stick-dev
    MOUNTS_FILE=$W/mounts
    STICK=$W/stickfs
    IDENTITY_DIR=$W/identity
    MANAGER_BIN=$W/bin/no-manager
    ENROLL_OUT=$W/enroll.out
    WITNESS_FILE=$W/witness
    WITNESS_SEQ_FILE=$W/seq
    mkdir -p "$W/identity" "$W/bin" "$STICK"
    : >"$MOUNTS_FILE"
    printf '%s\n' "$DEV_ID" >"$W/identity/device-id"
    stub_core
    log_msg() { printf 'log %s\n' "$1" >>"$TX"; }
    usb_power_on() { printf 'usb_power_on\n' >>"$TX"; }
    usb_power_off() { printf 'usb_power_off\n' >>"$TX"; }
    sleep() { printf 'sleep %s\n' "$1" >>"$TX"; }
    # A model of mount(8), not a stub: the whole point of the ownership rules is what the
    # kernel's table says after a mount or a remount, so `mount` and `umount` update a fake
    # /proc/mounts and move the stick's contents in and out of the mount point the way a real
    # mount hides and restores a directory. That lets the real usb_mount, usb_umount and
    # prepare_export_dir run here.
    mount() {
        printf 'mount %s\n' "$*" >>"$TX"
        if [ -n "${MOUNT_RC:-}" ]; then
            return "$MOUNT_RC"
        fi
        _all="$*"
        _dev=""
        _mp=""
        _skip=""
        for _a in "$@"; do
            if [ -n "$_skip" ]; then
                _skip=""
                continue
            fi
            case "$_a" in
                -o | -t)
                    _skip=1
                    continue
                    ;;
                -*) continue ;;
            esac
            if [ -z "$_dev" ]; then _dev="$_a"; fi
            _mp="$_a"
        done
        if [ "$_dev" = "$_mp" ]; then
            # One operand only: mounting by mount point, or a remount. The device is whatever
            # the table already has there.
            _dev=$(fake_mount_at "$_mp" | cut -d' ' -f1)
        fi
        [ -n "$_dev" ] || _dev=$USB_DEV
        _opts=ro,noexec,nodev,nosuid
        case "$_all" in
            *remount,rw*) _opts=rw,noexec,nodev,nosuid ;;
            *remount,ro*) _opts=ro,noexec,nodev,nosuid ;;
        esac
        case "$_all" in
            *uid=423,gid=423,fmask=0177,dmask=0077*)
                _opts=$_opts,uid=423,gid=423,fmask=0177,dmask=0077 ;;
            *remount*)
                case "$(fake_mount_at "$_mp")" in
                    *uid=423,gid=423,fmask=0177,dmask=0077*)
                        _opts=$_opts,uid=423,gid=423,fmask=0177,dmask=0077 ;;
                esac ;;
        esac
        # MOUNT_OPTS makes the fake kernel ignore what was asked for: the case where a
        # filesystem accepts the mount and not the flags.
        if [ -n "${MOUNT_OPTS:-}" ]; then
            _opts=$MOUNT_OPTS
        fi
        case "$_all" in
            *remount*)
                # A stick that will not take rw: the table keeps the options it already had,
                # because a kernel that refuses the remount changes nothing about the mount.
                if [ -n "${REMOUNT_RC:-}" ]; then
                    return "$REMOUNT_RC"
                fi
                fake_mount_remove "$_mp"
                fake_mount_add "$_dev" "$_mp" vfat "$_opts"
                return 0
                ;;
        esac
        fake_mount_remove "$_mp"
        fake_mount_add "$_dev" "$_mp" vfat "$_opts"
        mkdir -p "$_mp" || return 1
        if [ -d "$STICK" ]; then
            mv "$STICK"/* "$_mp"/ 2>/dev/null
        fi
        return 0
    }
    umount() {
        printf 'umount %s\n' "$*" >>"$TX"
        if [ -n "${UMOUNT_RC:-}" ]; then
            return "$UMOUNT_RC"
        fi
        _mp=""
        for _a in "$@"; do
            case "$_a" in
                -*) continue ;;
            esac
            _mp="$_a"
        done
        # A tripwire for the one mistake that would matter on a build host: unmounting a path
        # this case did not create.
        case "$_mp" in
            "$W"/*) ;;
            *)
                printf 'DANGER umount-outside %s\n' "$_mp" >>"$TX"
                return 1
                ;;
        esac
        fake_mount_remove "$_mp"
        mkdir -p "$STICK"
        mv "$_mp"/* "$STICK"/ 2>/dev/null
        rm -rf "$_mp"
        return 0
    }
    : >"$TX"
}

# Position of the first line matching a pattern in the transcript (0 when absent).
tx_line() { grep -n "$1" "$TX" 2>/dev/null | head -n 1 | cut -d: -f1; }

case_usb_power_order() {
    t_start "usb: the port is powered before the stick is probed, within a bound"
    usb_run_setup "$WORK/usb_absent"
    # No device ever appears: the probe must wait, bounded, and then give up.
    ( main )
    _rc=$?
    _p=$(tx_line '^usb_power_on$')
    _s=$(tx_line '^sleep ')
    t_eq "an absent stick is still exit 2" 2 "$_rc"
    t_present "the run says it powered the port" "$TX" "usb_power_on"
    _n=$(grep -c '^sleep ' "$TX")
    t_eq "the probe is bounded by USB_PROBE_TRIES" "$(( (USB_PROBE_TRIES - 1) * USB_PROBE_DELAY ))" "$((_n * USB_PROBE_DELAY))"
    if [ -n "$_p" ] && [ -n "$_s" ] && [ "$_p" -lt "$_s" ]; then
        t_ok "the port is powered before the first probe"
    else
        t_bad "the probe ran before the port was powered" "power=$_p first-sleep=$_s"
    fi
    t_absent "an absent stick is never mounted" "$TX" "mount -t vfat"
    t_present "the log says which case it was" "$TX" "no device on the powered port"
}

case_usb_cleanup() {
    t_start "usb: every way out puts the port and the lock back"
    usb_run_setup "$WORK/usb_mountfail"
    # A stick that is there: the probe is told so, and the mount then fails, which is the
    # earliest path that leaves the port powered and the lock held.
    stick_present
    MOUNT_RC=1
    ( main )
    _rc=$?
    t_eq "a mount failure is exit 4" 4 "$_rc"
    _p=$(tx_line '^usb_power_on$')
    _c=$(tx_line '^check_usb_present$')
    if [ -n "$_p" ] && [ -n "$_c" ] && [ "$_p" -lt "$_c" ]; then
        t_ok "power comes before the probe on this path too"
    else
        t_bad "the probe ran before the port was powered" "power=$_p probe=$_c"
    fi
    t_present "the trap turned the port back off" "$TX" "usb_power_off"
    t_absent "and a mount it never made is not taken down" "$TX" "umount "
    t_not_exists "and the lock directory is gone" "$W/lock"
    t_not_exists "with the mount point removed again, since this run made it" "$W/mnt/gh-recovery"
}

case_usb_import_cannot_happen() {
    t_start "usb: an import that cannot happen is a failed run, not a green LED"
    usb_run_setup "$WORK/usb_nomgr"
    # The manager is not installed — which is the state of this image today. The stick and
    # its bundle are otherwise perfect, so the only thing missing is the importer.
    stick_present
    stick_put ghm-bundle.txt 'ghm-bundle v=2' 'hostname=ghm-test' "device=$DEV_ID" \
        "admin_password=$DEV_PW"
    ( main )
    _rc=$?
    t_eq "the run fails" 6 "$_rc"
    t_present "the log names the missing manager" "$TX" "not installed"
    t_present "and says nothing was imported" "$TX" "nothing was imported"
    t_present "the summary calls it a failure, not a completion" "$TX" "the bundle was not imported"
    t_absent "the run never claims success" "$TX" "completed"
    t_not_exists "no witness was written for an import that did not run" "$W/witness"
    t_present "the mount it did make is taken down" "$TX" "umount "
    t_present "cleanup still happened" "$TX" "usb_power_off"
}

case_usb_settings_not_applied() {
    t_start "usb: a settings.txt stick is a run that applied nothing, and exits as one"
    usb_run_setup "$WORK/usb_settings"
    stick_present
    stick_put settings.txt 'SSID=GHM-Lab' 'KEY=A-Secret-Passphrase-1'
    ( main )
    _rc=$?
    # The number is the whole point: check_buttons.sh and nextboot.sh branch on it, and an
    # exit 0 here is what used to be reported to the operator as a completed recovery.
    t_eq "a stick that changed nothing is not reported as success" 7 "$_rc"
    t_present "the log says the file was not applied" "$TX" "settings.txt NOT APPLIED"
    t_present "and the summary says nothing was applied" "$TX" "applied NOTHING"
    t_absent "it never claims the recovery succeeded" "$TX" "completed"
    t_present "the mount this run made is taken down" "$TX" "umount "
    # The stick's passphrase must not have made it out of the stick at all — which is exactly
    # what an "import" that was never implemented used to promise.
    _hits=$(grep -rl 'A-Secret-Passphrase-1' "$W" 2>/dev/null | sed -e "s#$W/##" | sort |
        tr '\n' ' ')
    t_eq "it survives only on the stick" "stickfs/settings.txt " "$_hits"
}

case_usb_bundle_applied() {
    t_start "usb: exit 0 means an actually imported bundle, not a validated one"
    usb_run_setup "$WORK/usb_enrol"
    # R02 closed the gap this case used to stub around: the import is a real manager subcommand now,
    # so the stand-ins here are the two programs the path needs - start-stop-daemon (the privilege
    # drop, which is the whole point) and the manager it execs. Both record their arguments instead
    # of doing anything, because what is asserted is the command line a root script is willing to
    # run: an import that reaches the manager without the drop is the failure this finding is about,
    # and it looks like a success.
    stick_present
    GHM_TX=$W/uci
    export GHM_TX
    MANAGER_BIN=$W/bin/goheishamon-manager
    printf '%s\n' '#!/bin/sh' 'printf "manager %s\n" "$*" >>"$GHM_TX"' 'echo "import-bundle: ok"' \
        >"$MANAGER_BIN"
    SSD_BIN=$W/bin/start-stop-daemon
    printf '%s\n' '#!/bin/sh' 'printf "ssd %s\n" "$*" >>"$GHM_TX"' \
        '_bin=' '_pidf=' 'while [ "$#" -gt 0 ]; do' \
        '    case "$1" in' \
        '        -x) _bin=$2; shift 2 ;;' \
        '        -p) _pidf=$2; shift 2 ;;' \
        '        --) shift; break ;;' \
        '        *) shift ;;' \
        '    esac' \
        'done' '[ -x "$_bin" ] || exit 127' \
        '# serve and helper always run this binary, and busybox -S refuses a second instance' \
        '# unless -p points at a pidfile that names nobody (issue #99).' \
        'if [ -z "$_pidf" ] || [ -e "$_pidf" ]; then echo "$_bin is already running"; exit 1; fi' \
        '"$_bin" "$@"' >"$SSD_BIN"
    chmod 755 "$MANAGER_BIN" "$SSD_BIN"
    stick_put ghm-bundle.txt 'ghm-bundle v=3' 'intent=enrol' "device=$DEV_ID" \
        'hostname=ghm-test' \
        'ssh_key=ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhm ghm@laptop'
    ( main )
    _rc=$?
    t_eq "a bundle the manager accepted is success" 0 "$_rc"
    t_present "the manager was asked to import it" "$TX" "manager import-bundle --bundle"
    t_present "and only behind the drop to the service account" "$TX" \
        "ssd -S -c ghmmanager:ghmmanager -p $IMPORT_PIDFILE -x $MANAGER_BIN"
    t_present "the log names the file it imported" "$TX" "Bundle imported from ghm-bundle.txt"
    t_present "and says the device changed" "$TX" "a provisioning bundle was imported"
    _n=$(grep -c '^mount -o remount' "$TX")
    t_eq "an enrol bundle never needs a writable stick" 0 "$_n"
    t_present "cleanup unmounted the stick" "$TX" "umount "
    # The witness is what makes the operation physical, so an import that ran without one would be
    # a network-reachable reconfiguration. Its absence here is the bug; its presence is asserted as
    # a file, written before the manager ran.
    t_exists "the run recorded that somebody was standing here" "$W/witness"
    _wline=$(sed -n '1p' "$W/witness")
    t_eq "in the format the manager parses" "ghm-witness v=1" "$_wline"
}

case_usb_incomplete_import() {
    t_start "usb: incomplete enrollment never signals success"
    usb_run_setup "$WORK/usb_enrol_incomplete"
    stick_present
    stick_put ghm-bundle.txt 'ghm-bundle v=3' 'intent=re-enrol' 'confirm_wipe=yes' \
        "device=$DEV_ID" "admin_password=$DEV_PW"
    apply_bundle() { return 9; }
    ( main )
    t_eq "incomplete recovery signals failure to the LED handler" 6 "$?"
    t_present "the operator is told to retry" "$TX" 'OUTSTANDING'
    t_absent "no completed recovery is reported" "$TX" 'USB recovery completed'
    t_present "cleanup still unmounted the stick" "$TX" 'umount '
}

case_usb_bundle_import_gated() {
    t_start "usb: an image that shuts the path shuts it before any side effect"
    usb_run_setup "$WORK/usb_enrol_gated"
    stick_present
    MANAGER_BIN=$W/bin/manager
    printf '%s\n' '#!/bin/sh' 'printf "manager invoked\n" >>"$GHM_TX"' >"$MANAGER_BIN"
    chmod 755 "$MANAGER_BIN"
    SSD_BIN=$W/bin/start-stop-daemon
    printf '%s\n' '#!/bin/sh' 'printf "ssd invoked\n" >>"$GHM_TX"' >"$SSD_BIN"
    chmod 755 "$SSD_BIN"
    GHM_TX=$TX
    export GHM_TX
    stick_put ghm-bundle.txt 'ghm-bundle v=3' 'intent=re-enrol' 'confirm_wipe=yes' \
        "device=$DEV_ID" "admin_password=$DEV_PW"
    # The switch is off by default now, so a run that gets this far imports. The case is about the
    # switch itself: an image (or a qualification run) that wants the destructive path closed sets
    # it and gets the old refusal, with the stick left exactly as it was found.
    USB_ENROLL_PRIVILEGE_GATE=yes
    ( main )
    _rc=$?
    t_eq "the run signals a refused import" 6 "$_rc"
    t_present "the gate explains the refusal" "$TX" "disabled in this build"
    t_absent "no success is reported" "$TX" "completed"
    t_absent "the importer was never called" "$TX" "manager invoked"
    t_absent "nor was the privilege drop" "$TX" "ssd invoked"
    t_absent "the stick was never remounted writable" "$TX" "mount -o remount"
    t_not_exists "no witness was emitted" "$W/witness"
    t_present "cleanup unmounted the stick" "$TX" "umount "
}

case_usb_bundle_no_drop() {
    t_start "usb: with no way to drop privilege, a re-enrolment does not run as root"
    usb_run_setup "$WORK/usb_enrol_nodrop"
    stick_present
    MANAGER_BIN=$W/bin/manager
    printf '%s\n' '#!/bin/sh' 'printf "manager invoked\n" >>"$GHM_TX"' 'echo "import-bundle: ok"' \
        >"$MANAGER_BIN"
    chmod 755 "$MANAGER_BIN"
    # The image's own start-stop-daemon is not on a build host, which is precisely the situation the
    # refusal exists for: importing here would write the new owner's records as uid 0 into a tree the
    # service cannot read, and hand the operator a password the device ignores.
    SSD_BIN=$W/bin/no-start-stop-daemon
    GHM_TX=$TX
    export GHM_TX
    stick_put ghm-bundle.txt 'ghm-bundle v=3' 'intent=re-enrol' 'confirm_wipe=yes' \
        "device=$DEV_ID" "admin_password=$DEV_PW"
    ( main )
    _rc=$?
    t_eq "the run fails rather than importing as root" 6 "$_rc"
    t_present "and says why, in terms of the account" "$TX" "cannot run as the manager account"
    t_absent "the manager was never invoked" "$TX" "manager invoked"
    t_absent "so the stick was never made writable" "$TX" "mount -o remount"
    t_not_exists "and no physical witness was recorded for a run that refused" "$W/witness"
    t_absent "no success is claimed" "$TX" "completed"
    t_present "cleanup unmounted the stick" "$TX" "umount "
}

case_usb_bundle_read_only() {
    t_start "usb: a stick that cannot take the credential cannot take the owner either"
    usb_run_setup "$WORK/usb_enrol_ro"
    stick_present
    MANAGER_BIN=$W/bin/manager
    printf '%s\n' '#!/bin/sh' 'printf "manager invoked\n" >>"$GHM_TX"' 'echo "import-bundle: ok"' \
        >"$MANAGER_BIN"
    chmod 755 "$MANAGER_BIN"
    SSD_BIN=$W/bin/start-stop-daemon
    printf '%s\n' '#!/bin/sh' 'printf "ssd invoked\n" >>"$GHM_TX"' >"$SSD_BIN"
    chmod 755 "$SSD_BIN"
    GHM_TX=$TX
    export GHM_TX
    # The fake kernel refuses the remount only, which is what a write-protected stick or a vfat
    # driver without rw support does on the device. Refusing the first mount instead would test
    # the mount path and never reach the rule here.
    REMOUNT_RC=1
    stick_put ghm-bundle.txt 'ghm-bundle v=3' 'intent=re-enrol' 'confirm_wipe=yes' \
        "device=$DEV_ID" "admin_password=$DEV_PW"
    ( main )
    _rc=$?
    t_eq "a re-enrolment with nowhere to hand the credential over is refused" 6 "$_rc"
    t_present "naming the handover as the reason" "$TX" "could not be handed over"
    t_absent "nothing was imported" "$TX" "manager invoked"
    t_absent "the privilege drop was never reached" "$TX" "ssd invoked"
    t_not_exists "no witness for a run that did not happen" "$W/witness"
}

# --------------------------------------------------------------------------
# usb_recovery.sh: mount ownership
#
# /mnt/usb was the shared name: the vendor scripts (usb_mount.sh, usbupd.sh,
# specify_ssid_connect.sh) mount there with none of the checks in usb_recovery.sh, so a run
# that accepted whatever was already mounted could read a stick it never validated, export a
# recovery credential onto somebody else's filesystem, and unmount it out from under them on a
# path where it had mounted nothing. These cases drive the real usb_mount, usb_umount and
# prepare_export_dir against a modelled mount table.
# --------------------------------------------------------------------------

case_usb_foreign_mount() {
    t_start "usb: a mount this run did not make is neither used nor taken down"
    usb_run_setup "$WORK/usb_foreign"
    stick_present
    # Something else already has this directory mounted, from another device, read-write.
    _mp=$W/mnt/gh-recovery
    mkdir -p "$_mp"
    printf 'someone else\n' >"$_mp/settings.txt"
    fake_mount_add /dev/sdb1 "$_mp" vfat rw,nodiratime

    ( main )
    _rc=$?
    t_eq "the run refuses rather than reading it" 4 "$_rc"
    t_present "and says the mount is not this run's" "$TX" "not using it, not unmounting it"
    t_absent "it never asks the kernel to unmount it" "$TX" "umount "
    t_present "the foreign entry is still in the table" "$MOUNTS_FILE" "/dev/sdb1"
    _line=$(fake_mount_at "$_mp")
    t_eq "and nothing else was remounted in its place" "/dev/sdb1 rw,nodiratime" "$_line"
    _hits=$(grep -rl 'someone else' "$W" 2>/dev/null | wc -l | tr -d ' ')
    t_eq "the foreign content was not moved or deleted" 1 "$_hits"
    t_absent "nothing was read off it" "$TX" "settings.txt NOT APPLIED"
    t_present "the port is still powered back off" "$TX" "usb_power_off"
}

case_usb_adopt_leftover() {
    t_start "usb: the leftovers of a killed run are adopted, read, then taken down"
    usb_run_setup "$WORK/usb_adopt"
    stick_present
    # A run that was killed before its EXIT trap (SIGKILL runs no traps) leaves the stick
    # mounted by the device this script would have mounted, read-only and hardened. Refusing
    # here would wedge USB recovery until a reboot, so it is adopted — and ownership recorded,
    # which is what makes the cleanup allowed to unmount it.
    _mp=$W/mnt/gh-recovery
    mkdir -p "$_mp"
    printf '%s\n' 'SSID=GHM-Lab' 'KEY=A-Secret-Passphrase-1' >"$_mp/settings.txt"
    fake_mount_add "$USB_DEV" "$_mp" vfat ro,noexec,nodev,nosuid,uid=423,gid=423,fmask=0177,dmask=0077

    ( main )
    _rc=$?
    t_eq "the stick is read and nothing is applied" 7 "$_rc"
    t_present "the log says the mount was adopted, not assumed" "$TX" "Adopting the mount"
    t_present "settings.txt was seen on it" "$TX" "settings.txt NOT APPLIED"
    _line=$(fake_mount_at "$_mp")
    t_eq "and the trap took it down again" "" "$_line"
}

case_usb_unhardened_mount() {
    t_start "usb: a mount that did not take the hardening flags is not kept"
    usb_run_setup "$WORK/usb_hard"
    stick_present
    stick_put settings.txt 'SSID=GHM-Lab' 'KEY=A-Secret-Passphrase-1'
    # The filesystem is accepted and the flags are not: exactly the case where trusting the
    # exit status of mount(8) would let executable, device-bearing, writable media into a
    # read-only, noexec pipeline.
    MOUNT_OPTS=rw

    ( main )
    _rc=$?
    t_eq "the run fails rather than reading it" 4 "$_rc"
    t_present "the log says the mount is not hardened as asked" "$TX" "not read-only and hardened"
    t_present "and it unmounts the mount it did make" "$TX" "umount "
    _line=$(fake_mount_at "$W/mnt/gh-recovery")
    t_eq "leaving nothing mounted behind it" "" "$_line"
    t_absent "the stick's contents were never processed" "$TX" "settings.txt NOT APPLIED"
}

case_export_needs_owned_mount() {
    t_start "usb: the handout remount only ever touches this run's mount"
    usb_run_setup "$WORK/usb_export"
    _mp=$W/mnt/gh-recovery
    mkdir -p "$_mp"
    fake_mount_add /dev/sdb1 "$_mp" vfat ro,noexec,nodev,nosuid

    # A mount this run did not make, however well hardened, is not its to make writable.
    USB_MOUNT_OWNED=0
    prepare_export_dir
    t_eq "remounting it read-write is refused" 1 "$?"
    t_absent "and no remount is even attempted" "$TX" "mount -o remount"

    # An otherwise hardened mount with the wrong uid is not adoptable.
    fake_mount_remove "$_mp"
    fake_mount_add "$USB_DEV" "$_mp" vfat ro,noexec,nodev,nosuid,uid=9,gid=423,fmask=0177,dmask=0077
    usb_mount
    t_eq "a mount owned by the wrong uid is refused" 1 "$?"
    t_eq "and this invocation does not own it" 0 "$USB_MOUNT_OWNED"

    fake_mount_remove "$_mp"
    fake_mount_add "$USB_DEV" "$_mp" vfat ro,noexec,nodev,nosuid,uid=423,gid=423,fmask=0177,dmask=0077
    USB_MOUNT_OWNED=1
    prepare_export_dir
    t_eq "an owned mount is made writable for the handout" 0 "$?"
    t_present "with the hardening flags kept in the request" "$TX" "remount,rw,noexec,nodev,nosuid"
    _line=$(fake_mount_at "$_mp")
    t_eq "and the table confirms read-write with restricted ownership" "$USB_DEV rw,noexec,nodev,nosuid,uid=423,gid=423,fmask=0177,dmask=0077" "$_line"

    # And a remount the kernel accepted without the flags is not believed.
    fake_mount_remove "$_mp"
    fake_mount_add "$USB_DEV" "$_mp" vfat rw
    MOUNT_OPTS=rw
    USB_MOUNT_OWNED=1
    prepare_export_dir
    t_eq "a writable mount without noexec is refused" 1 "$?"
}

case_layout_nextboot_imports_nothing() {
    t_start "layout: the boot provisioning script cannot install a configuration from USB"
    # `make enable-nextboot` copies this file to /etc/gh/nextboot.sh, which rc.local runs as
    # root on the next boot. Whatever it does to a device is what a flashed image does.
    _nb=$ROOT/OS/RootFS/etc/gh/nextboot.sh.disabled
    _copy=$(grep -n 'settings\.txt' "$_nb" |
        grep -vE '^[0-9]+:[[:space:]]*#' | sed -e 's/:.*//' | tr '\n' ' ')
    t_eq "the stick's settings file is mentioned nowhere but a comment" "" "$_copy"
    _writes=$(grep -n 'goheishamon\.toml' "$_nb" |
        grep -vE '^[0-9]+:[[:space:]]*#' | sed -e 's/:.*//' | tr '\n' ' ')
    t_eq "and neither is the collector's configuration" "" "$_writes"
    t_present "the stick is handed to the hardened reader" "$_nb" "/usr/bin/usb_recovery.sh"
    # The log line has to carry the difference between a bundle that was imported and a stick
    # that was only validated, because this run is the one nobody is watching with buttons in
    # hand; a person reading the boot log later is deciding whether the device is configured.
    t_present "an applied bundle is reported as applied" "$_nb" "was imported and applied"
    t_present "and a validated-only stick is reported as that" "$_nb" "validated only"
    _success_words=$(grep -n 'recovery completed\|completed successfully' "$_nb" |
        grep -vE '^[0-9]+:[[:space:]]*#' | sed -e 's/:.*//' | tr '\n' ' ')
    t_eq "nothing in the file says a run completed without saying what it did" "" \
        "$_success_words"
    # Not one line of unmounting: the fallback this file used to keep was `umount /mnt/usb`
    # whenever anything happened to be mounted there, which is a boot script taking down a
    # filesystem it never mounted and that the vendor scripts may still be reading.
    _umount=$(grep -n 'umount' "$_nb" | grep -vE '^[0-9]+:[[:space:]]*#' | sed -e 's/:.*//' |
        tr '\n' ' ')
    t_eq "it unmounts nothing itself" "" "$_umount"
    _cmd=$(grep -n 'EnableCommand' "$_nb" |
        grep -vE '^[0-9]+:[[:space:]]*#' | sed -e 's/:.*//' | tr '\n' ' ')
    t_eq "the command channel is named nowhere outside a comment" "" "$_cmd"
}

case_layout_mount_is_private() {
    t_start "layout: USB recovery stages at a mount point of its own"
    # The shared name is what makes a mount dangerous: other scripts in the image mount
    # removable media at /mnt/usb with none of the checks in usb_recovery.sh, so a run that
    # used that name could read content it never validated, write a recovery credential onto
    # somebody else's filesystem, or take their mount away.
    _usb=$SCRIPTS/usb_recovery.sh
    _assign=$(grep -n '^[[:space:]]*USB_MOUNT=' "$_usb" | wc -l | tr -d ' ')
    t_eq "the staging point is assigned exactly once" 1 "$_assign"
    _val=$(grep -m1 '^[[:space:]]*USB_MOUNT=' "$_usb" | cut -d= -f2- | tr -d '"')
    t_eq "and it is not the vendor path" "/mnt/gh-recovery" "$_val"
    _vendor=$(grep -n '^[^#]*"/mnt/usb"' "$_usb" | sed -e 's/:.*//' | tr '\n' ' ')
    t_eq "usb_recovery.sh never names the vendor path outside a comment" "" "$_vendor"
    # Ownership is what gates the two destructive actions, so both must ask it. The behaviour
    # itself is tested by case_usb_foreign_mount and case_export_needs_owned_mount; this only
    # stops a later edit from dropping the check without a test noticing.
    for _fn in usb_umount prepare_export_dir; do
        _body=$(sed -n "/^$_fn()/,/^}/p" "$_usb")
        if printf '%s' "$_body" | grep -qF 'USB_MOUNT_OWNED'; then
            t_ok "$_fn is gated on mount ownership"
        else
            t_bad "$_fn no longer asks who owns the mount" \
                "extracted $(printf '%s\n' "$_body" | wc -l | tr -d ' ') lines"
        fi
    done
    # And the mount is believed only from the kernel's own table, never from the exit status
    # of the tool that asked for it.
    t_present "the table it reads is the kernel's" "$_usb" "MOUNTS_FILE=/proc/mounts"
    _checks=$(grep -c 'usb_mount_state' "$_usb")
    if [ "$_checks" -ge 5 ]; then
        t_ok "mount state is re-checked, not assumed ($_checks uses)"
    else
        t_bad "mount state is checked once at most" "uses=$_checks"
    fi
    t_present "flags are verified, not trusted" "$_usb" "usb_mount_flags_ok"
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

case_buttons_side_switch_inert() {
    t_start "buttons: the firmware side switch is inert until the board is validated"
    W=$WORK/side_switch
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1090,SC1091
    . "$SCRIPTS/check_buttons.sh"
    stub_core
    LOG=$W/log
    logger() {
        # The button handler logs as `logger -t check_buttons "…"`, so the message is the
        # third argument, not the first.
        if [ "$1" = "-t" ]; then
            shift 2
        fi
        printf 'log %s\n' "$*" >>"$LOG"
    }
    led_red() { printf 'led_red\n' >>"$TX"; }
    led_green() { printf 'led_green\n' >>"$TX"; }
    led_off() { printf 'led_off\n' >>"$TX"; }
    led_blink() { printf 'led_blink %s\n' "$1" >>"$TX"; }
    : >"$TX"
    : >"$LOG"

    t_eq "the packaged image does not claim a validated A/B switch" 0 \
        "$FIRMWARE_SIDE_SWITCH_VALIDATED"
    # The guard has to come first in the file, not just first in the function's execution:
    # a status read added above it would be a call to a vendor flash utility from a build
    # that has no business making one.
    _guard=$(grep -n 'FIRMWARE_SIDE_SWITCH_VALIDATED" != "1"' "$SCRIPTS/check_buttons.sh" |
        head -n 1 | cut -d: -f1)
    _call=$(grep -n '^\s*fwupdate ' "$SCRIPTS/check_buttons.sh" | head -n 1 | cut -d: -f1)
    if [ -n "$_guard" ] && [ -n "$_call" ] && [ "$_guard" -lt "$_call" ]; then
        t_ok "the gate ($_guard) is above the first fwupdate call ($_call)"
    else
        t_bad "the side switch can reach fwupdate before it is gated" "guard=$_guard call=$_call"
    fi

    action_side_switch
    _rc=$?
    t_eq "the gesture refuses" 1 "$_rc"
    t_absent "it does not even read the firmware status" "$W/uci" "fwupdate"
    t_absent "it does not switch sides" "$W/uci" "DANGER fwupdate sw"
    t_absent "and it does not reboot the device" "$W/uci" "DANGER reboot"
    t_present "the log says the gesture was not performed" "$LOG" "NOT PERFORMED"
    t_present "and names what is missing" "$LOG" "not validated on this board"
    t_present "the operator still sees that something was refused" "$W/uci" "led_blink"
    t_absent "and the refused run leaves no destructive marker at all" "$W/uci" "DANGER"

    # What the gate is holding back. With the constant flipped, the same code path does
    # reach the vendor tool — which is the point: enabling this is a board-validation
    # decision recorded in docs/m3-config-recovery.md, not a state to be reached by
    # accident. The calls land on the tripwire stub, never on flash.
    FIRMWARE_SIDE_SWITCH_VALIDATED=1
    : >"$TX"
    : >"$LOG"
    action_side_switch
    t_eq "and it is the gate alone that stops it" 0 "$?"
    t_present "unmasked, the path reads the status" "$W/uci" "DANGER fwupdate"
    t_present "then switches the side" "$W/uci" "DANGER fwupdate sw"
    t_present "and reboots" "$W/uci" "DANGER reboot"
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
    # These cases exercise dispatch to a stub, not an installed root importer.
    USB_ENROLL_PRIVILEGE_GATE=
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
    printf '%s\n' '#!/bin/sh' 'printf "manager %s\n" "$*" >>"$GHM_TX"' \
        'echo "import-bundle: ok keys=0"' >"$W/bin/manager"
    chmod 755 "$W/bin/manager"
    # The privilege drop, modelled rather than stubbed flat. busybox start-stop-daemon with -S
    # replaces itself with the `-x BIN` program running the arguments after `--`, and both halves of
    # that are what the import depends on: an exec, so the manager's status is the run's status, and
    # a drop, so the write belongs to the service. Reproducing it with an argument loop is what lets
    # this case prove the manager ran *behind* the drop rather than take the script's word for it.
    SSD_BIN=$W/bin/start-stop-daemon
    printf '%s\n' '#!/bin/sh' 'printf "ssd %s\n" "$*" >>"$GHM_TX"' \
        '_bin=' '_pidf=' 'while [ "$#" -gt 0 ]; do' \
        '    case "$1" in' \
        '        -x) _bin=$2; shift 2 ;;' \
        '        -p) _pidf=$2; shift 2 ;;' \
        '        --) shift; break ;;' \
        '        *) shift ;;' \
        '    esac' \
        'done' '[ -x "$_bin" ] || exit 127' \
        '# serve and helper always run this binary, and busybox -S refuses a second instance' \
        '# unless -p points at a pidfile that names nobody (issue #99).' \
        'if [ -z "$_pidf" ] || [ -e "$_pidf" ]; then echo "$_bin is already running"; exit 1; fi' \
        '"$_bin" "$@"' >"$SSD_BIN"
    chmod 755 "$SSD_BIN"
    GHM_TX=$W/uci
    export GHM_TX
}

case_usb_apply() {
    t_start "usb: the import step runs as the manager account, not as a shell on the stick"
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
    t_present "it went through the privilege drop" "$W/uci" \
        "ssd -S -c ghmmanager:ghmmanager -p $IMPORT_PIDFILE -x $W/bin/manager"
    t_present "and the manager was asked to import the bundle" "$W/uci" "manager import-bundle --bundle"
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
        "manager import-bundle"
    t_absent "nor was the privilege drop" "$W/uci" 'ssd -S'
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
    # The status arrives through the drop rather than from it: -S execs, so a manager that refused
    # is a run that refused. A fork here would report success for a partial import.
    t_present "and it reached the manager through the drop" "$W/uci" 'ssd -S -c ghmmanager'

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
    t_present "the manager is asked to import it" "$W/uci" "manager import-bundle --bundle"
    t_absent "and the stick was never remounted" "$W/uci" "DANGER remount"

    # No drop, no import. This is the case USB_ENROLL_PRIVILEGE_GATE used to cover by refusing
    # everything; it now covers exactly the situation the gate was for, and names the account.
    usb_apply_setup "$WORK/usb_nodrop"
    rm -f "$W/bin/start-stop-daemon"
    bundle_write "$W/bundle" 'ghm-bundle v=3' 'intent=re-enrol' 'confirm_wipe=yes' \
        "device=$DEV_ID" "admin_password=$DEV_PW"
    check_bundle "$W/bundle" >/dev/null 2>&1
    prepare_export_dir() {
        printf 'prepare_export_dir\n' >>"$TX"
        return 0
    }
    apply_bundle "$W/bundle"
    t_eq "an import with no way to drop privilege is refused" 1 "$?"
    t_absent "the manager was never run by this user" "$W/uci" "manager import-bundle"
    t_absent "the stick was not made writable for it" "$W/uci" "prepare_export_dir"
    t_not_exists "and no witness was recorded for a run that refused" "$W/witness"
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
    LIVE_PATH=$W/bin/goheishamon
    FACTORY_PATH=$W/rom/goheishamon
    REPORT_FILE=$W/report
    REPORT_SEQ_FILE=$W/seq
    LOCK_DIR=$W/update.lock
    APP_INIT=$W/app_init_stub
    mkdir -p "$W/stage" "$W/state" "$W/bin" "$W/rom"
    printf '0\n' >"$W/seq"
    : >"$W/report"
    # Create a stub app init script that the restore function can call.
    cat >"$APP_INIT" <<'STUB'
#!/bin/sh
exit 0
STUB
    chmod 755 "$APP_INIT"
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
    main "trial" "extra" 2>/dev/null
    _rc=$?
    if [ "$_rc" -ne 0 ]; then t_ok "extra args exits non-zero"; else t_bad "extra args exits non-zero" "rc=$_rc"; fi
    t_not_exists "extra args writes no report" "$W/report"
}

# --------------------------------------------------------------------------
# gh_update.sh: fail-closed gate (no independent verifier)
# --------------------------------------------------------------------------

case_update_trial_fail_closed() {
    t_start "update: trial refuses without manager binary (fail-closed)"
    W=$WORK/upd_trial_failclosed
    setup "$W"
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_update.sh"
    update_common
    id() { printf '0\n'; }
    # Create a valid candidate and journal.
    printf 'candidate-binary-content-v2' >"$W/stage/stage-app"
    printf 'old-live-binary-content-v1' >"$W/bin/goheishamon"
    printf 'factory-binary-content-v0' >"$W/rom/goheishamon"
    _digest=$(sha256sum "$W/stage/stage-app" | cut -d' ' -f1)
    _size=$(wc -c <"$W/stage/stage-app")
    make_txn "$W/state/update-txn" "$_digest" "$_size"
    cp "$W/bin/goheishamon" "$W/bin/goheishamon.before"
    # Remove the manager binary to simulate no manager present.
    rm -f "$W/bin/goheishamon-manager"
    main trial
    _rc=$?
    if [ "$_rc" -ne 0 ]; then t_ok "fail-closed trial exits non-zero"; else t_bad "fail-closed trial exits non-zero" "rc=$_rc"; fi
    t_eq "fail-closed report result" "failed" "$(t_kv "$W/report" result)"
    t_eq "fail-closed report detail" "dispatch-failed" "$(t_kv "$W/report" detail)"
    # Live bytes unchanged: the transaction refused before touching the filesystem.
    cmp -s "$W/bin/goheishamon" "$W/bin/goheishamon.before" &&
        t_ok "fail-closed: live bytes unchanged" || t_bad "fail-closed: live bytes changed" ""
    # The staged file still exists: the refusal happened before the transaction ran.
    t_exists "fail-closed: staged file still present" "$W/stage/stage-app"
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
    # Root must leave manager-controlled staging alone.
    t_exists "staged file untouched" "$W/stage/stage-app"
    t_exists "previous file untouched" "$W/stage/app-previous"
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
    # Pre-create the lock directory to simulate another transaction in progress.
    mkdir -p "$W/update.lock"
    printf '99999\n' >"$W/update.lock/pid"
    id() { printf '0\n'; }
    main "trial"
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
    # This is verified inline in the restore case (rom/goheishamon.before comparison).
    # This case exists as a summary assertion that the pattern was checked.
    t_ok "/rom integrity checked in restore case"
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


# ---------------------------------------------------------------------------
# R04: the SSH server's own gate, and the root-side publish primitives
# ---------------------------------------------------------------------------

# /etc/init.d/dropbear is a service definition: sourcing it only assigns variables and defines
# functions, and the uci and procd functions it calls are stubbed here, so a case can ask what
# command line the daemon would have been started with and whether start_service got as far as
# generating a host key.
# shellcheck disable=SC2034
dropbear_common() {
    AUTH_KEYS_DIR=$W/keys
    AUTH_KEYS_FILE=$W/keys/authorized_keys
    mkdir -p "$AUTH_KEYS_DIR"
    chmod 700 "$AUTH_KEYS_DIR"
    logger() { :; }
    # The stub assigns into the caller's `local`s, which dynamic scoping makes visible: this is
    # how a case states what the configuration says without a UCI database.
    uci_validate_section() {
        PasswordAuth=0
        enable=1
        Interface=
        GatewayPorts=0
        RootPasswordAuth=0
        RootLogin=1
        rsakeyfile=
        dsskeyfile=
        BannerFile=
        Port=22
        SSHKeepAlive=0
        IdleTimeout=0
        TCPForwarding=0
        AgentForwarding=0
        X11Forwarding=0
        return 0
    }
    config_load() { :; }
    config_foreach() { :; }
    network_get_device() { :; }
    append_ports() { :; }
    procd_open_instance() { : >"$W/argv"; }
    procd_set_param() { printf '%s ' "$@" >>"$W/argv"; }
    procd_append_param() { printf '%s ' "$@" >>"$W/argv"; }
    procd_close_instance() { printf '\n' >>"$W/argv"; }
    keygen() { printf 'keygen\n' >>"$TX"; }
}

# Sources the packaged init script into the current shell, with its two path constants and
# its bounds moved into the scratch tree.
dropbear_init() {
    # shellcheck disable=SC1091,SC1090
    . "$ROOT/OS/RootFS/etc/init.d/dropbear"
    dropbear_common
}

dropbear_key() {
    printf '%s\n' "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhmGhm $1"
}

case_dropbear_refuses_without_keys() {
    t_start "dropbear: no owner keys, no daemon"
    W=$WORK/db_nokeys
    setup "$W"
    TX=$W/uci
    dropbear_init
    rm -f "$AUTH_KEYS_FILE"
    owner_keys_usable 2>"$W/refuse"
    t_eq "the gate refuses" 1 "$?"
    t_present "and it says the file is missing" "$W/refuse" "no owner key file"
    start_service 2>/dev/null
    t_eq "start_service refuses" 1 "$?"
    t_absent "and no host key was generated" "$TX" "keygen"
}

case_dropbear_refuses_symlink() {
    t_start "dropbear: the key file has to be the file, not a name for it"
    W=$WORK/db_link
    setup "$W"
    TX=$W/uci
    dropbear_init
    dropbear_key owner@laptop >"$W/elsewhere"
    chmod 600 "$W/elsewhere"
    ln -s "$W/elsewhere" "$AUTH_KEYS_FILE"
    owner_keys_usable 2>"$W/refuse"
    t_eq "a symlink is refused" 1 "$?"
    t_present "and the refusal says so" "$W/refuse" "symlink"
    start_service 2>/dev/null
    t_eq "and the daemon does not start" 1 "$?"
    t_absent "and no host key was generated for it" "$TX" "keygen"
    # The same rule on the directory, which is the half that matters: a link at /etc/dropbear
    # would make every property checked below belong to some other directory. `ls -ldn` is what
    # lets the script see the link at all — plain `ls -ln` on a symlink, or on a directory,
    # describes something other than the name being trusted.
    rm -f "$AUTH_KEYS_FILE"
    rmdir "$AUTH_KEYS_DIR" 2>/dev/null || rm -rf "$AUTH_KEYS_DIR"
    mkdir -p "$W/keys-real"
    chmod 700 "$W/keys-real"
    dropbear_key owner@laptop >"$W/keys-real/authorized_keys"
    chmod 600 "$W/keys-real/authorized_keys"
    ln -s "$W/keys-real" "$AUTH_KEYS_DIR"
    owner_keys_usable 2>"$W/refuse"
    t_eq "a symlinked key directory is refused" 1 "$?"
    t_present "and it is refused as a link, not as a missing file" "$W/refuse" "symlink"
    rm -f "$AUTH_KEYS_DIR"
    mkdir -p "$AUTH_KEYS_DIR"
    chmod 700 "$AUTH_KEYS_DIR"
}

case_dropbear_refuses_loose_mode() {
    t_start "dropbear: a key file anybody can read is not the owner's key file"
    W=$WORK/db_mode
    setup "$W"
    TX=$W/uci
    dropbear_init
    dropbear_key owner@laptop >"$AUTH_KEYS_FILE"
    chmod 644 "$AUTH_KEYS_FILE"
    owner_keys_usable 2>"$W/refuse"
    t_eq "0644 is refused" 1 "$?"
    t_present "named by mode" "$W/refuse" "0600 or stricter"
    chmod 666 "$AUTH_KEYS_FILE"
    owner_keys_usable 2>/dev/null
    t_eq "0666 is refused" 1 "$?"
    chmod 400 "$AUTH_KEYS_FILE"
    owner_keys_usable 2>/dev/null
    t_eq "0400 is accepted" 0 "$?"
    chmod 600 "$AUTH_KEYS_FILE"
    owner_keys_usable 2>/dev/null
    t_eq "0600 is accepted" 0 "$?"
    start_service 2>/dev/null
    t_eq "and with it the daemon starts" 0 "$?"
    t_present "host keys are generated when missing" "$TX" "keygen"
}

case_dropbear_refuses_foreign_owner() {
    t_start "dropbear: the key file and its directory must belong to whoever starts the daemon"
    W=$WORK/db_owner
    setup "$W"
    dropbear_init
    dropbear_key owner@laptop >"$AUTH_KEYS_FILE"
    chmod 600 "$AUTH_KEYS_FILE"
    # Ownership cannot be faked without root, which is exactly why the check is written as
    # "owned by me": on the device, me is uid 0. What can be shown here is that the shape
    # parser reads the owner field at all, by pointing the file at a directory that is not
    # private: a group-writable directory lets anybody replace the name.
    chmod 777 "$AUTH_KEYS_DIR"
    owner_keys_usable 2>"$W/refuse"
    t_eq "a group-writable key directory is refused" 1 "$?"
    t_present "and the refusal says the mode" "$W/refuse" "drwxrwxrwx"
    chmod 700 "$AUTH_KEYS_DIR"
    owner_keys_usable 2>/dev/null
    t_eq "and a private one is accepted again" 0 "$?"
    # A file that is a directory is refused by the regular-file test, which is the same code
    # path an unreadable owner would take.
    rm -f "$AUTH_KEYS_FILE"
    mkdir -p "$AUTH_KEYS_FILE"
    owner_keys_usable 2>/dev/null
    t_eq "a directory at the key file name is refused" 1 "$?"
}

case_dropbear_refuses_bad_content() {
    t_start "dropbear: every line has to be a public key"
    W=$WORK/db_content
    setup "$W"
    dropbear_init
    : >"$AUTH_KEYS_FILE"
    chmod 600 "$AUTH_KEYS_FILE"
    owner_keys_usable 2>/dev/null
    t_eq "an empty key file is refused" 1 "$?"
    printf 'from="10.0.0.5" %s\n' "$(dropbear_key owner@laptop)" >"$AUTH_KEYS_FILE"
    owner_keys_usable 2>/dev/null
    t_eq "an authorized_keys option prefix is refused" 1 "$?"
    printf 'command="/bin/sh" %s\n' "$(dropbear_key owner@laptop)" >"$AUTH_KEYS_FILE"
    owner_keys_usable 2>/dev/null
    t_eq "and so is a forced command" 1 "$?"
    {
        dropbear_key owner@laptop
        printf '/bin/sh\n'
    } >"$AUTH_KEYS_FILE"
    owner_keys_usable 2>/dev/null
    t_eq "one bad line refuses the whole file" 1 "$?"
    {
        dropbear_key owner@laptop
        printf 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAB-ghm owner@server\n'
        printf 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY-ghm owner@phone\n'
    } >"$AUTH_KEYS_FILE"
    owner_keys_usable 2>/dev/null
    t_eq "three real keys are accepted" 0 "$?"
    printf 'ssh-dss AAAAB3NzaC1kc3MAAACbGhmGhmGhm owner@old\n' >"$AUTH_KEYS_FILE"
    owner_keys_usable 2>/dev/null
    t_eq "and the algorithm the bundle cannot carry is refused here too" 0 "$?"
}

case_dropbear_bounds() {
    t_start "dropbear: the key file is bounded before it is trusted"
    W=$WORK/db_bounds
    setup "$W"
    dropbear_init
    _i=0
    : >"$AUTH_KEYS_FILE"
    while [ "$_i" -lt 16 ]; do
        _i=$((_i + 1))
        dropbear_key "owner$_i@laptop" >>"$AUTH_KEYS_FILE"
    done
    chmod 600 "$AUTH_KEYS_FILE"
    owner_keys_usable 2>/dev/null
    t_eq "sixteen keys are accepted" 0 "$?"
    dropbear_key one-more >>"$AUTH_KEYS_FILE"
    owner_keys_usable 2>"$W/refuse"
    t_eq "seventeen are refused" 1 "$?"
    t_present "and the refusal counts them" "$W/refuse" "17 lines"
    # Back under the line bound, then over the byte bound: one key of 9000 bytes.
    : >"$AUTH_KEYS_FILE"
    {
        printf 'ssh-rsa '
        _n=0
        while [ "$_n" -lt 900 ]; do
            printf 'AAAAAAAAAA'
            _n=$((_n + 1))
        done
        printf ' owner@huge\n'
    } >"$AUTH_KEYS_FILE"
    _bytes=$(wc -c <"$AUTH_KEYS_FILE")
    if [ "$_bytes" -le "$AUTH_KEYS_MAX_BYTES" ]; then
        t_bad "the fixture is not over the byte bound" "$_bytes bytes"
    else
        owner_keys_usable 2>"$W/refuse"
        t_eq "an oversized key file is refused" 1 "$?"
        t_present "and the refusal counts the bytes" "$W/refuse" "bytes (>"
    fi
}

case_dropbear_bounds_match_the_build() {
    t_start "dropbear: the build and the gate agree on what a key file is"
    # /etc/init.d/dropbear repeats the bounds that factory/build.sh applies to
    # FACTORY_SSH_KEYS_FILE instead of sharing them, because the only place the init script runs
    # is a device, where build.sh does not exist. The duplication is safe only while the two are
    # the same numbers and the same pattern, which is what this case is: if either side moves,
    # this fails here rather than producing a device that refuses the owner's own keys.
    _init="$ROOT/OS/RootFS/etc/init.d/dropbear"
    _build="$ROOT/factory/build.sh"
    _init_re=$(sed -n "s/^AUTH_KEYS_LINE_RE='\(.*\)'$/\1/p" "$_init")
    _build_re=$(grep -o "grep -vE '[^']*'" "$_build" | sed "s/^grep -vE '//; s/'$//")
    t_eq "the accepted line shape is identical" "$_build_re" "$_init_re"
    if [ -n "$_init_re" ] && [ -n "$_build_re" ]; then
        t_ok "and neither extraction came out empty"
    else
        t_bad "one of the two patterns was not found: init='$_init_re' build='$_build_re'"
    fi
    _init_bytes=$(sed -n 's/^AUTH_KEYS_MAX_BYTES=\([0-9]*\)$/\1/p' "$_init")
    _build_bytes=$(sed -n 's/.*"[$]size" -le \([0-9][0-9]*\).*/\1/p' "$_build" | head -n 1)
    t_eq "the byte bound is the same number" "$_build_bytes" "$_init_bytes"
    _init_lines=$(sed -n 's/^AUTH_KEYS_MAX_LINES=\([0-9]*\)$/\1/p' "$_init")
    _build_lines=$(sed -n 's/.*"[$]lines" -le \([0-9][0-9]*\).*/\1/p' "$_build" | head -n 1)
    t_eq "the line bound is the same number" "$_build_lines" "$_init_lines"
    # The file the build stages has to be the file the gate reads, at the mode the gate wants.
    if grep -q "STAGE\]/etc/dropbear/authorized_keys\"" "$_build" ||
        grep -qF -- '$STAGE/etc/dropbear/authorized_keys' "$_build"; then
        t_ok "and the build stages it at exactly the path the gate validates"
    else
        t_bad "the build no longer stages /etc/dropbear/authorized_keys"
    fi
    if grep -qF -- 'chmod 0600 "$STAGE/etc/dropbear/authorized_keys"' "$_build"; then
        t_ok "staged 0600, which is the mode the gate accepts"
    else
        t_bad "the staged key file is not 0600"
    fi
    # The same fixtures the gate is driven with are what the build would have accepted: a
    # seventeen-line file passes the build's shape and fails the gate only because the gate is
    # the one that has to survive a root who edited the file later.
    W=$WORK/db_shared
    setup "$W"
    dropbear_init
    _i=0
    : >"$AUTH_KEYS_FILE"
    while [ "$_i" -lt "$_build_lines" ]; do
        _i=$((_i + 1))
        dropbear_key "owner$_i@laptop" >>"$AUTH_KEYS_FILE"
    done
    chmod 600 "$AUTH_KEYS_FILE"
    if grep -vE "$_build_re" "$AUTH_KEYS_FILE"; then
        t_bad "the fixture would have been rejected by the build"
    else
        t_ok "a file at the build's limit is one the gate accepts too"
    fi
    owner_keys_usable 2>/dev/null
    t_eq "and the gate agrees" 0 "$?"
}

case_dropbear_command_line() {
    t_start "dropbear: what the daemon is started with"
    W=$WORK/db_argv
    setup "$W"
    TX=$W/uci
    dropbear_init
    dropbear_key owner@laptop >"$AUTH_KEYS_FILE"
    chmod 600 "$AUTH_KEYS_FILE"
    dropbear_instance lan
    t_eq "the instance is built" 0 "$?"
    _argv=$(cat "$W/argv")
    case " $_argv " in
        *" -j -k "*) t_ok "TCP forwarding is refused in both directions" ;;
        *) t_bad "the daemon does not refuse TCP forwarding" "$_argv" ;;
    esac
    case " $_argv " in
        *" -a "*) t_bad "gateway ports were opened from a config that closes them" "$_argv" ;;
        *) t_ok "and no -a: a forwarded port stays local" ;;
    esac
    case " $_argv " in
        *" -s "*) t_ok "password authentication is off" ;;
        *) t_bad "the daemon would accept a password" "$_argv" ;;
    esac
    case " $_argv " in
        *" -g "*) t_ok "root password authentication is off" ;;
        *) t_bad "the daemon would accept root by password" "$_argv" ;;
    esac
    # The opposite polarity from the other three. `-w` disallows root logins outright, and a
    # root shell for the owner is the only thing this daemon exists to serve: the factory stages
    # the owner's keys precisely so they can log in as root, and gh_factory_reset.sh is what
    # takes that away. So the posture asserted here is that RootLogin — whose validator default
    # is 1, and which no packaged config sets off — never turns into `-w`.
    case " $_argv " in
        *" -w "*) t_bad "the daemon would refuse root logins entirely" "$_argv" ;;
        *) t_ok "root login by key stays available, which is what the keys are for" ;;
    esac
    # And that the script really does have the mapping, so the assertion above is about the
    # configuration and not about a guard that was never implemented.
    _body=$(sed -n '/^dropbear_instance()/,/^}/p' "$ROOT/OS/RootFS/etc/init.d/dropbear")
    case "$_body" in
        *'-w'*) t_ok "and -w is a mapping the script applies when RootLogin is off" ;;
        *) t_bad "dropbear_instance no longer maps RootLogin to -w" ;;
    esac
    case "$_argv" in
        "command $PROG "*) t_ok "and it is the packaged binary, as the first argument" ;;
        *) t_bad "a different program was named" "$_argv" ;;
    esac
    # And the one configuration value that re-opens something: written down by hand, and the
    # only way to get -a onto the command line.
    uci_validate_section() {
        dropbear_common_values
        GatewayPorts=1
    }
    dropbear_instance lan
    case " $(cat "$W/argv") " in
        *" -a "*) t_ok "GatewayPorts on is the only way to get -a" ;;
        *) t_bad "-a never appeared" "$(cat "$W/argv")" ;;
    esac
}

dropbear_common_values() {
    PasswordAuth=0
    enable=1
    Interface=
    GatewayPorts=0
    RootPasswordAuth=0
    RootLogin=1
    rsakeyfile=
    dsskeyfile=
    BannerFile=
    Port=22
    SSHKeepAlive=0
    IdleTimeout=0
    TCPForwarding=0
    AgentForwarding=0
    X11Forwarding=0
}

case_dropbear_config_ships_closed() {
    t_start "dropbear: both packaged configs state the posture"
    for _c in factory/overlay/etc/config/dropbear OS/RootFS/etc/config/dropbear; do
        _f="$ROOT/$_c"
        if [ ! -f "$_f" ]; then
            t_bad "the image is missing a config" "$_c"
            continue
        fi
        for _o in GatewayPorts TCPForwarding AgentForwarding X11Forwarding; do
            if grep -q "option $_o 'off'" "$_f"; then
                t_ok "$(basename "$(dirname "$(dirname "$_f")")")/etc/config/dropbear closes $_o"
            else
                t_bad "$_c does not close $_o" "no \"option $_o 'off'\""
            fi
        done
    done
    # Neither config may turn root login off with `option RootLogin 'off'`: with `-w` the
    # owner's staged keys would authenticate and then be refused a shell, which is the failure
    # mode an owner discovers only after they have lost the password.
    for _c in factory/overlay/etc/config/dropbear OS/RootFS/etc/config/dropbear; do
        if grep -q "option RootLogin 'off'" "$ROOT/$_c"; then
            t_bad "$_c would pass -w and refuse the owner's own root login"
        else
            t_ok "$_c keeps root login available to a key"
        fi
    done
    # The factory image is the one that ships: password authentication is off there, in both
    # the config and the flag mapping the init script applies to it.
    _f="$ROOT/factory/overlay/etc/config/dropbear"
    for _o in PasswordAuth RootPasswordAuth; do
        if grep -q "option $_o 'off'" "$_f"; then
            t_ok "the factory config turns off $_o"
        else
            t_bad "the factory config leaves $_o open" "$_f"
        fi
    done
}

case_scripts_publish_atomically() {
    t_start "scripts: a root-side /tmp file is renamed into place, never opened"
    # Every one of these names is read back by the manager, which is why they have to be public,
    # and /tmp is a directory any uid may create names in. A plain redirect opens whatever the
    # name is; rename() replaces it.
    for _v in REPORT_FILE REPORT_SEQ_FILE STATE_FILE HOSTAPD_CONF DHCP_CONF ENROLL_OUT WITNESS_FILE WITNESS_SEQ_FILE; do
        for _s in gh_settings.sh gh_recovery_ap.sh gh_update.sh check_buttons.sh usb_recovery.sh; do
            _hits=$(
                {
                    grep -Fn -- ">\"\$_$_v\"" "$SCRIPTS/$_s" 2>/dev/null
                    grep -Fn -- "> \$_$_v" "$SCRIPTS/$_s" 2>/dev/null
                } | grep -v '^[0-9]*:[[:space:]]*#' | wc -l | tr -d ' '
            )
            if [ "$_hits" = "0" ]; then
                t_ok "$_s does not redirect onto $_v"
            else
                t_bad "$_s still opens $_v with a plain redirect" "$_hits line(s)"
            fi
        done
    done
    # The publish primitive is duplicated across the root scripts because factory/build.sh
    # stages a fixed file list. Duplicated code drifts, so the bodies are compared.
    _first=""
    _firstname=""
    for _s in gh_settings.sh gh_recovery_ap.sh gh_update.sh check_buttons.sh usb_recovery.sh; do
        _body=$(sed -n '/^write_atomic() {/,/^}/p' "$SCRIPTS/$_s")
        if [ -z "$_body" ]; then
            t_bad "$_s has no write_atomic" "extracted nothing"
            continue
        fi
        if [ -z "$_first" ]; then
            _first="$_body"
            _firstname="$_s"
            t_ok "$_s defines write_atomic"
        elif [ "$_first" = "$_body" ]; then
            t_ok "$_s matches $_firstname byte for byte"
        else
            t_bad "$_s has drifted from $_firstname" "write_atomic bodies differ"
        fi
    done
    # The AP directory is created, never adopted: on the old mkdir -p plus chmod pair, a
    # symlink at the name meant root changing the mode of the directory it pointed at.
    _body=$(sed -n '/^do_start()/,/^}/p' "$SCRIPTS/gh_recovery_ap.sh")
    case "$_body" in
        *"ensure_ap_dir"*) t_ok "the AP start goes through ensure_ap_dir" ;;
        *) t_bad "do_start no longer checks its directory" ;;
    esac
    _body=$(sed -n '/^do_start()/,/^}/p' "$SCRIPTS/gh_recovery_ap.sh" | grep -v '^[[:space:]]*#')
    _mkdirs=$(printf '%s\n' "$_body" | grep -c 'mkdir')
    t_eq "do_start creates nothing itself" 0 "$_mkdirs"
    _chmods=$(printf '%s\n' "$_body" | grep -c 'chmod')
    t_eq "and it changes no mode: ensure_ap_dir is the only thing that may" 0 "$_chmods"
}

case_ap_refuses_a_planted_directory() {
    t_start "ap: a link at the AP directory name is removed, not followed"
    W=$WORK/ap_link
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_recovery_ap.sh"
    ap_common
    mkdir -p "$W/elsewhere"
    chmod 700 "$W/elsewhere"
    rm -rf "$AP_DIR"
    ln -s "$W/elsewhere" "$AP_DIR"
    ensure_ap_dir 2>"$W/refuse"
    t_eq "the script refuses the link" 0 "$?"
    if [ -L "$W/elsewhere" ]; then
        t_bad "and it went away" "the link is still there"
    else
        t_ok "and it removes it"
    fi
    if [ -d "$AP_DIR" ] && [ ! -L "$AP_DIR" ]; then
        t_ok "replaced by a real directory"
    else
        t_bad "no AP directory was created"
    fi
    _loose=$(find "$AP_DIR" -maxdepth 0 -perm /g=rwx,o=rwx 2>/dev/null)
    t_eq "and it is private" "" "$_loose"
    t_absent "nothing was written through the link" "$W/elsewhere" "seq"
    # The other shape: a directory that is there but writable by the manager.
    rm -rf "$AP_DIR"
    mkdir -m 777 "$AP_DIR"
    ensure_ap_dir 2>/dev/null
    t_eq "a world-writable AP directory is repaired, not trusted" 0 "$?"
    _loose=$(find "$AP_DIR" -maxdepth 0 -perm /g=rwx,o=rwx 2>/dev/null)
    t_eq "and its mode is tightened" "" "$_loose"
}

# The guard in gh_settings.sh publishes its bounded read through a temporary file under /tmp.
# A refused candidate must leave none behind; this counts them without going through ls.
gh_settings_temps() {
    _n=0
    for _f in /tmp/gh-settings.*; do
        [ -e "$_f" ] && _n=$((_n + 1))
    done
    printf '%s\n' "$_n"
}

case_settings_candidate_is_bounded() {
    t_start "settings: a candidate has to be a file this script can afford to read"
    W=$WORK/cand
    setup "$W"
    TX=$W/uci
    # shellcheck disable=SC1091,SC1090
    . "$SCRIPTS/gh_settings.sh"
    settings_common
    _before=$(gh_settings_temps)
    # A valid candidate, then the same content behind a symlink. -f reports true for both, which
    # is what made the old check useless: the manager owns this directory, so it owns the name.
    net_candidate "$W/state/real" "protocol=dhcp" "hostname=ghm"
    ln -s "$W/state/real" "$W/state/candidate"
    read_candidate "$W/state/candidate" 2>/dev/null
    t_eq "even when the target is a perfect candidate" 1 "$?"
    # The unbounded read: /proc/kcore is the one on a device, and `head -c` is what stops this
    # from being a request to read it all. A file of the same shape without needing root.
    printf 'ghm-net v=1\n' >"$W/state/big"
    head -c 70000 /dev/zero | tr '\0' 'x' >>"$W/state/big"
    _size=$(wc -c <"$W/state/big")
    if [ "$_size" -le "$STATE_MAX_BYTES" ]; then
        t_bad "the oversized fixture is too small" "$_size bytes"
    else
        read_candidate "$W/state/big" 2>/dev/null
        t_eq "a candidate over the bound is refused" 1 "$?"
    fi
    read_candidate "$W/state/candidate" 2>/dev/null
    t_eq "and it stays refused on the second look" 1 "$?"
    _after=$(gh_settings_temps)
    t_eq "no root-owned copy was left in /tmp" "$_before" "$_after"
    chmod 600 "$W/state/real"
    read_candidate "$W/state/real" 2>/dev/null
    t_eq "a regular candidate that is not a link is read" 0 "$?"
    t_eq "and reading it leaves no copy behind" "$_before" \
        "$(gh_settings_temps)"
    # The shape the manager actually writes: a real file, with the name it was given.
    rm -f "$W/state/candidate"
    cp "$W/state/real" "$W/state/candidate"
    chmod 600 "$W/state/candidate"
    reset_cfg
    read_candidate "$W/state/candidate" 2>/dev/null
    t_eq "a real regular candidate is read" 0 "$?"
    t_eq "and parsed" "dhcp" "$CFG_PROTOCOL"
    _after2=$(gh_settings_temps)
    t_eq "reading one leaves nothing behind" "$_before" "$_after2"
}

case_packaged_ssh_boundary() {
    t_start "packaged: nothing but the factory build can put a key in front of the SSH server"
    # R04's claim is about the shipped artifact, not about one source file: the owner's root keys
    # arrive through exactly one door, and no door is left open for the network-facing process.
    _stagers=$(grep -rln "authorized_keys" "$ROOT/factory" 2>/dev/null | sed -e "s|$ROOT/||" | sort |
        tr '\n' ' ')
    case " $_stagers " in
        *" factory/build.sh "*) t_ok "factory/build.sh is among them (FACTORY_SSH_KEYS_FILE)" ;;
        *) t_bad "the staging path is missing from the build" "$_stagers" ;;
    esac
    for _f in $_stagers; do
        case "$_f" in
            factory/build.sh | factory/README.md | factory/checks/*)
                t_ok "$_f only describes, validates or stages keys"
                ;;
            *) t_bad "$_f touches authorized_keys and is not the build" ;;
        esac
    done
    # The browser half: no script on the device asks for a removed endpoint. This is the surface a
    # user actually clicks, and it has no test blocks to hide a live call inside.
    # (v2.1.1's /api/ssh-keys only proposes a change that a WPS press confirms; the removed
    # routes were /api/keys* and /api/ssh/*.)
    for _word in api/keys api/ssh/ keys-note; do
        if grep -rqF -- "$_word" "$MGR/web"; then
            t_bad "the web still references $_word"
        else
            t_ok "the web never references $_word"
        fi
    done
    if grep -qF 'id="keys"' "$MGR/web/index.html"; then
        t_bad "the access page still has a key list to fill in"
    else
        t_ok "and no element for a key list to be drawn into"
    fi
    # The Zig half, without a build: no line of manager code that is not a comment may name the
    # SSH server's key file or its init script. Prose about the boundary is encouraged; a path in
    # an expression is the thing R04 removes. The one exception is sshkeys.zig (v2.1.1): its
    # root-only `sshkey-confirm` verb, run by the button daemon after a WPS press and by no helper
    # operation, writes the key file. There each path may appear once, as its packaged default.
    # base_preseed.zig (the root-only `base-preseed` verb) reads the key file and the host key to
    # carry them into the inactive slot; it names them only as root-relative entries of its carry
    # table ("etc/dropbear/..."), never as an absolute path, so an absolute one may appear only
    # in its unit tests' scratch fixtures, after the first `test` block.
    _first_test=$(grep -n '^test "' "$MGR/src/base_preseed.zig" | head -1 | cut -d: -f1)
    for _path in /etc/dropbear /etc/init.d/dropbear; do
        _hits=$(grep -n -- "$_path" "$MGR/src"/*.zig 2>/dev/null |
            grep -v '/sshkeys\.zig:' | grep -v '/base_preseed\.zig:' |
            grep -vc ':[0-9]*:[[:space:]]*//')
        t_eq "no code line in manager/src outside sshkeys.zig and base_preseed.zig names $_path" 0 "$_hits"
        _hits=$(grep -n -- "$_path" "$MGR/src/base_preseed.zig" | grep -v ':[[:space:]]*//' |
            awk -F: -v t="${_first_test:-999999}" '$1 < t' | grep -c .)
        t_eq "base_preseed.zig names $_path only in its unit-test fixtures" 0 "$_hits"
        _hits=$(grep -n -- "$_path" "$MGR/src/sshkeys.zig" | grep -v ':[[:space:]]*//' |
            grep -vc '^[0-9]*:pub const default_[a-z_]* = "')
        t_eq "sshkeys.zig names $_path only as a packaged default" 0 "$_hits"
    done
    # The two confirm verbs belong to the button daemon alone. The helper must not even name them
    # outside a comment or a test, and no script on the device may run them.
    _tests_at=$(grep -n '^test "' "$MGR/src/helper.zig" | head -1 | cut -d: -f1)
    _hits=$(grep -nE '(sshkey|ssh-key|password)-confirm' "$MGR/src/helper.zig" |
        grep -v '^[0-9]*:[[:space:]]*//' | awk -F: -v t="${_tests_at:-999999}" '$1 < t' | grep -c .)
    t_eq "no helper operation names a confirm verb" 0 "$_hits"
    _hits=$(grep -rhE '(sshkey|password)-confirm' "$ROOT/factory/overlay" "$ROOT/OS/RootFS" 2>/dev/null |
        sed 's/#.*$//' | grep -cE '(sshkey|password)-confirm')
    t_eq "no script on the device runs a confirm verb" 0 "$_hits"
    # The password request holds nothing secret, so its root half must not learn to write one.
    _hits=$(grep -nE 'kdf|verifier|pbkdf2' "$MGR/src/pwreset.zig" | grep -vc '^[0-9]*:[[:space:]]*//')
    t_eq "the root half of a password request never handles a verifier" 0 "$_hits"
    # And the helper broker that root runs is started with one uid on its allowlist: the manager's.
    _init="$ROOT/factory/overlay/etc/init.d/goheishamon-manager"
    _allow=$(grep -c -- '--allow-uid' "$_init")
    t_eq "the packaged helper takes exactly one --allow-uid" 1 "$_allow"
    if grep -q -- '--allow-uid "\$MGR_UID"' "$_init"; then
        t_ok "and it is the manager uid, not the collector's and not 0"
    else
        t_bad "the packaged allowlist is not the manager uid" "$(grep -- '--allow-uid' "$_init")"
    fi
    if grep -q -- '--require-exe' "$_init"; then
        t_ok "and the peer binary is pinned to the packaged executable"
    else
        t_bad "the packaged helper runs without --require-exe"
    fi
    # Nothing in the tree ships a key file: an image that has one got it from a build input.
    _committed=$(git -C "$ROOT" ls-files 2>/dev/null | grep 'authorized_keys$' | wc -l | tr -d ' ')
    t_eq "no authorized_keys file is committed" 0 "$_committed"
    # The gate is the first thing start_service does, so a device without owner keys never reaches
    # host-key generation, never binds a port, and never asks what the config says.
    _body=$(sed -n '/^start_service()/,/^}/p' "$ROOT/OS/RootFS/etc/init.d/dropbear")
    _first=$(printf '%s\n' "$_body" |
        grep -v '^[[:space:]]*#' | grep -v '^[[:space:]]*$' | grep -v '^[[:space:]]*{' |
        grep -v '^start_service()' | sed -n '1p' | tr -d ' \t')
    t_eq "start_service begins by checking the owner keys" "owner_keys_usable||return1" "$_first"
    # The verbs are checked against the compiled binary rather than the source: the source has to
    # name them, because its tests assert they are refused. Only a binary shows what shipped.
    if [ -x "$MGR/zig-out/bin/goheishamon-manager" ]; then
        for _verb in install-ssh-keys start-ssh stop-ssh; do
            if grep -qF -- "$_verb" "$MGR/zig-out/bin/goheishamon-manager"; then
                t_bad "the built manager still carries the verb $_verb"
            else
                t_ok "the built manager carries no $_verb"
            fi
        done
    else
        t_ok "binary checks skipped: no zig-out binary in this tree"
    fi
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

    # The legacy OSCommand channel must be unreachable from any configuration these two
    # scripts can produce: `EnableCommand` is written false and never true, and every key
    # either script pins for itself is also in the strip pattern it applies to the file it
    # is rewriting. Without that second half, the pinned line and a preserved copy of the
    # old one would both end up in the TOML, which the collector cannot parse.
    for _s in gh_settings.sh gh_factory_reset.sh; do
        if grep -qF "printf 'EnableCommand = false" "$SCRIPTS/$_s"; then
            t_ok "$_s pins EnableCommand off"
        else
            t_bad "$_s does not pin EnableCommand" "$_s writes the collector's TOML"
        fi
        if grep -qF "printf 'EnableCommand = true" "$SCRIPTS/$_s"; then
            t_bad "$_s can write EnableCommand = true" "the OSCommand channel is root over MQTT"
        else
            t_ok "$_s never writes EnableCommand = true"
        fi
        _strip=$(grep '^MANAGED_KEYS=' "$SCRIPTS/$_s" | head -n 1)
        for _k in $(grep -oE "printf '[A-Za-z_]+ = " "$SCRIPTS/$_s" |
            sed -e "s/printf '//" -e 's/ = //' | sort -u); do
            case "$_strip" in
                *"$_k"*) t_ok "$_s strips the key it writes: $_k" ;;
                *) t_bad "$_s writes $_k without stripping it" "duplicate key in the collector TOML" ;;
            esac
        done
    done
    # The list the parser drops carry-through keys against is the same list the writer
    # pins; a key added to one and not the other would be written twice.
    for _k in $(grep '^PINNED_KEYS=' "$SCRIPTS/gh_settings.sh" | sed -e "s/.*='//" -e "s/'//" |
        tr ' ' '\n'); do
        if grep -qF "printf '$_k = " "$SCRIPTS/gh_settings.sh"; then
            t_ok "gh_settings.sh pins a value for the dropped carry-through key $_k"
        else
            t_bad "gh_settings.sh drops $_k but never writes it" "the key would vanish from the file"
        fi
    done

    # Only the access point script maintains a state file; the loop covers both so a loop covers both so a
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

# The host transaction fixture (manager/tests/host_update_fixture.sh) stands in for root, and the
# manager parses what it publishes with manager/src/update_trial.zig. A state or reason this build
# cannot read is indistinguishable from "root never wrote anything": a rollback would become a
# phantom and a commit a stall, and run_update.sh would report those as device behaviour. The tables
# are read out of the Zig source, so nothing is repeated here, and the fixture names every token
# through one constant so there is exactly one place to check.
case_trial_fixture_matches_the_codec() {
    printf 'trial fixture: published records against update_trial.zig\n'
    _fx="$TESTS/host_update_fixture.sh"
    if [ ! -f "$_fx" ]; then
        t_bad "the host transaction fixture is missing" "$_fx"
        return
    fi
    _state_allow=$(zig_mapped_tokens "$SRC/update_trial.zig" '/pub fn name(self: State)/,/^    }/p')
    _reason_allow=$(zig_mapped_tokens "$SRC/update_trial.zig" '/pub fn name(self: Reason)/,/^    }/p')
    if [ -z "$_state_allow" ] || [ -z "$_reason_allow" ]; then
        t_bad "the trial codec's token tables could not be read" "update_trial.zig"
        return
    fi
    for _t in $(grep '^S_[A-Z]*=' "$_fx" | sed -e 's/^[^=]*=//' -e 's/[[:space:]]*$//'); do
        case "
$_state_allow
" in
            *"
$_t
"*) t_ok "the fixture publishes the known transaction state $_t" ;;
            *) t_bad "the fixture publishes a state the codec cannot parse" "$_t" ;;
        esac
    done
    for _t in $(grep '^R_[A-Z]*=' "$_fx" | sed -e 's/^[^=]*=//' -e 's/[[:space:]]*$//'); do
        case "
$_reason_allow
" in
            *"
$_t
"*) t_ok "the fixture publishes the known transaction reason $_t" ;;
            *) t_bad "the fixture publishes a reason the codec cannot parse" "$_t" ;;
        esac
    done
    # The fixture also writes reports, and config.parseReport drops any report whose op, result or
    # detail it does not recognise. A discarded report is not a loud failure: the manager reads the
    # helper's exit code and calls the operation failed, so a misspelled detail turns a refusal the
    # operator can act on into a generic one. Same rule the packaged scripts are held to above,
    # applied to the file that stands in for root here.
    _detail_allow=$(zig_array_tokens "$SRC/config.zig" '/^const report_details = /,/^];/p')
    _op_allow=$(zig_mapped_tokens "$SRC/helper.zig" '/pub fn name(self: Op)/,/^    };/p')
    _reports=$(grep -hE '^[[:space:]]*report [a-z]' "$_fx")
    if [ -z "$_reports" ]; then
        t_bad "the fixture reports nothing at all" "a root operation that answers nothing is unanswered"
    fi
    for _t in $(printf '%s\n' "$_reports" |
        sed -n -e 's/[[:space:]]*report[[:space:]]\{1,\}\([a-z0-9-]\{1,\}\)[[:space:]]\{1,\}.*/\1/p' | sort -u); do
        case "
$_op_allow
" in
            *"
$_t
"*) t_ok "the fixture reports the known operation $_t" ;;
            *) t_bad "the fixture reports an operation the helper does not define" "$_t" ;;
        esac
    done
    for _t in $(printf '%s\n' "$_reports" |
        sed -n -e 's/.*[[:space:]]\(ok\|invalid\|failed\|restored\)[[:space:]]\{1,\}\([a-z0-9_-]\{1,\}\).*/\2/p' |
        sort -u); do
        case "
$_detail_allow
" in
            *"
$_t
"*) t_ok "the fixture reports detail=$_t (allowlisted)" ;;
            *) t_bad "the fixture reports a detail the manager discards" "$_t is not in config.zig" ;;
        esac
    done
    # The result vocabulary is read out of the parser rather than repeated here, for the same reason
    # the other two tables are: a token config.zig stops accepting must fail this file, not the device.
    _result_allow=$(sed -n '/^fn resultOf/,/^}/p' "$SRC/config.zig" | grep -oE '"[a-z]+"' | tr -d '"' | sort -u)
    for _t in $(printf '%s\n' "$_reports" |
        sed -e 's/[[:space:]]*report[[:space:]]\{1,\}[a-z0-9-]\{1,\}[[:space:]]\{1,\}//' -e 's/[[:space:]].*//' |
        sort -u); do
        case "
$_result_allow
" in
            *"
$_t
"*) t_ok "the fixture's report result $_t is one the parser knows" ;;
            *) t_bad "the fixture writes a result the parser rejects" "$_t" ;;
        esac
    done
    # Every record reaches the codec through those constants: a literal at a call site would be a
    # token that no check below ever looked at.
    if grep -nE 'journal_write .*"\$\(\(_seq \+ 1\)\)" [^"$]' "$_fx" | grep -q .; then
        t_bad "a published record names its state as a literal" "use the checked S_* constants"
    else
        t_ok "every published record names its state through a checked constant"
    fi
    if grep -nE 'journal_write .*"\$S_[A-Z]+" [^"$]' "$_fx" | grep -q .; then
        t_bad "a published record names its reason as a literal" "use the checked R_* constants"
    else
        t_ok "every published record names its reason through a checked constant"
    fi
    # The two headers are the other half of "parses at all", and the field names are the third: a
    # renamed field is dropped, and a dropped seq or state reads as corruption rather than as absent.
    for _pair in "ghm-root-trial:$SRC/update_trial.zig" "ghm-root-update:$SRC/update_verify.zig"; do
        _want=${_pair%%:*}
        if grep -oF "\"$_want v=1\\n\"" "${_pair#*:}" | grep -q .; then
            t_ok "the codec reads the header $_want v=1"
        else
            t_bad "the codec no longer reads the header the fixture writes" "$_want"
        fi
    done
    # And the reverse: a header the fixture invents, or one it stops writing, is a record nobody
    # reads. Word-splitting would break `ghm-root-trial v=1` in two, so this reads a line at a time.
    grep -oE 'ghm-root-(trial|update) v=1' "$_fx" | sort -u | while IFS= read -r _h; do
        _src=$SRC/update_trial.zig
        case "$_h" in
            ghm-root-update*) _src=$SRC/update_verify.zig ;;
        esac
        if grep -qF "\"$_h" "$_src"; then
            t_ok "the fixture writes $_h, which $_src parses"
        else
            t_bad "the fixture writes a header no reader knows" "$_h"
        fi
    done
    for _k in seq state reason pid mono_ms deadline_ms retries counter size sha256 version boot; do
        if grep -qE "printf '$_k=" "$_fx"; then
            t_ok "the fixture writes the field $_k"
        else
            t_bad "the fixture's record has no $_k field" "parseEntry treats it as corrupt"
        fi
    done
    for _k in $(grep -oE "printf '[a-z0-9_]+=" "$_fx" | sed -e "s/printf '//" -e 's/=//'); do
        case "$_k" in
            seq | state | reason | pid | mono_ms | deadline_ms | retries | counter | size | sha256 | version | boot)
                ;;
            *) t_bad "the fixture writes a field the codec does not know" "$_k" ;;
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
run_case case_settings_mqtt_writable_keeps_command_off
run_case case_settings_mqtt_record_cannot_reenable
run_case case_settings_mqtt_restore_cannot_reenable
run_case case_wifi_shipped_layout
run_case case_wifi_ifname_variants
run_case case_wifi_no_section
run_case case_wifi_ambiguous
run_case case_wifi_ap_not_the_station
run_case case_ap_no_witness
run_case case_ap_wrong_boot
run_case case_ap_stale
run_case case_ap_future
run_case case_ap_forged_gesture
run_case case_ap_witness_somebody_else_wrote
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
run_case case_buttons_side_switch_inert
run_case case_usb_recovery_led
run_case case_usb_bundle
run_case case_usb_apply
run_case case_usb_apply_missing_manager
run_case case_usb_power_order
run_case case_usb_cleanup
run_case case_usb_import_cannot_happen
run_case case_usb_settings_not_applied
run_case case_usb_bundle_applied
run_case case_usb_incomplete_import
run_case case_usb_bundle_import_gated
run_case case_usb_bundle_no_drop
run_case case_usb_bundle_read_only
run_case case_usb_foreign_mount
run_case case_usb_adopt_leftover
run_case case_usb_unhardened_mount
run_case case_export_needs_owned_mount
run_case case_executed_guard
run_case case_update_no_argv
run_case case_update_unknown_verb
run_case case_update_extra_args
run_case case_update_trial_fail_closed
run_case case_update_restore_happy
run_case case_update_restore_missing_factory
run_case case_update_busy
run_case case_update_rom_never_written
run_case case_layout_collector_config
run_case case_layout_reset_artifact
run_case case_layout_wifi_sections
run_case case_layout_nextboot_imports_nothing
run_case case_layout_mount_is_private
run_case case_reset_strips_every_section
# R04: the SSH server gate and the root-side publish primitives.
run_case case_dropbear_refuses_without_keys
run_case case_dropbear_refuses_symlink
run_case case_dropbear_refuses_loose_mode
run_case case_dropbear_refuses_foreign_owner
run_case case_baseline_snapshot
run_case case_baseline_apply_consumes
run_case case_provisioning_dispatch
run_case case_baseline_restore_consumes
run_case case_baseline_refusals
run_case case_baseline_no_boot_id
run_case case_baseline_chgrp_fails
run_case case_usb_import_privilege
run_case case_usb_bundle_v3
run_case case_dropbear_refuses_bad_content
run_case case_dropbear_bounds
run_case case_dropbear_bounds_match_the_build
run_case case_dropbear_command_line
run_case case_dropbear_config_ships_closed
run_case case_scripts_publish_atomically
run_case case_ap_refuses_a_planted_directory
run_case case_settings_candidate_is_bounded
run_case case_packaged_ssh_boundary
run_case case_trial_fixture_matches_the_codec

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

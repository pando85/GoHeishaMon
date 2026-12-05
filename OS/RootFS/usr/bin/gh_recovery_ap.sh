#!/bin/ash
# gh_recovery_ap.sh — the recovery access point behind the WPS gesture.
#
#   gh_recovery_ap.sh start      open GHM-RECOVERY-<hostname> for ten minutes
#   gh_recovery_ap.sh stop [why] take it down now
#
# Started only by `goheishamon-manager helper` (fixed argv: this path plus "start"
# or "stop"). The optional second word is only ever supplied by this file's own
# timeout watchdog, and it selects one of nine documented reason tokens; nothing
# from a request reaches it.
#
# What this is for: the owner lost the Wi-Fi passphrase or mistyped a static
# address, the device is unreachable at its new home, and the only thing that
# proves they are standing next to it is a physical witness in
# /tmp/gh-recovery-witness. A v2 build writes none for a WPS hold (the button
# watcher refuses it), so no gesture opens the access point there. The access
# point is how they get back to the manager. It is not a login bypass: the manager
# still authenticates them, and the WPA2 passphrase here is the *recovery
# credential* — handed out over USB, never displayed by the API.
#
# Isolation, in the order the script applies it:
#
#   - the interface is never added to br-lan and gets no default route;
#   - 192.168.4.1/24 is a private, fixed address on this interface only;
#   - FORWARD is dropped in both directions for it, so a client on the recovery
#     network cannot reach the LAN or the internet through the device;
#   - INPUT from it is reduced to DHCP and the manager's port: dropbear, the
#     vendor web UI, MQTT and everything else are refused;
#   - the whole thing lives on tmpfs (/tmp) and a watchdog stops it after
#     AP_TIMEOUT_SEC, so neither a crash nor a forgotten session can leave a
#     second network open, and a reboot removes it by itself.
#
# HARDWARE GATE: hostapd is not in the shipped image. This script verifies that
# before it touches anything and reports state=failed reason=hostapd-missing; it
# does not fake an access point with wpa_supplicant in AP mode, and it does not
# leave a half-configured radio behind. See docs/m3-config-recovery.md for what has
# to be installed for the gesture to work, and for what was tested without it.

# Every path below is a packaged constant: nothing in this file is taken from an
# argument beyond the single subcommand, and nothing is taken from the environment.
# The host-side test suite (manager/tests/test_scripts.sh) reads this file with `.`
# and reassigns the ones it must not touch, which is how the whole script can be
# driven without root and without touching a live device.
STATE_DIR="/etc/gh/manager"
AP_DIR="/tmp/gh-recovery-ap"
HOSTAPD_CONF="/tmp/gh-recovery-hostapd.conf"
DHCP_CONF="/tmp/gh-recovery-udhcpd.conf"
LEASES_FILE="$AP_DIR/leases"
STATE_FILE="/tmp/gh-recovery-ap.state"
WITNESS_FILE="/tmp/gh-recovery-witness"
REPORT_FILE="/tmp/gh-op-report"
BOOT_ID_FILE="/proc/sys/kernel/random/boot_id"
UPTIME_PROC="/proc/uptime"
HOSTNAME_PROC="/proc/sys/kernel/hostname"
SYS_CLASS_NET="/sys/class/net"
STATIONS_DIR="/sys/kernel/debug/ieee80211"

AP_ADDRESS="192.168.4.1"
AP_PREFIX="24"
AP_RANGE_START="192.168.4.20"
AP_RANGE_END="192.168.4.60"
AP_TIMEOUT_SEC=600
SSID_PREFIX="GHM-RECOVERY-"
MANAGER_PORT="8443"
RECOVERY_IFACE="wlan0"
# The two programs this file can start, looked up by name from the fixed PATH. They
# are variables only so the host test suite can point them at a script that does not
# exist: on the device they are the packaged applets and nothing else.
HOSTAPD_PROG="hostapd"
UDHCPD_PROG="udhcpd"

STATE_SEQ=0

log() {
    logger -t gh_recovery_ap "$1" 2>/dev/null
}

# --------------------------------------------------------------------------
# root-side file primitives (R04)
# --------------------------------------------------------------------------
#
# Everything this script writes lives under a name in /tmp, and /tmp is a directory every
# uid on this device may create names in — including uid 423, the manager, which is the
# process this release assumes can be compromised. Two things followed from that:
#
#   - `>"/tmp/gh-recovery-hostapd.conf"` opened whatever that name was. A link planted at
#     that path is a root write to a path the manager chose.
#   - `mkdir -p "$AP_DIR"; chmod 700 "$AP_DIR"` was worse than a write: on a link, mkdir
#     succeeds (the target already is a directory) and chmod follows it. With
#     /tmp/gh-recovery-ap pointing at /etc, the next WPS gesture had root change the mode of
#     /etc. Nothing in the manager needs that to happen; a single stale link left behind by
#     a compromised manager is enough.
#
# The fix is the pair below: publish by rename (rename() replaces the destination instead of
# opening it, so it cannot be aimed through a leaf link), and never create or relax anything
# under a name that is a link.
#
# The identical `write_atomic` is in gh_settings.sh. They are duplicated rather than shared
# because the factory build stages a fixed file list (factory/build.sh), and a root-side
# library that no image assembles is a library that silently does not exist at runtime;
# manager/tests/test_scripts.sh compares the two bodies byte for byte so they cannot drift.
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

# True only when $1 is a real directory that nobody but its owner can write and that belongs
# to the uid running this script. Owner is compared to the current euid rather than to 0: this
# script refuses to run except as root (main checks it), so on a device the two are the same
# question, and phrasing it that way is what lets manager/tests/test_scripts.sh drive the same
# code without root. `ls -ldn` instead of `stat` because the BusyBox on this image has no stat
# applet; -n keeps the owner numeric, so a name in /etc/passwd cannot talk the comparison into
# matching.
dir_is_private() {
    _ds_shape=$(LC_ALL=C ls -ldn "$1" 2>/dev/null | head -n 1)
    [ -n "$_ds_shape" ] || return 1
    set -- $_ds_shape
    [ "${1#d}" != "$1" ] || return 1
    case "$1" in
        'drwx------' | 'drwxr-x---' | 'drwx--x--x' | 'drwxr-xr-x') ;;
        *) return 1 ;;
    esac
    [ "${3:-}" = "$(id -u)" ] || return 1
    return 0
}

# The AP directory, guaranteed to be a real directory this uid owns rather than a name somebody
# else chose. A link is removed, not followed: the gesture has to be able to start, and the only
# thing a link at this name can be is an obstacle — every file the AP writes is reached through
# it, and hostapd and udhcpd are started with paths through it.
ensure_ap_dir() {
    if [ -L "$AP_DIR" ]; then
        log "refusing $AP_DIR: it is a symlink, not the AP directory"
        rm -f "$AP_DIR" || return 1
    fi
    if [ -e "$AP_DIR" ] && [ ! -d "$AP_DIR" ]; then
        log "refusing $AP_DIR: it exists and is not a directory"
        return 1
    fi
    mkdir -m 0700 "$AP_DIR" 2>/dev/null
    # Tighten, never loosen: a directory left writable by somebody else is a directory
    # somebody else can name, and 0700 is what the vendor script already demanded.
    if ! dir_is_private "$AP_DIR"; then
        chmod 700 "$AP_DIR" 2>/dev/null
    fi
    if ! dir_is_private "$AP_DIR"; then
        log "refusing $AP_DIR: it is not a private directory owned by $(id -u)"
        return 1
    fi
    return 0
}

uptime_ms() {
    _up=$(cut -d' ' -f1 "$UPTIME_PROC" 2>/dev/null)
    case "$_up" in
        ''|*[!0-9.]*|*.*.*) printf '0'; return ;;
    esac
    _sec="${_up%%.*}"
    _frac="${_up#*.}"
    if [ "$_frac" = "$_up" ]; then
        _frac=""
    fi
    _frac="${_frac}000"
    printf '%s%s' "$_sec" "$(printf '%s' "$_frac" | cut -c1-3)"
}

next_seq() {
    _seq=0
    if [ -f "$AP_DIR/seq" ]; then
        _seq=$(head -n 1 "$AP_DIR/seq" 2>/dev/null)
        case "$_seq" in
            ''|*[!0-9]*) _seq=0 ;;
        esac
    fi
    _seq=$((_seq + 1))
    printf '%s\n' "$_seq" | write_atomic "$AP_DIR/seq" 600
    STATE_SEQ="$_seq"
}

# The state file is the AP's own account of what it is doing, parsed by the manager
# against a fixed vocabulary: five phases, nine reasons, an SSID that must start
# with the recovery prefix, and an interface that must start with "wl". Anything it
# cannot parse is reported as no state at all, so this file cannot carry free text
# into a browser — only the values below.
write_state() {
    _phase="$1"
    _reason="$2"
    _ssid="$3"
    _started="$4"
    _expires="$5"
    # The manager refuses a state file whose ssid does not carry the recovery prefix,
    # which would throw away the reason it is trying to display. Anything that is not
    # a real SSID (including an omitted argument) is written as "none".
    case "$_ssid" in
        "$SSID_PREFIX"*) ;;
        *) _ssid="none" ;;
    esac
    _clients=$(count_clients "$RECOVERY_IFACE")
    ensure_ap_dir 2>/dev/null || :
    next_seq
    {
        printf 'ghm-ap v=1\n'
        printf 'state=%s\n' "$_phase"
        printf 'reason=%s\n' "$_reason"
        printf 'ssid=%s\n' "${_ssid:-none}"
        printf 'iface=%s\n' "${RECOVERY_IFACE:-none}"
        printf 'started_ms=%s\n' "${_started:-0}"
        printf 'expires_ms=%s\n' "${_expires:-0}"
        printf 'clients=%s\n' "$_clients"
        printf 'sequence=%s\n' "$STATE_SEQ"
    } | write_atomic "$STATE_FILE" 644
}

report() {
    _op="$1"
    _result="$2"
    _detail="$3"
    _seq="$STATE_SEQ"
    printf 'ghm-report v=1\nop=%s\nresult=%s\ndetail=%s\nsequence=%s\n' \
        "$_op" "$_result" "$_detail" "$_seq" | write_atomic "$REPORT_FILE" 644
}

count_clients() {
    _if="$1"
    if [ -z "$_if" ]; then
        printf '0'
        return
    fi
    _n=$(find "$STATIONS_DIR" -maxdepth 5 -type d -name "*:*" 2>/dev/null |
        grep -c "netdev:$_if/stations/" 2>/dev/null)
    case "$_n" in
        ''|*[!0-9]*) _n=0 ;;
    esac
    if [ "$_n" -gt 32 ]; then
        _n=32
    fi
    printf '%s' "$_n"
}

# --------------------------------------------------------------------------
# the gesture
# --------------------------------------------------------------------------

# True only if check_buttons.sh wrote a witness for THIS boot. The file lives on
# tmpfs, so a reboot clears it; the boot id inside has to match the running kernel's
# and the timestamp has to be recent, so an old witness left by a gesture that went
# nowhere cannot unlock a later attempt.
# R04: ownership before content. The witness is the one input to this script that says a human
# was standing at the device, and it lives at a fixed name in /tmp — a directory uid 423, the
# manager, may create names in. The values inside it are not secret: this boot's id is readable
# from /proc by any uid, the gesture string is a documented literal, and the uptime is
# guessable. So a compromised manager that wrote this file itself would satisfy every check
# below and open a second network with the owner's recovery credential, without anybody touching
# a button. The one property it cannot fake is being the uid that wrote it.
#
# On a device that means uid 0, which is what `check_buttons.sh` and `usb_recovery.sh` are when
# they publish a witness (and they publish by rename now, so a link planted at the name is
# replaced rather than written through). Compared to the current euid rather than to a literal 0
# so manager/tests/test_scripts.sh can drive the same code without root.
witness_is_ours() {
    if [ -L "$WITNESS_FILE" ]; then
        return 1
    fi
    _wo_shape=$(LC_ALL=C ls -ldn "$WITNESS_FILE" 2>/dev/null | head -n 1)
    [ -n "$_wo_shape" ] || return 1
    set -- $_wo_shape
    case "$1" in
        # Exactly the two shapes the publishers use: regular, no execute bit, nothing writable
        # past the owner. Anything else is not a file root published.
        '-rw-r--r--' | '-rw-------') ;;
        *) return 1 ;;
    esac
    [ "${3:-}" = "$(id -u)" ] || return 1
    return 0
}

witness_is_fresh() {
    if [ ! -f "$WITNESS_FILE" ]; then
        return 1
    fi
    if ! witness_is_ours; then
        log "witness at $WITNESS_FILE was not written by $(id -u); ignoring it"
        return 1
    fi
    _boot=$(cat "$BOOT_ID_FILE" 2>/dev/null | tr -d ' \n')
    if [ -z "$_boot" ]; then
        return 1
    fi
    _want=$(grep -c "^boot=$_boot\$" "$WITNESS_FILE" 2>/dev/null)
    if [ "$_want" != "1" ]; then
        return 1
    fi
    _gesture=$(grep -c "^gesture=wps-5s\$" "$WITNESS_FILE" 2>/dev/null)
    if [ "$_gesture" != "1" ]; then
        return 1
    fi
    _ms=$(grep '^uptime_ms=' "$WITNESS_FILE" 2>/dev/null | cut -d= -f2)
    case "$_ms" in
        ''|*[!0-9]*) return 1 ;;
    esac
    _now=$(uptime_ms)
    _age=$((_now - _ms))
    if [ "$_age" -lt 0 ] || [ "$_age" -gt $((AP_TIMEOUT_SEC * 1000)) ]; then
        return 1
    fi
    return 0
}

# --------------------------------------------------------------------------
# configuration generation
# --------------------------------------------------------------------------

device_label() {
    _host=$(cat "$HOSTNAME_PROC" 2>/dev/null)
    case "$_host" in
        ''|*[!A-Za-z0-9.-]*) _host="goheishamon" ;;
        -*|*-) _host="goheishamon" ;;
    esac
    _host=$(printf '%s' "$_host" | cut -c1-24)
    printf '%s%s' "$SSID_PREFIX" "$_host"
}

# The WPA2 passphrase is the recovery credential: 40 characters from a 32-symbol
# alphabet, generated by the manager from /dev/urandom, stored 0600 in $STATE_DIR.
# It is never returned by an API and never logged. An absent credential is a refusal
# to start, not an open network: nothing here can produce an unprotected AP.
recovery_credential() {
    if [ ! -f "$STATE_DIR/recovery-credential" ]; then
        return 1
    fi
    _cred=$(head -n 1 "$STATE_DIR/recovery-credential" 2>/dev/null | tr -d '\r\n')
    if [ "${#_cred}" -lt 20 ]; then
        printf '' >/dev/null
        return 1
    fi
    printf '%s' "$_cred"
}

ap_channel() {
    # Stay on the channel the radio is already on: moving it would take the station
    # connection down with it, and the point of this network is that the device is
    # still reachable while the operator fixes the other one.
    _ch=$(uci -q get "wireless.radio0.channel" 2>/dev/null)
    case "$_ch" in
        ''|auto|*[!0-9]*)
            _ch=$(awk '/^\s*Channel:/ {print $2; exit}' /proc/net/wireless 2>/dev/null)
            ;;
    esac
    case "$_ch" in
        ''|*[!0-9]*) _ch="1" ;;
    esac
    if [ "$_ch" -lt 1 ] || [ "$_ch" -gt 13 ]; then
        _ch="1"
    fi
    printf '%s' "$_ch"
}

write_hostapd_conf() {
    _ssid="$1"
    _cred="$2"
    _ch=$(ap_channel)
    # Written to a private path with 0600: this file contains the passphrase.
    umask 077
    {
        printf '# Recovery access point for %s — generated, do not edit.\n' "$_ssid"
        printf '# Removed with the interface on stop, and with tmpfs on reboot.\n'
        printf 'interface=%s\n' "$RECOVERY_IFACE"
        printf 'driver=nl80211\n'
        printf 'ssid=%s\n' "$_ssid"
        printf 'channel=%s\n' "$_ch"
        printf 'hw_mode=g\n'
        printf 'ieee80211n=1\n'
        # WPA2-AES only. No WPS (its PIN is an offline-attackable secret sitting on
        # the device), no mixed TKIP, no open fallback.
        printf 'wpa=2\n'
        printf 'wpa_passphrase=%s\n' "$_cred"
        printf 'wpa_pairwise=CCMP\n'
        printf 'rsn_pairwise=CCMP\n'
        printf 'auth_algs=1\n'
        printf 'wmm_enabled=0\n'
        printf 'ignore_broadcast_ssid=0\n'
        # Second AP isolation: associated clients cannot talk to each other, so a
        # neighbour's phone cannot scan the recovery network.
        printf 'ap_isolate=1\n'
        printf 'isolate=1\n'
        printf 'eapol_version=2\n'
        printf 'max_num_sta=4\n'
        printf 'beacon_int=100\n'
        printf 'dns_name=%s\n' "$AP_ADDRESS"
    } | write_atomic "$HOSTAPD_CONF" 600 || return 1
    return 0
}

write_dhcp_conf() {
    # A lease of 10 minutes: the network itself does not outlive that, and a lease
    # that outlives its interface is a stale claim on an address nobody owns.
    # No DNS option on purpose: this network resolves nothing and reaches nothing
    # except the manager. Handing out a nameserver would advertise an internet that
    # deliberately is not there.
    ensure_ap_dir || return 1
    # Derived here rather than trusted from the top-level assignment: that constant is built
    # from $AP_DIR when the file is loaded, so anything that moves AP_DIR afterwards — the host
    # test harness, or a future overlay — would otherwise put the leases file at the old path
    # while the pid files and the directory itself live at the new one.
    LEASES_FILE="$AP_DIR/leases"
    : | write_atomic "$LEASES_FILE" 600 || return 1
    {
        printf 'interface=%s\n' "$RECOVERY_IFACE"
        printf 'start=%s\n' "$AP_RANGE_START"
        printf 'end=%s\n' "$AP_RANGE_END"
        printf 'opt_subnet 255.255.255.0\n'
        printf 'opt_router %s\n' "$AP_ADDRESS"
        printf 'opt_lease 600\n'
        printf 'pidfile %s/udhcpd.pid\n' "$AP_DIR"
        printf 'lease_file %s\n' "$LEASES_FILE"
        printf 'deauth_lease_timeout 60\n'
    } | write_atomic "$DHCP_CONF" 600 || return 1
    return 0
}

# --------------------------------------------------------------------------
# isolation
# --------------------------------------------------------------------------

IPT_MARK="ghm-recovery"

# Every rule this script installs is one of these five lines, tagged with a comment
# so `stop` can delete exactly what it added and nothing that belonged to the device
# before. They are inserted at the head of the chain in reverse order, which makes the
# order deterministic regardless of what the vendor ruleset looks like: the two
# exceptions first, then the blanket refusal, then whatever was already there.
#
# FORWARD is dropped in both directions: without that, a client on the recovery
# network could reach the LAN through this device, and the recovery network would be
# an entry point instead of a door with one room behind it. There is no NAT or
# masquerade rule anywhere in this file, on purpose.
rules_add() {
    _if="$1"
    iptables -I INPUT 1 -i "$_if" -j DROP -m comment --comment "$IPT_MARK" 2>/dev/null
    iptables -I INPUT 1 -i "$_if" -p tcp --dport "$MANAGER_PORT" -j ACCEPT -m comment --comment "$IPT_MARK" 2>/dev/null
    iptables -I INPUT 1 -i "$_if" -p udp --dport 67:68 -j ACCEPT -m comment --comment "$IPT_MARK" 2>/dev/null
    iptables -I FORWARD 1 -i "$_if" -j DROP -m comment --comment "$IPT_MARK" 2>/dev/null
    iptables -I FORWARD 1 -o "$_if" -j DROP -m comment --comment "$IPT_MARK" 2>/dev/null
}

rules_remove() {
    _if="$1"
    iptables -D FORWARD -o "$_if" -j DROP -m comment --comment "$IPT_MARK" 2>/dev/null
    iptables -D FORWARD -i "$_if" -j DROP -m comment --comment "$IPT_MARK" 2>/dev/null
    iptables -D INPUT -i "$_if" -p udp --dport 67:68 -j ACCEPT -m comment --comment "$IPT_MARK" 2>/dev/null
    iptables -D INPUT -i "$_if" -p tcp --dport "$MANAGER_PORT" -j ACCEPT -m comment --comment "$IPT_MARK" 2>/dev/null
    iptables -D INPUT -i "$_if" -j DROP -m comment --comment "$IPT_MARK" 2>/dev/null
}

# --------------------------------------------------------------------------
# start / stop
# --------------------------------------------------------------------------

running_pids() {
    for _f in "$AP_DIR/hostapd.pid" "$AP_DIR/udhcpd.pid" "$AP_DIR/watchdog.pid"; do
        if [ -f "$_f" ]; then
            _pid=$(head -n 1 "$_f" 2>/dev/null)
            case "$_pid" in
                ''|*[!0-9]*) continue ;;
            esac
            if [ -d "/proc/$_pid" ]; then
                printf '%s %s\n' "$_pid" "$_f"
            fi
        fi
    done
}

take_down() {
    _if="$1"
    # Pids first, in the order they were created: a radio with no hostapd behind it
    # is just an interface, and no interface is better than an unmanaged one. Only the
    # processes whose pid files this directory owns are signalled — `killall udhcpd`
    # would also stop a DHCP server the vendor image runs somewhere else, and this
    # script must not touch a service it did not start.
    running_pids | while read -r _pid _file; do
        kill "$_pid" 2>/dev/null
        rm -f "$_file"
    done
    sleep 1
    rules_remove "$_if"
    if [ -n "$_if" ] && [ -d "$SYS_CLASS_NET/$_if" ]; then
        ip addr del "$AP_ADDRESS/$AP_PREFIX" dev "$_if" 2>/dev/null
        # The address may never have been added, and the interface may be managed by
        # netifd: bringing it down here would take the station link with it, so the
        # only thing removed is the address this script added.
    fi
    rm -f "$HOSTAPD_CONF" "$DHCP_CONF"
    rm -rf "$AP_DIR"
    return 0
}

do_start() {
    # R04: the AP directory is created, never adopted. See ensure_ap_dir: on the old
    # `mkdir -p` + `chmod 700` pair, a symlink at this name meant root changing the mode of
    # whatever directory the manager had pointed at.
    if ! ensure_ap_dir; then
        # `config-failed` is the vocabulary the manager parses; the specific reason (the name
        # is a link, or it is a directory this uid does not own) is in the log line that
        # ensure_ap_dir wrote, which is where an operator looking at a refused gesture reads.
        write_state failed config-failed none 0 0
        report ap-start failed config-failed
        return 1
    fi
    next_seq
    _now=$(uptime_ms)

    if witness_is_fresh; then
        _reason="gesture"
    else
        # No witness: nothing to report and nothing to open. This is the only
        # decision the witness drives, and it fails closed.
        write_state failed no-witness none 0 0
        report ap-start invalid no-witness
        log "start refused: no WPS witness for this boot"
        return 1
    fi

    if [ -f "$AP_DIR/hostapd.pid" ] && [ -d "/proc/$(head -n 1 "$AP_DIR/hostapd.pid" 2>/dev/null)" ]; then
        write_state up already-running "$(device_label)" "$_now" "$((_now + AP_TIMEOUT_SEC * 1000))"
        report ap-start ok none
        log "already running; window extended"
        return 0
    fi

    if [ ! -d "$SYS_CLASS_NET/$RECOVERY_IFACE" ]; then
        write_state failed radio-busy none 0 0
        report ap-start failed radio-busy
        log "start refused: no $RECOVERY_IFACE on this device"
        return 1
    fi

    if ! command -v "$HOSTAPD_PROG" >/dev/null 2>&1; then
        # The gate. Nothing below this point runs without an access point daemon,
        # and nothing above this point changed the device.
        write_state failed hostapd-missing none 0 0
        report ap-start failed hostapd-missing
        log "start refused: hostapd is not installed in this image (see docs/m3-config-recovery.md)"
        return 1
    fi

    # ash cannot wipe a string out of memory, so the credential exists here only as a
    # shell variable in a short-lived root process: it is written to one 0600 file and
    # never to a log, an API response or any other path.
    _cred=$(recovery_credential)
    if [ -z "$_cred" ]; then
        write_state failed config-failed none 0 0
        report ap-start failed file-missing
        log "start refused: no recovery credential to protect the network with"
        return 1
    fi

    _ssid=$(device_label)
    write_hostapd_conf "$_ssid" "$_cred"
    _rc=$?
    unset _cred
    if [ "$_rc" -ne 0 ]; then
        write_state failed config-failed none 0 0
        report ap-start failed config-failed
        log "start refused: could not write the hostapd configuration"
        return 1
    fi

    # Second, separate address on the same radio: netifd owns wlan0 as a station
    # interface, and adding an AP to it is what hostapd does with a driver that
    # supports it (measured on CZ-TAW1B: ath9k advertises AP). If the kernel refuses
    # to put a second BSS on it, the gesture produces a refusal, not a broken
    # station link.
    ip link set "$RECOVERY_IFACE" up 2>/dev/null
    ip addr add "$AP_ADDRESS/$AP_PREFIX" dev "$RECOVERY_IFACE" 2>/dev/null
    rules_add "$RECOVERY_IFACE"

    "$HOSTAPD_PROG" -B -P "$AP_DIR/hostapd.pid" "$HOSTAPD_CONF" >/dev/null 2>&1
    _rc=$?
    if [ "$_rc" -ne 0 ]; then
        take_down "$RECOVERY_IFACE"
        write_state failed config-failed none 0 0
        report ap-start failed reload-failed
        log "start failed: hostapd exited $_rc"
        return 1
    fi

    # A missing DHCP server is not a reason to refuse the whole gesture: the portal
    # is at a fixed address, so a client that configures itself can still reach it.
    # The failure is logged and the AP stays up.
    if write_dhcp_conf; then
        "$UDHCPD_PROG" "$DHCP_CONF" >/dev/null 2>&1 || log "udhcpd did not start: clients must configure $AP_ADDRESS themselves"
    fi
    _now=$(uptime_ms)
    _expires=$((_now + AP_TIMEOUT_SEC * 1000))
    write_state up "$_reason" "$_ssid" "$_now" "$_expires"
    report ap-start ok none
    # The SSID is not a secret (it is the hostname) and the passphrase is never
    # mentioned in a log line.
    log "recovery AP up on $_ssid for ${AP_TIMEOUT_SEC}s (window ends at monotonic $_expires)"

    # The watchdog is why this network cannot be forgotten: it is a detached sleep in
    # the same tmpfs world as the pid files, and it removes everything the same way
    # an operator's "stop" does.
    start_watchdog
    return 0
}

# The window ends on its own. A detached sleep that calls this file's own `stop` is
# the whole mechanism: it needs no daemon, no cron, and no trust in the manager being
# alive, and a reboot removes it along with the tmpfs the rest of the AP lives on.
start_watchdog() {
    (
        sleep "$AP_TIMEOUT_SEC"
        "$0" stop timeout >/dev/null 2>&1
    ) &
    printf '%s\n' "$!" | write_atomic "$AP_DIR/watchdog.pid" 600
    return 0
}

do_stop() {
    _why="$1"
    _now_idle=$(uptime_ms)
    next_seq
    _reason="operator-stopped"
    case "$_why" in
        timeout) _reason="timeout" ;;
        confirmed) _reason="confirmed" ;;
        *) ;;
    esac
    take_down "$RECOVERY_IFACE"
    # state=idle with reason=... : the manager shows "not running" plus why it
    # stopped, and the file stays on tmpfs so a later read still explains itself.
    write_state idle "$_reason" none "$_now_idle" "$_now_idle"
    report ap-stop ok none
    log "recovery AP stopped ($_reason)"
    return 0
}

main() {
    PATH="/usr/sbin:/usr/bin:/sbin:/bin"
    export PATH

    if [ "$(id -u)" != "0" ]; then
        echo "gh_recovery_ap.sh must run as root" >&2
        return 4
    fi

    case "$1" in
        start) do_start ;;
        stop) do_stop "$2" ;;
        *)
            echo "usage: gh_recovery_ap.sh start|stop [timeout|confirmed]" >&2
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
    gh_recovery_ap.sh)
        main "$@"
        exit $?
        ;;
esac


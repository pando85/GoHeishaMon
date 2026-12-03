#!/bin/ash
# gh_settings.sh — the privileged half of an M3 settings change.
#
# This is the only program on the device that writes the network stack or the
# collector configuration, and it is started only by `goheishamon-manager helper`
# (fixed argv: this path plus exactly one subcommand). Nothing here is a path, an
# interface or a value taken from a request: every input is a file the manager
# validated first, in a directory only root and the manager can read.
#
#   gh_settings.sh snapshot-network   re-read the live network into the report
#                                   also publishes /tmp/gh-baseline-network (0640
#                                   root:ghmmanager) as the restore target for a first
#                                   remote change — see the baseline section below
#   gh_settings.sh apply-network      make /etc/gh/manager/candidate-network live
#   gh_settings.sh restore-network    put /etc/gh/manager/rollback-network back
#   gh_settings.sh apply-mqtt         make /etc/gh/manager/candidate-mqtt live
#   gh_settings.sh restore-mqtt       put /etc/gh/manager/rollback-mqtt back
#
# Contract with the manager (docs/m3-config-recovery.md):
#
#   in   $STATE_DIR/candidate-<kind>   ghm-net v=1 / ghm-mqtt v=1, validated
#   in   $STATE_DIR/rollback-<kind>    the same format, written by the manager
#   out  /tmp/gh-effective-network     what the stack actually holds now
#   out  /tmp/gh-baseline-network      the live configuration, restorable, 0640 root:423
#   out  /tmp/gh-op-report             ghm-report v=1, allowlisted tokens only
#
# These output files use values this script derived from its own configuration or
# from the device: no text from a request is ever echoed into them, and no secret
# is ever written outside $STATE_DIR or logged anywhere.
#
# Failure model: a non-zero exit means "the change did not happen". The manager
# treats that as a failed apply and starts the rollback, so this script must not
# report success for partial work. UCI changes are staged with `uci set` and only
# made durable by `uci commit`; the reload happens after the commit succeeds, and
# if the reload fails the configuration is still consistent (it is what the
# operator asked for, just not yet live) — which is reported as `failed` with
# detail=reload-failed so the manager rolls it back rather than leaving a
# half-effective change behind.

# Every path below is a packaged constant: nothing in this file is taken from an
# argument beyond the single subcommand, and nothing is taken from the environment.
# The host-side test suite (manager/tests/test_scripts.sh) reads this file with `.`
# and reassigns the ones it must not touch, which is how the whole script can be
# driven without root and without touching a live device.
STATE_DIR="/etc/gh/manager"
# R04: the largest candidate or rollback record this script will read. The manager writes
# these files from validated values, so a record over this size is not a record: it is
# either corruption or something that was not written by the manager. The bound has to be
# applied before the read, because the alternative is reading an endless file on tmpfs
# inside a root process.
STATE_MAX_BYTES=65536
# The file the collector actually reads: src/taw2mqtt.go sets configfile to
# /etc/config/goheishamon.toml on every non-Windows build. Writing anywhere else would
# produce a configuration that is applied, restarted and reported as applied while the
# running daemon reads the old file.
COLLECTOR_CONFIG="/etc/config/goheishamon.toml"
COLLECTOR_GID=422
MQTT_TLS_DIR="/etc/gh/mqtt-tls"
MQTT_TLS_UID=0
MQTT_MANAGER="/usr/bin/goheishamon-manager"
HOSTNAME_PROC="/proc/sys/kernel/hostname"
UPTIME_PROC="/proc/uptime"
SYS_CLASS_NET="/sys/class/net"
IWINFO_BIN="/usr/bin/iwinfo"
EFFECTIVE_FILE="/tmp/gh-effective-network"
REPORT_FILE="/tmp/gh-op-report"

# The interfaces this device owns: lan is the wired management port, wlan the
# client station. Fixed names, never taken from input.
LAN_NET="lan"
WLAN_IFACE="wlan0"
WLAN_NET="wlan"

# Which wireless section the station's options live in is not one of those names, and it is
# not knowable statically: this image has no `wireless.wlan` section, and the option that
# ties a section to the `wlan0` netdev is `network=wlan` rather than `ifname` (which, when
# an image writes it at all, names the radio). Every wireless write below therefore goes
# through $WLAN_SECTION, which resolve_wifi_section fills in by asking the device.
WLAN_SECTION=""
# UCI has no "how many sections are there" in the busybox build, so the scan is bounded by
# a number larger than anything this device ships. A section beyond it is not found, which
# fails closed: the apply is refused rather than guessed at.
WLAN_MAX_SECTIONS=8

REPORT_SEQ_FILE="/tmp/gh-op-report.seq"

# Collector keys whose value this script decides, never a record: `Readonly` comes from
# the candidate's own field, and `EnableCommand` (the legacy `<set_base>/OSCommand`
# root shell) and `MqttTLSInsecure` are always off. A candidate or a rollback record
# that carries one of these as an "extra" key is not obeyed and not duplicated into the
# file — a repeated key makes the collector's TOML unparseable — it is dropped and named
# in the log. See apply_mqtt_toml for what each pinned value is.
PINNED_KEYS='EnableCommand Readonly MqttTLSInsecure'

# Compares on a normalised key: a carried-through collector line is written the way the
# collector writes it, with spaces around the '=', so the name arrives as "EnableCommand ".
# shellcheck disable=SC2086  # the list is a fixed set of key names, split on purpose
is_pinned_key() {
    _want=$(printf '%s' "$1" | tr -d '[:space:]' | tr 'A-Z' 'a-z')
    for _p in $PINNED_KEYS; do
        if [ "$(printf '%s' "$_p" | tr 'A-Z' 'a-z')" = "$_want" ] && [ -n "$_want" ]; then
            return 0
        fi
    done
    return 1
}

log() {
    logger -t gh_settings "$1" 2>/dev/null
}

# --------------------------------------------------------------------------
# root-side file primitives (R04)
# --------------------------------------------------------------------------

# The files this script writes live in /tmp, a directory every uid on the device can
# create names in: the operation report, its sequence counter, the effective-network
# witness and the network baseline. They used to be written with a plain `>"$PATH"` redirect, which means root
# followed whatever that name happened to be. A manager that lost a symlink under
# /tmp/gh-op-report before an apply therefore handed root a truncate-and-write primitive
# on a path the manager had chosen — an arbitrary-file-overwrite as root, reached through
# an operation that is still supposed to exist. The counter had the same shape with a
# read half: a link at /tmp/gh-op-report.seq made root read somebody else's file, and
# whatever digits came out of it were written back to the link's target.
#
# Both are fixed the same way, and the way is `mv -f`: write into a name `mktemp` picked
# (0600, unguessable, so nobody can pre-stage it), then rename it over the destination.
# rename() replaces the destination inode rather than opening it, so it cannot be aimed
# through a symlink by anybody who does not already own the directory.
#
# What this does not do is sync: the manager reads these files from the same tmpfs, so there
# is no durable medium for a flush to matter, and a failed write leaves the previous file
# exactly as it was. The operation still reports what it did, because these are witnesses and
# not the configuration itself.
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

# One line from a file nobody else can be trusted to have written: digits, or nothing.
# The `-L` test is the whole point of going through this helper instead of `head`: `-f`
# reports true for a symlink that points at a regular file, so it is not a check that the
# name is the object you think you are reading.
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
# parsed against an allowlist: op must be one of the helper's operation names,
# result one of four words, detail one of eight. Anything else is discarded, which
# is why nothing below ever interpolates a configuration value into it.
#
# R04: both files here used to be written with `>"$REPORT_FILE"`. The manager reads that
# file, so the name has to be public, and a public name in /tmp is a name the manager can
# take: a symlink planted at /tmp/gh-op-report before an apply turned the next report into a
# root-side truncate-and-write on a path the manager chose. `write_atomic` publishes by
# rename instead, which replaces the link rather than writing through it.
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
        "$_op" "$_result" "$_detail" "$_seq" |
        write_atomic "$REPORT_FILE" 644
}

# --------------------------------------------------------------------------
# candidate parsing
# --------------------------------------------------------------------------

# Reads key=value out of a settings file into CFG_* variables. The manager wrote
# this file from a validated candidate, so the keys are known; an unknown key means
# the two halves disagree about the format, and continuing would apply a partial
# configuration. That is a hard stop, not a warning.
#
# Values are read with the whole line after the first '=', never with cut -d: a
# passphrase may contain any printable character including spaces.
# R04: the candidate and the rollback record are read from $STATE_DIR, which is 0700 and
# owned by uid 423 -- the manager. Every name in that directory, and therefore every path a
# name in it can point at, is the manager's choice, and this script runs as root. The old
# check was `[ -f ]` plus `< "$_file"`, and -f is true for a symlink to anything regular:
# that included /proc/kcore, a regular file of unbounded length, and the read had no byte
# bound at all. A compromised manager needed one symlink left in its own state directory to
# make root stream an arbitrary root-readable file into tmpfs until the device ran out of
# memory.
#
# The guard is what a candidate has to be before it is parsed: not a link, a regular file,
# and read with `head -c` so that "too long" is bounded rather than discovered. It is
# defence in depth, not a wall: the manager owns the directory, so it can still race the -L
# test. The durable fix is that root stops reading candidates out of a tree it does not own;
# that changes the manager's state layout and the enrolment path, so it is recorded as the
# follow-up in docs/r04-root-side-audit.md rather than attempted here.
# Throws away the root-owned copy of a manager-written file. Every early return in the
# parser below goes through it, so a refused candidate leaves nothing behind in /tmp.
candidate_abort() {
    if [ -n "$GUARDED" ]; then
        rm -f "$GUARDED"
        GUARDED=""
    fi
}

guard_candidate_file() {
    _gc_path="$1"
    GUARDED=""
    if [ -L "$_gc_path" ] || [ ! -f "$_gc_path" ]; then
        return 1
    fi
    _gc_tmp=$(mktemp "/tmp/gh-settings.XXXXXX" 2>/dev/null) || return 1
    if ! head -c "$((STATE_MAX_BYTES + 1))" <"$_gc_path" >"$_gc_tmp" 2>/dev/null; then
        rm -f "$_gc_tmp"
        return 1
    fi
    _gc_size=$(wc -c <"$_gc_tmp" 2>/dev/null)
    case "$_gc_size" in
        '' | *[!0-9]*)
            rm -f "$_gc_tmp"
            return 1
            ;;
    esac
    if [ "$_gc_size" -gt "$STATE_MAX_BYTES" ]; then
        rm -f "$_gc_tmp"
        return 1
    fi
    GUARDED="$_gc_tmp"
    return 0
}

read_candidate() {
    _file="$1"
    if ! guard_candidate_file "$_file"; then
        return 1
    fi
    _hdr=""
    CR=$(printf '\r')
    # The loop below assigns the CFG_* variables; they are declared by reset_cfg.
    while IFS= read -r _line || [ -n "$_line" ]; do
        case "$_line" in
            # LF only: this manager never writes CRLF, so a CR here means the file
            # was not written by the manager at all.
            *"$CR"*)
                candidate_abort
                return 2
                ;;
        esac
        case "$_line" in
            '') continue ;;
            'ghm-net v=1') _hdr="net"; continue ;;
            'ghm-mqtt v=1') _hdr="mqtt"; continue ;;
        esac
        case "$_line" in
            *=*) ;;
            *)
                candidate_abort
                return 2
                ;;
        esac
        if [ -z "$_hdr" ]; then
            candidate_abort
            return 2
        fi
        _key="${_line%%=*}"
        _val="${_line#*=}"
        case "$_key" in
            # Network keys.
            protocol) CFG_PROTOCOL="$_val" ;;
            ssid) CFG_SSID="$_val" ;;
            psk) CFG_PSK="$_val" ;;
            ip) CFG_IP="$_val" ;;
            netmask) CFG_NETMASK="$_val" ;;
            gateway) CFG_GATEWAY="$_val" ;;
            dns) CFG_DNS="$_val" ;;
            hostname) CFG_HOSTNAME="$_val" ;;
            # MQTT keys this manager owns. Anything else in a ghm-mqtt file is a
            # collector key carried through verbatim (see apply_mqtt).
            host) CFG_HOST="$_val" ;;
            port) CFG_PORT="$_val" ;;
            topic_base) CFG_TOPIC="$_val" ;;
            set_base) CFG_SET_BASE="$_val" ;;
            client_id) CFG_CLIENT_ID="$_val" ;;
            username) CFG_USER="$_val" ;;
            password) CFG_PASS="$_val" ;;
            tls) CFG_TLS="$_val" ;;
            readonly) CFG_READONLY="$_val" ;;
            keepalive) CFG_KEEPALIVE="$_val" ;;
            ca) CFG_CA="$_val" ;;
            client_cert) CFG_CLIENT_CERT="$_val" ;;
            client_key) CFG_CLIENT_KEY="$_val" ;;
            # Unknown in this file's format: refuse rather than guess.
            *)
                if [ "$_hdr" = "net" ]; then
                    candidate_abort
                    return 3
                fi
                # ghm-mqtt carries the collector's own keys through unchanged, so
                # they are collected, not rejected. The two exceptions are the keys
                # this script pins for itself: letting one through would put a second
                # copy of it in the file, which either breaks the collector's TOML
                # parse or lets a stale record re-enable the OSCommand channel.
                if is_pinned_key "$_key"; then
                    # Named in the log without the spacing the collector writes.
                    _pin=$(printf '%s' "$_key" | tr -d '[:space:]')
                    CFG_PINNED="${CFG_PINNED}${CFG_PINNED:+ }${_pin}"
                    continue
                fi
                CFG_EXTRA="${CFG_EXTRA}${_line}
"
                ;;
        esac
    done <"$GUARDED"
    rm -f "$GUARDED"
    GUARDED=""
    return 0
}

reset_cfg() {
    CFG_PROTOCOL=""
    CFG_SSID=""
    CFG_PSK=""
    CFG_IP=""
    CFG_NETMASK=""
    CFG_GATEWAY=""
    CFG_DNS=""
    CFG_HOSTNAME=""
    CFG_HOST=""
    CFG_PORT=""
    CFG_TOPIC=""
    CFG_SET_BASE=""
    CFG_CLIENT_ID=""
    CFG_USER=""
    CFG_PASS=""
    CFG_TLS=""
    CFG_READONLY=""
    CFG_KEEPALIVE=""
    CFG_CA=""
    CFG_CLIENT_CERT=""
    CFG_CLIENT_KEY=""
    CFG_EXTRA=""
    CFG_PINNED=""
}

# --------------------------------------------------------------------------
# validation the script repeats for itself
# --------------------------------------------------------------------------
#
# The manager validates before it writes a candidate, so a file that fails these
# checks means something else put it there (or the two halves disagree). Either way
# the answer is to refuse: this script is the last place where a bad address could
# be stopped before it takes the device away from its owner.

valid_ipv4() {
    _o1=$(printf '%s' "$1" | cut -d. -f1)
    _o2=$(printf '%s' "$1" | cut -d. -f2)
    _o3=$(printf '%s' "$1" | cut -d. -f3)
    _o4=$(printf '%s' "$1" | cut -d. -f4)
    _dots=$(printf '%s' "$1" | tr -cd '.' | wc -c)
    [ "$_dots" = "3" ] || return 1
    for _octet in "$_o1" "$_o2" "$_o3" "$_o4"; do
        case "$_octet" in
            ''|*[!0-9]*) return 1 ;;
        esac
        [ "$_octet" -le 255 ] || return 1
    done
    return 0
}

valid_hostname() {
    case "$1" in
        ''|*[!A-Za-z0-9.-]*) return 1 ;;
        -*|*-) return 1 ;;
    esac
    [ "${#1}" -le 63 ] || return 1
    return 0
}

valid_port() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

valid_keyword() {
    # On/off/true/false only: used for the boolean-ish candidate fields.
    case "$1" in
        on|off|true|false|1|0) return 0 ;;
    esac
    return 1
}

# --------------------------------------------------------------------------
# the effective report
# --------------------------------------------------------------------------

# CLOCK_MONOTONIC milliseconds, the only clock this device has (no RTC, and the
# system time can be anywhere after an NTP-less boot). The manager compares it with
# its own monotonic reading, so both are the same quantity: seconds since boot.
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
    _frac=$(printf '%s' "$_frac" | cut -c1-3)
    printf '%s%s' "$_sec" "$_frac"
}

# Writes what the network stack actually has, read back from the kernel rather than
# from UCI: after a change the operator's next attempt is against this address, and
# a value that came from the config file rather than from the interface would be a
# guess. The manager parses this against a fixed key list and refuses the file
# entirely if anything else is in it.
write_effective() {
    _iface=""
    _addr=""
    _state="down"
    _carrier="0"
    if [ -d "$SYS_CLASS_NET/$LAN_IFACE_NAME" ]; then
        _iface="$LAN_IFACE_NAME"
        _state=$(cat "$SYS_CLASS_NET/$_iface/operstate" 2>/dev/null)
        _carrier=$(cat "$SYS_CLASS_NET/$_iface/carrier" 2>/dev/null)
        _addr=$(ip -4 -o addr show dev "$_iface" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1)
    fi
    if [ -z "$_iface" ] && [ -d "$SYS_CLASS_NET/$WLAN_IFACE" ]; then
        _iface="$WLAN_IFACE"
        _state=$(cat "$SYS_CLASS_NET/$_iface/operstate" 2>/dev/null)
        _carrier=$(cat "$SYS_CLASS_NET/$_iface/carrier" 2>/dev/null)
        _addr=$(ip -4 -o addr show dev "$_iface" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1)
    fi
    case "$_state" in
        up|down) ;;
        *) _state="unknown" ;;
    esac
    case "$_carrier" in
        0|1) ;;
        *) _carrier="0" ;;
    esac
    # An address is only reportable if it is an address: this value becomes a
    # reconnect hint in a browser, so it is validated here and not trusted because
    # `ip` produced it.
    if [ -n "$_addr" ] && ! valid_ipv4 "$_addr"; then
        _addr=""
    fi
    _host=$(cat "$HOSTNAME_PROC" 2>/dev/null)
    if ! valid_hostname "$_host"; then
        _host="goheishamon"
    fi
    _link=""
    if [ -n "$_iface" ] && [ -x "$IWINFO_BIN" ]; then
        _link=$("$IWINFO_BIN" "$_iface" info 2>/dev/null |
            awk 'tolower($0) ~ /quality/ {
                if (match($0, /[0-9]+\/[0-9]+/)) { print substr($0, RSTART, RLENGTH); exit }
            }')
    fi
    {
        printf '# ghm-effective v=1\n'
        printf 'interface=%s\n' "${_iface:-none}"
        printf 'address=%s\n' "${_addr:-none}"
        printf 'state=%s\n' "$_state"
        printf 'carrier=%s\n' "$_carrier"
        printf 'hostname=%s\n' "$_host"
        printf 'link=%s\n' "${_link:-none}"
        printf 'uptime_ms=%s\n' "$(uptime_ms)"
    } | write_atomic "$EFFECTIVE_FILE" 644
}

# The wired interface name is read from the bridge the vendor image builds, with a
# fixed fallback: it is never taken from a request.
lan_interface() {
    for _cand in eth0.2 eth0; do
        if [ -d "$SYS_CLASS_NET/$_cand" ]; then
            printf '%s' "$_cand"
            return 0
        fi
    done
    _br=$(uci -q get network."$LAN_NET".ifname 2>/dev/null)
    if [ "$_br" = "br-lan" ]; then
        _port=$(find "$SYS_CLASS_NET/br-lan" -maxdepth 1 -name 'lower-*' 2>/dev/null | head -n 1)
        _port="${_port##*/lower-}"
        if [ -n "$_port" ]; then
            printf '%s' "$_port"
            return 0
        fi
    fi
    printf 'lo'
}

# --------------------------------------------------------------------------
# network
# --------------------------------------------------------------------------

# Finds the wireless section that owns the station connection and sets $WLAN_SECTION to the
# selector that addressed it.
#
# There is no `wireless.wlan` section on this device. The station is an anonymous
# wifi-iface, which is what the image's own scripts write and read:
#
#   usr/bin/wifi_startup.sh      uci set wireless.@wifi-iface[0].network=wlan
#                                uci set wireless.@wifi-iface[0].mode=sta
#   usr/bin/specify_ssid_connect uci set wireless.@wifi-iface[0].ssid=...
#   usr/bin/wifi_init.sh         uci set wireless.@wifi-iface[0].encryption=psk2
#   usr/bin/network_init.sh, usr/bin/wps_mode.sh, usr/bin/uci_wps_setting.sh  (the same)
#
# UCI treats a section name and its index as two spellings of one section, and `@type[N]`
# indexes named sections too, so the index form works whichever way a given image was
# written — but only once something says which index is the station. On this generation of
# OpenWrt that cannot be `ifname`: the vendor scripts never set it, and where a config does
# carry it, the value is the radio (`radio0`), not the station netdev (`wlan0`). The
# `wlan0` the rest of this script uses is a kernel netdev name, seen in
# `iw dev wlan0 link` and /var/run/wpa_supplicant-wlan0.conf. What binds a section to that
# netdev is its `network` option, so `network=wlan` is the test, and `ifname=wlan0` only
# breaks a tie.
#
# A section that is not bound to `wlan` belongs to another interface — an access point the
# owner made, a second radio — and is left alone: writing the manager's network onto it
# would rename somebody else's Wi-Fi and leave the device's own management connection
# untouched, which is the failure that reports success.
#
#   0  exactly one station section, now in $WLAN_SECTION
#   1  the configuration has no station section bound to wlan
#   2  more than one section is bound to wlan — writing any of them would be a guess
#
# A section whose mode is set and is not `sta` is never a candidate, even when it is bound
# to wlan: turning an access point into a station would take down the owner's network.
#
# Writing `wireless.wlan.ssid` instead — which is what this script used to do — created a
# second, orphan section: `uci set` happily adds a named section no radio binds to, the
# real station kept its old network, and the operator was told their Wi-Fi had changed.
resolve_wifi_section() {
    _found=""
    _exact=""
    _n=0
    _i=0
    while [ "$_i" -lt "$WLAN_MAX_SECTIONS" ]; do
        _sel="wireless.@wifi-iface[$_i]"
        if [ "$(uci -q get "$_sel" 2>/dev/null)" = "wifi-iface" ]; then
            _if=$(uci -q get "$_sel.ifname" 2>/dev/null)
            _net=$(uci -q get "$_sel.network" 2>/dev/null)
            _mode=$(uci -q get "$_sel.mode" 2>/dev/null)
            if [ "$_net" = "$WLAN_NET" ]; then
                case "$_mode" in
                    '' | sta)
                        _n=$((_n + 1))
                        _found="$_sel"
                        if [ "$_if" = "$WLAN_IFACE" ]; then
                            _exact="$_sel"
                        fi
                        ;;
                esac
            fi
        fi
        _i=$((_i + 1))
    done
    if [ "$_n" -gt 1 ]; then
        WLAN_SECTION=""
        return 2
    fi
    if [ "$_n" -eq 0 ]; then
        WLAN_SECTION=""
        return 1
    fi
    # One section is bound to wlan. Prefer the one that also names the station radio: on a
    # config where both spellings exist that is the section netifd will answer for.
    if [ -n "$_exact" ]; then
        WLAN_SECTION="$_exact"
    else
        WLAN_SECTION="$_found"
    fi
    return 0
}

apply_network_uci() {
    # Wi-Fi first, before anything is staged. The section that owns the station radio has
    # to be known before this function writes a single option: `uci set` only stages, so a
    # refusal here means nothing was changed at all, and the manager can roll back to a
    # configuration it never touched.
    #
    #   rc 2 (ambiguous) is always a refusal, and so is an SSID with no section (rc 1):
    #   writing a network onto a radio that is not the station would leave the operator
    #   with a device that reported a Wi-Fi change while its real connection stayed as it
    #   was. A candidate that asks for no Wi-Fi on a device that has none is the one case
    #   with nothing to do, and it is not a failure.
    resolve_wifi_section
    _wifi=$?
    if [ "$_wifi" -eq 2 ]; then
        return 2
    fi
    if [ "$_wifi" -ne 0 ] && [ -n "$CFG_SSID" ] && [ "$CFG_SSID" != "clear" ]; then
        return 2
    fi

    # Addressing. dhcp drops the static block entirely: a stale address on a dhcp
    # interface is a broken configuration, not a preserved preference.
    case "$CFG_PROTOCOL" in
        dhcp)
            uci set "network.$LAN_NET.proto=dhcp" || return 1
            uci delete "network.$LAN_NET.ipaddr" 2>/dev/null
            uci delete "network.$LAN_NET.netmask" 2>/dev/null
            uci delete "network.$LAN_NET.gateway" 2>/dev/null
            uci delete "network.$LAN_NET.dns" 2>/dev/null
            ;;
        static)
            # The address pair cannot be removed: a static interface without an
            # address is not a configuration, it is a device that answers to nobody.
            # The operator switches the protocol to dhcp instead, which is the branch
            # above. The optional addresses may be cleared, and `clear` is the manager's
            # explicit token for that, never a value that could be stored.
            case "$CFG_IP" in clear) return 2 ;; esac
            case "$CFG_NETMASK" in clear) return 2 ;; esac
            valid_ipv4 "$CFG_IP" || return 2
            valid_ipv4 "$CFG_NETMASK" || return 2
            if [ -n "$CFG_GATEWAY" ] && [ "$CFG_GATEWAY" != "clear" ] &&
                ! valid_ipv4 "$CFG_GATEWAY"; then
                return 2
            fi
            if [ -n "$CFG_DNS" ] && [ "$CFG_DNS" != "clear" ] &&
                ! valid_ipv4 "$CFG_DNS"; then
                return 2
            fi
            uci set "network.$LAN_NET.proto=static" || return 1
            uci set "network.$LAN_NET.ipaddr=$CFG_IP" || return 1
            uci set "network.$LAN_NET.netmask=$CFG_NETMASK" || return 1
            if [ -n "$CFG_GATEWAY" ] && [ "$CFG_GATEWAY" != "clear" ]; then
                uci set "network.$LAN_NET.gateway=$CFG_GATEWAY" || return 1
            else
                uci delete "network.$LAN_NET.gateway" 2>/dev/null
            fi
            uci delete "network.$LAN_NET.dns" 2>/dev/null
            if [ -n "$CFG_DNS" ] && [ "$CFG_DNS" != "clear" ]; then
                uci add_list "network.$LAN_NET.dns=$CFG_DNS" || return 1
            fi
            ;;
        *)
            return 2
            ;;
    esac

    # Wi-Fi. No SSID, or the explicit removal token, means "management stays wired":
    # the station configuration is removed rather than left connected to a network the
    # operator has just abandoned. An SSID that is not `clear` always arrives with its
    # passphrase (the manager refuses an open network), so `encryption=psk2` is never a
    # lie — and if that invariant is ever broken, this refuses rather than writing an
    # open access point of its own.
    if [ -n "$CFG_SSID" ] && [ "$CFG_SSID" != "clear" ]; then
        if [ -z "$CFG_PSK" ] || [ "$CFG_PSK" = "clear" ]; then
            return 2
        fi
        uci set "$WLAN_SECTION.ssid=$CFG_SSID" || return 1
        uci set "$WLAN_SECTION.key=$CFG_PSK" || return 1
        uci set "$WLAN_SECTION.encryption=psk2" || return 1
        uci set "$WLAN_SECTION.mode=sta" || return 1
        uci set "$WLAN_SECTION.disabled=0" || return 1
        # The netifd side is a real name: wifi_startup.sh binds @wifi-iface[0] to a
        # `wlan` interface and gives it dhcp, and that interface is what carries the
        # device's default route once the station associates.
        uci set "network.$WLAN_NET=interface" 2>/dev/null
        uci set "network.$WLAN_NET.proto=dhcp" || return 1
    elif [ "$_wifi" -eq 0 ]; then
        uci set "$WLAN_SECTION.disabled=1" || return 1
        uci delete "$WLAN_SECTION.key" 2>/dev/null
        uci delete "$WLAN_SECTION.ssid" 2>/dev/null
        uci delete "$WLAN_SECTION.encryption" 2>/dev/null
    fi

    if [ -n "$CFG_HOSTNAME" ]; then
        valid_hostname "$CFG_HOSTNAME" || return 2
        uci set "system.@system[0].hostname=$CFG_HOSTNAME" || return 1
    fi
    return 0
}

# Commits and makes it live. `network restart` reloads wireless and renews the
# wired lease; it is the same path the vendor scripts use.
# The two calls that touch a live system are each in one named function, and they are
# the only absolute service paths in this file. That is a test hook, not a feature:
# manager/tests/test_scripts.sh reads this file with `.` and replaces the function with
# one that records what it was asked to do, so the whole script can be driven on a
# development host without restarting anybody's network. Executed normally, these are
# the vendor init scripts, exactly as the shell would call them by hand.
reload_network() {
    if [ -x /etc/init.d/network ]; then
        /etc/init.d/network restart >/dev/null 2>&1 || return 1
    elif command -v wifi >/dev/null 2>&1; then
        wifi reload >/dev/null 2>&1 || return 1
    else
        # No way to make netifd re-read the configuration: the committed file is
        # correct and the running stack is not, which is a failure, not a success.
        return 1
    fi
    return 0
}

# The name has to change now, not at the next boot: the manager's reconnect hints and
# the certificate's subject are derived from it, and a device that answers to the old
# name while reporting the new one is worse than one that simply fails. There is no
# `hostname` applet in this image, so the kernel value is written directly; the vendor
# init script (when it exists) is what makes it survive a reboot.
apply_hostname() {
    if [ -n "$CFG_HOSTNAME" ]; then
        printf '%s\n' "$CFG_HOSTNAME" >"$HOSTNAME_PROC" 2>/dev/null
    fi
    if [ -x /etc/init.d/system ]; then
        /etc/init.d/system start >/dev/null 2>&1
    fi
    return 0
}

commit_network() {
    uci commit network || return 1
    uci commit wireless || return 1
    uci commit system || return 1
    apply_hostname
    sync
    reload_network || return 1
    sleep 2
    return 0
}

do_network() {
    _source="$1"
    _op="$2"
    LAN_IFACE_NAME=$(lan_interface)
    reset_cfg
    read_candidate "$STATE_DIR/$_source"
    _rc=$?
    if [ "$_rc" -ne 0 ]; then
        case "$_rc" in
            1) report "$_op" failed file-missing ;;
            *) report "$_op" invalid uci-validation-failed ;;
        esac
        log "$_op: cannot use $_source (rc $_rc)"
        return 1
    fi
    if [ "$_op" = "restore-network" ] && [ -z "$CFG_PROTOCOL" ]; then
        # An empty rollback file would mean "restore nothing", which is how a
        # device ends up on a configuration nobody chose.
        report "$_op" failed rollback-missing
        log "$_op: rollback record carries no protocol"
        return 1
    fi
    apply_network_uci
    _rc=$?
    if [ "$_rc" -ne 0 ]; then
        report "$_op" invalid uci-validation-failed
        log "$_op: candidate refused before any write (rc $_rc)"
        return 1
    fi
    # The first commit may change UCI even if a later commit or the reload fails.
    # The pre-change report stops being suitable for reuse before that boundary.
    consume_baseline
    commit_network
    _rc=$?
    if [ "$_rc" -ne 0 ]; then
        report "$_op" failed reload-failed
        log "$_op: commit or network reload failed"
        write_effective
        return 1
    fi
    write_effective
    if [ "$_op" = "restore-network" ]; then
        report "$_op" restored none
    else
        report "$_op" ok none
    fi
    # Never log the SSID either: it can be a person's home network name.
    log "$_op: applied protocol=$CFG_PROTOCOL wifi=$([ -n "$CFG_SSID" ] && printf on || printf off)"
    return 0
}

# --------------------------------------------------------------------------
# collector configuration (MQTT)
# --------------------------------------------------------------------------

# The keys this manager owns, in the collector's own names. Everything else in the
# file belongs to the collector and is copied through untouched. `Readonly`,
# `EnableCommand` and `MqttTLSInsecure` are in this list and are additionally refused as
# carry-through keys (see PINNED_KEYS before read_candidate): their value is decided
# here, never by a record.
MANAGED_KEYS='^[[:space:]]*\(MqttServer\|MqttPort\|MqttLogin\|MqttPass\|MqttClientID\|MqttKeepalive\|MqttUseTLS\|MqttTLSInsecure\|MqttCaCertFile\|MqttClientCertFile\|MqttClientKeyFile\|Mqtt_topic_base\|Mqtt_set_base\|Readonly\|EnableCommand\)[[:space:]]*='

strip_managed_keys() {
    grep -iv "$MANAGED_KEYS" "$1" >"$2"
    _rc=$?
    [ "$_rc" -le 1 ] || return 1
    return 0
}

# The collector reads one TOML file. Two rules make this safe to automate:
#
#   - keys this manager does not own are copied through verbatim, so a newer
#     collector's options survive a manager that has never heard of them;
#   - the file is written to a temporary name and moved into place, so a failure
#     halfway cannot leave the collector without a configuration at all.
#
# Keep uploads in the manager's private inbox. Publish only validated regular
# PEMs to an alternate slot under a root-owned, collector-readable directory.
# Publish the TOML last: before the rename the collector still uses its old slot.
# The second slot is bounded, and it is never overwritten while referenced.
prepare_mqtt_tls_dir() {
    if [ ! -e "$MQTT_TLS_DIR" ] && [ ! -L "$MQTT_TLS_DIR" ]; then
        mkdir -m 0700 "$MQTT_TLS_DIR" || return 1
        chgrp "$COLLECTOR_GID" "$MQTT_TLS_DIR" && chmod 0750 "$MQTT_TLS_DIR" || return 1
    fi
    [ -d "$MQTT_TLS_DIR" ] && [ ! -L "$MQTT_TLS_DIR" ] || return 1
    LC_ALL=C ls -ldn "$MQTT_TLS_DIR" | awk -v u="$MQTT_TLS_UID" -v g="$COLLECTOR_GID" \
        '$1 == "drwxr-x---" && $3 == u && $4 == g { ok = 1 } END { exit !ok }'
}

copy_mqtt_pem() {
    "$MQTT_MANAGER" mqtt-material "$1"
}

# $1=PEM kind, $2=name within a slot, $3=keep|uploaded|clear.
install_mqtt_pem() {
    case "$3" in
        clear) return 0 ;;
        uploaded) copy_mqtt_pem "$1" >"$_slot/$2" || return 1 ;;
        keep|'')
            if [ -z "$_active" ] || [ ! -f "$_active/$2" ]; then return 0; fi
            [ ! -L "$_active/$2" ] && cat "$_active/$2" >"$_slot/$2" || return 1 ;;
        *) return 1 ;;
    esac
    chgrp "$COLLECTOR_GID" "$_slot/$2" && chmod 0640 "$_slot/$2"
}

write_toml_string() {
    # The settings record can carry quotes and backslashes in credentials.
    _toml_escaped=$(printf '%s\n' "$2" | sed 's/\\/\\\\/g; s/"/\\"/g') || return 1
    printf '%s = "%s"\n' "$1" "$_toml_escaped"
}

apply_mqtt_toml() (
    umask 077
    [ ! -L "$COLLECTOR_CONFIG" ] || return 1
    if [ -e "$COLLECTOR_CONFIG" ] && [ ! -f "$COLLECTOR_CONFIG" ]; then return 1; fi
    prepare_mqtt_tls_dir || return 1
    _active=
    _slot="$MQTT_TLS_DIR/a"
    if [ -f "$COLLECTOR_CONFIG" ]; then
        if grep -Fq "\"$MQTT_TLS_DIR/a/" "$COLLECTOR_CONFIG"; then
            _active=$_slot
            _slot="$MQTT_TLS_DIR/b"
        fi
        if grep -Fq "\"$MQTT_TLS_DIR/b/" "$COLLECTOR_CONFIG"; then
            [ -z "$_active" ] || return 1
            _active="$MQTT_TLS_DIR/b"
        fi
    fi
    # The parent is checked, root-owned, and not writable by the collector or
    # manager. Never walk or write into a symlink, including at a slot name.
    [ ! -L "$_slot" ] && { [ -z "$_active" ] || [ ! -L "$_active" ]; } || return 1
    rm -rf "$_slot" && mkdir -m 0700 "$_slot" || return 1
    _tmp=
    _committed=no
    trap 'if [ "$_committed" != yes ]; then rm -rf "$_slot"; fi; if [ -n "$_tmp" ]; then rm -f "$_tmp"; fi' 0
    trap 'exit 1' HUP INT TERM
    install_mqtt_pem ca ca.pem "$CFG_CA" &&
        install_mqtt_pem client_cert client.pem "$CFG_CLIENT_CERT" &&
        install_mqtt_pem client_key client.key "$CFG_CLIENT_KEY" || return 1
    if [ -f "$_slot/client.pem" ]; then
        [ -f "$_slot/client.key" ] || return 1
    else
        [ ! -f "$_slot/client.key" ] || return 1
    fi
    case "$CFG_TLS" in
        on|true|1) [ -s "$_slot/ca.pem" ] || return 1 ;;
    esac
    chgrp "$COLLECTOR_GID" "$_slot" && chmod 0750 "$_slot" || return 1
    _tmp=$(mktemp "$COLLECTOR_CONFIG.new.XXXXXX") || return 1
    if [ -f "$COLLECTOR_CONFIG" ]; then
        # `grep -v` exits 1 when nothing is left, which is a perfectly good file (one
        # that held nothing but keys this manager owns). Treating that as an error
        # would refuse the first apply on a freshly configured device.
        strip_managed_keys "$COLLECTOR_CONFIG" "$_tmp" || return 1
    fi

    {
        if [ -n "$CFG_HOST" ]; then
            printf 'MqttServer = "%s"\n' "$CFG_HOST"
            printf 'MqttPort = "%s"\n' "$CFG_PORT"
        else
            printf 'MqttServer = ""\n'
        fi
        if [ -n "$CFG_USER" ]; then
            write_toml_string MqttLogin "$CFG_USER" || return 1
        fi
        if [ -n "$CFG_PASS" ]; then
            write_toml_string MqttPass "$CFG_PASS" || return 1
        fi
        if [ -n "$CFG_CLIENT_ID" ]; then
            write_toml_string MqttClientID "$CFG_CLIENT_ID" || return 1
        fi
        if [ -n "$CFG_KEEPALIVE" ]; then
            printf 'MqttKeepalive = %s\n' "$CFG_KEEPALIVE"
        fi
        if [ -n "$CFG_TOPIC" ]; then
            printf 'Mqtt_topic_base = "%s"\n' "$CFG_TOPIC"
        fi
        if [ -n "$CFG_SET_BASE" ]; then
            printf 'Mqtt_set_base = "%s"\n' "$CFG_SET_BASE"
        fi
        case "$CFG_READONLY" in
            true|on|1) printf 'Readonly = true\n' ;;
            *) printf 'Readonly = false\n' ;;
        esac
        # The heat-pump write topics and the legacy shell channel are two different
        # options and neither is derived from the other. `EnableCommand` is what makes
        # the collector subscribe to `<set_base>/OSCommand`, and that handler execs
        # whatever a payload says as root (src/taw2mqtt.go HandleOSCommand): with it
        # on, any publisher on the broker is root on this device. An operator who
        # turns `Readonly` off is asking to control the heat pump over MQTT, not to
        # hand the operating system to whoever can reach port 1883, so this manager
        # pins it off unconditionally. Removing the legacy channel is the point of the
        # management plan (docs/device-management.md); the removal contract in
        # docs/recovery-access.md is explicit that it never comes back on, and nothing
        # in this file offers a way to ask for it.
        printf 'EnableCommand = false\n'
        case "$CFG_TLS" in
            on|true|1)
                printf 'MqttUseTLS = true\n'
                # Never true, whatever a candidate says: this manager will not
                # configure a TLS connection that does not verify the broker.
                printf 'MqttTLSInsecure = false\n'
                ;;
            *)
                printf 'MqttUseTLS = false\n'
                printf 'MqttTLSInsecure = false\n'
                ;;
        esac
        write_pem_ref MqttCaCertFile ca.pem
        write_pem_ref MqttClientCertFile client.pem
        write_pem_ref MqttClientKeyFile client.key
        # Keys this manager does not own, preserved exactly as stored.
        printf '%s' "$CFG_EXTRA"
    } >>"$_tmp" || return 1
    chgrp "$COLLECTOR_GID" "$_tmp" && chmod 0640 "$_tmp" || return 1
    # The old TOML and its slot remain intact until the new files are flushed.
    # BusyBox has sync, not a per-file fsync applet. Test JFFS2 durability on hardware.
    sync || return 1
    # Do not let a signal after the rename cause the cleanup trap to remove
    # the live slot. Before the rename either slot can be discarded safely.
    trap '' HUP INT TERM
    mv -f "$_tmp" "$COLLECTOR_CONFIG" || return 1
    _committed=yes
    sync
)

write_pem_ref() {
    if [ -f "$_slot/$2" ]; then
        printf '%s = "%s/%s"\n' "$1" "$_slot" "$2"
    else
        printf '%s = ""\n' "$1"
    fi
}

validate_mqtt_cfg() {
    if [ -n "$CFG_HOST" ]; then
        case "$CFG_HOST" in
            ''|*[!A-Za-z0-9.:-]*) return 2 ;;
        esac
        valid_port "$CFG_PORT" || return 2
    fi
    if [ -n "$CFG_KEEPALIVE" ] && ! valid_port "$CFG_KEEPALIVE"; then
        return 2
    fi
    if [ -n "$CFG_TLS" ] && ! valid_keyword "$CFG_TLS"; then
        return 2
    fi
    if [ -n "$CFG_READONLY" ] && ! valid_keyword "$CFG_READONLY"; then
        return 2
    fi
    # The final check happens against the private staged slot, not the
    # manager's inbox. A kept CA must be referenced by the live TOML.
    case "$CFG_TLS:$CFG_CA" in
        on:clear|true:clear|1:clear) return 2 ;;
        on:keep|true:keep|1:keep|on:|true:|1:)
            grep -Fq "\"$MQTT_TLS_DIR/a/ca.pem\"" "$COLLECTOR_CONFIG" ||
                grep -Fq "\"$MQTT_TLS_DIR/b/ca.pem\"" "$COLLECTOR_CONFIG" || return 2 ;;
    esac
    return 0
}

# The collector has to be told to re-read its file. Absent init script means the
# collector is not managed here at all (a development host), which is not a failure.
restart_collector() {
    if [ -x /etc/init.d/goheishamon ]; then
        /etc/init.d/goheishamon restart >/dev/null 2>&1 || return 1
    fi
    return 0
}

do_mqtt() {
    _source="$1"
    _op="$2"
    LAN_IFACE_NAME=$(lan_interface)
    reset_cfg
    read_candidate "$STATE_DIR/$_source"
    _rc=$?
    if [ "$_rc" -ne 0 ]; then
        case "$_rc" in
            1) report "$_op" failed file-missing ;;
            *) report "$_op" invalid uci-validation-failed ;;
        esac
        log "$_op: cannot use $_source (rc $_rc)"
        return 1
    fi
    # The manager's rollback record does not identify a published PEM generation.
    # Never replay an inbox upload or combine old settings with newly kept keys.
    if [ "$_op" = restore-mqtt ]; then
        case "$CFG_TLS:$CFG_CA:$CFG_CLIENT_CERT:$CFG_CLIENT_KEY" in
            on:*|true:*|1:*|*:*uploaded*)
                report "$_op" failed rollback-unverified
                log "$_op: prior TLS material is not bound to the rollback record"
                return 1
                ;;
        esac
        if grep -Fq "\"$MQTT_TLS_DIR/" "$COLLECTOR_CONFIG" 2>/dev/null; then
            report "$_op" failed rollback-unverified
            log "$_op: active TLS material cannot be safely matched to the rollback record"
            return 1
        fi
    fi
    validate_mqtt_cfg
    _rc=$?
    if [ "$_rc" -ne 0 ]; then
        report "$_op" invalid uci-validation-failed
        log "$_op: MQTT candidate refused before any write"
        return 1
    fi
    apply_mqtt_toml
    _rc=$?
    if [ "$_rc" -ne 0 ]; then
        report "$_op" failed reload-failed
        log "$_op: could not write $COLLECTOR_CONFIG"
        return 1
    fi
    # The collector has to be told to re-read the file. This is the same restart the
    # Status page button performs, and it is deliberately the last step: a restart
    # before the file exists would publish nothing new.
    restart_collector || {
        report "$_op" failed app-restart-failed
        log "$_op: configuration written but the collector did not restart"
        return 1
    }
    if [ "$_op" = "restore-mqtt" ]; then
        report "$_op" restored none
    else
        report "$_op" ok none
    fi
    # The broker host is not a secret; the credentials are, and they are never logged.
    log "$_op: applied host=$CFG_HOST port=$CFG_PORT tls=$CFG_TLS"
    if [ -n "$CFG_PINNED" ]; then
        # Key names only, never their values: a record that tried to re-pin one of these
        # is worth seeing in the log, and it was not obeyed.
        log "$_op: ignored carry-through of pinned collector keys: $CFG_PINNED"
    fi
    return 0
}

# --------------------------------------------------------------------------
# the live network baseline (W4, R09)
# --------------------------------------------------------------------------

# The question docs/settings-rollback.md §4.4 says nobody was asking: not "is the stored
# record a valid configuration" but "what is this device configured with right now". The
# effective report above answers part of it about the *interface* — an address the kernel
# holds — and deliberately carries no passphrase, because it is world-readable and feeds a
# browser. A restore needs the passphrase, so the baseline is a different object with a
# different audience: 0640 root:$MGR_GID, exactly one reader, and the manager verifies that
# provenance, this boot's id and the age before it believes a word of what is inside
# (src/config.zig: parseBaselineCapture, src/sys.zig: rootReportOk).
#
# Every value is read from the same UCI options apply_network_uci writes, and the function
# refuses rather than guesses. A baseline is only worth having if restoring it means going
# back to where the device was, so anything the manager's own record cannot hold makes the
# whole capture unreportable:
#
#   - a station section this script could not resolve to exactly one (`@wifi-iface` bound to
#     `wlan`), because writing the manager's network onto a radio that is not the station is
#     the failure that reports success
#   - a station that is disabled, or whose encryption is not plain WPA2: the record has no
#     field for either, so a restore would silently enable an interface or change a network's
#     security mode. Reporting the SSID without the key is not an option either — the manager
#     refuses an open network, so the capture would be unusable as a way back
#   - `proto` that is neither dhcp nor static, a static interface missing the address pair,
#     or an address that is not a canonical IPv4: a rollback slot holding a record the
#     manager's own validation rejects is worse than an empty one
#   - more than one DNS server: the record has room for one, and dropping the second would be
#     a change presented as a snapshot
#   - any value containing CR or LF: one option per line is the format, so such a value would
#     forge entries in a file the manager trusts as the current configuration
#
# On every refusal the file is removed rather than left standing. A capture nobody asked for
# is exactly the stale artifact this finding is about, and the manager reads absence as "the
# device could not be asked" — which is the truth, and fails closed.
BASELINE_FILE="/tmp/gh-baseline-network"
BOOT_ID_FILE="/proc/sys/kernel/random/boot_id"
MGR_GID=423

# True when `$1` can be written into the record: the format is one `key=value` per line, so
# an embedded line break in an SSID or a passphrase would become two options.
reportable_value() {
    _rv=$(printf '%s' "$1" | tr -d '\r\n')
    [ "$_rv" = "$1" ]
}

# This boot, in the exact spelling the manager compares against: the contents of
# /proc/sys/kernel/random/boot_id with surrounding whitespace removed and the hyphens kept
# (src/recovery.zig: readBootId). Digits and hyphens only, because a name in /tmp that had
# this content would otherwise be able to say anything.
boot_id_text() {
    if [ -L "$BOOT_ID_FILE" ] || [ ! -f "$BOOT_ID_FILE" ]; then
        return 1
    fi
    _bt=$(tr -d ' \t\n\r' <"$BOOT_ID_FILE" 2>/dev/null)
    if [ -z "$_bt" ]; then
        return 1
    fi
    case "$_bt" in
        *[!0-9a-fA-F-]*) return 1 ;;
    esac
    printf '%s' "$_bt"
}

# Builds the baseline record and prints it on success. Prints nothing and returns non-zero on
# any refusal, so the caller can never publish a half-record.
write_baseline() {
    _bl_boot=$(boot_id_text) || return 1
    _bl_ms=$(uptime_ms)

    _bl_proto=$(uci -q get "network.$LAN_NET.proto" 2>/dev/null)
    case "$_bl_proto" in
        dhcp | static) ;;
        *) return 1 ;;
    esac

    _bl_ip=""
    _bl_netmask=""
    _bl_gw=""
    _bl_dns=""
    if [ "$_bl_proto" = "static" ]; then
        _bl_ip=$(uci -q get "network.$LAN_NET.ipaddr" 2>/dev/null)
        _bl_netmask=$(uci -q get "network.$LAN_NET.netmask" 2>/dev/null)
        valid_ipv4 "$_bl_ip" || return 1
        valid_ipv4 "$_bl_netmask" || return 1
        _bl_gw=$(uci -q get "network.$LAN_NET.gateway" 2>/dev/null)
        if [ -n "$_bl_gw" ] && ! valid_ipv4 "$_bl_gw"; then
            return 1
        fi
        # `uci get` answers a list option with one value per line. More than one is a real
        # configuration the record cannot hold, and quietly keeping the first would make the
        # "way back" a different network than the one in use.
        _bl_dns=$(uci -q get "network.$LAN_NET.dns" 2>/dev/null)
        _bl_dns_n=$(printf '%s\n' "$_bl_dns" | grep -c '[^[:space:]]')
        if [ "${_bl_dns_n:-0}" -gt 1 ]; then
            return 1
        fi
        _bl_dns=$(printf '%s' "$_bl_dns" | tr -d '\n')
        if [ -n "$_bl_dns" ] && ! valid_ipv4 "$_bl_dns"; then
            return 1
        fi
    fi

    # Wi-Fi. An unresolvable section is a refusal (rc 1 with no station at all is not: a device
    # managed over the wire has no station configuration to report, and its baseline is then
    # exactly the addressing above).
    _bl_ssid=""
    _bl_psk=""
    resolve_wifi_section
    _bl_wifi=$?
    if [ "$_bl_wifi" -eq 2 ]; then
        return 1
    fi
    if [ "$_bl_wifi" -eq 0 ]; then
        if [ "$(uci -q get "$WLAN_SECTION.disabled" 2>/dev/null)" = "1" ]; then
            return 1
        fi
        _bl_ssid=$(uci -q get "$WLAN_SECTION.ssid" 2>/dev/null)
        _bl_enc=$(uci -q get "$WLAN_SECTION.encryption" 2>/dev/null)
        case "$_bl_enc" in
            '' | psk | psk2 | psk-mixed | tkip | ccmp)
                # `tkip`/`ccmp` are spelled here the way the vendor scripts write them; the
                # manager's own record always restores `psk2`, which is what those stations
                # negotiate anyway. Anything else (none, wep, enterprise) has no representation.
                ;;
            *) return 1 ;;
        esac
        if [ -n "$_bl_ssid" ]; then
            # The apply/restore path always configures the station as a DHCP client.
            # A static station configuration cannot round-trip through this schema.
            [ "$(uci -q get "network.$WLAN_NET.proto" 2>/dev/null)" = dhcp ] || return 1
            _bl_psk=$(uci -q get "$WLAN_SECTION.key" 2>/dev/null)
            # An SSID with no WPA2 key is not a configuration this manager can hold or write
            # back: reporting it would either refuse the whole capture downstream or, worse,
            # promise a restore that turns an open network into an encrypted one.
            [ -n "$_bl_psk" ] || return 1
            reportable_value "$_bl_ssid" || return 1
            reportable_value "$_bl_psk" || return 1
        fi
    fi

    _bl_host=$(uci -q get "system.@system[0].hostname" 2>/dev/null)
    if ! valid_hostname "$_bl_host"; then
        _bl_host=$(cat "$HOSTNAME_PROC" 2>/dev/null)
        if ! valid_hostname "$_bl_host"; then
            _bl_host=""
        fi
    fi

    {
        printf 'ghm-netbase v=1\n'
        printf 'boot=%s\n' "$_bl_boot"
        printf 'captured_ms=%s\n' "$_bl_ms"
        printf 'ghm-net v=1\n'
        printf 'protocol=%s\n' "$_bl_proto"
        if [ -n "$_bl_ssid" ]; then
            printf 'ssid=%s\n' "$_bl_ssid"
            printf 'psk=%s\n' "$_bl_psk"
        fi
        if [ -n "$_bl_ip" ]; then printf 'ip=%s\n' "$_bl_ip"; fi
        if [ -n "$_bl_netmask" ]; then printf 'netmask=%s\n' "$_bl_netmask"; fi
        if [ -n "$_bl_gw" ]; then printf 'gateway=%s\n' "$_bl_gw"; fi
        if [ -n "$_bl_dns" ]; then printf 'dns=%s\n' "$_bl_dns"; fi
        if [ -n "$_bl_host" ]; then printf 'hostname=%s\n' "$_bl_host"; fi
    }
    return 0
}

# Publishes the capture for the manager to read, and makes sure it cannot be read by anybody
# else: the mode is what keeps a passphrase out of every local process's hands, and the group
# is what keeps it readable by the one service that needs it. A chgrp that fails (no such
# group on this image) removes the file rather than leaving a 0640 root:root record nobody can
# use, because the manager's provenance check would reject it anyway and a file that lies about
# who can read it is worse than no file.
publish_baseline() {
    # An empty capture is not a baseline. Writing it would leave a file whose header the manager
    # rejects but whose presence the shell reads as "the device was described" — and every caller
    # reaches here after a refusal, so the refusal has to stay one.
    [ -n "$1" ] || return 1
    printf '%s\n' "$1" | write_atomic "$BASELINE_FILE" 640 "$MGR_GID"
}

consume_baseline() {
    # Single use by construction: the moment the network is changed, what this file describes
    # stops being true. The manager has already copied it into $STATE_DIR/rollback-network,
    # which is the durable record of what to go back to.
    rm -f "$BASELINE_FILE"
}

do_snapshot() {
    LAN_IFACE_NAME=$(lan_interface)
    write_effective
    _bl=$(write_baseline)
    if [ -n "$_bl" ] && publish_baseline "$_bl"; then
        log "snapshot-network: reported the live interface and the baseline"
    else
        # The effective half is still true, and the manager's own capture check decides what
        # the missing baseline means for a change: refusal, not a guess.
        rm -f "$BASELINE_FILE"
        log "snapshot-network: reported the live interface, baseline not reportable"
    fi
    report "snapshot-network" ok none
    return 0
}

# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------

LAN_IFACE_NAME=""

main() {
    # Fixed search path, set before any command runs: this file executes as root, so
    # it resolves its applets from the packaged directories rather than from whatever
    # environment it inherited.
    PATH="/usr/sbin:/usr/bin:/sbin:/bin"
    export PATH

    if [ "$(id -u)" != "0" ]; then
        # Nothing here works without root, and failing loudly is better than writing a
        # half configuration through a permission error.
        echo "gh_settings.sh must run as root" >&2
        return 4
    fi

    case "$1" in
        snapshot-network) do_snapshot ;;
        apply-network) do_network candidate-network apply-network ;;
        restore-network) do_network rollback-network restore-network ;;
        apply-mqtt) do_mqtt candidate-mqtt apply-mqtt ;;
        restore-mqtt) do_mqtt rollback-mqtt restore-mqtt ;;
        provision-network) do_network provision-network provision-network ;;
        provision-mqtt) do_mqtt provision-mqtt provision-mqtt ;;
        *)
            echo "usage: gh_settings.sh snapshot-network|apply-network|restore-network|apply-mqtt|restore-mqtt|provision-network|provision-mqtt" >&2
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
    gh_settings.sh)
        main "$@"
        exit $?
        ;;
esac

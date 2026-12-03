#!/bin/sh
# Real kernel socket credentials, executable inode and monotonic-progress
# readers. The sender and supervisor PID sources are injected here; this does
# NOT qualify the packaged procd. Everything runs in a private user namespace
# (mapped root) so the root-owned 0750 socket parent and the peer credentials
# are exercised without touching the host. No host escalation.
#
# Usage: run_update_progress.sh NATIVE_PROBE [MIPS_PROBE]
# The probe uses its own executable as the "live" reference: the sender child is
# a fork of the probe, so its exe is the same inode. On real hardware the
# collector runs natively and the transaction hands probation the verified
# collector fd instead.
set -eu
[ "$#" -ge 1 ] && [ "$#" -le 2 ] || exit 2
GHM_PROBE=$(realpath "$1")
GHM_MIPS=${2:+$(realpath "$2")}
export GHM_PROBE GHM_MIPS
# --mount gives the namespace a private mount table so the tmpfs scratch below
# can be mounted without touching the host.
exec unshare --user --map-root-user --mount sh <<'INNER'
set -eu
probe=$GHM_PROBE
mips=${GHM_MIPS:-}
qemu=""
if [ -n "$mips" ]; then
    qemu=$(command -v qemu-mips-static || command -v qemu-mips)
fi
mkdir -p /tmp/opencode
work=$(mktemp -d /tmp/opencode/ghm-probe-XXXXXXXX)
trap 'umount "$work" 2>/dev/null; rm -rf "$work"' EXIT
# The progress socket parent must live on tmpfs/ramfs — the device's volatile
# storage (ghm_progress_directory_ok checks f_type). /tmp is tmpfs on some
# hosts but not CI runners (overlay rootfs); mount a private tmpfs inside the
# namespace so the check is exercised identically everywhere.
mount -t tmpfs -o mode=0755 tmpfs "$work" ||
    { echo "cannot mount tmpfs scratch for the progress suite" >&2; exit 1; }
mkdir "$work/ota"
chmod 0750 "$work/ota"
printf 'different bytes\n' > "$work/other"
run_native() { "$probe" "$work" "$1"; }
run_mips() { "$qemu" -strace "$mips" "$work" "$1" 2>"$work/trace"; }
# fstat64 dev/inode identity ABI (the primitive production probation uses for
# exe identity), proven without /proc/exe which qemu-user remaps.
expect_rc() { want=$1; shift; if "$@"; then got=0; else got=$?; fi; [ "$got" = "$want" ] || { echo "samefile: want rc=$want got=$got for: $*" >&2; exit 1; }; }
expect_rc 0 "$probe" samefile "$probe" "$probe"
expect_rc 1 "$probe" samefile "$probe" "$work/other"
printf "native: fstat64 same-file identity accepted / different-file refused\n"
run_native socket-probe
printf "native: kernel credentials + exe inode + start ticks + advancing progress accepted\n"
run_native socket-missing-supervisor
printf "native: missing supervisor continuity refused\n"
# ---------------------------------------------------------------------------
# The candidate a release device actually runs.
#
# A bundle built with `--upx` puts a self-extracting stub in front of the collector, so the process
# probation has to accept is one whose on-disk bytes are not the code that executes. Nothing in the
# sampler may notice the difference: the executable is still one inode, the start ticks still belong
# to this pid, and the counters still advance. Packing this build's own probe is what makes the claim
# about a real self-extracting binary instead of about a copy of some bytes, and the refusal cases
# have to stay refusals: a packed collector that loses its supervisor continuity is still unsupervised.
# ---------------------------------------------------------------------------
upx_bin=$(command -v upx) ||
    { echo "upx is required: a release collector is packed, and probation is what judges it" >&2; exit 1; }
cp "$probe" "$work/probe-packed"
chmod 700 "$work/probe-packed"
"$upx_bin" -q "$work/probe-packed" >/dev/null ||
    { echo "upx could not pack the probe" >&2; exit 1; }
[ "$(stat -c '%s' "$work/probe-packed")" != "$(stat -c '%s' "$probe")" ] ||
    { echo "upx left the probe unchanged, so nothing was packed" >&2; exit 1; }
mkdir -p "$work/packed" "$work/packed/ota"
chmod 0750 "$work/packed/ota"
"$work/probe-packed" "$work/packed" socket-probe
printf "packed: kernel credentials + exe inode + start ticks + advancing progress accepted\n"
"$work/probe-packed" "$work/packed" socket-missing-supervisor
printf "packed: missing supervisor continuity still refused\n"
rm -f "$work/probe-packed"
if [ -n "$mips" ]; then
    # fstat64 identity ABI on MIPS big-endian (no /proc/exe dependency).
    expect_rc 0 "$qemu" "$mips" samefile "$mips" "$mips"
    expect_rc 1 "$qemu" "$mips" samefile "$mips" "$work/other"
    "$qemu" -strace "$mips" samefile "$mips" "$mips" 2>"$work/samefile.trace"
    grep -q "fstat64" "$work/samefile.trace" || { echo "MIPS samefile did not use fstat64" >&2; exit 1; }
    if grep -E "statx|openat2|Unknown syscall" "$work/samefile.trace"; then echo "MIPS samefile used post-3.14 syscall" >&2; exit 1; fi
    printf "MIPS/QEMU: fstat64 same-file identity accepted / different-file refused (3.14 ABI)\n"
    # qemu-user remaps /proc/<own-pid>/exe across fork, so exe-inode equality is
    # native-qualified; on MIPS prove credentials + ticks + progress + the 3.14
    # syscall path (fstat64 ABI is proven by the root-transaction suite).
    run_mips socket-creds-probe
    # clock_gettime64 is allowed: musl __clock_gettime falls back to the old
    # clock_gettime on ENOSYS (Linux 3.14), proven in libc/musl/src/time. Reject
    # only syscalls with no such fallback. The root-transaction path avoids
    # time64 entirely and is audited more strictly.
    if grep -E "Unknown syscall|ENOSYS|statx|openat2|copy_file_range|memfd_create|renameat2" "$work/trace"; then
        echo "MIPS trace used a post-3.14 syscall without fallback" >&2; exit 1
    fi
    printf "MIPS/QEMU: kernel credentials + start ticks + advancing progress accepted (3.14 syscalls)\n"
    run_mips socket-creds-missing-supervisor
    printf "MIPS/QEMU: missing supervisor continuity refused\n"
fi
INNER
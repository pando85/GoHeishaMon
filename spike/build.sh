#!/bin/bash
# Reproducible build script for Zig MIPS32r2 BE soft-float spike
# Usage: ./build.sh [clean|debug|release|all]

set -e

SPIKE_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SPIKE_DIR"

TARGET="mips-linux-musleabi"
CPU="mips32r2"

clean() {
    echo "Cleaning build artifacts..."
    rm -rf zig-out zig-cache
}

build_debug() {
    echo "Building Debug..."
    zig build -Dtarget="$TARGET" -Dcpu="$CPU" -Doptimize=Debug
    mkdir -p zig-out/bin-debug zig-out/bin-debug-stripped
    cp zig-out/bin/hello zig-out/bin-debug/
    cp zig-out/bin/serial_smoke zig-out/bin-debug/
    llvm-strip --strip-all zig-out/bin-debug/hello -o zig-out/bin-debug-stripped/hello
    llvm-strip --strip-all zig-out/bin-debug/serial_smoke -o zig-out/bin-debug-stripped/serial_smoke
    echo "Debug build complete"
}

build_release() {
    echo "Building ReleaseSmall..."
    zig build -Dtarget="$TARGET" -Dcpu="$CPU" -Doptimize=ReleaseSmall
    mkdir -p zig-out/bin-release zig-out/bin-release-stripped
    cp zig-out/bin/hello zig-out/bin-release/
    cp zig-out/bin/serial_smoke zig-out/bin-release/
    llvm-strip --strip-all zig-out/bin-release/hello -o zig-out/bin-release-stripped/hello
    llvm-strip --strip-all zig-out/bin-release/serial_smoke -o zig-out/bin-release-stripped/serial_smoke
    echo "ReleaseSmall build complete"
}

try_upx() {
    echo "Attempting UPX compression..."
    mkdir -p zig-out/bin-release-upx zig-out/bin-debug-upx
    
    # Try UPX on release-stripped (may fail if too small)
    if /usr/local/bin/upx --best -o zig-out/bin-release-upx/hello zig-out/bin-release-stripped/hello 2>/dev/null; then
        echo "UPX: release hello compressed"
    else
        echo "UPX: release hello too small or failed"
        cp zig-out/bin-release-stripped/hello zig-out/bin-release-upx/hello
    fi
    
    if /usr/local/bin/upx --best -o zig-out/bin-release-upx/serial_smoke zig-out/bin-release-stripped/serial_smoke 2>/dev/null; then
        echo "UPX: release serial_smoke compressed"
    else
        echo "UPX: release serial_smoke too small or failed"
        cp zig-out/bin-release-stripped/serial_smoke zig-out/bin-release-upx/serial_smoke
    fi
    
    # Try UPX on debug-stripped
    /usr/local/bin/upx --best -o zig-out/bin-debug-upx/hello zig-out/bin-debug-stripped/hello 2>&1 | tail -1
    /usr/local/bin/upx --best -o zig-out/bin-debug-upx/serial_smoke zig-out/bin-debug-stripped/serial_smoke 2>&1 | tail -1
    echo "UPX compression complete"
}

run_qemu() {
    echo "Running under qemu-mips..."
    if [ -x /tmp/opencode/qemu-mips-static ]; then
        echo "=== hello (release) ==="
        /tmp/opencode/qemu-mips-static zig-out/bin-release/hello
        echo ""
        echo "=== serial_smoke (release) ==="
        /tmp/opencode/qemu-mips-static zig-out/bin-release/serial_smoke
    else
        echo "qemu-mips-static not found at /tmp/opencode/qemu-mips-static"
        echo "Download from: https://github.com/multiarch/qemu-user-static/releases/download/v7.2.0-1/qemu-mips-static"
    fi
}

show_sizes() {
    echo ""
    echo "=== Size Summary ==="
    echo "Debug:"
    ls -lh zig-out/bin-debug/ 2>/dev/null || echo "  (not built)"
    echo "Debug stripped:"
    ls -lh zig-out/bin-debug-stripped/ 2>/dev/null || echo "  (not built)"
    echo "ReleaseSmall:"
    ls -lh zig-out/bin-release/ 2>/dev/null || echo "  (not built)"
    echo "ReleaseSmall stripped:"
    ls -lh zig-out/bin-release-stripped/ 2>/dev/null || echo "  (not built)"
    echo "ReleaseSmall stripped + UPX:"
    ls -lh zig-out/bin-release-upx/ 2>/dev/null || echo "  (not built)"
}

case "${1:-all}" in
    clean)
        clean
        ;;
    debug)
        build_debug
        show_sizes
        ;;
    release)
        build_release
        try_upx
        show_sizes
        ;;
    run)
        run_qemu
        ;;
    all)
        clean
        build_debug
        build_release
        try_upx
        show_sizes
        echo ""
        echo "To run under qemu: $0 run"
        ;;
    *)
        echo "Usage: $0 [clean|debug|release|all|run]"
        exit 1
        ;;
esac

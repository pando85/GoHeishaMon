#!/usr/bin/env python3
"""Screen local CZ-TAW1B factory artifacts; this does not authorize a flash."""

import argparse
import hashlib
import stat
import sys
from pathlib import Path


# Nominal vendor limits, not a substitute for the device's captured map.
KERNEL_CAP = 1472 * 1024
ROOTFS_CAP = 6464 * 1024


def screen(path: Path, limit: int, magic: bytes, expected: str | None) -> tuple[int, str]:
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError(f"{path}: expected a regular file")
    with path.open("rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{path}: {limit}-byte nominal limit exceeded")
    if len(data) < 96 or not data.startswith(magic):
        raise ValueError(f"{path}: missing expected image header")
    digest = hashlib.sha256(data).hexdigest()
    if expected is not None and digest != expected:
        raise ValueError(f"{path}: does not match approved SHA-256")
    return len(data), digest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--rootfs", type=Path, required=True)
    parser.add_argument("--kernel-sha256", help="compare with independently recorded digest")
    parser.add_argument("--rootfs-sha256", help="compare with independently recorded digest")
    args = parser.parse_args()
    try:
        results = [
            ("kernel", *screen(args.kernel, KERNEL_CAP, b"\x27\x05\x19\x56", args.kernel_sha256)),
            ("rootfs", *screen(args.rootfs, ROOTFS_CAP, b"hsqs", args.rootfs_sha256)),
        ]
    except (OSError, ValueError) as exc:
        print(f"Artifact screen refused: {exc}", file=sys.stderr)
        return 1
    for name, size, digest in results:
        print(f"{name}: {size} bytes, SHA-256 {digest}")
    print("Artifact screen only: no device map, boot, recovery, or write authorization established.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

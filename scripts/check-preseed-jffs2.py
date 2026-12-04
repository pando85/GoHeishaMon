#!/usr/bin/env python3
"""Reject preseed images that are not uncompressed big-endian JFFS2."""

import argparse
import struct
from pathlib import Path


ERASE_BLOCK = 65536


def check(image):
    if len(image) < 12 or image[:2] != b"\x19\x85":
        raise ValueError("missing big-endian JFFS2 magic")
    offset = inodes = 0
    while offset < len(image):
        if image[offset : offset + 4] == b"\xff" * 4:
            offset += 4
            continue
        if len(image) - offset < 12:
            raise ValueError(f"truncated node header at {offset:#x}")
        magic, kind, size = struct.unpack_from(">HHI", image, offset)
        end = offset + size
        if (magic != 0x1985 or size < 12 or end > len(image)
                or offset // ERASE_BLOCK != (end - 1) // ERASE_BLOCK):
            raise ValueError(f"invalid node header at {offset:#x}")
        if kind == 0xE002:  # JFFS2_NODETYPE_INODE
            if size < 68:
                raise ValueError(f"truncated inode at {offset:#x}")
            csize, dsize, compr = struct.unpack_from(">IIB", image, offset + 48)
            if compr != 0:
                raise ValueError(f"compressed inode (type {compr:#04x}) at {offset:#x}")
            if csize != dsize or size != 68 + csize:
                raise ValueError(f"invalid uncompressed inode size at {offset:#x}")
            inodes += 1
        elif kind not in (0xE001, 0x2003, 0x2004):  # dirent, cleanmarker, padding
            raise ValueError(f"unexpected node type {kind:#06x} at {offset:#x}")
        offset = (end + 3) & ~3
    if not inodes:
        raise ValueError("no inode nodes")
    return inodes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    args = parser.parse_args()
    try:
        count = check(args.image.read_bytes())
    except (OSError, ValueError) as err:
        parser.exit(1, f"preseed JFFS2: {err}\n")
    print(f"preseed JFFS2: {count} uncompressed inode nodes verified")


if __name__ == "__main__":
    main()

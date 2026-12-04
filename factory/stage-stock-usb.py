"""Stage a generic factory build for offline stock-USB qualification only."""
import argparse
import hashlib
from pathlib import Path
import re
import shutil
import tempfile

NAMES = {
    "kernel.bin": "openwrt-ar71xx-generic-cus531-16M-kernel.bin",
    "rootfs-squashfs.bin": "openwrt-ar71xx-generic-cus531-16M-rootfs-squashfs.bin",
}


def stage(source: Path, destination: Path):
    # Never source manifest.env: it contains build metadata, not shell code.
    fields = {}
    for line in (source / "manifest.env").read_text().splitlines():
        if line.startswith("#") or not line:
            continue
        key, value = line.split("=", 1)
        if key in fields:
            raise ValueError("duplicate manifest field")
        fields[key] = value
    if (fields.get("target_model"), fields.get("factory_profile"),
            fields.get("trial_revert_env_sha256")) != (
            "CZ-TAW1B", "generic-offline", "absent-offline-only"):
        raise ValueError("requires a generic CZ-TAW1B build without migration preseed")
    if not re.fullmatch(r"[0-9a-f]{40}", fields.get("commit", "")):
        raise ValueError("invalid commit")
    images = {}
    for filename, prefix, budget in (
        ("kernel.bin", "kernel", 1472 * 1024),
        ("rootfs-squashfs.bin", "rootfs_image", 6464 * 1024),
    ):
        path = source / filename
        if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= budget:
            raise ValueError("invalid image: " + filename)
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if (not 0 < len(data) <= budget or
                fields.get(prefix + "_bytes") != str(len(data)) or
                fields.get(prefix + "_sha256") != digest):
            raise ValueError("image does not match manifest: " + filename)
        if filename.startswith("rootfs") and data[:4] != b"hsqs":
            raise ValueError("not a little-endian SquashFS image")
        if filename.startswith("kernel") and data[:4] != bytes.fromhex("27051956"):
            raise ValueError("not a legacy U-Boot kernel image")
        images[NAMES[filename]] = data
    # The output is a host-side qualification directory, never a mounted USB.
    # Require a fresh directory, so no old enrollment or firmware survives.
    destination.mkdir()
    try:
        media = destination / "usb-root"
        media.mkdir()
        checksums = []
        for name, data in images.items():
            (media / name).write_bytes(data)
            checksums.append(f"{hashlib.sha256(data).hexdigest()}  usb-root/{name}")
        (destination / "sha256sums.txt").write_text("\n".join(checksums) + "\n")
        (destination / "manifest.env").write_bytes((source / "manifest.env").read_bytes())
        (destination / "NOT-FOR-FLASH.txt").write_text(
            "OFFLINE QUALIFICATION ONLY — NOT APPROVED TO FLASH\n"
            "Stock updater acceptance, slot preservation and rollback are unverified.\n"
            "Do not copy to a device or publish as an installable release.\n")
    except Exception:
        shutil.rmtree(destination)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    try:
        stage(args.source, args.destination)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"stock USB staging refused: {exc}\n")


if __name__ == "__main__":
    main()

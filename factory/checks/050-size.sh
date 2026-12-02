#!/bin/sh
# check 050: flash budget — the image fits within the nominal partition sizes.
#
# The nominal partition sizes (6464 KiB rootfs, 1472 KiB kernel) are the
# rounded erase-block-aligned sizes observed on the board. They are NOT
# writable capacity: the writable overlay is a separate partition whose size
# can only be measured on the device. This check asserts the image fits within
# the nominal budget, and that the manifest records the writable overlay as
# unmeasured.
set -eu

rootfs_size=$(wc -c < "$OUT/rootfs-squashfs.bin")
kernel_size=$(wc -c < "$OUT/kernel.bin")

# --- rootfs within budget ----------------------------------------------------
if [ "$rootfs_size" -gt "$ROOTFS_BUDGET" ]; then
	echo "rootfs image is $rootfs_size bytes > nominal $ROOTFS_BUDGET"
	exit 1
fi

# --- kernel within budget ----------------------------------------------------
if [ "$kernel_size" -gt "$KERNEL_BUDGET" ]; then
	echo "kernel artifact is $kernel_size bytes > nominal $KERNEL_BUDGET"
	exit 1
fi

# --- manifest budget lines match measured sizes ------------------------------
manifest_rootfs=$(grep '^rootfs_image_bytes=' "$OUT/manifest.env" | cut -d= -f2)
manifest_kernel=$(grep '^kernel_bytes=' "$OUT/manifest.env" | cut -d= -f2)
[ "$manifest_rootfs" = "$rootfs_size" ] || {
	echo "manifest rootfs_image_bytes=$manifest_rootfs != measured $rootfs_size"
	exit 1
}
[ "$manifest_kernel" = "$kernel_size" ] || {
	echo "manifest kernel_bytes=$manifest_kernel != measured $kernel_size"
	exit 1
}

# --- manifest says writable overlay is unmeasured ----------------------------
if ! grep -q '^writable_overlay_measured=no' "$OUT/manifest.env"; then
	echo "manifest does not record writable_overlay_measured=no"
	exit 1
fi

# --- erase block alignment ---------------------------------------------------
rootfs_blocks=$(( (rootfs_size + ERASE_BLOCK - 1) / ERASE_BLOCK ))
kernel_blocks=$(( (kernel_size + ERASE_BLOCK - 1) / ERASE_BLOCK ))
manifest_rootfs_blocks=$(grep '^budget_rootfs_used_erase_blocks=' "$OUT/manifest.env" | cut -d= -f2 | cut -d/ -f1)
manifest_kernel_blocks=$(grep '^budget_kernel_used_erase_blocks=' "$OUT/manifest.env" | cut -d= -f2 | cut -d/ -f1)
[ "$manifest_rootfs_blocks" = "$rootfs_blocks" ] || {
	echo "manifest rootfs erase blocks=$manifest_rootfs_blocks != measured $rootfs_blocks"
	exit 1
}
[ "$manifest_kernel_blocks" = "$kernel_blocks" ] || {
	echo "manifest kernel erase blocks=$manifest_kernel_blocks != measured $kernel_blocks"
	exit 1
}

echo "flash budget: rootfs $rootfs_size/$ROOTFS_BUDGET ($rootfs_blocks blocks), kernel $kernel_size/$KERNEL_BUDGET ($kernel_blocks blocks), overlay unmeasured"

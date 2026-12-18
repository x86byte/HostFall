#!/bin/bash
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
ALPINE_VER=3.25.1
ALPINE_FILE="alpine-minirootfs-${ALPINE_VER}-x86_64.tar.gz"
ALPINE_SHA="b1382140c8e6c1b83d2aa7a1e2f1ea96d049110e9e75f79ea64af63ec0fa5a53"
ALPINE_URL="https://dl-cdn.alpinelinux.org/alpine/v3.25/releases/x86_64/${ALPINE_FILE}"

mkdir -p "$D/dl"
if [ ! -f "$D/dl/$ALPINE_FILE" ] || ! echo "$ALPINE_SHA  $D/dl/$ALPINE_FILE" | sha256sum -c - >/dev/null 2>&1; then
  echo "[tiny] downloading $ALPINE_FILE"
  curl -fsSL -o "$D/dl/$ALPINE_FILE" "$ALPINE_URL"
fi
echo "$ALPINE_SHA  $D/dl/$ALPINE_FILE" | sha256sum -c -

rm -rf "$D/rootfs"
mkdir -p "$D/rootfs"
tar -xzf "$D/dl/$ALPINE_FILE" -C "$D/rootfs"

cp "$D/init.sh" "$D/rootfs/init"
chmod 755 "$D/rootfs/init"
echo "[tiny] compiling static C++ /exploit"
g++ -static -O2 -Wall -Wno-address-of-packed-member -o "$D/rootfs/exploit" "$D/../hostfall.cpp"
chmod 755 "$D/rootfs/exploit"

( cd "$D/rootfs" && find . | cpio -o -H newc 2>/dev/null | gzip -9 ) > "$D/initramfs_tiny_linux.cpio.gz"
echo "[tiny] initramfs: $(stat -c '%s bytes' "$D/initramfs_tiny_linux.cpio.gz")"

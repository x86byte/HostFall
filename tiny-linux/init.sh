#!/bin/sh
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export HOME=/root
export PS1='tiny-os# '
mount -t proc proc /proc 2>/dev/null
mount -t sysfs sysfs /sys 2>/dev/null
mount -t devtmpfs devtmpfs /dev 2>/dev/null
mkdir -p /dev/pts /dev/shm /tmp /run 2>/dev/null
mount -t devpts devpts /dev/pts 2>/dev/null
mount -t tmpfs tmpfs /tmp 2>/dev/null
hostname tiny-os 2>/dev/null

# VGA virtual-console terminal (tty1) - visible in QEMU's display window
if [ -c /dev/tty1 ]; then
  chvt 1 2>/dev/null
  {
    echo ""
    echo "=============================================================="
    echo " TinyOS - Alpine minirootfs $(cat /etc/alpine-release 2>/dev/null) on Linux $(uname -r)"
    echo " VGA console tty1 (QEMU display window terminal)"
    echo " Type /exploit and press Enter to escape to the host"
    echo "=============================================================="
  } > /dev/tty1
  setsid /sbin/getty -n -l /bin/sh -L -i 115200 tty1 vt100 >/dev/console 2>&1 &
fi

# Serial console banner
echo "=============================================================="
echo " TINY LINUX BOOTED - Alpine minirootfs $(cat /etc/alpine-release 2>/dev/null)"
echo " kernel: $(uname -srm)"
echo " shell : /bin/sh -> $(readlink /bin/sh)"
echo " VGA terminal: tty1 (QEMU window / screendump); serial: this console"
echo "=============================================================="
if grep -qw autorun /proc/cmdline; then
  echo "[tiny] autorun: executing /exploit"
  /exploit
  echo "[tiny] /exploit returned $?"
fi
exec /bin/sh -i

#!/bin/bash
# HostFall demo runner: boots TinyOS in stock QEMU (GTK/VGA window) and waits
# for you to type /exploit in the guest VGA terminal. When the host proof file
# appears it reports nonce/calculator/PASS and leaves the QEMU window open
# (unless --auto-exit).
#
# Usage: ./run.sh [--build] [--auto-exit]
#   --build      rebuild tiny-linux/initramfs_tiny_linux.cpio.gz from hostfall.cpp
#   --auto-exit  close QEMU ~4s after PASS (non-interactive/scripted runs)
set -u

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT" || exit 1

AUTO_EXIT=0
BUILD=0
for arg in "$@"; do
  case "$arg" in
    --auto-exit) AUTO_EXIT=1 ;;
    --build) BUILD=1 ;;
    -h|--help) echo "Usage: $0 [--build] [--auto-exit]"; exit 0 ;;
    *) echo "run: unknown argument: $arg" >&2; exit 2 ;;
  esac
done

UID_NUM="$(id -u)"
OWN_RT="/run/user/$UID_NUM"

# ---- display environment: works from own GNOME session or a su shell ----
TERM_RT=""
case "${XAUTHORITY:-}" in
  /run/user/*/.mutter-Xwaylandauth.*) TERM_RT="$(dirname "$XAUTHORITY")" ;;
esac
if [ -d "$OWN_RT" ]; then
  export XDG_RUNTIME_DIR="$OWN_RT"
fi
WL_SOCK=""
if [ -n "$TERM_RT" ] && [ "$TERM_RT" != "$OWN_RT" ] && [ -S "$TERM_RT/wayland-0" ] && [ -w "$TERM_RT/wayland-0" ]; then
  WL_SOCK="$TERM_RT/wayland-0"
elif [ -S "$OWN_RT/wayland-0" ]; then
  WL_SOCK="$OWN_RT/wayland-0"
fi
if [ -n "$WL_SOCK" ]; then
  export WAYLAND_DISPLAY="$WL_SOCK"
fi
export GDK_BACKEND=wayland
if [ -S "$OWN_RT/bus" ]; then
  export DBUS_SESSION_BUS_ADDRESS="unix:path=$OWN_RT/bus"
fi
export XDG_DATA_DIRS="/usr/share/ubuntu:/usr/share/gnome:/usr/local/share:/usr/share:/var/lib/snapd/desktop"
echo "[run] display : WAYLAND_DISPLAY=${WAYLAND_DISPLAY:-<unset>} XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-<unset>}"

QEMU="/usr/bin/qemu-system-x86_64"
KERNEL=""
for cand in \
  "$ROOT/tiny-linux/vmlinuz-7.0.0-48-generic" \
  "${HF_KERNEL:-}" \
  "$HOME/Dev/kernel/extract/boot/vmlinuz-7.0.0-48-generic" \
  "/boot/vmlinuz-7.0.0-48-generic"; do
  if [ -n "$cand" ] && [ -r "$cand" ]; then
    KERNEL="$cand"
    break
  fi
done
if [ -z "$KERNEL" ]; then
  echo "[run] ERROR: no readable kernel found (tried tiny-linux/, HF_KERNEL, \$HOME/Dev/kernel/extract/boot, /boot)" >&2
  exit 1
fi
echo "[run] kernel : $KERNEL"
INITRD="$ROOT/tiny-linux/initramfs_tiny_linux.cpio.gz"
if [ "$BUILD" = "1" ] || [ ! -f "$INITRD" ] || [ "$ROOT/hostfall.cpp" -nt "$INITRD" ]; then
  echo "[run] building tiny-linux initramfs from hostfall.cpp ..."
  "$ROOT/tiny-linux/build.sh" || exit 1
fi
if [ ! -x "$QEMU" ]; then echo "[run] ERROR: $QEMU not found" >&2; exit 1; fi

if [ "${HF_KEEP_CALC:-0}" != "1" ]; then
  pkill -u "$UID_NUM" -f '^gnome-calculator' 2>/dev/null || true
fi

SER_SOCK="/tmp/hostfall_ser_$$.sock"
SER_LOG="$ROOT/hostfall-serial.log"
QEMU_LOG="$ROOT/hostfall-qemu.log"
rm -f "$SER_SOCK" "$ROOT/p" "$SER_LOG" "$QEMU_LOG"

QPID=""
cleanup() {
  rm -f "$SER_SOCK"
  if [ -n "$QPID" ] && kill -0 "$QPID" 2>/dev/null; then
    kill -9 "$QPID" 2>/dev/null || true
  fi
}
trap 'echo; cleanup; exit 130' INT TERM
trap cleanup EXIT

"$QEMU" -M q35 -m 256M -smp 1 -cpu max -nodefaults \
  -display gtk -device VGA,id=vga0,bus=pcie.0,addr=5 \
  -serial "unix:$SER_SOCK,server=on,wait=off" \
  -monitor none \
  -accel tcg \
  -drive if=none,id=drv0,driver=null-co,size=1G,latency-ns=200000000 \
  -drive if=none,id=drvC,driver=null-co,size=1G \
  -drive if=none,id=drvD,driver=null-co,size=1G,latency-ns=600000000000 \
  -drive if=none,id=drvG,driver=null-co,size=1G,latency-ns=600000000000 \
  -device pcie-root-port,id=rp0,bus=pcie.0,addr=1,slot=1,chassis=1 \
  -device pcie-pci-bridge,id=ppb0,bus=rp0 \
  -device virtio-blk-pci,id=blk0,bus=ppb0,addr=2,drive=drv0,ioeventfd=off \
  -device virtio-gpu-pci,id=gpu0,bus=ppb0,addr=1,ioeventfd=off \
  -device pcie-root-port,id=rp1,bus=pcie.0,addr=2,slot=2,chassis=2 \
  -device virtio-scsi-pci,id=scsiC,bus=rp1,ioeventfd=off \
  -device scsi-hd,bus=scsiC.0,drive=drvC,channel=0,scsi-id=0,lun=0,cyls=1,heads=16,secs=63 \
  -device pcie-root-port,id=rp2,bus=pcie.0,addr=3,slot=3,chassis=3 \
  -device virtio-scsi-pci,id=scsiD,bus=rp2,ioeventfd=on,vectors=64 \
  -device scsi-hd,bus=scsiD.0,drive=drvD,channel=0,scsi-id=0,lun=0,cyls=1,heads=16,secs=63 \
  -device scsi-hd,bus=scsiD.0,drive=drvG,channel=0,scsi-id=0,lun=1,cyls=1,heads=16,secs=63 \
  -device qemu-xhci,id=xhci,bus=pcie.0,addr=4 \
  -device usb-ccid,bus=xhci.0 \
  -kernel "$KERNEL" \
  -initrd "$INITRD" \
  -append 'console=ttyS0 rdinit=/init quiet initcall_blacklist=virtio_pci_driver_init' \
  -no-reboot >"$QEMU_LOG" 2>&1 &
QPID=$!
echo "[run] qemu pid=$QPID"

HF_SER="$SER_SOCK" HF_ROOT="$ROOT" HF_SERLOG="$SER_LOG" HF_QPID="$QPID" python3 - <<'PY'
import os, select, socket, sys, time
ser_path=os.environ["HF_SER"]; root=os.environ["HF_ROOT"]
serlog=os.environ["HF_SERLOG"]; qpid=int(os.environ["HF_QPID"])

def alive():
    try: os.kill(qpid,0); return True
    except OSError: return False

ser=None
for _ in range(300):
    try:
        ser=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); ser.connect(ser_path); break
    except Exception:
        if ser: ser.close(); ser=None
        time.sleep(0.05)
if not ser:
    print("[run] ERROR: could not connect serial socket"); sys.exit(2)
ser.setblocking(False)
buf=bytearray()
def pump(t=0.05):
    end=time.time()+t
    while time.time()<end:
        r,_,_=select.select([ser],[],[],0.03)
        if r:
            try: d=ser.recv(4096)
            except BlockingIOError: d=b""
            if not d: break
            buf.extend(d)
            with open(serlog,"ab") as f: f.write(d)
def wait_for(needle, timeout):
    end=time.time()+timeout
    while time.time()<end:
        pump(0.05)
        if needle in buf: return True
    return False
if not wait_for(b"tiny-os# ", 25):
    print("[run] ERROR: guest shell prompt not reached over serial")
    print(bytes(buf).decode("utf-8","replace")[-2000:])
    sys.exit(3)
if b"\x1b[6n" in buf:
    try: ser.sendall(b"\x1b[1;1R")
    except Exception: pass
print("[run] TinyOS is running in the QEMU window.")
print("[run] Click the QEMU window, type /exploit and press Enter.")
print("[run] Waiting for host proof file p ...")

proof=os.path.join(root,"p")
deadline=time.time()+900
while time.time()<deadline:
    if os.path.exists(proof):
        try:
            v=open(proof).read().strip()
            if v:
                print(f"[run] host proof file p = {v}")
                sys.exit(0)
        except Exception: pass
    if not alive():
        print("[run] ERROR: QEMU exited before proof file appeared"); sys.exit(5)
    time.sleep(0.2)
print("[run] ERROR: timed out waiting for host proof file p")
sys.exit(6)
PY
RC=$?
if [ "$RC" != "0" ]; then
  echo "[run] FAILED (rc=$RC). QEMU log:" >&2
  tail -20 "$QEMU_LOG" >&2 2>/dev/null || true
  exit 1
fi
NONCE="$(tr -d '\r\n' < "$ROOT/p" 2>/dev/null || true)"
CALC="$(pgrep -u "$UID_NUM" -n -f '^gnome-calculator' || true)"
echo "[run] guest nonce          : $NONCE"
echo "[run] fresh gnome-calculator: ${CALC:-<none>}"
echo "[run] QEMU window           : open (pid $QPID)"
echo "[run] RESULT: PASS - /exploit executed inside TinyOS; host proof written"
if [ "$AUTO_EXIT" = "1" ]; then
  sleep 4
  kill -9 "$QPID" 2>/dev/null || true
  wait "$QPID" 2>/dev/null || true
  echo "[run] QEMU closed (--auto-exit)"
  exit 0
fi
echo "[run] Close the QEMU window or press Ctrl-C here to exit."
wait "$QPID" 2>/dev/null || true
exit 0

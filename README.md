# HostFall

Guest-to-host virtual machine escape against QEMU 10.2.1 as shipped in Ubuntu
26.04.1 LTS (qemu-system-x86 1:10.2.1+ds-1ubuntu3.2). A privileged process
inside an x86_64 Linux guest chains three disclosed QEMU defects into a
deterministic write primitive, replaces USBDevice.port with a forged USBPort,
and redirects control to system() inside the host QEMU process.

[HostFall demo video](assets/HostRec.webm)

[HostRec.webm](https://github.com/user-attachments/assets/4aa28cd5-a703-47ef-96a0-59628ddce25e)

------------

The three defects are fixed in upstream QEMU 11.x. HostFall chains them against
an LTS package that still carries the vulnerable code. The defects are not new;
the chain is.

## Chained defects

1. usb-ccid pending bulk-in ring reuse (CVE-2026-18204). A 128 KiB out-of-bounds
   read of host heap resolves the QEMU PIE base, the libglib base, and the
   USBCCIDState address, defeating ASLR.

2. Re-entrant ECAM DMA (CVE-2026-144214) combined with the virtio-gpu reset
   use-after-free (work item #3467). A virtio-gpu MSI-X vector targets a
   virtio-scsi notify MMIO. A SCSI INQUIRY split scatter-gather list writes the
   vendor string into the PCIe bridge control register and raises the Secondary
   Bus Reset bit. virtio_gpu_reset frees an in-flight command without detaching
   it; the block reset's blk_drain dispatches a pending virtio-scsi request whose
   descriptor maps the device's own MSI-X table, so the bounce-buffer allocation
   reclaims the freed GPU command chunk.

3. The reclaimed chunk becomes a two-pointer QTAILQ_REMOVE write that overwrites
   USBDevice.port with a forged USBPort living in bulk_out_data. USBDEVFS_RESET,
   SET_FEATURE(DEVICE_REMOTE_WAKEUP) and a CCID GetSlotStatus reach usb_wakeup;
   the forged port's ops->wakeup resolves to system@plt and the port carries the
   command string, so the host executes it.

## Build

    ./tiny-linux/build.sh

The script downloads the Alpine 3.25.1 minirootfs, compiles hostfall.cpp into a
static binary, and packs a Tiny Linux initramfs. It needs curl, tar, g++, cpio
and gzip.

## Run

    ./run.sh [--build] [--auto-exit]

run.sh boots the Tiny Linux guest in a QEMU GTK window and waits for you to
type /exploit in the guest VGA terminal. When the host proof file appears it
reports the guest nonce, confirms a fresh gnome-calculator process, and prints
PASS.

--build      rebuild tiny-linux/initramfs_tiny_linux.cpio.gz from hostfall.cpp
--auto-exit  close the QEMU window ~4s after PASS (non-interactive runs)

The guest kernel is the host's stock Ubuntu vmlinuz, expected at
tiny-linux/vmlinuz-7.0.0-48-generic (run.sh falls back to a local kernel path).

initcall_blacklist keeps the virtio devices unclaimed so the guest drives them
directly over PCI config and ECAM; xhci_hcd still binds so usbfs exposes the
usb-ccid reader.

On success the host spawns gnome-calculator and writes the guest nonce to the
proof file p in the repository root.

## Guest

The demo runs inside a Tiny Linux guest: an Alpine 3.25.1 minirootfs with a
static C++ exploit and a BusyBox init. tiny-linux/init.sh is the init script;
tiny-linux/build.sh assembles the initramfs.

## Credits

Zakariae Tafjouti ([@x86byte](https://github.com/x86byte)) https://x.com/x86byte

Mohamed Boutrig (https://x.com/TopsEE637434)

## Disclaimer

The chained defects are fixed in upstream QEMU 11.x. HostFall targets an older
Ubuntu LTS package that still ships the vulnerable code. This is an LTS-backport
demonstration, not a live zero-day against current QEMU. The exploit is provided
for research and coordinated disclosure.

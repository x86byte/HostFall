# HostFall

Guest-to-host virtual machine escape against QEMU 10.2.1 as shipped in Ubuntu
26.04.1 LTS (qemu-system-x86 1:10.2.1+ds-1ubuntu3.2). A privileged process
inside an x86_64 Linux guest chains three disclosed QEMU defects into a
deterministic write primitive, replaces USBDevice.port with a forged USBPort,
and redirects control to system() inside the host QEMU process.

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

Boot the Tiny Linux guest on the stock QEMU with the vulnerable device layout.
The guest kernel is the host's stock Ubuntu vmlinuz, for example
/boot/vmlinuz-7.0.0-48-generic.

    /usr/bin/qemu-system-x86_64 -M q35 -m 256M -smp 1 -cpu max -nodefaults \
      -display none -serial stdio -monitor none -accel tcg \
      -drive if=none,id=drv0,driver=null-co,size=1G,latency-ns=200000000 \
      -drive if=none,id=drvC,driver=null-co,size=1G \
      -drive if=none,id=drvD,driver=null-co,size=1G,latency-ns=600000000000 \
      -drive if=none,id=drvG,driver=null-co,size=1G,latency-ns=600000000000 \
      -device pcie-root-port,id=rp0,slot=1,chassis=1 \
      -device pcie-pci-bridge,id=ppb0,bus=rp0 \
      -device virtio-blk-pci,id=blk0,bus=ppb0,addr=2,drive=drv0,ioeventfd=off \
      -device virtio-gpu-pci,id=gpu0,bus=ppb0,addr=1,ioeventfd=off \
      -device pcie-root-port,id=rp1,slot=2,chassis=2 \
      -device virtio-scsi-pci,id=scsiC,bus=rp1,ioeventfd=off \
      -device scsi-hd,bus=scsiC.0,drive=drvC,channel=0,scsi-id=0,lun=0 \
      -device pcie-root-port,id=rp2,slot=3,chassis=3 \
      -device virtio-scsi-pci,id=scsiD,bus=rp2,ioeventfd=on,vectors=64 \
      -device scsi-hd,bus=scsiD.0,drive=drvD,channel=0,scsi-id=0,lun=0 \
      -device scsi-hd,bus=scsiD.0,drive=drvG,channel=0,scsi-id=0,lun=1 \
      -device qemu-xhci,id=xhci,addr=4 \
      -device usb-ccid,bus=xhci.0 \
      -kernel /boot/vmlinuz-7.0.0-48-generic \
      -initrd tiny-linux/initramfs_tiny_linux.cpio.gz \
      -append 'console=ttyS0 rdinit=/init quiet initcall_blacklist=virtio_pci_driver_init'

initcall_blacklist keeps the virtio devices unclaimed so the guest drives them
directly over PCI config and ECAM; xhci_hcd still binds so usbfs exposes the
usb-ccid reader.

On success the host spawns gnome-calculator and writes the guest nonce to a
proof file in the working directory.

## Guest

The demo runs inside a Tiny Linux guest: an Alpine 3.25.1 minirootfs with a
static C++ exploit and a BusyBox init. tiny-linux/init.sh is the init script;
tiny-linux/build.sh assembles the initramfs.

## Credits

Zakariae Tafjouti ([@x86byte](https://github.com/x86byte))) https://x.com/x86byte

Mohamed Boutrig (https://x.com/TopsEE637434)

## Disclaimer

The chained defects are fixed in upstream QEMU 11.x. HostFall targets an older
Ubuntu LTS package that still ships the vulnerable code. This is an LTS-backport
demonstration, not a live zero-day against current QEMU. The exploit is provided
for research and coordinated disclosure.

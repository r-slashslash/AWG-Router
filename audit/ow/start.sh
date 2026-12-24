#!/usr/bin/env bash
cd /root/ow
nohup qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 512 -drive file=ow.img,if=virtio,format=raw \
  -netdev tap,id=l,ifname=owt-lan,script=no,downscript=no -device virtio-net-pci,netdev=l,mac=52:54:00:00:01:01 \
  -netdev tap,id=w,ifname=owt-wan,script=no,downscript=no -device virtio-net-pci,netdev=w,mac=52:54:00:00:01:02 \
  -display none -serial file:/root/ow/serial.log >/root/ow/qemu.log 2>&1 &

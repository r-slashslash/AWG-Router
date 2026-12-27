#!/usr/bin/env bash
# ВРЕМЕННЫЙ стенд этапа 3.2, часть 4: настоящая прошивка OpenWrt в QEMU. Скачать образ (сверить по sha256sums), поднять сеть, запустить.
#   OW=<версия> bash vm.sh   (root)
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
apt-get install -y -qq qemu-system-x86 qemu-utils >/dev/null 2>&1 || { apt-get update -qq; apt-get install -y -qq qemu-system-x86 qemu-utils >/dev/null; }
mkdir -p /root/ow; cd /root/ow
f=openwrt-$OW-x86-64-generic-ext4-combined.img.gz
for base in https://downloads.openwrt.org https://archive.openwrt.org; do
  curl -fsSL --retry 3 -o "$f" "$base/releases/$OW/targets/x86/64/$f" && curl -fsSL -o sums "$base/releases/$OW/targets/x86/64/sha256sums" && break
done
grep " \*$f\$" sums | sha256sum -c -
gunzip -kf "$f" || [ $? = 2 ]          # у образа хвост после архива — gunzip предупреждает
mv "${f%.gz}" ow.img; qemu-img resize -f raw ow.img 512M >/dev/null
for b in lan wan; do
  ip link add "owb-$b" type bridge; ip link set "owb-$b" up
  ip tuntap add "owt-$b" mode tap; ip link set "owt-$b" master "owb-$b" up
done
ip addr add 192.168.1.2/24 dev owb-lan
ip addr add 203.0.113.1/24 dev owb-wan
ip link add ow-srv type dummy 2>/dev/null; ip addr add 198.18.0.1/32 dev ow-srv; ip link set ow-srv up
sysctl -qw net.ipv4.ip_forward=1
up=$(ip -4 route show default | awk '{print $5; exit}')
iptables -t nat -I POSTROUTING -s 203.0.113.0/24 -o "$up" -j MASQUERADE        # роутеру — интернет: за пакетами
iptables -t nat -I POSTROUTING -o owb-wan -d 203.0.113.2 -j SNAT --to-source 198.18.0.1      # сервер панели для роутера — не сосед, а адрес в интернете
for d in owb-lan owb-wan; do for c in FORWARD DOCKER-USER; do iptables -w -I "$c" -i "$d" -j ACCEPT; iptables -w -I "$c" -o "$d" -j ACCEPT; done; done
bash "$HERE/start.sh"

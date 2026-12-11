#!/usr/bin/env bash
# ВРЕМЕННЫЙ стенд этапа 2.3, часть 6г (основа — стенд части 4а этапа 2.2): LXD на машине GitHub и непривилегированный контейнер с вложенностью — «сервер в LXC»
# (основа — audit/lxc127/host.sh этапа 2.1). macvlan и WireGuard ядра на машине запрещает (или нет) сам workflow до этого
# шага. /tmp/branch.tgz — код ветки. Удалить с веткой audit-tmp-236d.
set -uo pipefail
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
command -v lxc >/dev/null || snap install lxd
lxd waitready --timeout 180 || true
lxd init --auto
lxc version
lxc network set lxdbr0 ipv6.address none || true
# Docker машины ставит пересылке DROP — сети LXD нужен проход
for c in DOCKER-USER FORWARD; do
  iptables -I "$c" -i lxdbr0 -j ACCEPT 2>/dev/null; iptables -I "$c" -o lxdbr0 -j ACCEPT 2>/dev/null
done
echo "on the machine: macvlan $(grep -c '^macvlan ' /proc/modules) wireguard $(grep -c '^wireguard ' /proc/modules) (loaded modules)"
lxc launch ubuntu:24.04 awgr -c security.nesting=true || exit 1
for _ in $(seq 1 90); do lxc exec awgr -- sh -c 'getent hosts ghcr.io >/dev/null 2>&1' && break; sleep 2; done
lxc exec awgr -- cloud-init status --wait || true
echo "container: privileged=$(lxc config get awgr security.privileged) nesting=$(lxc config get awgr security.nesting)"
echo "uid_map inside: $(lxc exec awgr -- cat /proc/self/uid_map | tr -s ' ')"
lxc exec awgr -- sh -c 'apt-get update -qq >/dev/null 2>&1; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables curl python3 wireguard-tools iproute2 >/dev/null 2>&1; nft --version; command -v wg; systemd-detect-virt'
lxc exec awgr -- mkdir -p /root/src /root/upg
tar -C "$SRC" --exclude=.git -cf - . | lxc exec awgr -- tar -C /root/src -xf -
lxc file push -q /tmp/branch.tgz awgr/root/upg/branch.tgz
lxc exec awgr -- sh -c 'ls -la /root/upg; curl -fsS -o /dev/null -w "ghcr %{http_code}\n" https://ghcr.io/v2/ || true'

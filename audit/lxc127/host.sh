#!/usr/bin/env bash
# ВРЕМЕННЫЙ стенд этапа 2.1, часть 2б (1.27.0): LXD на машине GitHub и непривилегированный контейнер с вложенностью —
# «сервер в LXC». $1 — allowed | forbidden (macvlan на машине: как есть или запрещён модулем), /tmp/branch.tgz — код ветки.
set -uo pipefail
MV=${1:-allowed}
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
if [ "$MV" = forbidden ]; then
  modprobe -r macvlan 2>/dev/null
  echo 'install macvlan /bin/false' >/etc/modprobe.d/no-macvlan.conf
  ip link add mvt-d type dummy; ip link add link mvt-d name mvt-m type macvlan mode bridge && echo "macvlan still works?!" || echo "macvlan is forbidden on this machine"
  ip link del mvt-d
else
  echo "macvlan module on the machine before: $(grep -c '^macvlan ' /proc/modules)"
fi
lxc launch ubuntu:24.04 awgr -c security.nesting=true || exit 1
for i in $(seq 1 90); do lxc exec awgr -- sh -c 'getent hosts ghcr.io >/dev/null 2>&1' && break; sleep 2; done
lxc exec awgr -- cloud-init status --wait || true
echo "container: privileged=$(lxc config get awgr security.privileged) nesting=$(lxc config get awgr security.nesting)"
echo "uid_map inside: $(lxc exec awgr -- cat /proc/self/uid_map | tr -s ' ')"
lxc exec awgr -- sh -c 'apt-get update -qq >/dev/null 2>&1; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables curl python3 >/dev/null 2>&1; nft --version; systemd-detect-virt'
lxc exec awgr -- mkdir -p /root/src /root/upg
tar -C "$SRC" --exclude=.git -cf - . | lxc exec awgr -- tar -C /root/src -xf -
lxc file push -q /tmp/branch.tgz awgr/root/upg/branch.tgz
lxc exec awgr -- sh -c 'ls -la /root/upg; curl -fsS -o /dev/null -w "ghcr %{http_code}\n" https://ghcr.io/v2/ || true'

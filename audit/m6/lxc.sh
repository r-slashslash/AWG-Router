#!/usr/bin/env bash
# ВРЕМЕННЫЙ стенд этапа 2.5, часть 4 (основа — audit/p5s/lxc.sh ветки audit-tmp-24m): LXD на машине GitHub и непривилегированный
# контейнер с вложенностью — «сервер в LXC»; внутрь — весь клон (с .git: стенд собирает архивы `git archive HEAD`). Дальше
# шаги — `lxc exec awgr -- env … bash /root/src/audit/m6/st.sh …`. Удалить с веткой audit-tmp-25g.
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
lxc launch ubuntu:24.04 awgr -c security.nesting=true || exit 1
for _ in $(seq 1 90); do lxc exec awgr -- sh -c 'getent hosts ghcr.io >/dev/null 2>&1' && break; sleep 2; done
lxc exec awgr -- cloud-init status --wait || true
echo "container: privileged=$(lxc config get awgr security.privileged) nesting=$(lxc config get awgr security.nesting)"
echo "uid_map inside: $(lxc exec awgr -- cat /proc/self/uid_map | tr -s ' ')"
lxc exec awgr -- sh -c 'apt-get update -qq >/dev/null 2>&1; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables curl python3 wireguard-tools iproute2 git ufw >/dev/null 2>&1; nft --version; command -v wg git; systemd-detect-virt'
lxc exec awgr -- mkdir -p /root/src
tar -C "$SRC" -cf - . | lxc exec awgr -- tar -C /root/src -xf -
lxc exec awgr -- sh -c 'cd /root/src && git -c safe.directory="*" log --oneline -1; curl -fsS -o /dev/null -w "ghcr %{http_code}\n" https://ghcr.io/v2/ || true'

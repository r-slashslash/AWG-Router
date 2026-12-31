export DEBIAN_FRONTEND=noninteractive
P=$(ls -d /root/out/py/cpython-3.13*/bin 2>/dev/null | head -1)
export PATH=/root/wrap:/root/out/bin:$P:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PYTHONPATH=/root/out/pyr:/root/src
cd /root/src
case $1 in
setup)
  set -e
  . /etc/os-release; echo "$PRETTY_NAME, $(uname -r)"
  systemctl stop unattended-upgrades apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
  [ "$VERSION_CODENAME" = bullseye ] && sed -i '/security/d' /etc/apt/sources.list    # хранилище обновлений закрыто вместе с поддержкой
  for i in 1 2 3; do apt-get -o DPkg::Lock::Timeout=300 update -qq && break; sleep 10; done
  apt-get -o DPkg::Lock::Timeout=300 install -y -qq --no-install-recommends docker.io iptables iproute2 nftables ufw openssl ca-certificates >/dev/null
  mkdir -p /root/wrap /root/nft; tar -C /root/nft -xf /root/out/nft.tar
  n=$(cd /root/nft && find . -name nft -type f | head -1)
  printf '#!/bin/sh\nexec /root/nft/lib/ld-musl-x86_64.so.1 --library-path /root/nft/usr/lib:/root/nft/lib /root/nft/%s "$@"\n' "$n" > /root/wrap/nft
  printf '#!/bin/sh\nif [ "$1" = build ]; then for a in "$@"; do [ "$p" = -t ] && exec /usr/bin/docker tag awgr-prebuilt "$a"; p=$a; done; fi\nexec /usr/bin/docker "$@"\n' > /root/wrap/docker
  chmod +x /root/wrap/*
  gunzip -c /root/out/image.tgz | /usr/bin/docker load
  nft --version; /usr/sbin/nft --version; docker version -f '{{.Server.Version}}'; python3.13 --version
  ln -sf $P/python3.13 /root/wrap/python3
  for m in nft_tproxy nf_tproxy_ipv4 nft_fib_ipv4 nft_reject_ipv4 nft_queue macvlan ifb sch_htb tcp_bbr wireguard; do
    printf '%-18s ' $m; modprobe $m 2>/dev/null && echo yes || echo no; done
  ;;
road) python3 -m unittest tests.test_v127_s31f tests.test_v127_s31g.HandRoadTest -v ;;
domains) python3 tests/domains_socks_e2e.py ;;
router) python3 tests/container_e2e.py router ;;
host) (while sleep 3; do /usr/sbin/nft list tables > /dev/null 2>&1; echo "nft of this system: rc $?"; done) > /tmp/mon.log 2>&1 &
  trap 'sort /tmp/mon.log | uniq -c' EXIT
  docker tag awgr-prebuilt e2e-wg-tools; E2E_DOCK_IMAGE=e2e-wg-tools python3 tests/host_e2e.py; rc=$?
  journalctl -u awg-router-wg -u awg-quick@awg0 --no-pager 2>/dev/null | head -60; exit $rc ;;
dmesg) dmesg | grep -iE 'warn|bug|oops|call trace|nft|tproxy' | tail -60; free -m ;;
esac

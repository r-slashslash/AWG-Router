#!/usr/bin/env bash
# ВРЕМЕННЫЙ стенд: свой выход в непривилегированном LXC (как Docker и панель в LXC): tproxy, IP_TRANSPARENT, адрес чужого сайта у ответа
set -e
R=$1; id=$(docker create "$R" true); docker cp "$id:/usr/local/bin/nt" /tmp/nt; docker cp "$id:/usr/local/bin/hev-socks5-tunnel" /tmp/hev; docker rm "$id" >/dev/null
command -v lxc >/dev/null || snap install lxd; lxd init --auto
iptables -I DOCKER-USER -i lxdbr0 -j ACCEPT; iptables -I DOCKER-USER -o lxdbr0 -j ACCEPT
lsmod | grep -c tproxy || true
lxc launch ubuntu:24.04 a31 -c security.nesting=true >/dev/null; sleep 15
lxc exec a31 -- sh -c 'cat /proc/self/uid_map; for i in 1 2 3 4 5; do apt-get update -qq && apt-get install -y -qq nftables iputils-ping >/dev/null 2>&1 && break; sleep 10; done; nft --version; python3 -V; ls -la /dev/net/tun'
tar --exclude=.git -c . | lxc exec a31 -- sh -c 'mkdir -p /w /tmp/s31 && tar -x -C /w'
lxc file push /tmp/nt a31/tmp/s31/nt --mode 755; lxc file push /tmp/hev a31/tmp/s31/hev --mode 755
lxc exec a31 -- sh -c 'cd /w && HEV=/tmp/s31/hev TAG=lxc GROUPS31=fn LINK=veth PROGS=direct,hev,own python3 audit/s31/stand.py; tail -n 5 /tmp/s31/*.log'
lsmod | grep tproxy || true

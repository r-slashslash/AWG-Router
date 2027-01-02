#!/usr/bin/env bash
# Что делал с пингом hev-socks5-tunnel из образа 1.26.0: его TUN, маршрут на него и ping
set -x
IMG=$(curl -fsSL https://github.com/r-slashslash/AWG-Router/releases/download/v1.26.0/awg-router.tar.gz | tar -xzO awg-router/IMAGES | sed -n 's/^PANEL_IMAGE=//p')
docker pull -q "$IMG" | cut -c1-30
cat >/tmp/h.yml <<Y
tunnel:
  name: 'awgr9'
  mtu: 8500
  ipv4: '169.254.200.9'
socks5:
  address: '127.0.0.1'
  port: 1080
  udp: 'udp'
misc:
  log-file: stderr
  log-level: warn
Y
docker run --rm --privileged --network none -v /tmp/h.yml:/h.yml --entrypoint sh "$IMG" -c '
hev-socks5-tunnel /h.yml & sleep 1; ip link show awgr9 | head -1; ip addr add 10.9.9.9/32 dev lo; ip link set lo up; ip route add 198.51.100.0/24 dev awgr9 src 10.9.9.9
ping -c 3 -W 2 198.51.100.80; ip -s link show awgr9 | tail -4'
docker run --rm --privileged --network none -v /tmp/h.yml:/h.yml -v $PWD/audit/ya4b/hev.py:/hev.py --entrypoint python3 "$IMG" /hev.py
exit 0

#!/bin/bash
# Стенд части 2в (дополнение 1г), круг части 2г — новый конфиг: переходит ли настоящий Chrome на DoH, если среди DNS устройства есть адрес из его списка.
# Chrome — в своём пространстве cr (NAT в интернет через хост), его DNS — /etc/netns/cr/resolv.conf. «DNS на сервере» — 10.8.1.1
# на хосте (dnsfwd.py: site.test — сам, остальное — настоящему 8.8.8.8, каждое имя — в журнал). Считаем соединения к адресам
# DoH Cloudflare (443, TCP и UDP) и имена, которые спросили у 10.8.1.1; журнал сети Chrome — режим DNS и DoH.
set -u
H=$(cd "$(dirname "$0")" && pwd)
ip netns add cr; ip link add crh type veth peer name crc; ip link set crc netns cr
ip addr add 10.99.0.1/24 dev crh; ip link set crh up
ip netns exec cr ip addr add 10.99.0.2/24 dev crc; ip netns exec cr ip link set crc up; ip netns exec cr ip link set lo up
ip netns exec cr ip route add default via 10.99.0.1
sysctl -qw net.ipv4.ip_forward=1
iptables -I FORWARD 1 -s 10.99.0.0/24 -j ACCEPT; iptables -I FORWARD 1 -d 10.99.0.0/24 -j ACCEPT
iptables -t nat -A POSTROUTING -s 10.99.0.0/24 ! -d 10.99.0.0/24 -j MASQUERADE
ip addr add 10.8.1.1/32 dev lo
CF=$(getent ahostsv4 chrome.cloudflare-dns.com | awk '{print $1}' | sort -u | tr '\n' ',' | sed 's/,$//')
echo "chrome.cloudflare-dns.com: $CF"
nft -f - <<NFT
table inet crcount {
  set cf { type ipv4_addr; elements = { 1.1.1.1, 1.0.0.1, ${CF} } }
  chain f { type filter hook forward priority -50; policy accept;
    ip saddr 10.99.0.0/24 ip daddr @cf tcp dport 443 tcp flags & (syn|ack) == syn counter
    ip saddr 10.99.0.0/24 ip daddr @cf udp dport 443 counter
    ip saddr 10.99.0.0/24 udp dport 53 counter
  }
}
NFT
python3 -m http.server 80 --bind 10.99.0.1 >/dev/null 2>&1 &
mkdir -p /etc/netns/cr
google-chrome --version
run() {   # $1 — имя случая, дальше — строки resolv.conf
  local name=$1; shift
  printf 'nameserver %s\n' "$@" > /etc/netns/cr/resolv.conf
  local d; d=$(mktemp -d); : > "$d/names"
  python3 "$H/dnsfwd.py" 10.8.1.1 "$d/names" site.test=10.99.0.1 other.test=10.99.0.1 & local fw=$!
  nft reset counters table inet crcount >/dev/null 2>&1; nft list table inet crcount | grep -c counter >/dev/null
  local c0; c0=$(nft -j list table inet crcount | python3 -c 'import json,sys; print([e["counter"]["packets"] for x in json.load(sys.stdin)["nftables"] for e in (x.get("rule",{}).get("expr") or []) if "counter" in e])')
  ip netns exec cr google-chrome --headless=new --no-sandbox --no-first-run --user-data-dir="$d/p" --remote-debugging-port=9222 \
    --log-net-log="$d/net.json" --net-log-capture-mode=Default about:blank >/dev/null 2>&1 & local cr=$!
  sleep 20                                   # пробы DoH в режиме «автоматически» идут в фоне после запуска
  for u in http://site.test/ http://other.test/ http://example.com/; do
    ip netns exec cr curl -s -X PUT "http://127.0.0.1:9222/json/new?$u" >/dev/null; sleep 6
  done
  kill $cr; sleep 2; kill -9 $cr 2>/dev/null; kill $fw
  local c1; c1=$(nft -j list table inet crcount | python3 -c 'import json,sys; print([e["counter"]["packets"] for x in json.load(sys.stdin)["nftables"] for e in (x.get("rule",{}).get("expr") or []) if "counter" in e])')
  echo "RESULT $name: resolv=[$*] counters(tcp443 syn, udp443, udp53) before=$c0 after=$c1"
  echo "RESULT $name: names at 10.8.1.1: $(sort "$d/names" | uniq -c | sort -rn | head -12 | tr '\n' ';')"
  python3 - "$d/net.json" "$name" <<'PY'
import json, re, sys
t = open(sys.argv[1], encoding="utf-8", errors="replace").read()
modes = sorted(set(re.findall(r'"secure_dns_mode":\s*"?(\w+)"?', t)))
secure = len(re.findall(r'"secure":\s*true', t)); insecure = len(re.findall(r'"secure":\s*false', t))
doh = sorted(set(re.findall(r'https://[a-z0-9.-]+/dns-query[^"]*', t)))[:5]
hosts = sorted(set(re.findall(r'"host":\s*"([^"]+)"', t)))[:15]
print(f"RESULT {sys.argv[2]}: netlog secure_dns_mode={modes} secure_true={secure} secure_false={insecure} doh={doh}")
print(f"RESULT {sys.argv[2]}: netlog hosts={hosts}")
PY
}
# Часть 2г: DNS устройства — из настоящего кода панели (users.profile_dns с «DNS на сервере» и известными Chrome серверами
# в поле «DNS»): так пишет строку DNS конфиг AmneziaWG и WireGuard. Ожидание — ни одного запроса DoH и соединения с Cloudflare
NEW=$(cd "$H/../.." && DATA_DIR=$(mktemp -d) DRY_RUN=1 PANEL_PASSWORD=x python3 -c '
from app import awgserver, users
sc = awgserver.parse("[Interface]\nPrivateKey = x\nAddress = 10.8.1.1/24\nListenPort = 4242\n")
print(" ".join(users.profile_dns({"panel_dns": True, "client_dns": ["1.1.1.1", "8.8.8.8", "9.9.9.9"]}, sc)))')
echo "RESULT new config DNS: [$NEW]"
# shellcheck disable=SC2086
run new-config $NEW
run old-config 10.8.1.1 1.1.1.1            # контроль: прежний конфиг — Chrome уходит на DoH (стенд видит дорогу)

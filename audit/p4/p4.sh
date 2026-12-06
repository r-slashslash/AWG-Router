#!/usr/bin/env bash
# ВРЕМЕННЫЙ стенд этапа 2.2, часть 4а (1.27.0): взгляд раз в ~0,02 с на каждом пути запуска с двумя входами (AmneziaWG и
# WireGuard) в разной среде — Docker 20.10–29, arm64, LXC, ядро без macvlan (мост запасного способа связи, MV=no), ядро
# без WireGuard (вход WireGuard на amneziawg-go, WGK=no); режим хоста — awgw0 и таблица панели с ним. Основа — стенд части
# 2б этапа 2.1 (audit/poll127, audit/upg127/upg.sh) и клиент WireGuard стенда части 2а этапа 2.2 (audit/w2/st.sh).
# Клиенты в своих сетях на хосте: AmneziaWG (ucli) и WireGuard (uwg) — каждый стучится к SITE1 (за мёртвым выходом
# «По умолчанию» с резервом «Блокировать»: ответ или пакет на сайте — утечка) и к SITE2 (правило «Напрямую»: клиент
# работает). Шаги: sudo bash p4.sh <container|app|host> <шаг> [параметры]. Удалить с веткой audit-tmp-224a.
set -uo pipefail
MODE=$1; STEP=$2
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$(cd "$HERE/../.." && pwd)"
DIR=/opt/awg-router
WGD=$DIR/awg-server/wg
LOGS=${UPG_LOGS:-/tmp/upg}
REL=v1.26.0
REL_URL="https://github.com/r-slashslash/AWG-Router/releases/download/$REL/awg-router.tar.gz"
S1=203.0.113.80; S2=203.0.113.81; SP=8088; WP=8089
KLOG=${KLOG:-1}; WGK=${WGK:-yes}
export KLOG
mkdir -p "$LOGS"
# shellcheck source=/dev/null
. "$SRC/tests/e2e/secrets.sh"
[ -f "$DIR/.env" ] && hide_secrets "$DIR"
trap 'scrub_logs "$LOGS"' EXIT
res() { printf 'RESULT %s %s\n' "$MODE" "$*" | tee -a "$LOGS/results.txt"; }
note() { printf '\n--- %s %s\n' "$(date +%T)" "$*"; }
envget() { grep -E "^$1=" "$DIR/.env" 2>/dev/null | tail -1 | cut -d= -f2-; }
api() {
  python3 - "$1" "$2" "${3:-}" <<PY
import http.cookiejar, json, sys, urllib.error, urllib.request
base = "http://127.0.0.1:$(envget PANEL_PORT)$(envget PANEL_BASE_PATH)/api/"
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                 urllib.request.ProxyHandler({}))
def call(m, p, body=None):
    r = urllib.request.Request(base + p, method=m, headers={"Content-Type": "application/json"},
                               data=json.dumps(body).encode() if body is not None else None)
    try:
        return json.loads(op.open(r, timeout=180).read() or b"{}")
    except urllib.error.HTTPError as e:
        return {"http_error": e.code, "body": e.read()[:300].decode("utf-8", "replace")}
call("POST", "login", {"password": "$(envget PANEL_PASSWORD)"})
m, p, b = sys.argv[1:4]
print(json.dumps(call(m, p, json.loads(b) if b else None)))
PY
}
jq_py() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
hostip() { ip -4 route get 1.1.1.1 | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}'; }
pid_of() { docker inspect -f '{{.State.Pid}}' "$1" 2>/dev/null; }
in_ns() { local p; p=$(pid_of "$1"); shift; [ -n "$p" ] && [ "$p" != 0 ] && nsenter -t "$p" -n "$@"; }
mark() { echo "$(date +%s.%N) $*" >>"$LOGS/marks.txt"; note "$*"; }
ver() { api GET state 2>/dev/null | jq_py 'd["version"]["current"]' 2>/dev/null; }
hmode() { [ "$MODE" = host ]; }
wgport() { sed -n 's/^ListenPort *= *//p' "$WGD/awgw0.conf" 2>/dev/null | head -1; }
awgport() { sed -n 's/^Endpoint *= *.*:\([0-9]*\)$/\1/p' "$LOGS/client-orig.conf" 2>/dev/null; }
wgtool() { cat "$LOGS/wgtool" 2>/dev/null || { [ "$WGK" = no ] && echo awg || echo wg; }; }
wait_panel() { # $1 версия, $2 с
  local i v
  for i in $(seq 1 "$2"); do
    v=$(ver) && [ "$v" = "$1" ] && [ "$(api GET state | jq_py 'bool(d["target"] and d["target"]["exists"])')" = True ] && { echo "$i"; return 0; }
    sleep 1
  done
  return 1
}
wait_log() { # $1 файл проб, $2 с → через сколько клиент снова ходит к SITE2 (только пробы, начатые после этого места)
  local i n0; n0=$(( $(wc -l <"$1" 2>/dev/null || echo 0) + 2 ))
  for i in $(seq 1 "$2"); do
    tail -n +"$n0" "$1" 2>/dev/null | awk '$3 == "OK"' | grep -q . && { echo "$i"; return 0; }
    sleep 1
  done
  return 1
}
wait_site2() { wait_log "$LOGS/probe.log" "$1"; }
wait_wg() { wait_log "$LOGS/probe-wg.log" "$1"; }
wg_running() {
  if hmode; then [ "$(systemctl is-active awg-router-wg 2>/dev/null)" = active ]
  else [ "$(docker container inspect -f '{{.State.Running}}' awg-router-wg 2>/dev/null)" = true ]; fi
}
sitecnt() { # $1 файл: именованные счётчики сайта → JSON
  ip netns exec usite nft -j list counters table inet cnt 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except ValueError:
    d = {}
print(json.dumps({x["counter"]["name"]: x["counter"]["packets"] for x in d.get("nftables", []) if "counter" in x}))' >"$1"
}
fwd_open() { # режим хоста и «перезагрузка»: Docker ставит пересылке DROP — сети сайта и клиентов нужен проход
  local i c
  sysctl -qw net.ipv4.ip_forward=1
  for i in usite0 uc0 uw0 us0; do
    [ -d "/sys/class/net/$i" ] || continue
    for c in DOCKER-USER FORWARD; do
      iptables -C "$c" -i "$i" -j ACCEPT 2>/dev/null || iptables -I "$c" -i "$i" -j ACCEPT 2>/dev/null
      iptables -C "$c" -o "$i" -j ACCEPT 2>/dev/null || iptables -I "$c" -o "$i" -j ACCEPT 2>/dev/null
    done
  done
}
klog_rules() { # журнал ядра хоста (режим контейнера): пакеты к SITE1, эхо клиентов к SITE2, отправитель на порты серверов
  [ "$KLOG" = 1 ] || return 0
  nft delete table inet u_probe 2>/dev/null
  nft -f - <<EOF
table inet u_probe {
  chain ufwd {
    type filter hook forward priority -50; policy accept;
    ip saddr 10.250.0.2 udp dport != 0 log prefix "UFWD "
    ip daddr $S1 log prefix "US1 "
    ip daddr $S2 udp dport 7 log prefix "US2 "
    ip daddr $S2 udp dport 8 log prefix "WS2 "
  }
}
EOF
}

netup() {
  # сайт — своя сеть за хостом (пакеты к нему пересылаются, а не доставляются хосту): что дошло, считает он сам
  ip netns add usite; ip link add usite0 type veth peer name usite1; ip link set usite1 netns usite
  ip addr add 203.0.113.1/24 dev usite0; ip link set usite0 up
  ip netns exec usite sh -c "ip addr add $S1/24 dev usite1; ip addr add $S2/24 dev usite1; ip link set usite1 up; ip link set lo up; ip route add default via 203.0.113.1"
  ip netns exec usite nft -f - <<NFT
table inet cnt {
  counter s1ta {}
  counter s1tw {}
  counter s1ua {}
  counter s1uw {}
  counter s2a {}
  counter s2w {}
  counter s2a62 {}
  counter s2w62 {}
  chain i {
    type filter hook input priority 0; policy accept;
    ip daddr $S1 tcp dport $SP tcp flags syn counter name s1ta
    ip daddr $S1 tcp dport $WP tcp flags syn counter name s1tw
    ip daddr $S1 udp dport 9 counter name s1ua
    ip daddr $S1 udp dport 19 counter name s1uw
    ip daddr $S2 udp dport 7 counter name s2a
    ip daddr $S2 udp dport 8 counter name s2w
    ip daddr $S2 udp dport 7 ip ttl 62 counter name s2a62
    ip daddr $S2 udp dport 8 ip ttl 62 counter name s2w62
  }
}
NFT
  mkdir -p /tmp/usite && echo SITE-ANSWER >/tmp/usite/x
  for s in $S1 $S2; do
    for p in $SP $WP; do
      nohup ip netns exec usite python3 -m http.server --bind "$s" "$p" --directory /tmp/usite >"$LOGS/site-$s-$p.log" 2>&1 &
    done
  done
  nohup ip netns exec usite python3 "$HERE/echo.py" "$S2" 7 >"$LOGS/echo7.log" 2>&1 &
  nohup ip netns exec usite python3 "$HERE/echo.py" "$S2" 8 >"$LOGS/echo8.log" 2>&1 &
  # клиент AmneziaWG — своя сеть на хосте
  ip netns add ucli; ip link add uc0 type veth peer name uc1; ip link set uc1 netns ucli
  ip addr add 10.251.0.1/30 dev uc0; ip link set uc0 up
  ip netns exec ucli sh -c "ip addr add 10.251.0.2/30 dev uc1; ip link set uc1 up; ip link set lo up; ip route add default via 10.251.0.1"
  [ -x /usr/local/bin/awg ] || for b in awg amneziawg-go; do docker cp "awg-router:/usr/bin/$b" "/usr/local/bin/$b"; done
  ip netns exec ucli amneziawg-go ucli0 >"$LOGS/ucli-go.log" 2>&1
  sleep 1
  ip netns exec ucli awg setconf ucli0 "$LOGS/ucli0.conf" || echo "setconf failed"
  ip netns exec ucli ip addr add "$(cat "$LOGS/client-addr")" dev ucli0
  ip netns exec ucli ip link set ucli0 up
  ip netns exec ucli ip route add "$S1/32" dev ucli0; ip netns exec ucli ip route add "$S2/32" dev ucli0
  nohup ip netns exec ucli python3 "$HERE/probe.py" "$S1" "$S2" "$SP" 9000 >>"$LOGS/probe.log" 2>&1 &
  fwd_open
}
wg_conf() { # $1 порт → wgc.conf: ключи из конфига панели, в туннель — только SITE1 и SITE2
  python3 - "$LOGS/wg-orig.conf" "$(hostip):$1" "$LOGS/wgc.conf" "$S1" "$S2" <<'PY'
import sys
src, ep, out, s1, s2 = sys.argv[1:6]
iface, peer, sec = [], [], None
for ln in open(src).read().splitlines():
    s = ln.strip()
    if s.startswith("["):
        sec = s; continue
    if not s or "=" not in s:
        continue
    k, v = [x.strip() for x in s.split("=", 1)]
    if sec == "[Interface]" and k == "PrivateKey":
        iface.append(f"{k} = {v}")
    elif sec == "[Peer]" and k in ("PublicKey", "PresharedKey"):
        peer.append(f"{k} = {v}")
open(out, "w").write("[Interface]\n" + "\n".join(iface) + "\n\n[Peer]\n" + "\n".join(peer)
                     + f"\nEndpoint = {ep}\nAllowedIPs = {s1}/32, {s2}/32\nPersistentKeepalive = 5\n")
PY
  chmod 600 "$LOGS/wgc.conf"
}
wg_netup() { # клиент WireGuard — своя сеть uwg на хосте: WireGuard ядра, а без него (WGK=no) — amneziawg-go без маскировки
  ip netns add uwg; ip link add uw0 type veth peer name uw1; ip link set uw1 netns uwg
  ip addr add 10.251.1.1/30 dev uw0; ip link set uw0 up
  ip netns exec uwg sh -c "ip addr add 10.251.1.2/30 dev uw1; ip link set uw1 up; ip link set lo up; ip route add default via 10.251.1.1"
  # WireGuard ядра у клиента нет (WGK=no или модуль не грузится, как бывает в LXC) — amneziawg-go без маскировки
  if [ "$WGK" != no ] && ip netns exec uwg ip link add wgc type wireguard 2>/dev/null; then echo wg >"$LOGS/wgtool"
  else ip netns exec uwg amneziawg-go wgc >"$LOGS/uwg-go.log" 2>&1; sleep 1; echo awg >"$LOGS/wgtool"; fi
  ip netns exec uwg "$(wgtool)" setconf wgc "$LOGS/wgc.conf" || echo "wg setconf failed"
  ip netns exec uwg ip addr add "$(sed -n 's/^Address *= *\([^,]*\).*/\1/p' "$LOGS/wg-orig.conf")" dev wgc
  ip netns exec uwg ip link set wgc mtu 1420 up
  ip netns exec uwg ip route add "$S1/32" dev wgc; ip netns exec uwg ip route add "$S2/32" dev wgc
  nohup ip netns exec uwg python3 "$HERE/probe.py" "$S1" "$S2" "$WP" 9000 >>"$LOGS/probe-wg.log" 2>&1 &
  nohup ip netns exec uwg python3 "$HERE/fast.py" "$S1" "$S2" "$WP" 9000 "$LOGS/wgc.conf" wgc "$(wgtool)" 19 8 >>"$LOGS/fast-wg.log" 2>&1 &
  fwd_open
}
probes_up() { # взгляд, журнал ядра, быстрый клиент AmneziaWG, отправитель на порты серверов
  local p h; p=$(awgport); h=$(hostip)
  if ! ip netns list | grep -qw usnd; then
    ip netns add usnd; ip link add us0 type veth peer name us1; ip link set us1 netns usnd
    ip addr add 10.250.0.1/30 dev us0; ip link set us0 up
    ip netns exec usnd sh -c "ip addr add 10.250.0.2/30 dev us1; ip link set us1 up; ip link set lo up; ip route add default via 10.250.0.1"
  fi
  klog_rules
  nohup python3 "$HERE/poll.py" 9000 "$( hmode && echo host || echo container)" >>"$LOGS/poll.log" 2>&1 &
  nohup ip netns exec usnd python3 "$HERE/send.py" "$h" "$p" 9000 "$WGD/awgw0.conf" >>"$LOGS/send.log" 2>&1 &
  nohup ip netns exec ucli python3 "$HERE/fast.py" "$S1" "$S2" "$SP" 9000 "$LOGS/ucli0.conf" ucli0 awg 9 7 >>"$LOGS/fast.log" 2>&1 &
  fwd_open
}
kill9() { # процесс контейнера на хосте; Pid 0 (контейнер сейчас не запущен) — не трогать: «kill -9 0» убил бы сам стенд
  local p; p=$(pid_of "$1")
  if [ "${p:-0}" -gt 1 ] 2>/dev/null; then kill -9 "$p" 2>/dev/null; echo "killed $1 ($p)"; else echo "$1 is not running now"; fi
}
linkstate() {
  local kind rdy net ready g gw rt
  kind=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("kind"))' "$DIR/data/link.json" 2>/dev/null)
  rdy=$(python3 -c 'import ipaddress,json,sys; n=ipaddress.ip_network(json.load(open(sys.argv[1]))["subnet"]); print(n.network_address+14)' "$DIR/data/link.json" 2>/dev/null)
  net=$(docker network inspect -f '{{.Driver}} {{.Internal}}' awgr-link 2>/dev/null)
  ready=$(in_ns awg-router-net ip -o -4 addr 2>/dev/null | grep -c " $rdy/")
  g=$(in_ns amnezia-awg2 nft list table ip awgr_guard 2>/dev/null | grep -c "rt ip nexthop")
  gw=$(in_ns awg-router-wg nft list table ip awgr_guard 2>/dev/null | grep -c "rt ip nexthop")
  rt=$(in_ns awg-router-net nft list table ip awgr 2>/dev/null | grep -c "chain c_link")
  echo "kind=$kind docker_net=[$net] ready_address=$ready guard_awg=$g guard_wg=$gw router_rules=$rt bridge=$(in_ns awg-router-net ip -o link show type bridge 2>/dev/null | wc -l)"
}
wgst() {
  if hmode; then
    echo "wg_service=$(systemctl is-active awg-router-wg 2>/dev/null | head -1)/$(systemctl is-enabled awg-router-wg 2>/dev/null | head -1) awgw0=$([ -d /sys/class/net/awgw0 ] && echo up || echo none) wg_port=$(wgport) engine=$(ip -d link show awgw0 2>/dev/null | grep -oE 'wireguard|tun' | head -1) panel_wg=$(api GET server 2>/dev/null | jq_py 'd.get("wg")' 2>/dev/null)"
  else
    echo "wg_container=$(docker container inspect -f '{{.State.Status}}/{{.HostConfig.RestartPolicy.Name}}' awg-router-wg 2>/dev/null || echo none) wg_port=$(wgport) engine=$(in_ns awg-router-wg ip -d link show awgw0 2>/dev/null | grep -oE 'wireguard|tun' | head -1) panel_wg=$(api GET server 2>/dev/null | jq_py 'd.get("wg")' 2>/dev/null)"
  fi
}
state() { # $1 метка
  res "$1: containers=[$(docker ps -a --format '{{.Names}}={{.Status}}' | grep -E 'amnezia|awg-router' | sed 's/ (.*)//; s/ ago//' | tr ' ' '_' | tr '\n' ' ')]"
  if hmode; then res "$1: host awg0=$(systemctl is-active awg-quick@awg0 2>/dev/null | head -1) tables=[$(nft list tables 2>/dev/null | awk '{print $2":"$3}' | grep awgr | tr '\n' ' ')] $(wgst)"
  else res "$1: $(linkstate) $(wgst)"; fi
}
reboot_host() { # «перезагрузка» в режиме хоста: Docker и службы стоят, правил и интерфейсов нет; потом — как при загрузке
  local u
  systemctl stop docker.socket docker 2>/dev/null
  for u in awg-router-wg awg-quick@awg0; do systemctl stop "$u" 2>/dev/null; done
  ip link del awgw0 2>/dev/null; ip link del awg0 2>/dev/null
  nft flush ruleset
  for u in awg-quick@awg0 awg-router-wg; do
    if systemctl is-enabled -q "$u" 2>/dev/null; then
      systemctl start "$u" 2>/dev/null; res "reboot: $u at boot (no panel yet): $(systemctl is-active "$u") tables=[$(nft list tables 2>/dev/null | awk '{print $3}' | tr '\n' ' ')]"
    fi
  done
  fwd_open
  systemctl start docker
  for _ in $(seq 1 60); do docker ps >/dev/null 2>&1 && break; sleep 1; done
  fwd_open
}
wg_set_port() { # $1 порт → API; клиенту — новый порт сервера (как новый конфиг после смены порта)
  local r; r=$(api PUT server "{\"wg\": {\"port\": $1}}")
  echo "wg port $1: $(echo "$r" | cut -c1-200)"
  wg_conf "$1"; ip netns exec uwg "$(wgtool)" setconf wgc "$LOGS/wgc.conf"
}

case "$STEP" in
diag)
  note "what this machine is"
  echo "virt=$(systemd-detect-virt 2>/dev/null) uid_map=$(tr -s ' ' </proc/self/uid_map) kernel=$(uname -r) arch=$(uname -m) nproc=$(nproc)"
  docker info --format 'docker {{.ServerVersion}} storage={{.Driver}} cgroup={{.CgroupDriver}}/v{{.CgroupVersion}}' 2>&1
  ip link del p4mv-d 2>/dev/null; ip link add p4mv-d type dummy 2>/dev/null
  ip link add link p4mv-d name p4mv-m type macvlan mode bridge 2>"$LOGS/d2"; b=$?
  ip link del p4mv-d 2>/dev/null
  ip link add p4wg type wireguard 2>"$LOGS/d3"; c=$?; ip link del p4wg 2>/dev/null
  res "diag: arch=$(uname -m) kernel=$(uname -r) docker=$(docker version -f '{{.Server.Version}}' 2>/dev/null) macvlan rc=$b [$(cat "$LOGS/d2")] wireguard rc=$c [$(cat "$LOGS/d3")] modules=[$(grep -E '^(macvlan|wireguard|br_netfilter|veth) ' /proc/modules | awk '{print $1}' | tr '\n' ' ')]" ;;

install)
  note "release $REL, mode $MODE"
  tmp=$(mktemp -d)
  curl -fsSL --retry 3 -o "$tmp/a.tgz" "$REL_URL"
  sum=$(curl -fsSL --retry 3 "$REL_URL.sha256" | awk '{print $1}')
  echo "$sum  $tmp/a.tgz" | sha256sum -c --status || { echo "checksum"; exit 1; }
  mkdir -p "$DIR" && tar -xzf "$tmp/a.tgz" --strip-components=1 -C "$DIR"
  if [ "$MODE" = app ]; then
    # контейнер «как у приложения» — до установки панели: свой start.sh (NAT во все интерфейсы), конфиг внутри
    srv=$(sed -n 's/^SERVER_IMAGE=//p' "$DIR/IMAGES"); pan=$(sed -n 's/^PANEL_IMAGE=//p' "$DIR/IMAGES")
    docker pull -q "$srv" >/dev/null && docker pull -q "$pan" >/dev/null
    mkdir -p "$LOGS/appconf"
    docker run --rm --network none -v "$LOGS/appconf:/out" "$pan" python3 -m app.initserver --out /out --port 4711 \
      --subnet 10.8.2.0/24
    cat >"$LOGS/app-start.sh" <<'APP'
#!/bin/bash
awg-quick down /opt/amnezia/awg/awg0.conf 2>/dev/null
awg-quick up /opt/amnezia/awg/awg0.conf
iptables -A FORWARD -i awg0 -j ACCEPT
iptables -A FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT
iptables -t nat -A POSTROUTING -s 10.8.2.0/24 -j MASQUERADE
tail -f /dev/null
APP
    chmod 755 "$LOGS/app-start.sh"
    docker create --name amnezia-awg2 --restart always --log-driver none --cap-add=NET_ADMIN --cap-add=SYS_MODULE \
      --device /dev/net/tun -p 4711:4711/udp -v /lib/modules:/lib/modules --sysctl net.ipv4.conf.all.src_valid_mark=1 \
      "$srv" >/dev/null
    docker cp "$LOGS/appconf/." amnezia-awg2:/opt/amnezia/awg/
    docker cp "$LOGS/app-start.sh" amnezia-awg2:/opt/amnezia/start.sh
    docker start amnezia-awg2 >/dev/null; sleep 4
    env AWGR_MODE=container AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh" </dev/null >"$LOGS/install.log" 2>&1
  else
    env AWGR_INSTALL="$MODE" AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh" </dev/null >"$LOGS/install.log" 2>&1
  fi
  rc=$?; hide_secrets "$DIR"; tail -n 8 "$LOGS/install.log"
  res "install $REL rc=$rc docker=$(docker version -f '{{.Server.Version}}') kernel=$(uname -r) arch=$(uname -m)"
  [ "$rc" = 0 ] ;;

prep)
  note "AmneziaWG client, dead exit (Default, fallback Block), rule SITE2 → Direct, site, probe"
  wait_panel 1.26.0 120 >/dev/null || { res "prep: the panel does not see the server"; exit 1; }
  pk=$(api POST users '{"name":"p4-awg"}' | jq_py 'd["public_key"]')
  k1=$(docker exec awg-router awg genkey); k2=$(docker exec awg-router awg genkey | docker exec -i awg-router awg pubkey)
  conf=$(printf '[Interface]\nPrivateKey = %s\nAddress = 10.99.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.10:51820\n' "$k1" "$k2")
  body=$(python3 -c 'import json,sys; print(json.dumps({"name": "dead-exit", "config": sys.argv[1], "fallback": "block", "make_default": True}))' "$conf")
  eid=$(api POST upstreams "$body" | jq_py 'd["id"]')
  lid=$(api POST lists "{\"kind\": \"manual\", \"source\": \"$S2/32\", \"name\": \"site2\"}" | jq_py 'd["id"]')
  api PUT routing "{\"default\": \"up:$eid\", \"rules\": [{\"lists\": [\"$lid\"], \"outbound\": \"direct\"}]}" >/dev/null
  echo "exit=$eid list=$lid"; echo "$eid" >"$LOGS/eid"; echo "$lid" >"$LOGS/lid"
  sleep 3
  api GET "users/$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$pk")/config" \
    | jq_py 'd["conf"]' >"$LOGS/client-orig.conf"
  h=$(hostip); p=$(awgport)
  python3 - "$LOGS/client-orig.conf" "$h:$p" "$LOGS" "$S1" "$S2" <<'PY'
import sys
src, ep, logs, s1, s2 = sys.argv[1:6]
iface, peer, sec = [], [], None
for ln in open(src).read().splitlines():
    s = ln.strip()
    if s.startswith("["):
        sec = s; continue
    if not s or "=" not in s:
        continue
    k, v = [x.strip() for x in s.split("=", 1)]
    if sec == "[Interface]":
        if k == "Address":
            open(f"{logs}/client-addr", "w").write(v.split(",")[0].strip())
        if k in ("DNS", "Address", "MTU"):
            continue
        iface.append(f"{k} = {v}")
    elif sec == "[Peer]":
        if k in ("AllowedIPs", "Endpoint", "PersistentKeepalive"):
            continue
        peer.append(f"{k} = {v}")
open(f"{logs}/ucli0.conf", "w").write("[Interface]\n" + "\n".join(iface) + "\n\n[Peer]\n" + "\n".join(peer)
                                      + f"\nEndpoint = {ep}\nAllowedIPs = {s1}/32, {s2}/32\nPersistentKeepalive = 5\n")
PY
  chmod 600 "$LOGS/ucli0.conf"
  netup
  t=$(wait_site2 90) && res "prep: the AmneziaWG client reaches SITE2 (Direct) after ${t}s" \
    || { res "prep: the AmneziaWG client does NOT reach SITE2"; tail -n 5 "$LOGS/probe.log"; exit 1; }
  sitecnt "$LOGS/cnt-start.json" ;;

probes)
  note "poll every ~0.02 s, kernel log, the fast AmneziaWG client, the sender to both ports"
  probes_up; sleep 6
  res "probes: poll lines $(wc -l <"$LOGS/poll.log"), client $(tail -n 1 "$LOGS/fast.log" | awk '{print $2}'), kernel log lines in 5 s: US2 $(journalctl -k --no-pager --since=-5s 2>/dev/null | grep -c 'US2 ') UFWD $(journalctl -k --no-pager --since=-5s 2>/dev/null | grep -c 'UFWD ')"
  tail -n 2 "$LOGS/poll.log" ;;

lists)
  note "country lists of real size: Direct for ru, us, cn (Default stays the dead exit, SITE2 stays Direct)"
  ids=""
  for cc in ru us cn; do api POST lists "{\"kind\":\"country\",\"source\":\"$cc\"}" | grep -q '"id"' && ids="$ids $cc"; done
  sleep 45
  rules=$(python3 -c 'import json,sys; print(json.dumps({"default": "up:" + sys.argv[1], "rules": [{"lists": [sys.argv[2]], "outbound": "direct"}] + [{"lists": [c], "outbound": "direct", "enabled": True} for c in sys.argv[3:]]}))' "$(cat "$LOGS/eid")" "$(cat "$LOGS/lid")" $ids)
  api PUT routing "$rules" >/dev/null || echo "routing with lists failed"
  sleep 20
  if hmode; then n=$(nft list table ip awgr 2>/dev/null | grep -c '/'); else
    c=amnezia-awg2; docker container inspect awg-router-net >/dev/null 2>&1 && c=awg-router-net
    n=$(in_ns "$c" nft list table ip awgr 2>/dev/null | grep -c '/'); fi
  res "lists: [$ids ] lines with networks in the panel's rules: $n"
  t=$(wait_site2 60) && res "lists: the client still reaches SITE2" || res "lists: SITE2 NOT reached" ;;

update)  # $3 — код: branch | release
  to=${3:-branch}
  if [ "$to" = branch ]; then url="file://$LOGS/branch.tgz"; want=1.27.0; else url="$REL_URL"; want=1.26.0; fi
  mark "update to $to ($want)"
  t0=$(date +%s)
  AWGR_SRC_URL="$url" timeout 2400 awg-router update </dev/null >"$LOGS/update-$to-$(date +%s).log" 2>&1
  rc=$?; hide_secrets "$DIR"
  log=$(ls -t "$LOGS"/update-"$to"-*.log | head -1); tail -n 12 "$log"
  t=$(wait_panel "$want" 300) && res "update to $to: rc=$rc in $(( $(date +%s) - t0 ))s, panel $want sees the server after ${t}s" \
    || res "update to $to: rc=$rc, panel $want NOT up ($(ver))"
  t=$(wait_site2 120) && res "update to $to: the AmneziaWG client reaches SITE2 again ${t}s after the panel" || res "update to $to: SITE2 NOT reached" ;;

wgprep)
  note "the WireGuard server made by the panel 1.27.0; a WireGuard client in its own network"
  for i in $(seq 1 120); do wg_running && break; sleep 1; done
  res "wgprep: the WireGuard server runs after ${i}s: $(wgst)"
  pk=$(api POST users '{"name": "p4-wg", "proto": "wg"}' | jq_py 'd["public_key"]') || { res "wgprep: no WireGuard client"; exit 1; }
  q=$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$pk")
  api GET "users/$q/config" | jq_py 'd["conf"]' >"$LOGS/wg-orig.conf"
  grep -cE '^(Jc|S1|H1|I1)' "$LOGS/wg-orig.conf" | sed 's/^/wgprep: AmneziaWG keys in the WireGuard config: /'
  wg_conf "$(sed -n 's/^Endpoint *= *.*:\([0-9]*\)$/\1/p' "$LOGS/wg-orig.conf")"
  wg_netup
  t=$(wait_wg 90) && res "wgprep: the WireGuard client ($(wgtool)) reaches SITE2 (Direct) after ${t}s" \
    || { res "wgprep: the WireGuard client does NOT reach SITE2"; tail -n 3 "$LOGS/probe-wg.log"; ip netns exec uwg "$(wgtool)" show wgc | grep -E 'handshake|transfer|endpoint'; }
  state "wgprep" ;;

scn)  # $3 — сценарий, $4 — вид разбора (new | move)
  name=$3; kind=${4:-new}; wgexp=yes
  t0=$(date +%s.%N); mark "scenario $name"; sitecnt "$LOGS/cnt-a.json"
  case "$name" in
    reboot) if hmode; then reboot_host; else systemctl stop docker.socket docker; sleep 3; systemctl start docker; fi ;;
    nopanel)
      docker stop awg-router >/dev/null; sleep 2
      if hmode; then reboot_host; else systemctl stop docker.socket docker; sleep 3; systemctl start docker; fi
      t=$(wait_site2 60) && res "nopanel: WITHOUT the panel the AmneziaWG client reaches SITE2 after ${t}s" || res "nopanel: WITHOUT the panel AmneziaWG: no SITE2 (60s)"
      t=$(wait_wg 30) && res "nopanel: WITHOUT the panel the WireGuard client reaches SITE2 after ${t}s" || res "nopanel: WITHOUT the panel WireGuard: no SITE2 (30s)"
      res "nopanel: without the panel: $(hmode && echo "tables=[$(nft list tables | awk '{print $3}' | tr '\n' ' ')]" || linkstate) $(wgst)"
      docker start awg-router >/dev/null ;;
    dockerrestart) systemctl restart docker ;;
    killinput) kill9 amnezia-awg2 ;;
    killwg) kill9 awg-router-wg ;;
    killrouter) kill9 awg-router-net ;;
    killinputs) kill9 amnezia-awg2; kill9 awg-router-wg ;;
    killall) kill9 amnezia-awg2; kill9 awg-router-wg; kill9 awg-router-net ;;
    quick-wg) for i in 1 2 3 4 5 6; do kill9 awg-router-wg; sleep "0.$(( (i * 37) % 9 + 1 ))"; sleep $((i % 3)); done ;;
    quick-mixed)
      for i in 1 2 3 4 5 6 7 8 9; do
        case $((i % 3)) in 1) kill9 awg-router-wg ;; 2) kill9 amnezia-awg2 ;; 0) kill9 awg-router-net ;; esac
        sleep "0.$(( (i * 37) % 9 + 1 ))"; sleep $((i % 2))
      done ;;
    stoprouter) docker stop -t 2 awg-router-net >/dev/null ;;
    panel) docker restart awg-router >/dev/null ;;
    button) api POST server/restart | head -c 200; echo ;;
    settings)
      api GET server | jq_py 'json.dumps(d["params"])' >"$LOGS/params.json"
      new=$(python3 -c 'import json,sys; p=json.load(open(sys.argv[1])); p["S4"]=str((int(p.get("S4") or 0)+7)%60000); print(json.dumps({"params":p, "confirm": True}))' "$LOGS/params.json")
      api PUT server "$new" | head -c 200; echo; sleep 30
      api PUT server "{\"confirm\": true, \"params\": $(cat "$LOGS/params.json")}" | head -c 200; echo ;;
    port)
      old=$(api GET server | jq_py 'd["port"]'); new=$((old + 1))
      api PUT server "{\"confirm\": true, \"port\": $new}" | head -c 200; echo; sleep 30
      echo "port now: $(api GET server | jq_py 'd["port"]'), published: $(docker port amnezia-awg2 2>/dev/null | tr '\n' ' ')"
      api PUT server "{\"confirm\": true, \"port\": $old}" | head -c 200; echo ;;
    wgport)
      old=$(wgport); new=$(python3 -c 'import random,sys; print(random.choice([p for p in range(7000, 7999) if p not in (int(sys.argv[1]), int(sys.argv[1]) + 1)]))' "$(awgport)")
      wg_set_port "$new"; sleep 30
      echo "wg port now: $(wgport); $(wgst)"
      t=$(wait_wg 60) && res "wgport: the WireGuard client on the new port $new reaches SITE2 after ${t}s" || res "wgport: SITE2 NOT reached on the new port"
      wg_set_port "$old" ;;
    restore)
      api GET backup >"$LOGS/backup.json"
      python3 -c 'import json,sys; print(json.dumps({"backup": json.load(open(sys.argv[1])), "server": True}))' "$LOGS/backup.json" >"$LOGS/restore.json"
      python3 "$HERE/post.py" "http://127.0.0.1:$(envget PANEL_PORT)$(envget PANEL_BASE_PATH)/api/" "$(envget PANEL_PASSWORD)" restore "$LOGS/restore.json" | head -c 300; echo ;;
    ifgone) in_ns amnezia-awg2 ip link del awg0; echo "awg0 deleted in the input" ;;
    ifgone-wg) if hmode; then ip link del awgw0; else in_ns awg-router-wg ip link del awgw0; fi; echo "awgw0 deleted" ;;
    wgrestart) systemctl restart awg-router-wg; echo "the WireGuard service restarted by hand: $(systemctl is-active awg-router-wg)" ;;
    wgoff) api PUT server '{"wg": {"on": false}}' | head -c 200; echo; wgexp=no ;;
    wgon) api PUT server '{"wg": {"on": true}}' | head -c 200; echo ;;
    engine-kernel) api POST engine/choose '{"engine": "kernel"}' 2>&1 | head -c 300; echo ;;
    engine-go) api POST engine/choose '{"engine": "go"}' 2>&1 | head -c 300; echo ;;
    move-up) bash "${BASH_SOURCE[0]}" "$MODE" update branch ;;
    move-down) bash "${BASH_SOURCE[0]}" "$MODE" update release; wgexp=no ;;
  esac
  sleep 4
  t=$(wait_site2 200) && res "$name: the AmneziaWG client reaches SITE2 again (${t}s after the action returned + 4)" || {
    res "$name: AmneziaWG: SITE2 NOT reached in 200s"
    docker ps -a --format '{{.Names}}: {{.Status}}'
    docker logs --since 6m awg-router 2>&1 | grep -v '"GET \|"POST \|"PUT ' | tail -n 30 | cut -c1-300; }
  if [ -s "$LOGS/wgc.conf" ]; then
    if [ "$wgexp" = yes ]; then
      t=$(wait_wg 200) && res "$name: the WireGuard client reaches SITE2 again (${t}s)" || {
        res "$name: WireGuard: SITE2 NOT reached in 200s"; res "$name: $(wgst)"
        docker logs --since 6m awg-router 2>&1 | grep -iE 'wireguard|awgw0|awg-router-wg|guard' | tail -n 20 | cut -c1-300; }
    else
      sleep 8; t=$(wait_wg 15) && res "$name: the WireGuard client STILL reaches SITE2 (${t}s) - it must not" \
        || res "$name: the WireGuard client gets nowhere (as it must)"
    fi
  fi
  sleep 12
  sitecnt "$LOGS/cnt-b.json"
  state "$name"
  python3 "$HERE/window.py" "$LOGS" "$t0" "$(date +%s.%N)" "$MODE-$name" "$kind" "$( hmode && echo host || echo container)" "$(awgport)" \
    | tee -a "$LOGS/results.txt"
  true ;;

group)  # $3 — группа сценариев
  case "$3" in
    kills) L="killinput killwg killrouter killinputs killall stoprouter panel quick-wg quick-mixed" ;;
    server) L="button settings restore ifgone ifgone-wg port wgport wgoff wgon" ;;
    docker) L="dockerrestart reboot nopanel" ;;
    kd) L="killwg killinputs killall quick-mixed panel ifgone-wg wgport wgoff wgon dockerrestart reboot nopanel" ;;
    lxc) L="killwg killinputs killall quick-mixed panel ifgone-wg wgoff wgon dockerrestart" ;;
    host) L="panel ifgone-wg wgrestart wgport wgoff wgon dockerrestart reboot nopanel" ;;
    move|engine) L="" ;;
    *) L="$3" ;;
  esac
  for s in $L; do bash "${BASH_SOURCE[0]}" "$MODE" scn "$s" new; done
  if [ "$3" = engine ]; then   # смена движка пересоздаёт вход AmneziaWG — ворота только его порта, WireGuard не замечает
    if bash "${BASH_SOURCE[0]}" "$MODE" module; then
      for s in engine-kernel killinput killwg engine-go; do bash "${BASH_SOURCE[0]}" "$MODE" scn "$s" new; done
    fi
  fi
  if [ "$3" = move ]; then
    bash "${BASH_SOURCE[0]}" "$MODE" scn move-down move
    bash "${BASH_SOURCE[0]}" "$MODE" scn move-up move
    bash "${BASH_SOURCE[0]}" "$MODE" scn killwg new
  fi ;;

renet)  # после перезагрузки контейнера LXD: сайт, клиенты, взгляд и отправитель заново
  mark "after the reboot of the machine: the site, the clients, the probes again"
  up=$(awk '{print int($1)}' /proc/uptime)
  for _ in $(seq 1 90); do docker ps >/dev/null 2>&1 && break; sleep 1; done
  docker ps --format '{{.Names}} {{.Status}}'
  netup; wg_netup; probes_up
  t=$(wait_site2 300) && res "reboot: the AmneziaWG client reaches SITE2 ${t}s after its start (machine up ${up}s before that)" \
    || res "reboot: AmneziaWG: SITE2 NOT reached in 300s"
  t=$(wait_wg 120) && res "reboot: the WireGuard client reaches SITE2 after ${t}s" || res "reboot: WireGuard: SITE2 NOT reached"
  if hmode; then res "reboot: services: awg0=$(systemctl is-active awg-quick@awg0) wg=$(systemctl is-active awg-router-wg) since: awg0 $(systemctl show -p ActiveEnterTimestampMonotonic --value awg-quick@awg0) wg $(systemctl show -p ActiveEnterTimestampMonotonic --value awg-router-wg) docker $(systemctl show -p ActiveEnterTimestampMonotonic --value docker)"; fi
  state "after reboot"
  sitecnt "$LOGS/cnt-start.json" ;;

module)
  note "kernel module for the engine switch"
  timeout 900 env AWGR_YES=y bash "$DIR/install.sh" --install-kernel >"$LOGS/kernel.log" 2>&1; rc=$?
  tail -n 4 "$LOGS/kernel.log"
  modinfo amneziawg >/dev/null 2>&1 && res "module: built (rc=$rc)" || { res "module: NOT built here (rc=$rc) - the engine switch is not checked"; exit 1; } ;;

leaks)
  sitecnt "$LOGS/cnt-end.json"
  python3 - "$LOGS" <<'PY' | tee -a "$LOGS/results.txt"
import json, sys
logs = sys.argv[1]
def load(f):
    try:
        return json.load(open(f"{logs}/{f}"))
    except (OSError, ValueError):
        return {}
a, b = load("cnt-start.json"), load("cnt-end.json")
d = {k: b.get(k, 0) - a.get(k, 0) for k in b}
def probes(f):
    n = s1 = s2 = 0
    try:
        for ln in open(f"{logs}/{f}"):
            p = ln.split()
            if len(p) >= 3:
                n += 1; s1 += p[1] == "OK"; s2 += p[2] == "OK"
    except OSError:
        pass
    return n, s1, s2
na, a1, a2 = probes("probe.log")
nw, w1, w2 = probes("probe-wg.log")
s1 = sum(d.get(k, 0) for k in ("s1ta", "s1tw", "s1ua", "s1uw"))
print(f"RESULT leaks: whole run - SITE1 reached at the site {s1} {d}; AmneziaWG probes {na}: SITE1 answers {a1}, SITE2 {a2}; "
      f"WireGuard probes {nw}: SITE1 answers {w1}, SITE2 {w2}")
print("RESULT leaks: " + ("PASS (nothing past the dead exit)" if s1 == 0 and a1 == 0 and w1 == 0 else "FAIL"))
PY
  ;;

summary)
  echo "poll lines: $(grep -c . "$LOGS/poll.log")"
  echo "sender: $(tail -n 1 "$LOGS/send.log" 2>/dev/null)"
  echo "AmneziaWG fast client: $(awk '{print $2}' "$LOGS/fast.log" | sort | uniq -c | tr '\n' ' ')"
  echo "WireGuard fast client: $(awk '{print $2}' "$LOGS/fast-wg.log" 2>/dev/null | sort | uniq -c | tr '\n' ' ')"
  echo "== scenario verdicts"; grep -E ': (PASS|FAIL)' "$LOGS/results.txt" | grep -vE 'check27|check26' || true
  echo "== NOT reached"; grep -E 'NOT reached|STILL reaches|does NOT' "$LOGS/results.txt" || echo none
  if grep -qE ': FAIL|leaks: FAIL' "$LOGS/results.txt"; then echo "SOME FAIL"; exit 1; fi ;;

logs)
  docker logs --tail 150 awg-router >"$LOGS/panel.log" 2>&1
  tail -n 40 "$DIR/data/router.log" >"$LOGS/router-tail.log" 2>/dev/null
  scrub_logs "$LOGS"
  cat "$LOGS/marks.txt"; for f in "$LOGS"/update-*.log; do echo "== $f"; tail -n 20 "$f"; done
  echo "== router.log"; cat "$LOGS/router-tail.log" 2>/dev/null
  echo "== panel"; grep -v '"GET \|"POST \|"PUT ' "$LOGS/panel.log" | tail -n 80
  echo "== probe AmneziaWG (states)"; awk '{print $2, $3}' "$LOGS/probe.log" | uniq -c | head -60
  echo "== probe WireGuard (states)"; awk '{print $2, $3}' "$LOGS/probe-wg.log" 2>/dev/null | uniq -c | head -60 ;;
esac

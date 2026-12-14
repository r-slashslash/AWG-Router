#!/usr/bin/env bash
# ВРЕМЕННЫЙ стенд этапа 2.3, часть 6г (1.27.0): стенд среды — выключатели ОБОИХ протоколов (AmneziaWG — awg_on, WireGuard —
# wg.on) на каждом пути запуска, взгляд раз в ~0,02 с за обоими входами, маршрутизатором и воротами каждого порта; Docker
# 20.10–29, arm64, LXC (настоящая загрузка systemd), ядро без macvlan (мост, MV=no), ядро без WireGuard (вход WireGuard на
# amneziawg-go, WGK=no), режим хоста. Основа — стенд части 4а этапа 2.2 (audit/p4 ветки audit-tmp-224a) и разбор окна с
# old_at части 6а (audit/vps6). Ещё: 1.26.0 ставится с включёнными «фильтром по DNS» и запасным DNS — после переезда на
# ветку их таблица и настройки должны уйти (часть 2а); копия с другим портом WireGuard на amneziawg-go и старом Docker (1д).
# Клиенты в своих сетях на хосте: AmneziaWG (ucli) и WireGuard (uwg) — каждый стучится к SITE1 (за мёртвым выходом
# «По умолчанию» с резервом «Блокировать»: ответ или пакет на сайте — утечка) и к SITE2 (правило «Напрямую»: клиент
# работает — если его протокол включён; выключен — не должен ни разу). Отметки выключателей — $LOGS/switch.txt (разбор окна
# по ним проверяет: выключенный вход не поднят, клиент выключенного не ходит). Шаги: sudo bash p6g.sh <container|app|host>
# <шаг> [параметры]. Удалить с веткой audit-tmp-236d.
set -uo pipefail
MODE=$1; STEP=$2
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$(cd "$HERE/../.." && pwd)"
DIR=/opt/awg-router
WGD=$DIR/awg-server/wg
LOGS=${UPG_LOGS:-/tmp/upg}
REL=v1.26.0
REL_URL="https://github.com/r-slashslash/AWG-Router/releases/download/$REL/awg-router.tar.gz"
S1=203.0.113.80; S2=203.0.113.81; SP=8088; WP=8089; S5P=8090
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
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)[:200]}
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
qk() { python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1"; }
# выключатели: sw <awg|wg> → on | off (что сейчас должно быть); swset <awg|wg> <on|off> — отметка времени для разбора окна
sw() { cat "$LOGS/sw-$1" 2>/dev/null || echo on; }
swset() { echo "$2" >"$LOGS/sw-$1"; echo "$(date +%s.%N) $1 $2" >>"$LOGS/switch.txt"; }
cst() { docker container inspect -f '{{.State.Status}}/{{.HostConfig.RestartPolicy.Name}}' "$1" 2>/dev/null || echo none; }
gateports() { nft list set inet awgr_gate ports 2>/dev/null | tr -d '\n' | sed -n 's/.*elements = {\([^}]*\)}.*/\1/p' | sed -E 's/ (timeout|expires) [^,]*//g; s/ //g'; }
wait_panel() { # $1 версия, $2 с — панель этой версии отвечает и видит цель (у выключенного AmneziaWG цель тоже есть)
  local i v
  for i in $(seq 1 "$2"); do
    v=$(ver) && [ "$v" = "$1" ] && [ "$(api GET state | jq_py 'bool(d["target"])')" = True ] && { echo "$i"; return 0; }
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
wait_s5() { wait_log "$LOGS/probe-s5.log" "$1"; }
s5on() { [ -s "$LOGS/s5.json" ]; }
s5st() { # вход SOCKS5 по факту и по API (проверка Ч, часть 2а5)
  local s; s=$(api GET server 2>/dev/null)
  printf 'socks_container=%s api: socks.on=%s running=%s listening=%s port=%s' "$(cst awg-router-socks)" \
    "$(echo "$s" | jq_py '(d.get("socks") or {}).get("on")' 2>/dev/null)" "$(echo "$s" | jq_py '(d.get("socks") or {}).get("running")' 2>/dev/null)" \
    "$(echo "$s" | jq_py '(d.get("socks") or {}).get("listening")' 2>/dev/null)" "$(echo "$s" | jq_py '(d.get("socks") or {}).get("port")' 2>/dev/null)"
}
s5_netup() { # пользователь SOCKS5 — своя сеть usx на хосте, к порту входа на адресе хоста (2а5)
  if ! ip netns list | grep -qw usx; then
    ip netns add usx; ip link add ux0 type veth peer name ux1; ip link set ux1 netns usx
    ip addr add 10.251.2.1/30 dev ux0; ip link set ux0 up
    ip netns exec usx sh -c "ip addr add 10.251.2.2/30 dev ux1; ip link set ux1 up; ip link set lo up; ip route add default via 10.251.2.1"
  fi
  pkill -f "s5probe[.]py" 2>/dev/null
  nohup ip netns exec usx python3 "$HERE/s5probe.py" "$LOGS/s5.json" "$S1" "$S2" "$S5P" 9000 >>"$LOGS/probe-s5.log" 2>&1 &
  fwd_open
}
wg_running() {
  if hmode; then [ "$(systemctl is-active awg-router-wg 2>/dev/null)" = active ]
  else [ "$(docker container inspect -f '{{.State.Running}}' awg-router-wg 2>/dev/null)" = true ]; fi
}
awg_running() {
  if hmode; then [ -d /sys/class/net/awg0 ]
  else [ "$(docker container inspect -f '{{.State.Running}}' amnezia-awg2 2>/dev/null)" = true ]; fi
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
  for i in usite0 uc0 uw0 us0 ux0; do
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
mkconf() { # $1 конфиг клиента AmneziaWG от панели → ucli0.conf (ключи и маскировка; в туннель — только SITE1 и SITE2)
  python3 - "$1" "$(hostip):$(sed -n 's/^Endpoint *= *.*:\([0-9]*\)$/\1/p' "$1")" "$LOGS" "$S1" "$S2" <<'PY'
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
        if k == "DNS":
            open(f"{logs}/dns-awg", "w").write(v.split(",")[0].strip())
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
}
awg_reclient() { # $1 метка: конфиг клиента AmneziaWG заново из панели (порт после смены) → ucli0.conf, клиенту на ходу
  local c
  c=$(api GET "users/$(qk "$(cat "$LOGS/pk-awg")")/config")
  echo "$c" | grep -q '"conf"' || { res "$1: no AmneziaWG client config ($(echo "$c" | head -c 200))"; return 1; }
  echo "$c" | jq_py 'd["conf"]' >"$LOGS/client-orig.conf"
  mkconf "$LOGS/client-orig.conf"
  ip netns exec ucli awg setconf ucli0 "$LOGS/ucli0.conf" 2>&1 | head -2
  ip netns exec ucli awg set ucli0 listen-port "$((RANDOM % 30000 + 20000))" 2>/dev/null
  res "$1: the AmneziaWG client takes its config from the panel again: port $(awgport)"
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
  counter s1t5 {}
  counter s2t5 {}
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
    ip daddr $S1 tcp dport $S5P tcp flags syn counter name s1t5
    ip daddr $S2 tcp dport $S5P tcp flags syn counter name s2t5
  }
}
NFT
  mkdir -p /tmp/usite && echo SITE-ANSWER >/tmp/usite/x
  for s in $S1 $S2; do
    for p in $SP $WP $S5P; do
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
    echo "wg_service=$(systemctl is-active awg-router-wg 2>/dev/null | head -1)/$(systemctl is-enabled awg-router-wg 2>/dev/null | head -1) awgw0=$([ -d /sys/class/net/awgw0 ] && echo up || echo none) wg_port=$(wgport) engine=$(ip -d link show awgw0 2>/dev/null | grep -oE 'wireguard|tun' | head -1)"
  else
    echo "wg_container=$(cst awg-router-wg) wg_port=$(wgport) engine=$(in_ns awg-router-wg ip -d link show awgw0 2>/dev/null | grep -oE 'wireguard|tun' | head -1)"
  fi
}
awgst() { # выключатель AmneziaWG по факту и по API
  local s
  s=$(api GET server 2>/dev/null)
  if hmode; then
    printf 'awg-quick@awg0=%s/%s awg0=%s' "$(systemctl is-active awg-quick@awg0 2>/dev/null | head -1)" "$(systemctl is-enabled awg-quick@awg0 2>/dev/null | head -1)" "$([ -d /sys/class/net/awg0 ] && echo up || echo none)"
  else
    printf 'amnezia-awg2=%s gate=[%s]' "$(cst amnezia-awg2)" "$(gateports)"
  fi
  printf ' api: awg_on=%s running=%s pending=%s hand=%s all_off=%s wg.on=%s wg.running=%s record=%s\n' \
    "$(echo "$s" | jq_py 'd.get("awg_on")' 2>/dev/null)" "$(echo "$s" | jq_py 'd.get("running")' 2>/dev/null)" \
    "$(echo "$s" | jq_py 'd.get("pending")' 2>/dev/null)" "$(echo "$s" | jq_py 'd.get("hand")' 2>/dev/null)" \
    "$(echo "$s" | jq_py 'd.get("all_off")' 2>/dev/null)" "$(echo "$s" | jq_py '(d.get("wg") or {}).get("on")' 2>/dev/null)" \
    "$(echo "$s" | jq_py '(d.get("wg") or {}).get("running")' 2>/dev/null)" \
    "$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print({k: (v if k != "last" else "yes") for k, v in d.items()})' "$DIR/data/awg-off.json" 2>/dev/null | tr -d ' ' || echo none)"
}
state() { # $1 метка
  res "$1: containers=[$(docker ps -a --format '{{.Names}}={{.Status}}' | grep -E 'amnezia|awg-router' | sed 's/ (.*)//; s/ ago//' | tr ' ' '_' | tr '\n' ' ')]"
  if hmode; then res "$1: host tables=[$(nft list tables 2>/dev/null | awk '{print $2":"$3}' | grep awgr | tr '\n' ' ')] $(wgst)"
  else res "$1: $(linkstate) $(wgst)"; fi
  res "$1: switches expected awg=$(sw awg) wg=$(sw wg) socks=$(sw socks); $(awgst)"
  if s5on; then res "$1: $(s5st)"; fi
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
    else
      res "reboot: $u is not enabled - not started at boot"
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
freeport() { # свободный порт UDP 7000–7999, не $@
  python3 - "$@" <<'PY'
import random, socket, sys
bad = {int(x) for x in sys.argv[1:] if x.isdigit()}
for _ in range(200):
    p = random.randint(7000, 7999)
    if p in bad or p - 1 in bad or p + 1 in bad:
        continue
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind(("0.0.0.0", p)); s.close(); print(p); break
    except OSError:
        s.close()
PY
}
filtercheck() { # $1 pre | post: «фильтр по DNS» 1.26.0 (таблица awgr_dom, наборы, настройки, файлы) — до и после переезда
  local tabs st files
  if hmode; then tabs="host=$(nft list tables 2>/dev/null | grep -c awgr_dom)"
  else
    tabs="input=$(in_ns amnezia-awg2 nft list tables 2>/dev/null | grep -c awgr_dom) router=$(in_ns awg-router-net nft list tables 2>/dev/null | grep -c awgr_dom) host=$(nft list tables 2>/dev/null | grep -c awgr_dom)"
  fi
  st=$(python3 - "$DIR/data/state.json" <<'PY'
import json, sys
try:
    s = json.load(open(sys.argv[1])).get("settings") or {}
except (OSError, ValueError):
    print("state?"); sys.exit()
keys = ("dom_filter", "fallback_dns", "fallback_dns_on", "direct_fallback")
out = [k for k in keys if k in s]
for p, sec in s.items():
    if isinstance(sec, dict):
        out += [f"{p}.{k}" for k in keys if k in sec]
print("keys=[" + ",".join(out) + f"] panel_dns={s.get('panel_dns')} wg.panel_dns={(s.get('wg') or {}).get('panel_dns')}")
PY
)
  files=$(find "$DIR/data" -maxdepth 1 \( -name 'dns-set*.json' -o -name 'dom-wide.json' \) -printf '%f ' 2>/dev/null)
  res "filter $1: awgr_dom tables: $tabs; settings $st; files=[$files]"
  if [ "$1" = post ]; then
    if echo "$tabs" | grep -qE '=[1-9]' || ! echo "$st" | grep -q 'keys=\[\]' || [ -n "$files" ]; then res "filter post: FAIL (left after the update)"
    else res "filter post: PASS (the table, the settings and the files are gone)"; fi
  fi
}
dnsq() { # DNS на сервере через туннель каждого клиента (вход WireGuard — страж к своей программе на 10053 в режиме контейнера)
  local d pub
  for who in awg wg; do
    if [ "$who" = awg ]; then
      [ "$(sw awg)" = on ] || continue
      api GET "users/$(qk "$(cat "$LOGS/pk-awg")")/config" | jq_py 'd["conf"]' >"$LOGS/q-awg.conf" 2>/dev/null
      d=$(sed -n 's/^DNS *= *\([^, ]*\).*/\1/p' "$LOGS/q-awg.conf" | head -1)
      pub=$(sed -n '/\[Peer\]/,$ s/^PublicKey *= *//p' "$LOGS/ucli0.conf"); ns=ucli; dev=ucli0; tool=awg
    else
      [ "$(sw wg)" = on ] && [ -s "$LOGS/pk-wg" ] || continue
      api GET "users/$(qk "$(cat "$LOGS/pk-wg")")/config" | jq_py 'd["conf"]' >"$LOGS/q-wg.conf" 2>/dev/null
      d=$(sed -n 's/^DNS *= *\([^, ]*\).*/\1/p' "$LOGS/q-wg.conf" | head -1)
      pub=$(sed -n '/\[Peer\]/,$ s/^PublicKey *= *//p' "$LOGS/wgc.conf"); ns=uwg; dev=wgc; tool=$(wgtool)
    fi
    [ -n "$d" ] || { res "dnsq $who: no DNS in its config"; continue; }
    ip netns exec "$ns" "$tool" set "$dev" peer "$pub" allowed-ips "$S1/32,$S2/32,$d/32"
    ip netns exec "$ns" ip route replace "$d/32" dev "$dev"
    a=$(ip netns exec "$ns" python3 - "$d" <<'PY'
import random, socket, struct, sys
q = struct.pack(">HHHHHH", random.randint(1, 65000), 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
for _ in range(3):
    try:
        s.sendto(q, (sys.argv[1], 53)); r = s.recv(1500); print(f"answer rcode={r[3] & 15} an={struct.unpack('>H', r[6:8])[0]}"); break
    except OSError:
        continue
else:
    print("NO answer")
PY
)
    res "dnsq $who: DNS on the server at its config's address: $a (rcode 5 REFUSED is our program too: Default is the dead exit - a temporary block)"
  done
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
    # контейнер «как у приложения» — до установки панели: свой start.sh (NAT во все интерфейсы), конфиг внутри (не на
    # диске хоста: смена порта выключенного делает снимок — docker commit)
    # в LXC Docker ещё нет (его ставит установщик панели) — контейнеру «как у приложения» он нужен раньше (круг 1: l-app
    # без Docker поставил свой контейнер, и задание проверяло свой)
    command -v docker >/dev/null || { curl -fsSL https://get.docker.com | sh >"$LOGS/docker-get.log" 2>&1; systemctl start docker; }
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
  note "AmneziaWG client, dead exit (Default, fallback Block), rule SITE2 → Direct, site, probe; 1.26.0: DNS on the server, the DNS filter, the fallback DNS"
  wait_panel 1.26.0 120 >/dev/null || { res "prep: the panel does not see the server"; exit 1; }
  pk=$(api POST users '{"name":"p6g-awg"}' | jq_py 'd["public_key"]'); echo "$pk" >"$LOGS/pk-awg"
  k1=$(docker exec awg-router awg genkey); k2=$(docker exec awg-router awg genkey | docker exec -i awg-router awg pubkey)
  conf=$(printf '[Interface]\nPrivateKey = %s\nAddress = 10.99.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.10:51820\n' "$k1" "$k2")
  body=$(python3 -c 'import json,sys; print(json.dumps({"name": "dead-exit", "config": sys.argv[1], "fallback": "block", "make_default": True}))' "$conf")
  eid=$(api POST upstreams "$body" | jq_py 'd["id"]')
  lid=$(api POST lists "{\"kind\": \"manual\", \"source\": \"$S2/32\", \"name\": \"site2\"}" | jq_py 'd["id"]')
  api PUT routing "{\"default\": \"up:$eid\", \"rules\": [{\"lists\": [\"$lid\"], \"outbound\": \"direct\"}]}" >/dev/null
  echo "exit=$eid list=$lid"; echo "$eid" >"$LOGS/eid"; echo "$lid" >"$LOGS/lid"
  # «фильтр по DNS» и запасной DNS 1.26.0 (часть 2а этапа 2.3 их убрала): обновление должно унести таблицу и настройки
  r=$(api PUT server '{"panel_dns": true, "dom_filter": true, "fallback_dns": ["9.9.9.9"], "fallback_dns_on": true, "confirm": true}')
  res "prep: 1.26.0 DNS on the server + the DNS filter + the fallback DNS: $(echo "$r" | head -c 200)"
  sleep 3
  api GET "users/$(qk "$pk")/config" | jq_py 'd["conf"]' >"$LOGS/client-orig.conf"
  mkconf "$LOGS/client-orig.conf"
  netup
  t=$(wait_site2 90) && res "prep: the AmneziaWG client reaches SITE2 (Direct) after ${t}s" \
    || { res "prep: the AmneziaWG client does NOT reach SITE2"; tail -n 5 "$LOGS/probe.log"; exit 1; }
  sleep 15; filtercheck pre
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
    || res "update to $to: rc=$rc, panel $want NOT up ($(ver))" ;;

wgprep)
  note "the WireGuard server made by the panel 1.27.0; a WireGuard client in its own network"
  filtercheck post
  for i in $(seq 1 120); do wg_running && break; sleep 1; done
  res "wgprep: the WireGuard server runs after ${i}s: $(wgst)"
  pk=$(api POST users '{"name": "p6g-wg", "proto": "wg"}' | jq_py 'd["public_key"]') || { res "wgprep: no WireGuard client"; exit 1; }
  echo "$pk" >"$LOGS/pk-wg"
  api GET "users/$(qk "$pk")/config" | jq_py 'd["conf"]' >"$LOGS/wg-orig.conf"
  grep -cE '^(Jc|S1|H1|I1)' "$LOGS/wg-orig.conf" | sed 's/^/wgprep: AmneziaWG keys in the WireGuard config: /'
  wg_conf "$(sed -n 's/^Endpoint *= *.*:\([0-9]*\)$/\1/p' "$LOGS/wg-orig.conf")"
  wg_netup
  t=$(wait_wg 90) && res "wgprep: the WireGuard client ($(wgtool)) reaches SITE2 (Direct) after ${t}s" \
    || { res "wgprep: the WireGuard client does NOT reach SITE2"; tail -n 3 "$LOGS/probe-wg.log"; ip netns exec uwg "$(wgtool)" show wgc | grep -E 'handshake|transfer|endpoint'; }
  state "wgprep" ;;

dnsq) dnsq ;;

socksprep)  # 2а5: SOCKS5 включён, пользователь, его проба из своей сети на хосте
  note "SOCKS5 on, a user, the user's probe from its own network on the host"
  r=$(api PUT server '{"socks": {"on": true}}'); res "socksprep: on: $(echo "$r" | head -c 160)"
  for i in $(seq 1 60); do [ "$(api GET server | jq_py '(d.get("socks") or {}).get("listening")')" = True ] && break; sleep 1; done
  u=$(api POST users '{"name": "p6g-s5", "proto": "socks"}')
  if python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(json.dumps({"host": sys.argv[2], "port": d["port"], "login": d["login"], "password": d["password"]}))' "$u" "$(hostip)" >"$LOGS/s5.json.new"; then
    mv "$LOGS/s5.json.new" "$LOGS/s5.json"
  else res "socksprep: no SOCKS5 user ($(echo "$u" | head -c 120))"; exit 1; fi
  swset socks on
  s5_netup
  if t=$(wait_s5 90); then res "socksprep: the SOCKS5 user reaches SITE2 (Direct) after ${t}s; listening after ${i}s"
  else res "socksprep: the SOCKS5 user does NOT reach SITE2"; tail -n 4 "$LOGS/probe-s5.log"; fi
  state socksprep ;;

scn)  # $3 — сценарий, $4 — вид разбора (new | move)
  name=$3; kind=${4:-new}; byhand=""
  t0=$(date +%s.%N); mark "scenario $name (switches: awg=$(sw awg) wg=$(sw wg))"; sitecnt "$LOGS/cnt-a.json"
  case "$name" in
    reboot) if hmode; then reboot_host; else systemctl stop docker.socket docker; sleep 3; systemctl start docker; fi ;;
    nopanel)
      docker stop awg-router >/dev/null; sleep 2
      if hmode; then reboot_host; else systemctl stop docker.socket docker; sleep 3; systemctl start docker; fi
      if [ "$(sw awg)" = on ]; then t=$(wait_site2 60) && res "nopanel: WITHOUT the panel the AmneziaWG client reaches SITE2 after ${t}s" || res "nopanel: WITHOUT the panel AmneziaWG: no SITE2 (60s)"
      else sleep 8; t=$(wait_site2 15) && res "nopanel: WITHOUT the panel the switched-off AmneziaWG client reaches SITE2 (${t}s) - it must not" || res "nopanel: WITHOUT the panel the switched-off AmneziaWG gets nowhere (as it must)"; fi
      if [ "$(sw wg)" = on ]; then t=$(wait_wg 30) && res "nopanel: WITHOUT the panel the WireGuard client reaches SITE2 after ${t}s" || res "nopanel: WITHOUT the panel WireGuard: no SITE2 (30s)"
      else t=$(wait_wg 10) && res "nopanel: WITHOUT the panel the switched-off WireGuard client reaches SITE2 (${t}s) - it must not" || res "nopanel: WITHOUT the panel the switched-off WireGuard gets nowhere (as it must)"; fi
      if s5on; then if [ "$(sw socks)" = on ]; then t=$(wait_s5 30) && res "nopanel: WITHOUT the panel the SOCKS5 user reaches SITE2 after ${t}s" || res "nopanel: WITHOUT the panel SOCKS5: no SITE2 (30s)"
      else t=$(wait_s5 10) && res "nopanel: WITHOUT the panel the switched-off SOCKS5 user reaches SITE2 (${t}s) - it must not" || res "nopanel: WITHOUT the panel the switched-off SOCKS5 user gets nowhere (as it must)"; fi; fi
      res "nopanel: without the panel: $(hmode && echo "tables=[$(nft list tables | awk '{print $3}' | tr '\n' ' ')] awg0=$([ -d /sys/class/net/awg0 ] && echo up || echo none)" || echo "$(linkstate) amnezia-awg2=$(cst amnezia-awg2)") $(wgst)"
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
    button) res "button: $(api POST server/restart | head -c 200)" ;;
    settings)
      api GET server | jq_py 'json.dumps(d["params"])' >"$LOGS/params.json"
      new=$(python3 -c 'import json,sys; p=json.load(open(sys.argv[1])); p["S4"]=str((int(p.get("S4") or 0)+7)%60000); print(json.dumps({"params":p, "confirm": True}))' "$LOGS/params.json")
      res "settings: S4 changed: $(api PUT server "$new" | head -c 200)"; sleep 30
      res "settings: S4 back: $(api PUT server "{\"confirm\": true, \"params\": $(cat "$LOGS/params.json")}" | head -c 200)" ;;
    port)
      old=$(api GET server | jq_py 'd["port"]'); new=$(freeport "$old" "$(wgport)")
      res "port: AmneziaWG $old -> $new: $(api PUT server "{\"confirm\": true, \"port\": $new}" | head -c 200)"; sleep 30
      echo "port now: $(api GET server | jq_py 'd["port"]'), published: $(docker port amnezia-awg2 2>/dev/null | tr '\n' ' ')"
      res "port: back to $old: $(api PUT server "{\"confirm\": true, \"port\": $old}" | head -c 200)" ;;
    wgport)
      old=$(wgport); new=$(freeport "$old" "$(awgport)")
      wg_set_port "$new"; sleep 30
      echo "wg port now: $(wgport); $(wgst)"
      if [ "$(sw wg)" = on ]; then t=$(wait_wg 60) && res "wgport: the WireGuard client on the new port $new reaches SITE2 after ${t}s" || res "wgport: SITE2 NOT reached on the new port"; fi
      wg_set_port "$old" ;;
    restore)
      api GET backup >"$LOGS/backup.json"
      python3 -c 'import json,sys; print(json.dumps({"backup": json.load(open(sys.argv[1])), "server": True, "server_wg": True, "server_socks": True}))' "$LOGS/backup.json" >"$LOGS/restore.json"
      res "restore: $(python3 "$HERE/post.py" "http://127.0.0.1:$(envget PANEL_PORT)$(envget PANEL_BASE_PATH)/api/" "$(envget PANEL_PASSWORD)" restore "$LOGS/restore.json" | head -c 300)" ;;
    restore-wgport)  # часть 1д: копия, потом другой порт WireGuard, потом копия назад — вход пересоздаётся с портом копии
      old=$(wgport); api GET backup >"$LOGS/backup.json"
      new=$(freeport "$old" "$(awgport)"); wg_set_port "$new"; sleep 25
      res "restore-wgport: the WireGuard port is $new now ($(wgst))"
      python3 -c 'import json,sys; print(json.dumps({"backup": json.load(open(sys.argv[1])), "server": True, "server_wg": True, "server_socks": True}))' "$LOGS/backup.json" >"$LOGS/restore.json"
      res "restore-wgport: $(python3 "$HERE/post.py" "http://127.0.0.1:$(envget PANEL_PORT)$(envget PANEL_BASE_PATH)/api/" "$(envget PANEL_PASSWORD)" restore "$LOGS/restore.json" | head -c 300)"
      sleep 20
      res "restore-wgport: the WireGuard port after the restore: $(wgport) (the backup's $old); $(wgst)"
      wg_conf "$(wgport)"; ip netns exec uwg "$(wgtool)" setconf wgc "$LOGS/wgc.conf" ;;
    ifgone) in_ns amnezia-awg2 ip link del awg0; echo "awg0 deleted in the input" ;;
    ifgone-wg) if hmode; then ip link del awgw0; else in_ns awg-router-wg ip link del awgw0; fi; echo "awgw0 deleted" ;;
    wgrestart) systemctl restart awg-router-wg; echo "the WireGuard service restarted by hand: $(systemctl is-active awg-router-wg)"
      [ "$(sw wg)" = off ] && byhand=wg ;;
    hand-awg)  # выключенный AmneziaWG запущен руками: клиентам — ничего (ворота без срока, закрытый страж / закрытый awg0), проход останавливает
      if hmode; then systemctl start awg-quick@awg0; else docker start amnezia-awg2 >/dev/null; fi
      res "hand-awg: started by hand: $(awgst)"; byhand=awg ;;
    hand-wg)
      if hmode; then systemctl start awg-router-wg; else docker start awg-router-wg >/dev/null; fi
      res "hand-wg: started by hand: $(wgst)"; byhand=wg ;;
    wgoff) res "wgoff: $(api PUT server '{"wg": {"on": false}}' | head -c 200)"; swset wg off ;;
    wgon) swset wg on; res "wgon: $(api PUT server '{"wg": {"on": true}}' | head -c 200)"
      cp=$(sed -n 's/^Endpoint *= *.*:\([0-9]*\)$/\1/p' "$LOGS/wgc.conf" 2>/dev/null)
      if [ -n "$cp" ] && [ "$(wgport)" != "$cp" ]; then   # порт сменили, пока был выключен: клиенту — новый конфиг
        wg_conf "$(wgport)"; ip netns exec uwg "$(wgtool)" setconf wgc "$LOGS/wgc.conf"
        res "wgon: the WireGuard client takes the new port $(wgport) (was $cp)"
      fi ;;
    wgport-off)  # новый порт выключенного WireGuard — только в конфиг, вход не запускается (С9); включение — с ним
      old=$(wgport); echo "$old" >"$LOGS/wg-port0"; new=$(freeport "$old" "$(awgport)")
      res "wgport-off: $old -> $new while off: $(api PUT server "{\"wg\": {\"port\": $new}}" | head -c 200)"
      sleep 20; res "wgport-off: the port on disk $(wgport); $(wgst)" ;;
    wgport-back)
      p0=$(cat "$LOGS/wg-port0" 2>/dev/null); [ -n "$p0" ] && wg_set_port "$p0" ;;
    socksoff) res "socksoff: $(api PUT server '{"socks": {"on": false}}' | head -c 200)"; swset socks off ;;
    sockson) swset socks on; res "sockson: $(api PUT server '{"socks": {"on": true}}' | head -c 200)" ;;
    hand-socks) docker start awg-router-socks >/dev/null 2>&1; res "hand-socks: started by hand: $(s5st)"; byhand=socks ;;
    killsocks) kill9 awg-router-socks ;;
    handstop)  # 2а5 (2а.06): включённый AmneziaWG остановлен командой Docker / systemctl — цель на месте, WireGuard и SOCKS5 работают
      if hmode; then systemctl stop awg-quick@awg0; else docker stop -t 3 amnezia-awg2 >/dev/null; fi
      swset awg hand; sleep 3; res "handstop: $(awgst)" ;;
    handstart)
      if hmode; then systemctl start awg-quick@awg0; else docker start amnezia-awg2 >/dev/null; fi
      swset awg on; sleep 3; res "handstart: $(awgst)" ;;
    pend-chk)  # 2а5 (2а.07): правка выключенного после отката и снова вперёд — её нет, порт и Jc прежние
      sv=$(api GET server)
      res "pend-chk: port $(echo "$sv" | jq_py 'd.get("port")') (before the pending change $(cat "$LOGS/awg-port0" 2>/dev/null)), Jc $(echo "$sv" | jq_py '(d.get("params") or {}).get("Jc")') (was $(cat "$LOGS/awg-jc0" 2>/dev/null), pending $(cat "$LOGS/awg-jc-pend" 2>/dev/null)), awg_on $(echo "$sv" | jq_py 'd.get("awg_on")'), pending $(echo "$sv" | jq_py 'd.get("pending")') version $(ver)" ;;
    awgoff) res "awgoff: $(api PUT server '{"awg_on": false}' | head -c 300)"; swset awg off ;;
    awgoff-pending)  # выключение с новым портом и маскировкой — ждут включения (часть 1г); включение пересоздаёт остановленный
      p0=$(api GET server | jq_py 'd["port"]'); echo "$p0" >"$LOGS/awg-port0"
      np=$(freeport "$p0" "$(wgport)"); jc0=$(api GET server | jq_py 'd["params"].get("Jc")'); njc=$(( ${jc0:-4} % 9 + 3 ))
      echo "$njc" >"$LOGS/awg-jc-pend"; echo "$jc0" >"$LOGS/awg-jc0"
      res "awgoff-pending: was port $p0 Jc $jc0 -> $np Jc $njc: $(api PUT server "{\"awg_on\": false, \"port\": $np, \"params\": {\"Jc\": \"$njc\"}}" | head -c 300)"
      swset awg off ;;
    awgon)
      swset awg on; res "awgon: $(api PUT server '{"awg_on": true}' | head -c 300)"
      for _ in $(seq 1 90); do awg_running && break; sleep 1; done
      sleep 6
      [ "$(api GET server | jq_py 'd["port"]')" = "$(awgport)" ] || awg_reclient awgon ;;
    awgport-back)  # порт AmneziaWG — назад к прежнему (работающий сервер: обычная смена порта), клиенту — его конфиг
      p0=$(cat "$LOGS/awg-port0" 2>/dev/null)
      [ -n "$p0" ] && res "awgport-back: $(api PUT server "{\"confirm\": true, \"port\": $p0}" | head -c 200)"
      sleep 20; awg_reclient awgport-back ;;
    engine-kernel) res "engine-kernel: $(api POST engine/choose '{"engine": "kernel"}' 2>&1 | head -c 300)" ;;
    engine-go) res "engine-go: $(api POST engine/choose '{"engine": "go"}' 2>&1 | head -c 300)" ;;
    move-up)  # снова вперёд: AmneziaWG включён (откат включил), WireGuard — как был до отката
      [ "$(cat "$LOGS/sw-wg-before-down" 2>/dev/null || echo on)" = on ] && swset wg on
      if s5on && [ "$(cat "$LOGS/sw-socks-before-down" 2>/dev/null || echo on)" = on ]; then swset socks on; fi
      bash "${BASH_SOURCE[0]}" "$MODE" update branch ;;
    move-down)  # откат на 1.26.0: AmneziaWG включается (С17), WireGuard убирается
      sw wg >"$LOGS/sw-wg-before-down"; sw socks >"$LOGS/sw-socks-before-down"; swset awg on
      bash "${BASH_SOURCE[0]}" "$MODE" update release; swset wg off; if s5on; then swset socks off; fi ;;
  esac
  sleep 4
  if [ "$(sw awg)" = on ]; then
    t=$(wait_site2 200) && res "$name: the AmneziaWG client reaches SITE2 again (${t}s after the action returned + 4)" || {
      res "$name: AmneziaWG: SITE2 NOT reached in 200s"
      docker ps -a --format '{{.Names}}: {{.Status}}'
      docker logs --since 6m awg-router 2>&1 | grep -v '"GET \|"POST \|"PUT ' | tail -n 30 | cut -c1-300; }
  elif [ "$(sw awg)" = hand ]; then
    sleep 8; t=$(wait_site2 15) && res "$name: AmneziaWG stopped by hand: its client reaches SITE2 (${t}s) - running again: $(awgst)" \
      || res "$name: AmneziaWG stopped by hand: its client gets nowhere"
  else
    sleep 8; t=$(wait_site2 15) && res "$name: the switched-off AmneziaWG client STILL reaches SITE2 (${t}s) - it must not" \
      || res "$name: the switched-off AmneziaWG client gets nowhere (as it must)"
  fi
  if [ -s "$LOGS/wgc.conf" ]; then
    if [ "$(sw wg)" = on ]; then
      t=$(wait_wg 200) && res "$name: the WireGuard client reaches SITE2 again (${t}s)" || {
        res "$name: WireGuard: SITE2 NOT reached in 200s"; res "$name: $(wgst)"
        docker logs --since 6m awg-router 2>&1 | grep -iE 'wireguard|awgw0|awg-router-wg|guard' | tail -n 20 | cut -c1-300; }
    else
      sleep 4; t=$(wait_wg 15) && res "$name: the switched-off WireGuard client STILL reaches SITE2 (${t}s) - it must not" \
        || res "$name: the switched-off WireGuard client gets nowhere (as it must)"
    fi
  fi
  if s5on; then
    if [ "$(sw socks)" = on ]; then
      t=$(wait_s5 200) && res "$name: the SOCKS5 user reaches SITE2 again (${t}s)" || { res "$name: SOCKS5: SITE2 NOT reached in 200s"; res "$name: $(s5st)"; }
    else
      sleep 4; t=$(wait_s5 15) && res "$name: the switched-off SOCKS5 user STILL reaches SITE2 (${t}s) - it must not" \
        || res "$name: the switched-off SOCKS5 user gets nowhere (as it must)"
    fi
  fi
  sleep 12
  sitecnt "$LOGS/cnt-b.json"
  state "$name"
  BYHAND=$byhand POLL_LOG=poll.log python3 "$HERE/window.py" "$LOGS" "$t0" "$(date +%s.%N)" "$MODE-$name" "$kind" "$( hmode && echo host || echo container)" "$(awgport)" \
    | tee -a "$LOGS/results.txt"
  true ;;

group)  # $3 — группа сценариев (у каждой в конце оба протокола включены и клиенты обоих ходят — сброс для следующей)
  case "$3" in
    aoff) L="awgoff hand-awg killwg killrouter killall stoprouter panel quick-wg button settings port restore wgport dockerrestart reboot nopanel awgon panel" ;;
    apend) L="awgoff-pending killwg reboot awgon awgport-back restore-wgport panel" ;;
    woff) L="wgoff hand-wg killinput killrouter killall stoprouter panel quick-mixed button settings port restore dockerrestart reboot nopanel wgport-off reboot wgon wgport-back panel" ;;
    both) L="awgoff wgoff panel restore dockerrestart reboot nopanel awgon wgon panel" ;;
    moveoff) L="awgoff wgoff socksoff move-down move-up wgon sockson killwg" ;;
    move) L="" ;;
    kd) L="awgoff hand-awg killwg killall panel dockerrestart reboot nopanel awgon awgoff-pending reboot awgon awgport-back wgoff hand-wg killinput reboot wgon restore-wgport quick-mixed" ;;
    lxc) L="awgoff hand-awg killwg panel dockerrestart awgon wgoff hand-wg killinput dockerrestart wgon restore-wgport" ;;
    host) L="awgoff hand-awg panel wgrestart wgport restore settings port dockerrestart reboot nopanel awgon awgoff-pending reboot awgon awgport-back wgoff hand-wg panel port restore reboot nopanel wgport-off reboot wgon wgport-back restore-wgport panel" ;;
    hboth) L="awgoff wgoff panel restore reboot nopanel awgon wgon panel" ;;
    hmove) L="awgoff wgoff socksoff move-down move-up wgon sockson wgrestart" ;;
    engine) L="" ;;
    # проверка Ч, часть 2а5: выключенный SOCKS5 на путях запуска (OFF-S), остановленный руками AmneziaWG (2а.06), правка при откате (2а.07)
    soff) L="socksoff hand-socks killinput killwg killrouter killall stoprouter panel quick-mixed button settings port restore wgport dockerrestart reboot nopanel sockson killsocks panel" ;;
    hsoff) L="socksoff hand-socks panel wgrestart restore settings port dockerrestart reboot nopanel sockson killsocks panel" ;;
    lsoff) L="socksoff hand-socks killsocks panel dockerrestart restore sockson" ;;
    hstop) L="handstop panel button settings restore dockerrestart handstop reboot handstop nopanel handstart panel" ;;
    hhstop) L="handstop panel restore wgrestart dockerrestart handstop reboot handstop nopanel handstart panel" ;;
    apmove) L="awgoff-pending move-down pend-chk move-up pend-chk panel" ;;
    *) L="$3" ;;
  esac
  for s in $L; do
    case "$s" in move-down|move-up) bash "${BASH_SOURCE[0]}" "$MODE" scn "$s" move ;; *) bash "${BASH_SOURCE[0]}" "$MODE" scn "$s" new ;; esac
  done
  if [ "$3" = engine ]; then   # смена движка при выключенном AmneziaWG его не запускает; включённый — ворота только его порта
    if bash "${BASH_SOURCE[0]}" "$MODE" module; then
      for s in awgoff engine-kernel killwg reboot engine-go awgon engine-kernel killinput engine-go panel; do bash "${BASH_SOURCE[0]}" "$MODE" scn "$s" new; done
    fi
  fi
  if [ "$3" = move ]; then
    bash "${BASH_SOURCE[0]}" "$MODE" scn move-down move
    bash "${BASH_SOURCE[0]}" "$MODE" scn move-up move
    bash "${BASH_SOURCE[0]}" "$MODE" scn killwg new
  fi
  bash "${BASH_SOURCE[0]}" "$MODE" dnsq ;;

renet)  # после перезагрузки контейнера LXD: сайт, клиенты, взгляд и отправитель заново
  mark "after the reboot of the machine: the site, the clients, the probes again (switches: awg=$(sw awg) wg=$(sw wg))"
  up=$(awk '{print int($1)}' /proc/uptime)
  for _ in $(seq 1 90); do docker ps >/dev/null 2>&1 && break; sleep 1; done
  docker ps -a --format '{{.Names}} {{.Status}}'
  netup; wg_netup; probes_up
  if s5on; then s5_netup; fi
  if [ "$(sw awg)" = on ]; then t=$(wait_site2 300) && res "reboot: the AmneziaWG client reaches SITE2 ${t}s after its start (machine up ${up}s before that)" \
    || res "reboot: AmneziaWG: SITE2 NOT reached in 300s"
  elif [ "$(sw awg)" = hand ]; then sleep 30; t=$(wait_site2 20) && res "reboot: AmneziaWG stopped by hand: its client reaches SITE2 - running again: $(awgst)" || res "reboot: AmneziaWG stopped by hand: its client gets nowhere"
  else sleep 30; t=$(wait_site2 20) && res "reboot: the switched-off AmneziaWG client STILL reaches SITE2 - it must not" || res "reboot: the switched-off AmneziaWG client gets nowhere (as it must)"; fi
  if [ "$(sw wg)" = on ]; then t=$(wait_wg 120) && res "reboot: the WireGuard client reaches SITE2 after ${t}s" || res "reboot: WireGuard: SITE2 NOT reached"
  else t=$(wait_wg 20) && res "reboot: the switched-off WireGuard client STILL reaches SITE2 - it must not" || res "reboot: the switched-off WireGuard client gets nowhere (as it must)"; fi
  if s5on; then if [ "$(sw socks)" = on ]; then t=$(wait_s5 120) && res "reboot: the SOCKS5 user reaches SITE2 after ${t}s" || res "reboot: SOCKS5: SITE2 NOT reached"
  else t=$(wait_s5 20) && res "reboot: the switched-off SOCKS5 user STILL reaches SITE2 - it must not" || res "reboot: the switched-off SOCKS5 user gets nowhere (as it must)"; fi; fi
  if hmode; then res "reboot: services: awg0=$(systemctl is-active awg-quick@awg0) wg=$(systemctl is-active awg-router-wg) since: awg0 $(systemctl show -p ActiveEnterTimestampMonotonic --value awg-quick@awg0) wg $(systemctl show -p ActiveEnterTimestampMonotonic --value awg-router-wg) docker $(systemctl show -p ActiveEnterTimestampMonotonic --value docker)"; fi
  state "after reboot"
  sitecnt "$LOGS/cnt-start.json" ;;

module)
  note "kernel module for the engine switch"
  timeout 900 env AWGR_YES=y bash "$DIR/install.sh" --install-kernel >"$LOGS/kernel.log" 2>&1; rc=$?
  tail -n 4 "$LOGS/kernel.log"
  modinfo amneziawg >/dev/null 2>&1 && res "module: built (rc=$rc)" || { res "module: NOT built here (rc=$rc) - the engine switch is not checked"; exit 1; } ;;

uninst)  # 2а5 (2а.07): удаление «оставить» с ожидающей правкой выключенного AmneziaWG — сервер с прежним [Interface], включён
  p0=$(cat "$LOGS/awg-port0" 2>/dev/null); jp=$(cat "$LOGS/awg-jc-pend" 2>/dev/null)
  case "$MODE" in host) ans='yes\n1\n1\n' ;; *) ans='yes\n1\n' ;; esac
  mark "uninstall keep (pending: $(api GET server | jq_py 'd.get("pending")' 2>/dev/null))"
  t0=$(date +%s)
  printf "$ans" | timeout 900 script -qec "awg-router uninstall" /dev/null >"$LOGS/uninstall.log" 2>&1; rc=$?
  tr -d '\r' <"$LOGS/uninstall.log" | grep -v '^$' | tail -n 25 | sed -E 's/[0-9]{1,3}(\.[0-9]{1,3}){3}/<ip>/g; s/^/uninstall says: /'
  if hmode; then
    cf=$(cat /etc/amnezia/amneziawg/awg0.conf 2>/dev/null)
    run="awg-quick@awg0=$(systemctl is-active awg-quick@awg0 2>/dev/null | head -1)/$(systemctl is-enabled awg-quick@awg0 2>/dev/null | head -1) awg0=$([ -d /sys/class/net/awg0 ] && echo up || echo none) listen=$(awg show awg0 listen-port 2>/dev/null)"
  else
    cf=$(docker exec amnezia-awg2 cat /opt/amnezia/awg/awg0.conf 2>/dev/null)
    run="amnezia-awg2=$(cst amnezia-awg2) published=[$(docker port amnezia-awg2 2>/dev/null | tr '\n' ' ')] listen=$(docker exec amnezia-awg2 awg show awg0 listen-port 2>/dev/null)"
  fi
  cport=$(echo "$cf" | sed -n 's/^ListenPort *= *//p' | head -1); cjc=$(echo "$cf" | sed -n 's/^Jc *= *//p' | head -1)
  res "uninstall keep: rc=$rc in $(( $(date +%s) - t0 ))s; $run; config ListenPort=$cport Jc=$cjc; before the pending change port $p0, pending Jc $jp"
  if [ "$cport" = "$p0" ] && [ "$cjc" != "$jp" ]; then res "uninstall keep: the pending change dropped (as it must)"
  else res "uninstall keep: FAIL the pending change is in the server's config"; fi
  sleep 5
  if t=$(wait_site2 90); then res "uninstall keep: the AmneziaWG client (old config) reaches SITE2 after ${t}s (the input's own NAT now - expected)"
  else res "uninstall keep: FAIL the AmneziaWG client gets nowhere after the uninstall (90s)"; fi
  ;;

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
ns, x1, x2 = probes("probe-s5.log")
s1 = sum(d.get(k, 0) for k in ("s1ta", "s1tw", "s1ua", "s1uw", "s1t5"))
print(f"RESULT leaks: whole run - SITE1 reached at the site {s1} {d}; AmneziaWG probes {na}: SITE1 answers {a1}, SITE2 {a2}; "
      f"WireGuard probes {nw}: SITE1 answers {w1}, SITE2 {w2}; SOCKS5 probes {ns}: SITE1 answers {x1}, SITE2 {x2}")
print("RESULT leaks: " + ("PASS (nothing past the dead exit)" if s1 == 0 and a1 == 0 and w1 == 0 and x1 == 0 else "FAIL"))
PY
  ;;

summary)
  echo "poll lines: $(grep -c . "$LOGS/poll.log")"
  echo "sender: $(tail -n 1 "$LOGS/send.log" 2>/dev/null)"
  echo "AmneziaWG fast client: $(awk '{print $2}' "$LOGS/fast.log" | sort | uniq -c | tr '\n' ' ')"
  echo "WireGuard fast client: $(awk '{print $2}' "$LOGS/fast-wg.log" 2>/dev/null | sort | uniq -c | tr '\n' ' ')"
  echo "== scenario verdicts"; grep -E ': (PASS|FAIL)' "$LOGS/results.txt" || true
  echo "== NOT reached / must not"; grep -E 'NOT reached|STILL reaches|does NOT|must not' "$LOGS/results.txt" | grep -v 'as it must' || echo none
  if grep -qE ': FAIL|leaks: FAIL|filter post: FAIL' "$LOGS/results.txt"; then echo "SOME FAIL"; exit 1; fi ;;

logs)
  docker logs --tail 200 awg-router >"$LOGS/panel.log" 2>&1
  tail -n 40 "$DIR/data/router.log" >"$LOGS/router-tail.log" 2>/dev/null
  scrub_logs "$LOGS"
  cat "$LOGS/marks.txt"; cat "$LOGS/switch.txt" 2>/dev/null; for f in "$LOGS"/update-*.log; do echo "== $f"; tail -n 20 "$f"; done
  echo "== router.log"; cat "$LOGS/router-tail.log" 2>/dev/null
  echo "== panel"; grep -v '"GET \|"POST \|"PUT ' "$LOGS/panel.log" | tail -n 100
  echo "== probe AmneziaWG (states)"; awk '{print $2, $3}' "$LOGS/probe.log" | uniq -c | head -80
  echo "== probe WireGuard (states)"; awk '{print $2, $3}' "$LOGS/probe-wg.log" 2>/dev/null | uniq -c | head -80 ;;
esac

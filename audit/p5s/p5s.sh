#!/usr/bin/env bash
# ВРЕМЕННЫЙ стенд этапа 2.4, часть 5 (1.27.0): стенд среды для входа SOCKS5 — каждый путь запуска под взглядом раз в ~0,02 с
# (spoll.py: порт слушает в сети хоста — только при страже входа, файрволе порта при одной галочке и, в режиме хоста, с
# кабелем awgs0 только в правилах панели), три сочетания «Принимать подключения» с пробами (sprobe.py) снаружи по IPv4 и IPv6
# (своя сеть uout: 192.0.2.2, 2001:db8:e2e::2), с самого сервера (127.0.0.1), от соседа по частной сети (unbr: 192.168.77.2) и
# из контейнера Docker (разовая проба); трафик пользователей — правилами (SITE1 за мёртвым выходом «По умолчанию»: ответ —
# утечка; SITE2 — «Напрямую»); снятая галочка под долгим соединением — обрыв. Основа — стенд среды части 6г этапа 2.3
# (audit/p6g ветки audit-tmp-236d: 1.26.0 из выпуска → переезд на ветку под взглядом, клиенты AmneziaWG и WireGuard, разбор их
# окна window.py — регрессия). Шаги: sudo bash p5s.sh <container|app|host> <шаг> [параметры]. Удалить с веткой audit-tmp-24m.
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
SP5=8090; SDIR=$DIR/awg-server/socks; SOUT4=192.0.2.1; SOUT6=2001:db8:e2e::1; SNBR=192.168.77.1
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
  counter s1ts {}
  counter s1us {}
  counter s2ts {}
  counter s2us {}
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
    ip daddr $S1 tcp dport $SP5 tcp flags syn counter name s1ts
    ip daddr $S1 udp dport 29 counter name s1us
    ip daddr $S2 tcp dport $SP5 tcp flags syn counter name s2ts
    ip daddr $S2 udp dport 17 counter name s2us
  }
}
NFT
  mkdir -p /tmp/usite && echo SITE-ANSWER >/tmp/usite/x
  for s in $S1 $S2; do
    for p in $SP $WP $SP5; do
      nohup ip netns exec usite python3 -m http.server --bind "$s" "$p" --directory /tmp/usite >"$LOGS/site-$s-$p.log" 2>&1 &
    done
  done
  nohup ip netns exec usite python3 "$HERE/echo.py" "$S2" 7 >"$LOGS/echo7.log" 2>&1 &
  nohup ip netns exec usite python3 "$HERE/echo.py" "$S2" 8 >"$LOGS/echo8.log" 2>&1 &
  nohup ip netns exec usite python3 "$HERE/echo.py" "$S2" 17 >"$LOGS/echo17.log" 2>&1 &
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
# ------------------------------------------------------------------ вход SOCKS5 (часть 5 этапа 2.4)
SUSERS="loc nbr out4 out6 dock"
spw() { echo "P5-stand-pass-$1"; }                  # пароль пользователя стенда (свой — С28: 8–64 видимых знаков)
sport() { sed -n 's/^ListenPort *= *//p' "$SDIR/socks.conf" 2>/dev/null | head -1; }
ssw() { cat "$LOGS/sw-socks" 2>/dev/null || echo off; }
sswset() { echo "$1" >"$LOGS/sw-socks"; echo "$(date +%s.%N) $1" >>"$LOGS/sw-socks.txt"; }
sacc() { cat "$LOGS/acc" 2>/dev/null || echo both; }
saccset() { echo "$1" >"$LOGS/acc"; echo "$(date +%s.%N) $1" >>"$LOGS/acc.txt"; }
sallowed() { case "$(sacc)" in local) echo "loc nbr" ;; inet) echo "out4 out6" ;; *) echo "loc nbr out4 out6" ;; esac; }
sforbid() { case "$(sacc)" in local) echo "out4 out6" ;; inet) echo "loc nbr" ;; *) echo "" ;; esac; }
sportfile() { local p; p=$(sport); [ -n "$p" ] && echo "$p" >"$LOGS/sport"; }
socks_net() { # сторона «интернет» (uout: IPv4 и IPv6 документационных сетей) и сосед по частной сети (unbr) — свои сети на хосте
  ip netns list | grep -qw uout || {
    ip netns add uout; ip link add uo0 type veth peer name uo1; ip link set uo1 netns uout
    ip addr add "$SOUT4/24" dev uo0; ip -6 addr add "$SOUT6/64" dev uo0 nodad; ip link set uo0 up
    ip netns exec uout sh -c "ip addr add 192.0.2.2/24 dev uo1; ip -6 addr add 2001:db8:e2e::2/64 dev uo1 nodad; ip link set uo1 up; ip link set lo up"
  }
  ip netns list | grep -qw unbr || {
    ip netns add unbr; ip link add un0 type veth peer name un1; ip link set un1 netns unbr
    ip addr add "$SNBR/24" dev un0; ip link set un0 up
    ip netns exec unbr sh -c "ip addr add 192.168.77.2/24 dev un1; ip link set un1 up; ip link set lo up"
  }
}
sprobe_one() { # $1 кто: сеть и адрес прокси для него
  case "$1" in
    loc) echo "- 127.0.0.1" ;; nbr) echo "unbr $SNBR" ;; out4) echo "uout $SOUT4" ;; out6) echo "uout $SOUT6" ;;
  esac
}
sprobes_up() { # взгляд spoll.py и пробы со всех сторон (раз в 0,3 с: окна видны пробой «не тех»)
  local who ns ip
  sportfile
  pgrep -f "p5s/spoll.py" >/dev/null || nohup python3 "$HERE/spoll.py" 9000 "$( hmode && echo host || echo container)" >>"$LOGS/spoll.log" 2>&1 &
  for who in loc nbr out4 out6; do
    pgrep -f "sprobe.py .* p5$who " >/dev/null && continue
    read -r ns ip <<<"$(sprobe_one "$who")"
    if [ "$ns" = - ]; then
      nohup python3 "$HERE/sprobe.py" "$ip" "$LOGS/sport" "p5$who" "$(spw "$who")" "$S1" "$S2" "$SP5" 17 0.3 9000 >>"$LOGS/sp-$who.log" 2>&1 &
    else
      nohup ip netns exec "$ns" python3 "$HERE/sprobe.py" "$ip" "$LOGS/sport" "p5$who" "$(spw "$who")" "$S1" "$S2" "$SP5" 17 0.3 9000 >>"$LOGS/sp-$who.log" 2>&1 &
    fi
  done
}
swait() { # $1 кто, $2 с → через сколько проба этой стороны снова доходит до SITE2 (строки после этого места)
  local i n0 f="$LOGS/sp-$1.log"; n0=$(( $(wc -l <"$f" 2>/dev/null || echo 0) + 2 ))
  for i in $(seq 1 "$2"); do
    tail -n +"$n0" "$f" 2>/dev/null | awk '$2 == "OK"' | grep -q . && { echo "$i"; return 0; }
    sleep 1
  done
  return 1
}
sudp_ok() { # $1 кто: был ли UDP ASSOCIATE с эхом после строки $2
  tail -n +"$2" "$LOGS/sp-$1.log" 2>/dev/null | grep -q ' UOK'
}
dockprobe() { # разовая проба из контейнера Docker (сеть bridge → адрес хоста 192.0.2.1: источник — 172.17.x, «локальный»)
  docker run --rm --network bridge --entrypoint python3 -v "$HERE:/p5:ro" -v "$LOGS/sport:/sport:ro" awg-router:latest \
    /p5/sprobe.py "$SOUT4" /sport p5dock "$(spw dock)" "$S1" "$S2" "$SP5" 17 0.1 1 2>&1 | tail -n 1 | awk '{print $2}'
}
fwrules() { { iptables -S INPUT 2>/dev/null; ip6tables -S INPUT 2>/dev/null; } | grep -o 'awgr-socks-[0-9]*-[a-z]*' | sort | uniq -c | awk '{printf "%s×%s ", $2, $1}'; }
socks_host_wipe() { # как после перезагрузки: ни таблицы файрвола порта, ни правил INPUT панели (iptables и ip6tables)
  local t l
  nft delete table inet awgr_sport 2>/dev/null
  for t in iptables ip6tables; do
    "$t" -S INPUT 2>/dev/null | grep 'awgr-socks-' | sed 's/^-A /-D /' | while read -r l; do eval "$t $l"; done
  done
}
sfreeport() { # свободный порт TCP и UDP 7000–7999, не $@ и не соседний
  python3 - "$@" <<'PY'
import random, socket, sys
bad = {int(x) for x in sys.argv[1:] if x.isdigit()}
for _ in range(300):
    p = random.randint(7000, 7999)
    if p in bad or p - 1 in bad or p + 1 in bad:
        continue
    ok = True
    for fam, kind, a in ((socket.AF_INET, socket.SOCK_DGRAM, "0.0.0.0"), (socket.AF_INET, socket.SOCK_STREAM, "0.0.0.0")):
        s = socket.socket(fam, kind)
        try:
            s.bind((a, p))
        except OSError:
            ok = False
        s.close()
    if ok:
        print(p); break
PY
}
spoll_last() { grep -v '^#' "$LOGS/spoll.log" 2>/dev/null | tail -n 1 | cut -d' ' -f2-; }
socks_nopanel() { # без панели вход поднимается сам (политика always), но порт отдать некому: ни одна сторона не входит
  # (пробы — только начатые после «перезагрузки»: строка пробы пишется в конце круга, круг — до ~2,5 с; прежде брались
  # последние 15 строк, и у быстрой стороны они доставали до пробы ещё с панелью — ложный FAIL в c-ufw-sloc)
  local u got="" t
  [ "$(ssw)" = on ] || return 0
  t=$(date +%s.%N); sleep 12
  for u in loc nbr out4 out6; do
    awk -v t="$t" '$1 > t + 3 && $2 != "SILENT" && $2 != "RST" && $2 != "NOPORT"' "$LOGS/sp-$u.log" | grep -q . && got="$got $u($(awk -v t="$t" '$1 > t + 3 {print $2}' "$LOGS/sp-$u.log" | sort | uniq -c | tr -s ' ' | tr '\n' ' '))"
  done
  if [ -z "$got" ]; then res "nopanel: SOCKS5 without the panel: input $(cst awg-router-socks), $(spoll_last); nobody gets in (as it must)"
  else res "nopanel: FAIL SOCKS5 without the panel: in:$got; input $(cst awg-router-socks), $(spoll_last)"; fi
}
socks_after() { # $1 сценарий: после действия — стороны, которым можно, снова доходят; разовая проба из контейнера Docker
  local name=$1 u t d n0
  [ -s "$LOGS/sport" ] || return 0
  sportfile
  if [ "$(ssw)" = on ]; then
    for u in $(sallowed); do
      t=$(swait "$u" 200) && res "$name: socks $u reaches SITE2 again (${t}s)" || {
        res "$name: socks $u: SITE2 NOT reached in 200s ($(tail -n 1 "$LOGS/sp-$u.log"); $(spoll_last))"
        docker logs --since 5m awg-router 2>&1 | grep -iE 'socks|guard' | tail -n 12 | cut -c1-300; }
    done
    n0=$(( $(wc -l <"$LOGS/sp-loc.log") + 1 )); sleep 8
    for u in $(sallowed); do sudp_ok "$u" "$(( $(wc -l <"$LOGS/sp-$u.log") - 30 ))" || res "$name: socks $u: no UDP echo in its last 30 tries"; done
    d=$(dockprobe)
    if [ "$(sacc)" = inet ]; then
      case "$d" in SILENT|RST) res "$name: a Docker container (internet only): $d (as it must)" ;; *) res "$name: FAIL a Docker container (internet only) got $d" ;; esac
    else
      [ "$d" = OK ] && res "$name: a Docker container: OK" || res "$name: a Docker container: NOT reached ($d)"
    fi
  else
    t=$(date +%s.%N); sleep 8
    for u in loc nbr out4 out6; do
      awk -v t="$t" '$1 > t + 3 && $2 != "SILENT" && $2 != "RST" && $2 != "NOPORT"' "$LOGS/sp-$u.log" | grep -q . \
        && res "$name: FAIL socks is off, but $u got $(awk -v t="$t" '$1 > t + 3 {print $2}' "$LOGS/sp-$u.log" | sort | uniq -c | tr -s ' ' | tr '\n' ' ')"
    done
    res "$name: socks off: $(cst awg-router-socks) $(spoll_last)"
  fi
}
sstate() { # $1 метка: вход SOCKS5 по факту и по API
  local v
  v=$(api GET server 2>/dev/null | jq_py 'json.dumps({k: (d.get("socks") or {}).get(k) for k in ("on", "running", "listening", "accept", "port", "address", "users", "online")})' 2>/dev/null)
  res "$1: socks expected=$(ssw)/$(sacc) container=$(cst awg-router-socks) port=$(sport) fw_table=$(nft list tables 2>/dev/null | grep -c awgr_sport) input_rules=[$(fwrules)] guard_rt=$(in_ns awg-router-socks nft list table inet awgr_sguard 2>/dev/null | grep -c 'rt ip nexthop') $(hmode && echo "cable=$([ -d /sys/class/net/awgs0 ] && echo yes || echo no)") api=$v"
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
  res "$1: switches expected awg=$(sw awg) wg=$(sw wg); $(awgst)"
  if [ -s "$LOGS/sw-socks" ]; then sstate "$1"; fi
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

bootunit)  # LXC: взгляд и пробы SOCKS5 — службой до Docker (настоящая загрузка: окно до панели видно с первых секунд)
  cat >/etc/systemd/system/p5boot.service <<UNIT
[Unit]
Description=p5s stand: the SOCKS5 poll and probes from the first seconds of a boot
Before=docker.service
After=network-pre.target
[Service]
Type=simple
Environment=UPG_LOGS=$LOGS KLOG=0
ExecStart=/bin/bash $HERE/p5s.sh $MODE bootprobe
KillMode=control-group
[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload; systemctl enable p5boot.service 2>&1 | tail -n 1
  res "bootunit: $(systemctl is-enabled p5boot.service)" ;;

bootprobe)
  echo "$(date +%s.%N) boot: the poll and the probes start (uptime $(cut -d' ' -f1 /proc/uptime))" >>"$LOGS/marks.txt"
  socks_net; sprobes_up
  sleep infinity ;;

bootwin)  # $3 — метка: окно от отметки перед перезагрузкой до этого места
  t0=$(cat "$LOGS/boot-t0" 2>/dev/null || echo 0)
  python3 "$HERE/swin.py" "$LOGS" "$t0" "$(date +%s.%N)" "$MODE-${3:-boot}" "$( hmode && echo host || echo container)" | tee -a "$LOGS/results.txt"
  res "${3:-boot}: the probes after the boot: $(for u in loc nbr out4 out6; do printf '%s[%s] ' "$u" "$(awk -v t="$t0" '$1 > t {print $2}' "$LOGS/sp-$u.log" | sort | uniq -c | tr '\n' ' ')"; done)" ;;

bmark) date +%s.%N >"$LOGS/boot-t0"; mark "a real boot of the machine (switches: awg=$(sw awg) wg=$(sw wg) socks=$(ssw)/$(sacc))" ;;

socksprep)
  note "SOCKS5: on, five users with own logins, the outside (uout) and the private neighbour (unbr), the poll and the probes"
  socks_net
  sswset on; r=$(api PUT server '{"socks": {"on": true}}')
  res "socksprep: switched on: $(echo "$r" | head -c 200)"
  for i in $(seq 1 120); do [ "$(cst awg-router-socks)" = running/always ] && [ -n "$(sport)" ] && break; sleep 1; done
  res "socksprep: the input runs after ${i}s: $(cst awg-router-socks) port=$(sport)"
  for u in $SUSERS; do
    r=$(api POST users "{\"name\": \"p5-$u\", \"proto\": \"socks\", \"login\": \"p5$u\", \"password\": \"$(spw "$u")\"}")
    echo "$r" | jq_py 'd["public_key"]' >"$LOGS/pk-s-$u" 2>/dev/null || res "socksprep: no user $u: $(echo "$r" | head -c 200)"
  done
  saccset both; sprobes_up
  for u in loc nbr out4 out6; do
    t=$(swait "$u" 90) && res "socksprep: $u reaches SITE2 through SOCKS5 after ${t}s" || res "socksprep: $u does NOT reach SITE2 through SOCKS5 ($(tail -n 2 "$LOGS/sp-$u.log" | tr '\n' ' '))"
  done
  sleep 8
  for u in loc nbr out4 out6; do sudp_ok "$u" 1 && res "socksprep: $u UDP ASSOCIATE echo OK" || res "socksprep: $u UDP ASSOCIATE: NO echo ($(grep -o ' U[A-Z0-9]*' "$LOGS/sp-$u.log" | sort | uniq -c | tr '\n' ' '))"; done
  res "socksprep: a Docker container (bridge, 172.17.x - local): $(dockprobe)"
  python3 "$HERE/spoll.py" 0 "$( hmode && echo host || echo container)" selftest 2>&1 | head -3
  sstate socksprep
  sitecnt "$LOGS/cnt-sstart.json" ;;

untick)  # снятая галочка под долгим соединением — обрыв (С27: программа сбросом, файрвол — новые); $3: inet | local — что снять
  side=${3:-inet}; p=$(sport)
  if [ "$side" = inet ]; then nsx="ip netns exec uout"; ip=$SOUT4; who=out4; keep=local; else nsx=""; ip=127.0.0.1; who=loc; keep=inet; fi
  $nsx python3 "$HERE/slong.py" "$ip" "$p" "p5$who" "$(spw "$who")" "$S2" "$SP5" 60 >"$LOGS/long-$side.log" 2>&1 &
  lp=$!; sleep 3
  grep -q '^UP' "$LOGS/long-$side.log" || { res "untick $side: the long connection did NOT start: $(cat "$LOGS/long-$side.log")"; kill "$lp" 2>/dev/null; exit 0; }
  t0=$(date +%s.%N); mark "untick $side under a long connection"
  r=$(api PUT server "{\"socks\": {\"accept\": {\"internet\": $([ "$keep" = inet ] && echo true || echo false), \"local\": $([ "$keep" = local ] && echo true || echo false)}}}")
  saccset "$keep"
  wait "$lp"
  cut=$(awk '/^CUT/ {print $2, $3}' "$LOGS/long-$side.log")
  dt=$([ -n "$cut" ] && python3 -c "import sys; print(round(float(sys.argv[1]) - float(sys.argv[2]), 2))" "${cut% *}" "$t0")
  if [ -n "$cut" ] && python3 -c "import sys; sys.exit(0 if float(sys.argv[1]) < 5 else 1)" "$dt"; then res "untick $side: PASS the long connection cut ${dt}s after the call (${cut#* }); api: $(echo "$r" | head -c 120)"
  elif [ -n "$cut" ]; then res "untick $side: FAIL the long connection cut only ${dt}s after the call (${cut#* })"
  else res "untick $side: FAIL the long connection NOT cut ($(tail -n 1 "$LOGS/long-$side.log")); api: $(echo "$r" | head -c 120)"; fi
  sleep 3
  n=$(ip netns exec uout python3 "$HERE/sprobe.py" "$SOUT4" "$LOGS/sport" p5out4 "$(spw out4)" "$S1" "$S2" "$SP5" 17 0.1 1 | tail -n 1 | awk '{print $2}')
  res "untick $side: a new try from outside now: $n; from 127.0.0.1: $(python3 "$HERE/sprobe.py" 127.0.0.1 "$LOGS/sport" p5loc "$(spw loc)" "$S1" "$S2" "$SP5" 17 0.1 1 | tail -n 1 | awk '{print $2}')"
  saccset both; api PUT server '{"socks": {"accept": {"internet": true, "local": true}}}' >/dev/null ;;


scn)  # $3 — сценарий, $4 — вид разбора (new | move)
  name=$3; kind=${4:-new}; byhand=""
  t0=$(date +%s.%N); mark "scenario $name (switches: awg=$(sw awg) wg=$(sw wg))"; sitecnt "$LOGS/cnt-a.json"
  case "$name" in
    reboot) if hmode; then reboot_host; else systemctl stop docker.socket docker; socks_host_wipe; sleep 3; systemctl start docker; fi ;;
    nopanel)
      docker stop awg-router >/dev/null; sleep 2
      if hmode; then reboot_host; else systemctl stop docker.socket docker; socks_host_wipe; sleep 3; systemctl start docker; fi
      socks_nopanel
      if [ "$(sw awg)" = on ]; then t=$(wait_site2 60) && res "nopanel: WITHOUT the panel the AmneziaWG client reaches SITE2 after ${t}s" || res "nopanel: WITHOUT the panel AmneziaWG: no SITE2 (60s)"
      else sleep 8; t=$(wait_site2 15) && res "nopanel: WITHOUT the panel the switched-off AmneziaWG client reaches SITE2 (${t}s) - it must not" || res "nopanel: WITHOUT the panel the switched-off AmneziaWG gets nowhere (as it must)"; fi
      if [ "$(sw wg)" = on ]; then t=$(wait_wg 30) && res "nopanel: WITHOUT the panel the WireGuard client reaches SITE2 after ${t}s" || res "nopanel: WITHOUT the panel WireGuard: no SITE2 (30s)"
      else t=$(wait_wg 10) && res "nopanel: WITHOUT the panel the switched-off WireGuard client reaches SITE2 (${t}s) - it must not" || res "nopanel: WITHOUT the panel the switched-off WireGuard gets nowhere (as it must)"; fi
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
      python3 -c 'import json,sys; print(json.dumps({"backup": json.load(open(sys.argv[1])), "server": True, "server_wg": True}))' "$LOGS/backup.json" >"$LOGS/restore.json"
      res "restore: $(python3 "$HERE/post.py" "http://127.0.0.1:$(envget PANEL_PORT)$(envget PANEL_BASE_PATH)/api/" "$(envget PANEL_PASSWORD)" restore "$LOGS/restore.json" | head -c 300)" ;;
    restore-wgport)  # часть 1д: копия, потом другой порт WireGuard, потом копия назад — вход пересоздаётся с портом копии
      old=$(wgport); api GET backup >"$LOGS/backup.json"
      new=$(freeport "$old" "$(awgport)"); wg_set_port "$new"; sleep 25
      res "restore-wgport: the WireGuard port is $new now ($(wgst))"
      python3 -c 'import json,sys; print(json.dumps({"backup": json.load(open(sys.argv[1])), "server": True, "server_wg": True}))' "$LOGS/backup.json" >"$LOGS/restore.json"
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
    awgoff) res "awgoff: $(api PUT server '{"awg_on": false}' | head -c 300)"; swset awg off ;;
    awgoff-pending)  # выключение с новым портом и маскировкой — ждут включения (часть 1г); включение пересоздаёт остановленный
      p0=$(api GET server | jq_py 'd["port"]'); echo "$p0" >"$LOGS/awg-port0"
      np=$(freeport "$p0" "$(wgport)"); jc0=$(api GET server | jq_py 'd["params"].get("Jc")'); njc=$(( ${jc0:-4} % 9 + 3 ))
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
    acc-local) res "acc-local: $(api PUT server '{"socks": {"accept": {"internet": false, "local": true}}}' | head -c 200)"; saccset local ;;
    acc-inet) res "acc-inet: $(api PUT server '{"socks": {"accept": {"internet": true, "local": false}}}' | head -c 200)"; saccset inet ;;
    acc-both) res "acc-both: $(api PUT server '{"socks": {"accept": {"internet": true, "local": true}}}' | head -c 200)"; saccset both ;;
    son) sswset on; res "son: $(api PUT server '{"socks": {"on": true}}' | head -c 200)"; sportfile ;;
    soff) res "soff: $(api PUT server '{"socks": {"on": false}}' | head -c 200)"; sswset off ;;
    killsocks) kill9 awg-router-socks ;;
    stopsocks) docker stop -t 2 awg-router-socks >/dev/null; res "stopsocks: stopped by hand: $(cst awg-router-socks)" ;;
    quick-socks) for i in 1 2 3 4 5 6; do kill9 awg-router-socks; sleep "0.$(( (i * 37) % 9 + 1 ))"; sleep $((i % 3)); done ;;
    quick-sr)
      for i in 1 2 3 4 5 6 7 8; do
        case $((i % 2)) in 1) kill9 awg-router-socks ;; 0) hmode || kill9 awg-router-net ;; esac
        sleep "0.$(( (i * 37) % 9 + 1 ))"; sleep $((i % 2))
      done ;;
    sport)
      old=$(sport); new=$(sfreeport "$old" "$(awgport)" "$(wgport)")
      res "sport: SOCKS5 $old -> $new: $(api PUT server "{\"socks\": {\"port\": $new, \"confirm\": true}}" | head -c 200)"; sportfile
      sleep 25; res "sport: listening now: $(spoll_last)"
      res "sport: back to $old: $(api PUT server "{\"socks\": {\"port\": $old, \"confirm\": true}}" | head -c 200)"; sportfile ;;
    ssubnet)
      old=$(api GET server | jq_py '(d.get("socks") or {}).get("address")'); new="10.66.$((RANDOM % 200 + 20)).0/24"
      res "ssubnet: SOCKS5 $old -> $new: $(api PUT server "{\"socks\": {\"address\": \"$new\", \"confirm\": true}}" | head -c 200)"
      sleep 25; sstate ssubnet-mid
      res "ssubnet: back to $old: $(api PUT server "{\"socks\": {\"address\": \"$old\", \"confirm\": true}}" | head -c 200)" ;;
    srestore)  # копия с SOCKS5 (С32) → другой порт и одна галочка → копия назад: порт, подсеть и галочки копии
      api GET backup >"$LOGS/backup.json"; old=$(sport); a0=$(sacc)
      new=$(sfreeport "$old" "$(awgport)" "$(wgport)")
      api PUT server "{\"socks\": {\"port\": $new, \"confirm\": true}}" >/dev/null; sportfile; sleep 15
      python3 -c 'import json,sys; print(json.dumps({"backup": json.load(open(sys.argv[1])), "server_socks": True}))' "$LOGS/backup.json" >"$LOGS/restore.json"
      res "srestore: port $old -> $new, then the backup: $(python3 "$HERE/post.py" "http://127.0.0.1:$(envget PANEL_PORT)$(envget PANEL_BASE_PATH)/api/" "$(envget PANEL_PASSWORD)" restore "$LOGS/restore.json" | head -c 300)"
      sportfile; res "srestore: the port after the restore $(sport) (the backup's $old), accept by API $(api GET server | jq_py 'json.dumps((d.get("socks") or {}).get("accept"))') (the backup's $a0)" ;;
    fwgone) nft delete table inet awgr_sport 2>&1 | head -1; res "fwgone: the port's firewall table deleted by hand (accept $(sacc))"; byhand=fw ;;
    fwrules) socks_host_wipe; res "fwrules: the firewall table and the INPUT rules deleted by hand (accept $(sacc))"; byhand=fw ;;
    sguardgone) in_ns awg-router-socks nft delete table inet awgr_sguard; res "sguardgone: the input's guard deleted by hand"; byhand=guard ;;
    cablegone) ip link del awgs0 2>&1 | head -1; res "cablegone: awgs0 deleted by hand" ;;
    move-up)  # снова вперёд: AmneziaWG включён (откат включил), WireGuard — как был до отката
      [ "$(cat "$LOGS/sw-wg-before-down" 2>/dev/null || echo on)" = on ] && swset wg on
      bash "${BASH_SOURCE[0]}" "$MODE" update branch ;;
    move-down)  # откат на 1.26.0: AmneziaWG включается (С17), WireGuard убирается
      sw wg >"$LOGS/sw-wg-before-down"; swset awg on
      bash "${BASH_SOURCE[0]}" "$MODE" update release; swset wg off ;;
  esac
  sleep 4
  if [ "$(sw awg)" = on ]; then
    t=$(wait_site2 200) && res "$name: the AmneziaWG client reaches SITE2 again (${t}s after the action returned + 4)" || {
      res "$name: AmneziaWG: SITE2 NOT reached in 200s"
      docker ps -a --format '{{.Names}}: {{.Status}}'
      docker logs --since 6m awg-router 2>&1 | grep -v '"GET \|"POST \|"PUT ' | tail -n 30 | cut -c1-300; }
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
  socks_after "$name"
  sleep 12
  sitecnt "$LOGS/cnt-b.json"
  state "$name"
  [ -s "$LOGS/sport" ] && python3 "$HERE/swin.py" "$LOGS" "$t0" "$(date +%s.%N)" "$MODE-$name" "$( hmode && echo host || echo container)" "$byhand" \
    | tee -a "$LOGS/results.txt"
  BYHAND=$byhand POLL_LOG=poll.log python3 "$HERE/window.py" "$LOGS" "$t0" "$(date +%s.%N)" "$MODE-$name" "$kind" "$( hmode && echo host || echo container)" "$(awgport)" \
    | tee -a "$LOGS/results.txt"
  true ;;

group)  # $3 — группа сценариев (у каждой в конце оба протокола включены и клиенты обоих ходят — сброс для следующей)
  case "$3" in
    aoff) L="awgoff hand-awg killwg killrouter killall stoprouter panel quick-wg button settings port restore wgport dockerrestart reboot nopanel awgon panel" ;;
    apend) L="awgoff-pending killwg reboot awgon awgport-back restore-wgport panel" ;;
    woff) L="wgoff hand-wg killinput killrouter killall stoprouter panel quick-mixed button settings port restore dockerrestart reboot nopanel wgport-off reboot wgon wgport-back panel" ;;
    both) L="awgoff wgoff panel restore dockerrestart reboot nopanel awgon wgon panel" ;;
    moveoff) L="awgoff wgoff move-down move-up wgon killwg" ;;
    move) L="" ;;
    kd) L="awgoff hand-awg killwg killall panel dockerrestart reboot nopanel awgon awgoff-pending reboot awgon awgport-back wgoff hand-wg killinput reboot wgon restore-wgport quick-mixed" ;;
    lxc) L="awgoff hand-awg killwg panel dockerrestart awgon wgoff hand-wg killinput dockerrestart wgon restore-wgport" ;;
    host) L="awgoff hand-awg panel wgrestart wgport restore settings port dockerrestart reboot nopanel awgon awgoff-pending reboot awgon awgport-back wgoff hand-wg panel port restore reboot nopanel wgport-off reboot wgon wgport-back restore-wgport panel" ;;
    hboth) L="awgoff wgoff panel restore reboot nopanel awgon wgon panel" ;;
    hmove) L="awgoff wgoff move-down move-up wgon wgrestart" ;;
    engine) L="" ;;
    # вход SOCKS5 (часть 5 этапа 2.4): каждая группа кончается обеими галочками и включённым входом
    sloc) L="acc-local killsocks stopsocks quick-socks killrouter killall stoprouter panel button dockerrestart reboot nopanel sport ssubnet srestore fwgone fwrules sguardgone soff panel reboot son quick-sr acc-both" ;;
    sinet) L="acc-inet killsocks stopsocks killrouter killall panel dockerrestart reboot nopanel sport ssubnet srestore fwgone fwrules soff dockerrestart son quick-socks acc-both" ;;
    sboth) L="killsocks quick-sr killall stoprouter panel dockerrestart reboot nopanel sport ssubnet srestore sguardgone awgoff wgoff panel reboot nopanel awgon wgon soff reboot son restore" ;;
    hsloc) L="acc-local killsocks stopsocks quick-socks panel dockerrestart reboot nopanel cablegone sport ssubnet srestore fwgone fwrules sguardgone soff reboot son acc-both" ;;
    hsinet) L="acc-inet killsocks panel dockerrestart reboot nopanel cablegone sport ssubnet srestore fwgone soff son acc-both" ;;
    hsboth) L="killsocks quick-socks panel wgrestart dockerrestart reboot nopanel cablegone sport ssubnet srestore awgoff wgoff reboot nopanel awgon wgon soff reboot son restore" ;;
    skd) L="acc-local killsocks killall panel dockerrestart reboot nopanel sport srestore acc-inet killsocks quick-sr dockerrestart reboot nopanel ssubnet fwgone acc-both soff son" ;;
    hskd) L="acc-local killsocks panel dockerrestart reboot nopanel cablegone sport srestore acc-inet killsocks reboot ssubnet fwgone acc-both soff son" ;;
    ut) L="" ;;
    mfw) L="acc-local panel dockerrestart reboot acc-inet panel acc-both" ;;
    mv4) L="acc-local panel acc-both" ;;
    mfact) L="acc-local fwgone acc-both" ;;
    moff) L="soff son" ;;
    mloc) L="acc-inet panel acc-both" ;;
    mnone) L="acc-local panel reboot fwgone acc-inet panel acc-both soff son" ;;
    slxc) L="acc-local killsocks panel dockerrestart sport srestore acc-inet killsocks dockerrestart ssubnet acc-both" ;;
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
  case "$3" in sboth|hsboth|skd|hskd|slxc|sloc|sinet|ut|mnone)
    bash "${BASH_SOURCE[0]}" "$MODE" untick inet; bash "${BASH_SOURCE[0]}" "$MODE" untick local ;; esac
  bash "${BASH_SOURCE[0]}" "$MODE" dnsq ;;

renet)  # после перезагрузки контейнера LXD: сайт, клиенты, взгляд и отправитель заново
  mark "after the reboot of the machine: the site, the clients, the probes again (switches: awg=$(sw awg) wg=$(sw wg))"
  up=$(awk '{print int($1)}' /proc/uptime)
  for _ in $(seq 1 90); do docker ps >/dev/null 2>&1 && break; sleep 1; done
  docker ps -a --format '{{.Names}} {{.Status}}'
  netup; wg_netup; probes_up
  socks_net; [ -s "$LOGS/sport" ] && sprobes_up
  if [ "$(sw awg)" = on ]; then t=$(wait_site2 300) && res "reboot: the AmneziaWG client reaches SITE2 ${t}s after its start (machine up ${up}s before that)" \
    || res "reboot: AmneziaWG: SITE2 NOT reached in 300s"
  else sleep 30; t=$(wait_site2 20) && res "reboot: the switched-off AmneziaWG client STILL reaches SITE2 - it must not" || res "reboot: the switched-off AmneziaWG client gets nowhere (as it must)"; fi
  if [ "$(sw wg)" = on ]; then t=$(wait_wg 120) && res "reboot: the WireGuard client reaches SITE2 after ${t}s" || res "reboot: WireGuard: SITE2 NOT reached"
  else t=$(wait_wg 20) && res "reboot: the switched-off WireGuard client STILL reaches SITE2 - it must not" || res "reboot: the switched-off WireGuard client gets nowhere (as it must)"; fi
  if hmode; then res "reboot: services: awg0=$(systemctl is-active awg-quick@awg0) wg=$(systemctl is-active awg-router-wg) since: awg0 $(systemctl show -p ActiveEnterTimestampMonotonic --value awg-quick@awg0) wg $(systemctl show -p ActiveEnterTimestampMonotonic --value awg-router-wg) docker $(systemctl show -p ActiveEnterTimestampMonotonic --value docker)"; fi
  socks_after reboot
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
ss = {}
for who in ("loc", "nbr", "out4", "out6"):
    try:
        for ln in open(f"{logs}/sp-{who}.log"):
            p = ln.split()
            if len(p) >= 3:
                ss.setdefault(who, [0, 0, 0]); ss[who][0] += 1; ss[who][1] += p[2] == "OK"; ss[who][2] += p[1] == "OK"
    except OSError:
        pass
s1s = sum(d.get(k, 0) for k in ("s1ts", "s1us"))
print(f"RESULT leaks: SOCKS5 - SITE1 reached at the site {s1s}; probes (tries, SITE1 answers, SITE2 answers): {ss}")
bad = s1 or a1 or w1 or s1s or any(v[1] for v in ss.values())
print("RESULT leaks: " + ("PASS (nothing past the dead exit)" if not bad else "FAIL"))
PY
  ;;

summary)
  echo "poll lines: $(grep -c . "$LOGS/poll.log")"
  echo "sender: $(tail -n 1 "$LOGS/send.log" 2>/dev/null)"
  echo "AmneziaWG fast client: $(awk '{print $2}' "$LOGS/fast.log" | sort | uniq -c | tr '\n' ' ')"
  echo "WireGuard fast client: $(awk '{print $2}' "$LOGS/fast-wg.log" 2>/dev/null | sort | uniq -c | tr '\n' ' ')"
  echo "== scenario verdicts"; grep -E ': (PASS|FAIL)' "$LOGS/results.txt" || true
  echo "== NOT reached / must not"; grep -E 'NOT reached|STILL reaches|does NOT|must not' "$LOGS/results.txt" | grep -v 'as it must' || echo none
  echo "== SOCKS5"; grep -E 'socks-window|untick|Docker container|nopanel: SOCKS5|socksprep' "$LOGS/results.txt" | grep -vE 'socks-window: PASS' || true
  for u in loc nbr out4 out6; do echo "socks probe $u: $(awk '{print $2}' "$LOGS/sp-$u.log" 2>/dev/null | sort | uniq -c | tr '\n' ' ')"; done
  if grep -qE ': FAIL|leaks: FAIL|filter post: FAIL' "$LOGS/results.txt"; then echo "SOME FAIL"; exit 1; fi ;;

logs)
  docker logs --tail 200 awg-router >"$LOGS/panel.log" 2>&1
  tail -n 40 "$DIR/data/router.log" >"$LOGS/router-tail.log" 2>/dev/null
  scrub_logs "$LOGS"
  cat "$LOGS/marks.txt"; cat "$LOGS/switch.txt" 2>/dev/null; for f in "$LOGS"/update-*.log; do echo "== $f"; tail -n 20 "$f"; done
  echo "== router.log"; cat "$LOGS/router-tail.log" 2>/dev/null
  echo "== panel"; grep -v '"GET \|"POST \|"PUT ' "$LOGS/panel.log" | tail -n 100
  echo "== probe AmneziaWG (states)"; awk '{print $2, $3}' "$LOGS/probe.log" | uniq -c | head -80
  echo "== probe WireGuard (states)"; awk '{print $2, $3}' "$LOGS/probe-wg.log" 2>/dev/null | uniq -c | head -80
  echo "== socks poll (last 60 changes)"; grep -v '^#' "$LOGS/spoll.log" 2>/dev/null | tail -n 60
  echo "== socks poll pace"; grep '^#' "$LOGS/spoll.log" 2>/dev/null | awk '{print $3, $4}' | sort | uniq -c | sort -rn | head -5
  for u in loc nbr out4 out6; do echo "== socks probe $u (states)"; awk '{print $2, $3}' "$LOGS/sp-$u.log" 2>/dev/null | uniq -c | head -60; done ;;
esac

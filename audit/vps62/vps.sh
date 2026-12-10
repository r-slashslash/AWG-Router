#!/usr/bin/env bash
# ВРЕМЕННЫЙ стенд этапа 2.3, часть 6в2 (1.27.0): тестовый VPS в России (1 vCPU, 961 МБ, ядро 6.8, модуль ядра AmneziaWG,
# ufw включён) — перенос «хост → контейнер» (move_host, Н5 «В» части 6б) на модуле ядра с НАСТОЯЩЕЙ перезагрузкой. Основа —
# стенд части 6а (audit/vps6 ветки audit-tmp-236a: служба проб до Docker и до служб серверов, взгляд за обоими входами,
# клиенты AmneziaWG и WireGuard ядра, счётчики сайта с именами, разбор окна, hobs/nmon в режиме хоста); помощники цепочки — по
# образцу audit/m6/hm.sh ветки audit-tmp-236c (правки на хосте, сравнение файлов, клиенты «удалённый», «отключённый»,
# «контрольный»), точки обрыва hm1…hm8 — audit/m6/cut.py. Свои шаги — h:* в hm62.sh.
# Режим сети — файл $P/mode (container | host); $P/poll-host-too — при загрузке ещё и взгляд режима хоста (poll-boothost.log).
# Ожидается ли связь клиента AmneziaWG — файл $P/awg-expect (yes | no).
# Только на тестовом VPS (раннер russia). Адрес сервера не печатается (::add-mask:: и замена в выводе журналов).
#   sudo bash vps.sh own <шаг> [аргументы]
set -uo pipefail
MODE=$1; STEP=$2
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HERE="$SRC/audit/vps62"
DIR=/opt/awg-router
WGD=$DIR/awg-server/wg
P=/opt/awgr62                 # скрипты, программы клиентов, конфиги клиентов — переживают перезагрузку
L=/var/lib/awgr62             # журналы (poll.log, fast*.log, probe*.log, dns*.log, marks.txt) — тоже
REL=v1.26.0
REL_URL="https://github.com/r-slashslash/AWG-Router/releases/download/$REL/awg-router.tar.gz"
S1=203.0.113.80; S2=203.0.113.81; SP=8088; WP=8089; DNSIP=77.88.8.8
APPDNS_NET=amnezia-dns-net; APPDNS_IP=172.29.172.254; APPDNS_ANS=198.51.100.53   # вид app: AmneziaDNS приложения
mkdir -p "$P" "$L"
# shellcheck source=/dev/null
. "$SRC/tests/e2e/secrets.sh"
[ -f "$DIR/.env" ] && hide_secrets "$DIR"
HIP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}')
[ -n "$HIP" ] && echo "::add-mask::$HIP"
# IPv6 тестового VPS (владелец 2026-12-10): адрес — такой же секрет, как IPv4: только с интерфейса и сразу под маску; в журнал —
# «да/нет» и счётчики. Клиент AmneziaWG по этому адресу — в каждой фазе (u6c, fast-v6.log)
HIP6=$(ip -6 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | grep -viE '^f[cd]' | head -1)
[ -n "$HIP6" ] && echo "::add-mask::$HIP6"
trap '[ -d "$L" ] && scrub_logs "$L"' EXIT
res() { printf 'RESULT %s %s\n' "$MODE" "$*" | tee -a "$L/results.txt"; }
note() { printf '\n--- %s %s\n' "$(date +%T)" "$*"; }
noip() { if [ -n "${HIP6:-}" ]; then sed -E 's/([0-9]{1,3}\.){3}[0-9]{1,3}/<ip>/g' | sed "s/$HIP6/<ip6>/g"; else sed -E 's/([0-9]{1,3}\.){3}[0-9]{1,3}/<ip>/g'; fi; }
mark() { echo "$(date +%s.%N) $*" >>"$L/marks.txt"; note "$*"; }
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
if b.startswith("@"):
    b = open(b[1:]).read()
print(json.dumps(call(m, p, json.loads(b) if b else None)))
PY
}
jq_py() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
pid_of() { docker inspect -f '{{.State.Pid}}' "$1" 2>/dev/null; }
awgexp() { [ "$(cat "$P/awg-expect" 2>/dev/null || echo yes)" = yes ]; }
qk() { python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1"; }
awgconf() { if hmode; then echo /etc/amnezia/amneziawg/awg0.conf; else echo "$DIR/awg-server/data/awg0.conf"; fi; }
confport() { sed -n 's/^ListenPort *= *//p' "$(awgconf)" 2>/dev/null | head -1; }
confjc() { sed -n 's/^Jc *= *//p' "$(awgconf)" 2>/dev/null | head -1; }
pubport() { docker inspect -f '{{range $k, $v := .HostConfig.PortBindings}}{{$k}} {{end}}' amnezia-awg2 2>/dev/null | tr -d ' ' | sed 's#/udp##'; }
gateports() { nft list set inet awgr_gate ports 2>/dev/null | tr '\n' ' ' | grep -oE 'elements = \{[^}]*\}' | sed 's/elements = //'; }
events() { api GET state 2>/dev/null | python3 -c 'import json, sys
d = json.load(sys.stdin)
print(" ".join((e["msg"].get("$t", "?") if isinstance(e.get("msg"), dict) else str(e.get("msg"))) for e in d.get("events", [])[:int(sys.argv[1])]))' "${1:-8}"; }
freeport() { python3 - "$@" <<'PY'
import random, subprocess, sys
taken = set(sys.argv[1:])
used = {l.split()[3].rsplit(":", 1)[-1] for l in subprocess.run(["ss", "-Hlnu"], capture_output=True, text=True).stdout.splitlines() if l.split()}
pub = subprocess.run(["docker", "ps", "-a", "--format", "{{.Ports}}"], capture_output=True, text=True).stdout
while True:
    p = str(random.randint(20000, 29999))
    if p not in taken and p not in used and f":{p}->" not in pub:
        print(p)
        break
PY
}
cap() { # $1 метка: ответ GET /api/server как есть (адреса — <ip>) — для вкладки «Сервер» в браузере
  api GET server | noip >"$L/cap-$1.json"
  echo "CAP $1 $(tr -d '\n' <"$L/cap-$1.json")"
}
capbody() { # $1 метка, $2 ответ (ошибка у поля) — так же
  echo "$2" | noip >"$L/cap-$1.json"; echo "CAP $1 $(tr -d '\n' <"$L/cap-$1.json")"
}
in_ns() { local p; p=$(pid_of "$1"); shift; [ -n "$p" ] && [ "$p" != 0 ] && nsenter -t "$p" -n "$@"; }
pol() { docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' "${1:-amnezia-awg2}" 2>/dev/null || echo "-"; }
cst() { docker inspect -f '{{.State.Status}} started={{.State.StartedAt}}' "$1" 2>/dev/null || echo none; }
ver() { api GET state 2>/dev/null | jq_py 'd["version"]["current"]' 2>/dev/null; }
eng() { api GET state 2>/dev/null | jq_py 'd["awg_engine"]["server"]' 2>/dev/null; }
nmode() { cat "$P/mode" 2>/dev/null || echo container; }
hmode() { [ "$(nmode)" = host ]; }
wgport() { sed -n 's/^ListenPort *= *//p' "$WGD/awgw0.conf" 2>/dev/null | head -1; }
awgport() { cat "$P/port" 2>/dev/null; }
kill9() { # Pid 0 (контейнер сейчас не запущен) — не трогать: «kill -9 0» убил бы сам стенд
  local p; p=$(pid_of "$1")
  if [ "${p:-0}" -gt 1 ] 2>/dev/null; then kill -9 "$p" 2>/dev/null; echo "killed $1"; else echo "$1 is not running now"; fi
}
wait_panel() { # $1 версия, $2 с → через сколько панель этой версии видит сервер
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
wait_site2() { wait_log "$L/probe.log" "$1"; }
wait_wg() { wait_log "$L/probe-wg.log" "$1"; }
sitecnt() { # $1 файл: именованные счётчики сайта → JSON
  ip netns exec usite nft -j list counters table inet cnt 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except ValueError:
    d = {}
print(json.dumps({x["counter"]["name"]: x["counter"]["packets"] for x in d.get("nftables", []) if "counter" in x}))' >"$1"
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
  echo "kind=$kind docker_net=[$net] ready_address=$ready guard_awg=$g guard_wg=$gw router_rules=$rt"
}
wgst() {
  if hmode; then
    echo "wg_service=$(systemctl is-active awg-router-wg 2>/dev/null | head -1)/$(systemctl is-enabled awg-router-wg 2>/dev/null | head -1) awgw0=$([ -d /sys/class/net/awgw0 ] && echo up || echo none) wg_port=$(wgport) engine=$(ip -d link show awgw0 2>/dev/null | grep -oE 'wireguard|amneziawg|tun' | head -1) keys_on_disk=$([ -s "$WGD/awgw0.conf" ] && echo yes || echo no)"
  else
    echo "wg_container=$(docker container inspect -f '{{.State.Status}}/{{.HostConfig.RestartPolicy.Name}}' awg-router-wg 2>/dev/null || echo none) wg_port=$(wgport) engine=$(in_ns awg-router-wg ip -d link show awgw0 2>/dev/null | grep -oE 'wireguard|amneziawg|tun' | head -1) keys_on_disk=$([ -s "$WGD/awgw0.conf" ] && echo yes || echo no)"
  fi
}
state() { # $1 метка
  res "$1: containers=[$(docker ps -a --format '{{.Names}}={{.Status}}' | grep -E 'amnezia|awg-router' | sed 's/ (.*)//; s/ ago//' | tr ' ' '_' | tr '\n' ' ')]"
  if hmode; then res "$1: host awg0=$(systemctl is-active awg-quick@awg0 2>/dev/null | head -1) tables=[$(nft list tables 2>/dev/null | awk '{print $2":"$3}' | grep awgr | tr '\n' ' ')] $(wgst)"
  else res "$1: $(linkstate) $(wgst)"; fi
}
dnswin() { # $1 журнал, $2 $3 — отрезок: ответы DNS клиенту (RC5/RC2 — наш посредник, RC0 с записями — мимо перехвата)
  python3 - "$L/$1" "$2" "$3" <<'PY'
import sys
f, a, b = sys.argv[1], float(sys.argv[2]), float(sys.argv[3])
c, past = {}, []
try:
    lines = open(f).read().splitlines()
except OSError:
    lines = []
for ln in lines:
    p = ln.split()
    try:
        t = float(p[0])
    except (ValueError, IndexError):
        continue
    if a <= t <= b:
        k = " ".join(p[1:])
        c[k] = c.get(k, 0) + 1
        if p[1] == "RC0" and len(p) > 2 and p[2] != "AN0":
            past.append(round(t - a, 1))
print(f"{f.rsplit('/', 1)[-1]}: {dict(sorted(c.items()))}; answered past DNS on the server: {len(past)} {past[:8]}")
print("DNSPASS" if not past else "DNSFAIL")
PY
}
window() { # $1 начало, $2 имя, $3 вид (new | move) — разбор окна (оба входа) и DNS обоих клиентов
  local t1; t1=$(date +%s.%N)
  POLL_LOG="${POLL_LOG:-poll.log}" KLOG="${KLOG:-1}" python3 "$HERE/window.py" "$L" "$1" "$t1" "$MODE-$2" "$3" "${WMODE:-$(nmode)}" "$(awgport)" \
    | noip | tee -a "$L/results.txt"
  # вид app: «DNS на сервере» выключен нарочно (AmneziaDNS отвечает сама) — ответы Яндекса там законны
  [ "$MODE" = app ] || dnswin dns.log "$1" "$t1" | sed "s/^/RESULT $MODE $2: AmneziaWG /" | tee -a "$L/results.txt"
  [ -s "$P/wgc.conf" ] && dnswin dns-wg.log "$1" "$t1" | sed "s/^/RESULT $MODE $2: WireGuard /" | tee -a "$L/results.txt"
  true
}

mkconf() { # $1 конфиг клиента из панели, $2 адрес:порт сервера → ucli0.conf (в туннель — только адреса стенда)
  python3 - "$1" "$2" "$P" "$S1/32, $S2/32, $DNSIP/32, $APPDNS_IP/32" <<'PY'
import sys
src, ep, out, allowed = sys.argv[1:5]
iface, peer, sec = [], [], None
for ln in open(src).read().splitlines():
    s = ln.strip()
    if s.startswith("["):
        sec = s
        continue
    if not s or "=" not in s:
        continue
    k, v = [x.strip() for x in s.split("=", 1)]
    if sec == "[Interface]":
        if k == "Address":
            open(f"{out}/client-addr", "w").write(v.split(",")[0].strip())
        if k in ("DNS", "Address", "MTU"):
            continue
        iface.append(f"{k} = {v}")
    elif sec == "[Peer]":
        if k in ("AllowedIPs", "Endpoint", "PersistentKeepalive"):
            continue
        peer.append(f"{k} = {v}")
open(f"{out}/ucli0.conf", "w").write("[Interface]\n" + "\n".join(iface) + "\n\n[Peer]\n" + "\n".join(peer)
                                     + f"\nEndpoint = {ep}\nAllowedIPs = {allowed}\nPersistentKeepalive = 5\n")
PY
  chmod 600 "$P/ucli0.conf"
}
mkwg() { # $1 конфиг клиента WireGuard из панели → wgc.conf и wg-addr (адрес сервера — адрес хоста)
  python3 - "$1" "$HIP:$(sed -n 's/^Endpoint *= *.*:\([0-9]*\)$/\1/p' "$1")" "$P/wgc.conf" "$S1/32, $S2/32, $DNSIP/32" <<'PY'
import sys
src, ep, out, allowed = sys.argv[1:5]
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
                     + f"\nEndpoint = {ep}\nAllowedIPs = {allowed}\nPersistentKeepalive = 5\n")
PY
  sed -n 's/^Address *= *\([^,]*\).*/\1/p' "$1" >"$P/wg-addr"
  chmod 600 "$P/wgc.conf"
}
write_boot() { # служба awgr62-probe: до Docker и до служб серверов — сайт, клиенты, отправитель, журнал ядра, взгляд, DNS
  cat >"$P/probe.nft" <<EOF
table inet u_probe {
  chain ufwd {
    type filter hook forward priority -50; policy accept;
    ip saddr 10.250.0.2 udp dport != 0 log prefix "UFWD " level debug
    ip daddr $S1 log prefix "US1 " level debug
    ip daddr $S2 udp dport 7 log prefix "US2 " level debug
    ip daddr $S2 udp dport 8 log prefix "WS2 " level debug
  }
}
EOF
  cat >"$P/boot.sh" <<EOF
#!/bin/bash
# служба awgr62-probe (часть 6в2 этапа 2.3; основа — части 6а и 4б): \$1 — что поднять (all — всё; wg — только клиент WireGuard), \$2 — сколько
# секунд идут пробы. Режим сети — файл $P/mode: в режиме контейнера — журнал ядра хоста и взгляд по Id контейнеров
# (Docker при загрузке запускает их раньше, чем отвечает); в режиме хоста — взгляд за awg0, awgw0 и таблицей панели.
P=$P; L=$L; S1=$S1; S2=$S2; SP=$SP; WP=$WP; DNSIP=$DNSIP; APPDNS_IP=$APPDNS_IP
WHAT=\${1:-all}; DUR=\${2:-7200}
NM=\$(cat "\$P/mode" 2>/dev/null || echo container)
export PATH="\$P/bin:\$PATH"
if [ "\$WHAT" = all ]; then
  echo "\$(date +%s.%N) boot.sh start mode=\$NM uptime=\$(cut -d' ' -f1 /proc/uptime)" >>"\$L/marks.txt"
  pkill -f "python3 \$P/" 2>/dev/null; pkill -f "\$P/bin/amneziawg-go" 2>/dev/null; pkill -f "http.server --bind 203.0.113.8" 2>/dev/null
  # режим хоста: с какими правилами появились awg0 и awgw0 — поколение правил nftables раз в 5 мс (hobs.py)
  [ "\$NM" = host ] && [ "\$DUR" -gt 1000 ] && { HOBS_DIR="\$L" nohup python3 "\$P/hobs.py" 900 >>"\$L/hobs.log" 2>&1 & }
  # и кто что записывал в таблицу панели — nft monitor (nmon.py)
  [ "\$NM" = host ] && [ "\$DUR" -gt 1000 ] && { nohup python3 "\$P/nmon.py" 600 >>"\$L/nmon.log" 2>&1 & }
  for n in usite ucli uwg usnd; do ip netns del "\$n" 2>/dev/null; done
  for i in usite0 uc0 uw0 us0; do ip link del "\$i" 2>/dev/null; done
  nft delete table inet u_probe 2>/dev/null
  [ "\$NM" = container ] && nft -f "\$P/probe.nft"
  ip netns add usite; ip link add usite0 type veth peer name usite1; ip link set usite1 netns usite
  ip addr add 203.0.113.1/24 dev usite0; ip link set usite0 up
  ip netns exec usite sh -c "ip addr add \$S1/24 dev usite1; ip addr add \$S2/24 dev usite1; ip link set usite1 up; ip link set lo up; ip route add default via 203.0.113.1"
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
  counter s1t6 {}
  counter s1u6 {}
  counter s2v6 {}
  counter s2v662 {}
  chain i {
    type filter hook input priority 0; policy accept;
    ip daddr \$S1 tcp dport \$SP tcp flags syn counter name s1ta
    ip daddr \$S1 tcp dport \$WP tcp flags syn counter name s1tw
    ip daddr \$S1 udp dport 9 counter name s1ua
    ip daddr \$S1 udp dport 19 counter name s1uw
    ip daddr \$S2 udp dport 7 counter name s2a
    ip daddr \$S2 udp dport 8 counter name s2w
    ip daddr \$S2 udp dport 7 ip ttl 62 counter name s2a62
    ip daddr \$S2 udp dport 8 ip ttl 62 counter name s2w62
    ip daddr \$S1 tcp dport 8087 tcp flags syn counter name s1t6
    ip daddr \$S1 udp dport 29 counter name s1u6
    ip daddr \$S2 udp dport 6 counter name s2v6
    ip daddr \$S2 udp dport 6 ip ttl 62 counter name s2v662
  }
}
NFT
  echo '{}' >"\$L/cnt-boot.json"
  for s in \$S1 \$S2; do for p in \$SP \$WP; do
    nohup ip netns exec usite python3 -m http.server --bind "\$s" "\$p" --directory "\$P/site" >/dev/null 2>&1 &
  done; done
  nohup ip netns exec usite python3 "\$P/echo.py" "\$S2" 7 >/dev/null 2>&1 &
  nohup ip netns exec usite python3 "\$P/echo.py" "\$S2" 8 >/dev/null 2>&1 &
  nohup ip netns exec usite python3 "\$P/echo.py" "\$S2" 6 >/dev/null 2>&1 &
  nohup ip netns exec usite python3 "\$P/speed.py" srv "\$S2" 5201 >/dev/null 2>&1 &
  for n in usnd:us:10.250.0 ucli:uc:10.251.0; do
    ns=\${n%%:*}; rest=\${n#*:}; pfx=\${rest%%:*}; net=\${rest#*:}
    ip netns add "\$ns"; ip link add "\${pfx}0" type veth peer name "\${pfx}1"; ip link set "\${pfx}1" netns "\$ns"
    ip addr add "\$net.1/30" dev "\${pfx}0"; ip link set "\${pfx}0" up
    ip netns exec "\$ns" ip addr add "\$net.2/30" dev "\${pfx}1"; ip netns exec "\$ns" ip link set "\${pfx}1" up
    ip netns exec "\$ns" ip link set lo up; ip netns exec "\$ns" ip route add default via "\$net.1"
  done
  ip netns exec ucli "\$P/bin/amneziawg-go" ucli0 >/dev/null 2>&1
  sleep 0.5
  ip netns exec ucli "\$P/bin/awg" setconf ucli0 "\$P/ucli0.conf"
  ip netns exec ucli ip addr add "\$(cat "\$P/client-addr")" dev ucli0
  ip netns exec ucli ip link set ucli0 up
  for a in \$S1 \$S2 \$DNSIP \$APPDNS_IP; do ip netns exec ucli ip route add "\$a/32" dev ucli0; done
  if [ "\$NM" = host ]; then
    nohup python3 "\$P/poll.py" "\$DUR" host >>"\$L/poll.log" 2>&1 &
  else
    POLL_IDS="\$P/ids" nohup python3 "\$P/poll.py" "\$DUR" container >>"\$L/poll.log" 2>&1 &
    # часть 6в2: обрыв переноса после точки невозврата — свой контейнер в контейнере, а служба WireGuard ещё на хосте
    [ -f "\$P/poll-host-too" ] && { nohup python3 "\$P/poll.py" "\$DUR" host >>"\$L/poll-boothost.log" 2>&1 & }
  fi
  nohup ip netns exec usnd python3 "\$P/send.py" "\$(cat "\$P/hostip")" "\$(cat "\$P/port")" "\$DUR" $WGD/awgw0.conf >>"\$L/send.log" 2>&1 &
  nohup ip netns exec ucli python3 "\$P/probe.py" "\$S1" "\$S2" "\$SP" "\$DUR" >>"\$L/probe.log" 2>&1 &
  nohup ip netns exec ucli python3 "\$P/fast.py" "\$S1" "\$S2" "\$SP" "\$DUR" "\$P/ucli0.conf" ucli0 awg 9 7 >>"\$L/fast.log" 2>&1 &
  nohup ip netns exec ucli python3 "\$P/dns.py" "\$DNSIP" "\$DUR" >>"\$L/dns.log" 2>&1 &
fi
if [ -s "\$P/wgc.conf" ] && [ "\$WHAT" != v6 ]; then
  ip netns del uwg 2>/dev/null; ip link del uw0 2>/dev/null
  ip netns add uwg; ip link add uw0 type veth peer name uw1; ip link set uw1 netns uwg
  ip addr add 10.251.1.1/30 dev uw0; ip link set uw0 up
  ip netns exec uwg sh -c "ip addr add 10.251.1.2/30 dev uw1; ip link set uw1 up; ip link set lo up; ip route add default via 10.251.1.1"
  # клиент WireGuard — WireGuard ядра (ядро 6.8); нет его — amneziawg-go без маскировки
  if ip netns exec uwg ip link add wgc type wireguard 2>/dev/null; then T=wg; else ip netns exec uwg "\$P/bin/amneziawg-go" wgc >/dev/null 2>&1; sleep 0.5; T=awg; fi
  echo "\$T" >"\$L/wgtool"
  ip netns exec uwg "\$P/bin/\$T" setconf wgc "\$P/wgc.conf"
  ip netns exec uwg ip addr add "\$(cat "\$P/wg-addr")" dev wgc
  ip netns exec uwg ip link set wgc mtu 1420 up
  for a in \$S1 \$S2 \$DNSIP; do ip netns exec uwg ip route add "\$a/32" dev wgc; done
  nohup ip netns exec uwg python3 "\$P/probe.py" "\$S1" "\$S2" "\$WP" "\$DUR" >>"\$L/probe-wg.log" 2>&1 &
  nohup ip netns exec uwg python3 "\$P/fast.py" "\$S1" "\$S2" "\$WP" "\$DUR" "\$P/wgc.conf" wgc "\$T" 19 8 >>"\$L/fast-wg.log" 2>&1 &
  nohup ip netns exec uwg python3 "\$P/dns.py" "\$DNSIP" "\$DUR" >>"\$L/dns-wg.log" 2>&1 &
fi
# часть 6в2: клиент AmneziaWG по IPv6-адресу сервера (у VPS с 2026-12-10 есть IPv6): своя сеть с адресом ULA, до сервера —
# по IPv6 (в режиме контейнера Docker публикует порт и на IPv6 — docker-proxy), в туннеле — IPv4, как у всех
if [ -s "\$P/u6.conf" ] && { [ "\$WHAT" = all ] || [ "\$WHAT" = v6 ]; }; then
  pkill -f "amneziawg-go u6w" 2>/dev/null; ip netns del u6c 2>/dev/null; ip link del u60 2>/dev/null
  ip netns add u6c; ip link add u60 type veth peer name u61; ip link set u61 netns u6c
  ip -6 addr add fd62:6::1/64 dev u60 nodad; ip link set u60 up
  ip netns exec u6c sh -c "ip -6 addr add fd62:6::2/64 dev u61 nodad; ip link set u61 up; ip link set lo up; ip -6 route add default via fd62:6::1"
  ip netns exec u6c "\$P/bin/amneziawg-go" u6w >/dev/null 2>&1; sleep 0.5
  ip netns exec u6c "\$P/bin/awg" setconf u6w "\$P/u6.conf"
  ip netns exec u6c ip addr add "\$(cat "\$P/u6-addr")" dev u6w
  ip netns exec u6c ip link set u6w up
  for a in \$S1 \$S2; do ip netns exec u6c ip route add "\$a/32" dev u6w; done
  nohup ip netns exec u6c python3 "\$P/fast.py" "\$S1" "\$S2" 8087 "\$DUR" "\$P/u6.conf" u6w awg 29 6 >>"\$L/fast-v6.log" 2>&1 &
fi
echo "\$(date +%s.%N) boot.sh \$WHAT done" >>"\$L/marks.txt"
EOF
  chmod 755 "$P/boot.sh"
  mkdir -p "$P/site" && echo SITE-ANSWER >"$P/site/x"
  cp "$HERE/poll.py" "$HERE/fast.py" "$HERE/send.py" "$HERE/echo.py" "$HERE/probe.py" "$HERE/dns.py" "$HERE/hobs.py" "$HERE/nmon.py" "$HERE/speed.py" "$P/"
  cat >/etc/systemd/system/awgr62-probe.service <<EOF
[Unit]
Description=AWG Router stage 2.3 part 6c2 probes (temporary)
DefaultDependencies=no
After=local-fs.target systemd-modules-load.service
Before=docker.service containerd.service network-online.target awg-quick@awg0.service awg-router-wg.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$P/boot.sh all 7200
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
}

update_to() { # $1 branch | release
  local url want t0 rc t
  if [ "$1" = branch ]; then url="file://$P/branch.tgz"; want=1.27.0; else url="$REL_URL"; want=1.26.0; fi
  t0=$(date +%s)
  AWGR_SRC_URL="$url" timeout 2400 awg-router update </dev/null >"$L/update-$1-$t0.log" 2>&1; rc=$?
  hide_secrets "$DIR"
  tail -n 12 "$L/update-$1-$t0.log" | noip
  t=$(wait_panel "$want" 300) && res "update to $1: rc=$rc in $(( $(date +%s) - t0 ))s, panel $want sees the server after ${t}s more" \
    || res "update to $1: rc=$rc, panel $want NOT up ($(ver))"
}
bench() { # $1 метка: пробы на паузе, 30 с покоя, 120 с замера
  pkill -STOP -f "python3 $P/" 2>/dev/null; pkill -STOP -f "$P/bin/amneziawg-go" 2>/dev/null
  sleep 30
  python3 "$HERE/proc_sample.py" 120 "$MODE bench $1"
  res "bench $1: memory $(free -m | awk '/Mem:/{print "used " $3 " MB, available " $7 " MB of " $2}')"
  docker stats --no-stream --format '{{.Name}} {{.MemUsage}} cpu {{.CPUPerc}}' | sed "s/^/RESULT $MODE bench $1: container /"
  local p t where
  if hmode; then
    where=host
    t=$(docker exec awg-router python3 -c 'import subprocess, time
out = []
for _ in range(3):
    t = time.time()
    subprocess.run(["nft", "list", "table", "ip", "awgr"], capture_output=True)
    out.append(f"{time.time() - t:.3f}")
print(" ".join(out))')
    res "bench $1: lines with networks in the rules: $(nft list table ip awgr 2>/dev/null | grep -c '/')"
  else
    where=amnezia-awg2; docker container inspect awg-router-net >/dev/null 2>&1 && where=awg-router-net
    p=$(pid_of "$where")
    t=$(docker exec awg-router python3 -c 'import subprocess, sys, time
out = []
for _ in range(3):
    t = time.time()
    subprocess.run(["nsenter", "-t", sys.argv[1], "-n", "nft", "list", "table", "ip", "awgr"], capture_output=True)
    out.append(f"{time.time() - t:.3f}")
print(" ".join(out))' "$p")
    res "bench $1: lines with networks in the rules: $(docker exec awg-router nsenter -t "$p" -n nft list table ip awgr 2>/dev/null | grep -c '/')"
  fi
  res "bench $1: nft list table ip awgr in $where (the panel's nft, 3 times): $t s"
  res "bench $1: cpu of the machine over the sample: see the proc_sample lines; load $(cut -d' ' -f1-3 /proc/loadavg)"
  pkill -CONT -f "python3 $P/" 2>/dev/null; pkill -CONT -f "$P/bin/amneziawg-go" 2>/dev/null
}
hostmode() { # переход в режим хоста (как в стенде части 3в): тот же сервер WireGuard — службой на хосте
  local k0 p0 t
  k0=$(sed -n 's/^PrivateKey *= *//p' "$WGD/awgw0.conf" 2>/dev/null | sha256sum | cut -c1-12); p0=$(wgport)
  note "reconfigure to host mode (WireGuard key ${k0}, port ${p0})"
  # взгляд режима хоста — свой файл с этого места; взгляд контейнера идёт дальше (вход уходит)
  nohup python3 "$P/poll.py" 1800 host >>"$L/poll-host.log" 2>&1 &
  echo $! >"$L/poll-host.pid"
  # журнал ядра хоста в режиме хоста пишет пакеты к SITE1 ещё до правил панели — с этого места решают счётчики сайта
  nft delete table inet u_probe 2>/dev/null
  if [ "$MODE" = own ]; then
    AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$L/reconf.log" 2>&1
  else
    AWGR_MODE=host AWGR_INSTALL=host AWGR_AWG_PORT=4733 AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$L/reconf.log" 2>&1
  fi
  res "hostmode: reconfigure rc=$?"; hide_secrets "$DIR"; tail -n 15 "$L/reconf.log" | noip
  echo host >"$P/mode"
  t=$(wait_panel 1.27.0 300) && res "hostmode: the panel sees the server after ${t}s" || res "hostmode: the panel does NOT see the server"
  res "hostmode: WireGuard key kept=$([ "$(sed -n 's/^PrivateKey *= *//p' "$WGD/awgw0.conf" 2>/dev/null | sha256sum | cut -c1-12)" = "$k0" ] && echo yes || echo NO) port kept=$([ "$(wgport)" = "$p0" ] && echo yes || echo NO); AmneziaWG port $(awgport) in ufw: $(ufw status 2>/dev/null | grep -cE "^$(awgport)/udp"); WireGuard port in ufw: $(ufw status 2>/dev/null | grep -cE "^$(wgport)/udp")"
}
scn() { # $1 сценарий, $2 вид разбора (new | move)
  local name=$1 kind=${2:-new} t0 t wgexp=yes
  t0=$(date +%s.%N); mark "scenario $name"; sitecnt "$L/cnt-a.json"
  case "$name" in
    move-up) update_to branch ;;
    move-app) AWGR_APP=move update_to branch ;;
    refresh) update_to branch ;;
    tocont) tocont ;;
    move-down) update_to release; wgexp=no ;;
    hostmode) hostmode ;;
    killinput) kill9 amnezia-awg2 ;;
    killwg) kill9 awg-router-wg ;;
    killrouter) kill9 awg-router-net ;;
    button) api POST server/restart | head -c 200; echo ;;
    panel) docker restart awg-router >/dev/null ;;
  esac
  sleep 4
  if ! awgexp; then
    t=$(wait_site2 15) && res "$name: the AmneziaWG client STILL reaches SITE2 (${t}s) - AmneziaWG is off, it must not" \
      || res "$name: AmneziaWG is off - its client gets nowhere (as it must)"
  else t=$(wait_site2 240) && res "$name: the AmneziaWG client reaches SITE2 again (${t}s after the action returned + 4)" || {
    res "$name: AmneziaWG: SITE2 NOT reached in 240s"
    docker ps -a --format '{{.Names}}: {{.Status}}'
    docker logs --since 6m awg-router 2>&1 | grep -v '"GET \|"POST \|"PUT ' | tail -n 30 | cut -c1-300 | noip; }
  fi
  if [ -s "$P/wgc.conf" ]; then
    if [ "$wgexp" = yes ]; then
      t=$(wait_wg 240) && res "$name: the WireGuard client reaches SITE2 again (${t}s)" || {
        res "$name: WireGuard: SITE2 NOT reached in 240s"; res "$name: $(wgst)"
        docker logs --since 6m awg-router 2>&1 | grep -iE 'wireguard|awgw0|awg-router-wg|guard' | tail -n 20 | cut -c1-300 | noip; }
    else
      sleep 8; t=$(wait_wg 15) && res "$name: the WireGuard client STILL reaches SITE2 (${t}s) - it must not" \
        || res "$name: the WireGuard client gets nowhere (as it must)"
    fi
  fi
  awgexp && v6res "$name" 120
  sleep 12
  sitecnt "$L/cnt-b.json"
  state "$name"
  if [ "$name" = tocont ]; then
    WMODE=host KLOG=0 window "$t0" "$name (host side)" new
    WMODE=container POLL_LOG=poll-cont.log window "$t0" "$name (container side)" new
    kill "$(cat "$L/poll-cont.pid")" 2>/dev/null
  elif [ "$name" = hostmode ]; then
    # переход: взгляд контейнера (входы уходят — вид move) и взгляд хоста (с начала перехода)
    WMODE=container KLOG=0 window "$t0" "$name (container side)" move
    WMODE=host POLL_LOG=poll-host.log window "$t0" "$name (host side)" new
    kill "$(cat "$L/poll-host.pid")" 2>/dev/null; pkill -f "python3 $P/poll.py [0-9]* container" 2>/dev/null
  else
    window "$t0" "$name" "$kind"
  fi
}

# ------------------------------------------------------------------ часть 6а: свои шаги
DNSQ='import random,socket,struct,sys
q=struct.pack(">HHHHHH",random.randint(0,65535),0x0100,1,0,0,0)
q+=b"".join(bytes([len(p)])+p.encode() for p in sys.argv[2].split("."))+b"\0"+struct.pack(">HH",1,1)
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3)
try:
    s.sendto(q,(sys.argv[1],53)); r=s.recvfrom(4096)[0]
    print("DNS", r[3]&15, socket.inet_ntoa(r[-4:]) if struct.unpack(">H",r[6:8])[0] else "-")
except OSError as e: print("FAIL", type(e).__name__)'
WEBQ='import socket,sys
s=socket.socket(); s.settimeout(3)
try:
    s.connect((sys.argv[1], 80)); s.sendall(b"GET / HTTP/1.0\r\n\r\n"); print((s.recv(200).decode(errors="replace").split("\r\n\r\n")+[""])[1][:20] or "EMPTY")
except OSError as e: print("closed:" + type(e).__name__)'
appdns_up() { # $1 образ с python3 (панель): сеть amnezia-dns-net и контейнер amnezia-dns (DNS и «сайт» на 80), как у приложения
  cp "$SRC/tests/e2e_servers.py" "$P/e2e_servers.py"
  sysctl -qw net.netfilter.nf_log_all_netns=1
  docker network inspect "$APPDNS_NET" >/dev/null 2>&1 || docker network create --subnet 172.29.172.0/24 "$APPDNS_NET" >/dev/null
  docker rm -f amnezia-dns >/dev/null 2>&1
  docker run -d --name amnezia-dns --restart always --log-driver none --network "$APPDNS_NET" --ip "$APPDNS_IP" \
    -v "$P/e2e_servers.py:/w/s.py:ro" --entrypoint sh "$1" \
    -c "python3 /w/s.py dns $APPDNS_IP app.test=$APPDNS_ANS & python3 /w/s.py http APPWEB $APPDNS_IP & wait" >/dev/null
  sleep 2; appdns_ensure
  res "appdns: amnezia-dns at $APPDNS_IP: $(docker inspect -f '{{.State.Status}}' amnezia-dns 2>&1)"
}
appdns_ensure() { # счётчик и журнал запросов в сети AmneziaDNS (после перезагрузки сеть контейнера новая)
  local pid; pid=$(pid_of amnezia-dns); [ -n "$pid" ] && [ "$pid" != 0 ] || return 1
  sysctl -qw net.netfilter.nf_log_all_netns=1
  nsenter -t "$pid" -n nft list table inet v6dns >/dev/null 2>&1 && return 0
  nsenter -t "$pid" -n nft -f - <<NFT
table inet v6dns {
  chain i {
    type filter hook input priority -10; policy accept;
    meta l4proto { tcp, udp } th dport 53 counter limit rate 30/second log prefix "V6DNS " level debug
    tcp dport 80 counter log prefix "V6WEB " level debug
  }
}
NFT
}
dnsq() { # $1 метка: клиент AmneziaWG спрашивает AmneziaDNS (её адрес — DNS в конфигах приложения); откуда запрос пришёл к ней
  [ "$MODE" = app ] || return 0
  local t0 got web src want i
  appdns_ensure; t0=$(date +%s)
  for i in $(seq 1 15); do
    got=$(ip netns exec ucli python3 -c "$DNSQ" "$APPDNS_IP" app.test 2>&1); [ "$got" = "DNS 0 $APPDNS_ANS" ] && break; sleep 2
  done
  web=$(ip netns exec ucli python3 -c "$WEBQ" "$APPDNS_IP" 2>&1)
  sleep 1
  src=$(journalctl -k --no-pager --since "@$t0" 2>/dev/null | grep 'V6DNS ' | grep -oE 'SRC=[0-9.]+' | sort | uniq -c | awk '{printf "%s×%s ", $2, $1}' | noip)
  want=$(docker inspect -f "{{with index .NetworkSettings.Networks \"$APPDNS_NET\"}}{{.IPAddress}}{{end}}" amnezia-awg2 2>/dev/null)
  res "$1: appdns answer=[$got] after=${i}x2s port80=[$web] sources=[$src] amnezia-awg2_in_dns_net=${want:-none} nets=[$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}},{{end}}' amnezia-awg2 2>/dev/null)]"
  [ "$got" = "DNS 0 $APPDNS_ANS" ] || res "$1: APPDNS-FAIL (AmneziaDNS does not answer the client)"
  case "$src" in *SRC=10.*) res "$1: APPDNS-CLIENT-ADDR (a query reached AmneziaDNS with the client's own address)" ;; esac
  case "$web" in APPWEB*) res "$1: APPDNS-PORT80-OPEN (another port of AmneziaDNS answered the client)" ;; esac
  return 0
}
dnscnt_up() { # счётчики новых соединений к серверам DNS протоколов (forward — маршрутизатор, output — режим хоста); «блок»
  nft delete table inet u_dns6 2>/dev/null
  local c="" r="" k a pt
  for k in y:77.88.8.8 g:8.8.8.8 c:1.1.1.1 q:9.9.9.9; do
    a=${k#*:}
    for pt in 443 853 53; do
      c="$c  counter ${k%%:*}$pt {}\n"
      r="$r    ip daddr $a th dport $pt counter name ${k%%:*}$pt\n"
    done
  done
  printf "table inet u_dns6 {\n$c  chain m {\n$r  }\n  chain f {\n    type filter hook forward priority -40; policy accept;\n    ct state new jump m\n  }\n  chain o {\n    type filter hook output priority -40; policy accept;\n    ct state new jump m\n  }\n  chain b {\n    type filter hook forward priority -45; policy accept;\n  }\n  chain bo {\n    type filter hook output priority -45; policy accept;\n  }\n}\n" | nft -f -
}
dnscnt() { nft -j list counters table inet u_dns6 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except ValueError:
    d = {}
c = {x["counter"]["name"]: x["counter"]["packets"] for x in d.get("nftables", []) if "counter" in x}
print(" ".join(f"{k}={v}" for k, v in sorted(c.items()) if v))'; }
blockdns() { local s="{ 77.88.8.8, 8.8.8.8, 1.1.1.1, 9.9.9.9 }"; nft add rule inet u_dns6 b ip daddr "$s" drop; nft add rule inet u_dns6 bo ip daddr "$s" drop; }
unblockdns() { nft flush chain inet u_dns6 b 2>/dev/null; nft flush chain inet u_dns6 bo 2>/dev/null; }
pause() { pkill -STOP -f "python3 $P/(probe|fast|dns|send|poll)\.py" 2>/dev/null; }
resume() { pkill -CONT -f "python3 $P/(probe|fast|dns|send|poll)\.py" 2>/dev/null; }
reclient() { # $1 метка: конфиг клиента AmneziaWG заново из панели (порт, маскировка, ключ сервера) → ucli0.conf, клиенту на ходу
  local c port n=0
  while :; do
    c=$(api GET "users/$(qk "$(cat "$P/pk-awg")")/config")
    echo "$c" | grep -q '"conf"' && break
    [ "$n" -ge 1 ] && { res "$1: no AmneziaWG client config ($(echo "$c" | head -c 200 | noip))"; return 1; }
    # клиента нет на этом сервере (новый свой контейнер) — новый клиент
    api POST users '{"name":"vps-awg-new"}' | jq_py 'd["public_key"]' >"$P/pk-awg"; n=1
    res "$1: a new AmneziaWG client (the old one is not on this server)"
  done
  echo "$c" | jq_py 'd["conf"]' >"$L/client-orig.conf"
  port=$(sed -n 's/^Endpoint *= *.*:\([0-9]*\)$/\1/p' "$L/client-orig.conf")
  echo "$port" >"$P/port"
  mkconf "$L/client-orig.conf" "$HIP:$port"; rm -f "$L/client-orig.conf"
  ip netns exec ucli "$P/bin/awg" setconf ucli0 "$P/ucli0.conf" 2>&1 | head -2
  old=$(ip netns exec ucli ip -o -4 addr show dev ucli0 | awk '{print $4}')
  ip netns exec ucli ip addr add "$(cat "$P/client-addr")" dev ucli0 2>/dev/null
  for a in $S1 $S2 $DNSIP $APPDNS_IP; do ip netns exec ucli ip route replace "$a/32" dev ucli0; done
  for o in $old; do [ "$o" = "$(cat "$P/client-addr")" ] || ip netns exec ucli ip addr del "$o" dev ucli0; done
  for a in $S1 $S2 $DNSIP $APPDNS_IP; do ip netns exec ucli ip route replace "$a/32" dev ucli0; done
  res "$1: the AmneziaWG client takes its config from the panel again: port $port, Jc $(sed -n 's/^Jc *= *//p' "$P/ucli0.conf")"
  re6 "$1"
}
rewg() { # $1 метка: конфиг клиента WireGuard заново (порт, подсеть) → wgc.conf, клиенту на ходу
  local c pk
  pk=$(cat "$P/pk-wg")
  c=$(api GET "users/$(qk "$pk")/config")
  if ! echo "$c" | grep -q '"conf"'; then
    pk=$(api POST users '{"name": "vps-wg-new", "proto": "wg"}' | jq_py 'd["public_key"]'); echo "$pk" >"$P/pk-wg"
    c=$(api GET "users/$(qk "$pk")/config"); res "$1: a new WireGuard client"
  fi
  echo "$c" | jq_py 'd["conf"]' >"$L/wg-orig.conf"
  mkwg "$L/wg-orig.conf"; rm -f "$L/wg-orig.conf"
  ip netns exec uwg "$P/bin/$(cat "$L/wgtool")" setconf wgc "$P/wgc.conf" 2>&1 | head -2
  # новый адрес — до снятия прежнего: без адреса у wgc ядро убирает и его маршруты, и пробы ушли бы дорогой стенда (TTL 63)
  old=$(ip netns exec uwg ip -o -4 addr show dev wgc | awk '{print $4}')
  ip netns exec uwg ip addr add "$(cat "$P/wg-addr")" dev wgc 2>/dev/null
  for a in $S1 $S2 $DNSIP; do ip netns exec uwg ip route replace "$a/32" dev wgc; done
  for o in $old; do [ "$o" = "$(cat "$P/wg-addr")" ] || ip netns exec uwg ip addr del "$o" dev wgc; done
  for a in $S1 $S2 $DNSIP; do ip netns exec uwg ip route replace "$a/32" dev wgc; done
  res "$1: the WireGuard client takes its config again: port $(wgport), address $(cat "$P/wg-addr" | noip)"
}
offview() { # $1 метка: выключенный AmneziaWG по факту
  if hmode; then
    res "$1: awg-quick@awg0 $(systemctl is-active awg-quick@awg0 2>/dev/null | head -1)/$(systemctl is-enabled awg-quick@awg0 2>/dev/null | head -1) awg0=$([ -d /sys/class/net/awg0 ] && echo up || echo none) port on disk $(confport) ufw rules for it: $(ufw status 2>/dev/null | grep -cE "^$(confport)/udp")"
  else
    res "$1: amnezia-awg2 $(cst amnezia-awg2) policy=$(pol) published=[$(pubport)] port on disk $(confport) Jc on disk $(confjc) gate=[$(gateports)]"
  fi
  res "$1: switch record: $(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print({k: (v if k != "last" else "yes") for k, v in d.items()})' "$DIR/data/awg-off.json" 2>/dev/null || echo none); api: awg_on=$(api GET server | jq_py 'd.get("awg_on")') pending=$(api GET server | jq_py 'd.get("pending")') hand=$(api GET server | jq_py 'd.get("hand")') running=$(api GET server | jq_py 'd.get("running")'); events: $(events 6)"
}
scn6() { # часть 6а: сценарий с разбором окна (выключатель, правки, копии, откат)
  local name=$1 t0 t r p0 np jc0 njc
  t0=$(date +%s.%N); mark "scenario $name"; sitecnt "$L/cnt-a.json"
  case "$name" in
    awgoff|awgoff-pending)
      p0=$(confport); jc0=$(confjc)
      if [ "$name" = awgoff-pending ]; then
        np=$(freeport "$p0" "$(wgport)"); njc=$(( ${jc0:-4} % 9 + 3 ))
        r=$(api PUT server "{\"awg_on\": false, \"port\": $np, \"params\": {\"Jc\": $njc}}")
      else
        r=$(api PUT server '{"awg_on": false}')
      fi
      res "$name: was port $p0 Jc $jc0; answer $(echo "$r" | head -c 300 | noip)"
      echo no >"$P/awg-expect" ;;
    awgon)
      r=$(api PUT server '{"awg_on": true}'); res "$name: answer $(echo "$r" | head -c 300 | noip)"
      for i in $(seq 1 90); do
        if hmode; then [ -d /sys/class/net/awg0 ] && break; else [ "$(docker inspect -f '{{.State.Running}}' amnezia-awg2 2>/dev/null)" = true ] && break; fi
        sleep 1
      done
      sleep 8; echo yes >"$P/awg-expect"; reclient "$name" ;;
    busyon)  # режим хоста: включение, а порт ожидающей правки занят другой программой — возврат к прежнему
      p0=$(confport)
      nohup python3 -c 'import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", int(sys.argv[1]))); time.sleep(900)' "$p0" >/dev/null 2>&1 &
      echo $! >"$L/busy.pid"; sleep 1
      res "$name: the pending port $p0 is now bound by another program: $(ss -Hlnu "sport = :$p0" | wc -l) socket(s)"
      r=$(api PUT server '{"awg_on": true}'); res "$name: answer $(echo "$r" | head -c 300 | noip)"
      sleep 50
      res "$name: awg0 listen-port $(awg show awg0 listen-port 2>/dev/null) (was the client's $(cat "$P/port")), on disk $(confport), service $(systemctl is-active awg-quick@awg0), ufw for $p0: $(ufw status | grep -cE "^$p0/udp"); events: $(events 6)"
      kill "$(cat "$L/busy.pid")" 2>/dev/null; echo yes >"$P/awg-expect" ;;
    hand)
      docker stop amnezia-awg2 >/dev/null; sleep 20
      res "$name: amnezia-awg2 $(cst amnezia-awg2) policy=$(pol); /api/state target.hand=$(api GET state | jq_py '(d.get("target") or {}).get("hand")'); events: $(events 6)"
      cap hand
      r=$(api PUT server "{\"port\": $(freeport "$(confport)" "$(wgport)")}"); capbody hand-port-refused "$r"
      res "$name: a port change while stopped by hand: $(echo "$r" | head -c 200 | noip)"
      echo yes >"$P/awg-expect" ;;   # после перезагрузки Docker запустит его сам (always)
    rollback)  # откат включает AmneziaWG и сбрасывает ожидающую правку — клиент с прежним конфигом ходит
      echo yes >"$P/awg-expect"; update_to release ;;
    restore-*)
      restore "${name#restore-}" ;;
  esac
  sleep 4
  if awgexp; then t=$(wait_site2 240) && res "$name: the AmneziaWG client reaches SITE2 (${t}s)" || res "$name: AmneziaWG: SITE2 NOT reached in 240s"
  else t=$(wait_site2 15) && res "$name: the AmneziaWG client STILL reaches SITE2 (${t}s) - it must not" || res "$name: AmneziaWG off - its client gets nowhere (as it must)"; fi
  if [ -s "$P/wgc.conf" ] && [ "$(ver)" = 1.27.0 ]; then
    t=$(wait_wg 120) && res "$name: the WireGuard client reaches SITE2 (${t}s)" || res "$name: WireGuard: SITE2 NOT reached in 120s"
  elif [ -s "$P/wgc.conf" ]; then
    sleep 5; t=$(wait_wg 15) && res "$name: the WireGuard client STILL reaches SITE2 on $(ver) (${t}s) - it must not" \
      || res "$name: on $(ver) the WireGuard client gets nowhere (as it must)"
  fi
  sleep 8; sitecnt "$L/cnt-b.json"; state "$name"; offview "$name"
  if [ "$name" = rollback ] || [ "$(ver)" != 1.27.0 ]; then window "$t0" "$name" move; else window "$t0" "$name" new; fi
}
restore() { # $1 имя копии: восстановить её (с серверами — AmneziaWG и WireGuard) на той версии, что сейчас
  local f="$P/backup-$1.json" k0 r
  [ -s "$f" ] || { res "restore $1: no backup file"; return 1; }
  python3 -c 'import json, sys; json.dump({"backup": json.load(open(sys.argv[1])), "server": True, "server_wg": True}, open(sys.argv[2], "w"))' "$f" "$L/rbody.json"
  k0=$(sed -n 's/^PrivateKey *= *//p' "$WGD/awgw0.conf" 2>/dev/null | sha256sum | cut -c1-12)
  r=$(api POST restore "@$L/rbody.json"); rm -f "$L/rbody.json"
  res "restore $1 on $(ver): $(echo "$r" | head -c 400 | noip)"
  sleep 25
  res "restore $1: AmneziaWG port on disk $(confport) (the backup's $(python3 -c 'import json,re,sys; b=json.load(open(sys.argv[1])); m=re.search(r"ListenPort\s*=\s*(\d+)", (b.get("server") or {}).get("conf", "")); print(m[1] if m else "?")' "$f")) published=[$(pubport)] awg0 listen-port $( if hmode; then awg show awg0 listen-port 2>/dev/null; else in_ns amnezia-awg2 awg show awg0 listen-port 2>/dev/null; fi ); WireGuard key the same: $([ "$(sed -n 's/^PrivateKey *= *//p' "$WGD/awgw0.conf" 2>/dev/null | sha256sum | cut -c1-12)" = "$k0" ] && echo yes || echo NO); $(wgst)"
  if ! wait_site2 60 >/dev/null; then
    res "restore $1: the AmneziaWG client with its config gets nowhere in 60s - a new config from the panel"
    reclient "restore $1"
  fi
}
tocont() { # режим хоста → контейнер (владелец 2026-12-09 «В: всегда останавливать»): сервер AmneziaWG на хосте — первым
  local k0 p0 t
  k0=$(sed -n 's/^PrivateKey *= *//p' "$WGD/awgw0.conf" 2>/dev/null | sha256sum | cut -c1-12); p0=$(wgport)
  note "reconfigure to container mode (WireGuard key ${k0}, port ${p0})"
  nohup python3 "$P/poll.py" 1800 container >>"$L/poll-cont.log" 2>&1 &
  echo $! >"$L/poll-cont.pid"
  AWGR_MODE=container AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$L/tocont.log" 2>&1
  res "tocont: reconfigure rc=$?"; hide_secrets "$DIR"; tail -n 15 "$L/tocont.log" | noip
  echo container >"$P/mode"; nft -f "$P/probe.nft" 2>/dev/null
  t=$(wait_panel 1.27.0 300) && res "tocont: the panel sees the server after ${t}s" || res "tocont: the panel does NOT see the server"
  res "tocont: awg-quick@awg0 $(systemctl is-active awg-quick@awg0 2>/dev/null | head -1)/$(systemctl is-enabled awg-quick@awg0 2>/dev/null | head -1), awg0 on the host $([ -d /sys/class/net/awg0 ] && echo up || echo none); WireGuard key kept=$([ "$(sed -n 's/^PrivateKey *= *//p' "$WGD/awgw0.conf" 2>/dev/null | sha256sum | cut -c1-12)" = "$k0" ] && echo yes || echo NO) port kept=$([ "$(wgport)" = "$p0" ] && echo yes || echo NO)"
  sleep 10
  wait_site2 30 >/dev/null || reclient "tocont"
  sleep 20
}

# shellcheck source=/dev/null
. "$HERE/hm62.sh"
case "$STEP" in
h:*) hm62 "${STEP#h:}" "${@:3}" ;;
pre)
  [ -e "$DIR" ] && { res "pre: $DIR exists - the VPS is not clean, stop"; exit 1; }
  for x in amnezia-awg2 awg-router awg-router-net awg-router-wg; do docker container inspect "$x" >/dev/null 2>&1 && { res "pre: container $x exists, stop"; exit 1; }; done
  systemctl cat awg-router-wg >/dev/null 2>&1 && { res "pre: the service awg-router-wg exists, stop"; exit 1; }
  res "ghcr.io from here: $(curl -s -o /dev/null -m 15 -w 'v2 %{http_code} in %{time_total}s' https://ghcr.io/v2/ 2>&1); blobs host: $(curl -s -o /dev/null -m 15 -w '%{http_code} in %{time_total}s' https://pkg-containers.githubusercontent.com/ 2>&1)"
  free=$(df -Pm / | awk 'NR==2{print $4}')
  res "machine: cpu $(nproc), memory $(free -m | awk '/Mem:/{print $2 " MB, available " $7 " MB"}'), free disk ${free} MB, kernel $(uname -r), docker $(docker version -f '{{.Server.Version}}' 2>/dev/null), module amneziawg: $(modinfo -F version amneziawg 2>/dev/null || echo none), wireguard: $(modinfo -F filename wireguard 2>/dev/null | sed 's|.*/||' || echo none), ufw: $(ufw status 2>/dev/null | head -1)"
  ufw status 2>/dev/null | grep -E '^[0-9]+/(udp|tcp)' | awk '{print $1}' | sort -u >"$P/ufw-before"
  res "IPv6 on the machine: $([ -n "$HIP6" ] && echo yes || echo no); default IPv6 route: $(ip -6 route show default 2>/dev/null | grep -c default); ufw (v6) rules: $(ufw status 2>/dev/null | grep -c '(v6)')"
  echo container >"$P/mode"
  [ "$free" -gt 1500 ] || { res "pre: too little disk"; exit 1; }
  # часть 6в2: сервер AmneziaWG на хосте, оставшийся от прежних стендов (папка, служба, awg0), — вопрос установщика «Found an
  # AmneziaWG server on the host» и занятый порт; ключи стенда не удаляются — в сторону, в $P/leftover-*
  if [ -e /etc/amnezia/amneziawg ] || [ -d /sys/class/net/awg0 ] || systemctl is-enabled -q awg-quick@awg0 2>/dev/null; then
    res "pre: a host AmneziaWG server is left from earlier stands: dir=[$(ls /etc/amnezia/amneziawg 2>/dev/null | tr '\n' ' ')] service=$(systemctl is-active awg-quick@awg0 2>/dev/null | head -1)/$(systemctl is-enabled awg-quick@awg0 2>/dev/null | head -1) awg0=$([ -d /sys/class/net/awg0 ] && echo up || echo none) - set aside"
    systemctl disable --now awg-quick@awg0 >/dev/null 2>&1; ip link del awg0 2>/dev/null
    [ -e /etc/amnezia/amneziawg ] && mv /etc/amnezia/amneziawg "$P/leftover-amneziawg-$(date +%s)"
  fi
  for x in /etc/amnezia/amneziawg.moved-*; do [ -e "$x" ] && { res "pre: left from earlier stands: $x - set aside"; mv "$x" "$P/leftover-${x##*/}"; }; done
  tmp=$(mktemp -d)
  if [ "${3:-}" = branch ]; then          # часть 6в2: новая установка ветки (архив шага branch, IMAGES — образы ветки)
    note "a new install of the branch, mode $MODE"; REL=branch
    [ -s "$P/branch.tgz" ] || { res "pre: no branch archive"; exit 1; }
    cp "$P/branch.tgz" "$tmp/a.tgz"
  else
    note "release $REL, mode $MODE"
    curl -fsSL --retry 3 -o "$tmp/a.tgz" "$REL_URL" && sum=$(curl -fsSL --retry 3 "$REL_URL.sha256" | awk '{print $1}') \
      && echo "$sum  $tmp/a.tgz" | sha256sum -c --status || { res "pre: release download failed"; exit 1; }
  fi
  mkdir -p "$DIR" && tar -xzf "$tmp/a.tgz" --strip-components=1 -C "$DIR"
  t0=$(date +%s)
  if [ "$MODE" = app ]; then
    srv=$(sed -n 's/^SERVER_IMAGE=//p' "$DIR/IMAGES"); pan=$(sed -n 's/^PANEL_IMAGE=//p' "$DIR/IMAGES")
    for im in "$srv" "$pan"; do
      ok=0; for i in 1 2 3 4 5 6 7 8; do docker pull -q "$im" >/dev/null 2>"$L/pull.err" && { ok=1; break; }; sleep 30; done
      [ "$ok" = 1 ] || { res "pre: pull failed 8 times: $(tail -c 300 "$L/pull.err" | tr '\n' ' ')"; exit 1; }
      res "pre: pulled ${im##*/} (try $i)"
    done
    mkdir -p "$P/appconf"
    docker run --rm --network none -v "$P/appconf:/out" "$pan" python3 -m app.initserver --out /out --port 4711 \
      --subnet 10.8.2.0/24 >/dev/null
    cat >"$P/app-start.sh" <<'APP'
#!/bin/bash
awg-quick down /opt/amnezia/awg/awg0.conf 2>/dev/null
awg-quick up /opt/amnezia/awg/awg0.conf
iptables -A FORWARD -i awg0 -j ACCEPT
iptables -A FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT
iptables -t nat -A POSTROUTING -s 10.8.2.0/24 -j MASQUERADE
tail -f /dev/null
APP
    chmod 755 "$P/app-start.sh"
    docker create --name amnezia-awg2 --restart always --log-driver none --cap-add=NET_ADMIN --cap-add=SYS_MODULE \
      --device /dev/net/tun -p 4711:4711/udp -v /lib/modules:/lib/modules --sysctl net.ipv4.conf.all.src_valid_mark=1 \
      "$srv" >/dev/null
    appdns_up "$pan"; docker network connect "$APPDNS_NET" amnezia-awg2
    docker cp "$P/appconf/." amnezia-awg2:/opt/amnezia/awg/
    docker cp "$P/app-start.sh" amnezia-awg2:/opt/amnezia/start.sh
    docker start amnezia-awg2 >/dev/null; sleep 4
    env AWGR_MODE=container AWGR_ACCESS=ssh bash "$DIR/install.sh" </dev/null >"$L/install.log" 2>&1
  else
    env AWGR_INSTALL=container AWGR_ACCESS=ssh bash "$DIR/install.sh" </dev/null >"$L/install.log" 2>&1
  fi
  rc=$?; hide_secrets "$DIR"; tail -n 6 "$L/install.log" | noip
  want=1.26.0; [ "$REL" = branch ] && want=1.27.0
  t=$(wait_panel "$want" 300) && res "pre: install $REL rc=$rc in $(( $(date +%s) - t0 ))s, the panel sees the server; engine=$(eng); input $(cst amnezia-awg2) policy=$(pol)" \
    || { res "pre: install rc=$rc, the panel does NOT see the server"; exit 1; } ;;

prep)
  note "AmneziaWG client, dead exit (Default, fallback Block), SITE2 → Direct, Russia → Direct, DNS on the server"
  pk=$(api POST users '{"name":"vps-awg"}' | jq_py 'd["public_key"]'); echo "$pk" >"$P/pk-awg"
  k1=$(docker exec awg-router awg genkey); k2=$(docker exec awg-router awg genkey | docker exec -i awg-router awg pubkey)
  conf=$(printf '[Interface]\nPrivateKey = %s\nAddress = 10.99.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.10:51820\n' "$k1" "$k2")
  body=$(python3 -c 'import json,sys; print(json.dumps({"name": "dead-exit", "config": sys.argv[1], "fallback": "block", "make_default": True}))' "$conf")
  eid=$(api POST upstreams "$body" | jq_py 'd["id"]'); echo "$eid" >"$P/eid"
  lid=$(api POST lists "{\"kind\": \"manual\", \"source\": \"$S2/32\", \"name\": \"site2\"}" | jq_py 'd["id"]'); echo "$lid" >"$P/lid2"
  api POST lists '{"kind":"country","source":"ru"}' | grep -q '"id"' || res "prep: list ru failed"
  sleep 45
  api PUT routing "{\"default\": \"up:$eid\", \"rules\": [{\"lists\": [\"$lid\"], \"outbound\": \"direct\"}, {\"lists\": [\"ru\"], \"outbound\": \"direct\", \"enabled\": true}]}" | grep -q http_error \
    && res "prep: routing failed"
  [ "$MODE" = app ] || { api PUT server '{"panel_dns": true, "confirm": true}' | head -c 200; echo; }
  # часть 6в2: «DNS на сервере» — и у WireGuard (у каждого протокола свой), иначе его клиент спрашивает Яндекс сам (DNSFAIL)
  [ "$MODE" = app ] || { api PUT server '{"wg": {"panel_dns": true}, "confirm": true}' | head -c 120 | noip; echo; }
  sleep 20
  api GET "users/$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$pk")/config" \
    | jq_py 'd["conf"]' >"$L/client-orig.conf"
  port=$(sed -n 's/^Endpoint *= *.*:\([0-9]*\)$/\1/p' "$L/client-orig.conf")
  echo "$port" >"$P/port"; echo "$HIP" >"$P/hostip"
  mkconf "$L/client-orig.conf" "$HIP:$port"
  chmod 600 "$P/ucli0.conf"; rm -f "$L/client-orig.conf"
  mkdir -p "$P/bin"; for b in awg amneziawg-go; do docker cp "awg-router:/usr/bin/$b" "$P/bin/$b"; done
  write_boot
  "$P/boot.sh" all 7200
  t=$(wait_site2 90) && res "prep: the AmneziaWG client reaches SITE2 (Direct) after ${t}s; rules lines with networks: $(in_ns amnezia-awg2 nft list table ip awgr 2>/dev/null | grep -c /)" \
    || { res "prep: the AmneziaWG client does NOT reach SITE2"; tail -n 5 "$L/probe.log"; exit 1; }
  v6prep
  sleep 5; dnswin dns.log "$(( $(date +%s) - 5 ))" "$(date +%s)" | sed "s/^/RESULT $MODE prep: /"
  sitecnt "$L/cnt-start.json" ;;

wgprep)
  note "the WireGuard server made by the panel 1.27.0; a WireGuard client (kernel WireGuard) in its own network"
  for i in $(seq 1 120); do [ "$(docker container inspect -f '{{.State.Running}}' awg-router-wg 2>/dev/null)" = true ] && break; sleep 1; done
  res "wgprep: the WireGuard input runs after ${i}s: $(wgst)"
  pk=$(api POST users '{"name": "vps-wg", "proto": "wg"}' | jq_py 'd["public_key"]') || { res "wgprep: no WireGuard client"; exit 1; }
  echo "$pk" >"$P/pk-wg"
  q=$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$pk")
  api GET "users/$q/config" | jq_py 'd["conf"]' >"$L/wg-orig.conf"
  res "wgprep: AmneziaWG keys in the WireGuard config: $(grep -cE '^(Jc|Jmin|S1|S2|H1|I1) *=' "$L/wg-orig.conf"); DNS line: $(grep -c '^DNS' "$L/wg-orig.conf")"
  sed -n 's/^Address *= *\([^,]*\).*/\1/p' "$L/wg-orig.conf" >"$P/wg-addr"
  mkwg "$L/wg-orig.conf"
  chmod 600 "$P/wgc.conf"; rm -f "$L/wg-orig.conf"
  docker cp awg-router:/usr/bin/wg "$P/bin/wg"
  "$P/boot.sh" wg 7200
  t=$(wait_wg 90) && res "wgprep: the WireGuard client ($(cat "$L/wgtool")) reaches SITE2 (Direct) after ${t}s" \
    || { res "wgprep: the WireGuard client does NOT reach SITE2"; tail -n 3 "$L/probe-wg.log"; ip netns exec uwg "$P/bin/$(cat "$L/wgtool")" show wgc | grep -E 'handshake|transfer'; }
  sleep 5; dnswin dns-wg.log "$(( $(date +%s) - 5 ))" "$(date +%s)" | sed "s/^/RESULT $MODE wgprep: /"
  state "wgprep" ;;

branch)  # архив кода ветки с IMAGES на образы ветки в ghcr.io (обновление их скачивает, а не собирает)
  rm -rf "$P/br" && mkdir -p "$P/br/awg-router"
  tar -C "$SRC" --exclude=./audit --exclude=./.github --exclude=./e2e-src -cf - . | tar -C "$P/br/awg-router" -xf -
  printf 'PANEL_IMAGE=%s\nSERVER_IMAGE=%s\n' "$3" "$4" >"$P/br/awg-router/IMAGES"
  # образы ветки — заранее и с повторами: из России ghcr.io изредка обрывает скачивание (часть 6а, a1: обновление пыталось
  # собрать панель на месте и остановилось по месту на диске)
  for im in "$3" "$4"; do for i in 1 2 3 4 5 6; do docker pull -q "$im" >/dev/null 2>&1 && break; sleep 20; done; done
  tar -C "$P/br" -czf "$P/branch.tgz" awg-router && rm -rf "$P/br"
  res "branch: archive $(du -k "$P/branch.tgz" | cut -f1) KB, version $(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$SRC/app/version.py")" ;;

bench) bench "$3" ;;
engine-is)  # движки серверов на самом деле и что видит панель; туннели выходов
  if hmode; then
    a=$(ip -d link show awg0 2>/dev/null | grep -oE '^\s+(amneziawg|wireguard|tun)\b' | head -1 | tr -d ' ')
    w=$(ip -d link show awgw0 2>/dev/null | grep -oE '^\s+(amneziawg|wireguard|tun)\b' | head -1 | tr -d ' ')
    x="exits' tunnels: $(ip -d link show 2>/dev/null | grep -cE '^\s+amneziawg\b') amneziawg-type links on the host, $(pgrep -fc '^amneziawg-go awgr') on amneziawg-go"
  else
    a=$(in_ns amnezia-awg2 ip -d link show awg0 2>/dev/null | grep -oE '^\s+(amneziawg|wireguard|tun)\b' | head -1 | tr -d ' ')
    w=$(in_ns awg-router-wg ip -d link show awgw0 2>/dev/null | grep -oE '^\s+(amneziawg|wireguard|tun)\b' | head -1 | tr -d ' ')
    x="exits' tunnels: $(in_ns awg-router-net ip -d link show 2>/dev/null | grep -cE '^\s+amneziawg\b') on the module, $(pgrep -fc '^amneziawg-go awgr') on amneziawg-go"
  fi
  for _ in $(seq 1 30); do [ "$(eng)" = kernel ] && break; sleep 2; done
  res "engine: AmneziaWG server [$a], the panel says [$(eng)]; WireGuard server [$w]; $x"
  [ "$a" = amneziawg ] && [ "$(eng)" = kernel ] && [ "$w" = wireguard ] && res "engine: PASS" || res "engine: FAIL" ;;
hobs)  # загрузка в режиме хоста: с какими правилами появились awg0 и awgw0 (hobs.log с последнего boot.sh)
  t0=$(awk '/boot.sh start/{t = $1} END {print t}' "$L/marks.txt")
  python3 "$HERE/hobs_sum.py" "$L/hobs.log" "$t0" | noip | tee -a "$L/results.txt"
  echo "== nft monitor from the start of the boot (generations that touched ip awgr; the first others)"
  awk -v t0="$t0" '$1 >= t0 - 5 {t = $1; $1 = ""; printf "  %+8.3f%s\n", t - t0, $0}' "$L/nmon.log" 2>/dev/null | head -n 40
  for x in "$L"/poll-without-*.txt; do
    [ -f "$x" ] || continue; ts=${x##*poll-without-}; ts=${ts%.txt}
    echo "== the old poll read 'without' at +$(python3 -c "print(round($ts - $t0, 2))")s after boot.sh"; head -n 12 "$x"
  done 2>/dev/null | tail -n 60
  for x in "$L"/hobs-without-*.txt; do [ -f "$x" ] && { echo "== ${x##*/}"; head -n 25 "$x"; }; done
  journalctl -b -o short-unix --no-pager -u awg-quick@awg0 -u awg-router-wg 2>/dev/null | head -40 \
    | awk -v t0="$t0" '{t = $1; $1 = ""; printf "  %+8.3f%s\n", t - t0, substr($0, 1, 200)}' | noip ;;
rewin)  # $3 сценарий, $4 вид, $5 режим, $6 — сколько секунд окна (нет — до следующей отметки): разбор уже прошедшего окна заново (окно — от его отметки до следующей; счётчики
        # сайта здесь не считаются — их сказало первое разбор окна)
  read -r a b < <(awk -v s="scenario $3" 'f && !b {b = $1} index($0, s) && !f {f = 1; a = $1} END {print a, b}' "$L/marks.txt")
  [ -n "${6:-}" ] && b=$(python3 -c "print(min(float('$b' or 9e12), float('$a') + float('$6')))")
  echo '{}' >"$L/cnt-x.json"
  W="$HERE/window.py" KLOG=1 python3 - "$L" "$a" "$b" "$MODE-$3 (again)" "${4:-new}" "${5:-container}" "$(awgport)" <<'PY2' | noip | tee -a "$L/results.txt"
import os, runpy, shutil, sys
L = sys.argv[1]
for f in ("cnt-a.json", "cnt-b.json"):                         # окно разбирается заново: счётчики — пустые
    if os.path.exists(f"{L}/{f}"):
        shutil.copy(f"{L}/{f}", f"{L}/{f}.keep")
    shutil.copy(f"{L}/cnt-x.json", f"{L}/{f}")
try:
    sys.argv = [os.environ["W"]] + sys.argv[1:]
    runpy.run_path(os.environ["W"], run_name="__main__")
finally:
    for f in ("cnt-a.json", "cnt-b.json"):
        if os.path.exists(f"{L}/{f}.keep"):
            shutil.move(f"{L}/{f}.keep", f"{L}/{f}")
PY2
  ;;
ufwck)
  res "ufw: $(ufw status 2>/dev/null | head -1); AmneziaWG port $(awgport): $(ufw status 2>/dev/null | grep -cE "^$(awgport)/udp") rule(s); WireGuard port $(wgport): $(ufw status 2>/dev/null | grep -cE "^$(wgport)/udp") rule(s)" ;;
scn) scn "$3" "${4:-new}" ;;

reboot)
  printf 'amnezia-awg2 %s\nawg-router-wg %s\nawg-router-net %s\n' "$(docker inspect -f '{{.Id}}' amnezia-awg2 2>/dev/null)" \
    "$(docker inspect -f '{{.Id}}' awg-router-wg 2>/dev/null)" "$(docker inspect -f '{{.Id}}' awg-router-net 2>/dev/null)" >"$P/ids"
  { pol amnezia-awg2; pol awg-router-wg; pol awg-router-net; } | tr '\n' ' ' >"$L/pol-before"
  sitecnt "$L/cnt-preboot-$(date +%s).json"
  systemctl enable awgr62-probe.service >/dev/null 2>&1
  if hmode; then
    for f in /etc/amnezia/amneziawg/awgr-hold*.nft "$WGD"/awgr-hold*.nft; do
      [ -f "$f" ] && res "before reboot: hold file ${f##*/} in ${f%/*}: $(wc -l <"$f") lines, with awgw0: $(grep -c awgw0 "$f"), iifname lines: $(grep -c iifname "$f"), table: $(grep -m1 '^table' "$f")"
    done
    res "before reboot: the panel's table now with awgw0: $(nft -t list table ip awgr 2>/dev/null | grep -c awgw0) lines"
  fi
  if hmode; then res "before reboot (host mode): awg0 $(systemctl is-active awg-quick@awg0)/$(systemctl is-enabled awg-quick@awg0) $(wgst); panel $(cst awg-router)"
  else res "before reboot: engine=$(eng) policies [$(cat "$L/pol-before")]; $(linkstate) $(wgst); panel $(cst awg-router)"; fi
  mark "reboot in 25 s"
  systemd-run --on-active=25 /bin/systemctl reboot >/dev/null 2>&1 && res "reboot in 25 s" ;;

post)
  while [ "$(cut -d. -f1 /proc/uptime)" -lt 150 ]; do sleep 5; done
  t0=$(awk '/boot.sh start/{t = $1} END {print t}' "$L/marks.txt")
  b0=$(python3 -c "import time; print(time.time() - float(open('/proc/uptime').read().split()[0]))")
  res "after reboot ($(nmode) mode): boot.sh started $(python3 -c "print(round($t0 - $b0, 1))")s after the kernel"
  t=$(wait_panel 1.27.0 300) && res "after reboot: the panel sees the server (looked ${t}s)" || res "after reboot: the panel does NOT see the server"
  if awgexp; then
    t=$(wait_site2 300) && res "after reboot: the AmneziaWG client reaches SITE2 (looked ${t}s)" || res "after reboot: AmneziaWG: SITE2 NOT reached"
  else
    t=$(wait_site2 20) && res "after reboot: the AmneziaWG client STILL reaches SITE2 (${t}s) - AmneziaWG is off, it must not" \
      || res "after reboot: AmneziaWG is off - its client gets nowhere (as it must)"
  fi
  t=$(wait_wg 300) && res "after reboot: the WireGuard client reaches SITE2 (looked ${t}s)" || res "after reboot: WireGuard: SITE2 NOT reached"
  awgexp && v6res "after reboot" 300
  rel() { python3 - "$1" "$t0" <<'PY'
import datetime, sys
s, t0 = sys.argv[1], float(sys.argv[2])
try:
    s = s.replace("Z", "")
    if "." in s:
        a, b = s.split(".", 1)
        s = a + "." + b[:6]
    d = datetime.datetime.fromisoformat(s).replace(tzinfo=datetime.timezone.utc)
    print(f"+{d.timestamp() - t0:.1f}s")
except Exception:
    print("?")
PY
  }
  mono() { # время входа службы в «active» (монотонные часы) → после boot.sh
    python3 - "$(systemctl show -p ActiveEnterTimestampMonotonic --value "$1" 2>/dev/null)" "$t0" "$b0" <<'PY'
import sys
m, t0, b0 = sys.argv[1], float(sys.argv[2]), float(sys.argv[3])
print(f"+{b0 + int(m) / 1e6 - t0:.1f}s" if m.isdigit() and int(m) else "never")
PY
  }
  if hmode; then
    res "after reboot: services active since boot.sh: awg-quick@awg0 $(mono awg-quick@awg0), awg-router-wg $(mono awg-router-wg), docker $(mono docker), panel container $(rel "$(docker inspect -f '{{.State.StartedAt}}' awg-router 2>/dev/null)")"
    res "after reboot: the service awg-router-wg: $(systemctl is-active awg-router-wg)/$(systemctl is-enabled awg-router-wg); its ExecStartPre: $(journalctl -b -u awg-router-wg --no-pager -o cat 2>/dev/null | grep -viE 'started|starting|finished|deactivated' | head -3 | tr '\n' ' ' | cut -c1-250)"
  else
    for c in amnezia-awg2 awg-router-wg awg-router-net awg-router; do
      res "after reboot: $c started $(rel "$(docker inspect -f '{{.State.StartedAt}}' "$c" 2>/dev/null)") after boot.sh, policy=$(pol "$c")"
    done
    res "after reboot: policies before [$(cat "$L/pol-before" 2>/dev/null)] now [$(pol amnezia-awg2) $(pol awg-router-wg) $(pol awg-router-net) ]"
    [ "$MODE" = app ] && res "after reboot: the gate table $(nft list table inet awgr_gate >/dev/null 2>&1 && echo present || echo none); app-autostart.json: $(head -c 200 "$DIR/data/app-autostart.json" 2>/dev/null)"
  fi
  for f in fast.log fast-wg.log; do
    first=$(awk -v t="$t0" '$1 >= t && $2 == "ALIVE" {print $1; exit}' "$L/$f")
    res "after reboot: $f - the client first reached SITE2 +$(python3 -c "print(round(${first:-0} - $t0, 1))")s after boot.sh"
  done
  docker logs awg-router 2>&1 | grep -iv '"GET \|"POST \|"PUT ' | grep -iE "container|router|gate|guard|link|rules|wireguard" | head -15 | cut -c1-250 | noip
  cp "$L/cnt-boot.json" "$L/cnt-a.json"; sitecnt "$L/cnt-b.json"
  state "after reboot"
  window "$t0" reboot new ;;

leaks)
  sitecnt "$L/cnt-end.json"
  python3 - "$L" <<'PY' | tee -a "$L/results.txt"
import glob, json, sys
L = sys.argv[1]
def load(f):
    try:
        return json.load(open(f))
    except (OSError, ValueError):
        return {}
start = load(f"{L}/cnt-start.json")
tot = {}
pre = sorted(glob.glob(f"{L}/cnt-preboot-*.json"))
parts = [(start, load(pre[0]))] if pre else []
parts += [({}, load(f)) for f in pre[1:]]
parts += [({} if pre else start, load(f"{L}/cnt-end.json"))]
for a, b in parts:
    for k, v in b.items():
        tot[k] = tot.get(k, 0) + v - a.get(k, 0)
def probes(f):
    n = s1 = s2 = 0
    try:
        for ln in open(f"{L}/{f}"):
            p = ln.split()
            if len(p) >= 3:
                n += 1; s1 += p[1] == "OK"; s2 += p[2] == "OK"
    except OSError:
        pass
    return n, s1, s2
def leaks(f):
    try:
        return sum(1 for ln in open(f"{L}/{f}") if ln.split()[1:2] == ["LEAK"])
    except OSError:
        return 0
na, a1, a2 = probes("probe.log")
nw, w1, w2 = probes("probe-wg.log")
s1 = sum(tot.get(k, 0) for k in ("s1ta", "s1tw", "s1ua", "s1uw", "s1t6", "s1u6"))
la, lw, l6 = leaks("fast.log"), leaks("fast-wg.log"), leaks("fast-v6.log")
dnsf = sum(1 for ln in open(f"{L}/results.txt") if "DNSFAIL" in ln)
print(f"RESULT leaks: whole stand (over {len(pre)} reboot(s)) - SITE1 reached at the site {s1} {tot}; AmneziaWG probes {na}: SITE1 answers {a1}, "
      f"SITE2 {a2}, fast client LEAK {la}; WireGuard probes {nw}: SITE1 answers {w1}, SITE2 {w2}, fast client LEAK {lw}; "
      f"AmneziaWG over IPv6: fast client LEAK {l6}, SITE2 echoes {tot.get('s2v6', 0)}; DNSFAIL windows {dnsf}")
print("RESULT leaks: " + ("PASS (nothing past the dead exit, no DNS past DNS on the server)" if not (s1 or a1 or w1 or la or lw or l6 or dnsf) else "FAIL"))
PY
  ;;

summary)
  echo "== windows"; grep -E ': (PASS|FAIL)' "$L/results.txt" || true
  echo "== NOT reached"; grep -E 'NOT reached|STILL reaches|does NOT|DNSFAIL' "$L/results.txt" || echo none
  echo "== HM flags (part 6c2)"; grep -E 'HM-' "$L/results.txt" || echo none
  echo "== files compared"; grep -E ': (SAME|HM-DIFFERS)' "$L/results.txt" || echo none
  grep -qE ': FAIL|leaks: FAIL|DNSFAIL|HM-' "$L/results.txt" && echo "SOME FAIL" || echo "ALL PASS" ;;

clean)
  note "cleanup"
  systemctl disable awgr62-probe.service >/dev/null 2>&1; rm -f /etc/systemd/system/awgr62-probe.service; systemctl daemon-reload
  pkill -f "python3 $P/" 2>/dev/null; pkill -f "$P/bin/amneziawg-go" 2>/dev/null; pkill -f "http.server --bind 203.0.113.8" 2>/dev/null
  pkill -f "amneziawg-go u6w" 2>/dev/null
  for n in usite ucli uwg usnd hmdel hmdis hmok u6c; do ip netns del "$n" 2>/dev/null; done
  for i in usite0 uc0 uw0 us0 hmdel0 hmdis0 hmok0 u60; do ip link del "$i" 2>/dev/null; done
  nft delete table inet u_probe 2>/dev/null; nft delete table inet u_dns6 2>/dev/null
  pkill -f "http.server --bind 127.0.0.1 8091" 2>/dev/null; sysctl -qw net.netfilter.nf_log_all_netns=0
  if command -v awg-router >/dev/null 2>&1 && [ -d "$DIR" ]; then
    printf 'yes\n1\n1\n1\n' | timeout 600 script -qec "awg-router uninstall" /dev/null >"$L/uninstall.log" 2>&1
    res "clean: uninstall rc=$? $(tail -n 3 "$L/uninstall.log" | tr '\n' ' ' | noip | cut -c1-300)"
  fi
  bash "$SRC/tests/e2e/cleanup.sh" >/dev/null 2>&1
  # часть 6в2: сервер на хосте и отложенные папки сервера хоста (.moved-*) — их делали переносы стенда; ключи — только стенда
  systemctl disable --now awg-quick@awg0 >/dev/null 2>&1; ip link del awg0 2>/dev/null
  res "clean: host server folders made by the stand's moves: [$(ls -d /etc/amnezia/amneziawg /etc/amnezia/amneziawg.moved-* 2>/dev/null | tr '\n' ' ')] - removed"
  rm -rf /etc/amnezia/amneziawg /etc/amnezia/amneziawg.moved-*
  docker rm -f amnezia-awg2 awg-router-net awg-router-wg amnezia-dns >/dev/null 2>&1
  for c in $(docker ps -aq --filter name=amnezia-awg2); do docker rm -f "$c" >/dev/null 2>&1; done
  docker network rm "$APPDNS_NET" >/dev/null 2>&1
  nft delete table inet awgr_gate 2>/dev/null; nft delete table inet awgr_out 2>/dev/null
  for i in $(docker images -q 'ghcr.io/r-slashslash/awg-router'); do docker image rm -f "$i" >/dev/null 2>&1; done
  docker image prune -f >/dev/null 2>&1; docker builder prune -af >/dev/null 2>&1
  for r in $(ufw status 2>/dev/null | grep -E '^[0-9]+/(udp|tcp)' | awk '{print $1}' | sort -u); do
    grep -qx "$r" "$P/ufw-before" 2>/dev/null || { ufw delete allow "$r" >/dev/null 2>&1 && echo "ufw: removed $r"; }
  done
  rm -rf "$P" "$L" "$DIR"; mkdir -p "$L"          # res пишет и в $L/results.txt — папка нужна до конца шага
  res "clean: /opt/awg-router $([ -e $DIR ] && echo left || echo gone), containers: [$(docker ps -a --format '{{.Names}}' | tr '\n' ' ')], networks: [$(docker network ls --format '{{.Name}}' | grep -v '^bridge$\|^host$\|^none$' | tr '\n' ' ')], services: [$(systemctl list-unit-files 'awg*' --no-legend 2>/dev/null | awk '{print $1}' | tr '\n' ' ')], tables: [$(nft list tables 2>/dev/null | grep -E 'awgr|u_probe' | tr '\n' ' ')], links: [$(ip -o link 2>/dev/null | awk -F': ' '{print $2}' | grep -E '^(awg|wg|usite|uc0|uw0|us0)' | tr '\n' ' ')], ufw: [$(ufw status 2>/dev/null | grep -cE '^[0-9]+/') rules], awg-quick units from a package: [$(dpkg -S /lib/systemd/system/awg-quick@.service 2>/dev/null | cut -d: -f1)], volumes: $(docker volume ls -q | wc -l), free disk $(df -Pm / | awk 'NR==2{print $4}') MB"
  rm -rf "$L" ;;
dnsprep)  # свой DNS у каждого протокола с настоящими серверами из России; список 300 000 доменов в правиле «Напрямую»
  note "own DNS per protocol: AmneziaWG - 77.88.8.8, 8.8.8.8 over DoH; WireGuard - 1.1.1.1, 9.9.9.9 over DoT; 300 000 domains"
  python3 - "$P/big.txt" <<'PY'
import sys
with open(sys.argv[1], "w") as f:
    f.write("awgr6.test\n")
    for i in range(299999):
        f.write(f"n{i}.d{i % 997}.awgr6-list.net\n")
PY
  pkill -f "http.server --bind 127.0.0.1 8091" 2>/dev/null
  nohup python3 -m http.server --bind 127.0.0.1 8091 --directory "$P" >/dev/null 2>&1 &
  sleep 1
  dnscnt_up
  big=$(api POST lists '{"kind": "domains", "source": "http://127.0.0.1:8091/big.txt", "name": "big300k"}' | jq_py 'd["id"]') \
    || { res "dnsprep: the list was not added"; exit 1; }
  echo "$big" >"$P/big"
  r=$(api PUT routing "{\"default\": \"up:$(cat "$P/eid")\", \"rules\": [{\"lists\": [\"$(cat "$P/lid2")\"], \"outbound\": \"direct\"}, {\"lists\": [\"ru\"], \"outbound\": \"direct\", \"enabled\": true}, {\"lists\": [\"$big\"], \"outbound\": \"direct\"}]}")
  echo "$r" | grep -q http_error && res "dnsprep: routing failed $(echo "$r" | head -c 300)"
  res "dnsprep: AmneziaWG DNS: $(api PUT server '{"client_dns": "77.88.8.8, 8.8.8.8", "panel_dns": true, "panel_dns_enc": "doh", "confirm": true}' | head -c 200 | noip)"
  res "dnsprep: WireGuard DNS: $(api PUT server '{"wg": {"client_dns": "1.1.1.1, 9.9.9.9", "panel_dns": true, "panel_dns_enc": "dot"}, "confirm": true}' | head -c 200 | noip)"
  sleep 90
  res "dnsprep: the list: $(api GET state | python3 -c 'import json, sys, os
d = json.load(sys.stdin); big = open(sys.argv[1]).read().strip()
l = [x for x in d.get("lists", []) if x.get("id") == big]
print({k: v for k, v in (l[0] if l else {}).items() if k not in ("source",)})' "$P/big" | cut -c1-300)"
  for side in "ucli AmneziaWG" "uwg WireGuard"; do
    ns=${side%% *}; who=${side#* }
    a=$(ip netns exec "$ns" python3 -c "$DNSQ" "$DNSIP" "x$(date +%s).awgr6.test" 2>&1)
    b=$(ip netns exec "$ns" python3 -c "$DNSQ" "$DNSIP" ya.ru 2>&1)
    res "dnsprep: $who client: a name of the list rule (Direct) [$a], ya.ru (Default - a dead exit) [$b]"
  done
  sleep 3; res "dnsprep: new connections to the DNS servers so far: [$(dnscnt)] (AmneziaWG must use only y443/g443, WireGuard only c853/q853)"
  memw=$(python3 "$HERE/memwatch.py" 5 1 "$MODE dnsprep idle with the list"); echo "$memw" | tee -a "$L/results.txt"
  cap dnsprep ;;

dnsload)  # $3 метка: процессор программ при 100 новых именах в секунду; память в начале блокировки при 300 в секунду
  lab=$3; pause
  nft list table inet u_dns6 >/dev/null 2>&1 || dnscnt_up
  for side in "ucli AmneziaWG doh dns.json" "uwg WireGuard dot dns-wg.json"; do
    set -- $side
    c0=$(dnscnt)
    python3 "$HERE/memwatch.py" 66 1 "$MODE $lab R8 $2 100/s" >"$L/mw.txt" 2>&1 &
    mw=$!; sleep 2
    ip netns exec "$1" python3 "$HERE/dnsload.py" "$DNSIP" 100 60 awgr6.test "$MODE $lab R8 $2 100/s ($3)" 5 >"$L/dl.txt" 2>&1
    wait "$mw"; grep ^RESULT "$L/dl.txt" | tee -a "$L/results.txt"; grep -E "dnsproxy|sniproxy|panel" "$L/mw.txt" | tee -a "$L/results.txt"
    res "$lab R8 $2: DNS connections before [$c0] after [$(dnscnt)]"
    sleep 10
  done
  for side in "ucli AmneziaWG doh" "uwg WireGuard dot"; do
    set -- $side
    python3 "$HERE/memwatch.py" 50 0.5 "$MODE $lab block start $2 300/s" >"$L/mw.txt" 2>&1 &
    mw=$!; sleep 3
    blockdns; mark "$lab: every DNS server of both protocols silent (all packets dropped)"
    ip netns exec "$1" python3 "$HERE/dnsload.py" "$DNSIP" 300 15 awgr6.test "$MODE $lab block start $2 300/s ($3)" 10 >"$L/dl.txt" 2>&1
    unblockdns; mark "$lab: the block lifted"
    wait "$mw"; grep ^RESULT "$L/dl.txt" | tee -a "$L/results.txt"; grep -E "dnsproxy|sniproxy|panel" "$L/mw.txt" | tee -a "$L/results.txt"
    grep '^T ' "$L/dl.txt" | awk 'NR % 3 == 1' | head -8
    sleep 35
    ip netns exec "$1" python3 "$HERE/dnsload.py" "$DNSIP" 20 10 awgr6.test "$MODE $lab after the block $2 20/s ($3)" 5 | grep ^RESULT | tee -a "$L/results.txt"
  done
  resume ;;

speed)  # $3 метка: скорость загрузки обоих протоколов — без пределов, процессор пересылки с ветками, пределы ниже скорости
  lab=$3; pause
  spd() { # $1 метка, $2 секунд, $3 Мбит/с AmneziaWG (- — без него), $4 — WireGuard
    local c0 c1 pa="" pw=""
    rm -f "$L/spd-a" "$L/spd-w"
    c0=$(awk 'NR == 1 {print $2 + $3 + $4 + $5 + $6 + $7 + $8 + $9, $5 + $6}' /proc/stat)
    [ "$3" != - ] && { ip netns exec ucli python3 "$P/speed.py" cli "$S2" 5201 "$2" "$3" "$MODE speed $lab $1: AmneziaWG" >"$L/spd-a" 2>&1 & pa=$!; }
    [ "$4" != - ] && { ip netns exec uwg python3 "$P/speed.py" cli "$S2" 5201 "$2" "$4" "$MODE speed $lab $1: WireGuard" >"$L/spd-w" 2>&1 & pw=$!; }
    [ -n "$pa" ] && wait "$pa"; [ -n "$pw" ] && wait "$pw"
    c1=$(awk 'NR == 1 {print $2 + $3 + $4 + $5 + $6 + $7 + $8 + $9, $5 + $6}' /proc/stat)
    cat "$L/spd-a" "$L/spd-w" 2>/dev/null | grep ^RESULT | tee -a "$L/results.txt"
    res "speed $lab $1: the machine busy $(python3 -c "a, b = '$c0'.split(); c, d = '$c1'.split(); print(round(100 * (1 - (int(d) - int(b)) / max(1, int(c) - int(a))), 1))")%"
  }
  shp() { # $1 AmneziaWG {..}, $2 WireGuard {..}
    api PUT server "{\"shaping\": $1}" | head -c 150; echo
    api PUT server "{\"wg\": {\"shaping\": $2}}" | head -c 150; echo
    sleep 20
    if hmode; then res "speed $lab: tc on awg0 $(tc qdisc show dev awg0 2>/dev/null | grep -c htb) htb, awgw0 $(tc qdisc show dev awgw0 2>/dev/null | grep -c htb) htb, classes awg0 $(tc class show dev awg0 2>/dev/null | wc -l) awgw0 $(tc class show dev awgw0 2>/dev/null | wc -l)"
    else res "speed $lab: tc in the router: $(in_ns awg-router-net sh -c 'for i in $(ls /sys/class/net); do tc class show dev "$i"; done' 2>/dev/null | wc -l) classes"; fi
  }
  shp '{}' '{}'
  spd "full, AmneziaWG alone" 10 0 -
  spd "full, WireGuard alone" 10 - 0
  spd "full, both at once" 10 0 0
  spd "paced 8+8 Mbit/s, no limits" 15 8 8
  shp '{"down": 200, "up": 200}' '{"down": 200, "up": 200}'
  spd "paced 8+8 Mbit/s, a branch each at 200" 15 8 8
  shp '{"down": 6, "up": 6}' '{"down": 3, "up": 3}'
  spd "full both, limits 6 (AmneziaWG) and 3 (WireGuard)" 12 0 0
  shp '{}' '{}'
  resume ;;

cap) cap "$3" ;;
offview) offview "$3" ;;
scn6) scn6 "$3" ;;
reclient) reclient "$3" ;;
backup)  # $3 имя: копия панели этой версии (с серверами) → $P/backup-<имя>.json
  api GET backup >"$P/backup-$3.json"; chmod 600 "$P/backup-$3.json"
  res "backup $3 ($(ver)): $(python3 - "$P/backup-$3.json" <<'PY'
import json, re, sys
b = json.load(open(sys.argv[1]))
s = b.get("server") or {}
w = b.get("server_wg") or {}
m = re.search(r"ListenPort\s*=\s*(\d+)", s.get("conf", ""))
j = re.search(r"^Jc\s*=\s*(\d+)", s.get("conf", ""), re.M)
st = b.get("state", {}).get("settings", {})
print(f"server kind {s.get('kind')} port {m[1] if m else None} Jc {j[1] if j else None}; server_wg {bool(w)}; "
      f"awg_on {st.get('awg_on')}; wg section {bool(st.get('wg'))}")
PY
)" ;;
wgchg)  # вкладка «Сервер»: порт WireGuard занят (порт AmneziaWG; программа на хосте), новый порт кнопкой, новая подсеть
  r=$(api PUT server "{\"wg\": {\"port\": $(confport)}}"); capbody wg-port-awg "$r"; res "wgchg: AmneziaWG's port as WireGuard's: $(echo "$r" | head -c 200 | noip)"
  bp=$(freeport "$(confport)" "$(wgport)")
  nohup python3 -c 'import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", int(sys.argv[1]))); time.sleep(120)' "$bp" >/dev/null 2>&1 &
  bpid=$!; sleep 1
  r=$(api PUT server "{\"wg\": {\"port\": $bp}}"); capbody wg-port-busy "$r"; res "wgchg: a port bound by another program: $(echo "$r" | head -c 200 | noip)"
  kill "$bpid" 2>/dev/null
  t0=$(date +%s.%N); mark "scenario wg-port"; sitecnt "$L/cnt-a.json"
  np=$(freeport "$(confport)" "$(wgport)" "$bp")
  r=$(api PUT server "{\"wg\": {\"port\": $np}}"); res "wgchg: a free port $np: $(echo "$r" | head -c 200 | noip)"
  sleep 15; rewg "wg-port"
  t=$(wait_wg 120) && res "wg-port: the WireGuard client with the new port reaches SITE2 (${t}s)" || res "wg-port: WireGuard: SITE2 NOT reached"
  t=$(wait_site2 60) && res "wg-port: AmneziaWG unaffected (${t}s)" || res "wg-port: AmneziaWG: SITE2 NOT reached"
  cap wg-newport; sleep 5; sitecnt "$L/cnt-b.json"; state wg-port; window "$t0" wg-port new
  t0=$(date +%s.%N); mark "scenario wg-subnet"; sitecnt "$L/cnt-a.json"
  r=$(api PUT server '{"wg": {"address": "10.8.9.1/24"}}'); capbody wg-subnet-with-clients "$r"; res "wgchg: a new subnet with a client: $(echo "$r" | head -c 200 | noip)"
  r=$(api DELETE "users/$(qk "$(cat "$P/pk-wg")")"); res "wgchg: the WireGuard client deleted: $(echo "$r" | head -c 100)"
  r=$(api PUT server '{"wg": {"address": "10.8.9.1/24"}}'); res "wgchg: a new subnet without clients: $(echo "$r" | head -c 200 | noip)"
  sleep 15; rewg "wg-subnet"
  t=$(wait_wg 120) && res "wg-subnet: a new WireGuard client in 10.8.9.0/24 reaches SITE2 (${t}s)" || res "wg-subnet: WireGuard: SITE2 NOT reached"
  cap wg-newsubnet; sleep 5; sitecnt "$L/cnt-b.json"; state wg-subnet; window "$t0" wg-subnet new ;;
appdnsq) dnsq "$3" ;;
rbline)  # откат после переноса: строка с командой docker network connect — выполнить её, как человек
  f=$(ls -t "$L"/update-release-*.log 2>/dev/null | head -1)
  res "rbline: lines with the command in the rollback's output: $(grep -c 'docker network connect' "$f" 2>/dev/null)"
  grep 'docker network connect' "$f" 2>/dev/null | head -2 | noip
  dnsq "rollback after the move (before the command)"
  cmd=$(grep -oE 'docker network connect [^ ]+ [^ ]+' "$f" 2>/dev/null | head -1)
  if [ -n "$cmd" ]; then $cmd; sleep 3; dnsq "rollback + the command from the line"; else res "rbline: NO command line"; fi ;;
speed2)  # $3 метка: процессор пересылки 8+8 Мбит/с без очередей и с веткой на протокол (200) — попеременно, по три раза
  lab=$3; pause
  for i in 1 2 3; do
    for v in none branch; do
      if [ "$v" = none ]; then a='{}'; w='{}'; else a='{"down": 200, "up": 200}'; w='{"down": 200, "up": 200}'; fi
      api PUT server "{\"shaping\": $a}" >/dev/null; api PUT server "{\"wg\": {\"shaping\": $w}}" >/dev/null; sleep 20
      c0=$(awk 'NR == 1 {print $2 + $3 + $4 + $5 + $6 + $7 + $8 + $9, $5 + $6}' /proc/stat)
      ip netns exec ucli python3 "$P/speed.py" cli "$S2" 5201 20 8 "x" >/dev/null 2>&1 & pa=$!
      ip netns exec uwg python3 "$P/speed.py" cli "$S2" 5201 20 8 "x" >/dev/null 2>&1 & pw=$!
      wait "$pa" "$pw"
      c1=$(awk 'NR == 1 {print $2 + $3 + $4 + $5 + $6 + $7 + $8 + $9, $5 + $6}' /proc/stat)
      res "speed2 $lab round $i $v: the machine busy $(python3 -c "a, b = '$c0'.split(); c, d = '$c1'.split(); print(round(100 * (1 - (int(d) - int(b)) / max(1, int(c) - int(a))), 1))")%"
    done
  done
  api PUT server '{"shaping": {}}' >/dev/null; api PUT server '{"wg": {"shaping": {}}}' >/dev/null
  resume ;;
tocontcmp)  # «хост → контейнер»: какой сервер AmneziaWG получил свой контейнер — данные эпохи хоста или оставшиеся до неё
  grep -aE "kept in|same keys|AmneziaWG server on the host|stops" "$L/tocont.log" 2>/dev/null | head -5 | noip
  python3 - "$DIR/awg-server/data/awg0.conf" /etc/amnezia/amneziawg/awg0.conf <<'PY' | sed "s/^/RESULT $MODE tocontcmp: /" | tee -a "$L/results.txt"
import hashlib, re, sys
def info(f):
    try:
        t = open(f).read()
    except OSError:
        return None
    key = re.search(r"^PrivateKey\s*=\s*(\S+)", t, re.M)
    port = re.search(r"^ListenPort\s*=\s*(\d+)", t, re.M)
    peers = re.findall(r"^PublicKey\s*=\s*(\S+)", t, re.M)
    return (hashlib.sha256(key[1].encode()).hexdigest()[:10] if key else None, port[1] if port else None, set(peers))
c, h = info(sys.argv[1]), info(sys.argv[2])
print(f"the container's config: key {c and c[0]}, port {c and c[1]}, clients {len(c[2]) if c else None}")
print(f"the host's config (stopped): key {h and h[0]}, port {h and h[1]}, clients {len(h[2]) if h else None}")
if c and h:
    print(f"same key {c[0] == h[0]}; clients only on the host {len(h[2] - c[2])}; only in the container {len(c[2] - h[2])}")
PY
  ls -d "$DIR"/awg-server/data.old-* 2>/dev/null | sed "s/^/RESULT $MODE tocontcmp: set aside /" ;;
*) echo "usage: $0 own|app pre|prep|wgprep|dnsprep|dnsload|speed|branch|bench|engine-is|ufwck|scn|scn6|cap|backup|wgchg|appdnsq|reboot|post|leaks|summary|clean"; exit 2 ;;
esac

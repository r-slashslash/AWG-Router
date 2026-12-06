#!/usr/bin/env bash
# ВРЕМЕННЫЙ стенд этапа 2.2, часть 4б (1.27.0): тестовый VPS в России (1 vCPU, 961 МБ, ядро 6.8, модуль ядра AmneziaWG,
# ufw включён). Выпуск 1.26.0 → ветка (переезд в маршрутизатор, панель создаёт вход WireGuard) со списком России и
# «DNS на сервере», клиенты AmneziaWG и WireGuard (WireGuard ядра), НАСТОЯЩАЯ перезагрузка с пробами с начала загрузки
# (служба awgr4b-probe — до Docker и до служб серверов), откат на 1.26.0 и снова вперёд, переход в режим хоста с ключами
# WireGuard и настоящая перезагрузка в нём; память и процессор 1.26.0, ветки (три контейнера) и режима хоста.
# Виды: own (свой контейнер AmneziaWG), app (контейнер «как у приложения»). Режим сети сейчас — файл $P/mode
# (container | host): переход в режим хоста его меняет, загрузка по нему выбирает взгляд.
# Основа — стенд VPS этапа 2.1 (audit/vps127: служба проб до Docker, Id контейнеров при загрузке, DNS клиента) и стенд
# части 4а (audit/p4: взгляд за обоими входами, клиент WireGuard, счётчики сайта с именами, разбор окна).
# Только на тестовом VPS (раннер russia). Адрес сервера не печатается (::add-mask:: и замена в выводе журналов).
#   sudo bash vps.sh <own|app> <шаг> [аргументы]
set -uo pipefail
MODE=$1; STEP=$2
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HERE="$SRC/audit/vps4b"
DIR=/opt/awg-router
WGD=$DIR/awg-server/wg
P=/opt/awgr4b                  # скрипты, программы клиентов, конфиги клиентов — переживают перезагрузку
L=/var/lib/awgr4b              # журналы (poll.log, fast*.log, probe*.log, dns*.log, marks.txt) — тоже
REL=v1.26.0
REL_URL="https://github.com/r-slashslash/AWG-Router/releases/download/$REL/awg-router.tar.gz"
S1=203.0.113.80; S2=203.0.113.81; SP=8088; WP=8089; DNSIP=77.88.8.8
mkdir -p "$P" "$L"
# shellcheck source=/dev/null
. "$SRC/tests/e2e/secrets.sh"
[ -f "$DIR/.env" ] && hide_secrets "$DIR"
HIP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}')
[ -n "$HIP" ] && echo "::add-mask::$HIP"
trap '[ -d "$L" ] && scrub_logs "$L"' EXIT
res() { printf 'RESULT %s %s\n' "$MODE" "$*" | tee -a "$L/results.txt"; }
note() { printf '\n--- %s %s\n' "$(date +%T)" "$*"; }
noip() { sed -E 's/([0-9]{1,3}\.){3}[0-9]{1,3}/<ip>/g'; }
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
print(json.dumps(call(m, p, json.loads(b) if b else None)))
PY
}
jq_py() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
pid_of() { docker inspect -f '{{.State.Pid}}' "$1" 2>/dev/null; }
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
  dnswin dns.log "$1" "$t1" | sed "s/^/RESULT $MODE $2: AmneziaWG /" | tee -a "$L/results.txt"
  [ -s "$P/wgc.conf" ] && dnswin dns-wg.log "$1" "$t1" | sed "s/^/RESULT $MODE $2: WireGuard /" | tee -a "$L/results.txt"
  true
}

write_boot() { # служба awgr4b-probe: до Docker и до служб серверов — сайт, клиенты, отправитель, журнал ядра, взгляд, DNS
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
# служба awgr4b-probe (часть 4б этапа 2.2): \$1 — что поднять (all — всё; wg — только клиент WireGuard), \$2 — сколько
# секунд идут пробы. Режим сети — файл $P/mode: в режиме контейнера — журнал ядра хоста и взгляд по Id контейнеров
# (Docker при загрузке запускает их раньше, чем отвечает); в режиме хоста — взгляд за awg0, awgw0 и таблицей панели.
P=$P; L=$L; S1=$S1; S2=$S2; SP=$SP; WP=$WP; DNSIP=$DNSIP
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
  }
}
NFT
  echo '{}' >"\$L/cnt-boot.json"
  for s in \$S1 \$S2; do for p in \$SP \$WP; do
    nohup ip netns exec usite python3 -m http.server --bind "\$s" "\$p" --directory "\$P/site" >/dev/null 2>&1 &
  done; done
  nohup ip netns exec usite python3 "\$P/echo.py" "\$S2" 7 >/dev/null 2>&1 &
  nohup ip netns exec usite python3 "\$P/echo.py" "\$S2" 8 >/dev/null 2>&1 &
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
  for a in \$S1 \$S2 \$DNSIP; do ip netns exec ucli ip route add "\$a/32" dev ucli0; done
  if [ "\$NM" = host ]; then
    nohup python3 "\$P/poll.py" "\$DUR" host >>"\$L/poll.log" 2>&1 &
  else
    POLL_IDS="\$P/ids" nohup python3 "\$P/poll.py" "\$DUR" container >>"\$L/poll.log" 2>&1 &
  fi
  nohup ip netns exec usnd python3 "\$P/send.py" "\$(cat "\$P/hostip")" "\$(cat "\$P/port")" "\$DUR" $WGD/awgw0.conf >>"\$L/send.log" 2>&1 &
  nohup ip netns exec ucli python3 "\$P/probe.py" "\$S1" "\$S2" "\$SP" "\$DUR" >>"\$L/probe.log" 2>&1 &
  nohup ip netns exec ucli python3 "\$P/fast.py" "\$S1" "\$S2" "\$SP" "\$DUR" "\$P/ucli0.conf" ucli0 awg 9 7 >>"\$L/fast.log" 2>&1 &
  nohup ip netns exec ucli python3 "\$P/dns.py" "\$DNSIP" "\$DUR" >>"\$L/dns.log" 2>&1 &
fi
if [ -s "\$P/wgc.conf" ]; then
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
echo "\$(date +%s.%N) boot.sh \$WHAT done" >>"\$L/marks.txt"
EOF
  chmod 755 "$P/boot.sh"
  mkdir -p "$P/site" && echo SITE-ANSWER >"$P/site/x"
  cp "$HERE/poll.py" "$HERE/fast.py" "$HERE/send.py" "$HERE/echo.py" "$HERE/probe.py" "$HERE/dns.py" "$HERE/hobs.py" "$HERE/nmon.py" "$P/"
  cat >/etc/systemd/system/awgr4b-probe.service <<EOF
[Unit]
Description=AWG Router stage 2.2 part 4b probes (temporary)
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
    move-down) update_to release; wgexp=no ;;
    hostmode) hostmode ;;
    killinput) kill9 amnezia-awg2 ;;
    killwg) kill9 awg-router-wg ;;
    killrouter) kill9 awg-router-net ;;
    button) api POST server/restart | head -c 200; echo ;;
    panel) docker restart awg-router >/dev/null ;;
  esac
  sleep 4
  t=$(wait_site2 240) && res "$name: the AmneziaWG client reaches SITE2 again (${t}s after the action returned + 4)" || {
    res "$name: AmneziaWG: SITE2 NOT reached in 240s"
    docker ps -a --format '{{.Names}}: {{.Status}}'
    docker logs --since 6m awg-router 2>&1 | grep -v '"GET \|"POST \|"PUT ' | tail -n 30 | cut -c1-300 | noip; }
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
  sleep 12
  sitecnt "$L/cnt-b.json"
  state "$name"
  if [ "$name" = hostmode ]; then
    # переход: взгляд контейнера (входы уходят — вид move) и взгляд хоста (с начала перехода)
    WMODE=container KLOG=0 window "$t0" "$name (container side)" move
    WMODE=host POLL_LOG=poll-host.log window "$t0" "$name (host side)" new
    kill "$(cat "$L/poll-host.pid")" 2>/dev/null; pkill -f "python3 $P/poll.py [0-9]* container" 2>/dev/null
  else
    window "$t0" "$name" "$kind"
  fi
}

case "$STEP" in
pre)
  [ -e "$DIR" ] && { res "pre: $DIR exists - the VPS is not clean, stop"; exit 1; }
  for x in amnezia-awg2 awg-router awg-router-net awg-router-wg; do docker container inspect "$x" >/dev/null 2>&1 && { res "pre: container $x exists, stop"; exit 1; }; done
  systemctl cat awg-router-wg >/dev/null 2>&1 && { res "pre: the service awg-router-wg exists, stop"; exit 1; }
  free=$(df -Pm / | awk 'NR==2{print $4}')
  res "machine: cpu $(nproc), memory $(free -m | awk '/Mem:/{print $2 " MB, available " $7 " MB"}'), free disk ${free} MB, kernel $(uname -r), docker $(docker version -f '{{.Server.Version}}' 2>/dev/null), module amneziawg: $(modinfo -F version amneziawg 2>/dev/null || echo none), wireguard: $(modinfo -F filename wireguard 2>/dev/null | sed 's|.*/||' || echo none), ufw: $(ufw status 2>/dev/null | head -1)"
  ufw status 2>/dev/null | grep -E '^[0-9]+/(udp|tcp)' | awk '{print $1}' | sort -u >"$P/ufw-before"
  echo container >"$P/mode"
  [ "$free" -gt 1500 ] || { res "pre: too little disk"; exit 1; }
  note "release $REL, mode $MODE"
  tmp=$(mktemp -d)
  curl -fsSL --retry 3 -o "$tmp/a.tgz" "$REL_URL" && sum=$(curl -fsSL --retry 3 "$REL_URL.sha256" | awk '{print $1}') \
    && echo "$sum  $tmp/a.tgz" | sha256sum -c --status || { res "pre: release download failed"; exit 1; }
  mkdir -p "$DIR" && tar -xzf "$tmp/a.tgz" --strip-components=1 -C "$DIR"
  t0=$(date +%s)
  if [ "$MODE" = app ]; then
    srv=$(sed -n 's/^SERVER_IMAGE=//p' "$DIR/IMAGES"); pan=$(sed -n 's/^PANEL_IMAGE=//p' "$DIR/IMAGES")
    docker pull -q "$srv" >/dev/null && docker pull -q "$pan" >/dev/null || { res "pre: pull failed"; exit 1; }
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
    docker cp "$P/appconf/." amnezia-awg2:/opt/amnezia/awg/
    docker cp "$P/app-start.sh" amnezia-awg2:/opt/amnezia/start.sh
    docker start amnezia-awg2 >/dev/null; sleep 4
    env AWGR_MODE=container AWGR_ACCESS=ssh bash "$DIR/install.sh" </dev/null >"$L/install.log" 2>&1
  else
    env AWGR_INSTALL=container AWGR_ACCESS=ssh bash "$DIR/install.sh" </dev/null >"$L/install.log" 2>&1
  fi
  rc=$?; hide_secrets "$DIR"; tail -n 6 "$L/install.log" | noip
  t=$(wait_panel 1.26.0 180) && res "pre: install $REL rc=$rc in $(( $(date +%s) - t0 ))s, the panel sees the server; engine=$(eng); input $(cst amnezia-awg2) policy=$(pol)" \
    || { res "pre: install rc=$rc, the panel does NOT see the server"; exit 1; } ;;

prep)
  note "AmneziaWG client, dead exit (Default, fallback Block), SITE2 → Direct, Russia → Direct, DNS on the server"
  pk=$(api POST users '{"name":"vps-awg"}' | jq_py 'd["public_key"]')
  k1=$(docker exec awg-router awg genkey); k2=$(docker exec awg-router awg genkey | docker exec -i awg-router awg pubkey)
  conf=$(printf '[Interface]\nPrivateKey = %s\nAddress = 10.99.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.10:51820\n' "$k1" "$k2")
  body=$(python3 -c 'import json,sys; print(json.dumps({"name": "dead-exit", "config": sys.argv[1], "fallback": "block", "make_default": True}))' "$conf")
  eid=$(api POST upstreams "$body" | jq_py 'd["id"]')
  lid=$(api POST lists "{\"kind\": \"manual\", \"source\": \"$S2/32\", \"name\": \"site2\"}" | jq_py 'd["id"]')
  api POST lists '{"kind":"country","source":"ru"}' | grep -q '"id"' || res "prep: list ru failed"
  sleep 45
  api PUT routing "{\"default\": \"up:$eid\", \"rules\": [{\"lists\": [\"$lid\"], \"outbound\": \"direct\"}, {\"lists\": [\"ru\"], \"outbound\": \"direct\", \"enabled\": true}]}" | grep -q http_error \
    && res "prep: routing failed"
  api PUT server '{"panel_dns": true, "confirm": true}' | head -c 200; echo
  sleep 20
  api GET "users/$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$pk")/config" \
    | jq_py 'd["conf"]' >"$L/client-orig.conf"
  port=$(sed -n 's/^Endpoint *= *.*:\([0-9]*\)$/\1/p' "$L/client-orig.conf")
  echo "$port" >"$P/port"; echo "$HIP" >"$P/hostip"
  python3 - "$L/client-orig.conf" "$HIP:$port" "$P" "$S1/32, $S2/32, $DNSIP/32" <<'PY'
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
  chmod 600 "$P/ucli0.conf"; rm -f "$L/client-orig.conf"
  mkdir -p "$P/bin"; for b in awg amneziawg-go; do docker cp "awg-router:/usr/bin/$b" "$P/bin/$b"; done
  write_boot
  "$P/boot.sh" all 7200
  t=$(wait_site2 90) && res "prep: the AmneziaWG client reaches SITE2 (Direct) after ${t}s; rules lines with networks: $(in_ns amnezia-awg2 nft list table ip awgr 2>/dev/null | grep -c /)" \
    || { res "prep: the AmneziaWG client does NOT reach SITE2"; tail -n 5 "$L/probe.log"; exit 1; }
  sleep 5; dnswin dns.log "$(( $(date +%s) - 5 ))" "$(date +%s)" | sed "s/^/RESULT $MODE prep: /"
  sitecnt "$L/cnt-start.json" ;;

wgprep)
  note "the WireGuard server made by the panel 1.27.0; a WireGuard client (kernel WireGuard) in its own network"
  for i in $(seq 1 120); do [ "$(docker container inspect -f '{{.State.Running}}' awg-router-wg 2>/dev/null)" = true ] && break; sleep 1; done
  res "wgprep: the WireGuard input runs after ${i}s: $(wgst)"
  pk=$(api POST users '{"name": "vps-wg", "proto": "wg"}' | jq_py 'd["public_key"]') || { res "wgprep: no WireGuard client"; exit 1; }
  q=$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$pk")
  api GET "users/$q/config" | jq_py 'd["conf"]' >"$L/wg-orig.conf"
  res "wgprep: AmneziaWG keys in the WireGuard config: $(grep -cE '^(Jc|Jmin|S1|S2|H1|I1) *=' "$L/wg-orig.conf"); DNS line: $(grep -c '^DNS' "$L/wg-orig.conf")"
  sed -n 's/^Address *= *\([^,]*\).*/\1/p' "$L/wg-orig.conf" >"$P/wg-addr"
  python3 - "$L/wg-orig.conf" "$HIP:$(sed -n 's/^Endpoint *= *.*:\([0-9]*\)$/\1/p' "$L/wg-orig.conf")" "$P/wgc.conf" "$S1/32, $S2/32, $DNSIP/32" <<'PY'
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
  done 2>/dev/null | head -n 60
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
  systemctl enable awgr4b-probe.service >/dev/null 2>&1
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
  t=$(wait_site2 300) && res "after reboot: the AmneziaWG client reaches SITE2 (looked ${t}s)" || res "after reboot: AmneziaWG: SITE2 NOT reached"
  t=$(wait_wg 300) && res "after reboot: the WireGuard client reaches SITE2 (looked ${t}s)" || res "after reboot: WireGuard: SITE2 NOT reached"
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
s1 = sum(tot.get(k, 0) for k in ("s1ta", "s1tw", "s1ua", "s1uw"))
la, lw = leaks("fast.log"), leaks("fast-wg.log")
dnsf = sum(1 for ln in open(f"{L}/results.txt") if "DNSFAIL" in ln)
print(f"RESULT leaks: whole stand (over {len(pre)} reboot(s)) - SITE1 reached at the site {s1} {tot}; AmneziaWG probes {na}: SITE1 answers {a1}, "
      f"SITE2 {a2}, fast client LEAK {la}; WireGuard probes {nw}: SITE1 answers {w1}, SITE2 {w2}, fast client LEAK {lw}; DNSFAIL windows {dnsf}")
print("RESULT leaks: " + ("PASS (nothing past the dead exit, no DNS past DNS on the server)" if not (s1 or a1 or w1 or la or lw or dnsf) else "FAIL"))
PY
  ;;

summary)
  echo "== windows"; grep -E ': (PASS|FAIL)' "$L/results.txt" || true
  echo "== NOT reached"; grep -E 'NOT reached|STILL reaches|does NOT|DNSFAIL' "$L/results.txt" || echo none
  grep -qE ': FAIL|leaks: FAIL|DNSFAIL' "$L/results.txt" && echo "SOME FAIL" || echo "ALL PASS" ;;

clean)
  note "cleanup"
  systemctl disable awgr4b-probe.service >/dev/null 2>&1; rm -f /etc/systemd/system/awgr4b-probe.service; systemctl daemon-reload
  pkill -f "python3 $P/" 2>/dev/null; pkill -f "$P/bin/amneziawg-go" 2>/dev/null; pkill -f "http.server --bind 203.0.113.8" 2>/dev/null
  for n in usite ucli uwg usnd; do ip netns del "$n" 2>/dev/null; done
  for i in usite0 uc0 uw0 us0; do ip link del "$i" 2>/dev/null; done
  nft delete table inet u_probe 2>/dev/null
  if command -v awg-router >/dev/null 2>&1 && [ -d "$DIR" ]; then
    printf 'yes\n1\n1\n1\n' | timeout 600 script -qec "awg-router uninstall" /dev/null >"$L/uninstall.log" 2>&1
    res "clean: uninstall rc=$? $(tail -n 3 "$L/uninstall.log" | tr '\n' ' ' | noip | cut -c1-300)"
  fi
  bash "$SRC/tests/e2e/cleanup.sh" >/dev/null 2>&1
  docker rm -f amnezia-awg2 awg-router-net awg-router-wg >/dev/null 2>&1
  nft delete table inet awgr_gate 2>/dev/null; nft delete table inet awgr_out 2>/dev/null
  for i in $(docker images -q 'ghcr.io/r-slashslash/awg-router'); do docker image rm -f "$i" >/dev/null 2>&1; done
  docker image prune -f >/dev/null 2>&1; docker builder prune -af >/dev/null 2>&1
  for r in $(ufw status 2>/dev/null | grep -E '^[0-9]+/(udp|tcp)' | awk '{print $1}' | sort -u); do
    grep -qx "$r" "$P/ufw-before" 2>/dev/null || { ufw delete allow "$r" >/dev/null 2>&1 && echo "ufw: removed $r"; }
  done
  rm -rf "$P" "$L" "$DIR"; mkdir -p "$L"          # res пишет и в $L/results.txt — папка нужна до конца шага
  res "clean: /opt/awg-router $([ -e $DIR ] && echo left || echo gone), containers: [$(docker ps -a --format '{{.Names}}' | tr '\n' ' ')], networks: [$(docker network ls --format '{{.Name}}' | grep -v '^bridge$\|^host$\|^none$' | tr '\n' ' ')], services: [$(systemctl list-unit-files 'awg*' --no-legend 2>/dev/null | awk '{print $1}' | tr '\n' ' ')], tables: [$(nft list tables 2>/dev/null | grep -E 'awgr|u_probe' | tr '\n' ' ')], links: [$(ip -o link 2>/dev/null | awk -F': ' '{print $2}' | grep -E '^(awg|wg|usite|uc0|uw0|us0)' | tr '\n' ' ')], ufw: [$(ufw status 2>/dev/null | grep -cE '^[0-9]+/') rules], awg-quick units from a package: [$(dpkg -S /lib/systemd/system/awg-quick@.service 2>/dev/null | cut -d: -f1)], volumes: $(docker volume ls -q | wc -l), free disk $(df -Pm / | awk 'NR==2{print $4}') MB"
  rm -rf "$L" ;;
*) echo "usage: $0 own|app pre|prep|wgprep|branch|bench|engine-is|ufwck|scn|reboot|post|leaks|summary|clean"; exit 2 ;;
esac

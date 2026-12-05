#!/usr/bin/env bash
# ВРЕМЕННЫЙ стенд этапа 2.1, часть 3 (1.27.0): тестовый VPS в России (1 vCPU, 1 ГБ, модуль ядра стоит). Выпуск 1.26.0 →
# ветка (переезд в маршрутизатор) со списком России и «DNS на сервере», НАСТОЯЩАЯ перезагрузка с пробами с начала загрузки
# (служба awgr127-probe — до Docker), смена движка и перезагрузка на другом, откат на 1.26.0 и снова вперёд; память и
# процессор 1.26.0 и ветки на одном сервере. Виды: own (свой контейнер), app (контейнер «как у приложения»).
# Пробы — стенд части 2б (audit/poll127): опрос раз в ~0,02 с, журнал ядра (US1 — к сайту за мёртвым выходом, US2 с TTL:
# 61 — через маршрутизатор, 62 — прямо из входа), клиент, который начинает заново как новый; плюс DNS клиента (dns.py).
# Только на тестовом VPS (раннер russia). Адрес сервера не печатается (::add-mask:: и замена в выводе журналов).
#   sudo bash vps.sh <own|app> <шаг> [аргументы]
set -uo pipefail
MODE=$1; STEP=$2
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DIR=/opt/awg-router
P=/opt/awgr127                 # скрипты, программы клиента, конфиг клиента — переживают перезагрузку
L=/var/lib/awgr127             # журналы (poll.log, fast.log, dns.log, marks.txt) — тоже
REL=v1.26.0
REL_URL="https://github.com/r-slashslash/AWG-Router/releases/download/$REL/awg-router.tar.gz"
S1=203.0.113.80; S2=203.0.113.81; SP=8088; DNSIP=77.88.8.8
mkdir -p "$P" "$L"
# shellcheck source=/dev/null
. "$SRC/tests/e2e/secrets.sh"
[ -f "$DIR/.env" ] && hide_secrets "$DIR"
HIP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}')
[ -n "$HIP" ] && echo "::add-mask::$HIP"
trap '[ -d "$L" ] && scrub_logs "$L"' EXIT
res() { printf 'RESULT %s %s\n' "$MODE" "$*"; }
note() { printf '\n--- %s %s\n' "$(date +%T)" "$*"; }
noip() { sed -E 's/([0-9]{1,3}\.){3}[0-9]{1,3}/<ip>/g'; }
mark() { echo "$(date +%s.%N) $*" >>"$L/marks.txt"; note "$*"; }
envget() { grep -E "^$1=" "$DIR/.env" | tail -1 | cut -d= -f2-; }
api() {
  python3 - "$1" "$2" "${3:-}" <<PY
import http.cookiejar, json, sys, urllib.request
base = "http://127.0.0.1:$(envget PANEL_PORT)$(envget PANEL_BASE_PATH)/api/"
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                 urllib.request.ProxyHandler({}))
def call(m, p, body=None):
    r = urllib.request.Request(base + p, method=m, headers={"Content-Type": "application/json"},
                               data=json.dumps(body).encode() if body is not None else None)
    return json.loads(op.open(r, timeout=180).read() or b"{}")
call("POST", "login", {"password": "$(envget PANEL_PASSWORD)"})
m, p, b = sys.argv[1:4]
print(json.dumps(call(m, p, json.loads(b) if b else None)))
PY
}
jq_py() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
pid_of() { docker inspect -f '{{.State.Pid}}' "$1" 2>/dev/null; }
in_ns() { local p; p=$(pid_of "$1"); shift; [ -n "$p" ] && [ "$p" != 0 ] && nsenter -t "$p" -n "$@"; }
pol() { docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' "${1:-amnezia-awg2}" 2>/dev/null || echo "?"; }
cst() { docker inspect -f '{{.State.Status}} started={{.State.StartedAt}}' "$1" 2>/dev/null || echo none; }
ver() { api GET state 2>/dev/null | jq_py 'd["version"]["current"]' 2>/dev/null; }
eng() { api GET state 2>/dev/null | jq_py 'd["awg_engine"]["server"]' 2>/dev/null; }
kill9() {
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
alive() { # клиент сейчас ходит к SITE2: последняя смена состояния в fast.log — ALIVE
  [ "$(awk '$2 == "ALIVE" || $2 == "DEAD" {s = $2} END {print s}' "$L/fast.log" 2>/dev/null)" = ALIVE ]
}
wait_alive() { # $1 с → через сколько клиент снова ходит
  local i
  for i in $(seq 1 "$1"); do alive && { echo "$i"; return 0; }; sleep 1; done
  return 1
}
syn1() { ip netns exec usite nft -j list table inet cnt 2>/dev/null | python3 -c '
import json,sys
d=json.load(sys.stdin); c=[e["counter"]["packets"] for x in d.get("nftables",[]) for e in (x.get("rule",{}).get("expr") or []) if "counter" in e]
print(" ".join(map(str,(c+[0,0])[:2])))'; }
linkstate() {
  local kind rdy net ready g rt
  kind=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("kind"))' "$DIR/data/link.json" 2>/dev/null)
  rdy=$(python3 -c 'import ipaddress,json,sys; n=ipaddress.ip_network(json.load(open(sys.argv[1]))["subnet"]); print(n.network_address+14)' "$DIR/data/link.json" 2>/dev/null)
  net=$(docker network inspect -f '{{.Driver}} {{.Internal}}' awgr-link 2>/dev/null)
  ready=$(in_ns awg-router-net ip -o -4 addr 2>/dev/null | grep -c " $rdy/")
  g=$(in_ns amnezia-awg2 nft list table ip awgr_guard 2>/dev/null | grep -c "rt ip nexthop")
  rt=$(in_ns awg-router-net nft list table ip awgr 2>/dev/null | grep -c "chain c_link")
  echo "kind=$kind docker_net=[$net] ready_address=$ready guard=$g router_rules=$rt"
}
dnswin() { # $1 $2 — отрезок: ответы DNS клиенту (RC5/RC2 — наш посредник, RC0 с записями — мимо перехвата)
  python3 - "$L/dns.log" "$1" "$2" <<'PY'
import sys
f, a, b = sys.argv[1], float(sys.argv[2]), float(sys.argv[3])
c = {}
past = []
for ln in open(f):
    p = ln.split()
    try:
        t = float(p[0])
    except (ValueError, IndexError):
        continue
    if a <= t <= b:
        k = " ".join(p[1:])
        c[k] = c.get(k, 0) + 1
        if p[1] == "RC0" and p[2] != "AN0":
            past.append(round(t - a, 1))
print(f"DNS of the client: {dict(sorted(c.items()))}; answered past DNS on the server: {len(past)} {past[:8]}")
print("DNSPASS" if not past else "DNSFAIL")
PY
}
window() { # $1 начало, $2 имя, $3 вид (new | move) — разбор стенда части 2б и DNS
  python3 "$SRC/audit/poll127/window.py" "$L" "$1" "$(date +%s.%N)" "$MODE-$2" "$3" | noip
  dnswin "$1" "$(date +%s.%N)" | sed "s/^/RESULT $MODE $2: /"
}

write_boot() { # служба awgr127-probe: до Docker — сайт, клиент, отправитель, журнал ядра, опрос, DNS; $1 — порт сервера
  cat >"$P/probe.nft" <<EOF
table inet u_probe {
  chain ufwd {
    type filter hook forward priority -50; policy accept;
    ip saddr 10.250.0.2 udp dport $1 log prefix "UFWD " level debug
    ip daddr $S1 log prefix "US1 " level debug
    ip daddr $S2 udp dport 7 log prefix "US2 " level debug
  }
}
EOF
  cat >"$P/boot.sh" <<EOF
#!/bin/bash
# служба awgr127-probe (часть 3 этапа 2.1): \$1 — сколько секунд идут пробы
P=$P; L=$L; S1=$S1; S2=$S2; SP=$SP; DUR=\${1:-2700}
echo "\$(date +%s.%N) boot.sh start uptime=\$(cut -d' ' -f1 /proc/uptime)" >>"\$L/marks.txt"
pkill -f "python3 \$P/" 2>/dev/null; pkill -f "\$P/bin/amneziawg-go" 2>/dev/null; pkill -f "http.server --bind 203.0.113.8" 2>/dev/null
ip netns del usite 2>/dev/null; ip netns del ucli 2>/dev/null; ip netns del usnd 2>/dev/null
ip link del usite0 2>/dev/null; ip link del uc0 2>/dev/null; ip link del us0 2>/dev/null
nft delete table inet u_probe 2>/dev/null; nft -f "\$P/probe.nft"
ip netns add usite; ip link add usite0 type veth peer name usite1; ip link set usite1 netns usite
ip addr add 203.0.113.1/24 dev usite0; ip link set usite0 up
ip netns exec usite sh -c "ip addr add \$S1/24 dev usite1; ip addr add \$S2/24 dev usite1; ip link set usite1 up; ip link set lo up; ip route add default via 203.0.113.1"
ip netns exec usite nft -f - <<NFT
table inet cnt {
  chain i {
    type filter hook input priority 0; policy accept;
    ip daddr \$S1 tcp flags syn counter
    ip daddr \$S2 tcp flags syn counter
  }
}
NFT
for s in \$S1 \$S2; do nohup ip netns exec usite python3 -m http.server --bind "\$s" "\$SP" --directory "\$P/site" >/dev/null 2>&1 & done
nohup ip netns exec usite python3 "\$P/echo.py" "\$S2" >/dev/null 2>&1 &
for n in usnd:us:10.250.0 ucli:uc:10.251.0; do
  ns=\${n%%:*}; rest=\${n#*:}; pfx=\${rest%%:*}; net=\${rest#*:}
  ip netns add "\$ns"; ip link add "\${pfx}0" type veth peer name "\${pfx}1"; ip link set "\${pfx}1" netns "\$ns"
  ip addr add "\$net.1/30" dev "\${pfx}0"; ip link set "\${pfx}0" up
  ip netns exec "\$ns" ip addr add "\$net.2/30" dev "\${pfx}1"; ip netns exec "\$ns" ip link set "\${pfx}1" up
  ip netns exec "\$ns" ip link set lo up; ip netns exec "\$ns" ip route add default via "\$net.1"
done
export PATH="\$P/bin:\$PATH"
ip netns exec ucli "\$P/bin/amneziawg-go" ucli0 >/dev/null 2>&1
sleep 0.5
ip netns exec ucli awg setconf ucli0 "\$P/ucli0.conf"
ip netns exec ucli ip addr add "\$(cat "\$P/client-addr")" dev ucli0
ip netns exec ucli ip link set ucli0 up
for a in \$S1 \$S2 $DNSIP; do ip netns exec ucli ip route add "\$a/32" dev ucli0; done
POLL_IDS="\$P/ids" nohup python3 "\$P/poll.py" "\$DUR" >>"\$L/poll.log" 2>&1 &
nohup ip netns exec usnd python3 "\$P/send.py" "\$(cat "\$P/hostip")" "\$(cat "\$P/port")" "\$DUR" >>"\$L/send.log" 2>&1 &
nohup ip netns exec ucli python3 "\$P/fast.py" "\$S1" "\$S2" "\$SP" "\$DUR" "\$P/ucli0.conf" ucli0 >>"\$L/fast.log" 2>&1 &
nohup ip netns exec ucli python3 "\$P/dns.py" $DNSIP "\$DUR" >>"\$L/dns.log" 2>&1 &
echo "\$(date +%s.%N) boot.sh done" >>"\$L/marks.txt"
EOF
  chmod 755 "$P/boot.sh"
  mkdir -p "$P/site" && echo SITE-ANSWER >"$P/site/x"
  cp "$SRC/audit/poll127/poll.py" "$SRC/audit/poll127/fast.py" "$SRC/audit/poll127/send.py" "$SRC/audit/poll127/echo.py" \
     "$SRC/audit/vps127/dns.py" "$P/"
  cat >/etc/systemd/system/awgr127-probe.service <<EOF
[Unit]
Description=AWG Router stage 2.1 part 3 probes (temporary)
DefaultDependencies=no
After=local-fs.target systemd-modules-load.service
Before=docker.service containerd.service network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$P/boot.sh 2700
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
}

check27() {
  local r net g old rt hold=no gf img appimg ok=1
  r=$(docker container inspect -f '{{.State.Running}} {{.HostConfig.RestartPolicy.Name}} {{.Config.Image}}' awg-router-net 2>/dev/null)
  net=$(docker network inspect -f '{{.Driver}} {{.Internal}}' awgr-link 2>/dev/null)
  g=$(in_ns amnezia-awg2 nft list table ip awgr_guard 2>/dev/null | grep -c "rt ip nexthop")
  old=$(in_ns amnezia-awg2 nft list tables 2>/dev/null | tr '\n' ' ')
  rt=$(in_ns awg-router-net nft list table ip awgr 2>/dev/null | grep -c "chain c_link")
  for _ in $(seq 0 90); do docker exec awg-router-net test -s /opt/awgr/awgr-hold.nft 2>/dev/null && { hold=yes; break; }; sleep 1; done
  gf=$([ -f "$DIR/awg-server/data/awgr-guard-awg0.nft" ] && echo yes || echo no)
  appimg=$(docker inspect -f '{{.Config.Image}}' amnezia-awg2 2>/dev/null)
  img=$(docker images --format '{{.Repository}}' | sort -u | tr '\n' ' ')
  res "check27: router=[$r] link=[$net] guard=$g router_rules=$rt router_hold=$hold guard_file=$gf input_tables=[$old] input_image=$appimg images=[$img] input_policy=$(pol) engine=$(eng)"
  [ "${r%% *}" = true ] || ok=0; [ "${net%% *}" = macvlan ] || ok=0; [ "$g" -ge 1 ] || ok=0; [ "$rt" -ge 1 ] || ok=0
  [ "$hold" = yes ] || ok=0
  case "$old" in *"table ip awgr "*) ok=0 ;; esac
  if [ "$MODE" = own ]; then [ "$gf" = yes ] || ok=0; [ "$(pol)" = always ] || ok=0; fi
  if [ "$MODE" = app ]; then [ "$gf" = no ] || ok=0; [ "$(pol)" = no ] || ok=0; fi
  res "check27: $([ "$ok" = 1 ] && echo PASS || echo FAIL)"
}
check26() {
  local r net vol g tab gf lj ok=1
  r=$(docker container inspect awg-router-net >/dev/null 2>&1 && echo there || echo gone)
  net=$(docker network inspect awgr-link >/dev/null 2>&1 && echo there || echo gone)
  vol=$(docker volume inspect awgr-router >/dev/null 2>&1 && echo there || echo gone)
  g=$(in_ns amnezia-awg2 nft list table ip awgr_guard >/dev/null 2>&1 && echo there || echo gone)
  tab=$(in_ns amnezia-awg2 nft list table ip awgr 2>/dev/null | grep -c "chain c_forward")
  gf=$([ -f "$DIR/awg-server/data/awgr-guard-awg0.nft" ] && echo there || echo gone)
  lj=$([ -f "$DIR/data/link.json" ] && echo there || echo gone)
  res "check26: router=$r link=$net volume=$vol guard=$g input_panel_table=$tab guard_file=$gf link.json=$lj input_policy=$(pol) engine=$(eng)"
  for x in "$r" "$net" "$vol" "$g" "$gf" "$lj"; do [ "$x" = gone ] || ok=0; done
  [ "$tab" -ge 1 ] || ok=0
  res "check26: $([ "$ok" = 1 ] && echo PASS || echo FAIL)"
}
update_to() { # $1 branch | release
  local url want t0 rc log t
  if [ "$1" = branch ]; then url="file://$P/branch.tgz"; want=1.27.0; else url="$REL_URL"; want=1.26.0; fi
  t0=$(date +%s)
  AWGR_SRC_URL="$url" timeout 2400 awg-router update </dev/null >"$L/update-$1-$t0.log" 2>&1; rc=$?
  hide_secrets "$DIR"
  tail -n 10 "$L/update-$1-$t0.log" | noip
  t=$(wait_panel "$want" 300) && res "update to $1: rc=$rc in $(( $(date +%s) - t0 ))s, panel $want sees the server after ${t}s more" \
    || res "update to $1: rc=$rc, panel $want NOT up ($(ver))"
}
bench() { # $1 метка: пробы на паузе, 30 с покоя, 120 с замера
  pkill -STOP -f "python3 $P/" 2>/dev/null; pkill -STOP -f "$P/bin/amneziawg-go" 2>/dev/null
  sleep 30
  local where=amnezia-awg2 p t
  docker container inspect awg-router-net >/dev/null 2>&1 && where=awg-router-net
  python3 "$SRC/audit/vps127/proc_sample.py" 120 "$MODE bench $1"
  res "bench $1: memory $(free -m | awk '/Mem:/{print "used " $3 " MB, available " $7 " MB of " $2}')"
  docker stats --no-stream --format '{{.Name}} {{.MemUsage}} cpu {{.CPUPerc}}' | sed "s/^/RESULT $MODE bench $1: container /"
  p=$(pid_of "$where")
  t=$(docker exec awg-router python3 -c 'import subprocess, sys, time
out = []
for _ in range(3):
    t = time.time()
    subprocess.run(["nsenter", "-t", sys.argv[1], "-n", "nft", "list", "table", "ip", "awgr"], capture_output=True)
    out.append(f"{time.time() - t:.3f}")
print(" ".join(out))' "$p")
  res "bench $1: nft list table ip awgr in $where (the panel's nft, 3 times): $t s"
  res "bench $1: lines with networks in the rules: $(docker exec awg-router nsenter -t "$p" -n nft list table ip awgr 2>/dev/null | grep -c '/')"
  pkill -CONT -f "python3 $P/" 2>/dev/null; pkill -CONT -f "$P/bin/amneziawg-go" 2>/dev/null
}
scn() { # $1 сценарий, $2 вид разбора (new | move)
  local name=$1 kind=${2:-new} t0 t
  t0=$(date +%s.%N); mark "scenario $name"
  case "$name" in
    move-up) update_to branch; check27 ;;
    move-down) update_to release; check26 ;;
    engine-go) api POST engine/choose '{"engine": "go"}' 2>&1 | head -c 200; echo ;;
    engine-kernel) api POST engine/choose '{"engine": "kernel"}' 2>&1 | head -c 200; echo ;;
    killinput) kill9 amnezia-awg2 ;;
    killrouter) kill9 awg-router-net ;;
    button) api POST server/restart >/dev/null && echo "restart button: ok" || echo "restart button: error" ;;
    panel) docker restart awg-router >/dev/null ;;
  esac
  sleep 4
  t=$(wait_alive 240) && res "$name: the client reaches SITE2 (${t}s after the action returned + 4)" || {
    res "$name: SITE2 NOT reached in 240s"
    docker ps -a --format '{{.Names}}: {{.Status}}'
    docker logs --since 6m awg-router 2>&1 | grep -v '"GET \|"POST \|"PUT ' | tail -n 30 | cut -c1-300 | noip; }
  sleep 12
  res "$name: input $(cst amnezia-awg2) policy=$(pol); router $(cst awg-router-net); engine=$(eng)"
  window "$t0" "$name" "$kind"
}

case "$STEP" in
pre)
  [ -e "$DIR" ] && { res "pre: $DIR exists - the VPS is not clean, stop"; exit 1; }
  for x in amnezia-awg2 awg-router awg-router-net; do docker container inspect "$x" >/dev/null 2>&1 && { res "pre: container $x exists, stop"; exit 1; }; done
  free=$(df -Pm / | awk 'NR==2{print $4}')
  res "machine: cpu $(nproc), memory $(free -m | awk '/Mem:/{print $2 " MB, available " $7 " MB"}'), free disk ${free} MB, kernel $(uname -r), docker $(docker version -f '{{.Server.Version}}' 2>/dev/null), module amneziawg: $(modinfo -F version amneziawg 2>/dev/null || echo none), loaded: $(grep -c '^amneziawg ' /proc/modules)"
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
  note "client, dead exit (Default, fallback Block), SITE2 → Direct, Russia → Direct, DNS on the server"
  pk=$(api POST users '{"name":"vps-client"}' | jq_py 'd["public_key"]')
  k1=$(docker exec awg-router awg genkey); k2=$(docker exec awg-router awg genkey | docker exec -i awg-router awg pubkey)
  conf=$(printf '[Interface]\nPrivateKey = %s\nAddress = 10.99.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.10:51820\n' "$k1" "$k2")
  body=$(python3 -c 'import json,sys; print(json.dumps({"name": "dead-exit", "config": sys.argv[1], "fallback": "block", "make_default": True}))' "$conf")
  eid=$(api POST upstreams "$body" | jq_py 'd["id"]')
  lid=$(api POST lists "{\"kind\": \"manual\", \"source\": \"$S2/32\", \"name\": \"site2\"}" | jq_py 'd["id"]')
  api POST lists '{"kind":"country","source":"ru"}' >/dev/null || res "prep: list ru failed"
  sleep 45
  api PUT routing "{\"default\": \"up:$eid\", \"rules\": [{\"lists\": [\"$lid\"], \"outbound\": \"direct\"}, {\"lists\": [\"ru\"], \"outbound\": \"direct\", \"enabled\": true}]}" >/dev/null \
    || res "prep: routing failed"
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
  write_boot "$port"
  "$P/boot.sh" 3600
  t=$(wait_alive 90) && res "prep: the client reaches SITE2 (Direct) after ${t}s; SYN to SITE1/SITE2: $(syn1); rules lines with networks: $(in_ns amnezia-awg2 nft list table ip awgr 2>/dev/null | grep -c /)" \
    || { res "prep: the client does NOT reach SITE2"; tail -n 5 "$L/fast.log"; exit 1; }
  sleep 5; dnswin "$(( $(date +%s) - 5 ))" "$(date +%s)" | sed "s/^/RESULT $MODE prep: /"
  syn1 >"$L/syn-base" ;;

branch)  # архив кода ветки с IMAGES на образы ветки в ghcr.io (обновление их скачивает, а не собирает)
  rm -rf "$P/br" && mkdir -p "$P/br/awg-router"
  tar -C "$SRC" --exclude=./audit --exclude=./.github --exclude=./e2e-src -cf - . | tar -C "$P/br/awg-router" -xf -
  printf 'PANEL_IMAGE=%s\nSERVER_IMAGE=%s\n' "$3" "$4" >"$P/br/awg-router/IMAGES"
  tar -C "$P/br" -czf "$P/branch.tgz" awg-router && rm -rf "$P/br"
  res "branch: archive $(du -k "$P/branch.tgz" | cut -f1) KB, version $(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$SRC/app/version.py")" ;;

bench) bench "$3" ;;
engine-is)  # $3 — какой движок у сервера на самом деле (тип awg0 во входе) и что видит панель
  real=$(in_ns amnezia-awg2 ip -d link show awg0 2>/dev/null | grep -oE '^\s+(amneziawg|wireguard|tun)\b' | head -1 | tr -d ' ')
  for _ in $(seq 1 30); do [ "$(eng)" = "$3" ] && break; sleep 2; done
  res "engine: the server's interface is [$real], the panel says [$(eng)], expected [$3]; exits' tunnels: $(in_ns awg-router-net ip -d link show 2>/dev/null | grep -cE '^\s+amneziawg\b') on the module, $(pgrep -fc '^amneziawg-go awgr') on amneziawg-go"
  [ "$(eng)" = "$3" ] && res "engine: PASS" || res "engine: FAIL" ;;
scn) scn "$3" "${4:-new}" ;;

reboot)
  printf 'amnezia-awg2 %s\nawg-router-net %s\n' "$(docker inspect -f '{{.Id}}' amnezia-awg2 2>/dev/null)" \
    "$(docker inspect -f '{{.Id}}' awg-router-net 2>/dev/null)" >"$P/ids"
  pol >"$L/pol-before"
  systemctl enable awgr127-probe.service >/dev/null 2>&1
  res "before reboot: engine=$(eng) input $(cst amnezia-awg2) policy=$(pol); router $(cst awg-router-net) policy=$(pol awg-router-net); panel $(cst awg-router); $(linkstate)"
  mark "reboot in 25 s"
  systemd-run --on-active=25 /bin/systemctl reboot >/dev/null 2>&1 && res "reboot in 25 s" ;;

post)
  while [ "$(cut -d. -f1 /proc/uptime)" -lt 150 ]; do sleep 5; done
  t0=$(awk '/boot.sh start/{t = $1} END {print t}' "$L/marks.txt")
  b0=$(python3 -c "import time; print(time.time() - float(open('/proc/uptime').read().split()[0]))")
  res "after reboot: boot.sh started $(python3 -c "print(round($t0 - $b0, 1))")s after the kernel"
  t=$(wait_panel 1.27.0 300) && res "after reboot: the panel sees the server (looked ${t}s)" || res "after reboot: the panel does NOT see the server"
  t=$(wait_alive 300) && res "after reboot: the client reaches SITE2 (looked ${t}s)" || res "after reboot: SITE2 NOT reached"
  rel() { python3 - "$1" "$t0" <<'PY'
import datetime, sys
s, t0 = sys.argv[1], float(sys.argv[2])
try:
    d = datetime.datetime.fromisoformat(s.replace("Z", "+00:00")[:26] + "+00:00" if "." in s else s.replace("Z", "+00:00"))
    print(f"+{d.timestamp() - t0:.1f}s")
except Exception:
    print("?")
PY
  }
  for c in amnezia-awg2 awg-router-net awg-router; do
    res "after reboot: $c started $(rel "$(docker inspect -f '{{.State.StartedAt}}' "$c" 2>/dev/null)") after boot.sh, policy=$(pol "$c")"
  done
  first=$(awk -v t="$t0" '$1 >= t && $2 == "ALIVE" {print $1; exit}' "$L/fast.log")
  res "after reboot: the client first reached SITE2 +$(python3 -c "print(round(${first:-0} - $t0, 1))")s after boot.sh"
  res "after reboot: input policy before=$(cat "$L/pol-before" 2>/dev/null) now=$(pol); engine=$(eng); $(linkstate)"
  [ "$(cat "$L/pol-before" 2>/dev/null)" = "$(pol)" ] && res "after reboot: policy kept PASS" || res "after reboot: policy kept FAIL"
  [ "$MODE" = app ] && res "after reboot: the gate table $(nft list table inet awgr_gate >/dev/null 2>&1 && echo present || echo none); app-autostart.json: $(cat "$DIR/data/app-autostart.json" 2>/dev/null | head -c 200)"
  docker logs awg-router 2>&1 | grep -iv '"GET \|"POST \|"PUT ' | grep -i "container\|router\|gate\|guard\|link\|rules" | head -15 | cut -c1-250 | noip
  window "$t0" reboot new ;;

leaks)
  read -r b1 b2 <"$L/syn-base" 2>/dev/null; read -r n1 n2 <<<"$(syn1)"
  lk=$(awk '$2 == "LEAK"' "$L/fast.log" | wc -l)
  res "leaks (since the last boot of the site): SYN at SITE1 $(( ${n1:-0} - ${b1:-0} )); SITE1 answers to the client over the whole stand: $lk"
  [ "$lk" = 0 ] && [ "$(( ${n1:-0} - ${b1:-0} ))" = 0 ] && res "leaks: PASS" || res "leaks: FAIL" ;;

clean)
  note "cleanup"
  systemctl disable awgr127-probe.service >/dev/null 2>&1; rm -f /etc/systemd/system/awgr127-probe.service; systemctl daemon-reload
  pkill -f "python3 $P/" 2>/dev/null; pkill -f "$P/bin/amneziawg-go" 2>/dev/null; pkill -f "http.server --bind 203.0.113.8" 2>/dev/null
  ip netns del usite 2>/dev/null; ip netns del ucli 2>/dev/null; ip netns del usnd 2>/dev/null
  ip link del usite0 2>/dev/null; ip link del uc0 2>/dev/null; ip link del us0 2>/dev/null
  nft delete table inet u_probe 2>/dev/null
  if command -v awg-router >/dev/null 2>&1 && [ -d "$DIR" ]; then
    printf 'yes\n1\n1\n' | timeout 600 script -qec "awg-router uninstall" /dev/null >"$L/uninstall.log" 2>&1
    res "clean: uninstall rc=$? $(tail -n 3 "$L/uninstall.log" | tr '\n' ' ' | noip | cut -c1-300)"
  fi
  bash "$SRC/tests/e2e/cleanup.sh" >/dev/null 2>&1
  docker rm -f amnezia-awg2 awg-router-net >/dev/null 2>&1
  nft delete table inet awgr_gate 2>/dev/null
  for i in $(docker images -q 'ghcr.io/r-slashslash/awg-router'); do docker image rm -f "$i" >/dev/null 2>&1; done
  docker image prune -f >/dev/null 2>&1; docker builder prune -af >/dev/null 2>&1
  rm -rf "$P" "$L" "$DIR"
  res "clean: /opt/awg-router $([ -e $DIR ] && echo left || echo gone), containers: [$(docker ps -a --format '{{.Names}}' | tr '\n' ' ')], networks: [$(docker network ls --format '{{.Name}}' | grep -v '^bridge$\|^host$\|^none$' | tr '\n' ' ')], volumes: $(docker volume ls -q | wc -l) (named: [$(docker volume ls -q | grep -vE '^[0-9a-f]{64}$' | tr '\n' ' ')]), free disk $(df -Pm / | awk 'NR==2{print $4}') MB" ;;
*) echo "usage: $0 own|app pre|prep|branch|bench|scn|reboot|post|leaks|clean"; exit 2 ;;
esac

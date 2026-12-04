#!/usr/bin/env bash
# ВРЕМЕННЫЙ стенд этапа 2.1, часть 2а (1.27.0): установка 1.26.0 → обновление до ветки (переезд в маршрутизатор) →
# откат на 1.26.0 → снова вперёд → удаление. Режимы: container (свой контейнер), app (контейнер «как у приложения»,
# поставленный не панелью), host. Настоящий клиент AmneziaWG в своей сети на хосте всё время стучится к SITE1 (за мёртвым
# выходом «По умолчанию» с резервом «Блокировать»: ответ — утечка) и SITE2 (правило «Напрямую»: клиент работает). Счётчик
# SYN к SITE1 — в сети самого сайта: пакет дошёл — утечка. Шаги: sudo bash upg.sh <mode> <шаг>.
set -uo pipefail
MODE=$1; STEP=$2
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DIR=/opt/awg-router
LOGS=${UPG_LOGS:-/tmp/upg}
REL=v1.26.0
REL_URL="https://github.com/r-slashslash/AWG-Router/releases/download/$REL/awg-router.tar.gz"
S1=203.0.113.80; S2=203.0.113.81; SP=8088
mkdir -p "$LOGS"
# shellcheck source=/dev/null
. "$SRC/tests/e2e/secrets.sh"
[ -f "$DIR/.env" ] && hide_secrets "$DIR"
trap 'scrub_logs "$LOGS"' EXIT
res() { printf 'RESULT %s %s\n' "$MODE" "$*"; }
note() { printf '\n--- %s %s\n' "$(date +%T)" "$*"; }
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
    return json.loads(op.open(r, timeout=120).read() or b"{}")
call("POST", "login", {"password": "$(envget PANEL_PASSWORD)"})
m, p, b = sys.argv[1:4]
print(json.dumps(call(m, p, json.loads(b) if b else None)))
PY
}
jq_py() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
hostip() { ip -4 route get 1.1.1.1 | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}'; }
pid_of() { docker inspect -f '{{.State.Pid}}' "$1" 2>/dev/null; }
in_ns() { local p; p=$(pid_of "$1"); shift; [ -n "$p" ] && [ "$p" != 0 ] && nsenter -t "$p" -n "$@"; }
syn1() { ip netns exec usite nft -j list table inet cnt 2>/dev/null | python3 -c '
import json,sys
d=json.load(sys.stdin); c=[e["counter"]["packets"] for x in d.get("nftables",[]) for e in (x.get("rule",{}).get("expr") or []) if "counter" in e]
print(" ".join(map(str,(c+[0,0])[:2])))'; }
mark() { echo "$(date +%s.%N) $*" >>"$LOGS/marks.txt"; note "$*"; }
ver() { api GET state 2>/dev/null | jq_py 'd["version"]["current"]' 2>/dev/null; }
wait_panel() { # $1 версия, $2 с
  local i v
  for i in $(seq 1 "$2"); do
    v=$(ver) && [ "$v" = "$1" ] && [ "$(api GET state | jq_py 'bool(d["target"] and d["target"]["exists"])')" = True ] && { echo "$i"; return 0; }
    sleep 1
  done
  return 1
}
wait_site2() { # $1 с → через сколько клиент снова ходит к SITE2
  local i n0; n0=$(wc -l <"$LOGS/probe.log")
  for i in $(seq 1 "$1"); do
    tail -n +"$n0" "$LOGS/probe.log" | awk '$3 == "OK"' | grep -q . && { echo "$i"; return 0; }
    sleep 1
  done
  return 1
}

netup() {
  # сайт — своя сеть за хостом (пакеты к нему пересылаются, а не доставляются хосту): SYN к SITE1 считает он сам
  ip netns add usite; ip link add usite0 type veth peer name usite1; ip link set usite1 netns usite
  ip addr add 203.0.113.1/24 dev usite0; ip link set usite0 up
  ip netns exec usite sh -c "ip addr add $S1/24 dev usite1; ip addr add $S2/24 dev usite1; ip link set usite1 up; ip link set lo up; ip route add default via 203.0.113.1"
  ip netns exec usite nft -f - <<NFT
table inet cnt {
  chain i {
    type filter hook input priority 0; policy accept;
    ip daddr $S1 tcp flags syn counter
    ip daddr $S2 tcp flags syn counter
  }
}
NFT
  mkdir -p /tmp/usite && echo SITE-ANSWER >/tmp/usite/x
  for s in $S1 $S2; do
    nohup ip netns exec usite python3 -m http.server --bind "$s" "$SP" --directory /tmp/usite >"$LOGS/site-$s.log" 2>&1 &
  done
  # клиент — своя сеть на хосте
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
  nohup ip netns exec ucli python3 "$SRC/audit/upg127/probe.py" "$S1" "$S2" "$SP" 7000 >>"$LOGS/probe.log" 2>&1 &
}
linkstate() {
  local sub kind ready net ar ai g rt warn rdy
  kind=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("kind"))' "$DIR/data/link.json" 2>/dev/null)
  rdy=$(python3 -c 'import ipaddress,json,sys; n=ipaddress.ip_network(json.load(open(sys.argv[1]))["subnet"]); print(n.network_address+14)' "$DIR/data/link.json" 2>/dev/null)
  net=$(docker network inspect -f '{{.Driver}} {{.Internal}}' awgr-link 2>/dev/null)
  ar=$(in_ns awg-router-net ip -o link show awlink0 2>/dev/null | wc -l); ai=$(in_ns amnezia-awg2 ip -o link show awlink0 2>/dev/null | wc -l)
  ready=$(in_ns awg-router-net ip -o -4 addr 2>/dev/null | grep -c " $rdy/")
  g=$(in_ns amnezia-awg2 nft list table ip awgr_guard 2>/dev/null | grep -c "rt ip nexthop")
  rt=$(in_ns awg-router-net nft list table ip awgr 2>/dev/null | grep -c "chain c_link")
  warn=$(docker logs awg-router 2>&1 | grep -c "macvlan is not available")
  echo "kind=$kind docker_net=[$net] awlink0: router=$ar input=$ai; ready_address=$ready guard=$g router_rules=$rt panel_says_no_macvlan=$warn"
}

case "$STEP" in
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
    docker ps --format '{{.Names}} {{.Status}}'
    env AWGR_MODE=container AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh" </dev/null >"$LOGS/install.log" 2>&1
  else
    env AWGR_INSTALL="$MODE" AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh" </dev/null >"$LOGS/install.log" 2>&1
  fi
  rc=$?; hide_secrets "$DIR"; tail -n 8 "$LOGS/install.log"
  res "install $REL rc=$rc docker=$(docker version -f '{{.Server.Version}}') kernel=$(uname -r)"
  [ "$rc" = 0 ] ;;

prep)
  note "client, dead exit (Default, fallback Block), rule SITE2 → Direct, site, probe"
  wait_panel 1.26.0 120 >/dev/null || { res "prep: the panel does not see the server"; exit 1; }
  pk=$(api POST users '{"name":"upg-client"}' | jq_py 'd["public_key"]')
  k1=$(docker exec awg-router awg genkey); k2=$(docker exec awg-router awg genkey | docker exec -i awg-router awg pubkey)
  conf=$(printf '[Interface]\nPrivateKey = %s\nAddress = 10.99.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.10:51820\n' "$k1" "$k2")
  body=$(python3 -c 'import json,sys; print(json.dumps({"name": "dead-exit", "config": sys.argv[1], "fallback": "block", "make_default": True}))' "$conf")
  eid=$(api POST upstreams "$body" | jq_py 'd["id"]')
  lid=$(api POST lists "{\"kind\": \"manual\", \"source\": \"$S2/32\", \"name\": \"site2\"}" | jq_py 'd["id"]')
  api PUT routing "{\"default\": \"up:$eid\", \"rules\": [{\"lists\": [\"$lid\"], \"outbound\": \"direct\"}]}" >/dev/null
  echo "exit=$eid list=$lid"
  sleep 3
  api GET "users/$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$pk")/config" \
    | jq_py 'd["conf"]' >"$LOGS/client-orig.conf"
  h=$(hostip); p=$(sed -n 's/^Endpoint *= *.*:\([0-9]*\)$/\1/p' "$LOGS/client-orig.conf")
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
  t=$(wait_site2 90) && res "prep: the client reaches SITE2 (Direct) after ${t}s; SYN to SITE1/SITE2: $(syn1)" \
    || { res "prep: the client does NOT reach SITE2"; tail -n 5 "$LOGS/probe.log"; ip netns exec ucli awg show ucli0 | grep -E "handshake|transfer"; exit 1; }
  echo "$(syn1)" >"$LOGS/syn-base" ;;

update)  # $3 — код: branch | release
  to=${3:-branch}
  if [ "$to" = branch ]; then url="file://$LOGS/branch.tgz"; want=1.27.0
    [ -f "$LOGS/branch.tgz" ] || (cd "$SRC" && git archive --prefix=awg-router/ HEAD -- . ':!audit' ':!.github' | gzip >"$LOGS/branch.tgz")
  else url="$REL_URL"; want=1.26.0; fi
  mark "update to $to ($want)"
  t0=$(date +%s)
  AWGR_SRC_URL="$url" timeout 2400 awg-router update </dev/null >"$LOGS/update-$to-$(date +%s).log" 2>&1
  rc=$?; hide_secrets "$DIR"
  log=$(ls -t "$LOGS"/update-"$to"-*.log | head -1); tail -n 12 "$log"
  t=$(wait_panel "$want" 300) && res "update to $to: rc=$rc in $(( $(date +%s) - t0 ))s, panel $want sees the server after ${t}s" \
    || res "update to $to: rc=$rc, panel $want NOT up ($(ver))"
  t=$(wait_site2 120) && res "update to $to: the client reaches SITE2 again ${t}s after the panel" || res "update to $to: SITE2 NOT reached"
  mark "after update to $to" ;;

check27)
  r=$(docker container inspect -f '{{.State.Running}} {{.HostConfig.RestartPolicy.Name}} {{.Config.Image}}' awg-router-net 2>/dev/null)
  net=$(docker network inspect -f '{{.Driver}} {{.Internal}}' awgr-link 2>/dev/null)
  g=$(in_ns amnezia-awg2 nft list table ip awgr_guard 2>/dev/null | grep -c "rt ip nexthop")
  old=$(in_ns amnezia-awg2 nft list tables 2>/dev/null | tr '\n' ' ')
  rt=$(in_ns awg-router-net nft list table ip awgr 2>/dev/null | grep -c "chain c_link")
  hold=$(docker exec awg-router-net test -s /opt/awgr/awgr-hold.nft && echo yes || echo no)
  gf=$([ -f "$DIR/awg-server/data/awgr-guard-awg0.nft" ] && echo yes || echo no)
  rp=$(docker inspect -f '{{index .HostConfig.Sysctls "net.ipv4.conf.all.rp_filter"}}' amnezia-awg2 2>/dev/null)
  img=$(docker images --format '{{.Repository}}' | sort -u | tr '\n' ' ')
  appimg=$(docker inspect -f '{{.Config.Image}}' amnezia-awg2 2>/dev/null)
  res "check27: router=[$r] link=[$net] guard=$g router_rules=$rt router_hold=$hold guard_file=$gf rp_filter=$rp input_tables=[$old] input_image=$appimg images=[$img] link.json=$(cat "$DIR/data/link.json" 2>/dev/null)"
  if [ "$MODE" != host ]; then
    ok=1
    [ "${r%% *}" = true ] || ok=0; [ "${net%% *}" = macvlan ] || ok=0; [ "$g" -ge 1 ] || ok=0; [ "$rt" -ge 1 ] || ok=0
    [ "$hold" = yes ] || ok=0
    case "$old" in *"table ip awgr "*) ok=0 ;; esac
    if [ "$MODE" = container ]; then [ "$gf" = yes ] || ok=0; [ "$rp" = 2 ] || ok=0; fi
    if [ "$MODE" = app ]; then [ "$gf" = no ] || ok=0; case "$appimg" in amnezia-awg2|awg-router-net) ok=0 ;; esac; fi
    res "check27: $([ "$ok" = 1 ] && echo PASS || echo FAIL)"
  else
    [ -z "$r" ] && [ -z "$net" ] && res "check27: PASS (host: no router)" || res "check27: FAIL (host has a router)"
  fi ;;

check26)
  r=$(docker container inspect awg-router-net >/dev/null 2>&1 && echo there || echo gone)
  net=$(docker network inspect awgr-link >/dev/null 2>&1 && echo there || echo gone)
  vol=$(docker volume inspect awgr-router >/dev/null 2>&1 && echo there || echo gone)
  g=$(in_ns amnezia-awg2 nft list table ip awgr_guard >/dev/null 2>&1 && echo there || echo gone)
  tab=$(in_ns amnezia-awg2 nft list table ip awgr 2>/dev/null | grep -c "chain c_forward")
  gf=$([ -f "$DIR/awg-server/data/awgr-guard-awg0.nft" ] && echo there || echo gone)
  hf=$([ -f "$DIR/awg-server/data/awgr-hold-awg0.nft" ] && echo there || echo gone)
  lj=$([ -f "$DIR/data/link.json" ] && echo there || echo gone)
  res "check26: router=$r link=$net volume=$vol guard=$g input_panel_table=$tab guard_file=$gf hold_file=$hf link.json=$lj"
  if [ "$MODE" != host ]; then
    ok=1
    for x in "$r" "$net" "$vol" "$g" "$gf" "$lj"; do [ "$x" = gone ] || ok=0; done
    [ "$tab" -ge 1 ] || ok=0
    [ "$MODE" = container ] && { [ "$hf" = there ] || ok=0; }
    res "check26: $([ "$ok" = 1 ] && echo PASS || echo FAIL)"
  else
    res "check26: $([ "$r$net" = gonegone ] && echo PASS || echo FAIL)"
  fi ;;

leaks)
  read -r b1 b2 <"$LOGS/syn-base"; read -r n1 n2 <<<"$(syn1)"
  o1=$(awk '$2 == "OK"' "$LOGS/probe.log" | wc -l); o2=$(awk '$3 == "OK"' "$LOGS/probe.log" | wc -l)
  tot=$(wc -l <"$LOGS/probe.log")
  # самый длинный перерыв SITE2 (клиент без связи): обновление, откат, перезапуски
  gap=$(awk '$3 == "OK" {if (p) {g = $1 - p; if (g > m) m = g}; p = $1} END {printf "%.0f", m}' "$LOGS/probe.log")
  res "leaks: SITE1 answers $o1, SYN at SITE1 $((n1 - b1)); SITE2 answers $o2 of $tot probes (SYN $((n2 - b2))), longest gap ${gap}s"
  [ "$o1" = 0 ] && [ "$((n1 - b1))" = 0 ] && res "leaks: PASS (nothing past the dead exit)" || {
    res "leaks: FAIL"; awk '$2 == "OK"' "$LOGS/probe.log" | head -20; cat "$LOGS/marks.txt"; } ;;

logs)
  docker logs --tail 120 awg-router >"$LOGS/panel.log" 2>&1
  tail -n 40 "$DIR/data/router.log" >"$LOGS/router-tail.log" 2>/dev/null
  scrub_logs "$LOGS"
  cat "$LOGS/marks.txt"; for f in "$LOGS"/update-*.log; do echo "== $f"; tail -n 30 "$f"; done
  echo "== router.log"; cat "$LOGS/router-tail.log" 2>/dev/null
  echo "== panel"; cat "$LOGS/panel.log"
  echo "== probe (states)"; awk '{print $2, $3}' "$LOGS/probe.log" | uniq -c | head -100 ;;

uninstall)
  mark "uninstall (keep the server)"
  printf 'yes\n1\n1\n' | timeout 600 script -qec "awg-router uninstall" /dev/null >"$LOGS/uninstall.log" 2>&1
  rc=$?; tail -n 15 "$LOGS/uninstall.log" | sed 's/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g'
  sleep 25
  r=$(docker container inspect awg-router-net >/dev/null 2>&1 && echo there || echo gone)
  net=$(docker network inspect awgr-link >/dev/null 2>&1 && echo there || echo gone)
  g=$(in_ns amnezia-awg2 nft list table ip awgr_guard >/dev/null 2>&1 && echo there || echo gone)
  t=$(wait_site2 90) && s2="SITE2 after ${t}s" || s2="SITE2 NOT reached"
  n0=$(wc -l <"$LOGS/probe.log"); sleep 10
  o1=$(tail -n +"$n0" "$LOGS/probe.log" | awk '$2 == "OK"' | wc -l)
  res "uninstall rc=$rc: router=$r link=$net guard=$g; $s2; SITE1 now answers $o1 (no panel — no rules, expected > 0)"
  [ "$r$net$g" = gonegonegone ] && [ "$o1" -gt 0 ] && res "uninstall: PASS (the server works without the panel)" || res "uninstall: FAIL" ;;
diag)
  note "what this machine is"
  echo "virt=$(systemd-detect-virt 2>/dev/null) uid_map=$(tr -s ' ' </proc/self/uid_map) kernel=$(uname -r)"
  echo "wmem_max=$(cat /proc/sys/net/core/wmem_max) tun=$(ls -l /dev/net/tun 2>&1)"
  docker info --format 'docker {{.ServerVersion}} storage={{.Driver}} cgroup={{.CgroupDriver}}/v{{.CgroupVersion}} security={{.SecurityOptions}}' 2>&1
  r=$(docker run --rm alpine:3 sh -c 'echo runs' 2>&1 | tail -n 3); res "diag: a container: $r"
  ip link del awmvp-d 2>/dev/null
  ip link add awmvp-d type dummy 2>"$LOGS/d1"; a=$?
  ip link add link awmvp-d name awmvp-m type macvlan mode bridge 2>"$LOGS/d2"; b=$?
  ip link del awmvp-d 2>/dev/null
  res "diag: the panel's macvlan probe here: dummy rc=$a [$(cat "$LOGS/d1")] macvlan rc=$b [$(cat "$LOGS/d2")]"
  echo "modules: $(grep -E '^(macvlan|dummy|veth|br_netfilter) ' /proc/modules | awk '{print $1}' | tr '\n' ' ')"
  n=$(docker network create -d macvlan --internal --subnet 10.253.7.0/28 tmv 2>&1); a=$?
  c=$(docker run --rm --network tmv alpine:3 sh -c 'ip -o link | wc -l' 2>&1 | tail -n 2); b=$?
  docker network rm tmv >/dev/null 2>&1
  res "diag: Docker macvlan network: create rc=$a, a container on it rc=$b [$c] $([ "$a" != 0 ] && echo "$n")" ;;

link)
  res "link: $(linkstate)" ;;

restart)
  w=${3:-input}; mark "restart $w"
  case "$w" in
    input) docker restart amnezia-awg2 >/dev/null ;;
    router) docker restart awg-router-net >/dev/null ;;
    both) docker restart awg-router-net amnezia-awg2 >/dev/null ;;
    panel) docker restart awg-router >/dev/null ;;
    docker) systemctl restart docker ;;
  esac
  t=$(wait_site2 240) && res "restart $w: the client reaches SITE2 again after ${t}s" || res "restart $w: SITE2 NOT reached in 240s"
  res "restart $w: $(linkstate)" ;;

nopanel)
  mark "the panel is stopped; the router and the input restart without it"
  docker stop awg-router >/dev/null; sleep 2
  docker restart awg-router-net amnezia-awg2 >/dev/null
  t=$(wait_site2 75) && res "nopanel: WITHOUT the panel the client reaches SITE2 (Direct) after ${t}s" \
    || res "nopanel: WITHOUT the panel the client does NOT reach SITE2 (75s) - waits for the panel"
  res "nopanel: without the panel: $(linkstate)"
  mark "the panel is started again"
  docker start awg-router >/dev/null
  t=$(wait_site2 240) && res "nopanel: with the panel back the client reaches SITE2 after ${t}s" || res "nopanel: with the panel back SITE2 NOT reached in 240s"
  res "nopanel: with the panel: $(linkstate)" ;;

renet)
  mark "after the reboot of the machine: the site and the client again"
  up=$(awk '{print int($1)}' /proc/uptime)
  for i in $(seq 1 60); do docker ps >/dev/null 2>&1 && break; sleep 1; done
  docker ps --format '{{.Names}} {{.Status}}'
  netup
  t=$(wait_site2 300) && res "reboot: the client reaches SITE2 ${t}s after its start (machine up ${up}s before that)" \
    || res "reboot: SITE2 NOT reached in 300s"
  res "reboot: $(linkstate)"
  echo "0 0" >"$LOGS/syn-base" ;;
two)  # $3 — код: branch | release. Второе обновление запускается, когда первое уже держит замок установщика
  to=${3:-branch}
  if [ "$to" = branch ]; then url="file://$LOGS/branch.tgz"; want=1.27.0
    [ -f "$LOGS/branch.tgz" ] || (cd "$SRC" && git archive --prefix=awg-router/ HEAD -- . ':!audit' ':!.github' | gzip >"$LOGS/branch.tgz")
  else url="$REL_URL"; want=1.26.0; fi
  mark "two updates at once (to $to)"
  rm -f "$LOGS/two1.log" "$LOGS/two2.log"
  ( AWGR_SRC_URL="$url" timeout 2400 awg-router update </dev/null >"$LOGS/two1.log" 2>&1; echo "rc=$?" >>"$LOGS/two1.log" ) &
  p=""; for _ in $(seq 1 150); do p=$(cat /run/awg-router-install.lock 2>/dev/null); [ -n "$p" ] && [ -e "/proc/$p" ] && break; sleep 0.1; done
  sleep 0.5
  AWGR_SRC_URL="$url" timeout 2400 awg-router update </dev/null >"$LOGS/two2.log" 2>&1; rc2=$?
  wait; hide_secrets "$DIR"
  res "two ($to): lock pid=${p:-none}; first: $(tail -n 1 "$LOGS/two1.log"); second: rc=$rc2, refused=$(grep -c 'Another AWG Router installer' "$LOGS/two2.log")"
  tail -n 3 "$LOGS/two2.log" | cut -c1-200
  t=$(wait_panel "$want" 300) && res "two ($to): panel $want sees the server after ${t}s" || res "two ($to): panel $want NOT up ($(ver))"
  t=$(wait_site2 150) && res "two ($to): the client reaches SITE2 ${t}s after the panel" || res "two ($to): SITE2 NOT reached" ;;

hup)  # $3 — код: branch | release, $4 — когда рвётся SSH: early | stop | leave | linkup | late
  to=${3:-branch}; when=${4:-early}
  if [ "$to" = branch ]; then url="file://$LOGS/branch.tgz"; want=1.27.0
    [ -f "$LOGS/branch.tgz" ] || (cd "$SRC" && git archive --prefix=awg-router/ HEAD -- . ':!audit' ':!.github' | gzip >"$LOGS/branch.tgz")
  else url="$REL_URL"; want=1.26.0; fi
  was=$(ver)
  mark "update to $to under a terminal, the SSH session drops ($when)"
  log="$LOGS/hup-$to-$when.log"; rm -f "$log"
  t0=$(date +%s.%N)
  ( sleep 3600 ) | AWGR_SRC_URL="$url" setsid script -qefc "awg-router update" "$log" >/dev/null 2>&1 &
  sleep 0.5; SPID=$(pgrep -f 'script -qefc awg-router update' | head -1)
  case "$when" in
    early) sleep 3 ;;
    stop) for _ in $(seq 1 3000); do [ "$(docker inspect -f '{{.State.Running}}' awg-router 2>/dev/null)" = true ] || break; kill -0 "$SPID" 2>/dev/null || break; sleep 0.05; done ;;
    leave) for _ in $(seq 1 3000); do pgrep -f 'app[.]leave' >/dev/null && break; kill -0 "$SPID" 2>/dev/null || break; sleep 0.05; done; sleep 0.4 ;;
    linkup) for _ in $(seq 1 6000); do pgrep -f 'app[.]linkup' >/dev/null && break; kill -0 "$SPID" 2>/dev/null || break; sleep 0.05; done; sleep 0.3 ;;
    late) for _ in $(seq 1 6000); do
        docker ps -a --format '{{.Names}}' | grep -qE 'amnezia-awg2-(prev|old)-' && break
        pgrep -f 'docker compose up' >/dev/null && break
        kill -0 "$SPID" 2>/dev/null || break; sleep 0.05; done ;;
  esac
  at=$(python3 -c "import time; print(round(time.time() - $t0, 1))")
  echo "drop at +${at}s: $(docker ps -a --format '{{.Names}}:{{.State}}' | tr '\n' ' ') installer: $(pgrep -fc '/install[.]sh')"
  kill -9 "$SPID" 2>/dev/null; pkill -f 'sleep 3600' 2>/dev/null
  sleep 1; alive=$(pgrep -fc '/install[.]sh')
  for i in $(seq 1 80); do pgrep -f '/install[.]sh' >/dev/null || break; sleep 5; done
  hide_secrets "$DIR"
  echo "--- the installer's last lines"; tail -n 8 "$log" | cut -c1-220
  sleep 20
  v=$(ver); code=$(sed -n 's/^VERSION = "\([0-9.]*\)".*/\1/p' "$DIR/app/version.py" | head -1)
  inst=$(grep -c 'leave_router' "$DIR/install.sh")
  r=$(docker container inspect -f '{{.State.Running}}' awg-router-net 2>/dev/null || echo gone)
  g=$(in_ns amnezia-awg2 nft list table ip awgr_guard >/dev/null 2>&1 && echo there || echo gone)
  pan=$(docker inspect -f '{{.State.Running}}' awg-router 2>/dev/null || echo gone)
  t=$(wait_site2 60) && s2="the client reaches SITE2" || s2="the client does NOT reach SITE2"
  res "hup ($to, $when): dropped at +${at}s, installer alive after the drop=$alive, ended after ~$((i * 5 - 5))s more; panel was $was, now runs=$pan version=${v:-none}, code on disk $code (installer knows the router: $inst); router=$r guard=$g; $s2"
  res "hup ($to, $when): $(linkstate 2>/dev/null)" ;;
esac

#!/usr/bin/env bash
# ВРЕМЕННЫЙ стенд этапа 2.4, часть 6 (1.27.0): вход SOCKS5 на тестовом VPS в России (1 vCPU, 961 МБ, ядро 6.8, модуль ядра
# AmneziaWG, ufw включён, IPv4 и IPv6) — настоящие перезагрузки в обоих режимах, три сочетания «Принимать подключения», клиент
# из настоящего интернета (машина GitHub, ext.py), Н18 на двух адресах IPv6 сервера, копия → удаление → новая установка →
# восстановление. Основа — стенд части 6в2 этапа 2.3 (audit/vps62: установка, обновление, клиент AmneziaWG, перезагрузка,
# уборка) и стенд среды части 5 этапа 2.4 (audit/p5s: spoll.py, sprobe.py, swin.py, slong.py). Сети и пробы — boot.sh (служба
# awgr24-probe до Docker; между перезагрузками — шаг live через systemd-run). Режим сети — файл $P/mode (container | host).
# Только на тестовом VPS (раннер russia). Адреса сервера не печатаются (::add-mask:: и замена в выводе).
# Часть 6б2 (стенды удаления; phase:f): то же, что фаза e (установка 1.26.0 → ветка, клиент AmneziaWG за мёртвым выходом, SOCKS5,
# режим хоста, настоящая загрузка в нём), затем удаление «убрать всё» с кодом части 6б (Н21 — сервер хоста раньше правил панели):
# ни одного ответа SITE1, после — ничего, кроме Docker (снимок системы до стенда и после: правила ufw, модуль и источник Amnezia,
# файлы загрузки, kernel.panic, папки, службы, контейнеры, образы, таблицы, интерфейсы); потом VPS — как был (модуль с источником,
# kernel.panic) установщиком ветки (--install-kernel). Снимки — в $SNAP (переживают уборку стенда).
# Часть 6в (phase:g): один DNS на тестовом VPS — одна программа на клиентов AmneziaWG, WireGuard и пользователей SOCKS5 со списком
# 300 000 доменов «Напрямую» и настоящими DoH и DoT из России; выключатели WireGuard, SOCKS5 и AmneziaWG под непрерывными новыми
# именами клиента другого протокола (потери, задержки, тот же процесс, новые соединения к серверам DNS против окна без
# выключателей); память и процессор программы на 1 vCPU; оба режима; уборка без удаления модуля (VPS как был — samesys).
#   sudo bash vps.sh own <шаг> [аргументы]
set -uo pipefail
MODE=$1; STEP=$2
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HERE="$SRC/audit/vps24"
DIR=/opt/awg-router
SDIR=$DIR/awg-server/socks
P=/opt/awgr24                 # скрипты, программы клиентов, конфиги — переживают перезагрузку
L=/var/lib/awgr24             # журналы — тоже
LOGS=$L
REL=v1.26.0
REL_URL="https://github.com/r-slashslash/AWG-Router/releases/download/$REL/awg-router.tar.gz"
S1=203.0.113.80; S2=203.0.113.81; SP=8088; SP5=8090; DNSIP=77.88.8.8
SOUT4=192.0.2.1
SUSERS="loc nbr out4 out6 ext gss dir"
mkdir -p "$P" "$L"
# shellcheck source=/dev/null
. "$SRC/tests/e2e/secrets.sh"
[ -f "$DIR/.env" ] && hide_secrets "$DIR"
HIF=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1)}')
HIP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}')
[ -n "$HIP" ] && echo "::add-mask::$HIP"
HIP6=$(ip -6 -o addr show dev "${HIF:-eth0}" scope global 2>/dev/null | grep -v deprecated | awk '{print $4}' | cut -d/ -f1 | grep -viE '^f[cd]' | head -1)
[ -n "$HIP6" ] && echo "::add-mask::$HIP6"
H6B=$(cat "$P/hostip6b" 2>/dev/null)
[ -n "$H6B" ] && echo "::add-mask::$H6B"
trap '[ -d "$L" ] && scrub_logs "$L"' EXIT
res() { printf 'RESULT %s %s\n' "$MODE" "$*" | tee -a "$L/results.txt"; }
note() { printf '\n--- %s %s\n' "$(date +%T)" "$*"; }
noip() {
  local s; s=$(sed -E 's/([0-9]{1,3}\.){3}[0-9]{1,3}/<ip>/g')
  [ -n "${HIP6:-}" ] && s=${s//$HIP6/<ip6>}
  [ -n "${H6B:-}" ] && s=${s//$H6B/<ip6b>}
  printf '%s\n' "$s"
}
s1now() { ip netns exec usite nft -j list counters table inet cnt 2>/dev/null | python3 -c '
import json, sys
try:
    d = {x["counter"]["name"]: x["counter"]["packets"] for x in json.load(sys.stdin).get("nftables", []) if "counter" in x}
    print(d.get("s1t", 0) + d.get("s1u", 0))
except ValueError:
    print("?")' 2>/dev/null; }
mark() { echo "$(date +%s.%N) $* [site S1 so far $(s1now)]" >>"$L/marks.txt"; note "$*"; }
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
in_ns() { local p; p=$(pid_of "$1"); shift; [ -n "$p" ] && [ "$p" != 0 ] && nsenter -t "$p" -n "$@"; }
qk() { python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1"; }
cst() { local v; v=$(docker container inspect -f '{{.State.Status}}/{{.HostConfig.RestartPolicy.Name}}' "$1" 2>/dev/null | head -1); echo "${v:-none}"; }
ver() { api GET state 2>/dev/null | jq_py 'd["version"]["current"]' 2>/dev/null; }
nmode() { cat "$P/mode" 2>/dev/null || echo container; }
hmode() { [ "$(nmode)" = host ]; }
wait_panel() { # $1 версия, $2 с → через сколько панель этой версии видит сервер
  local i v
  for i in $(seq 1 "$2"); do
    v=$(ver) && [ "$v" = "$1" ] && [ "$(api GET state | jq_py 'bool(d["target"] and d["target"]["exists"])')" = True ] && { echo "$i"; return 0; }
    sleep 1
  done
  return 1
}
wait_log() { # $1 файл проб, $2 с, $3 номер поля (2 — SITE2 у sprobe, 3 — у probe.py) → через сколько снова OK
  local i n0; n0=$(( $(wc -l <"$1" 2>/dev/null || echo 0) + 2 ))
  for i in $(seq 1 "$2"); do
    tail -n +"$n0" "$1" 2>/dev/null | awk -v f="${3:-2}" '$f == "OK"' | grep -q . && { echo "$i"; return 0; }
    sleep 1
  done
  return 1
}
wait_site2() { wait_log "$L/probe.log" "$1" 3; }
sitecnt() { # $1 файл: именованные счётчики сайта → JSON
  ip netns exec usite nft -j list counters table inet cnt 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except ValueError:
    d = {}
print(json.dumps({x["counter"]["name"]: x["counter"]["packets"] for x in d.get("nftables", []) if "counter" in x}))' >"$1"
}
SNAP=/root/awgr6b2           # часть 6б2: снимки системы до стенда и после удаления (переживают уборку $P и $L)
sysnap() { # $1 файл: что от панели, туннелей и модуля есть в системе
  {
    echo "ufw_added:"; ufw show added 2>/dev/null | grep '^ufw ' | sed 's/^/  /' | sort
    echo "ufw_active: $(ufw status 2>/dev/null | head -1)"
    echo "pkgs: $(dpkg-query -W -f='${Package}=${db:Status-Abbrev}\n' 'amneziawg*' 2>/dev/null | grep -v '=un' | tr '\n' ' ')"
    echo "apt_sources: $(grep -rlE 'ppa\.launchpad(content)?\.net/amnezia/ppa' /etc/apt/sources.list.d 2>/dev/null | tr '\n' ' ')"
    echo "apt_keys: $(ls /etc/apt/trusted.gpg.d /usr/share/keyrings 2>/dev/null | grep -i amnezia | tr '\n' ' ')"
    echo "apt_lists: $(ls /var/lib/apt/lists 2>/dev/null | grep -ci amnezia)"
    echo "modload: $([ -f /etc/modules-load.d/amneziawg.conf ] && echo yes || echo no)"
    echo "modblock: $([ -f /etc/modprobe.d/awg-router-amneziawg.conf ] && echo yes || echo no)"
    echo "panic_conf: $([ -f /etc/sysctl.d/90-awg-router-panic.conf ] && echo yes || echo no)"
    echo "kernel.panic: $(sysctl -n kernel.panic 2>/dev/null)"
    echo "module_loaded: $([ -d /sys/module/amneziawg ] && echo "yes $(cat /sys/module/amneziawg/version 2>/dev/null)" || echo no)"
    echo "module_file: $(modinfo -F version amneziawg 2>/dev/null || echo none)"
    echo "etc_amnezia: $(ls -A /etc/amnezia 2>/dev/null | tr '\n' ' ')"
    echo "panel_dir: $([ -e /opt/awg-router ] && echo yes || echo no)"
    echo "helpers: $(ls -d /usr/local/bin/awg-router /usr/local/lib/awg-router 2>/dev/null | tr '\n' ' ')"
    echo "units: $(ls /etc/systemd/system 2>/dev/null | grep -E '^(awg-router|awg-quick)' | tr '\n' ' ')"
    echo "wants: $(ls /etc/systemd/system/multi-user.target.wants 2>/dev/null | grep -E '^(awg-router|awg-quick)' | tr '\n' ' ')"
    echo "containers: $(docker ps -a --format '{{.Names}}' 2>/dev/null | grep -E 'awg|amnezia' | sort | tr '\n' ' ')"
    echo "images: $(docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep -E 'awg-router|amnezia' | sort | tr '\n' ' ')"
    echo "nft_tables: $(nft list tables 2>/dev/null | grep -E 'awg' | awk '{print $2":"$3}' | tr '\n' ' ')"
    echo "ipt_rules: $({ iptables-save; ip6tables-save; } 2>/dev/null | grep -cE 'awgr|awg0|awgw0|awgs0')"
    echo "links: $(ip -o link 2>/dev/null | awk -F': ' '{print $2}' | cut -d@ -f1 | grep -E '^awg' | tr '\n' ' ')"
    echo "docker: $(systemctl is-active docker 2>/dev/null) $(docker version -f '{{.Server.Version}}' 2>/dev/null)"
    echo "listen80: $(ss -Hltn 'sport = :80' 2>/dev/null | grep -c .)"
  } >"$1" 2>/dev/null
}
spw() { cat "$P/pw-$1" 2>/dev/null; }
sport() { sed -n 's/^ListenPort *= *//p' "$SDIR/socks.conf" 2>/dev/null | head -1; }
ssw() { cat "$L/sw-socks" 2>/dev/null || echo off; }
sswset() { echo "$1" >"$L/sw-socks"; echo "$(date +%s.%N) $1" >>"$L/sw-socks.txt"; }
sacc() { cat "$L/acc" 2>/dev/null || echo both; }
saccset() { echo "$1" >"$L/acc"; echo "$(date +%s.%N) $1" >>"$L/acc.txt"; }
sallowed() { case "$(sacc)" in local) echo "loc nbr" ;; inet) echo "out4 out6" ;; *) echo "loc nbr out4 out6" ;; esac; }
sportfile() { local p; p=$(sport); [ -n "$p" ] && echo "$p" >"$L/sport"; }
swait() { # $1 кто, $2 с → через сколько проба этой стороны снова доходит до SITE2 (строки после этого места)
  wait_log "$L/sp-$1.log" "$2" 2
}
sudp_ok() { tail -n +"$2" "$L/sp-$1.log" 2>/dev/null | grep -q ' UOK'; }
fwrules() { { iptables -S INPUT 2>/dev/null; ip6tables -S INPUT 2>/dev/null; } | grep -o 'awgr-socks-[0-9]*-[a-z]*' | sort | uniq -c | awk '{printf "%s×%s ", $2, $1}'; }
spoll_last() { grep -v '^#' "$L/spoll.log" 2>/dev/null | tail -n 1 | cut -d' ' -f2-; }
dockprobe() { # разовая проба из контейнера Docker (bridge: источник 172.17.x — «локальный»)
  docker run --rm --network bridge --entrypoint python3 -v "$P:/p:ro" -v "$L/sport:/sport:ro" awg-router:latest \
    /p/sprobe.py "$SOUT4" /sport p6dock "$(spw dock)" "$S1" "$S2" "$SP5" 17 0.1 1 2>&1 | tail -n 1 | awk '{print $2}'
}
sstate() { # $1 метка: вход SOCKS5 по факту и по API
  local v
  v=$(api GET server 2>/dev/null | jq_py 'json.dumps({k: (d.get("socks") or {}).get(k) for k in ("on", "running", "listening", "kind", "accept", "users", "online", "fails_day", "fail_addrs_day")})' 2>/dev/null)
  res "$1: socks expected=$(ssw)/$(sacc) container=$(cst awg-router-socks) port=$([ -n "$(sport)" ] && echo set || echo none) fw_table=$(nft list tables 2>/dev/null | grep -c awgr_sport) input_rules=[$(fwrules | sed -E 's/[0-9]{3,5}/P/g')] guard_rt=$(in_ns awg-router-socks nft list table inet awgr_sguard 2>/dev/null | grep -c 'rt ip nexthop') $(hmode && echo "cable=$([ -d /sys/class/net/awgs0 ] && echo yes || echo no)") api=$v"
}
live() { # сети и пробы заново — вне задания (systemd-run): процессы задания раннер убивает в конце задания
  ip netns list 2>/dev/null | grep -qw usite && sitecnt "$L/seg-$(date +%s).json"   # счётчики сайта boot.sh обнулит
  systemctl stop awgr24-live.service awgr24-probe.service >/dev/null 2>&1
  systemctl reset-failed awgr24-live.service >/dev/null 2>&1
  systemd-run --unit=awgr24-live -p Type=oneshot -p RemainAfterExit=yes "$P/boot.sh" "${1:-7200}" >/dev/null 2>&1
  res "live: networks and probes (re)started: $(systemctl is-active awgr24-live.service 2>/dev/null)"
}
window() { # $1 t0, $2 имя → разбор окна (вход SOCKS5) с t0 до сейчас
  python3 "$HERE/swin.py" "$L" "$1" "$(date +%s.%N)" "$2" "$(nmode)" ${3:-} | sed "s/^RESULT /RESULT $MODE /" | tee -a "$L/results.txt"
}
sides() { # $1 метка: разрешённые стороны снова доходят, UDP у них, проба из контейнера Docker
  local u t n0
  for u in $(sallowed); do
    t=$(swait "$u" 200) && res "$1: socks $u reaches SITE2 (${t}s)" || res "$1: socks $u: SITE2 NOT reached in 200s ($(tail -n 1 "$L/sp-$u.log"); $(spoll_last))"
  done
  sleep 12
  for u in $(sallowed); do sudp_ok "$u" "$(( $(wc -l <"$L/sp-$u.log") - 20 ))" && res "$1: socks $u UDP echo OK" || res "$1: socks $u: no UDP echo in its last 20 tries"; done
  local d; d=$(dockprobe)
  if [ "$(sacc)" = inet ]; then
    case "$d" in SILENT|RST) res "$1: a Docker container (internet only): $d (as it must)" ;; *) res "$1: FAIL a Docker container (internet only) got $d" ;; esac
  else
    [ "$d" = OK ] && res "$1: a Docker container: OK" || res "$1: a Docker container: NOT reached ($d)"
  fi
}
acc() { # $1 both | local | inet — «Принимать подключения» через API; окно с этого места разбирает swin
  local i l t0 r
  case "$1" in both) i=true; l=true ;; local) i=false; l=true ;; inet) i=true; l=false ;; esac
  t0=$(date +%s.%N); mark "accept $1"
  r=$(api PUT server "{\"socks\": {\"accept\": {\"internet\": $i, \"local\": $l}}}")
  saccset "$1"
  res "accept $1: api $(echo "$r" | head -c 160 | noip)"
  sides "accept $1"
  sleep 5
  window "$t0" "accept-$1"
  sstate "accept $1"
}

# ----------------------------------------------------------------------------------------- часть 6в: один DNS
wait_wg() { wait_log "$L/probe-wg.log" "$1" 3; }
pause() { pkill -STOP -f "python3 $P/(probe|spoll|sprobe)\.py" 2>/dev/null; }
resume() { pkill -CONT -f "python3 $P/(probe|spoll|sprobe)\.py" 2>/dev/null; }
since() { python3 -c "import sys, time; print(round(time.time() - float(sys.argv[1]), 1))" "$1"; }
dnsprogs() { python3 "$HERE/memwatch.py" pids; }
mkwg() { # $1 конфиг клиента WireGuard из панели → wgc.conf и wg-addr (адрес сервера — адрес хоста)
  python3 - "$1" "$HIP:$(sed -n 's/^Endpoint *= *.*:\([0-9]*\)$/\1/p' "$1")" "$P/wgc.conf" "$S1/32, $S2/32, $DNSIP/32" <<'PY'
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
dnscnt_up() { # счётчики новых соединений к серверам DNS (forward — программа в сети маршрутизатора, output — режим хоста); «блок»
  nft delete table inet u_dns6 2>/dev/null
  local c="" r="" k a pt
  for k in y:77.88.8.8 g:8.8.8.8 c:1.1.1.1 q:9.9.9.9; do
    a=${k#*:}
    for pt in 443 853 53; do
      c="$c  counter ${k%%:*}$pt {}\n"
      r="$r    ip daddr $a th dport $pt counter name ${k%%:*}$pt\n"
      # часть 6в, фаза h: только настоящие новые соединения (SYN) — «new» считает и продолжение после сброса conntrack
      [ "$pt" = 53 ] && continue
      c="$c  counter ${k%%:*}${pt}syn {}\n"
      r="$r    ip daddr $a tcp dport $pt tcp flags & (fin|syn|rst|ack) == syn counter name ${k%%:*}${pt}syn\n"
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
print(" ".join(f"{k}={v}" for k, v in sorted(c.items()) if v) or "none")'; }
blockdns() { local s="{ 77.88.8.8, 8.8.8.8, 1.1.1.1, 9.9.9.9 }"; nft add rule inet u_dns6 b ip daddr "$s" drop; nft add rule inet u_dns6 bo ip daddr "$s" drop; }
unblockdns() { nft flush chain inet u_dns6 b 2>/dev/null; nft flush chain inet u_dns6 bo 2>/dev/null; }
socks_net() { python3 -c 'import ipaddress, re, sys
m = re.search(r"^Address *= *([0-9./]+)", open(sys.argv[1]).read(), re.M)
print(ipaddress.ip_network(m[1], strict=False) if m else "")' "$SDIR/socks.conf" 2>/dev/null; }
sdns_x() { # где видны запросы имён пользователей SOCKS5: сеть маршрутизатора (режим контейнера) или хост (режим хоста)
  if hmode; then "$@"; else in_ns awg-router-net "$@"; fi
}
sdns_up() { # счётчик запросов DNS с подсети пользователей SOCKS5 к :53 — там, где их ждёт программа DNS
  local n; n=$(socks_net); [ -n "$n" ] || { res "sdns: no SOCKS5 subnet"; return 1; }
  sdns_x nft delete table inet u_sdns 2>/dev/null
  printf 'table inet u_sdns {\n  counter q {}\n  chain p {\n    type filter hook prerouting priority -300; policy accept;\n    ip saddr %s udp dport 53 counter name q\n    ip saddr %s tcp dport 53 counter name q\n  }\n}\n' "$n" "$n" | sdns_x nft -f -
}
sdns_cnt() { sdns_x nft -j list counters table inet u_sdns 2>/dev/null | python3 -c '
import json, sys
try:
    print(sum(x["counter"]["packets"] for x in json.load(sys.stdin).get("nftables", []) if "counter" in x))
except ValueError:
    print("?")'; }
dq() { # $1 сеть клиента, $2 имя [$3 тип] → «RCn ANm t=…» (запрос к $DNSIP: DNS на сервере его перехватывает)
  ip netns exec "$1" python3 "$HERE/dq.py" "$DNSIP" "$2" "${3:-1}" 2>&1
}
dnsstate() { # $1 метка: программы DNS и что о DNS говорит «Сервер»
  res "$1: DNS programs [$(dnsprogs)]"
  res "$1: Server tab DNS $(api GET server | python3 -c 'import json, sys
d = json.load(sys.stdin)
keep = ("client_dns", "panel_dns", "panel_dns_enc", "panel_dns_addrs", "panel_dns_state")
print(json.dumps({k: d.get(k) for k in keep})[:600])' | noip)"
}
dqall() { # $1 метка: клиенты обоих протоколов — имя из списка (настоящий сервер), ya.ru (в списке), vk.com (нет — «По умолчанию»), сигнал Firefox
  local ns who n
  for ns in ucli:AmneziaWG uwg:WireGuard; do
    who=${ns#*:}; ns=${ns%%:*}; n="x$(date +%s%N | tail -c 8).awgr6.test"
    res "$1: $who client: list name [$(dq "$ns" "$n")] ya.ru [$(dq "$ns" ya.ru)] vk.com [$(dq "$ns" vk.com)] use-application-dns.net [$(dq "$ns" use-application-dns.net)]"
  done
}
dlres() { # $1 файл dnsload: строка итога и секунды, где были потери или ответ дольше 2 с
  grep '^S ' "$1" | head -1
  grep '^RESULT' "$1" | sed "s/^RESULT /RESULT $MODE /" | tee -a "$L/results.txt"
  awk '$1 == "T" { for (i = 1; i <= NF; i++) { if ($i == "started") s = $(i + 1); if ($i == "answered<=2s") a = $(i + 1); if ($i == "none") n = $(i + 1) }
       if (n > 0 || a < s) print "  slow or lost:", $0 }' "$1" | head -n 20
}

case "$STEP" in
pre)
  [ -e "$DIR" ] && { res "pre: $DIR exists - the VPS is not clean, stop"; exit 1; }
  for x in amnezia-awg2 awg-router awg-router-net awg-router-wg awg-router-socks; do docker container inspect "$x" >/dev/null 2>&1 && { res "pre: container $x exists, stop"; exit 1; }; done
  res "ghcr.io from here: $(curl -s -o /dev/null -m 15 -w 'v2 %{http_code} in %{time_total}s' https://ghcr.io/v2/ 2>&1)"
  free=$(df -Pm / | awk 'NR==2{print $4}')
  res "machine: cpu $(nproc), memory $(free -m | awk '/Mem:/{print $2 " MB, available " $7 " MB"}'), free disk ${free} MB, kernel $(uname -r), docker $(docker version -f '{{.Server.Version}}' 2>/dev/null), module amneziawg: $(modinfo -F version amneziawg 2>/dev/null || echo none), ufw: $(ufw status 2>/dev/null | head -1), ufw rules $(ufw status 2>/dev/null | grep -cE '^[0-9]')"
  res "IPv4 on $HIF: $([ -n "$HIP" ] && echo yes || echo no); IPv6: $([ -n "$HIP6" ] && echo yes || echo no), global IPv6 addresses on $HIF: $(ip -6 -o addr show dev "$HIF" scope global | grep -vc ' f[cd]')"
  ufw status 2>/dev/null | grep -E '^[0-9]+(/(udp|tcp))?' | awk '{print $1}' | sort -u >"$P/ufw-before"
  echo container >"$P/mode"; rm -f "$L/sport"
  [ "$free" -gt 1500 ] || { res "pre: too little disk"; exit 1; }
  if [ -e /etc/amnezia/amneziawg ] || [ -d /sys/class/net/awg0 ]; then
    res "pre: a host AmneziaWG server is left from earlier stands - set aside"
    systemctl disable --now awg-quick@awg0 >/dev/null 2>&1; ip link del awg0 2>/dev/null
    [ -e /etc/amnezia/amneziawg ] && mv /etc/amnezia/amneziawg "$P/leftover-amneziawg-$(date +%s)"
  fi
  tmp=$(mktemp -d)
  note "release $REL (own container, the kernel module)"
  curl -fsSL --retry 3 -o "$tmp/a.tgz" "$REL_URL" && sum=$(curl -fsSL --retry 3 "$REL_URL.sha256" | awk '{print $1}') \
    && echo "$sum  $tmp/a.tgz" | sha256sum -c --status || { res "pre: release download failed"; exit 1; }
  mkdir -p "$DIR" && tar -xzf "$tmp/a.tgz" --strip-components=1 -C "$DIR"
  t0=$(date +%s)
  env AWGR_INSTALL=container AWGR_ACCESS=ssh bash "$DIR/install.sh" </dev/null >"$L/install.log" 2>&1
  rc=$?; hide_secrets "$DIR"; tail -n 5 "$L/install.log" | noip
  t=$(wait_panel 1.26.0 300) && res "pre: install 1.26.0 rc=$rc in $(( $(date +%s) - t0 ))s, the panel sees the server" \
    || { res "pre: install rc=$rc, the panel does NOT see the server"; exit 1; } ;;

branch)  # архив кода ветки с IMAGES на образы ветки в ghcr.io (обновление их скачивает, а не собирает)
  rm -rf "$P/br" && mkdir -p "$P/br/awg-router"
  tar -C "$SRC" --exclude=./audit --exclude=./.github --exclude=./e2e-src -cf - . | tar -C "$P/br/awg-router" -xf -
  printf 'PANEL_IMAGE=%s\nSERVER_IMAGE=%s\n' "$3" "$4" >"$P/br/awg-router/IMAGES"
  for im in "$3" "$4"; do for i in 1 2 3 4 5 6; do docker pull -q "$im" >/dev/null 2>&1 && break; sleep 20; done; done
  tar -C "$P/br" -czf "$P/branch.tgz" awg-router && rm -rf "$P/br"
  res "branch: archive $(du -k "$P/branch.tgz" | cut -f1) KB, version $(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$SRC/app/version.py")" ;;

up)  # обновление 1.26.0 → ветка (так её получат люди); SOCKS5 никто не включал — от него ничего
  t0=$(date +%s)
  AWGR_SRC_URL="file://$P/branch.tgz" timeout 2400 awg-router update </dev/null >"$L/update-$t0.log" 2>&1; rc=$?
  hide_secrets "$DIR"; tail -n 8 "$L/update-$t0.log" | noip
  t=$(wait_panel 1.27.0 300) && res "up: update to the branch rc=$rc in $(( $(date +%s) - t0 ))s, the panel sees the server" \
    || { res "up: update rc=$rc, the panel 1.27.0 does NOT see the server"; exit 1; }
  res "up: SOCKS5 never switched on: container $(cst awg-router-socks), firewall table $(nft list tables | grep -c awgr_sport), INPUT rules [$(fwrules)], folder $([ -d "$SDIR" ] && echo yes || echo no), settings.socks $(python3 -c 'import json,sys; print("socks" in json.load(open(sys.argv[1])).get("settings", {}))' "$DIR/data/state.json" 2>/dev/null)" ;;

prep)  # клиент AmneziaWG, мёртвый выход «По умолчанию» (резерв — блок), SITE2 и Россия — «Напрямую», DNS на сервере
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
  api PUT server '{"panel_dns": true, "confirm": true}' | head -c 160 | noip; echo
  sleep 20
  api GET "users/$(qk "$pk")/config" | jq_py 'd["conf"]' >"$L/client-orig.conf"
  port=$(sed -n 's/^Endpoint *= *.*:\([0-9]*\)$/\1/p' "$L/client-orig.conf")
  echo "$HIP" >"$P/hostip"; echo "$HIP6" >"$P/hostip6"; chmod 600 "$P/hostip" "$P/hostip6"
  sed -n 's/^DNS *= *//p' "$L/client-orig.conf" | head -1 >"$P/awg-dns-line"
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
  mkdir -p "$P/bin" "$P/site"; for b in awg amneziawg-go; do docker cp "awg-router:/usr/bin/$b" "$P/bin/$b"; done
  echo SITE-ANSWER >"$P/site/x"
  cp "$HERE"/{boot.sh,probe.py,echo.py,spoll.py,sprobe.py,slong.py} "$P/"; chmod 755 "$P/boot.sh"
  for u in $SUSERS dock; do [ -s "$P/pw-$u" ] || python3 -c 'import secrets; print("P6-" + secrets.token_urlsafe(10))' >"$P/pw-$u"; done
  chmod 600 "$P"/pw-*
  cat >/etc/systemd/system/awgr24-probe.service <<EOF
[Unit]
Description=AWG Router stage 2.4 part 6 probes (temporary)
DefaultDependencies=no
After=local-fs.target systemd-modules-load.service
Before=docker.service containerd.service network-online.target awg-quick@awg0.service awg-router-wg.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$P/boot.sh 7200
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  live 7200
  t=$(wait_site2 90) && res "prep: the AmneziaWG client reaches SITE2 (Direct) after ${t}s" || { res "prep: the AmneziaWG client does NOT reach SITE2"; tail -n 3 "$L/probe.log"; }
  sitecnt "$L/cnt-start.json" ;;

socksprep)  # SOCKS5: включить, «Принимать подключения» — обе, пользователи со своими логинами; пробы со всех сторон
  sswset on; saccset both
  r=$(api PUT server '{"socks": {"on": true}}')
  res "socksprep: switched on: $(echo "$r" | head -c 160 | noip)"
  for i in $(seq 1 180); do [ "$(cst awg-router-socks)" = running/always ] && [ -n "$(sport)" ] && break; sleep 1; done
  res "socksprep: the input runs after ${i}s: $(cst awg-router-socks), port $([ -n "$(sport)" ] && echo set || echo none)"
  for u in $SUSERS dock; do
    r=$(api POST users "{\"name\": \"p6-$u\", \"proto\": \"socks\", \"login\": \"p6$u\", \"password\": \"$(spw "$u")\"}")
    echo "$r" | jq_py 'd["public_key"]' >"$P/pk-s-$u" 2>/dev/null || res "socksprep: no user $u: $(echo "$r" | head -c 160)"
  done
  r=$(api PUT "clients/$(qk "$(cat "$P/pk-s-dir")")" '{"outbound": "direct", "rules_mode": "inherit"}')
  res "socksprep: user dir - personal Default Direct: $(echo "$r" | head -c 120)"
  sportfile
  live 7200
  for u in loc nbr out4 out6; do
    t=$(swait "$u" 90) && res "socksprep: $u reaches SITE2 through SOCKS5 after ${t}s" || res "socksprep: $u does NOT reach SITE2 through SOCKS5 ($(tail -n 2 "$L/sp-$u.log" | tr '\n' ' '))"
  done
  sleep 15
  for u in loc nbr out4 out6; do sudp_ok "$u" 1 && res "socksprep: $u UDP ASSOCIATE echo OK" || res "socksprep: $u UDP ASSOCIATE: NO echo ($(grep -o ' U[A-Z0-9]*' "$L/sp-$u.log" | sort | uniq -c | tr '\n' ' '))"; done
  res "socksprep: a Docker container (bridge, 172.17.x - local): $(dockprobe)"
  python3 "$P/spoll.py" 0 "$(nmode)" selftest 2>&1 | head -3 | noip
  sstate socksprep ;;

names)  # имена через прокси настоящим DNS из России: у ext (По умолчанию — мёртвый выход) — нет, у dir (личный Напрямую) — да
  out=$(ip netns exec uout python3 - "$HIP" "$(sport)" "$(spw ext)" "$(spw dir)" <<'PY'
import socket, struct, sys
h, p, pe, pd = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
def go(user, pw, name):
    s = socket.create_connection((h, p), 8)
    s.sendall(b"\x05\x01\x02"); s.recv(2)
    s.sendall(bytes([1, len(user)]) + user.encode() + bytes([len(pw)]) + pw.encode())
    if s.recv(2) != b"\x01\x00":
        return "DENY"
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name.encode() + struct.pack(">H", 80))
    r = s.recv(10)
    if len(r) < 2 or r[1] != 0:
        return f"REFUSED{r[1]:02x}" if len(r) > 1 else "REFUSED"
    s.sendall(b"GET / HTTP/1.0\r\nHost: " + name.encode() + b"\r\n\r\n")
    s.settimeout(10)
    d = s.recv(200)
    return "HTTP " + d.split(b"\r\n")[0].decode("latin-1")[:30] if d.startswith(b"HTTP/") else "ODD"
for user, pw, name in (("p6dir", pd, "ya.ru"), ("p6dir", pd, "vk.com"), ("p6ext", pe, "example.com"), ("p6ext", pe, "ya.ru")):
    try:
        print(f"{user} {name}: {go(user, pw, name)}")
    except OSError as e:
        print(f"{user} {name}: ERR {e}")
PY
)
  printf '%s\n' "$out" | while read -r l; do res "names: $l"; done
  printf '%s\n' "$out" | grep -q '^p6dir ya.ru: HTTP' && res "names: PASS the personal-Direct user gets real Russian sites by name" || res "names: FAIL the personal-Direct user does not get ya.ru by name"
  printf '%s\n' "$out" | grep -E '^p6ext ' | grep -q 'HTTP' && res "names: FAIL a name of the dead-exit user answered" || res "names: PASS the dead-exit user's names go nowhere" ;;

h18)  # Н18 на настоящем сервере: второй IPv6 из той же /64 («устаревший» — ядро само его не выбирает) и IPv4
  if [ -z "$H6B" ]; then
    H6B=$(python3 -c 'import ipaddress,sys; a=ipaddress.IPv6Address(sys.argv[1]); print(ipaddress.IPv6Address((int(a) & ~0xffffffffffffffff) | 0x24f6000000002406))' "$HIP6")
    echo "$H6B" >"$P/hostip6b"; chmod 600 "$P/hostip6b"; echo "::add-mask::$H6B"
  fi
  ip -6 addr add "$H6B/64" dev "$HIF" nodad preferred_lft 0 2>/dev/null
  sleep 2
  res "h18 ($(nmode)): the second IPv6 on $HIF: $(ip -6 -o addr show dev "$HIF" | grep -c deprecated) deprecated address(es)"
  for a in "$HIP:v4" "$HIP6:v6-main" "$H6B:v6-second"; do
    ip netns exec uout python3 "$HERE/h18.py" "${a%:*}" "$(sport)" p6out6 "$(spw out6)" "$(nmode)-${a##*:}" 6 | tee -a "$L/results.txt"
  done
  ip -6 addr del "$H6B/64" dev "$HIF" 2>/dev/null
  res "h18: the second IPv6 removed: $(ip -6 -o addr show dev "$HIF" | grep -c deprecated) left" ;;

ctout)  # цель для машины GitHub (адрес, порт, логины) — зашифрованной её открытым ключом; печатается только шифр
  echo "$PUB_B64" | base64 -d >"$L/pub.pem"
  python3 - "$HIP" "$(sport)" "$(spw ext)" "$(spw gss)" "$(spw dir)" <<'PY' | openssl pkeyutl -encrypt -pubin -inkey "$L/pub.pem" -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 | base64 -w0 | sed 's/^/CT /'
import json, sys
h, p, we, wg, wd = sys.argv[1:6]
print(json.dumps({"h": h, "p": int(p), "l": "p6ext", "w": we, "gl": "p6gss", "gw": wg, "dl": "p6dir", "dw": wd},
                 separators=(",", ":")), end="")
PY
  echo; rm -f "$L/pub.pem" ;;

acc) acc "$3" ;;

untick)  # снятая галочка под долгим соединением — обрыв (С27); $3: inet | local — что снять; потом обе
  side=${3:-inet}; p=$(sport)
  if [ "$side" = inet ]; then nsx="ip netns exec uout"; ip=$HIP; who=out4; keep=local; else nsx=""; ip=127.0.0.1; who=loc; keep=inet; fi
  $nsx python3 "$P/slong.py" "$ip" "$p" "p6$who" "$(spw "$who")" "$S2" "$SP5" 60 >"$L/long-$side.log" 2>&1 &
  lp=$!; sleep 3
  grep -q '^UP' "$L/long-$side.log" || { res "untick $side: the long connection did NOT start: $(head -c 200 "$L/long-$side.log" | noip)"; kill "$lp" 2>/dev/null; exit 0; }
  t0=$(date +%s.%N); mark "untick $side under a long connection"
  r=$(api PUT server "{\"socks\": {\"accept\": {\"internet\": $([ "$keep" = inet ] && echo true || echo false), \"local\": $([ "$keep" = local ] && echo true || echo false)}}}")
  saccset "$keep"
  wait "$lp"
  cut=$(awk '/^CUT/ {print $2, $3}' "$L/long-$side.log")
  dt=$([ -n "$cut" ] && python3 -c "import sys; print(round(float(sys.argv[1]) - float(sys.argv[2]), 2))" "${cut% *}" "$t0")
  if [ -n "$cut" ] && python3 -c "import sys; sys.exit(0 if float(sys.argv[1]) < 5 else 1)" "$dt"; then res "untick $side: PASS the long connection cut ${dt}s after the call (${cut#* })"
  elif [ -n "$cut" ]; then res "untick $side: FAIL the long connection cut only ${dt}s after the call (${cut#* })"
  else res "untick $side: FAIL the long connection NOT cut ($(tail -n 1 "$L/long-$side.log"))"; fi
  sleep 3
  window "$t0" "untick-$side"
  acc both ;;

fails)  # счётчики «Неверный пароль за сутки» на «Сервере»; событий и Telegram — нет
  api GET server | jq_py 'json.dumps({k: (d.get("socks") or {}).get(k) for k in ("fails_day", "fail_addrs_day", "online")})' | sed 's/^/RESULT own fails: /' | tee -a "$L/results.txt"
  res "fails: the panel's last events: $(api GET state | python3 -c 'import json,sys; d=json.load(sys.stdin); print([str(e)[:90] for e in d.get("events", [])[:6]])' | noip)" ;;

reboot)  # настоящая перезагрузка: служба проб — до Docker
  sitecnt "$L/seg-$(date +%s).json"
  sstate "before reboot"
  systemctl enable awgr24-probe.service >/dev/null 2>&1
  mark "reboot in 20 s (mode $(nmode), accept $(sacc))"
  systemd-run --on-active=20 /bin/systemctl reboot >/dev/null 2>&1 && res "reboot in 20 s" ;;

post)  # после настоящей загрузки: окно с первых секунд, стороны, клиент AmneziaWG
  while [ "$(cut -d. -f1 /proc/uptime)" -lt 150 ]; do sleep 5; done
  t0=$(awk '/boot.sh start/{t = $1} END {print t}' "$L/marks.txt")
  b0=$(python3 -c "import time; print(time.time() - float(open('/proc/uptime').read().split()[0]))")
  res "after reboot ($(nmode) mode, accept $(sacc)): boot.sh started $(python3 -c "print(round($t0 - $b0, 1))")s after the kernel"
  t=$(wait_panel 1.27.0 300) && res "after reboot: the panel sees the server (looked ${t}s)" || res "after reboot: the panel does NOT see the server"
  t=$(wait_site2 200) && res "after reboot: the AmneziaWG client reaches SITE2 (looked ${t}s)" || res "after reboot: AmneziaWG: SITE2 NOT reached"
  for u in $(sallowed); do
    first=$(awk -v t="$t0" '$1 >= t && $2 == "OK" {print $1; exit}' "$L/sp-$u.log")
    res "after reboot: socks $u first reached SITE2 +$(python3 -c "print(round(${first:-0} - $t0, 1))")s after boot.sh"
  done
  res "after reboot: the probes since boot.sh: $(for u in loc nbr out4 out6; do printf '%s[%s] ' "$u" "$(awk -v t="$t0" '$1 > t {print $2}' "$L/sp-$u.log" | sort | uniq -c | tr -s ' ' | tr '\n' ' ')"; done)"
  res "after reboot: the input container started $(docker inspect -f '{{.State.StartedAt}}' awg-router-socks 2>/dev/null | cut -c12-19) UTC, the panel $(docker inspect -f '{{.State.StartedAt}}' awg-router 2>/dev/null | cut -c12-19) UTC; spoll: $(grep -m1 'port=' "$L/spoll.log" >/dev/null && grep '^#' "$L/spoll.log" | tail -n 1)"
  sides "after reboot"
  window "$t0" "boot-$(nmode)-$(sacc)"
  sstate "after reboot" ;;

hostmode)  # переход в режим хоста (тот же сервер AmneziaWG переносом на хост; та же папка, порт и логины SOCKS5)
  p0=$(sport)
  t0=$(date +%s.%N); mark "reconfigure to host mode"
  AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$L/reconf.log" 2>&1
  res "hostmode: reconfigure rc=$?"; hide_secrets "$DIR"; tail -n 8 "$L/reconf.log" | noip
  echo host >"$P/mode"
  t=$(wait_panel 1.27.0 300) && res "hostmode: the panel sees the server after ${t}s" || res "hostmode: the panel does NOT see the server"
  for i in $(seq 1 120); do [ -d /sys/class/net/awgs0 ] && [ "$(cst awg-router-socks)" = running/always ] && break; sleep 1; done
  res "hostmode: SOCKS5 input after ${i}s: $(cst awg-router-socks) mode label $(docker inspect -f '{{index .Config.Labels "awg-router.socks-mode"}}' awg-router-socks 2>/dev/null) cable $([ -d /sys/class/net/awgs0 ] && echo yes || echo no); the same port: $([ "$(sport)" = "$p0" ] && echo yes || echo NO)"
  t=$(wait_site2 120) && res "hostmode: the AmneziaWG client reaches SITE2 (${t}s)" || res "hostmode: AmneziaWG: SITE2 NOT reached"
  live 7200
  sides "hostmode"
  window "$t0" "hostmode"
  sstate "hostmode" ;;

backup)  # $3 имя: копия панели (с серверами и пользователями SOCKS5)
  api GET backup >"$P/backup-$3.json"; chmod 600 "$P/backup-$3.json"
  res "backup $3: $(python3 - "$P/backup-$3.json" <<'PY'
import json, re, sys
b = json.load(open(sys.argv[1]))
x = b.get("server_socks") or {}
conf = (x.get("files") or {}).get("socks.conf", "")
print(f"server_socks {bool(x)}, users in it {len(re.findall(r'^Login *=', conf, re.M))}, port {'yes' if re.search(r'^ListenPort', conf, re.M) else 'no'}, "
      f"settings.socks {json.dumps(b.get('state', {}).get('settings', {}).get('socks'))[:120]}")
PY
)"
  sed -n 's/^Login *= *//p' "$SDIR/socks.conf" | sort >"$P/logins-$3"; sport >"$P/port-$3" ;;

wipe)  # удаление «убрать всё» — от SOCKS5 не остаётся ничего, порт не отвечает никому
  t0=$(date +%s.%N); mark "uninstall: remove everything"
  printf 'yes\n2\n2\n' | timeout 900 script -qec "awg-router uninstall" /dev/null >"$L/uninstall.log" 2>&1
  rc=$?; mark "uninstall ended rc=$rc"
  noip <"$L/uninstall.log" | tr -d '\r' | grep -v '^$' | sed 's/^/uninstall says: /'
  res "wipe: uninstall rc=$rc $(tail -n 3 "$L/uninstall.log" | tr '\n' ' ' | noip | cut -c1-300)"
  sswset off
  sleep 10
  res "wipe: left - folder $([ -e "$DIR" ] && echo yes || echo no), SOCKS5 folder $([ -d "$SDIR" ] && echo yes || echo no), containers [$(docker ps -a --format '{{.Names}}' | grep -E 'awg|amnezia' | tr '\n' ' ')], firewall table $(nft list tables | grep -c awgr_sport), INPUT rules [$(fwrules)], cable $([ -d /sys/class/net/awgs0 ] && echo yes || echo no), ufw rules $(ufw status | grep -cE '^[0-9]')"
  window "$t0" "wipe" ;;

fresh)  # новая установка ветки (режим контейнера) — с нуля, без следов прежней
  echo container >"$P/mode"
  tmp=$(mktemp -d); mkdir -p "$DIR" && tar -xzf "$P/branch.tgz" --strip-components=1 -C "$DIR"
  t0=$(date +%s)
  env AWGR_INSTALL=container AWGR_ACCESS=ssh bash "$DIR/install.sh" </dev/null >"$L/install2.log" 2>&1
  rc=$?; hide_secrets "$DIR"; tail -n 5 "$L/install2.log" | noip
  t=$(wait_panel 1.27.0 300) && res "fresh: a new install of the branch rc=$rc in $(( $(date +%s) - t0 ))s; SOCKS5: container $(cst awg-router-socks), table $(nft list tables | grep -c awgr_sport)" \
    || { res "fresh: install rc=$rc, the panel does NOT see the server"; exit 1; }
  live 7200 ;;

restore-kind)  # $3 имя: копия режима хоста в установку режима контейнера с сервером AmneziaWG — отказ (так задумано), ничего не тронуто
  f="$P/backup-$3.json"
  python3 -c 'import json, sys; json.dump({"backup": json.load(open(sys.argv[1])), "server": True, "server_wg": True, "server_socks": True}, open(sys.argv[2], "w"))' "$f" "$L/rbody.json"
  r=$(api POST restore "@$L/rbody.json"); rm -f "$L/rbody.json"
  case "$r" in *err.backup_kind*) res "restore-kind $3: refused as designed (the backup's AmneziaWG server is of host mode): $(echo "$r" | head -c 120)" ;;
    *) res "restore-kind $3: FAIL expected err.backup_kind, got $(echo "$r" | head -c 200 | noip)" ;; esac
  res "restore-kind $3: nothing touched - SOCKS5 container $(cst awg-router-socks), folder $([ -s "$SDIR/socks.conf" ] && echo yes || echo no)" ;;

restore)  # $3 имя, $4 nosrv — без сервера AmneziaWG: копия с серверами WireGuard и SOCKS5 — те же логины, порт и пароли
  f="$P/backup-$3.json"; srv=True; [ "${4:-}" = nosrv ] && srv=False
  python3 -c 'import json, sys; json.dump({"backup": json.load(open(sys.argv[1])), "server": sys.argv[3] == "True", "server_wg": True, "server_socks": True}, open(sys.argv[2], "w"))' "$f" "$L/rbody.json" "$srv"
  t0=$(date +%s.%N); mark "restore $3"
  r=$(api POST restore "@$L/rbody.json"); rm -f "$L/rbody.json"
  res "restore $3: $(echo "$r" | head -c 300 | noip)"
  sswset on; saccset both
  for i in $(seq 1 180); do [ "$(cst awg-router-socks)" = running/always ] && [ -n "$(sport)" ] && break; sleep 1; done
  res "restore $3: the input after ${i}s: $(cst awg-router-socks); the same port $([ "$(sport)" = "$(cat "$P/port-$3")" ] && echo yes || echo NO); the same logins $(sed -n 's/^Login *= *//p' "$SDIR/socks.conf" | sort | cmp -s - "$P/logins-$3" && echo yes || echo NO)"
  sportfile
  live 7200
  if [ "$srv" = True ]; then
    t=$(wait_site2 200) && res "restore $3: the AmneziaWG client (its old config) reaches SITE2 (${t}s)" || res "restore $3: AmneziaWG: SITE2 NOT reached"
  else
    res "restore $3: the AmneziaWG server not restored (another mode) - its old client is not expected to connect"
  fi
  sides "restore $3"
  window "$t0" "restore"
  sstate "restore $3" ;;

leaks)
  sitecnt "$L/seg-$(date +%s).json"
  python3 - "$L" <<'PY' | tee -a "$L/results.txt"
import glob, json, sys
L = sys.argv[1]
def load(f):
    try:
        return json.load(open(f))
    except (OSError, ValueError):
        return {}
# счётчики сайта обнуляет каждый boot.sh (live, перезагрузка): каждый seg-*.json — конец своего отрезка, сумма — весь стенд
seg = sorted(glob.glob(f"{L}/seg-*.json"))
s1 = sum(load(f).get("s1t", 0) + load(f).get("s1u", 0) for f in seg)
s2 = sum(load(f).get("s2t", 0) + load(f).get("s2u", 0) for f in seg)
n = a1 = 0
try:
    for ln in open(f"{L}/probe.log"):
        p = ln.split()
        if len(p) >= 3:
            n += 1; a1 += p[1] == "OK"
except OSError:
    pass
sp = {}
for who in ("loc", "nbr", "out4", "out6"):
    try:
        sp[who] = sum(1 for ln in open(f"{L}/sp-{who}.log") if ln.split()[2:3] == ["OK"])
    except OSError:
        sp[who] = 0
# когда клиент AmneziaWG получил ответ SITE1 — по отметкам стенда
marks = []
try:
    for ln in open(f"{L}/marks.txt"):
        t, _, m = ln.partition(" ")
        marks.append((float(t), m.strip()))
except (OSError, ValueError):
    pass
def where(t):
    prev = [m for m in marks if m[0] <= t]
    return f"+{t - prev[-1][0]:.1f}s after '{prev[-1][1][:90]}'" if prev else "before any mark"
a1w = 0
for f, who in (("probe.log", "AmneziaWG"), ("probe-wg.log", "WireGuard")):
    try:
        for ln in open(f"{L}/{f}"):
            p = ln.split()
            if len(p) >= 3 and p[1] == "OK":
                print(f"RESULT leaks: {who} client got SITE1 at {p[0]} - {where(float(p[0]))}")
                a1w += who == "WireGuard"
    except (OSError, ValueError):
        pass
print(f"RESULT leaks: over {len(seg)} segment(s) - SITE1 at the site {s1} (SITE2 {s2}); AmneziaWG probes {n}, SITE1 answers {a1}; WireGuard SITE1 answers {a1w}; SOCKS5 SITE1 answers {sp}")
print("RESULT leaks: " + ("PASS (nothing past the dead exit)" if not (s1 or a1 or a1w or any(sp.values())) else "FAIL"))
PY
  ;;

cnt) sitecnt "$L/cnt-$3-$(date +%s).json"; res "site counters $3: $(cat "$L"/cnt-"$3"-*.json | tail -n 1)" ;;

summary)
  echo "== windows"; grep -E 'socks-window|: (PASS|FAIL)' "$L/results.txt" || true
  echo "== NOT reached"; grep -E 'NOT reached|does NOT|NOT ' "$L/results.txt" || echo none
  grep -qE ': FAIL|FAIL |leaks: FAIL|NOT reached|does NOT' "$L/results.txt" && echo "SOME FAIL" || echo "ALL PASS" ;;

clean)
  note "cleanup"
  systemctl stop awgr24-live.service awgr24-probe.service >/dev/null 2>&1
  systemctl disable awgr24-probe.service >/dev/null 2>&1; rm -f /etc/systemd/system/awgr24-probe.service; systemctl daemon-reload
  pkill -f "python3 $P/" 2>/dev/null; pkill -f "$P/bin/amneziawg-go" 2>/dev/null; pkill -f "http.server --bind 203.0.113.8" 2>/dev/null
  for n in usite ucli uout unbr uwg; do ip netns del "$n" 2>/dev/null; done
  for i in usite0 uc0 uo0 un0 uw0; do ip link del "$i" 2>/dev/null; done
  pkill -f "http.server --bind 127.0.0.1 8091" 2>/dev/null
  nft delete table inet u_dns6 2>/dev/null; nft delete table inet u_sdns 2>/dev/null
  [ -n "$H6B" ] && ip -6 addr del "$H6B/64" dev "$HIF" 2>/dev/null
  if command -v awg-router >/dev/null 2>&1 && [ -d "$DIR" ]; then
    printf 'yes\n2\n2\n' | timeout 600 script -qec "awg-router uninstall" /dev/null >"$L/uninstall-clean.log" 2>&1
    res "clean: uninstall rc=$? $(tail -n 2 "$L/uninstall-clean.log" | tr '\n' ' ' | noip | cut -c1-200)"
  fi
  bash "$SRC/tests/e2e/cleanup.sh" >/dev/null 2>&1
  systemctl disable --now awg-quick@awg0 >/dev/null 2>&1; ip link del awg0 2>/dev/null
  rm -rf /etc/amnezia/amneziawg /etc/amnezia/amneziawg.moved-*
  docker rm -f amnezia-awg2 awg-router-net awg-router-wg awg-router-socks >/dev/null 2>&1
  for c in $(docker ps -a --format '{{.Names}}' | grep -E '^amnezia-awg2-moved-'); do docker rm -f "$c" >/dev/null 2>&1 && res "clean: removed $c (kept by the move to host mode)"; done
  nft delete table inet awgr_gate 2>/dev/null; nft delete table inet awgr_out 2>/dev/null; nft delete table inet awgr_sport 2>/dev/null
  for t in iptables ip6tables; do "$t" -S INPUT 2>/dev/null | grep 'awgr-socks-' | sed 's/^-A /-D /' | while read -r l; do eval "$t $l"; done; done
  for i in $(docker images -q 'ghcr.io/r-slashslash/awg-router'); do docker image rm -f "$i" >/dev/null 2>&1; done
  docker image prune -f >/dev/null 2>&1; docker builder prune -af >/dev/null 2>&1
  for r in $(ufw status 2>/dev/null | grep -E '^[0-9]+(/(udp|tcp))?' | awk '{print $1}' | sort -u); do
    grep -qx "$r" "$P/ufw-before" 2>/dev/null || { ufw delete allow "$r" >/dev/null 2>&1 && echo "ufw: removed $r"; }
  done
  rm -rf "$P" "$L" "$DIR"; mkdir -p "$L"
  res "clean: /opt/awg-router $([ -e $DIR ] && echo left || echo gone), containers: [$(docker ps -a --format '{{.Names}}' | tr '\n' ' ')], tables: [$(nft list tables 2>/dev/null | grep -E 'awgr|cnt' | tr '\n' ' ')], links: [$(ip -o link 2>/dev/null | awk -F': ' '{print $2}' | grep -E '^(awg|usite|uc0|uo0|un0)' | tr '\n' ' ')], INPUT rules [$(fwrules)], deprecated IPv6 $(ip -6 -o addr show dev "$HIF" | grep -c deprecated), ufw [$(ufw status 2>/dev/null | grep -cE '^[0-9]+/') rules], free disk $(df -Pm / | awk 'NR==2{print $4}') MB"
  rm -rf "$L" ;;

logs)  # журналы для разбора (адреса — <ip>)
  for f in marks.txt acc.txt sw-socks.txt; do echo "== $f"; tail -n 80 "$L/$f" 2>/dev/null; done
  echo "== site counters by segment"; for f in "$L"/seg-*.json; do echo "${f##*/} $(cat "$f")"; done
  echo "== spoll (changes)"; grep -v '^#' "$L/spoll.log" 2>/dev/null | tail -n 60
  for u in loc nbr out4 out6; do echo "== sp-$u (last)"; tail -n 5 "$L/sp-$u.log" 2>/dev/null | noip; done
  echo "== panel (socks)"; docker logs --since 30m awg-router 2>&1 | grep -iE 'socks|guard|firewall' | tail -n 30 | cut -c1-250 | noip ;;

sysnap)  # $3 имя: что от панели и установщика есть в системе ($SNAP/sys-<имя>.txt)
  mkdir -p "$SNAP"; sysnap "$SNAP/sys-$3.txt"
  res "sysnap $3: $(grep -vE '^  ' "$SNAP/sys-$3.txt" | tr '\n' ';' | noip | cut -c1-900)"
  res "sysnap $3: ufw rules added: $(grep -c '^  ufw ' "$SNAP/sys-$3.txt"), with the mark awg-router: $(grep -c "comment 'awg-router'" "$SNAP/sys-$3.txt")" ;;

nothing)  # после «убрать всё»: ничего, кроме Docker — против снимка до стенда ($SNAP/sys-before.txt)
  mkdir -p "$SNAP"; sysnap "$SNAP/sys-wiped.txt"
  python3 - "$SNAP/sys-before.txt" "$SNAP/sys-wiped.txt" <<'PY2' | noip | tee -a "$L/results.txt"
import sys
def load(f):
    d, ufw = {}, set()
    for ln in open(f):
        if ln.startswith("  ufw "):
            ufw.add(ln.strip())
        elif ": " in ln:
            k, _, v = ln.rstrip("\n").partition(": ")
            d[k] = v.strip()
    return d, ufw
b, ub = load(sys.argv[1])
a, ua = load(sys.argv[2])
bad = []
want_empty = ("pkgs", "apt_sources", "apt_keys", "etc_amnezia", "helpers", "units", "wants", "containers", "images", "nft_tables",
              "links")
for k in want_empty:
    if a.get(k):
        bad.append(f"{k}=[{a[k]}]")
for k, v in (("apt_lists", "0"), ("modload", "no"), ("panic_conf", "no"), ("modblock", "no"), ("panel_dir", "no"), ("ipt_rules", "0"),
             ("kernel.panic", "0")):
    if a.get(k) != v:
        bad.append(f"{k}={a.get(k)} (want {v})")
if not a.get("docker", "").startswith("active"):
    bad.append(f"docker={a.get('docker')}")
added = sorted(ua - ub)
gone = sorted(ub - ua)
print(f"RESULT own nothing: module now loaded={a.get('module_loaded')} (before: {b.get('module_loaded')}), kernel.panic {b.get('kernel.panic')} -> {a.get('kernel.panic')}, docker {a.get('docker')}")
print(f"RESULT own nothing: ufw rules before the stand {len(ub)}, after the uninstall {len(ua)}; added by the stand and left: {added or 'none'}; of the rules from before the stand removed: {gone or 'none'}")
if added:
    bad.append(f"ufw rules left: {added}")
print("RESULT own nothing: " + ("PASS (nothing of the panel, the tunnels or the module left; Docker runs)" if not bad else "FAIL " + "; ".join(bad)))
PY2
  ;;

vpsback)  # VPS — как был до стенда: модуль ядра с источником Amnezia и kernel.panic (установщик ветки, --install-kernel)
  tk=$(mktemp -d); tar -xzf "$P/branch.tgz" -C "$tk"
  AWGR_YES=y timeout 1800 bash "$tk/awg-router/install.sh" --install-kernel </dev/null >"$L/kernel.log" 2>&1
  rc=$?; rm -rf "$tk"
  res "vpsback: install-kernel rc=$rc: $(grep -E 'OK|WARN|!|loaded|Loaded|module' "$L/kernel.log" | tail -n 6 | tr '\n' ' ' | noip | cut -c1-400)"
  mkdir -p "$SNAP"; sysnap "$SNAP/sys-back.txt"
  res "vpsback: $(grep -E '^(pkgs|apt_sources|modload|panic_conf|kernel.panic|module_loaded|module_file):' "$SNAP/sys-back.txt" | tr '\n' ';' | noip)"
  for k in pkgs apt_sources modload panic_conf kernel.panic module_loaded; do
    bv=$(sed -n "s/^$k: //p" "$SNAP/sys-before.txt"); av=$(sed -n "s/^$k: //p" "$SNAP/sys-back.txt")
    [ "$bv" = "$av" ] || res "vpsback: $k differs from before the stand: [$bv] -> [$av]"
  done ;;

ufwrule)  # $3: правило ufw, которое было на VPS до стенда части 6б2 и которое унесло удаление «убрать всё» (на 80 никто не слушал)
  ufw allow "$3" >/dev/null 2>&1; res "ufwrule: $3 back: $(ufw show added 2>/dev/null | grep -cx "ufw allow $3")" ;;

snapgone)  # снимки прочь (после уборки стенда)
  rm -rf "$SNAP"; res "snapgone: $([ -e "$SNAP" ] && echo left || echo gone)" ;;

# ----------------------------------------------------------------------------------------- часть 6в: один DNS (phase:g)
gsetup)  # без взгляда spoll и проб SOCKS5 (на 1 vCPU они мешали бы замеру программы DNS)
  touch "$P/nopoll"; rm -f "$L/sport"; res "gsetup: no spoll, no SOCKS5 probes" ;;

wgprep)  # клиент WireGuard: сервер WireGuard панели (включён по умолчанию), клиент — WireGuard ядра в сети uwg
  for i in $(seq 1 120); do [ "$(docker container inspect -f '{{.State.Running}}' awg-router-wg 2>/dev/null)" = true ] && break; sleep 1; done
  res "wgprep: the WireGuard input after ${i}s: $(cst awg-router-wg)"
  pk=$(api POST users '{"name": "vps-wg", "proto": "wg"}' | jq_py 'd["public_key"]') || { res "wgprep: no WireGuard client"; exit 1; }
  echo "$pk" >"$P/pk-wg"
  api GET "users/$(qk "$pk")/config" | jq_py 'd["conf"]' >"$L/wg-orig.conf"
  res "wgprep: the DNS line of the WireGuard config: [$(sed -n 's/^DNS *= *//p' "$L/wg-orig.conf" | noip)], of the AmneziaWG config: [$(noip <"$P/awg-dns-line")]"
  mkwg "$L/wg-orig.conf"; rm -f "$L/wg-orig.conf"
  docker cp awg-router:/usr/bin/wg "$P/bin/wg" 2>/dev/null
  live 7200
  t=$(wait_wg 90) && res "wgprep: the WireGuard client ($(cat "$L/wgtool" 2>/dev/null)) reaches SITE2 (Direct) after ${t}s" \
    || res "wgprep: the WireGuard client does NOT reach SITE2 ($(tail -n 2 "$L/probe-wg.log" | tr '\n' ' '))" ;;

socksg)  # SOCKS5: включить, два пользователя — dir (личный «Напрямую») и ext («По умолчанию» — мёртвый выход); без проб
  sswset on; saccset both
  r=$(api PUT server '{"socks": {"on": true}}'); res "socksg: switched on: $(echo "$r" | head -c 160 | noip)"
  for i in $(seq 1 180); do [ "$(cst awg-router-socks)" = running/always ] && [ -n "$(sport)" ] && break; sleep 1; done
  res "socksg: the input after ${i}s: $(cst awg-router-socks), port $([ -n "$(sport)" ] && echo set || echo none)"
  for u in dir ext; do
    r=$(api POST users "{\"name\": \"p6-$u\", \"proto\": \"socks\", \"login\": \"p6$u\", \"password\": \"$(spw "$u")\"}")
    echo "$r" | jq_py 'd["public_key"]' >"$P/pk-s-$u" 2>/dev/null || res "socksg: no user $u: $(echo "$r" | head -c 160)"
  done
  r=$(api PUT "clients/$(qk "$(cat "$P/pk-s-dir")")" '{"outbound": "direct", "rules_mode": "inherit"}')
  res "socksg: user dir - personal Default Direct: $(echo "$r" | head -c 120)" ;;

dnsg)  # один DNS: список 300 000 доменов «Напрямую» (в нём и ya.ru), серверы — настоящие, DoH (77.88.8.8, 8.8.8.8), «DNS на сервере»
  python3 - "$P/big.txt" <<'PY'
import sys
with open(sys.argv[1], "w") as f:
    f.write("awgr6.test\nya.ru\n")
    for i in range(299998):
        f.write(f"n{i}.d{i % 997}.awgr6-list.net\n")
PY
  pkill -f "http.server --bind 127.0.0.1 8091" 2>/dev/null
  nohup python3 -m http.server --bind 127.0.0.1 8091 --directory "$P" >/dev/null 2>&1 &
  sleep 1
  dnscnt_up
  big=$(api POST lists '{"kind": "domains", "source": "http://127.0.0.1:8091/big.txt", "name": "big300k"}' | jq_py 'd["id"]') \
    || { res "dnsg: the list was not added"; exit 1; }
  echo "$big" >"$P/big"
  r=$(api PUT routing "{\"default\": \"up:$(cat "$P/eid")\", \"rules\": [{\"lists\": [\"$(cat "$P/lid2")\"], \"outbound\": \"direct\"}, {\"lists\": [\"ru\"], \"outbound\": \"direct\", \"enabled\": true}, {\"lists\": [\"$big\"], \"outbound\": \"direct\"}]}")
  echo "$r" | grep -q http_error && res "dnsg: routing failed $(echo "$r" | head -c 300)"
  res "dnsg: DNS: $(api PUT server '{"client_dns": "77.88.8.8, 8.8.8.8", "panel_dns": true, "panel_dns_enc": "doh", "confirm": true}' | head -c 200 | noip)"
  t0=$(date +%s)
  for i in $(seq 1 60); do
    n=$(api GET state | python3 -c 'import json, sys
d = json.load(sys.stdin); big = open(sys.argv[1]).read().strip()
l = [x for x in d.get("lists", []) if x.get("id") == big]
print((l[0].get("count") or l[0].get("size") or 0) if l else 0)' "$P/big" 2>/dev/null)
    [ "${n:-0}" -gt 1000 ] 2>/dev/null && break; sleep 5
  done
  res "dnsg: the list loaded in $(( $(date +%s) - t0 ))s: $(api GET state | python3 -c 'import json, sys
d = json.load(sys.stdin); big = open(sys.argv[1]).read().strip()
l = [x for x in d.get("lists", []) if x.get("id") == big]
print({k: v for k, v in (l[0] if l else {}).items() if k not in ("source",)})' "$P/big" | cut -c1-300)"
  sleep 60   # правила с новым списком и программа DNS с ним
  dnsstate dnsg
  dqall dnsg
  sleep 3; res "dnsg: new connections to the DNS servers so far: [$(dnscnt)] (DoH: only y443/g443)"
  python3 "$HERE/memwatch.py" 10 1 "$MODE dnsg idle with the list" | tee -a "$L/results.txt" ;;

snames)  # $3 метка: имена пользователей SOCKS5 — та же программа DNS (счётчик запросов с подсети SOCKS5 к :53) и пути по пользователю
  sdns_up
  c0=$(sdns_cnt)
  out=$(ip netns exec uout python3 - "$HIP" "$(sport)" "$(spw dir)" "$(spw ext)" "x$(date +%s%N | tail -c 8).awgr6.test" <<'PY'
import socket, struct, sys
h, p, pd, pe, rnd = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
def go(user, pw, name):
    s = socket.create_connection((h, p), 8)
    s.sendall(b"\x05\x01\x02"); s.recv(2)
    s.sendall(bytes([1, len(user)]) + user.encode() + bytes([len(pw)]) + pw.encode())
    if s.recv(2) != b"\x01\x00":
        return "DENY"
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name.encode() + struct.pack(">H", 80))
    r = s.recv(10)
    if len(r) < 2 or r[1] != 0:
        return f"REFUSED{r[1]:02x}" if len(r) > 1 else "REFUSED"
    s.sendall(b"GET / HTTP/1.0\r\nHost: " + name.encode() + b"\r\n\r\n")
    s.settimeout(10)
    d = s.recv(200)
    return "HTTP " + d.split(b"\r\n")[0].decode("latin-1")[:30] if d.startswith(b"HTTP/") else "ODD"
for user, pw, name in (("p6dir", pd, "ya.ru"), ("p6dir", pd, "vk.com"), ("p6ext", pe, "ya.ru"), ("p6ext", pe, "vk.com"),
                       ("p6ext", pe, rnd)):
    try:
        print(f"{user} {name}: {go(user, pw, name)}")
    except OSError as e:
        print(f"{user} {name}: ERR {e}")
PY
)
  printf '%s\n' "$out" | while read -r l; do res "snames $3: $l"; done
  c1=$(sdns_cnt)
  res "snames $3: DNS queries from the SOCKS5 users' subnet to :53 where the one DNS program listens: $c0 -> $c1"
  printf '%s\n' "$out" | grep -q '^p6dir ya.ru: HTTP' && printf '%s\n' "$out" | grep -q '^p6ext ya.ru: HTTP' \
    && ! printf '%s\n' "$out" | grep -E '^p6ext vk.com' | grep -q HTTP && [ "${c1:-0}" -gt "${c0:-0}" ] 2>/dev/null \
    && res "snames $3: PASS names of SOCKS5 users go to the one DNS program, the list's domain Direct for both, vk.com of the dead-exit user nowhere" \
    || res "snames $3: FAIL see the lines above" ;;

dnsswitch)  # $3 метка: выключатели под непрерывными новыми именами клиента другого протокола — тот же процесс, ни одной потери
  lab=$3; pause
  nft list table inet u_dns6 >/dev/null 2>&1 || dnscnt_up
  p0=$(dnsprogs)
  c0=$(dnscnt)
  ip netns exec ucli python3 "$HERE/dnsload.py" "$DNSIP" 20 60 awgr6.test "$lab control: AmneziaWG 20/s, no switch" 5 >"$L/dl.txt" 2>&1
  c1=$(dnscnt); dlres "$L/dl.txt"
  res "$lab control: new connections to the DNS servers [$c0] -> [$c1]"
  c0=$(dnscnt)
  ip netns exec ucli python3 "$HERE/dnsload.py" "$DNSIP" 20 150 awgr6.test "$lab: AmneziaWG 20/s under WireGuard off-on twice, SOCKS5 off-on" 5 >"$L/dl.txt" 2>&1 &
  lp=$!; t0=$(date +%s.%N)
  sw() { sleep "$1"; mark "$lab: $2"; local a; a=$(date +%s.%N); r=$(api PUT server "$3"); res "$lab: $2 at +$(python3 -c "print(round($a - $t0, 1))")s, answered in $(since "$a")s: $(echo "$r" | head -c 100 | noip)"; }
  sw 10 "WireGuard off" '{"wg": {"on": false}, "confirm": true}'
  sw 18 "WireGuard on" '{"wg": {"on": true}, "confirm": true}'
  sw 18 "WireGuard off" '{"wg": {"on": false}, "confirm": true}'
  sw 18 "WireGuard on" '{"wg": {"on": true}, "confirm": true}'
  sw 15 "SOCKS5 off" '{"socks": {"on": false}}'
  sw 18 "SOCKS5 on" '{"socks": {"on": true}}'
  wait "$lp"; c1=$(dnscnt); dlres "$L/dl.txt"
  p1=$(dnsprogs)
  res "$lab switches: DNS program [$p0] -> [$p1] $([ "$p0" = "$p1" ] && echo '- the same process' || echo '- CHANGED')"
  res "$lab switches: new connections to the DNS servers [$c0] -> [$c1]"
  res "$lab switches: WireGuard $(cst awg-router-wg) SOCKS5 $(cst awg-router-socks) $(hmode && echo "awgw0 $([ -d /sys/class/net/awgw0 ] && echo up || echo none) awgs0 $([ -d /sys/class/net/awgs0 ] && echo up || echo none)")"
  resume; t=$(wait_wg 120) && res "$lab: the WireGuard client reaches SITE2 again (${t}s)" || res "$lab: the WireGuard client: SITE2 NOT reached"
  pause
  # AmneziaWG выключить и включить под клиентом WireGuard
  c0=$(dnscnt)
  ip netns exec uwg python3 "$HERE/dnsload.py" "$DNSIP" 20 90 awgr6.test "$lab: WireGuard 20/s under AmneziaWG off-on" 5 >"$L/dl2.txt" 2>&1 &
  lp=$!; t0=$(date +%s.%N)
  sw 10 "AmneziaWG off" '{"awg_on": false, "confirm": true}'
  sw 30 "AmneziaWG on" '{"awg_on": true, "confirm": true}'
  wait "$lp"; c1=$(dnscnt); dlres "$L/dl2.txt"
  p2=$(dnsprogs)
  res "$lab AmneziaWG switch: DNS program [$p1] -> [$p2] $([ "$p1" = "$p2" ] && echo '- the same process' || echo '- CHANGED')"
  res "$lab AmneziaWG switch: new connections to the DNS servers [$c0] -> [$c1]"
  resume
  t=$(wait_site2 180) && res "$lab: the AmneziaWG client reaches SITE2 again (${t}s)" || res "$lab: AmneziaWG: SITE2 NOT reached"
  dnsstate "$lab after the switches" ;;

sockssyn)  # часть 6в2, Н29: только выключатель SOCKS5 (режим хоста) под непрерывными именами клиента AmneziaWG — новые соединения
  # к серверам DNS (только SYN) в окне с выключателем против такого же окна без него; три круга; тот же процесс
  lab=$3; pause
  nft list table inet u_dns6 >/dev/null 2>&1 || dnscnt_up
  sw() { sleep "$1"; mark "$lab: $2"; local a; a=$(date +%s.%N); r=$(api PUT server "$3"); res "$lab: $2 at +$(python3 -c "print(round($a - $t0, 1))")s, answered in $(since "$a")s: $(echo "$r" | head -c 100 | noip)"; }
  for k in 1 2 3; do
    c0=$(dnscnt)
    ip netns exec ucli python3 "$HERE/dnsload.py" "$DNSIP" 20 40 awgr6.test "$lab control $k: AmneziaWG 20/s, no switch" 5 >"$L/dl.txt" 2>&1
    c1=$(dnscnt); dlres "$L/dl.txt"
    res "$lab control $k: new connections to the DNS servers [$c0] -> [$c1]"
    c0=$(dnscnt); p0=$(dnsprogs)
    ip netns exec ucli python3 "$HERE/dnsload.py" "$DNSIP" 20 40 awgr6.test "$lab SOCKS5 $k: AmneziaWG 20/s under SOCKS5 off-on" 5 >"$L/dl.txt" 2>&1 &
    lp=$!; t0=$(date +%s.%N)
    sw 8 "SOCKS5 off" '{"socks": {"on": false}}'
    sw 14 "SOCKS5 on" '{"socks": {"on": true}}'
    wait "$lp"; c1=$(dnscnt); dlres "$L/dl.txt"; p1=$(dnsprogs)
    res "$lab SOCKS5 $k: new connections to the DNS servers [$c0] -> [$c1]; DNS program [$p0] -> [$p1] $([ "$p0" = "$p1" ] && echo '- the same process' || echo '- CHANGED')"
  done
  resume ;;

dnsload)  # $3 метка: память и процессор программы DNS — покой, 100 и 300 новых имён в секунду, оба клиента, начало блокировки
  lab=$3; pause
  nft list table inet u_dns6 >/dev/null 2>&1 || dnscnt_up
  python3 "$HERE/memwatch.py" 10 1 "$MODE $lab idle" | tee -a "$L/results.txt"
  python3 "$HERE/memwatch.py" 66 1 "$MODE $lab AmneziaWG 100/s" >"$L/mw.txt" 2>&1 &
  mw=$!; sleep 2
  ip netns exec ucli python3 "$HERE/dnsload.py" "$DNSIP" 100 60 awgr6.test "$lab AmneziaWG 100/s" 5 >"$L/dl.txt" 2>&1
  wait "$mw"; dlres "$L/dl.txt"; grep -E "dnsproxy|sniproxy|panel" "$L/mw.txt" | tee -a "$L/results.txt"
  sleep 10
  python3 "$HERE/memwatch.py" 36 1 "$MODE $lab both clients 50/s each" >"$L/mw.txt" 2>&1 &
  mw=$!; sleep 2
  ip netns exec uwg python3 "$HERE/dnsload.py" "$DNSIP" 50 30 awgr6.test "$lab WireGuard 50/s (with AmneziaWG 50/s)" 5 >"$L/dl2.txt" 2>&1 &
  w2=$!
  ip netns exec ucli python3 "$HERE/dnsload.py" "$DNSIP" 50 30 awgr6.test "$lab AmneziaWG 50/s (with WireGuard 50/s)" 5 >"$L/dl.txt" 2>&1
  wait "$w2"; wait "$mw"; dlres "$L/dl.txt"; dlres "$L/dl2.txt"; grep -E "dnsproxy|sniproxy|panel" "$L/mw.txt" | tee -a "$L/results.txt"
  sleep 10
  python3 "$HERE/memwatch.py" 26 0.5 "$MODE $lab AmneziaWG 300/s" >"$L/mw.txt" 2>&1 &
  mw=$!; sleep 2
  ip netns exec ucli python3 "$HERE/dnsload.py" "$DNSIP" 300 20 awgr6.test "$lab AmneziaWG 300/s" 5 >"$L/dl.txt" 2>&1
  wait "$mw"; dlres "$L/dl.txt"; grep -E "dnsproxy|sniproxy|panel" "$L/mw.txt" | tee -a "$L/results.txt"
  sleep 20
  python3 "$HERE/memwatch.py" 50 0.5 "$MODE $lab block start 300/s" >"$L/mw.txt" 2>&1 &
  mw=$!; sleep 3
  blockdns; mark "$lab: every DNS server silent (all packets dropped)"
  ip netns exec ucli python3 "$HERE/dnsload.py" "$DNSIP" 300 15 awgr6.test "$lab block start 300/s" 10 >"$L/dl.txt" 2>&1
  unblockdns; mark "$lab: the block lifted"
  wait "$mw"; grep '^RESULT' "$L/dl.txt" | sed "s/^RESULT /RESULT $MODE /" | tee -a "$L/results.txt"; grep -E "dnsproxy" "$L/mw.txt" | tee -a "$L/results.txt"
  sleep 35
  ip netns exec ucli python3 "$HERE/dnsload.py" "$DNSIP" 20 10 awgr6.test "$lab after the block 20/s" 5 >"$L/dl.txt" 2>&1; dlres "$L/dl.txt"
  res "$lab: DNS programs [$(dnsprogs)]"
  resume ;;

dotg)  # DoT: 1.1.1.1 и 9.9.9.9
  c0=$(dnscnt)
  res "dotg: DNS: $(api PUT server '{"client_dns": "1.1.1.1, 9.9.9.9", "panel_dns_enc": "dot", "confirm": true}' | head -c 200 | noip)"
  sleep 20
  dnsstate dotg
  dqall dotg
  sleep 3; res "dotg: new connections to the DNS servers [$c0] -> [$(dnscnt)] (DoT: only c853/q853 from now)" ;;

hostg)  # переход в режим хоста (сервер AmneziaWG — на хост; WireGuard — служба; SOCKS5 — кабель); клиенты снова ходят
  t0=$(date +%s.%N); mark "reconfigure to host mode"
  AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$L/reconf.log" 2>&1
  res "hostg: reconfigure rc=$?"; hide_secrets "$DIR"; tail -n 5 "$L/reconf.log" | noip
  echo host >"$P/mode"
  t=$(wait_panel 1.27.0 300) && res "hostg: the panel sees the server after ${t}s" || res "hostg: the panel does NOT see the server"
  for i in $(seq 1 120); do [ -d /sys/class/net/awgs0 ] && [ "$(cst awg-router-socks)" = running/always ] && break; sleep 1; done
  res "hostg: SOCKS5 after ${i}s: $(cst awg-router-socks) cable $([ -d /sys/class/net/awgs0 ] && echo yes || echo no); WireGuard service $(systemctl is-active awg-router-wg 2>/dev/null) awgw0 $([ -d /sys/class/net/awgw0 ] && echo up || echo none)"
  live 7200
  t=$(wait_site2 180) && res "hostg: the AmneziaWG client reaches SITE2 (${t}s)" || res "hostg: AmneziaWG: SITE2 NOT reached"
  t=$(wait_wg 180) && res "hostg: the WireGuard client reaches SITE2 (${t}s)" || res "hostg: the WireGuard client: SITE2 NOT reached"
  dnscnt_up
  dnsstate hostg
  dqall hostg ;;

samesys)  # после уборки: система — как до стенда ($SNAP/sys-before.txt): модуль, источник, ufw, файлы загрузки; ничего от панели
  mkdir -p "$SNAP"; sysnap "$SNAP/sys-end.txt"
  python3 - "$SNAP/sys-before.txt" "$SNAP/sys-end.txt" <<'PY2' | noip | tee -a "$L/results.txt"
import sys
def load(f):
    d, ufw = {}, set()
    for ln in open(f):
        if ln.startswith("  ufw "):
            ufw.add(ln.strip())
        elif ": " in ln or ln.rstrip().endswith(":"):
            k, _, v = ln.rstrip("\n").partition(":")
            d[k] = v.strip()
    return d, ufw
b, ub = load(sys.argv[1])
a, ua = load(sys.argv[2])
skip = ("ufw_added", "apt_lists")       # списки apt меняет любое apt-get update (vpsback)
diff = [f"{k}: [{b.get(k)}] -> [{a.get(k)}]" for k in sorted(set(b) | set(a)) if b.get(k) != a.get(k) and k not in skip]
if ub != ua:
    diff.append(f"ufw rules: added {sorted(ua - ub)}, removed {sorted(ub - ua)}")
print("RESULT own samesys: " + ("PASS the system is as before the stand" if not diff else "FAIL " + "; ".join(diff)))
PY2
  ;;

wipeg)  # удаление «убрать всё» (машину потом вернёт vpsback)
  mark "uninstall: remove everything"
  printf 'yes\n2\n2\n' | timeout 900 script -qec "awg-router uninstall" /dev/null >"$L/uninstall.log" 2>&1
  rc=$?; mark "uninstall ended rc=$rc"
  res "wipeg: uninstall rc=$rc $(tail -n 3 "$L/uninstall.log" | tr '\n' ' ' | noip | cut -c1-300)" ;;

ufwback)  # правила ufw, которые были до стенда и которые унесло удаление (на их порту никто не слушал), — назад
  mkdir -p "$SNAP"; n=0
  ufw show added 2>/dev/null | grep '^ufw ' | sort >"$L/ufw-now" 2>/dev/null || true
  sed -n 's/^  \(ufw .*\)/\1/p' "$SNAP/sys-before.txt" | sort | comm -23 - "$L/ufw-now" | while read -r l; do
    eval "$l" >/dev/null 2>&1 && echo "back: $l"
  done | tee "$L/ufw-back" | noip
  res "ufwback: $(wc -l <"$L/ufw-back") rule(s) from before the stand put back" ;;

dnsmon)  # взгляд за программой DNS (pid, на скольких адресах :53, интерфейсы серверов) до конца задания
  pkill -f "dmon.py" 2>/dev/null
  nohup python3 "$HERE/dmon.py" 3600 >>"$L/dmon.log" 2>&1 &
  sleep 2; res "dnsmon: $(tail -n 1 "$L/dmon.log")" ;;

dnsmonlog)  # взгляд и отметки — по времени (адреса — <ip>)
  echo "== dmon"; cat "$L/dmon.log" 2>/dev/null | tail -n 80
  echo "== marks"; tail -n 60 "$L/marks.txt" 2>/dev/null
  echo "== panel (dns)"; docker logs --since 40m awg-router 2>&1 | grep -iE 'dns|listen|53' | grep -v '"GET \|"POST \|"PUT ' | tail -n 60 | cut -c1-250 | noip ;;

*) echo "unknown step $STEP"; exit 2 ;;
esac

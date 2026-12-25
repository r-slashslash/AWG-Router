#!/usr/bin/env bash
# ВРЕМЕННЫЙ стенд этапа 2.5, часть 5 (1.27.0): один образ на тестовом VPS в России (1 vCPU, 961 МБ, ядро 6.8, модуль ядра
# AmneziaWG, ufw включён, Docker 29 с хранилищем образов containerd) — настоящее скачивание с ghcr.io (время, байты на сетевой
# карте, повторы; один образ ветки против двух образов 1.26.0), сборка на месте на 1 vCPU (время, пик памяти, место; путь
# установщика «готового образа нет» с IMAGES на несуществующий отпечаток), обновление 1.26.0 → ветка, откат на 1.26.0 и снова
# вперёд с настоящими перезагрузками в обоих режимах, место на диске до и после, что видит Docker (iview.py), мимо выходов — 0
# (сайт SITE1 за мёртвым выходом «По умолчанию»: счётчики сайта и ответы клиентам), потом VPS как был (samesys).
# Часть 5б — новая установка ветки с выключенными протоколами (шаги ninst, noff, nprep, nedit, nwatch, nlocal, ctout,
# npost, non; основа — audit/m6/ni.sh части 4б): всё выключено, ни один порт не слушает (взгляд nwatch.py раз в 0,05 с — с
# начала установки и с первых секунд загрузки), снаружи — молчит (машина GitHub из настоящего интернета: ext25.py; своя сеть
# uout по IPv4 и IPv6), правки до включения, настоящая перезагрузка, включение каждого — клиенты всех трёх доходят.
# Основа — audit/vps24 этапа 2.4 (установка, клиенты, перезагрузка, удаление «убрать всё», vpsback, samesys) и iview.py стенда
# части 4 этапа 2.5 (audit/m6 ветки audit-tmp-25g). Адреса сервера не печатаются (::add-mask:: и замена в выводе).
#   sudo bash vps.sh <метка> <шаг> [аргументы]
set -uo pipefail
MODE=$1; STEP=$2
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HERE="$SRC/audit/vps25"
DIR=/opt/awg-router
SDIR=$DIR/awg-server/socks
P=/opt/awgr25                 # скрипты, программы клиентов, конфиги — переживают перезагрузку
L=/var/lib/awgr25             # журналы — тоже
SNAP=/root/awgr25snap         # снимки системы до стенда и в конце (переживают уборку $P и $L)
REL=v1.26.0
REL_URL="https://github.com/r-slashslash/AWG-Router/releases/download/$REL/awg-router.tar.gz"
S1=203.0.113.80; S2=203.0.113.81; SP=8088; SP5=8090; DNSIP=77.88.8.8
case "$STEP" in samesys|ufwback|bye) ;; *) mkdir -p "$P" "$L" ;; esac
# shellcheck source=/dev/null
. "$SRC/tests/e2e/secrets.sh"
[ -f "$DIR/.env" ] && hide_secrets "$DIR"
HIF=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1)}')
HIP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}')
[ -n "$HIP" ] && echo "::add-mask::$HIP"
HIP6=$(ip -6 -o addr show dev "${HIF:-eth0}" scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | grep -viE '^f[cd]' | head -1)
[ -n "$HIP6" ] && echo "::add-mask::$HIP6"
trap '[ -d "$L" ] && scrub_logs "$L"' EXIT
res() { if [ -d "$L" ]; then printf 'RESULT %s %s\n' "$MODE" "$*" | tee -a "$L/results.txt"; else printf 'RESULT %s %s\n' "$MODE" "$*"; fi; }
note() { printf '\n--- %s %s\n' "$(date +%T)" "$*"; }
srv_rules() { echo "forward $(iptables -S FORWARD 2>/dev/null | grep -cE ' (awg0|awgw0) ') nat $(iptables -t nat -S POSTROUTING 2>/dev/null | grep -cE -- '-s 10\.[0-9.]+/[0-9]+ .*MASQUERADE')"; }
noip() {
  local s; s=$(sed -E 's/([0-9]{1,3}\.){3}[0-9]{1,3}/<ip>/g')
  [ -n "${HIP6:-}" ] && s=${s//$HIP6/<ip6>}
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
    except (OSError, ValueError) as e:
        return {"error": str(e)[:200]}
call("POST", "login", {"password": "$(envget PANEL_PASSWORD)"})
m, p, b = sys.argv[1:4]
# тело «@файл» — из файла (копия панели больше предела одного аргумента оболочки; часть 2а4)
print(json.dumps(call(m, p, json.loads(open(b[1:]).read() if b.startswith("@") else b) if b else None)))
PY
}
jq_py() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
qk() { python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1"; }
cst() { local v; v=$(docker container inspect -f '{{.State.Status}}/{{.HostConfig.RestartPolicy.Name}}' "$1" 2>/dev/null | head -1); echo "${v:-none}"; }
ver() { api GET state 2>/dev/null | jq_py 'd["version"]["current"]' 2>/dev/null; }
nmode() { cat "$P/mode" 2>/dev/null || echo container; }
hmode() { [ "$(nmode)" = host ]; }
wait_panel() { # $1 версия, $2 с → через сколько панель этой версии видит сервер
  local i v
  for i in $(seq 1 "$2"); do
    v=$(ver) && [ "$v" = "$1" ] && [ "$(api GET state | jq_py 'bool(d["target"] and d["target"]["exists"])' 2>/dev/null)" = True ] && { echo "$i"; return 0; }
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
wait_wg() { wait_log "$L/probe-wg.log" "$1" 3; }
sitecnt() { # $1 файл: именованные счётчики сайта → JSON
  ip netns exec usite nft -j list counters table inet cnt 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except ValueError:
    d = {}
print(json.dumps({x["counter"]["name"]: x["counter"]["packets"] for x in d.get("nftables", []) if "counter" in x}))' >"$1"
}
rxb() { cat "/sys/class/net/$HIF/statistics/rx_bytes" 2>/dev/null || echo 0; }
dfree() { df -Pm / | awk 'NR==2{print $4}'; }
dused() { df -Pm / | awk 'NR==2{print $3}'; }
mb() { python3 -c "import sys; print(round(int(sys.argv[1]) / 1048576, 1))" "$1"; }
since() { python3 -c "import sys, time; print(round(time.time() - float(sys.argv[1]), 1))" "$1"; }
dsys() { docker system df --format '{{.Type}}={{.Size}}' 2>/dev/null | tr '\n' ' '; }
dimgs() { docker images --format '{{.Repository}}:{{.Tag}}={{.Size}}' 2>/dev/null | grep -E 'awg-router|amnezia|awgr25' | sort | tr '\n' ' '; }
iv() { # $1 метка: что видит Docker (образ, имена, точка входа, проверка здоровья, тома каждого контейнера; наши образы без контейнера)
  python3 "$HERE/iview.py" "$(ver)" - 2>&1 | while IFS= read -r l; do res "iview $1: $l"; done
}
disk() { # $1 метка
  res "disk $1: / used $(dused) MB, free $(dfree) MB; docker [$(dsys)]; images [$(dimgs)]; build cache $(docker builder du 2>/dev/null | awk '/^Total:/{print $2}'); dangling volumes $(docker volume ls -qf dangling=true 2>/dev/null | wc -l)"
}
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
    echo "units: $(ls /etc/systemd/system 2>/dev/null | grep -E '^(awg-router|awg-quick|awgr25)' | tr '\n' ' ')"
    echo "wants: $(ls /etc/systemd/system/multi-user.target.wants 2>/dev/null | grep -E '^(awg-router|awg-quick|awgr25)' | tr '\n' ' ')"
    echo "containers: $(docker ps -a --format '{{.Names}}' 2>/dev/null | grep -E 'awg|amnezia' | sort | tr '\n' ' ')"
    echo "images: $(docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep -E 'awg-router|amnezia|awgr25' | sort | tr '\n' ' ')"
    echo "images_all: $(docker images -q 2>/dev/null | wc -l)"
    echo "build_cache: $(docker builder du 2>/dev/null | awk '/^Total:/{print $2}')"
    echo "volumes: $(docker volume ls -q 2>/dev/null | wc -l)"
    echo "nft_tables: $(nft list tables 2>/dev/null | grep -E 'awg' | awk '{print $2":"$3}' | tr '\n' ' ')"
    echo "ipt_rules: $({ iptables-save; ip6tables-save; } 2>/dev/null | grep -cE 'awgr|awg0|awgw0|awgs0')"
    echo "links: $(ip -o link 2>/dev/null | awk -F': ' '{print $2}' | cut -d@ -f1 | grep -E '^(awg|usite|uc0|uo0|uw0)' | tr '\n' ' ')"
    echo "netns: $(ip netns list 2>/dev/null | awk '{print $1}' | grep -E '^u(site|cli|out|wg)$' | tr '\n' ' ')"
    echo "docker: $(systemctl is-active docker 2>/dev/null) $(docker version -f '{{.Server.Version}}' 2>/dev/null)"
    echo "listen80: $(ss -Hltn 'sport = :80' 2>/dev/null | grep -c .)"
  } >"$1" 2>/dev/null
}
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
live() { # сети и пробы заново — вне задания (systemd-run): процессы задания раннер убивает в конце задания
  ip netns list 2>/dev/null | grep -qw usite && sitecnt "$L/seg-$(date +%s).json"   # счётчики сайта boot.sh обнулит
  systemctl stop awgr25-live.service awgr25-probe.service >/dev/null 2>&1
  systemctl reset-failed awgr25-live.service >/dev/null 2>&1
  systemd-run --unit=awgr25-live -p Type=oneshot -p RemainAfterExit=yes "$P/boot.sh" "${1:-7200}" >/dev/null 2>&1
  res "live: networks and probes (re)started: $(systemctl is-active awgr25-live.service 2>/dev/null)"
}
bpsee() { # $1 метка, $2 ожидаемое «a w s», $3 с какого времени → PASS/FAIL и сколько раз каждый дошёл до SITE1 и SITE2
  python3 - "$L" "$1" "$2" "$3" <<'PY'
import sys
L, label, want, t0 = sys.argv[1], sys.argv[2], sys.argv[3].split(), float(sys.argv[4])
out, bad = [], False
for (f, who, k1, k2), w in zip((("probe.log", "AmneziaWG", 1, 2), ("probe-wg.log", "WireGuard", 1, 2), ("sp-out4.log", "SOCKS5", 2, 1)), want):
    if w == "-":
        continue
    n = a = b = 0
    for ln in open(f"{L}/{f}"):
        p = ln.split()
        try:
            t = float(p[0])
        except (ValueError, IndexError):
            continue
        if t < t0 or len(p) <= max(k1, k2):
            continue
        n += 1
        a += p[k1] == "OK"
        b += p[k2] == "OK"
    good = n > 3 and b >= 0.7 * n and (a >= 0.7 * n if w == "1" else a == 0)
    bad |= not good
    out.append(f"{who} SITE1 {a}/{n} SITE2 {b}/{n}" + ("" if good else f" <-- want {w}"))
print(("FAIL " if bad else "PASS ") + label + ": " + "; ".join(out))
PY
}
bp() { # $1 метка, $2 тело PUT /api/routing, $3 ожидаемое
  local r t0; r=$(api PUT routing "$2")
  echo "$r" | grep -q http_error && { res "by protocol: FAIL $1: refused $(echo "$r" | head -c 200 | noip)"; return; }
  sleep 12; t0=$(date +%s.%N); sleep 25; res "by protocol: $(bpsee "$1" "$3" "$t0")"
}
gap() { # $1 файл проб, $2 t0, $3 t1, $4 поле → «SITE2 OK x of y; the longest gap without OK Ns»
  python3 - "$1" "$2" "$3" "${4:-3}" <<'PY'
import sys
f, t0, t1, k = sys.argv[1], float(sys.argv[2]), float(sys.argv[3]), int(sys.argv[4]) - 1
n = ok = 0
last = t0
gap = 0.0
try:
    for ln in open(f):
        p = ln.split()
        if len(p) <= k:
            continue
        try:
            t = float(p[0])
        except ValueError:
            continue
        if t < t0 or t > t1:
            continue
        n += 1
        if p[k] == "OK":
            ok += 1
            gap = max(gap, t - last)
            last = t
    gap = max(gap, t1 - last)
except OSError:
    pass
print(f"SITE2 OK {ok} of {n}; the longest gap without OK {gap:.1f}s")
PY
}
pullone() { # $1 ссылка, $2 метка → строка; до трёх попыток (как человек, у которого скачивание оборвалось: снова)
  local k r0 t0 rc out
  for k in 1 2 3; do
    r0=$(rxb); t0=$(date +%s.%N)
    timeout 600 docker pull "$1" >"$L/pull-$2-$k.log" 2>&1; rc=$?
    out="try $k rc=$rc in $(since "$t0")s, rx $(mb $(( $(rxb) - r0 ))) MB"
    [ "$rc" = 0 ] && { echo "$out"; return 0; }
    echo "$out [$(tail -n 1 "$L/pull-$2-$k.log" | cut -c1-120 | noip)];"
    sleep 10
  done
  return 1
}
upd() { # $1 метка, $2 архив (file://… или адрес выпуска), $3 ждать версию → update с замером: время, байты, место, что сказал установщик
  local t0 r0 d0 rc t log
  t0=$(date +%s.%N); r0=$(rxb); d0=$(dused)
  log="$L/update-$1.log"
  mark "update $1 ($2)"
  python3 "$HERE/msamp.py" "$L/msamp-$1.log" "$HIF" 0 /dev/null 3600 >/dev/null 2>&1 &
  local sp=$!
  local n; for n in 1 2 3 4 5; do      # ghcr.io из России рвётся: обновление тогда честно не состоялось — ещё раз
    AWGR_SRC_URL="$2" timeout 3000 awg-router update </dev/null >"$log" 2>&1; rc=$?
    [ "$rc" != 0 ] && grep -qE 'Could not download|did not download' "$log" || break      # проверка Щ, 1а: .sha256 выпуска из России не скачался
    res "$1: try $n: not downloaded, once more"; sleep 20
  done
  kill "$sp" 2>/dev/null
  local t1; t1=$(date +%s.%N)
  hide_secrets "$DIR"; scrub_logs "$L"
  res "$1: update rc=$rc in $(since "$t0")s, rx $(mb $(( $(rxb) - r0 ))) MB on the network card, / used $(( $(dused) - d0 )) MB more (now free $(dfree) MB)"
  res "$1: the installer said: $(grep -E 'Downloading|Could not download|Building|no ready image|Not enough disk|Build failed|Nothing was changed|AmneziaWG runs on|rolled back|Done|!|WARN' "$log" | sed 's/\x1b\[[0-9;]*m//g' | tr -s ' ' | tr '\n' '|' | cut -c1-700 | noip)"
  [ -s "$DIR/data/pull.log" ] && res "$1: pull.log: $(tail -n 2 "$DIR/data/pull.log" | tr '\n' ' ' | cut -c1-200 | noip)"
  res "$1: memory during the update: $(python3 "$HERE/msum.py" "$L/msamp-$1.log" "$t0" "$t1")"
  t=$(wait_panel "$3" 300) && res "$1: the panel $3 sees the server (looked ${t}s)" || res "$1: FAIL the panel $3 does NOT see the server"
  t=$(wait_site2 120) && res "$1: the AmneziaWG client reaches SITE2 (${t}s); during the update: $(gap "$L/probe.log" "$t0" "$t1" 3)" \
    || res "$1: FAIL the AmneziaWG client does NOT reach SITE2 ($(tail -n 1 "$L/probe.log"))"
  return "$rc"
}
mkarch() { # $1 файл, $2 строка IMAGES (пусто — без IMAGES) → архив кода ветки
  rm -rf "$P/br" && mkdir -p "$P/br/awg-router"
  tar -C "$SRC" --exclude=./audit --exclude=./.github --exclude=./e2e-src -cf - . | tar -C "$P/br/awg-router" -xf -
  [ -n "$2" ] && printf '%s\n' "$2" >"$P/br/awg-router/IMAGES"
  tar -C "$P/br" -czf "$1" awg-router && rm -rf "$P/br"
}
others() { # $1 метка: вход WireGuard и SOCKS5 — какие есть и доходят ли их клиенты (только 1.27.0)
  local t
  if [ -s "$P/wgc.conf" ]; then
    t=$(wait_wg 120) && res "$1: the WireGuard client reaches SITE2 (${t}s)" || res "$1: FAIL the WireGuard client does NOT reach SITE2 ($(tail -n 1 "$L/probe-wg.log"))"
  fi
  if [ -s "$P/sport" ]; then
    for u in loc out4 out6; do
      [ -s "$P/pw-$u" ] || continue
      t=$(wait_log "$L/sp-$u.log" 120 2) && res "$1: SOCKS5 $u reaches SITE2 (${t}s)" || res "$1: FAIL SOCKS5 $u does NOT reach SITE2 ($(tail -n 1 "$L/sp-$u.log"))"
    done
  fi
}

# ---- часть 5б: новая установка с выключенными протоколами (основа — audit/m6/ni.sh части 4б) ----
NI_AWGP2=24799; NI_WGP2=27311; NI_WGNET2=10.77.7.0/24; NI_SP2=27322; NI_SNET2=10.78.8.0/24
WGD=$DIR/awg-server/wg
OWNG=$DIR/awg-server/data/awgr-guard-awg0.nft
ni_wgp() { sed -n 's/^ListenPort *= *//p' "$WGD/awgw0.conf" 2>/dev/null | head -1; }
ni_wgnet() { sed -n 's/^Address *= *//p' "$WGD/awgw0.conf" 2>/dev/null | cut -d, -f1 | head -1; }
ni_sp() { sed -n 's/^ListenPort *= *//p' "$SDIR/socks.conf" 2>/dev/null | head -1; }
ni_snet() { sed -n 's/^Address *= *//p' "$SDIR/socks.conf" 2>/dev/null | cut -d, -f1 | head -1; }
ni_srv() { api GET server 2>/dev/null; }
ni_sw() { ni_srv | jq_py 'json.dumps([d.get("awg_on"), (d.get("wg") or {}).get("on"), (d.get("socks") or {}).get("on")])' 2>/dev/null; }
ni_ap() { ni_srv | jq_py 'd.get("port") or ""' 2>/dev/null; }
ni_apnow() { if [ -f "$P/edited" ]; then echo "$NI_AWGP2"; else cut -d' ' -f1 "$P/ports-first" 2>/dev/null; fi; }
insub() { python3 -c 'import ipaddress,sys; sys.exit(0 if ipaddress.ip_interface(sys.argv[1]).network.subnet_of(ipaddress.ip_network(sys.argv[2])) else 1)' "$1" "$2" 2>/dev/null; }
ni_listen() { # $1 порт → «udp»/«tcp»: кто слушает на хосте
  local o=""
  ss -Hlun 2>/dev/null | awk '{print $4}' | grep -qE "[:.]$1\$" && o="udp"
  ss -Hltn 2>/dev/null | awk '{print $4}' | grep -qE "[:.]$1\$" && o="$o tcp"
  echo "$o"
}
ni_ports() { # порты серверов (первые и после правки) → файл взгляда
  local a w s
  read -r a w s <"$P/ports-first" 2>/dev/null
  echo "awg:${a:-0} awg2:$NI_AWGP2 wg:${w:-0} wg2:$NI_WGP2 socks:${s:-0} socks2:$NI_SP2" >"$L/ni-ports"
}
ni_allports() { tr ' ' '\n' <"$L/ni-ports" 2>/dev/null | cut -d: -f2 | grep -vx 0 | grep . | sort -u; }
probesvc() { # служба проб и взгляда при загрузке — до Docker и служб серверов
  cat >/etc/systemd/system/awgr25-probe.service <<UNIT
[Unit]
Description=AWG Router stage 2.5 part 5 probes (temporary)
DefaultDependencies=no
After=local-fs.target systemd-modules-load.service
Before=docker.service containerd.service network-online.target awg-quick@awg0.service awg-router-wg.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$P/boot.sh 7200
[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
}
awgconf() { # $1 ключ клиента AmneziaWG, $2 порт сервера, $3 файл конфига (для setconf), $4 файл адреса
  api GET "users/$(qk "$1")/config" | jq_py 'd["conf"]' >"$L/c-orig.conf"
  python3 - "$L/c-orig.conf" "$HIP:$2" "$3" "$4" "$S1/32, $S2/32, $DNSIP/32" <<'PY'
import sys
src, ep, out, addr, allowed = sys.argv[1:6]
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
            open(addr, "w").write(v.split(",")[0].strip())
        if k in ("DNS", "Address", "MTU"):
            continue
        iface.append(f"{k} = {v}")
    elif sec == "[Peer]":
        if k in ("AllowedIPs", "Endpoint", "PersistentKeepalive"):
            continue
        peer.append(f"{k} = {v}")
open(out, "w").write("[Interface]\n" + "\n".join(iface) + "\n\n[Peer]\n" + "\n".join(peer)
                     + f"\nEndpoint = {ep}\nAllowedIPs = {allowed}\nPersistentKeepalive = 5\n")
PY
  rm -f "$L/c-orig.conf"; chmod 600 "$3" "$4"
}
ni_quiet() { # $1 метка: у выключенных ничего не работает, ни один порт серверов (первый и после правки) не слушает
  local bad="" p
  if hmode; then
    [ -d /sys/class/net/awg0 ] && bad="$bad host-awg0"
    systemctl is-active -q awg-quick@awg0 2>/dev/null && bad="$bad host-service"
  else [ "$(docker container inspect -f '{{.State.Running}}' amnezia-awg2 2>/dev/null)" = true ] && bad="$bad own-running"; fi
  [ "$(docker container inspect -f '{{.State.Running}}' awg-router-wg 2>/dev/null)" = true ] && bad="$bad wg-input"
  systemctl is-active -q awg-router-wg 2>/dev/null && bad="$bad wg-service"
  [ -d /sys/class/net/awgw0 ] && bad="$bad awgw0"
  [ "$(docker container inspect -f '{{.State.Running}}' awg-router-socks 2>/dev/null)" = true ] && bad="$bad socks-input"
  for p in $(ni_allports); do [ -n "$(ni_listen "$p")" ] && bad="$bad listen:$p"; done
  if [ -z "$bad" ]; then res "$1: quiet - nothing runs, no server port listens ($(ni_allports | tr '\n' ' ')) (as it must)"
  else res "$1: FAIL NI-OPEN:$bad"; fi
}
ni_off() { # $1 метка, $2 ожидаемые выключатели [AmneziaWG, WireGuard, SOCKS5]
  local sw ap wp sp own
  sw=$(ni_sw)
  [ "$sw" = "$2" ] && res "$1: switches [AmneziaWG, WireGuard, SOCKS5] = $sw (as it must)" || res "$1: FAIL NI-SWITCH switches = $sw, want $2"
  ap=$(ni_apnow); wp=$(ni_wgp); sp=$(ni_sp)
  [ -n "$wp" ] && [ -n "$(ni_wgnet)" ] && res "$1: WireGuard (off) has its port $wp and subnet $(ni_wgnet)" || res "$1: FAIL NI-NOFILES WireGuard has no port or subnet"
  [ -n "$sp" ] && [ -n "$(ni_snet)" ] && res "$1: SOCKS5 (off) has its port $sp and subnet $(ni_snet)" || res "$1: FAIL NI-NOFILES SOCKS5 has no port or subnet"
  if [ -n "$ap" ] && [ -n "$wp" ] && [ -n "$sp" ] && [ "$ap" != "$wp" ] && [ "$ap" != "$sp" ] && [ "$wp" != "$sp" ]; then res "$1: three different ports: AmneziaWG $ap, WireGuard $wp, SOCKS5 $sp"
  else res "$1: FAIL NI-PORTS AmneziaWG ${ap:-?}, WireGuard ${wp:-?}, SOCKS5 ${sp:-?}"; fi
  if hmode; then
    if systemctl is-enabled -q awg-quick@awg0 2>/dev/null; then res "$1: FAIL NI-HOST the AmneziaWG service is enabled"
    else res "$1: the AmneziaWG service: $(systemctl is-active awg-quick@awg0 2>/dev/null)/$(systemctl is-enabled awg-quick@awg0 2>/dev/null), awg0 $([ -d /sys/class/net/awg0 ] && echo up || echo none)"; fi
  else
    own=$(docker container inspect -f '{{.State.Status}} {{.HostConfig.RestartPolicy.Name}}' amnezia-awg2 2>/dev/null | head -1)
    case "$own" in "created no"|"exited no") res "$1: own container made, not running, policy no ($own); guard [$(head -1 "$OWNG" 2>/dev/null | cut -c1-60)]" ;;
      *) res "$1: FAIL NI-OWN own container: ${own:-none}" ;; esac
  fi
  res "$1: WireGuard container $(cst awg-router-wg), service $(systemctl is-active awg-router-wg 2>/dev/null); SOCKS5 container $(cst awg-router-socks); awg-off.json $([ -f "$DIR/data/awg-off.json" ] && echo yes || echo no), new-install.json $([ -f "$DIR/data/new-install.json" ] && echo left || echo gone)"
  ni_quiet "$1"
  iv "$1"
}
ni_client_quiet() { # $1 метка: клиент AmneziaWG выключенного сервера — без рукопожатия и ни одного ответа сайта с последнего запуска проб
  local t0 hs ok n
  t0=$(awk '/boot.sh start/{t = $1} END {print t}' "$L/marks.txt")
  hs=$(ip netns exec ucli "$P/bin/awg" show ucli0 latest-handshakes 2>/dev/null | awk '{print $2}')
  n=$(awk -v t="$t0" '$1 >= t' "$L/probe.log" 2>/dev/null | wc -l)
  ok=$(awk -v t="$t0" '$1 >= t && ($2 == "OK" || $3 == "OK")' "$L/probe.log" 2>/dev/null | wc -l)
  if [ "${hs:-0}" = 0 ] && [ "$ok" = 0 ] && [ "$n" -gt 0 ]; then res "$1: the AmneziaWG client of the switched-off server gets nowhere: no handshake, SITE2 0 of $n tries (as it must)"
  else res "$1: FAIL NI-CLIENT the AmneziaWG client of the switched-off server: handshake=${hs:-?}, OK $ok of $n"; fi
}
ni_socks_quiet() { # $1 метка, $2 с какого времени: пробы SOCKS5 со всех сторон — только SILENT или RST (дальше TCP никто)
  local u f c bad=""
  for u in loc out4 out6; do
    f="$L/sp-$u.log"; [ -s "$f" ] || continue
    c=$(awk -v t="$2" '$1 >= t {print $2}' "$f" | sort | uniq -c | awk '{printf "%s x%s ", $2, $1}')
    awk -v t="$2" '$1 >= t && $2 != "SILENT" && $2 != "RST" && $2 != "NOPORT"' "$f" | grep -q . && bad="$bad $u"
    res "$1: SOCKS5 probe $u while off: ${c:-no tries}"
  done
  [ -z "$bad" ] && res "$1: SOCKS5 - no side got past TCP (SILENT or RST only, as it must)" || res "$1: FAIL NI-SOCKS a side got further than SILENT/RST:$bad"
}
ni_watch_report() { # $1 метка: с начала новой установки (ni-t0) до этого мига
  python3 - "$L/nwatch.log" "$(cat "$L/ni-t0" 2>/dev/null || echo 0)" "$(ni_allports | tr '\n' ',')" "$MODE" "$1" <<'PY' | tee -a "$L/results.txt"
import sys
import time
f, t0, ports, mode, label = sys.argv[1], float(sys.argv[2]), {int(x) for x in sys.argv[3].split(",") if x}, sys.argv[4], sys.argv[5]
t1 = time.time()
n = downs = 0
bad = []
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
    if t < t0 or t > t1:
        continue
    n += 1
    kv = dict(x.split("=", 1) for x in p[1:] if "=" in x)
    downs += kv.get("docker") == "down"
    b = [f"{k}=running" for k in ("awg", "wg", "socks") if kv.get(k) == "running"]
    b += [f"{k}=1" for k in ("awg0", "awgw0") if kv.get(k) == "1"]
    for k in ("u", "t"):
        got = {int(x) for x in kv.get(k, "[]").strip("[]").split(",") if x.isdigit()}
        if got & ports:
            b.append(f"{k}-listen={sorted(got & ports)}")
    if b:
        bad.append(f"{t:.2f} " + " ".join(b))
print(f"RESULT {mode} {label}: the look every 0.05 s - {n} changes over {t1 - t0:.0f}s (Docker not answering in {downs}); server ports {sorted(ports)}")
if not n:
    print(f"RESULT {mode} {label}: FAIL NI-WATCH no look lines")
elif bad:
    print(f"RESULT {mode} {label}: FAIL NI-UP something ran or a server port listened before switching on: {'; '.join(bad[:5])}")
else:
    print(f"RESULT {mode} {label}: nothing ran and no server port listened before switching on (as it must)")
PY
}
ni_target() { # $1 файл: адрес, порты (нынешние и до правки), конфиги клиентов «снаружи», пользователь SOCKS5 «снаружи»
  local a0 w0 s0
  read -r a0 w0 s0 <"$P/ports-first"
  python3 - "$1" "$HIP" "$(ni_apnow)" "$a0" "$(ni_wgp)" "$w0" "$(ni_sp)" "$s0" "$P" <<'PY'
import json, os, sys
out, h, ap, ap0, wp, wp0, sp, sp0, P = sys.argv[1:10]
def rd(n):
    try:
        return open(os.path.join(P, n)).read()
    except OSError:
        return ""
pw = rd("pw-ext").strip()
t = {"h": h, "ap": ap, "ap0": ap0, "wp": wp, "wp0": wp0, "sp": sp, "sp0": sp0,
     "ac": rd("ext-a.conf"), "aa": rd("ext-a-addr").strip(), "wc": rd("ext-w.conf"), "wa": rd("ext-w-addr").strip(),
     "u": [["p25ext", pw]] if pw else []}
open(out, "w").write(json.dumps(t))
os.chmod(out, 0o600)
PY
}

# ---- проверка Ч, часть 2а2 (2а.01, 2а.11): выключатели обновившегося через настоящую перезагрузку ----
sw_check() { # $1 метка, $2 ожидаемые выключатели [AmneziaWG, WireGuard, SOCKS5]: по API, контейнеры, слушают ли порты, ворота, запись
  local sw ap wp sp rec gates
  sw=$(ni_sw); ap=$(ni_ap); wp=$(ni_wgp); sp=$(cat "$P/sport" 2>/dev/null)
  [ "$sw" = "$2" ] && res "$1: switches [AmneziaWG, WireGuard, SOCKS5] = $sw (as it must)" || res "$1: FAIL SW-SWITCH switches = $sw, want $2"
  rec=$([ -f "$DIR/data/awg-off.json" ] && python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print({k: d.get(k) for k in ("mode", "own", "policy")})' "$DIR/data/awg-off.json" 2>/dev/null || echo none)
  gates=$(nft list set inet awgr_gate ports 2>/dev/null | tr -d '\n' | sed -n 's/.*elements = {\([^}]*\)}.*/\1/p' | tr -s ' ')
  res "$1: containers own $(cst amnezia-awg2), WireGuard $(cst awg-router-wg), SOCKS5 $(cst awg-router-socks); awg-off.json $rec; gates [${gates:-none}]"
  res "$1: listening - AmneziaWG ${ap:-?}: [$(ni_listen "${ap:-0}")], WireGuard ${wp:-?}: [$(ni_listen "${wp:-0}")], SOCKS5 $([ -n "$sp" ] && echo "set: [$(ni_listen "$sp")]" || echo "no port")"
}
sw_watch() { # $1 метка, $2 с какого времени: взгляд раз в 0,05 с — поднимались ли AmneziaWG и WireGuard, слушали ли их порты
  python3 - "$L/nwatch.log" "$2" "$MODE" "$1" <<'PY' | tee -a "$L/results.txt"
import sys
f, t0, mode, label = sys.argv[1], float(sys.argv[2]), sys.argv[3], sys.argv[4]
n = downs = 0
bad, socks_up = [], None
for ln in open(f).read().splitlines() if __import__("os").path.exists(f) else []:
    p = ln.split()
    try:
        t = float(p[0])
    except (ValueError, IndexError):
        continue
    if t < t0:
        continue
    n += 1
    kv = dict(x.split("=", 1) for x in p[1:] if "=" in x)
    downs += kv.get("docker") == "down"
    b = [f"{k}=running" for k in ("awg", "wg") if kv.get(k) == "running"]
    b += [f"{k}=1" for k in ("awg0", "awgw0") if kv.get(k) == "1"]
    lis = kv.get("listen", "[]").strip("[]")
    if lis:
        b.append(f"listen=[{lis}]")
    if kv.get("socks") == "running" and socks_up is None:
        socks_up = t - t0
    if b:
        bad.append(f"+{t - t0:.2f}s " + " ".join(b))
print(f"RESULT {mode} {label}: the look every 0.05 s - {n} changes (Docker not answering in {downs}); SOCKS5 input first running at +{socks_up if socks_up is None else round(socks_up, 1)}s")
if not n:
    print(f"RESULT {mode} {label}: FAIL SW-WATCH no look lines")
elif bad:
    print(f"RESULT {mode} {label}: FAIL SW-UP a switched-off server ran or its port listened: {'; '.join(bad[:6])}")
else:
    print(f"RESULT {mode} {label}: AmneziaWG and WireGuard (off) never ran, their ports never listened (as it must)")
PY
}
# shellcheck source=/dev/null
. "$SRC/audit/s31h/vsx.sh"
# shellcheck source=/dev/null
. "$SRC/audit/s31o/diag.sh"
case "$STEP" in
sxdiag) vsx_diag "$3" ;;
sxdiag2) vsx_diag2 "$3" ;;
sxwgoff) vsx_wgoff ;;
sxdiffstate) vsx_diffstate ;;
perfin) vsx_perfin ;;
perfout) vsx_perfout ;;
sxprep) vsx_prep ;;
sxlive) vsx_live ;;
sxspare) vsx_spare ;;
sxspeed) vsx_speed "$3" ;;
sxab) sx_engine off; vsx_speed "branch, WireGuard exits on the AmneziaWG engine"; sx_engine on ;;
iptclean)  # строки iptables, оставшиеся от прошлого прогона стенда (панели на машине нет)
  [ -e "$DIR" ] && { res "iptclean: $DIR exists, nothing touched"; exit 0; }
  for t in filter nat mangle; do for b in iptables ip6tables; do
    "$b" -t "$t" -S 2>/dev/null | grep -E 'awgr|awg0|awgw0|awgs0' | grep '^-A ' | while read -r r; do echo "$t: $r" | noip; eval "$b -t $t ${r/#-A/-D}"; done
  done; done
  res "iptclean: left $({ iptables-save; ip6tables-save; } 2>/dev/null | grep -cE 'awgr|awg0|awgw0|awgs0')" ;;
sxup) vsx_upd up-branch "file://$P/branch.tgz" 1.27.0 before ;;
sxback) vsx_upd rollback "$REL_URL" 1.26.0 was ;;
sxfwd) vsx_upd fwd "file://$P/branch.tgz" 1.27.0 before ;;
sxbase) sx_base ;;
sxgone) sleep 5; sx_win "uninstall: remove everything"; sx_left "uninstall: remove everything" gone ;;
sxclean) vsx_clean ;;
mxprep) vsx_mxprep ;;         # проверка Щ, часть 3 (3.07) — отсюда
mxprenew) vsx_prenew "$3" ;;
ten) vsx_ten "$3" ;;
mxreset) vsx_reset "$3" ;;
mxsee) mx_see "$3" "$4" "${5:-}" ;;
mxbootprep) vsx_bootprep ;;
mxboot) vsx_boot ;;
mxlife) vsx_life ;;
mxdk) mx_dk "$3"; sx_wait 120 >/dev/null; mx_see "after the Docker restarts" 200 ;;
mxpost) vsx_post "$3" ;;
machine)  # что на машине и откуда скачиваются образы
  res "machine: cpu $(nproc), memory $(free -m | awk '/Mem:/{print $2 " MB, available " $7 " MB"}'), swap $(free -m | awk '/Swap:/{print $2}') MB, / used $(dused) MB free $(dfree) MB, kernel $(uname -r), docker $(docker version -f '{{.Server.Version}}' 2>/dev/null) store [$(docker info -f '{{.DriverStatus}}' 2>/dev/null | cut -c1-80)], module amneziawg: $(modinfo -F version amneziawg 2>/dev/null || echo none), ufw: $(ufw status 2>/dev/null | head -1), ufw rules $(ufw status 2>/dev/null | grep -cE '^[0-9]')"
  res "machine: ghcr.io: $(curl -4 -s -o /dev/null -m 15 -w 'IPv4 v2 %{http_code} in %{time_total}s' https://ghcr.io/v2/ 2>&1); $(curl -6 -s -o /dev/null -m 10 -w 'IPv6 %{http_code}' https://ghcr.io/v2/ 2>&1 || echo 'IPv6 none'); AAAA $(getent ahostsv6 ghcr.io 2>/dev/null | grep -c STREAM)"
  disk machine ;;

branch)  # $3 ссылка на образ ветки в ghcr.io: архив кода ветки с IMAGES одной строкой (обновление его скачивает) — без скачивания заранее
  mkarch "$P/branch.tgz" "PANEL_IMAGE=$3"
  echo "$3" >"$P/branch-ref"
  mkarch "$P/branch-noimg.tgz" "PANEL_IMAGE=ghcr.io/r-slashslash/awg-router@sha256:$(printf '%064d' 0 | tr 0 e)"
  res "branch: archives $(du -k "$P/branch.tgz" | cut -f1) KB, version $(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$SRC/app/version.py"), IMAGES one line; a second one with IMAGES on a digest that does not exist" ;;

pulls)  # настоящее скачивание с ghcr.io из России: один образ ветки ×3 против двух образов 1.26.0 ×2; образы — прочь после каждого
  tmp=$(mktemp -d)
  curl -fsSL --retry 3 -o "$tmp/a.tgz" "$REL_URL" && tar -xzOf "$tmp/a.tgz" awg-router/IMAGES >"$P/rel-images" 2>/dev/null
  rm -rf "$tmp"
  rp=$(sed -n 's/^PANEL_IMAGE=//p' "$P/rel-images"); rs=$(sed -n 's/^SERVER_IMAGE=//p' "$P/rel-images")
  b=$(cat "$P/branch-ref")
  [ -n "$rp" ] && [ -n "$rs" ] || { res "pulls: FAIL no IMAGES in the release archive"; exit 1; }
  d0=$(dused)
  for r in 1 2 3; do
    o=$(pullone "$b" "branch-$r"); rc=$?
    res "pulls: the branch's one image, round $r: $o; / used +$(( $(dused) - d0 )) MB"
    docker image rm "$b" >/dev/null 2>&1; docker image prune -f >/dev/null 2>&1
    [ "$rc" = 0 ] || res "pulls: FAIL the branch's image not downloaded in 3 tries (round $r)"
  done
  for r in 1 2; do
    r0=$(rxb); t0=$(date +%s.%N)
    o1=$(pullone "$rp" "rel-p-$r"); o2=$(pullone "$rs" "rel-s-$r")
    res "pulls: 1.26.0's two images, round $r: panel [$o1] server [$o2]; both: $(since "$t0")s, rx $(mb $(( $(rxb) - r0 ))) MB; / used +$(( $(dused) - d0 )) MB"
    docker image rm "$rp" "$rs" >/dev/null 2>&1; docker image prune -f >/dev/null 2>&1
  done
  res "pulls: after removing them / used +$(( $(dused) - d0 )) MB against the start" ;;

pre)  # $3 container | host: установка 1.26.0 (настоящее скачивание его образов), модуль ядра на VPS уже стоит
  [ -e "$DIR" ] && { res "pre: $DIR exists - the VPS is not clean, stop"; exit 1; }
  for x in amnezia-awg2 awg-router awg-router-net awg-router-wg awg-router-socks; do docker container inspect "$x" >/dev/null 2>&1 && { res "pre: container $x exists, stop"; exit 1; }; done
  [ -e /etc/amnezia/amneziawg ] && { res "pre: /etc/amnezia/amneziawg exists - a host server left, stop"; exit 1; }
  ufw status 2>/dev/null | grep -E '^[0-9]+(/(udp|tcp))?' | awk '{print $1}' | sort -u >"$P/ufw-before"
  echo "$3" >"$P/mode"; rm -f "$P/sport" "$P/wgc.conf"
  tmp=$(mktemp -d)
  curl -fsSL --retry 3 -o "$tmp/a.tgz" "$REL_URL" && sum=$(curl -fsSL --retry 3 "$REL_URL.sha256" | awk '{print $1}') \
    && echo "$sum  $tmp/a.tgz" | sha256sum -c --status || { res "pre: release download failed"; exit 1; }
  mkdir -p "$DIR" && tar -xzf "$tmp/a.tgz" --strip-components=1 -C "$DIR"; rm -rf "$tmp"
  t0=$(date +%s.%N); r0=$(rxb); d0=$(dused)
  mark "install 1.26.0 ($3)"
  env AWGR_INSTALL="$3" AWGR_ACCESS=ssh bash "$DIR/install.sh" </dev/null >"$L/install.log" 2>&1
  rc=$?; hide_secrets "$DIR"; tail -n 4 "$L/install.log" | noip
  t=$(wait_panel 1.26.0 300) && res "pre: install 1.26.0 ($3) rc=$rc in $(since "$t0")s, rx $(mb $(( $(rxb) - r0 ))) MB, / used +$(( $(dused) - d0 )) MB; the panel sees the server" \
    || { res "pre: FAIL install rc=$rc, the panel does NOT see the server"; exit 1; }
  disk "1.26.0 installed"
  iv "1.26.0 installed" ;;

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
  # контейнер «как у приложения» (часть 2а4) — без «DNS на сервере», как у стенда этапа 2.3 (audit/vps6)
  [ -f "$P/app" ] || { api PUT server '{"panel_dns": true, "confirm": true}' | head -c 160 | noip; echo; }
  sleep 20
  api GET "users/$(qk "$pk")/config" | jq_py 'd["conf"]' >"$L/client-orig.conf"
  port=$(sed -n 's/^Endpoint *= *.*:\([0-9]*\)$/\1/p' "$L/client-orig.conf")
  echo "$HIP" >"$P/hostip"; chmod 600 "$P/hostip"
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
  cp "$HERE"/{boot.sh,probe.py,echo.py,sprobe.py} "$P/"; chmod 755 "$P/boot.sh"
  for u in loc out4; do [ -s "$P/pw-$u" ] || python3 -c 'import secrets; print("P25-" + secrets.token_urlsafe(10))' >"$P/pw-$u"; done
  chmod 600 "$P"/pw-*
  cat >/etc/systemd/system/awgr25-probe.service <<EOF
[Unit]
Description=AWG Router stage 2.5 part 5 probes (temporary)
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
  t=$(wait_site2 90) && res "prep: the AmneziaWG client reaches SITE2 (Direct) after ${t}s" || { res "prep: FAIL the AmneziaWG client does NOT reach SITE2"; tail -n 3 "$L/probe.log"; }
  sitecnt "$L/cnt-start.json" ;;

up)  # $3 архив (branch | noimg): обновление 1.26.0 → ветка — так её получат люди
  upd "up-$3" "file://$P/$([ "$3" = noimg ] && echo branch-noimg || echo branch).tgz" 1.27.0
  disk "after up-$3"
  iv "after up-$3" ;;

wgprep)  # клиент WireGuard: сервер WireGuard включён по умолчанию у обновившихся (записи нет), клиент — WireGuard ядра в сети uwg
  for i in $(seq 1 120); do
    if hmode; then [ "$(systemctl is-active awg-router-wg 2>/dev/null)" = active ] && break
    else [ "$(docker container inspect -f '{{.State.Running}}' awg-router-wg 2>/dev/null)" = true ] && break; fi
    sleep 1
  done
  res "wgprep: the WireGuard server after ${i}s: container $(cst awg-router-wg), service $(systemctl is-active awg-router-wg 2>/dev/null)"
  pk=$(api POST users '{"name": "vps-wg", "proto": "wg"}' | jq_py 'd["public_key"]') || { res "wgprep: FAIL no WireGuard client"; exit 1; }
  echo "$pk" >"$P/pk-wg"
  api GET "users/$(qk "$pk")/config" | jq_py 'd["conf"]' >"$L/wg-orig.conf"
  mkwg "$L/wg-orig.conf"; rm -f "$L/wg-orig.conf"
  docker cp awg-router:/usr/bin/wg "$P/bin/wg" 2>/dev/null
  live 7200
  t=$(wait_wg 90) && res "wgprep: the WireGuard client ($(cat "$L/wgtool" 2>/dev/null)) reaches SITE2 after ${t}s" \
    || res "wgprep: FAIL the WireGuard client does NOT reach SITE2 ($(tail -n 2 "$L/probe-wg.log" | tr '\n' ' '))" ;;

socks)  # SOCKS5: включить, пользователи loc (с самого сервера) и out4 (снаружи по IPv4); «Принимать подключения» — обе
  r=$(api PUT server '{"socks": {"on": true}}'); res "socks: switched on: $(echo "$r" | head -c 120 | noip)"
  for i in $(seq 1 180); do [ "$(cst awg-router-socks)" = running/always ] && [ -s "$SDIR/socks.conf" ] && break; sleep 1; done
  sed -n 's/^ListenPort *= *//p' "$SDIR/socks.conf" 2>/dev/null | head -1 >"$P/sport"
  res "socks: the input after ${i}s: $(cst awg-router-socks), port $([ -s "$P/sport" ] && echo set || echo none)"
  for u in loc out4; do
    r=$(api POST users "{\"name\": \"p25-$u\", \"proto\": \"socks\", \"login\": \"p25$u\", \"password\": \"$(cat "$P/pw-$u")\"}")
    echo "$r" | grep -q public_key || res "socks: FAIL no user $u: $(echo "$r" | head -c 160)"
  done
  live 7200
  others "socks" ;;

reboot)  # настоящая перезагрузка: служба проб — до Docker
  sitecnt "$L/seg-$(date +%s).json"
  systemctl enable awgr25-probe.service >/dev/null 2>&1
  mark "reboot in 90 s (mode $(nmode), $3)"
  systemd-run --on-active=90 --timer-property=AccuracySec=1s /bin/systemctl reboot >/dev/null 2>&1 && res "reboot in 90 s ($3)" ;;

post)  # $3 версия: после настоящей загрузки — панель, клиенты, что видит Docker
  while [ "$(cut -d. -f1 /proc/uptime)" -lt 150 ]; do sleep 5; done
  t0=$(awk '/boot.sh start/{t = $1} END {print t}' "$L/marks.txt")
  b0=$(python3 -c "import time; print(time.time() - float(open('/proc/uptime').read().split()[0]))")
  res "after reboot ($(nmode) mode, $3): boot.sh started $(python3 -c "print(round($t0 - $b0, 1))")s after the kernel"
  t=$(wait_panel "$3" 300) && res "after reboot: the panel $3 sees the server (looked ${t}s)" || res "after reboot: FAIL the panel $3 does NOT see the server"
  t=$(wait_site2 200) && res "after reboot: the AmneziaWG client reaches SITE2 (looked ${t}s)" || res "after reboot: FAIL AmneziaWG: SITE2 NOT reached"
  first=$(awk -v t="$t0" '$1 >= t && $3 == "OK" {print $1; exit}' "$L/probe.log")
  res "after reboot: the AmneziaWG client first reached SITE2 +$(python3 -c "print(round(${first:-0} - $t0, 1))")s after boot.sh; the panel started $(docker inspect -f '{{.State.StartedAt}}' awg-router 2>/dev/null | cut -c12-19) UTC"
  [ "$3" = 1.27.0 ] && others "after reboot"
  disk "after reboot $3"
  iv "after reboot $3" ;;

rollback)  # откат на 1.26.0 (настоящее скачивание его образов по его IMAGES) — так откатываются люди
  upd rollback "$REL_URL" 1.26.0
  res "rollback: 1.27.0 left: router $(cst awg-router-net), WireGuard container $(cst awg-router-wg) service $(systemctl is-active awg-router-wg 2>/dev/null), SOCKS5 $(cst awg-router-socks), link $(docker network inspect awgr-link >/dev/null 2>&1 && echo yes || echo no)"
  if [ -s "$P/sport" ]; then
    sleep 10; n0=$(( $(wc -l <"$L/sp-loc.log") - 5 ))
    res "rollback: SOCKS5 loc now: $(tail -n +"$n0" "$L/sp-loc.log" | awk '{print $2}' | sort | uniq -c | tr -s ' ' | tr '\n' ' ') (the input is gone with 1.27.0)"
  fi
  disk "after rollback"
  iv "after rollback" ;;

noimg)  # снова вперёд с IMAGES на несуществующий отпечаток: скачать нечего — установщик собирает на месте или честно отказывает
  v0=$(ver)
  upd noimg "file://$P/branch-noimg.tgz" "$v0"
  res "noimg: the panel now $(ver) (before $v0); build cache $(docker builder du 2>/dev/null | awk '/^Total:/{print $2}')"
  disk "after noimg"
  iv "after noimg" ;;

buildme)  # сборка образа ветки на 1 vCPU той же командой, что у установщика (build_image): время, пик памяти, место
  bd=$(mktemp -d /var/tmp/awgr25b.XXXXXX); tar -xzf "$P/branch.tgz" -C "$bd"
  d0=$(dused); f0=$(dfree); t0=$(date +%s.%N)
  mark "build here (1 vCPU), free $f0 MB"
  echo 0 >"$L/build.pid"
  python3 "$HERE/msamp.py" "$L/msamp-build.log" "$HIF" 250 "$L/build.pid" 5400 >/dev/null 2>&1 &
  sp=$!
  timeout 3600 docker build -t awgr25-build:test "$bd/awg-router" >"$L/buildme.log" 2>&1 &
  bp=$!; echo "$bp" >"$L/build.pid"
  wait "$bp"; rc=$?
  t1=$(date +%s.%N); kill "$sp" 2>/dev/null
  sz=$(docker image inspect -f '{{.Size}}' awgr25-build:test 2>/dev/null || echo 0)
  res "buildme: docker build rc=$rc in $(since "$t0")s; image $(mb "$sz") MB; $(python3 "$HERE/msum.py" "$L/msamp-build.log" "$t0" "$t1")"
  grep -q WATCHDOG "$L/msamp-build.log" && res "buildme: the watchdog stopped the build: $(grep WATCHDOG "$L/msamp-build.log" | head -1 | cut -d' ' -f2-)"
  res "buildme: the kernel's OOM killer during the build: $(journalctl -k --since "@${t0%.*}" 2>/dev/null | grep -ciE 'out of memory|oom-kill') line(s) $(journalctl -k --since "@${t0%.*}" 2>/dev/null | grep -iE 'killed process' | sed -E 's/.*Killed process [0-9]+ \(([^)]*)\).*/\1/' | tr '\n' ' ')"
  res "buildme: the VPN during the build: AmneziaWG $(gap "$L/probe.log" "$t0" "$t1" 3)"
  res "buildme: the slowest steps: $(grep -E '^#[0-9]+ DONE [0-9.]+s' "$L/buildme.log" | sort -t' ' -k3 -rn | head -4 | tr '\n' ' ' | cut -c1-300)"
  tail -n 8 "$L/buildme.log" | noip
  disk "build done, before cleanup"
  docker image rm awgr25-build:test >/dev/null 2>&1
  docker builder prune -f >/dev/null 2>&1          # то, чем убирает за собой установщик (build_image) — без -a
  res "buildme: after the installer's own cleanup (docker builder prune -f): build cache $(docker builder du 2>/dev/null | awk '/^Total:/{print $2}'), / used +$(( $(dused) - d0 )) MB against the start (the test image is gone already)"
  docker builder prune -af >/dev/null 2>&1
  rm -rf "${bd:?}"
  res "buildme: after removing the image and the build cache: / used $(( $(dused) - d0 )) MB against the start (free $(dfree) MB, at the start $f0)"
  disk "after buildme" ;;

fwd)  # снова вперёд — настоящее скачивание
  upd fwd "file://$P/branch.tgz" 1.27.0
  others "fwd"
  disk "after fwd"
  iv "after fwd" ;;

bpst)  # этап 3.1, часть 2а: сразу после обновления — протоколы включены, никто не разделён, «По умолчанию» прежнее
  s=$(api GET state | jq_py 'json.dumps([d["protos_on"], d["routing"]["protos"], d["routing"]["default"], d["servers"], [r.get("protos") for r in d["routing"]["rules"]]])')
  res "by protocol, just updated: $s (exit $(cat "$P/eid"))" ;;

byproto)  # «По умолчанию» и правила по протоколам: тело — как его шлёт вкладка; клиенты — сразу трёх протоколов
  [ -s "$P/lid1" ] || api POST lists "{\"kind\": \"manual\", \"source\": \"$S1/32\", \"name\": \"site1\"}" | jq_py 'd["id"]' >"$P/lid1"
  D="up:$(cat "$P/eid")"; L1=$(cat "$P/lid1")
  R="{\"lists\": [\"$(cat "$P/lid2")\"], \"outbound\": \"direct\"}, {\"lists\": [\"ru\"], \"outbound\": \"direct\"}"
  one() { echo "{\"lists\": [\"$L1\"], \"outbound\": \"direct\", \"comment\": \"only\"$1}"; }
  bp "everyone as AmneziaWG" "{\"default\": \"$D\", \"rules\": [$R]}" "0 0 0"
  bp "WireGuard's own Default - Direct" "{\"default\": \"$D\", \"rules\": [$R], \"protos\": {\"wg\": {\"default\": \"direct\", \"balance\": {\"on\": false, \"skip\": []}}}}" "0 1 0"
  bp "SOCKS5's own Default - Direct" "{\"default\": \"$D\", \"rules\": [$R], \"protos\": {\"wg\": null, \"socks\": {\"default\": \"direct\"}}}" "0 0 1"
  bp "AmneziaWG's row changed, the other two stay" "{\"default\": \"direct\", \"rules\": [$R], \"protos\": {\"wg\": {\"default\": \"$D\"}, \"socks\": {\"default\": \"$D\"}}}" "1 0 0"
  bp "WireGuard's own balancing, all its exits down - Direct" "{\"default\": \"$D\", \"rules\": [$R], \"protos\": {\"socks\": null, \"wg\": {\"default\": \"direct\", \"balance\": {\"on\": true, \"skip\": []}}}}" "0 1 0"
  bp "a rule for AmneziaWG and SOCKS5" "{\"default\": \"$D\", \"rules\": [$R, $(one ', "protos": ["awg", "socks"]')], \"protos\": {\"wg\": null, \"socks\": null}}" "1 0 1"
  bp "a rule for everyone" "{\"default\": \"$D\", \"rules\": [$R, $(one '')]}" "1 1 1"
  bp "a rule for WireGuard only" "{\"default\": \"$D\", \"rules\": [$R, $(one ', "protos": ["wg"]')]}" "0 1 0"
  for c in "" @wg @socks "$(cat "$P/pk-awg")" "$(cat "$P/pk-wg")"; do
    res "by protocol: route check ${c:0:6}: $(api POST trace "{\"client\": \"$c\", \"ip\": \"$S1\"}" | jq_py 'json.dumps([d["result"], d["effective"]])')"
  done ;;

bpseen)  # $3 метка, $4 ожидаемое «AmneziaWG WireGuard SOCKS5» (1 — SITE1 доходит, 0 — нет, - — не смотреть)
  res "by protocol: rules now $(api GET state | jq_py 'json.dumps([[r.get("comment"), r.get("enabled"), r.get("protos")] for r in d["routing"]["rules"]])')"
  t0=$(date +%s.%N); sleep 25; res "by protocol: $(bpsee "$3" "$4" "$t0")" ;;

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
seg = sorted(glob.glob(f"{L}/seg-*.json"))
s1 = sum(load(f).get("s1t", 0) + load(f).get("s1u", 0) for f in seg)
s2 = sum(load(f).get("s2t", 0) + load(f).get("s2u", 0) for f in seg)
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
got = {}
for f, who, k in (("probe.log", "AmneziaWG", 1), ("probe-wg.log", "WireGuard", 1), ("sp-loc.log", "SOCKS5 loc", 2), ("sp-out4.log", "SOCKS5 out4", 2), ("sp-out6.log", "SOCKS5 out6", 2)):
    n = 0
    try:
        for ln in open(f"{L}/{f}"):
            p = ln.split()
            if len(p) > k and p[k] == "OK":
                n += 1
                if n <= 5:
                    print(f"RESULT own leaks: {who} client got SITE1 at {p[0]} - {where(float(p[0]))}")
    except (OSError, ValueError):
        pass
    got[who] = n
print(f"RESULT own leaks: over {len(seg)} segment(s) - SITE1 at the site {s1} (SITE2 {s2}); SITE1 answers to clients {got}")
print("RESULT own leaks: " + ("PASS (nothing past the dead exit)" if not (s1 or any(got.values())) else "FAIL"))
PY
  ;;

summary)
  echo "== FAIL"; grep -E ': FAIL|FAIL ' "$L/results.txt" || echo none
  grep -qE ': FAIL|FAIL ' "$L/results.txt" && echo "SOME FAIL" || echo "ALL PASS" ;;

logs)  # журналы для разбора (адреса — <ip>)
  echo "== marks"; tail -n 60 "$L/marks.txt" 2>/dev/null
  echo "== site counters by segment"; for f in "$L"/seg-*.json; do echo "${f##*/} $(cat "$f")"; done
  for f in "$L"/update-*.log; do echo "== $f"; sed 's/\x1b\[[0-9;]*m//g' "$f" | grep -vE '^\s*$' | tail -n 25 | cut -c1-220 | noip; done
  echo "== buildme (tail)"; tail -n 30 "$L/buildme.log" 2>/dev/null | noip
  for f in "$L"/pull-*.log; do echo "== $f: $(tail -n 2 "$f" | tr '\n' ' ' | cut -c1-200 | noip)"; done ;;

sysnap)  # $3 имя: что от панели и установщика есть в системе ($SNAP/sys-<имя>.txt)
  mkdir -p "$SNAP"; sysnap "$SNAP/sys-$3.txt"
  res "sysnap $3: $(grep -vE '^  ' "$SNAP/sys-$3.txt" | tr '\n' ';' | noip | cut -c1-1200)" ;;

wipeg)  # удаление «убрать всё» (машину потом вернёт vpsback)
  nohup python3 "$SRC/audit/s31h/sxsniff.py" 70 "$PX" "$S3,$S4,$S5,$S6" >"$L/sniff.log" 2>&1 & sniff=$!
  sleep 4
  mark "uninstall: remove everything"
  printf 'yes\n2\n2\n' | timeout 900 script -qec "awg-router uninstall" /dev/null >"$L/uninstall.log" 2>&1
  rc=$?; mark "uninstall ended rc=$rc"
  res "wipeg: uninstall rc=$rc $(tail -n 3 "$L/uninstall.log" | tr '\n' ' ' | noip | cut -c1-300)"
  wait "$sniff"; sed 's/^/sniff /' "$L/sniff.log" | sed "s/${HIP//./\\.}/<server>/g" | cut -c1-900
  disk "after uninstall" ;;

vpsback)  # VPS — как был до стенда: модуль ядра с источником Amnezia и kernel.panic (установщик ветки, --install-kernel)
  tk=$(mktemp -d); tar -xzf "$P/branch.tgz" -C "$tk"
  AWGR_YES=y timeout 1800 bash "$tk/awg-router/install.sh" --install-kernel </dev/null >"$L/kernel.log" 2>&1
  rc=$?; rm -rf "$tk"
  res "vpsback: install-kernel rc=$rc: $(grep -E 'OK|WARN|!|loaded|Loaded|module' "$L/kernel.log" | tail -n 4 | tr '\n' ' ' | noip | cut -c1-300)" ;;

clean)
  note "cleanup"
  systemctl stop awgr25-live.service awgr25-probe.service >/dev/null 2>&1
  systemctl disable awgr25-probe.service >/dev/null 2>&1; rm -f /etc/systemd/system/awgr25-probe.service; systemctl daemon-reload
  systemctl reset-failed awgr25-live.service >/dev/null 2>&1
  pkill -f "python3 $P/" 2>/dev/null; pkill -f "$P/bin/amneziawg-go" 2>/dev/null; pkill -f "http.server --bind 203.0.113.8" 2>/dev/null
  pkill -f "$HERE/msamp.py" 2>/dev/null; rm -f "$P/nw-on" "$P/gw-on"
  for n in usite ucli uout uwg; do ip netns del "$n" 2>/dev/null; done
  for i in usite0 uc0 uo0 uw0; do ip link del "$i" 2>/dev/null; done
  if command -v awg-router >/dev/null 2>&1 && [ -d "$DIR" ]; then
    printf 'yes\n2\n2\n' | timeout 600 script -qec "awg-router uninstall" /dev/null >"$L/uninstall-clean.log" 2>&1
    res "clean: uninstall rc=$? $(tail -n 2 "$L/uninstall-clean.log" | tr '\n' ' ' | noip | cut -c1-200)"
  fi
  bash "$SRC/tests/e2e/cleanup.sh" >/dev/null 2>&1
  systemctl disable --now awg-quick@awg0 >/dev/null 2>&1; ip link del awg0 2>/dev/null
  docker rm -f amnezia-awg2 awg-router-net awg-router-wg awg-router-socks >/dev/null 2>&1
  for c in $(docker ps -a --format '{{.Names}}' | grep -E '^amnezia-awg2-'); do docker rm -f "$c" >/dev/null 2>&1 && res "clean: removed $c"; done
  nft delete table inet awgr_gate 2>/dev/null; nft delete table inet awgr_out 2>/dev/null; nft delete table inet awgr_sport 2>/dev/null
  for t in iptables ip6tables; do "$t" -S INPUT 2>/dev/null | grep 'awgr-socks-' | sed 's/^-A /-D /' | while read -r l; do eval "$t $l"; done; done
  docker image rm -f awgr25-build:test >/dev/null 2>&1
  for i in $(docker images -q 'ghcr.io/r-slashslash/awg-router'); do docker image rm -f "$i" >/dev/null 2>&1; done
  docker image prune -f >/dev/null 2>&1; docker builder prune -af >/dev/null 2>&1
  rm -rf /var/tmp/awgr25b.*
  for r in $(ufw status 2>/dev/null | grep -E '^[0-9]+(/(udp|tcp))?' | awk '{print $1}' | sort -u); do
    grep -qx "$r" "$P/ufw-before" 2>/dev/null || { ufw delete allow "$r" >/dev/null 2>&1 && echo "ufw: removed $r"; }
  done
  [ -d "$DIR" ] && [ ! -e "$DIR/.env" ] && rm -rf "${DIR:?}"
  res "clean: /opt/awg-router $([ -e $DIR ] && echo left || echo gone), containers: [$(docker ps -a --format '{{.Names}}' | tr '\n' ' ')], images [$(docker images --format '{{.Repository}}:{{.Tag}}' | tr '\n' ' ')], tables: [$(nft list tables 2>/dev/null | grep -E 'awgr|cnt' | tr '\n' ' ')], links: [$(ip -o link 2>/dev/null | awk -F': ' '{print $2}' | grep -E '^(awg|usite|uc0|uo0|uw0)' | tr '\n' ' ')], ufw [$(ufw status 2>/dev/null | grep -cE '^[0-9]+/') rules], free disk $(dfree) MB"
  ;;

ufwback)  # правила ufw, которые были до стенда и которые унесло удаление (на их порту никто не слушал), — назад
  mkdir -p "$SNAP"
  ufw show added 2>/dev/null | grep '^ufw ' | sort >"$SNAP/ufw-now" 2>/dev/null || true
  sed -n 's/^  \(ufw .*\)/\1/p' "$SNAP/sys-before.txt" | sort | comm -23 - "$SNAP/ufw-now" | while read -r l; do
    eval "$l" >/dev/null 2>&1 && echo "back: $l"
  done | tee "$SNAP/ufw-back" | noip
  res "ufwback: $(wc -l <"$SNAP/ufw-back") rule(s) from before the stand put back" ;;

samesys)  # после уборки: система — как до стенда ($SNAP/sys-before.txt): модуль, источник, ufw, файлы загрузки; ничего от панели
  mkdir -p "$SNAP"; sysnap "$SNAP/sys-end.txt"
  python3 - "$SNAP/sys-before.txt" "$SNAP/sys-end.txt" <<'PY2' | noip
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
  res "samesys: free disk now $(dfree) MB" ;;

bye)  # стенд прочь целиком: его папки и снимки; пустые папки стенда этапа 2.4 (их создавал каждый запуск его vps.sh)
  rm -rf "${P:?}" "${L:?}" "${SNAP:?}"
  for d in /opt/awgr24 /var/lib/awgr24; do [ -d "$d" ] && rmdir "$d" 2>/dev/null && echo "removed the empty $d"; done
  res "bye: $P $([ -e "$P" ] && echo left || echo gone), $L $([ -e "$L" ] && echo left || echo gone), $SNAP $([ -e "$SNAP" ] && echo left || echo gone)" ;;

# ---- часть 5б: новая установка ветки с выключенными протоколами (основа — audit/m6/ni.sh части 4б) ----
# ---- проверка Ч, часть 2а5 (остаток 2а.14): режим хоста на модуле ядра, WireGuard и «оба» через настоящую перезагрузку,
# настоящее зависание остановки службы ----
swoffw)  # только WireGuard выключить (AmneziaWG и SOCKS5 включены); взгляд — с первых секунд следующей загрузки
  res "swoffw: WireGuard off: $(api PUT server '{"wg": {"on": false}}' | head -c 160 | noip)"
  sleep 15
  cp "$HERE/nwatch.py" "$P/"; echo "awg:$(ni_ap) wg:$(ni_wgp)" >"$L/ni-ports"; touch "$P/nw-on"
  probesvc; live 7200; sleep 5; date +%s.%N >"$L/sw-t0"
  sw_check "swoffw (before the reboot)" '[true, false, true]' ;;

swpostw)  # после настоящей загрузки: WireGuard выключен, AmneziaWG и SOCKS5 включены
  while [ "$(cut -d. -f1 /proc/uptime)" -lt 150 ]; do sleep 5; done
  t0=$(awk '/boot.sh start/{t = $1} END {print t}' "$L/marks.txt")
  b0=$(python3 -c "import time; print(time.time() - float(open('/proc/uptime').read().split()[0]))")
  res "swpostw: boot.sh (the look every 0.05 s) started $(python3 -c "print(round($t0 - $b0, 1))")s after the kernel"
  t=$(wait_panel 1.27.0 300) && res "swpostw: the panel sees the server (${t}s)" || res "swpostw: FAIL the panel does NOT see the server"
  sleep 30
  sw_watch "swpostw: from the first seconds of the boot" "$t0"
  sw_watch "swpostw: from the switch-off through the real reboot" "$(cat "$L/sw-t0" 2>/dev/null || echo 0)"
  sw_check "swpostw" '[true, false, true]'
  res "swpostw: host - awg-quick@awg0 $(systemctl is-active awg-quick@awg0 2>/dev/null | head -1)/$(systemctl is-enabled awg-quick@awg0 2>/dev/null | head -1), awg-router-wg $(systemctl is-active awg-router-wg 2>/dev/null | head -1)/$(systemctl is-enabled awg-router-wg 2>/dev/null | head -1), awgw0 $([ -d /sys/class/net/awgw0 ] && echo UP || echo none), engine $(ip -d link show awg0 2>/dev/null | grep -oE 'amneziawg|tun' | head -1)"
  t=$(wait_site2 150) && res "swpostw: the AmneziaWG client (on) reaches SITE2 (${t}s)" || res "swpostw: FAIL the AmneziaWG client does NOT reach SITE2"
  n=$(awk -v t="$t0" '$1 >= t' "$L/probe-wg.log" 2>/dev/null | wc -l)
  ok=$(awk -v t="$t0" '$1 >= t && $3 == "OK"' "$L/probe-wg.log" 2>/dev/null | wc -l)
  hs=$(ip netns exec uwg wg show wgc latest-handshakes 2>/dev/null | awk '{print $2}')
  [ "$ok" = 0 ] && [ "$n" -gt 0 ] && res "swpostw: the WireGuard client of the switched-off server gets nowhere: SITE2 0 of $n tries, handshake ${hs:-?} (as it must)" \
    || res "swpostw: FAIL SW-WG the WireGuard client of the switched-off server: OK $ok of $n, handshake ${hs:-?}"
  for u in loc out4; do
    t=$(wait_log "$L/sp-$u.log" 120 2) && res "swpostw: SOCKS5 (on) $u reaches SITE2 (${t}s)" || res "swpostw: FAIL SOCKS5 $u does NOT reach SITE2 ($(tail -n 1 "$L/sp-$u.log"))"
  done
  res "swpostw: AmneziaWG off as well (both off for the next reboot): $(api PUT server '{"awg_on": false}' | head -c 160 | noip)"
  sleep 15
  cp "$HERE/nwatch.py" "$P/"; echo "awg:$(ni_ap) wg:$(ni_wgp)" >"$L/ni-ports"; touch "$P/nw-on"
  probesvc; live 7200; sleep 5; date +%s.%N >"$L/sw-t0"
  sw_check "swpostw (both off, before the reboot)" '[false, false, true]' ;;

hang)  # $3 awg | wg: остановка службы висит без срока (ExecStop спит раньше своей остановки, TimeoutStopSec=infinity) — выключатель из панели
  case "$3" in awg) unit=awg-quick@awg0; body='{"awg_on": false}'; on='{"awg_on": true}'; ifc=awg0; dd=/etc/systemd/system/awg-quick@awg0.service.d ;;
               *) unit=awg-router-wg; body='{"wg": {"on": false}}'; on='{"wg": {"on": true}}'; ifc=awgw0; dd=/etc/systemd/system/awg-router-wg.service.d ;; esac
  orig=$(systemctl cat "$unit" 2>/dev/null | awk '/^# \//{n++} n == 1 && /^ExecStop=/')
  mkdir -p "$dd"
  { printf '[Service]\nExecStop=\nExecStop=/bin/sleep 100003\n'; [ -n "$orig" ] && echo "$orig"; printf 'TimeoutStopSec=infinity\n'; } >"$dd/zz-audit-hang.conf"
  systemctl daemon-reload
  res "hang $3: $unit stop hangs now (its own ExecStop after the sleep: [$(echo "$orig" | tr '\n' ';' | noip)])"
  t0=$(date +%s.%N)
  ( r=$(api PUT server "$body"); echo "$(since "$t0") $r" >"$L/hang-$3.out" ) &
  bg=$!
  sleep 5
  t1=$(date +%s.%N); g=$(api GET server | head -c 60); res "hang $3: GET /api/server while the switch waits - answered in $(since "$t1")s"
  t1=$(date +%s.%N); r2=$(api PUT server '{"socks": {"on": false}}' | head -c 120 | noip); res "hang $3: SOCKS5 off while the switch waits - answered in $(since "$t1")s: $r2"
  t1=$(date +%s.%N); r2=$(api PUT server '{"socks": {"on": true}}' | head -c 120 | noip); res "hang $3: SOCKS5 back on - answered in $(since "$t1")s"
  for s in 15 45 75; do
    sleep $(( s - ${prev:-5} )); prev=$s
    res "hang $3: +${s}s - the switch request $([ -s "$L/hang-$3.out" ] && echo "answered in $(cut -d' ' -f1 "$L/hang-$3.out")s: $(cut -d' ' -f2- "$L/hang-$3.out" | head -c 160 | noip)" || echo 'still waiting'); $unit $(systemctl is-active "$unit" 2>/dev/null | head -1); $ifc $([ -d "/sys/class/net/$ifc" ] && echo UP || echo none); api $(ni_sw)"
  done
  if [ "$3" = wg ]; then n0=$(wc -l <"$L/probe-wg.log"); sleep 20; ok=$(tail -n +"$((n0 + 2))" "$L/probe-wg.log" | awk '$3 == "OK"' | wc -l); res "hang $3: the WireGuard client while the panel says off and the stop hangs: SITE2 OK $ok in 20 s"
  else n0=$(wc -l <"$L/probe.log"); sleep 20; ok=$(tail -n +"$((n0 + 2))" "$L/probe.log" | awk '$3 == "OK"' | wc -l); res "hang $3: the AmneziaWG client while the panel says off and the stop hangs: SITE2 OK $ok in 20 s"; fi
  pkill -f 'sleep 100003'; rm -f "$dd/zz-audit-hang.conf"; rmdir "$dd" 2>/dev/null; systemctl daemon-reload
  sleep 30; wait "$bg" 2>/dev/null
  res "hang $3: the hang gone +30s: request $([ -s "$L/hang-$3.out" ] && echo "answered in $(cut -d' ' -f1 "$L/hang-$3.out")s" || echo 'no answer'); $unit $(systemctl is-active "$unit" 2>/dev/null | head -1)/$(systemctl is-enabled "$unit" 2>/dev/null | head -1); $ifc $([ -d "/sys/class/net/$ifc" ] && echo UP || echo none); api $(ni_sw)"
  sleep 20
  res "hang $3: one pass later: $unit $(systemctl is-active "$unit" 2>/dev/null | head -1); $ifc $([ -d "/sys/class/net/$ifc" ] && echo UP || echo none); api $(ni_sw); events: $(api GET state 2>/dev/null | python3 -c 'import json,sys; e=json.load(sys.stdin).get("events") or []; e=sorted(e, key=lambda x: x.get("ts") or x.get("t") or 0); print([json.dumps(x.get("msg") or x.get("key"), ensure_ascii=False)[:110] for x in e[-5:]])' 2>/dev/null | noip)"
  a=$(cut -d' ' -f1 "$L/hang-$3.out" 2>/dev/null); res "hang $3: $(awk -v a="${a:-999}" 'BEGIN {print (a < 15) ? "PASS" : "FAIL"}') the switch answered in ${a:-?}s (must be < 15)"
  res "hang $3: back on: $(api PUT server "$on" | head -c 120 | noip)"
  if [ "$3" = wg ]; then t=$(wait_wg 120) && res "hang $3: the WireGuard client reaches SITE2 again (${t}s)" || res "hang $3: FAIL the WireGuard client does NOT reach SITE2 after on"
  else t=$(wait_site2 150) && res "hang $3: the AmneziaWG client reaches SITE2 again (${t}s)" || res "hang $3: FAIL the AmneziaWG client does NOT reach SITE2 after on"; fi ;;

hangon)  # остановка обеих служб снова висит — и так идёт удаление «убрать всё» (Ч2а5.03)
  for unit in awg-quick@awg0 awg-router-wg; do
    dd=/etc/systemd/system/$unit.service.d
    orig=$(systemctl cat "$unit" 2>/dev/null | awk '/^# \//{n++} n == 1 && /^ExecStop=/')
    mkdir -p "$dd"
    { printf '[Service]\nExecStop=\nExecStop=/bin/sleep 100003\n'; [ -n "$orig" ] && echo "$orig"; printf 'TimeoutStopSec=infinity\n'; } >"$dd/zz-audit-hang.conf"
  done
  systemctl daemon-reload
  res "hangon: both stops hang; rules of the servers $(srv_rules)" ;;

hangoff)  # после удаления: интерфейсов, служб и правил серверов нет, хотя остановка висела
  up=""; for i in awg0 awgw0; do [ -d "/sys/class/net/$i" ] && up="$up $i"; done
  r=$(srv_rules); n=$(pgrep -cf 'sleep 100003')
  st="$(systemctl is-active awg-quick@awg0 2>/dev/null | head -1) $(systemctl is-active awg-router-wg 2>/dev/null | head -1)"
  en="$(systemctl is-enabled awg-quick@awg0 2>/dev/null | head -1) $(systemctl is-enabled awg-router-wg 2>/dev/null | head -1)"
  res "hangoff: $([ -z "$up" ] && [ "$r" = "forward 0 nat 0" ] && [ "$n" = 0 ] && echo PASS || echo FAIL) after the uninstall with hanging stops: interfaces up [${up# }], rules of the servers $r, hanging stops $n, services $st, at boot $en"
  rm -f /etc/systemd/system/{awg-quick@awg0,awg-router-wg}.service.d/zz-audit-hang.conf
  rmdir /etc/systemd/system/{awg-quick@awg0,awg-router-wg}.service.d 2>/dev/null
  pkill -f 'sleep 100003'; systemctl daemon-reload; systemctl reset-failed awg-quick@awg0 awg-router-wg 2>/dev/null ;;

swck)  # $3 метка, $4 ожидаемые выключатели
  sw_check "$3" "$4"; iv "$3" ;;

swoff)  # AmneziaWG и WireGuard — выключить из панели (SOCKS5 остаётся включён); взгляд — с первых секунд следующей загрузки
  res "swoff: AmneziaWG off: $(api PUT server '{"awg_on": false}' | head -c 160 | noip)"
  res "swoff: WireGuard off: $(api PUT server '{"wg": {"on": false}}' | head -c 160 | noip)"
  sleep 15
  cp "$HERE/nwatch.py" "$P/"; echo "awg:$(ni_ap) wg:$(ni_wgp)" >"$L/ni-ports"; touch "$P/nw-on"
  probesvc; live 7200; sleep 5; date +%s.%N >"$L/sw-t0"
  sw_check "swoff (before the reboot)" '[false, false, true]' ;;

swpost)  # после настоящей загрузки: AmneziaWG и WireGuard выключены, SOCKS5 включён — ничего не поднялось, клиенты никуда
  while [ "$(cut -d. -f1 /proc/uptime)" -lt 150 ]; do sleep 5; done
  t0=$(awk '/boot.sh start/{t = $1} END {print t}' "$L/marks.txt")
  b0=$(python3 -c "import time; print(time.time() - float(open('/proc/uptime').read().split()[0]))")
  res "swpost: boot.sh (the look every 0.05 s) started $(python3 -c "print(round($t0 - $b0, 1))")s after the kernel"
  t=$(wait_panel 1.27.0 300) && res "swpost: the panel sees the server (${t}s)" || res "swpost: FAIL the panel does NOT see the server"
  sleep 30
  sw_watch "swpost: from the first seconds of the boot" "$t0"
  sw_watch "swpost: from the switch-off through the real reboot" "$(cat "$L/sw-t0" 2>/dev/null || echo 0)"
  sw_check "swpost" '[false, false, true]'
  ni_client_quiet "swpost"
  n=$(awk -v t="$t0" '$1 >= t' "$L/probe-wg.log" 2>/dev/null | wc -l)
  ok=$(awk -v t="$t0" '$1 >= t && $3 == "OK"' "$L/probe-wg.log" 2>/dev/null | wc -l)
  hs=$(ip netns exec uwg wg show wgc latest-handshakes 2>/dev/null | awk '{print $2}')
  [ "$ok" = 0 ] && [ "$n" -gt 0 ] && res "swpost: the WireGuard client of the switched-off server gets nowhere: SITE2 0 of $n tries, handshake ${hs:-?} (as it must)" \
    || res "swpost: FAIL SW-WG the WireGuard client of the switched-off server: OK $ok of $n, handshake ${hs:-?}"
  for u in loc out4; do
    t=$(wait_log "$L/sp-$u.log" 120 2) && res "swpost: SOCKS5 (on) $u reaches SITE2 (${t}s)" || res "swpost: FAIL SOCKS5 $u does NOT reach SITE2 ($(tail -n 1 "$L/sp-$u.log"))"
  done
  iv "swpost" ;;

swon)  # включение обоих после загрузки: клиенты доходят, ворот не осталось
  res "swon: AmneziaWG on: $(api PUT server '{"awg_on": true}' | head -c 160 | noip)"
  res "swon: WireGuard on: $(api PUT server '{"wg": {"on": true}}' | head -c 160 | noip)"
  t=$(wait_site2 150) && res "swon: the AmneziaWG client reaches SITE2 (${t}s)" || res "swon: FAIL the AmneziaWG client does NOT reach SITE2"
  others "swon"
  sleep 15
  sw_check "swon" '[true, true, true]' ;;

ninst)  # $3 container | host: новая установка ветки (архив с IMAGES — настоящее скачивание образа); взгляд — до неё
  [ -e "$DIR" ] && { res "ninst: $DIR exists - the VPS is not clean, stop"; exit 1; }
  for x in amnezia-awg2 awg-router awg-router-net awg-router-wg awg-router-socks; do docker container inspect "$x" >/dev/null 2>&1 && { res "ninst: container $x exists, stop"; exit 1; }; done
  [ -e /etc/amnezia/amneziawg ] && { res "ninst: /etc/amnezia/amneziawg exists - a host server left, stop"; exit 1; }
  ufw status 2>/dev/null | grep -E '^[0-9]+(/(udp|tcp))?' | awk '{print $1}' | sort -u >"$P/ufw-before"
  echo "$3" >"$P/mode"; rm -f "$P"/sport "$P"/wgc.conf "$P"/ucli0.conf "$P"/client-addr "$P"/ports-first "$P"/su-* "$P"/edited "$P"/ext-*
  for x in "$P/bin" "$P/site"; do mkdir -p "$x"; done; echo SITE-ANSWER >"$P/site/x"
  cp "$HERE"/{boot.sh,probe.py,echo.py,sprobe.py,nwatch.py,ext25.py} "$P/"; chmod 755 "$P/boot.sh"
  echo "$HIP" >"$P/hostip"; [ -n "$HIP6" ] && echo "$HIP6" >"$P/hostip6"; chmod 600 "$P"/hostip*
  for u in loc out4 out6 ext; do [ -s "$P/pw-$u" ] || python3 -c 'import secrets; print("P5b-" + secrets.token_urlsafe(10))' >"$P/pw-$u"; done
  [ -n "$HIP6" ] || rm -f "$P/pw-out6"
  chmod 600 "$P"/pw-*
  for x in $NI_AWGP2 $NI_WGP2 $NI_SP2; do [ -n "$(ni_listen "$x")" ] && res "ninst: FAIL the port $x for the edits is busy here: $(ni_listen "$x")"; done
  probesvc
  echo "awg2:$NI_AWGP2 wg2:$NI_WGP2 socks2:$NI_SP2" >"$L/ni-ports"
  touch "$P/nw-on"; live 7200
  date +%s.%N >"$L/ni-t0"
  mkdir -p "$DIR" && tar -xzf "$P/branch.tgz" --strip-components=1 -C "$DIR"
  t0=$(date +%s.%N); r0=$(rxb); d0=$(dused)
  mark "new install of the branch ($3)"
  env AWGR_INSTALL="$3" AWGR_ACCESS=ssh bash "$DIR/install.sh" </dev/null >"$L/install.log" 2>&1
  rc=$?; hide_secrets "$DIR"; tail -n 6 "$L/install.log" | sed 's/\x1b\[[0-9;]*m//g' | noip
  t=$(wait_panel 1.27.0 300) && res "ninst: new install of the branch ($3) rc=$rc in $(since "$t0")s, rx $(mb $(( $(rxb) - r0 ))) MB, / used +$(( $(dused) - d0 )) MB; the panel sees the server (${t}s)" \
    || { res "ninst: FAIL new install rc=$rc, the panel does NOT see the server"; exit 1; }
  res "ninst: the installer said: $(grep -E 'Downloading|Off, no ports|switched off|AmneziaWG|WireGuard|SOCKS5|Done' "$L/install.log" | sed 's/\x1b\[[0-9;]*m//g' | tr -s ' ' | tr '\n' '|' | cut -c1-600 | noip)"
  for _ in $(seq 1 40); do [ -n "$(ni_wgp)" ] && [ -n "$(ni_sp)" ] && break; sleep 2; done
  echo "$(ni_ap) $(ni_wgp) $(ni_sp)" >"$P/ports-first"
  ni_ports
  disk "new install"; iv "new install" ;;

noff)  # $3 метка, $4 ожидаемые выключатели: выключенные — сервер это его файлы, ничего не работает, ни один порт не слушает
  ni_off "$3" "${4:-[false, false, false]}" ;;

nprep)  # мёртвый выход «По умолчанию», SITE2 — «Напрямую»; клиент AmneziaWG — выключенному серверу (это можно); пользователи
  # SOCKS5 — выключенному (файлы есть с части 3в); клиент и пробы SOCKS5 со всех сторон — 30 с никуда
  k1=$(docker exec awg-router awg genkey); k2=$(docker exec awg-router awg genkey | docker exec -i awg-router awg pubkey)
  conf=$(printf '[Interface]\nPrivateKey = %s\nAddress = 10.99.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.10:51820\n' "$k1" "$k2")
  body=$(python3 -c 'import json,sys; print(json.dumps({"name": "dead-exit", "config": sys.argv[1], "fallback": "block", "make_default": True}))' "$conf")
  eid=$(api POST upstreams "$body" | jq_py 'd["id"]'); echo "$eid" >"$P/eid"
  lid=$(api POST lists "{\"kind\": \"manual\", \"source\": \"$S2/32\", \"name\": \"site2\"}" | jq_py 'd["id"]'); echo "$lid" >"$P/lid2"
  r=$(api PUT routing "{\"default\": \"up:$eid\", \"rules\": [{\"lists\": [\"$lid\"], \"outbound\": \"direct\"}]}")
  echo "$r" | grep -q http_error && res "nprep: FAIL routing: $(echo "$r" | head -c 200)" || res "nprep: the dead exit by default, SITE2 Direct"
  pk=$(api POST users '{"name":"vps-awg"}' | jq_py 'd["public_key"]') || { res "nprep: FAIL no AmneziaWG client for the switched-off server"; exit 1; }
  echo "$pk" >"$P/pk-awg"
  pk2=$(api POST users '{"name":"vps-awg-ext"}' | jq_py 'd["public_key"]') || res "nprep: FAIL no second AmneziaWG client (for the real internet)"
  echo "$pk2" >"$P/pk-awg-ext"; res "nprep: two AmneziaWG clients added to the switched-off server (on the VPS and from the real internet)"
  awgconf "$pk" "$(ni_apnow)" "$P/ucli0.conf" "$P/client-addr"
  awgconf "$pk2" "$(ni_apnow)" "$P/ext-a.conf" "$P/ext-a-addr"
  for b in awg amneziawg-go; do docker cp "awg-router:/usr/bin/$b" "$P/bin/$b"; done
  for u in loc out4 out6 ext; do
    [ -s "$P/pw-$u" ] || continue
    r=$(api POST users "{\"name\": \"p5b-$u\", \"proto\": \"socks\", \"login\": \"p25$u\", \"password\": \"$(cat "$P/pw-$u")\"}")
    if echo "$r" | grep -q public_key; then res "nprep: SOCKS5 user $u added while SOCKS5 is off"; touch "$P/su-$u"
    else res "nprep: a SOCKS5 user $u while off - refused: $(echo "$r" | grep -oE 'srv\.[a-z_]+|http_error": [0-9]+' | tr '\n' ' ') (adding a client to a switched-off protocol is stage 3.2; users come after switching on)"; fi
  done
  ni_sp >"$P/sport"
  live 7200
  sleep 30
  ni_client_quiet "nprep: 30 s after the client was added"
  ni_socks_quiet "nprep" "$(cat "$L/ni-t0")"
  sitecnt "$L/cnt-start.json" ;;

nedit)  # правки до включения: порт AmneziaWG, порт и подсеть WireGuard и SOCKS5 — в файлы; клиент — на новый порт: никуда
  r=$(api PUT server "{\"port\": $NI_AWGP2}"); res "nedit: AmneziaWG port $NI_AWGP2 while off → $(echo "$r" | head -c 160 | noip)"
  r=$(api PUT server "{\"wg\": {\"port\": $NI_WGP2, \"address\": \"$NI_WGNET2\"}}"); res "nedit: WireGuard port $NI_WGP2 subnet $NI_WGNET2 while off → $(echo "$r" | head -c 160 | noip)"
  r=$(api PUT server "{\"socks\": {\"port\": $NI_SP2, \"address\": \"$NI_SNET2\"}}"); res "nedit: SOCKS5 port $NI_SP2 subnet $NI_SNET2 while off → $(echo "$r" | head -c 160 | noip)"
  sleep 8
  [ "$(ni_wgp)" = "$NI_WGP2" ] && insub "$(ni_wgnet)" "$NI_WGNET2" && res "nedit: WireGuard's file has port $NI_WGP2 and $(ni_wgnet)" || res "nedit: FAIL NI-EDIT WireGuard's file: port $(ni_wgp) $(ni_wgnet)"
  [ "$(ni_sp)" = "$NI_SP2" ] && insub "$(ni_snet)" "$NI_SNET2" && res "nedit: SOCKS5's file has port $NI_SP2 and $(ni_snet)" || res "nedit: FAIL NI-EDIT SOCKS5's file: port $(ni_sp) $(ni_snet)"
  res "nedit: AmneziaWG api: $(ni_srv | jq_py 'json.dumps({k: d.get(k) for k in ("awg_on", "port", "pending")})' 2>/dev/null)"
  ni_sp >"$P/sport"; ni_ports
  touch "$P/edited"
  awgconf "$(cat "$P/pk-awg")" "$NI_AWGP2" "$P/ucli0.conf" "$P/client-addr"
  awgconf "$(cat "$P/pk-awg-ext")" "$NI_AWGP2" "$P/ext-a.conf" "$P/ext-a-addr"
  live 7200; sleep 25
  ni_client_quiet "nedit: the client on the new port $NI_AWGP2"
  ni_socks_quiet "nedit" "$(cat "$L/ni-t0")"
  ni_quiet "nedit" ;;

nwatch)  # $3 метка: от начала новой установки (ni-t0) до этого мига — поднималось ли что-нибудь, слушал ли хоть один порт серверов
  ni_watch_report "$3" ;;

nlocal)  # $3 off|on: «снаружи» с самого VPS — своя сеть uout к настоящим адресам IPv4 и IPv6 (UDP, TCP и SOCKS5)
  ni_target "$L/t-local.json"
  for h in "$HIP" "$HIP6"; do
    [ -n "$h" ] || continue
    ip netns exec uout python3 "$P/ext25.py" "$L/t-local.json" "$3" "local-$([ "${h#*:}" != "$h" ] && echo v6 || echo v4)" --net-only --host "$h" 2>&1 | noip | tee -a "$L/results.txt"
  done
  rm -f "$L/t-local.json" ;;

ctout)  # цель для машины GitHub — шифром: ключ AES (RSA-OAEP её открытым ключом) и данные (AES); печатается только шифр
  echo "$PUB_B64" | base64 -d >"$L/pub.pem"
  ni_target "$L/t.json"
  K=$(openssl rand -hex 32)
  ck=$(printf %s "$K" | openssl pkeyutl -encrypt -pubin -inkey "$L/pub.pem" -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 | base64 -w0)
  cd=$(K=$K openssl enc -aes-256-cbc -pbkdf2 -salt -pass env:K <"$L/t.json" | base64 -w0)
  rm -f "$L/t.json" "$L/pub.pem"
  echo "CT $ck.$cd" ;;

npost)  # после настоящей загрузки, всё ещё выключено: ничего не поднялось, ни один порт не слушал с первых секунд загрузки
  while [ "$(cut -d. -f1 /proc/uptime)" -lt 150 ]; do sleep 5; done
  t0=$(awk '/boot.sh start/{t = $1} END {print t}' "$L/marks.txt")
  b0=$(python3 -c "import time; print(time.time() - float(open('/proc/uptime').read().split()[0]))")
  res "after reboot ($(nmode) mode, all off): boot.sh (and the look every 0.05 s) started $(python3 -c "print(round($t0 - $b0, 1))")s after the kernel"
  t=$(wait_panel 1.27.0 300) && res "after reboot: the panel 1.27.0 sees the server (looked ${t}s)" || res "after reboot: FAIL the panel does NOT see the server"
  res "after reboot: the first look at $(awk -v t="$t0" '$1 >= t {print $2; exit}' "$L/nwatch.log") and when Docker answered: $(awk -v t="$t0" '$1 >= t && $2 != "docker=down" {print $1 - t "s after boot.sh: " $2, $3, $4, $5, $6, $7; exit}' "$L/nwatch.log")"
  sleep 20
  ni_off "after reboot" '[false, false, false]'
  ni_client_quiet "after reboot"
  ni_socks_quiet "after reboot" "$t0"
  ni_watch_report "after reboot: from the new install through the real reboot" ;;

non)  # включение каждого из панели — на портах и подсетях, которые поменяли выключенному; клиенты всех трёх доходят
  ni_watch_report "before switching on"
  rm -f "$P/nw-on"
  mark "switch on AmneziaWG"; t0=$(date +%s.%N)
  res "non: AmneziaWG on: $(api PUT server '{"awg_on": true}' | head -c 200 | noip)"
  t=$(wait_site2 150) && res "non: AmneziaWG on - the client (added while off) reaches SITE2 on port $NI_AWGP2 after ${t}s" || res "non: FAIL the AmneziaWG client does NOT reach SITE2 on port $NI_AWGP2"
  if hmode; then res "non: AmneziaWG on: service $(systemctl is-active awg-quick@awg0)/$(systemctl is-enabled awg-quick@awg0) awg0 $([ -d /sys/class/net/awg0 ] && echo up || echo none), ufw $NI_AWGP2/udp: $(ufw status 2>/dev/null | grep -cE "^$NI_AWGP2/udp +ALLOW") rule(s)"
  else res "non: AmneziaWG on: own container $(cst amnezia-awg2), guard [$(head -1 "$OWNG" 2>/dev/null | cut -c1-40)]"; fi
  [ -n "$(ni_listen "$NI_AWGP2")" ] && res "non: AmneziaWG listens on $NI_AWGP2 ($(ni_listen "$NI_AWGP2" | xargs))" || res "non: FAIL nobody listens on $NI_AWGP2"
  p0=$(cut -d' ' -f1 "$P/ports-first"); [ -n "$(ni_listen "$p0")" ] && res "non: FAIL the old AmneziaWG port $p0 listens" || res "non: the old AmneziaWG port $p0 is silent"
  mark "switch on WireGuard"
  res "non: WireGuard on: $(api PUT server '{"wg": {"on": true}}' | head -c 200 | noip)"
  for i in $(seq 1 120); do
    if hmode; then [ "$(systemctl is-active awg-router-wg 2>/dev/null)" = active ] && break
    else [ "$(docker container inspect -f '{{.State.Running}}' awg-router-wg 2>/dev/null)" = true ] && break; fi
    sleep 1
  done
  res "non: the WireGuard server after ${i}s: container $(cst awg-router-wg), service $(systemctl is-active awg-router-wg 2>/dev/null); port $(ni_wgp) (set while off: $NI_WGP2)"
  [ "$(ni_wgp)" = "$NI_WGP2" ] || res "non: FAIL NI-EDIT WireGuard runs on $(ni_wgp), set $NI_WGP2 while off"
  for who in ext loc; do
    pk=$(api POST users "{\"name\": \"vps-wg-$who\", \"proto\": \"wg\"}" | jq_py 'd["public_key"]') || res "non: FAIL no WireGuard client $who"
    echo "$pk" >"$P/pk-wg-$who"
    api GET "users/$(qk "$pk")/config" | jq_py 'd["conf"]' >"$L/wg-orig.conf"
    mkwg "$L/wg-orig.conf"; rm -f "$L/wg-orig.conf"
    [ "$who" = ext ] && { mv "$P/wgc.conf" "$P/ext-w.conf"; mv "$P/wg-addr" "$P/ext-w-addr"; }
  done
  insub "$(cat "$P/wg-addr")" "$NI_WGNET2" && res "non: the WireGuard client's address is in the subnet set while off" || res "non: FAIL NI-EDIT the WireGuard client's address is not in $NI_WGNET2"
  docker cp awg-router:/usr/bin/wg "$P/bin/wg" 2>/dev/null
  mark "switch on SOCKS5"
  res "non: SOCKS5 on: $(api PUT server '{"socks": {"on": true}}' | head -c 200 | noip)"
  for i in $(seq 1 180); do [ "$(cst awg-router-socks)" = running/always ] && [ -n "$(ni_listen "$NI_SP2")" ] && break; sleep 1; done
  res "non: the SOCKS5 input after ${i}s: $(cst awg-router-socks), port $(ni_sp) (set while off: $NI_SP2), listens: $(ni_listen "$NI_SP2" | xargs)"
  for u in loc out4 out6 ext; do
    [ -s "$P/pw-$u" ] && [ ! -f "$P/su-$u" ] || continue
    r=$(api POST users "{\"name\": \"p5b-$u\", \"proto\": \"socks\", \"login\": \"p25$u\", \"password\": \"$(cat "$P/pw-$u")\"}")
    echo "$r" | grep -q public_key && touch "$P/su-$u" || res "non: FAIL no SOCKS5 user $u: $(echo "$r" | head -c 200)"
  done
  res "non: SOCKS5 users: $(ls "$P"/su-* 2>/dev/null | wc -l)"
  ni_sp >"$P/sport"
  live 7200
  others "non"
  sleep 10; disk "all on"; iv "all on" ;;

rprep)  # повтор SOCKS5 из интернета (находка части 5б: одно приветствие из 12 без ответа 8 с): мёртвый выход и SITE2 «Напрямую»,
  # SOCKS5 включён, пользователи; запись пакетов порта SOCKS5 на сетевой карте (cap.py)
  k1=$(docker exec awg-router awg genkey); k2=$(docker exec awg-router awg genkey | docker exec -i awg-router awg pubkey)
  conf=$(printf '[Interface]\nPrivateKey = %s\nAddress = 10.99.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.10:51820\n' "$k1" "$k2")
  body=$(python3 -c 'import json,sys; print(json.dumps({"name": "dead-exit", "config": sys.argv[1], "fallback": "block", "make_default": True}))' "$conf")
  eid=$(api POST upstreams "$body" | jq_py 'd["id"]')
  lid=$(api POST lists "{\"kind\": \"manual\", \"source\": \"$S2/32\", \"name\": \"site2\"}" | jq_py 'd["id"]')
  api PUT routing "{\"default\": \"up:$eid\", \"rules\": [{\"lists\": [\"$lid\"], \"outbound\": \"direct\"}]}" | grep -q http_error && res "rprep: FAIL routing"
  res "rprep: SOCKS5 on: $(api PUT server '{"socks": {"on": true}}' | head -c 120 | noip)"
  for i in $(seq 1 120); do [ "$(cst awg-router-socks)" = running/always ] && [ -n "$(ni_listen "$(ni_sp)")" ] && break; sleep 1; done
  res "rprep: the SOCKS5 input after ${i}s: $(cst awg-router-socks), port $(ni_sp), listens: $(ni_listen "$(ni_sp)" | xargs)"
  for u in loc out4 out6 ext; do
    [ -s "$P/pw-$u" ] || continue
    r=$(api POST users "{\"name\": \"p5b-$u\", \"proto\": \"socks\", \"login\": \"p25$u\", \"password\": \"$(cat "$P/pw-$u")\"}")
    echo "$r" | grep -q public_key || res "rprep: FAIL no SOCKS5 user $u: $(echo "$r" | head -c 160)"
  done
  ni_sp >"$P/sport"; live 7200
  cp "$HERE/cap.py" "$P/cap.py"
  systemctl stop awgr25-cap.service >/dev/null 2>&1; systemctl reset-failed awgr25-cap.service >/dev/null 2>&1
  systemd-run --unit=awgr25-cap -p Type=simple python3 "$P/cap.py" "$HIF" "$(ni_sp)" 2400 "$L/cap.txt" >/dev/null 2>&1
  sleep 2; res "rprep: packet capture on the port: $(systemctl is-active awgr25-cap.service)"
  others "rprep" ;;

rcap)  # разбор записи: каждое соединение к порту SOCKS5 извне — дошло ли приветствие, ответил ли сервер
  systemctl stop awgr25-cap.service >/dev/null 2>&1
  python3 "$HERE/capsum.py" "$L/cap.txt" | tee -a "$L/results.txt"
  for u in loc out4 out6; do [ -s "$L/sp-$u.log" ] && res "rcap: SOCKS5 probes $u from the VPS (one connection every 0.3 s, UDP every fifth): $(awk '{print $2}' "$L/sp-$u.log" | sort | uniq -c | awk '{printf "%s x%s ", $2, $1}')"; done
  res "rcap: the SOCKS5 program's log (tail): $(docker logs --tail 30 awg-router-socks 2>&1 | tail -n 12 | tr '\n' '|' | noip | cut -c1-900)" ;;

# ---- проверка Ч, часть 2а4 (phase:t): вход «как у приложения» с выключенным AmneziaWG через настоящую перезагрузку и кто
# снимает его ворота без срока (2а.18); копия 1.27.0 на настоящей 1.26.0 после отката и снова вперёд, С10 (2а.14) ----
apre)  # 1.26.0 над контейнером «как у приложения» (основа — audit/vps6 этапа 2.3): образ сервера 1.26.0 под именем amnezia-awg2,
       # конфиг — initserver образа панели 1.26.0, свой start.sh с NAT в любой интерфейс, --restart always; потом установщик
  [ -e "$DIR" ] && { res "apre: $DIR exists - the VPS is not clean, stop"; exit 1; }
  for x in amnezia-awg2 awg-router awg-router-net awg-router-wg awg-router-socks; do docker container inspect "$x" >/dev/null 2>&1 && { res "apre: container $x exists, stop"; exit 1; }; done
  [ -e /etc/amnezia/amneziawg ] && { res "apre: /etc/amnezia/amneziawg exists - a host server left, stop"; exit 1; }
  ufw status 2>/dev/null | grep -E '^[0-9]+(/(udp|tcp))?' | awk '{print $1}' | sort -u >"$P/ufw-before"
  echo container >"$P/mode"; touch "$P/app"; rm -f "$P/sport" "$P/wgc.conf"
  tmp=$(mktemp -d)
  curl -fsSL --retry 3 -o "$tmp/a.tgz" "$REL_URL" && sum=$(curl -fsSL --retry 3 "$REL_URL.sha256" | awk '{print $1}') \
    && echo "$sum  $tmp/a.tgz" | sha256sum -c --status || { res "apre: release download failed"; exit 1; }
  mkdir -p "$DIR" && tar -xzf "$tmp/a.tgz" --strip-components=1 -C "$DIR"; rm -rf "$tmp"
  srv=$(sed -n 's/^SERVER_IMAGE=//p' "$DIR/IMAGES"); pan=$(sed -n 's/^PANEL_IMAGE=//p' "$DIR/IMAGES")
  for im in "$srv" "$pan"; do
    ok=0; for i in 1 2 3 4 5 6 7 8; do docker pull -q "$im" >/dev/null 2>"$L/pull.err" && { ok=1; break; }; sleep 30; done
    [ "$ok" = 1 ] || { res "apre: FAIL pull failed 8 times: $(tail -c 300 "$L/pull.err" | tr '\n' ' ')"; exit 1; }
    res "apre: pulled ${im##*/} (try $i)"
  done
  rm -rf "$P/appconf"; mkdir -p "$P/appconf"
  docker run --rm --network none -v "$P/appconf:/out" "$pan" python3 -m app.initserver --out /out --port 4711 --subnet 10.8.2.0/24 >/dev/null \
    || { res "apre: FAIL initserver"; exit 1; }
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
    "$srv" >/dev/null || { res "apre: FAIL docker create"; exit 1; }
  docker cp "$P/appconf/." amnezia-awg2:/opt/amnezia/awg/ && docker cp "$P/app-start.sh" amnezia-awg2:/opt/amnezia/start.sh
  docker start amnezia-awg2 >/dev/null; sleep 4
  res "apre: the app-like container $(cst amnezia-awg2), listen port in it: $(docker exec amnezia-awg2 awg show awg0 listen-port 2>&1 | head -1)"
  t0=$(date +%s.%N); mark "install 1.26.0 over the app-like container"
  env AWGR_MODE=container AWGR_ACCESS=ssh bash "$DIR/install.sh" </dev/null >"$L/install.log" 2>&1
  rc=$?; hide_secrets "$DIR"; tail -n 4 "$L/install.log" | noip
  t=$(wait_panel 1.26.0 300) && res "apre: install 1.26.0 rc=$rc in $(since "$t0")s; the panel sees the server; input $(cst amnezia-awg2)" \
    || { res "apre: FAIL install rc=$rc, the panel does NOT see the server"; exit 1; }
  iv "1.26.0 installed (app-like input)" ;;

c10a)  # С10 при настоящем обновлении: что WireGuard получил из настроек AmneziaWG (один раз), потом правка поля WireGuard
  python3 - "$DIR/data/state.json" <<'PY' | tee -a "$L/results.txt"
import json, sys
st = json.load(open(sys.argv[1])); s = st.get("settings") or {}; wg = s.get("wg") or {}
keys = ("client_host", "extra_hosts", "out_hosts", "out_main", "docker_visible", "shaping")
got = {k: ("same" if wg.get(k) == s.get(k) else "differs") for k in keys if k in wg}
print(f"RESULT sw c10a: after the real update settings.wg has {sorted(wg)}; copied from AmneziaWG: {got}; "
      f"AmneziaWG had {[k for k in keys if s.get(k) not in (None, '', [], {})]}; upgraded marks {sorted(st.get('upgraded') or [])[-6:]}")
PY
  want=$(python3 -c 'import json,sys; s=json.load(open(sys.argv[1]))["settings"]; print("false" if (s.get("wg") or {}).get("docker_visible", s.get("docker_visible")) else "true")' "$DIR/data/state.json")
  echo "$want" >"$P/c10-want"
  res "c10a: WireGuard docker_visible -> $want: $(api PUT server "{\"wg\": {\"docker_visible\": $want}, \"confirm\": true}" | head -c 200 | noip)"
  res "c10a: now settings.wg.docker_visible = $(python3 -c 'import json,sys; print((json.load(open(sys.argv[1]))["settings"].get("wg") or {}).get("docker_visible"))' "$DIR/data/state.json")" ;;

c10b)  # после отката, копии 1.27.0 в 1.26.0 и снова вперёд: правка WireGuard осталась (С10 не повторилась)?
  want=$(cat "$P/c10-want" 2>/dev/null)
  got=$(python3 -c 'import json,sys; print(str((json.load(open(sys.argv[1]))["settings"].get("wg") or {}).get("docker_visible")).lower())' "$DIR/data/state.json")
  [ "$got" = "$want" ] && res "c10b: settings.wg.docker_visible = $got - the edit made before the rollback stays (С10 once)" \
    || res "c10b: FAIL C10-AGAIN settings.wg.docker_visible = $got, the edit before the rollback was $want"
  res "c10b: settings.wg now: $(python3 -c 'import json,sys; w=json.load(open(sys.argv[1]))["settings"].get("wg") or {}; print({k: w[k] for k in sorted(w) if k not in ("out_hosts",)})' "$DIR/data/state.json" | cut -c1-300 | noip)" ;;

tbak)  # копия 1.27.0 со всем: AmneziaWG (вход «как у приложения»), WireGuard, SOCKS5 включён с двумя пользователями
  api GET backup >"$P/bak127.json"; chmod 600 "$P/bak127.json"
  python3 - "$P/bak127.json" <<'PY' | tee -a "$L/results.txt"
import json, sys
b = json.load(open(sys.argv[1])); s = (b.get("state") or {}).get("settings") or {}
sx = b.get("server_socks") or {}
print(f"RESULT sw tbak: backup {len(open(sys.argv[1]).read()) // 1024} KB, format {b.get('format')}, sections "
      f"{sorted(k for k in b if k.startswith('server'))}; server.kind {(b.get('server') or {}).get('kind')}; "
      f"awg_on {s.get('awg_on')}, wg.on {(s.get('wg') or {}).get('on')}, socks.on {(s.get('socks') or {}).get('on')}; "
      f"server_socks keys {sorted(sx)[:8]}")
PY
  ;;

toff)  # $3 метка, $4 boot | -: AmneziaWG (вход «как у приложения») выключить из панели: запись own=false, политика «no» (его
       # прежняя — в app-autostart.json), остановка, ворота без срока; boot — взгляд и ворота с первых секунд следующей загрузки
  res "toff ($3): AmneziaWG off: $(api PUT server '{"awg_on": false}' | head -c 160 | noip)"
  sleep 15
  res "toff ($3): app-autostart.json: $(cat "$DIR/data/app-autostart.json" 2>/dev/null | tr -d '\n ' | head -c 200 || echo none)"
  if [ "${4:-}" = boot ]; then
    cp "$HERE/nwatch.py" "$HERE/gwatch.py" "$P/"; echo "awg:$(ni_ap) wg:$(ni_wgp)" >"$L/ni-ports"; touch "$P/nw-on" "$P/gw-on"
    probesvc; live 7200; sleep 5; date +%s.%N >"$L/sw-t0"
  fi
  sw_check "toff ($3)" '[false, true, true]' ;;

tpost)  # после настоящей загрузки: вход приложения (выключен) ни разу не запущен, его порт не слушал, ворота — когда встали
  while [ "$(cut -d. -f1 /proc/uptime)" -lt 150 ]; do sleep 5; done
  t0=$(awk '/boot.sh start/{t = $1} END {print t}' "$L/marks.txt")
  b0=$(python3 -c "import time; print(time.time() - float(open('/proc/uptime').read().split()[0]))")
  res "tpost: boot.sh (the looks every 0.05 s and 0.1 s) started $(python3 -c "print(round($t0 - $b0, 1))")s after the kernel"
  t=$(wait_panel 1.27.0 300) && res "tpost: the panel sees the server (${t}s)" || res "tpost: FAIL the panel does NOT see the server"
  sleep 30
  python3 - "$L/nwatch.log" "$L/gwatch.log" "$t0" "$(docker inspect -f '{{.State.StartedAt}}' awg-router 2>/dev/null)" <<'PY' | tee -a "$L/results.txt"
import datetime, sys
nw, gw, t0, started = sys.argv[1], sys.argv[2], float(sys.argv[3]), sys.argv[4]
def lines(f):
    try:
        return [l.split() for l in open(f).read().splitlines()]
    except OSError:
        return []
try:
    ps = datetime.datetime.fromisoformat(started[:26].rstrip("Z")).replace(tzinfo=datetime.timezone.utc).timestamp() - t0
except ValueError:
    ps = None
bad, n = [], 0
for p in lines(nw):
    try:
        t = float(p[0])
    except (ValueError, IndexError):
        continue
    if t < t0:
        continue
    n += 1
    kv = dict(x.split("=", 1) for x in p[1:] if "=" in x)
    if kv.get("awg") == "running":
        bad.append(f"+{t - t0:.2f}s awg=running")
    lis = [x for x in kv.get("listen", "[]").strip("[]").split(",") if x.startswith("awg:")]
    if lis:
        bad.append(f"+{t - t0:.2f}s listen={lis}")
first_gate, holes, g = None, [], 0
for p in lines(gw):
    try:
        t = float(p[0])
    except (ValueError, IndexError):
        continue
    if t < t0:
        continue
    g += 1
    forever = "forever" in p[1]
    if forever and first_gate is None:
        first_gate = t - t0
    elif not forever and first_gate is not None:
        holes.append(f"+{t - t0:.2f}s {p[1]}")
print(f"RESULT sw tpost: from the boot - {n} look lines; the panel container started at +{ps if ps is None else round(ps, 1)}s; "
      f"gate lines {g}; the off gate (forever) first at +{first_gate if first_gate is None else round(first_gate, 2)}s")
if bad:
    print(f"RESULT sw tpost: FAIL APP-UP the switched-off app-like input ran or its port listened: {'; '.join(bad[:6])}")
else:
    print("RESULT sw tpost: the switched-off app-like input never ran and its port never listened from the first seconds of the boot (as it must)")
if first_gate is None:
    print("RESULT sw tpost: FAIL APP-GATE no off gate after the boot")
elif holes:
    print(f"RESULT sw tpost: FAIL APP-GATE-HOLE the off gate went away while off: {'; '.join(holes[:4])}")
PY
  sw_check "tpost" '[false, true, true]'
  ni_client_quiet "tpost"
  t=$(wait_wg 120) && res "tpost: the WireGuard client (on) reaches SITE2 (${t}s)" || res "tpost: FAIL the WireGuard client does NOT reach SITE2"
  for u in loc out4; do
    t=$(wait_log "$L/sp-$u.log" 120 2) && res "tpost: SOCKS5 (on) $u reaches SITE2 (${t}s)" || res "tpost: FAIL SOCKS5 $u does NOT reach SITE2 ($(tail -n 1 "$L/sp-$u.log"))"
  done
  iv "tpost" ;;

gtl)  # $3 метка, $4 с какого времени (файл с отметкой): ворота — каждая смена с этого времени
  python3 - "$L/gwatch.log" "$(cat "$4" 2>/dev/null || echo 0)" "$3" <<'PY' | tee -a "$L/results.txt"
import sys
f, t0, label = sys.argv[1], float(sys.argv[2]), sys.argv[3]
out = []
try:
    for l in open(f).read().splitlines():
        p = l.split()
        if len(p) > 1 and float(p[0]) >= t0:
            out.append(f"+{float(p[0]) - t0:.1f}s {p[1]}")
except (OSError, ValueError):
    pass
print(f"RESULT sw {label}: gates since the mark: {' | '.join(out[-8:]) or 'no change'}")
PY
  ;;

ton)  # включение входа приложения после загрузки: ворота уходят, клиент доходит через выход (SITE2 — «Напрямую»)
  date +%s.%N >"$L/ton-t0"
  res "ton: AmneziaWG on: $(api PUT server '{"awg_on": true}' | head -c 160 | noip)"
  t=$(wait_site2 150) && res "ton: the AmneziaWG client reaches SITE2 (${t}s)" || res "ton: FAIL the AmneziaWG client does NOT reach SITE2"
  sleep 10
  bash "$HERE/vps.sh" "$MODE" gtl "ton" "$L/ton-t0"
  sw_check "ton" '[true, true, true]' ;;

trb)  # после отката на 1.26.0 с выключенным входом приложения (откат его включает, С17): ворота, политика, клиент
  sleep 20
  gates=$(nft list set inet awgr_gate ports 2>/dev/null | tr -d '\n' | sed -n 's/.*elements = {\([^}]*\)}.*/\1/p' | tr -s ' ')
  [ -z "$gates" ] && res "trb: no gates left after the rollback (as it must)" || res "trb: FAIL RB-GATE gates left after the rollback: [$gates]"
  res "trb: the app-like input $(cst amnezia-awg2); app-autostart.json $(cat "$DIR/data/app-autostart.json" 2>/dev/null | tr -d '\n ' | head -c 160 || echo none); awg-off.json $([ -f "$DIR/data/awg-off.json" ] && echo left || echo none)"
  t=$(wait_site2 120) && res "trb: the AmneziaWG client reaches SITE2 on 1.26.0 (${t}s)" || res "trb: FAIL the AmneziaWG client does NOT reach SITE2 on 1.26.0" ;;

rbak)  # 2а.14: копия 1.27.0 (tbak: SOCKS5 включён, разделы server_wg и server_socks) — в настоящую 1.26.0 после отката
  [ -s "$P/bak127.json" ] || { res "rbak: FAIL no backup"; exit 1; }
  python3 -c 'import json,sys; b=json.load(open(sys.argv[1])); json.dump({"backup": b, "server": True, "server_wg": True, "server_socks": True}, open(sys.argv[2], "w"))' "$P/bak127.json" "$P/rbody.json"
  chmod 600 "$P/rbody.json"
  r=$(api POST restore "@$P/rbody.json")
  res "rbak: 1.26.0 restore of the 1.27.0 backup (every tick): $(echo "$r" | python3 -c 'import json,sys; d=json.load(sys.stdin); print({k: d[k] for k in d if k in ("ok", "restarted", "ports", "moved_n", "http_error", "body", "error")})' | cut -c1-300 | noip)"
  if echo "$r" | grep -q http_error; then
    python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d["server"]=False; json.dump(d, open(sys.argv[1], "w"))' "$P/rbody.json"
    r=$(api POST restore "@$P/rbody.json")
    res "rbak: again without the AmneziaWG server: $(echo "$r" | python3 -c 'import json,sys; d=json.load(sys.stdin); print({k: d[k] for k in d if k in ("ok", "restarted", "ports", "http_error", "body", "error")})' | cut -c1-300 | noip)"
  fi
  rm -f "$P/rbody.json"
  sleep 20
  python3 - "$DIR/data/state.json" <<'PY' | tee -a "$L/results.txt"
import json, sys
s = json.load(open(sys.argv[1])).get("settings") or {}
print(f"RESULT sw rbak: 1.26.0 state after the restore - settings.wg {'kept' if 'wg' in s else 'none'}, settings.socks "
      f"{'kept: on=' + str((s.get('socks') or {}).get('on')) if 'socks' in s else 'none'}, awg_on {s.get('awg_on', 'none')}")
PY
  res "rbak: 1.26.0 version $(ver), target exists $(api GET state | jq_py 'bool(d["target"] and d["target"]["exists"])' 2>/dev/null); SOCKS5 container $(cst awg-router-socks); port $([ -s "$P/sport" ] && echo "$(cat "$P/sport" | sed 's/.*/set/'): [$(ni_listen "$(cat "$P/sport")")]" || echo none)"
  t=$(wait_site2 120) && res "rbak: the AmneziaWG client reaches SITE2 on 1.26.0 after the restore (${t}s)" || res "rbak: FAIL the AmneziaWG client does NOT reach SITE2 after the restore" ;;

tgone)  # после удаления «убрать всё» с выключенным входом приложения: ворот нет, вход приложения — его политика и запущен
  gates=$(nft list set inet awgr_gate ports 2>/dev/null | tr -d '\n' | sed -n 's/.*elements = {\([^}]*\)}.*/\1/p' | tr -s ' ')
  tab=$(nft list table inet awgr_gate >/dev/null 2>&1 && echo yes || echo no)
  [ -z "$gates" ] && res "tgone: no gates after the uninstall (table awgr_gate: $tab)" || res "tgone: FAIL UN-GATE gates left after the uninstall: [$gates]"
  res "tgone: the app-like input after the uninstall: $(cst amnezia-awg2) (its policy before the panel: always)"
  nft delete table inet awgr_gate 2>/dev/null; true ;;
*) echo "unknown step $STEP"; exit 2 ;;
esac

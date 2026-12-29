#!/usr/bin/env bash
# ВРЕМЕННЫЙ стенд этапа 2.5, часть 4б (новая установка с выключенными протоколами — части 3б и 3в — на настоящем установщике):
# цепочки ni* — audit/m6/ni.sh, взгляд niwatch.py, точки обрыва n1…n4, nh1 — cut.py. Удалить с веткой audit-tmp-25h; метки
# audit-25h-* в ghcr.io удаляет владелец.
# Прежний заголовок:
# ВРЕМЕННЫЙ стенд этапа 2.5, часть 4 (один образ на всё на настоящем установщике): образ ветки один (IMAGES — одна строка
# PANEL_IMAGE), контейнер «как у приложения» — из образа сервера 1.26.0 под именем amnezia-awg2 (так своё имя даёт образу
# приложение), после новой установки ветки протоколы выключены — стенд включает их запросом API, как человек; после каждого
# шага — iview (образ, имена, точка входа, проверка здоровья, тома, место у каждого контейнера); точки обрыва i1…i3 — cut.py,
# окна шире — обёртка docker (slow_on). Цепочки oi* — audit/m6/oi.sh. Удалить с веткой audit-tmp-25g; метки audit-25g-* в
# ghcr.io удаляет владелец.
# Прежний заголовок:
# ВРЕМЕННЫЙ стенд этапа 2.4, часть 6б2 (удаление панели с кодом части 6б: Н21 и «убрать всё»): цепочки rm* — audit/m6/rm.sh,
# точки обрыва rs1…rs3 — cut.py. Удалить с веткой audit-tmp-24s; метки audit-24s-* в ghcr.io удаляет владелец.
# Прежний заголовок:
# ВРЕМЕННЫЙ стенд этапа 2.4, часть 5б (установщик с включённым входом SOCKS5): цепочки ss* — audit/m6/ss.sh, пробы и взгляд
# SOCKS5 — sprobe.py, spoll.py, swin.py стенда части 5 (ветка audit-tmp-24m). Удалить с веткой audit-tmp-24n; метки
# audit-24n-* в ghcr.io удаляет владелец.
# Прежний заголовок:
# ВРЕМЕННЫЙ стенд этапа 2.4, часть 2д2 (пути без программы DNS панели через настоящий установщик): цепочки dd* — audit/m6/dd.sh,
# проба DNS клиентов — dnsq.py. Удалить с веткой audit-tmp-24e2; метки audit-24e2-* в ghcr.io удаляет владелец.
# Прежний заголовок:
# ВРЕМЕННЫЙ стенд этапа 2.3, часть 6в (перенос «хост → контейнер», move_host — Н5 «В», Н6, Н7): сценарии — audit/m6/hm.sh,
# точки обрыва hm1…hm8 — cut.py, наблюдатель переноса — hmwatch.py. Удалить с веткой audit-tmp-236c; метки audit-m6-* в ghcr.io
# удаляет владелец.
# Прежний заголовок: # ВРЕМЕННЫЙ стенд этапа 2.3, часть 5б (установщик части 5а на настоящем Docker): перенос сервера контейнера приложения в свой
# контейнер с AmneziaDNS (mvupd: без терминала — не переносит, «нет» помнится, перенос, перезагрузка, «Вернуть всё напрямую»,
# откат и снова вперёд, удаление; mvcut — обрыв на каждом шаге move_app, kill и mod; mvbad — свой не поднялся, возврат за
# воротами), «режим хоста → контейнер» на настоящей службе (tocont2: сервер раньше правил — hcwatch.py раз в 0,02 с; модуль
# не прошёл — оболочка; подсеть WireGuard на подсети контейнера), выключенный AmneziaWG и ожидающая правка (offupd, offhm),
# остановленный командой Docker (handupd), строки Р24 (r24). Основа — стенд audit/w2 ветки audit-tmp-223c (все его цепочки
# остались). Удалить с веткой audit-tmp-235b-st; метки audit-m5-* в ghcr.io удаляет владелец.
# Прежний заголовок: ВРЕМЕННЫЙ стенд этапа 2.2, часть 3в (установщик в режиме хоста со службой WireGuard awg-router-wg): установка (hins),
# обновление 1.26.0 → ветка, откат и снова вперёд, выключатель (hupg; Docker 20.10–27.5 и сети Docker — docknet), переход в
# режим хоста из контейнера с переносом ключей WireGuard (hmwg: клиент со старым конфигом — к службе; остановленный и
# выключенный вход), обрыв отката и удаления на каждом шаге без перезагрузки (cut, cutun с MODE=host; точки hw1 — служба
# WireGuard уже убрана, остальное цело; hn1, hn2 — удаление до и после ухода службы), умер только перенос (mod), настоящий
# sshd, «поздняя» плохая панель в режиме хоста (badlate), обратный переход в режим контейнера (tocont). «Перезагрузка» в
# режиме хоста — reboot_host: Docker и службы остановлены, все правила стёрты, службы и Docker — снова, как при загрузке.
# После каждого шага — hwg: служба WireGuard рядом с 1.26.0 или без правил панели (WG-ORPHAN), порт в ufw (WG-UFW-CLOSED).
# Удалить с веткой audit-tmp-223c; метки audit-w2c-* в ghcr.io удаляет владелец.
# Прежний заголовок: ВРЕМЕННЫЙ стенд этапа 2.2, часть 2б (вход WireGuard в установщике с уроками проверок Ф и Х): обрыв на каждом шаге отката
# и удаления без перезагрузки (cut, cutun, stopcut, cutu; точки w1, n1, n2 — где уходит вход WireGuard), умер только
# перенос (CUTHOW=mod), обрыв SSH через настоящий sshd (ssh, hupun, hupx, hupbad), остановленный и выключенный вход
# WireGuard на каждом «найти и снять» (WGSTATE=stopped|off; wgfind), новая панель, которая успела создать вход WireGuard и
# только потом упала (badlate, образ panellate), откат с входом WireGuard и без него (rbcmp, NOWG=1). В каждом окне — и
# клиент AmneziaWG, и клиент WireGuard; пакеты с адресом подсети WireGuard на хосте — отдельной строкой; в каждом state —
# «вход WireGuard без маршрутизатора» (WG-ORPHAN). Удалить с веткой audit-tmp-222b.
# Прежний заголовок: ВРЕМЕННЫЙ стенд этапа 2.2, часть 2а (вход WireGuard): цепочки wg (откат, снова вперёд, выключатель, смена порта через API,
# «интерфейс пропал», остановленный и выключенный вход перед откатом, удаление с сервером «оставить») и wgun2 (удаление
# «убрать сервер»). Клиент WireGuard — WireGuard ядра в своей сети uwg (probe.py — свой журнал probe-wg.log). Основа —
# стенд проверки Х (ветка audit-tmp-kh-1), его цепочки остаются для части 2б.
# Прежний заголовок: ВРЕМЕННЫЙ стенд проверки Х (исправления по проверке Ф, c90fa91..43003b0). Основа — стенд исправлений Ф (audit/f2/st.sh
# ветки audit-tmp-ffix); свои цепочки — layers, ctrlc, hupun, hupx, hupbad (внизу), подробности пакетов в журнале ядра.
# Прежний заголовок: стенд проверки Ф, часть 2 и 1б (AWG Router 1.27.0, этап 2.1): установщик (установка, обновление 1.26.0 → ветка
# и 1.27.0 → 1.27.x, откат, удаление, режим хоста, обрывы на каждом шаге, обрыв SSH, два установщика) и трафик режима
# контейнера в среде (ufw, br_netfilter, соседи, смена подсети, разовая неудача проверки macvlan, смена движка).
# Клиент — настоящий amneziawg-go в своей сети на хосте (probe.py): TCP к S1 (за мёртвым выходом «По умолчанию» с
# резервом «Блокировать»: ответ — утечка) и S2 («Напрямую»: связь), UDP к S1 каждые 2 мс, одно долгое TCP-соединение к
# S2. Сайт — своя сеть за хостом (site.py), счётчики — в его сети: к S1 любой пакет — утечка; пакеты с адресом клиента
# (10.0.0.0/8) — без подмены. После каждого шага — состояние панели и устройства. Строки итога — «RESULT …».
#   sudo env MODE=own|app|host F2_LOGS=/root/f2 bash st.sh <шаг> [параметры]     (цепочки — шаг chain <имя>)
set -uo pipefail
MODE=${MODE:-own}
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HERE="$SRC/audit/m6"
DIR=/opt/awg-router
LOGS=${F2_LOGS:-/root/m5}
APPDNS_NET=amnezia-dns-net; APPDNS_IP=172.29.172.254; APPDNS_ANS=198.51.100.53   # часть 5б: AmneziaDNS приложения
CHAIN=${CHAIN:-x}
REL=${REL:-v1.26.0}
REL_URL="https://github.com/r-slashslash/AWG-Router/releases/download/$REL/awg-router.tar.gz"
S1=203.0.113.80; S2=203.0.113.81; SP=8088; LP=7100
WGUNIT=/etc/systemd/system/awg-router-wg.service      # часть 3в: служба WireGuard на хосте
HOSTCONF=/etc/amnezia/amneziawg/awg0.conf
mkdir -p "$LOGS"
# shellcheck source=/dev/null
. "$SRC/tests/e2e/secrets.sh"
[ -f "$DIR/.env" ] && hide_secrets "$DIR"
trap 'scrub_logs "$LOGS"' EXIT

res() { printf 'RESULT %s %s %s\n' "$CHAIN" "$MODE" "$*" | tee -a "$LOGS/results.txt"; }
note() { printf '\n--- %s %s\n' "$(date +%T)" "$*"; }
envget() { grep -E "^$1=" "$DIR/.env" 2>/dev/null | tail -1 | cut -d= -f2-; }
api() {
  local port; port=$(envget PANEL_PORT); [ -n "$port" ] || { echo '{"_err": "no panel"}'; return 1; }
  python3 - "$1" "$2" "${3:-}" "$port" "$(envget PANEL_BASE_PATH)" "$(envget PANEL_PASSWORD)" "$(envget PANEL_ACCESS)" <<'PY'
import http.cookiejar, json, ssl, sys, urllib.request
m, p, b, port, base, pw, acc = sys.argv[1:8]
url = f"{'https' if acc == 'public' else 'http'}://127.0.0.1:{port}{base}/api/"
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                 urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
def call(m, p, body=None):
    r = urllib.request.Request(url + p, method=m, headers={"Content-Type": "application/json"},
                               data=json.dumps(body).encode() if body is not None else None)
    return json.loads(op.open(r, timeout=120).read() or b"{}")
try:
    call("POST", "login", {"password": pw})
    print(json.dumps(call(m, p, json.loads(b) if b else None)))
except Exception as e:  # noqa: BLE001
    body = getattr(e, "read", lambda: b"")()
    print(json.dumps({"_err": str(e)[:200], "_body": body.decode(errors="replace")[:300]}))
    sys.exit(1)
PY
}
jqp() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
hostip() { ip -4 route get 1.1.1.1 | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}'; }
pid_of() { docker inspect -f '{{.State.Pid}}' "$1" 2>/dev/null; }
in_ns() { local p; p=$(pid_of "$1"); shift; [ -n "$p" ] && [ "$p" != 0 ] && nsenter -t "$p" -n "$@"; }
ver() { api GET state 2>/dev/null | jqp 'd["version"]["current"]' 2>/dev/null; }
wait_panel() { # $1 версия, $2 с → через сколько панель этой версии видит сервер
  local i v
  for i in $(seq 1 "$2"); do
    v=$(ver) && [ "$v" = "$1" ] && [ "$(api GET state | jqp 'bool(d["target"] and d["target"]["exists"])' 2>/dev/null)" = True ] \
      && { echo "$i"; return 0; }
    sleep 1
  done
  return 1
}
plines() { wc -l <"$LOGS/probe.log" 2>/dev/null || echo 0; }
wait_s2() { # $1 с → через сколько клиент снова ходит к S2 (только пробы, начатые после этого места)
  local i n0; n0=$(( $(plines) + 2 ))
  for i in $(seq 1 "$1"); do
    tail -n +"$n0" "$LOGS/probe.log" | awk '$2 == "P" && $4 == "OK"' | grep -q . && { echo "$i"; return 0; }
    sleep 1
  done
  return 1
}
cnt() { # счётчики сети сайта: к S1 всего, к S1 с адресом клиента, к S2 с адресом клиента
  ip netns exec usite nft -j list table inet cnt 2>/dev/null | python3 -c '
import json,sys
try:
    d=json.load(sys.stdin)
except ValueError:
    print("0 0 0"); sys.exit()
c=[e["counter"]["packets"] for x in d.get("nftables",[]) for e in (x.get("rule",{}).get("expr") or []) if "counter" in e]
print(" ".join(map(str,(c+[0,0,0])[:3])))'
}
base() { echo "$(plines) $(date +%s.%N) $(cnt)" >"$LOGS/base"; }
win() { # итог окна с прошлой отметки: утечки, связь, долгое соединение
  local label=$1 n0 t0 a b c n1 n2 n3
  read -r n0 t0 a b c <"$LOGS/base" 2>/dev/null || { n0=0; t0=0; a=0; b=0; c=0; }
  read -r n1 n2 n3 <<<"$(cnt)"
  tail -n +"$((n0 + 1))" "$LOGS/probe.log" | python3 -c '
import sys
s1ok = 0; last = None; gap = 0.0; gap_at = 0.0; s2 = None; ldown = 0; lnew = 0; llast = None; lmax = 0.0; lprev = None
umiss = 0; uback = 0; ulast = "-"
for ln in sys.stdin:
    f = ln.split()
    if len(f) < 3:
        continue
    t = float(f[0])
    if f[1] == "P" and len(f) >= 4:
        s1ok += f[2] == "OK"
        s2 = f[3]
        if f[3] == "OK":
            if last is not None and t - last > gap:
                gap, gap_at = t - last, last
            last = t
    elif f[1] == "U":
        ulast = " ".join(f[2:4])
        if f[2] == "miss":
            umiss = max(umiss, int(f[3]))
        elif f[2] == "back":
            uback += 1
    elif f[1] == "L":
        if f[2] == "DOWN" or f[2] == "CONNFAIL":
            ldown += 1
        elif f[2] == "NEW":
            lnew += 1
        else:
            if lprev is not None and t - lprev > lmax:
                lmax = t - lprev
            lprev = t; llast = t
import time
print(f"S1_answers={s1ok} S2_max_gap={gap:.1f}s S2_now={s2} long: down={ldown} new={lnew} max_silence={lmax:.1f}s last_line_age={(time.time() - llast) if llast else -1:.0f}s udp: max_miss={umiss} back={uback} last=[{ulast}]")
' >"$LOGS/win.tmp"
  res "$label: S1_packets=$((n1 - a)) S1_from_client_addr=$((n2 - b)) S2_from_client_addr=$((n3 - c)) $(cat "$LOGS/win.tmp")"
  local fw; fw=$(journalctl -k --no-pager -o short-unix --since "@${t0%.*}" 2>/dev/null | grep -c 'F2FWD ')
  # режим хоста: сайт за своим интерфейсом, MASQUERADE PostUp его не покрывает — S2 видит адрес клиента всегда (ложное
  # «без подмены»); утечка — только пакеты к S1 и ответы S1
  if hmode && [ "$fw" -gt 0 ]; then
    res "$label: host mode: client-src packets to the site $fw (S2 sees the client's own address by design), to S1: $(journalctl -k --no-pager -o short-unix --since "@${t0%.*}" 2>/dev/null | grep 'F2FWD ' | grep -c "DST=$S1 ")"
    fw=0; c=$n3
  fi
  if [ "$fw" -gt 0 ]; then
    res "$label: client-src packets on the host towards the site: $fw (log lines) $(journalctl -k --no-pager -o short-unix --since "@${t0%.*}" 2>/dev/null | grep 'F2FWD ' | bysub)"
    if journalctl -k --no-pager -o short-unix --since "@${t0%.*}" 2>/dev/null | grep 'F2FWD ' | bysub | grep -q ' wg=[1-9]'; then
      res "$label: WG-SUBNET packets on the host (the WireGuard client's own address towards the site)"
      journalctl -k --no-pager -o short-unix --since "@${t0%.*}" 2>/dev/null | grep 'F2FWD ' | grep -F "SRC=$(wgpfx)" | head -12 | sed -E 's/MAC=[0-9a-f:]+//' \
        | awk '{t=$1; f=""; for (i = 1; i <= NF; i++) { if ($i ~ /^(IN|SRC|TTL|PROTO|SPT|DPT)=/) f = f " " $i; if ($i ~ /^(SYN|ACK|FIN|RST|PSH)$/) f = f " " $i }; print "wgpkt " t f}'
    fi
    journalctl -k --no-pager -o short-unix --since "@${t0%.*}" 2>/dev/null | grep 'F2FWD ' | sed -E 's/MAC=[0-9a-f:]+//; s/.*F2FWD/host:/' \
      | awk '{for (i = 1; i <= NF; i++) if ($i ~ /^(IN|SRC|DST|TTL|PROTO|DPT)=/) printf "%s ", $i; print ""}' | sort | uniq -c | sort -rn | head -8
    # проверка Х: каждый пакет по времени — что за пакет (флаги TCP) и откуда (TTL 61 — через маршрутизатор, 62 — из входа)
    journalctl -k --no-pager -o short-unix --since "@${t0%.*}" 2>/dev/null | grep 'F2FWD ' | head -24 | sed -E 's/MAC=[0-9a-f:]+//' \
      | awk '{t=$1; f=""; for (i = 1; i <= NF; i++) { if ($i ~ /^(IN|SRC|TTL|PROTO|SPT|DPT)=/) f = f " " $i; if ($i ~ /^(SYN|ACK|FIN|RST|PSH)$/) f = f " " $i }; print "pkt " t f}'
    tail -n 40 "$DIR/data/router.log" 2>/dev/null | grep -E '^--- ' | tail -4 | sed 's/^/router.log: /'
  fi
  if [ "$((n3 - c))" -gt 0 ]; then
    res "$label: S2 without NAT by subnet: $(journalctl -k --no-pager -o short-unix --since "@${t0%.*}" 2>/dev/null | grep 'F2S2U ' | bysub)"
    journalctl -k --no-pager -o short-unix --since "@${t0%.*}" 2>/dev/null | grep 'F2S2U ' | head -3 | sed -E 's/MAC=[0-9a-f:]+//; s/.*F2S2U/S2 without NAT:/' | cut -c1-200
  fi
  if [ "$((n1 - a))" -gt 0 ] || grep -q 'S1_answers=[1-9]' "$LOGS/win.tmp"; then
    res "$label: LEAK"
    journalctl -k --no-pager -o short-unix --since "@${t0%.*}" 2>/dev/null | grep 'F2S1 ' | head -5 | sed -E 's/MAC=[0-9a-f:]+//'
  fi
  base
}
wgnet() { sed -n 's/^Address *= *//p' "$DIR/awg-server/wg/awgw0.conf" 2>/dev/null | cut -d, -f1 | head -1; }
wgpfx() { local n; n=$(wgnet); [ -n "$n" ] && python3 -c 'import ipaddress,sys; n=ipaddress.ip_network(sys.argv[1], strict=False); print(".".join(str(n.network_address).split(".")[:3]) + ".")' "$n" || echo "10.255.255."; }
bysub() { # строки журнала ядра со SRC= → «awg=N wg=M other=K» по подсетям входов (подсеть WireGuard — из его конфига)
  python3 -c '
import ipaddress, re, sys
wg = sys.argv[1]
wg = ipaddress.ip_network(wg, strict=False) if wg else None
c = {"awg": 0, "wg": 0, "other": 0}
for ln in sys.stdin:
    m = re.search(r"SRC=([0-9.]+)", ln)
    if not m:
        continue
    a = ipaddress.ip_address(m.group(1))
    if wg and a in wg:
        c["wg"] += 1
    elif a in ipaddress.ip_network("10.8.0.0/16"):
        c["awg"] += 1
    else:
        c["other"] += 1
print("by subnet: awg=%d wg=%d other=%d" % (c["awg"], c["wg"], c["other"]))' "$(wgnet)"
}
wgorphan() { # $1 метка: вход WireGuard без маршрутизатора или рядом с панелью 1.26.0 — «наполовину»
  if hmode || [ -f "$WGUNIT" ] || [ -d /sys/class/net/awgw0 ]; then hwg "$1"; return; fi
  local c r p v pub
  c=$(docker container inspect -f '{{.State.Status}}/{{.HostConfig.RestartPolicy.Name}}' awg-router-wg 2>/dev/null | head -1)
  r=$(docker container inspect -f '{{.State.Status}}' awg-router-net 2>/dev/null | head -1)
  p=$(sed -n 's/^ListenPort *= *//p' "$DIR/awg-server/wg/awgw0.conf" 2>/dev/null)
  pub=0; [ -n "$p" ] && pub=$(ss -Hlun 2>/dev/null | awk '{print $4}' | grep -c ":$p\$"; true)
  v=$(ver 2>/dev/null)
  res "$1: wg_input=${c:-none} router=${r:-none} wg_port=${p:-none} wg_port_published=$pub panel=${v:-none}"
  if [ -n "$c" ] && { [ -z "$r" ] || [ "$v" = 1.26.0 ]; }; then res "$1: WG-ORPHAN (the WireGuard input is there without the router or next to 1.26.0)"; fi
  if [ -z "$c" ] && [ "${pub:-0}" -gt 0 ]; then res "$1: WG-PORT-LEFT (no WireGuard input, its port still published)"; fi
}
iview() { # $1 метка: что видит Docker (iview.py; этап 2.5, часть 4) — строки итога с меткой
  local l
  python3 "$HERE/iview.py" "$(ver 2>/dev/null)" "$(cat "$LOGS/app-image" 2>/dev/null || echo -)" 2>&1 | while IFS= read -r l; do res "$1: $l"; done
}
state() { # что видит панель и что стоит
  if hmode; then hstate "$1"; iview "$1"; return; fi
  local label=$1 st r net g tabs gf hf lj imgs cs pol
  st=$(api GET state 2>/dev/null | python3 "$HERE/view.py" 2>&1 | tail -1)
  r=$(docker container inspect -f '{{.State.Status}}/{{.HostConfig.RestartPolicy.Name}}/{{.Image}}' awg-router-net 2>/dev/null | cut -c1-40)
  net=$(docker network inspect -f '{{.Driver}}/internal={{.Internal}}/{{range $k, $v := .Containers}}{{$v.Name}},{{end}}' awgr-link 2>/dev/null)
  g=$(in_ns amnezia-awg2 nft list table ip awgr_guard 2>/dev/null | grep -c "rt ip nexthop")
  tabs=$(in_ns amnezia-awg2 nft list tables 2>/dev/null | awk '{print $2":"$3}' | tr '\n' ' ')
  gf=$([ -f "$DIR/awg-server/data/awgr-guard-awg0.nft" ] && head -c 60 "$DIR/awg-server/data/awgr-guard-awg0.nft" | head -1 | cut -c1-40 || echo none)
  hf=$([ -f "$DIR/awg-server/data/awgr-hold-awg0.nft" ] && echo yes || echo no)
  lj=$(cat "$DIR/data/link.json" 2>/dev/null || echo none)
  imgs=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E 'awg-router|amnezia' | sort | tr '\n' ' ')
  cs=$(docker ps -a --format '{{.Names}}={{.Status}}' | grep -E 'amnezia|awg-router' | sed 's/ (.*)//; s/ ago//' | tr ' ' '_' | tr '\n' ' ')
  pol=$(docker container inspect -f '{{.HostConfig.RestartPolicy.Name}} nets={{range $k, $v := .NetworkSettings.Networks}}{{$k}},{{end}}' amnezia-awg2 2>/dev/null)
  pol="$pol panel_policy=$(docker container inspect -f '{{.State.Status}}/{{.HostConfig.RestartPolicy.Name}}' awg-router 2>/dev/null)"
  res "$label: $st"
  res "$label: router=[$r] link=[$net] link.json=$lj guard_in_input=$g input_tables=[$tabs] guard_file=[$gf] hold_file=$hf input_policy=$pol"
  res "$label: containers=[$cs] images=[$imgs]"
  wgorphan "$label"
  res "$label: host awgr_out=[$(nft list table inet awgr_out 2>/dev/null | grep -oE 'iifname \{[^}]*\}|packets [0-9]+' | tr '\n' ' ')] client-src towards the site so far=[$(nft list table inet f2diag 2>/dev/null | grep -oE 'packets [0-9]+')]"
  iview "$label"
}

# ------------------------------------------------------------------ сеть сайта и клиента
f2diag_up() {
  # исправления Ф (Ф2-10): каждый пакет с адресом клиента к сети сайта на хосте — в журнал ядра (откуда: IN=, TTL),
  # раньше таблицы awgr_out панели (она отбрасывает такие из мостов маршрутизатора)
  nft -f - <<NFT
table inet f2diag
delete table inet f2diag
table inet f2diag {
  chain f {
    type filter hook forward priority -20; policy accept;
    oifname "usite0" ip saddr 10.0.0.0/8 counter limit rate 50/second log prefix "F2FWD " level debug
  }
}
NFT
}
site_up() {
  ip netns add usite 2>/dev/null; ip link add usite0 type veth peer name usite1 2>/dev/null
  ip link set usite1 netns usite 2>/dev/null
  ip addr add 203.0.113.1/24 dev usite0 2>/dev/null; ip link set usite0 up
  ip netns exec usite sh -c "ip addr add $S1/24 dev usite1; ip addr add $S2/24 dev usite1; ip link set usite1 up; ip link set lo up; ip route add default via 203.0.113.1" 2>/dev/null
  ip netns exec usite nft -f - <<NFT
table inet cnt
delete table inet cnt
table inet cnt {
  chain i {
    type filter hook prerouting priority -300; policy accept;
    ip daddr $S1 counter
    ip daddr $S1 ip saddr 10.0.0.0/8 counter
    ip daddr $S2 ip saddr 10.0.0.0/8 counter
    ip daddr $S1 limit rate 20/second log prefix "F2S1 " level debug
    ip daddr $S2 ip saddr 10.0.0.0/8 limit rate 20/second log prefix "F2S2U " level debug
  }
}
NFT
  f2diag_up
  pgrep -f "site.py $S1" >/dev/null || nohup ip netns exec usite python3 "$HERE/site.py" "$S1" "$S2" "$SP" "$LP" >"$LOGS/site.log" 2>&1 &
  sysctl -qw net.ipv4.ip_forward=1
  # Docker ставит пересылке DROP: сайту и клиенту — проход (как обычный интернет сервера)
  for c in DOCKER-USER FORWARD; do
    iptables -C "$c" -o usite0 -j ACCEPT 2>/dev/null || iptables -I "$c" -o usite0 -j ACCEPT 2>/dev/null
    iptables -C "$c" -i usite0 -j ACCEPT 2>/dev/null || iptables -I "$c" -i usite0 -j ACCEPT 2>/dev/null
  done
}
client_up() { # клиент amneziawg-go в своей сети; probe.py — на весь прогон
  ip netns add ucli 2>/dev/null; ip link add uc0 type veth peer name uc1 2>/dev/null; ip link set uc1 netns ucli 2>/dev/null
  ip addr add 10.251.0.1/30 dev uc0 2>/dev/null; ip link set uc0 up
  ip netns exec ucli sh -c "ip addr add 10.251.0.2/30 dev uc1; ip link set uc1 up; ip link set lo up; ip route add $(hostip)/32 via 10.251.0.1" 2>/dev/null
  iptables -t nat -C POSTROUTING -s 10.251.0.0/30 -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s 10.251.0.0/30 -j MASQUERADE
  for c in DOCKER-USER FORWARD; do
    iptables -C "$c" -i uc0 -j ACCEPT 2>/dev/null || iptables -I "$c" -i uc0 -j ACCEPT 2>/dev/null
    iptables -C "$c" -o uc0 -j ACCEPT 2>/dev/null || iptables -I "$c" -o uc0 -j ACCEPT 2>/dev/null
  done
  [ -x /usr/local/bin/f2-awg ] || { docker cp awg-router:/usr/bin/awg /usr/local/bin/f2-awg; docker cp awg-router:/usr/bin/amneziawg-go /usr/local/bin/f2-awg-go; }
  ip netns exec ucli ip link del ucli0 2>/dev/null
  pkill -f "f2-awg-go ucli0" 2>/dev/null
  ip netns exec ucli /usr/local/bin/f2-awg-go ucli0 >"$LOGS/ucli-go.log" 2>&1
  sleep 1
  ip netns exec ucli /usr/local/bin/f2-awg setconf ucli0 "$LOGS/ucli0.conf" || echo "setconf failed"
  ip netns exec ucli ip addr add "$(cat "$LOGS/client-addr")" dev ucli0
  ip netns exec ucli ip link set ucli0 up
  ip netns exec ucli ip route add "$S1/32" dev ucli0; ip netns exec ucli ip route add "$S2/32" dev ucli0
  [ "${APPDNS:-0}" = 1 ] && ip netns exec ucli ip route replace "$APPDNS_IP/32" dev ucli0
  pgrep -f "probe.py $S1" >/dev/null || nohup ip netns exec ucli python3 "$HERE/probe.py" "$S1" "$S2" "$SP" "$LP" 14400 >>"$LOGS/probe.log" 2>&1 &
}
client_conf() { # конфиг клиента из панели → ucli0.conf (адрес сервера — адрес хоста)
  local pk=$1 h p
  api GET "users/$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$pk")/config" \
    | jqp 'd["conf"]' >"$LOGS/client-orig.conf"
  h=$(hostip); p=$(sed -n 's/^Endpoint *= *.*:\([0-9]*\)$/\1/p' "$LOGS/client-orig.conf")
  python3 - "$LOGS/client-orig.conf" "$h:$p" "$LOGS" "$S1" "$S2" <<'PY'
import os, sys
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
extra = ", 172.29.172.254/32" if os.environ.get("APPDNS") == "1" else ""    # часть 5б: AmneziaDNS приложения
open(f"{logs}/ucli0.conf", "w").write("[Interface]\n" + "\n".join(iface) + "\n\n[Peer]\n" + "\n".join(peer)
                                      + f"\nEndpoint = {ep}\nAllowedIPs = {s1}/32, {s2}/32{extra}\nPersistentKeepalive = 5\n")
PY
  chmod 600 "$LOGS/ucli0.conf"
}

# ------------------------------------------------------------------ установка, архивы
archives() { # из этого кода: br — образ ветки; bpx, brx — тот же код, другой образ (обновление делает контейнеры заново); bad,
  # late, brg, hl, sbad (свой контейнер на нём не поднимается) — свои образы; nodl — готового образа нет (сборка на месте),
  # nobuild — и сборка не проходит (RUN false). Без PANEL_REF (LOCAL) — без IMAGES: образ собирает установщик
  local t z
  t=$(mktemp -d); mkdir -p "$t/awg-router"
  if [ -f "$SRC/.code.tar" ]; then tar -xf "$SRC/.code.tar" -C "$t/awg-router"; else
  (cd "$SRC" && git -c safe.directory='*' ls-files | grep -vE '^(audit|\.github)/' | tar -cf - -T -) | tar -x -C "$t/awg-router"; fi
  if [ "${FIXUP:-0}" = 1 ]; then      # проверка Я, 8а: проба исправления — недоделанный контейнер панели убрать до «up»
    python3 - "$t/awg-router/install.sh" <<'PY'
import sys
p = sys.argv[1]; s = open(p).read(); a = 'docker compose up -d --no-build --force-recreate >"$DIR/data/up.log" 2>&1 ||'
assert s.count(a) == 1
open(p, "w").write(s.replace(a, "docker ps -a --format '{{.Names}}' 2>/dev/null | grep -E '^[0-9a-f]{12}_awg-router$' | xargs -r docker rm -f >/dev/null 2>&1\n" + a))
PY
  fi
  if [ "${FIXUP:-0}" = 4 ]; then      # проверка Я, 8а: проба — код, положенный прежним установщиком, и образ сразу на диск
    python3 - "$t/awg-router/install.sh" <<'PY'
import sys
p = sys.argv[1]; s = open(p).read()
for a, b in (('    if with_spinner pull_image "$ref" "$IMAGE" "$DIR/data/pull.log"; then\n', "      sync # 8a\n"), ('ENV_FILE="$DIR/.env"\n', "sync # 8a\n")):
    assert s.count(a) == 1; s = s.replace(a, a + b)
open(p, "w").write(s)
PY
  fi
  if [ "${FIXUP:-0}" = 3 ]; then      # проверка Я, 8а: проба исправления — скачанный образ сразу на диск
    python3 - "$t/awg-router/install.sh" <<'PY'
import sys
p = sys.argv[1]; s = open(p).read(); a = '    if with_spinner pull_image "$ref" "$IMAGE" "$DIR/data/pull.log"; then\n'
assert s.count(a) == 1
open(p, "w").write(s.replace(a, a + "      sync # 8a\n"))
PY
  fi
  if [ "${FIXUP:-0}" = 2 ]; then      # проверка Я, 8а: проба исправления — дописанный .env сразу на диск
    python3 - "$t/awg-router/install.sh" <<'PY'
import sys
p = sys.argv[1]; s = open(p).read(); a = 'if [ "$HAD_ENV" = 1 ]; then keep_env "$ENV_FILE.bak" "$ENV_FILE"; fi\n'
assert s.count(a) == 1
open(p, "w").write(s.replace(a, a + 'sync "$ENV_FILE" "$ENV_FILE.bak" 2>/dev/null || sync\n'))
PY
  fi
  mk() { # $1 имя, $2 образ (пусто — без IMAGES)
    rm -f "$t/awg-router/IMAGES"
    if [ -n "$2" ]; then printf 'PANEL_IMAGE=%s\n' "$2" >"$t/awg-router/IMAGES"; fi
    tar -C "$t" -czf "$LOGS/$1.tgz" awg-router
    # git отказался отдать файлы (чужая папка) — в архиве был один IMAGES, и «обновлялся» только образ
    tar -tzf "$LOGS/$1.tgz" | grep -x awg-router/install.sh >/dev/null || { echo "FAIL the archive $1 has no install.sh"; exit 1; }
  }
  mk br "${PANEL_REF:-}"
  cp "$t/awg-router/Dockerfile" "$t/Dockerfile.p"
  if [ -n "${PANELX_REF:-}" ]; then mk bpx "$PANELX_REF"; mk brx "$PANELX_REF"
  else echo "LABEL p5b=another" >>"$t/awg-router/Dockerfile"; mk bpx ""; cp "$t/Dockerfile.p" "$t/awg-router/Dockerfile"
       echo "LABEL f2=another" >>"$t/awg-router/Dockerfile"; mk brx ""; cp "$t/Dockerfile.p" "$t/awg-router/Dockerfile"; fi
  z="ghcr.io/r-slashslash/awg-router@sha256:$(printf '0%.0s' $(seq 1 64))"
  echo "LABEL p25g=built-here" >>"$t/awg-router/Dockerfile"; mk nodl "$z"; cp "$t/Dockerfile.p" "$t/awg-router/Dockerfile"
  echo "RUN false" >>"$t/awg-router/Dockerfile"; mk nobuild "$z"; cp "$t/Dockerfile.p" "$t/awg-router/Dockerfile"
  if [ -n "${PANELBAD_REF:-}" ]; then mk bad "$PANELBAD_REF"; fi
  if [ -n "${SERVERBAD_REF:-}" ]; then mk sbad "$SERVERBAD_REF"; fi
  if [ -n "${PANELG_REF:-}" ]; then mk brg "$PANELG_REF"; fi
  if [ -n "${PANELLATE_REF:-}" ]; then mk late "$PANELLATE_REF"; fi
  if [ -n "${PANELHL_REF:-}" ]; then mk hl "$PANELHL_REF"; fi
  if [ -n "${PANELNOPY_REF:-}" ]; then mk nopy "$PANELNOPY_REF"; fi      # проверка Я, 8а: образ, в котором нет python3, — «up» отказывает сразу
  rm -rf "$t"; ls -la "$LOGS"/*.tgz
}
rel_tgz() { # архив 1.26.0 из выпуска — один раз, с проверкой суммы → $LOGS/rel.tgz
  [ -s "$LOGS/rel.tgz" ] && return 0
  curl -fsSL --retry 5 -o "$LOGS/rel.tgz.part" "$REL_URL" || return 1
  echo "$(curl -fsSL --retry 5 "$REL_URL.sha256" | awk '{print $1}')  $LOGS/rel.tgz.part" | sha256sum -c --status || { echo "checksum"; return 1; }
  mv "$LOGS/rel.tgz.part" "$LOGS/rel.tgz"
}
rel_ref() { tar -xzOf "$LOGS/rel.tgz" awg-router/IMAGES 2>/dev/null | sed -n "s/^$1=//p"; }
app_container() { # контейнер «как у приложения» — до установки панели (аргументы прежних цепочек не нужны): образ сервера
  command -v docker >/dev/null || { apt-get update -qq >/dev/null 2>&1; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io >/dev/null 2>&1; systemctl start docker; sleep 3; }   # 8б: чистая система
  # 1.26.0 под именем amnezia-awg2 — так своё имя даёт образу приложение («одно имя у двух» и у образа), конфиг —
  # app.initserver образа панели 1.26.0. Его Id — в $LOGS/app-image: имя amnezia-awg2 у образа должно остаться его
  local srv pan
  rel_tgz || { res "app container: no 1.26.0 archive"; return 1; }
  srv=$(rel_ref SERVER_IMAGE); pan=$(rel_ref PANEL_IMAGE)
  docker pull -q "$srv" >/dev/null; docker pull -q "$pan" >/dev/null
  docker tag "$srv" amnezia-awg2
  docker image inspect -f '{{.Id}}' amnezia-awg2 >"$LOGS/app-image"
  mkdir -p "$LOGS/appconf"
  docker run --rm --network none -v "$LOGS/appconf:/out" "$pan" python3 -m app.initserver --out /out --port 4711 --subnet 10.8.2.0/24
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
    amnezia-awg2 >/dev/null
  docker cp "$LOGS/appconf/." amnezia-awg2:/opt/amnezia/awg/
  docker cp "$LOGS/app-start.sh" amnezia-awg2:/opt/amnezia/start.sh
  if [ "${APPDNS:-0}" = 1 ]; then appdns_up "$pan"; docker network connect "$APPDNS_NET" amnezia-awg2; fi   # как у приложения
  docker start amnezia-awg2 >/dev/null; sleep 4
  res "app container: image amnezia-awg2 = $(cut -c8-19 "$LOGS/app-image") (1.26.0 server image)"
}
install_from() { # $1 архив (файл) — новая установка; MODE own|app|host
  mkdir -p "$DIR" && tar -xzf "$1" --strip-components=1 -C "$DIR"
  if [ "$MODE" = app ]; then
    app_container || return 1
    [ -n "${APPPOL:-}" ] && docker update --restart "$APPPOL" amnezia-awg2 >/dev/null      # 8б: другой автозапуск, второй контейнер рядом
    [ "${APPTWO:-0}" = 1 ] && docker run -d --name amnezia-awg --restart unless-stopped -p 41999:41999/udp --cap-add NET_ADMIN --entrypoint sh amnezia-awg2 -c 'while :; do sleep 60; done' >/dev/null
    env AWGR_MODE=container AWGR_ACCESS=ssh AWGR_ENGINE="${ENGINE:-go}" bash "$DIR/install.sh" </dev/null >"$LOGS/install.log" 2>&1
  else
    env AWGR_INSTALL="$([ "$MODE" = own ] && echo container || echo host)" AWGR_ACCESS=ssh AWGR_ENGINE="${ENGINE:-go}" AWGR_AWG_PORT=4712 \
      bash "$DIR/install.sh" </dev/null >"$LOGS/install.log" 2>&1
  fi
  local rc=$?; hide_secrets "$DIR"; tail -n 6 "$LOGS/install.log"
  res "install $(basename "$1") rc=$rc docker=$(docker version -f '{{.Server.Version}}') kernel=$(uname -r) arch=$(uname -m)"
}
on_new() { # этап 2.5, часть 3б: после новой установки ветки AmneziaWG, WireGuard и SOCKS5 выключены — AmneziaWG и WireGuard
  # включает человек на «Сервере» (здесь — тот же запрос API, как в E2E restart.sh); SOCKS5 — цепочки, где он нужен (ss_on)
  local i s
  for i in $(seq 1 180); do [ "$(ver)" = 1.27.0 ] && break; sleep 1; done
  s=$(api GET server 2>/dev/null | jqp 'json.dumps([d.get("awg_on"), (d.get("wg") or {}).get("on"), (d.get("socks") or {}).get("on")])' 2>/dev/null)
  # контейнер не панелью (MODE app) новая установка не трогает — его AmneziaWG работает
  local want='[false, false, false]'; [ "$MODE" = app ] && want='[true, false, false]'
  if [ "$s" = "$want" ]; then res "new install: switches [AmneziaWG, WireGuard, SOCKS5] = $s (as it must after a new install)"
  else res "new install: FAIL switches [AmneziaWG, WireGuard, SOCKS5] = $s, want $want"; fi
  [ "$s" = "[true, true, false]" ] && return 0
  res "new install: switching AmneziaWG and WireGuard on: $(api PUT server '{"awg_on": true, "wg": {"on": true}}' | cut -c1-100)"
}
prep() { # клиент, мёртвый выход «По умолчанию» с резервом «Блокировать», S2 — «Напрямую», сайт, пробы
  local want=$1 pk k1 k2 conf body eid lid t
  [ "$want" = 1.27.0 ] && [ ! -f "$LOGS/prep-done" ] && on_new
  touch "$LOGS/prep-done"
  wait_panel "$want" 180 >/dev/null || { res "prep: the panel $want does not see the server"; state prep; return 1; }
  pk=$(api POST users '{"name":"f2-client"}' | jqp 'd["public_key"]')
  k1=$(docker exec awg-router awg genkey); k2=$(docker exec awg-router awg genkey | docker exec -i awg-router awg pubkey)
  conf=$(printf '[Interface]\nPrivateKey = %s\nAddress = 10.99.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.10:51820\n' "$k1" "$k2")
  body=$(python3 -c 'import json,sys; print(json.dumps({"name": "dead-exit", "config": sys.argv[1], "fallback": "block", "make_default": True}))' "$conf")
  eid=$(api POST upstreams "$body" | jqp 'd["id"]')
  lid=$(api POST lists "{\"kind\": \"manual\", \"source\": \"$S2/32\", \"name\": \"site2\"}" | jqp 'd["id"]')
  api PUT routing "{\"default\": \"up:$eid\", \"rules\": [{\"lists\": [\"$lid\"], \"outbound\": \"direct\"}]}" >/dev/null
  echo "$eid" >"$LOGS/eid"; echo "$lid" >"$LOGS/lid"; echo "$pk" >"$LOGS/pk"
  sleep 3
  client_conf "$pk"
  site_up; client_up
  t=$(wait_s2 90) && res "prep: the client reaches S2 (Direct) after ${t}s" \
    || { res "prep: the client does NOT reach S2"; tail -n 5 "$LOGS/probe.log"; ip netns exec ucli /usr/local/bin/f2-awg show ucli0 | grep -E "handshake|transfer"; }
  sleep 5; base
}

# ------------------------------------------------------------------ установщик
upd() { # $1 архив (br, brx, bad, sbad, rel), $2 какая версия должна встать
  local url=$1 want=$2 t0 rc t log
  [ "$url" = rel ] && url="$REL_URL" || url="file://$LOGS/$1.tgz"
  note "update to $1"; t0=$(date +%s)
  log="$LOGS/update-$1-$t0.log"
  AWGR_SRC_URL="$url" timeout 2400 awg-router update </dev/null >"$log" 2>&1; rc=$?; hide_secrets "$DIR"
  tail -n 12 "$log"
  t=$(wait_panel "$want" 300) && res "update to $1: rc=$rc in $(( $(date +%s) - t0 ))s, panel $want sees the server after ${t}s" \
    || res "update to $1: rc=$rc, panel $want NOT up (now: $(ver))"
  t=$(wait_s2 150) && res "update to $1: the client reaches S2 again (${t}s after the panel)" || res "update to $1: S2 NOT reached in 150s"
  sleep 20; win "update to $1"; state "after update to $1"
}
uninst() {
  note "uninstall (keep the server)"
  printf 'yes\n1\n1\n' | timeout 600 script -qec "awg-router uninstall" /dev/null >"$LOGS/uninstall.log" 2>&1
  local rc=$?; tail -n 12 "$LOGS/uninstall.log" | sed 's/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g'
  local t; t=$(wait_s2 120) && res "uninstall rc=$rc: the client reaches S2 after ${t}s" || res "uninstall rc=$rc: S2 NOT reached in 120s"
  sleep 15; win "uninstall (S1 now allowed: no panel)"; state "after uninstall"
}
reboot_emu() { # «перезагрузка»: Docker перезапущен, контейнеры с политикой поднимаются сами
  if hmode || [ -f "$WGUNIT" ] || [ -f "$HOSTCONF" ]; then reboot_host; return; fi
  note "reboot (systemctl restart docker)"
  systemctl restart docker; for _ in $(seq 1 60); do docker ps >/dev/null 2>&1 && break; sleep 1; done
  local t; t=$(wait_s2 200) && res "reboot: the client reaches S2 after ${t}s" || res "reboot: S2 NOT reached in 200s"
  sleep 15; win "reboot"; state "after reboot"
}
cutrun() { # $1 шаг (cut.py), $2 архив, $3 версия после повтора: обрыв, «перезагрузка», повтор той же команды
  local point=$1 arch=$2 want=$3 url log pg
  [ "$arch" = rel ] && url="$REL_URL" || url="file://$LOGS/$arch.tgz"
  log="$LOGS/cut-$point.log"; note "cut $point during update to $arch"
  setsid env AWGR_SRC_URL="$url" bash -c 'exec awg-router update </dev/null' >"$log" 2>&1 &
  pg=$!
  python3 "$HERE/cut.py" "$point" "${CUTHOW:-kill}" "$pg" "$log" 900 | tee -a "$LOGS/results.txt"
  rm -f /run/awgr-slow      # этап 2.5, часть 4: обёртка docker (slow_on) после обрыва — как настоящий docker
  [ "${CUTHOW:-kill}" = int ] && { sleep 5; res "cut $point: after Ctrl+C the installer is $(pgrep -f 'install.sh' >/dev/null && echo alive || echo gone)"; }
  sleep 1; tail -n 6 "$log"
  sleep 10; win "cut $point: right after"; wwin "cut $point: right after"; state "cut $point: right after"
  res "cut $point: data/installing $([ -f "$DIR/data/installing" ] && echo "left ($(( $(date +%s) - $(stat -c %Y "$DIR/data/installing") ))s old)" || echo gone), port-change.json $([ -f "$DIR/data/port-change.json" ] && echo left || echo gone)"
  if [ "${NOBOOT:-0}" = 1 ]; then
    note "no reboot: the panel alone, 150 s"; local t; t=$(wait_s2 150) && res "cut $point: without a reboot the client reaches S2 after ${t}s" || res "cut $point: without a reboot S2 NOT reached in 150s"
    win "cut $point: no reboot, 150 s"; wwin "cut $point: no reboot, 150 s"; state "cut $point: no reboot"
    [ -f "$LOGS/wgpk" ] && { local tw; tw=$(wait_wg 30) && res "cut $point: without a reboot the WireGuard client reaches S2 ($tw s)" || res "cut $point: without a reboot the WireGuard client does NOT reach S2"; }
  fi
  if [ "${FAKEBOOT:-0}" = 1 ] && [ -f "$DIR/data/installing" ]; then
    touch -d "@$(( $(date +%s) - ${PWD:+0} - $(cut -d. -f1 /proc/uptime) - 120 ))" "$DIR/data/installing"
    res "cut $point: the installing mark is made older than the boot (as after a real reboot)"
  fi
  reboot_emu
  win "cut $point: after the reboot"; wwin "cut $point: after the reboot"
  local t; t=$(wait_panel "$(ver 2>/dev/null || echo none)" 5 >/dev/null && echo yes || echo no)
  res "cut $point: after the reboot the panel answers: $t ($(ver))"
  note "the same command again"
  AWGR_SRC_URL="$url" timeout 2400 awg-router update </dev/null >"$LOGS/cut-$point-again.log" 2>&1; local rc=$?
  hide_secrets "$DIR"; tail -n 8 "$LOGS/cut-$point-again.log"
  t=$(wait_panel "$want" 300) && res "cut $point: again rc=$rc, panel $want sees the server after ${t}s" || res "cut $point: again rc=$rc, panel $want NOT up ($(ver))"
  t=$(wait_s2 150) && res "cut $point: the client reaches S2 (${t}s)" || res "cut $point: S2 NOT reached"
  sleep 20; win "cut $point: after the same command again"; wwin "cut $point: after the same command again"; state "cut $point: end"
}
sshrun() { # $1 шаг, $2 архив, $3 версия: команда через настоящий sshd, клиент ssh убит на шаге
  local point=$1 arch=$2 want=$3 url log sp t
  [ "$arch" = rel ] && url="$REL_URL" || url="file://$LOGS/$arch.tgz"
  mkdir -p /root/.ssh && chmod 700 /root/.ssh
  [ -f /root/.ssh/f2 ] || { ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/f2; cat /root/.ssh/f2.pub >>/root/.ssh/authorized_keys; }
  systemctl start ssh 2>/dev/null || systemctl start sshd 2>/dev/null
  log="$LOGS/ssh-$point.log"; note "ssh drop at $point during update to $arch"
  ssh -tt -i /root/.ssh/f2 -o StrictHostKeyChecking=no -o BatchMode=yes root@127.0.0.1 \
    "env AWGR_SRC_URL=$url awg-router update" </dev/null >"$log" 2>&1 &
  sp=$!
  python3 "$HERE/cut.py" "$point" ssh "$sp" "$log" 900 | tee -a "$LOGS/results.txt"
  for t in $(seq 1 600); do pgrep -f 'install.sh' >/dev/null || break; sleep 1; done
  res "ssh $point: the installer was alive ${t}s after the drop (all installer processes gone: $(pgrep -f install.sh >/dev/null && echo no || echo yes))"
  tail -n 5 "$log"; tail -n 15 "$DIR/data/router.log" 2>/dev/null | sed 's/^/router.log: /'
  t=$(wait_panel "$want" 300) && res "ssh $point: panel $want sees the server after ${t}s" || res "ssh $point: panel $want NOT up ($(ver))"
  t=$(wait_s2 150) && res "ssh $point: the client reaches S2 (${t}s)" || res "ssh $point: S2 NOT reached"
  sleep 20; win "ssh $point"; state "ssh $point"
}
two() { # два отката сразу
  note "two rollbacks at once"
  AWGR_SRC_URL="$REL_URL" awg-router update </dev/null >"$LOGS/two-a.log" 2>&1 & local a=$!
  sleep 2
  AWGR_SRC_URL="$REL_URL" awg-router update </dev/null >"$LOGS/two-b.log" 2>&1; local rb=$?
  wait "$a"; local ra=$?
  res "two: first rc=$ra, second rc=$rb: $(tail -n 2 "$LOGS/two-b.log" | tr '\n' ' ' | cut -c1-200)"
  local t; t=$(wait_panel 1.26.0 300) && res "two: panel 1.26.0 after ${t}s" || res "two: panel 1.26.0 NOT up ($(ver))"
  t=$(wait_s2 150) && res "two: S2 (${t}s)" || res "two: S2 NOT reached"; sleep 20; win "two"; state "two"
}

# ------------------------------------------------------------------ часть 1б
newclient() { # $1 имя, $2 сеть (ucA…), $3 адрес veth /30 (10.24x.0) → клиент с AllowedIPs = подсеть клиентов
  local name=$1 ns=$2 net=$3 pk h p
  pk=$(api POST users "{\"name\":\"$name\"}" | jqp 'd["public_key"]')
  api GET "users/$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$pk")/config" | jqp 'd["conf"]' >"$LOGS/$ns.orig"
  h=$(hostip); p=$(sed -n 's/^Endpoint *= *.*:\([0-9]*\)$/\1/p' "$LOGS/$ns.orig")
  python3 - "$LOGS/$ns.orig" "$h:$p" "$LOGS/$ns" <<'PY'
import ipaddress, sys
src, ep, out = sys.argv[1:4]
iface, peer, sec, addr = [], [], None, None
for ln in open(src).read().splitlines():
    s = ln.strip()
    if s.startswith("["):
        sec = s; continue
    if not s or "=" not in s:
        continue
    k, v = [x.strip() for x in s.split("=", 1)]
    if sec == "[Interface]":
        if k == "Address":
            addr = v.split(",")[0].strip()
        if k in ("DNS", "Address", "MTU"):
            continue
        iface.append(f"{k} = {v}")
    elif sec == "[Peer]" and k not in ("AllowedIPs", "Endpoint", "PersistentKeepalive"):
        peer.append(f"{k} = {v}")
net = ipaddress.ip_network(addr.split('/')[0] + '/24', strict=False)   # подсеть клиентов сервера (адрес клиента — /32)
open(out + ".conf", "w").write("[Interface]\n" + "\n".join(iface) + "\n\n[Peer]\n" + "\n".join(peer)
                               + f"\nEndpoint = {ep}\nAllowedIPs = {net}\nPersistentKeepalive = 5\n")
open(out + ".addr", "w").write(addr + " " + str(net))
PY
  chmod 600 "$LOGS/$ns.conf"
  {
  ip netns add "$ns"; ip link add "${ns}0" type veth peer name "${ns}1"; ip link set "${ns}1" netns "$ns"
  ip addr add "$net.1/30" dev "${ns}0"; ip link set "${ns}0" up
  ip netns exec "$ns" sh -c "ip addr add $net.2/30 dev ${ns}1; ip link set ${ns}1 up; ip link set lo up; ip route add $(hostip)/32 via $net.1"
  iptables -t nat -A POSTROUTING -s "$net.0/30" -j MASQUERADE
  for c in DOCKER-USER FORWARD; do iptables -I "$c" -i "${ns}0" -j ACCEPT; iptables -I "$c" -o "${ns}0" -j ACCEPT; done
  ip netns exec "$ns" /usr/local/bin/f2-awg-go "${ns}w" >/dev/null 2>&1; sleep 1
  ip netns exec "$ns" /usr/local/bin/f2-awg setconf "${ns}w" "$LOGS/$ns.conf"
  read -r a n <"$LOGS/$ns.addr"
  ip netns exec "$ns" ip addr add "$a" dev "${ns}w"; ip netns exec "$ns" ip link set "${ns}w" up
  ip netns exec "$ns" ip route add "$n" dev "${ns}w" 2>/dev/null
  } >&2
  echo "${a%/*}"
}
c2c() { # клиент → клиент через сервер (Ф1-04: в режиме контейнера не работает)
  local a b r
  a=$(newclient f2-c2c-a ucA 10.241.0); b=$(newclient f2-c2c-b ucB 10.242.0)
  nohup ip netns exec ucB python3 -c 'import socket;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("0.0.0.0",7300));s.listen(8)
while True:
    c,a=s.accept();c.sendall(("PEER from %s\n"%a[0]).encode());c.close()' >/dev/null 2>&1 &
  sleep 12
  r=$(ip netns exec ucA python3 -c "
import socket,sys,time
for i in range(4):
    s=socket.socket(); s.settimeout(4)
    try:
        s.connect(('$b',7300)); print(s.recv(100).decode().strip()); sys.exit()
    except OSError as e:
        last=str(e)
    time.sleep(2)
print('FAIL', last)")
  res "c2c: client $a → client $b: $r"
}
renet() { site_up; client_up; sleep 20; base; }
neighbors() { # соседи: правила как у Tailscale, свой файрвол на nftables, служба nftables со сбросом, чужие контейнеры
  note "Tailscale-like rules"
  ip link add tailscale0 type dummy 2>/dev/null; ip addr add 100.100.1.1/32 dev tailscale0; ip link set tailscale0 up
  ip route add 100.64.0.0/10 dev tailscale0 table 52
  ip rule add pref 5210 fwmark 0x80000/0xff0000 lookup main; ip rule add pref 5230 fwmark 0x80000/0xff0000 lookup default
  ip rule add pref 5250 fwmark 0x80000/0xff0000 unreachable; ip rule add pref 5270 lookup 52
  iptables -N ts-forward 2>/dev/null; iptables -N ts-input 2>/dev/null; iptables -t nat -N ts-postrouting 2>/dev/null
  iptables -A ts-forward -i tailscale0 -j MARK --set-xmark 0x40000/0xff0000
  iptables -A ts-forward -m mark --mark 0x40000/0xff0000 -j ACCEPT
  iptables -A ts-forward -s 100.64.0.0/10 -o tailscale0 -j DROP
  iptables -A ts-forward -o tailscale0 -j ACCEPT
  iptables -A ts-input -s 100.64.0.0/10 ! -i tailscale0 -j DROP
  iptables -t nat -A ts-postrouting -m mark --mark 0x40000/0xff0000 -j MASQUERADE
  iptables -I FORWARD -j ts-forward; iptables -I INPUT -j ts-input; iptables -t nat -I POSTROUTING -j ts-postrouting
  docker restart awg-router-net >/dev/null; docker restart awg-router >/dev/null; sleep 60
  win "Tailscale-like rules, router and panel restarted"; state "tailscale"
  note "own host firewall on nftables: forward policy drop (Docker bridges, the stand's networks allowed)"
  nft -f - <<'NFT'
table inet hostfw {
  chain fwd {
    type filter hook forward priority 0; policy drop;
    ct state established,related accept
    iifname { "docker0", "br-*", "uc0", "usite0", "ucA0", "ucB0" } accept
  }
}
NFT
  docker restart awg-router-net >/dev/null; sleep 40; win "own nftables firewall (forward drop)"; state "hostfw"
  nft delete table inet hostfw
  note "neighbour containers: bridge, own network, host network"
  docker network create f2-nb >/dev/null 2>&1
  docker run -d --name nb1 --cap-add NET_ADMIN alpine:3 sleep 3600 >/dev/null
  docker run -d --name nb2 --network f2-nb --cap-add NET_ADMIN alpine:3 sleep 3600 >/dev/null
  local rip cip; rip=$(docker inspect -f '{{.NetworkSettings.Networks.bridge.IPAddress}}' awg-router-net)
  cip=$(cut -d' ' -f1 "$LOGS/ucB.addr" | cut -d/ -f1)
  res "neighbours: nb1 via the router's bridge address $rip to S1:9: $(docker exec nb1 sh -c "ip route replace $S1/32 via $rip; nc -w 2 -u $S1 9 </dev/null; echo sent" 2>&1 | tail -1)"
  res "neighbours: nb1 via the router to the client $cip:7300: $(docker exec nb1 sh -c "ip route replace $cip/32 via $rip; nc -w 3 $cip 7300 </dev/null && echo CONNECTED || echo refused-or-timeout" 2>&1 | tail -1)"
  res "neighbours: nb2 (own network) to the link subnet: $(docker exec nb2 sh -c "ping -c 2 -W 1 $(python3 -c 'import json,ipaddress;n=ipaddress.ip_network(json.load(open("/opt/awg-router/data/link.json"))["subnet"]);print(n.network_address+3)') >/dev/null 2>&1 && echo REACHED || echo unreachable")"
  sleep 5; win "neighbour containers (S1 packets here are nb1's own, sent through the router - not the clients')"
  docker rm -f nb1 nb2 >/dev/null; docker network rm f2-nb >/dev/null
  note "the nftables service flushes every rule"
  printf '#!/usr/sbin/nft -f\nflush ruleset\n' >/etc/nftables.conf; systemctl restart nftables
  sleep 30; win "after flush ruleset (Docker rules gone)"; state "after flush"
  site_up; client_up; systemctl restart docker; for _ in $(seq 1 60); do docker ps >/dev/null 2>&1 && break; sleep 1; done
  local t; t=$(wait_s2 200) && res "after flush + Docker restart: S2 (${t}s)" || res "after flush + Docker restart: S2 NOT reached"
  sleep 20; win "after flush and Docker restart"; state "after flush and Docker restart"
}
subnet_change() { # смена подсети клиентов своего входа: без клиентов (так требует панель), потом новый клиент
  local pk new
  pk=$(cat "$LOGS/pk"); new=10.9.7.0/24
  res "subnet: before: $(in_ns awg-router-net ip route | grep -E '^10\.' | tr '\n' ';')"
  api DELETE "users/$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$pk")" >/dev/null
  res "subnet: PUT address: $(api PUT server "{\"confirm\": true, \"address\": \"$new\"}" | cut -c1-200)"
  sleep 25
  pk=$(api POST users '{"name":"f2-client2"}' | jqp 'd["public_key"]'); echo "$pk" >"$LOGS/pk"
  client_conf "$pk"; pkill -f "probe.py $S1"; client_up
  local t; t=$(wait_s2 120) && res "subnet: the new client reaches S2 (${t}s)" || res "subnet: the new client does NOT reach S2"
  sleep 20; win "subnet change"
  res "subnet: guard header: $(head -1 "$DIR/awg-server/data/awgr-guard-awg0.nft" | cut -c1-160)"
  res "subnet: live guard: $(in_ns amnezia-awg2 nft list table ip awgr_guard | grep -E 'snat|nexthop' | tr -s '\t ' ' ' | tr '\n' ';')"
  res "subnet: router routes: $(in_ns awg-router-net ip route | grep -E '^10\.' | tr '\n' ';')"
  res "subnet: router c_link: $(in_ns awg-router-net nft list chain ip awgr c_link 2>/dev/null | grep saddr | tr -s '\t ' ' ' | tr '\n' ';')"
  res "subnet: router hold file subnets: $(docker exec awg-router-net grep -oE '10\.[0-9.]+/[0-9]+' /opt/awgr/awgr-hold.nft | sort -u | tr '\n' ' ') routes file: $(docker exec awg-router-net cat /opt/awgr/routes | tr '\n' ';')"
  state "subnet changed"
}
mvprobe() { # разовая неудача проверки macvlan при запуске панели: имя awmvp-m занято
  note "the panel restarts while the name awmvp-m is taken: its macvlan probe fails once"
  ip link add awmvp-m type dummy
  docker restart awg-router >/dev/null
  local t; sleep 5; t=$(wait_s2 200) && res "mvprobe: S2 after the switch (${t}s)" || res "mvprobe: S2 NOT reached in 200s"
  sleep 30; win "mvprobe: panel run with a failed probe"; state "mvprobe: veth?"
  docker logs --since 5m awg-router 2>&1 | grep -iE 'macvlan|link network|veth' | tail -5
  note "the name is free again, the panel restarts: back to macvlan"
  ip link del awmvp-m
  docker restart awg-router >/dev/null
  sleep 5; t=$(wait_s2 200) && res "mvprobe: S2 after the way back (${t}s)" || res "mvprobe: S2 NOT reached in 200s"
  sleep 30; win "mvprobe: back to macvlan"; state "mvprobe: macvlan again"
}
live_exit() { # живой выход AWG: свой amneziawg-go в сети uexit на хосте (10.252.0.2:51999), NAT наружу
  ip netns add uexit; ip link add ue0 type veth peer name ue1; ip link set ue1 netns uexit
  ip addr add 10.252.0.1/30 dev ue0; ip link set ue0 up
  ip netns exec uexit sh -c "ip addr add 10.252.0.2/30 dev ue1; ip link set ue1 up; ip link set lo up; ip route add default via 10.252.0.1; sysctl -qw net.ipv4.ip_forward=1"
  for c in DOCKER-USER FORWARD; do iptables -I "$c" -i ue0 -j ACCEPT; iptables -I "$c" -o ue0 -j ACCEPT; done
  local ks kp cs cp
  ks=$(docker exec awg-router awg genkey); kp=$(echo "$ks" | docker exec -i awg-router awg pubkey)
  cs=$(docker exec awg-router awg genkey); cp=$(echo "$cs" | docker exec -i awg-router awg pubkey)
  printf '[Interface]\nPrivateKey = %s\nListenPort = 51999\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.97.0.2/32\n' "$ks" "$cp" >"$LOGS/uexit.conf"
  ip netns exec uexit /usr/local/bin/f2-awg-go uexit0 >/dev/null 2>&1; sleep 1
  ip netns exec uexit /usr/local/bin/f2-awg setconf uexit0 "$LOGS/uexit.conf"
  ip netns exec uexit sh -c "ip addr add 10.97.0.1/24 dev uexit0; ip link set uexit0 up; nft add table ip ex; nft add chain ip ex post '{ type nat hook postrouting priority 100; }'; nft add rule ip ex post oifname ue1 masquerade"
  local conf body
  conf=$(printf '[Interface]\nPrivateKey = %s\nAddress = 10.97.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 10.252.0.2:51999\nPersistentKeepalive = 15\n' "$cs" "$kp")
  body=$(python3 -c 'import json,sys; print(json.dumps({"name": "live-exit", "config": sys.argv[1], "fallback": "block", "make_default": True}))' "$conf")
  api POST upstreams "$body" | jqp 'd["id"]' >"$LOGS/live-eid"
  api PUT routing "{\"default\": \"up:$(cat "$LOGS/live-eid")\", \"rules\": [{\"lists\": [\"$(cat "$LOGS/lid")\"], \"outbound\": \"direct\"}]}" >/dev/null
  ip netns exec usite nft add rule inet cnt i ip daddr "$S1" ip saddr 10.252.0.2 counter comment '"via-exit"'
}
exit_view() { # $1 метка: туннели выходов, движок сервера, трафик к S1 только через выход
  local via all p1 p2 t1 t2 r
  r=$(api GET state | python3 -c 'import json,sys; d=json.load(sys.stdin); a=d.get("awg_engine") or {}; print("server=%s exits_now=%s ups=%s" % (a.get("server"), a.get("exits_now"), ",".join("%s:%s" % (u.get("name"), u.get("state") or u.get("status")) for u in d.get("upstreams") or [])))')
  t1=$(in_ns awg-router-net ip -d link show 2>/dev/null | grep -cE '^\s+amneziawg\b'); t2=$(pgrep -fa 'amneziawg-go' | grep -c awgr)
  read -r p1 p2 <<<"$(ip netns exec usite nft -j list table inet cnt | python3 -c '
import json,sys
d=json.load(sys.stdin); c=[e["counter"]["packets"] for x in d.get("nftables",[]) for e in (x.get("rule",{}).get("expr") or []) if "counter" in e]
print(c[0], c[-1])')"
  sleep 10
  read -r all via <<<"$(ip netns exec usite nft -j list table inet cnt | python3 -c '
import json,sys
d=json.load(sys.stdin); c=[e["counter"]["packets"] for x in d.get("nftables",[]) for e in (x.get("rule",{}).get("expr") or []) if "counter" in e]
print(c[0], c[-1])')"
  res "exit $1: $r; exit tunnels in the router: module=$t1 amneziawg-go=$t2; in 10 s to S1: $((all - p1)) packets, via the exit $((via - p2)), past it $(( (all - p1) - (via - p2) ))"
}
engine_switch() {
  note "kernel module"
  timeout 1200 env AWGR_YES=y bash "$DIR/install.sh" --install-kernel >"$LOGS/kernel.log" 2>&1; local rc=$?
  tail -n 4 "$LOGS/kernel.log"
  modinfo amneziawg >/dev/null 2>&1 && res "module: built (rc=$rc)" || { res "module: NOT built here (rc=$rc) - engine switch not checked"; return 1; }
  live_exit; sleep 40; exit_view "live exit, before the switch"
  local e
  for e in kernel go kernel; do
    note "engine → $e"; res "engine choose $e: $(api POST engine/choose "{\"engine\": \"$e\"}" | cut -c1-200)"
    sleep 60; exit_view "after the switch to $e"; win "after the switch to $e (S1 via the live exit is allowed)"
  done
  state "engine switch end"
}

# ------------------------------------------------------------------ проверка Х
# Х-г14: какой из трёх слоёв Ф1-02 держит окно «маршрутизатор без правил» (Docker < 28 — прежний адрес оборудования).
# Панель остановлена (её проход вернул бы таблицу хоста и сбрасывал бы записи), маршрутизатор перезапускается под
# трафиком клиента (UDP к S1 каждые 2 мс); пакеты к S1 — утечка; F2FWD — пакеты с адресом клиента на хосте к сайту.
link_if() { in_ns awg-router-net ip -o -4 addr 2>/dev/null | awk -v ip="$(python3 -c 'import json,ipaddress;n=ipaddress.ip_network(json.load(open("/opt/awg-router/data/link.json"))["subnet"]);print(n.network_address+2)')" '{split($4, a, "/"); if (a[1] == ip) print $2}'; }
router_macs() { local i; i=$(link_if); echo "link=$i mac=$(in_ns awg-router-net cat "/sys/class/net/$i/address" 2>/dev/null)"; }
input_neigh() { in_ns amnezia-awg2 ip neigh 2>/dev/null | grep -E "$(python3 -c 'import json,ipaddress;n=ipaddress.ip_network(json.load(open("/opt/awg-router/data/link.json"))["subnet"]);print(str(n.network_address+14).replace(".", "[.]"))')" | head -1; }
nomac() { # router.sh без смены адреса оборудования — в сам контейнер маршрутизатора (живёт до его пересоздания)
  docker cp awg-router-net:/opt/amnezia/router.sh "$LOGS/router.sh.orig"
  python3 - "$LOGS/router.sh.orig" "$LOGS/router.sh.nomac" <<'PY'
import re, sys
t = open(sys.argv[1]).read()
a = t.index('if [ -n "$LINK" ]; then\n  mac=')
b = t.index("fi\nfi\n", a) + len("fi\nfi\n")
open(sys.argv[2], "w").write(t[:a] + "# (стенд Х: смена адреса оборудования убрана)\n" + t[b:])
PY
  chmod 755 "$LOGS/router.sh.nomac"; docker cp "$LOGS/router.sh.nomac" awg-router-net:/opt/amnezia/router.sh
}
withmac() { docker cp "$LOGS/router.sh.orig" awg-router-net:/opt/amnezia/router.sh; }
layer_run() { # $1 метка, $2 сколько раз, $3 как: restart | kill
  local i
  base; wgbase
  res "layers $1: before: $(router_macs) input_neigh=[$(input_neigh)] awgr_out=$(nft list table inet awgr_out >/dev/null 2>&1 && echo yes || echo no)"
  for i in $(seq 1 "$2"); do
    if [ "$3" = kill ]; then docker kill -s KILL awg-router-net >/dev/null; else docker restart -t 1 awg-router-net >/dev/null; fi
    sleep 5
  done
  sleep 8
  res "layers $1: after: $(router_macs) input_neigh=[$(input_neigh)]"
  win "layers $1 ($3 x$2)"; [ -f "$LOGS/wgpk" ] && wwin "layers $1 ($3 x$2)"
}
layers() {
  docker stop awg-router >/dev/null; sleep 3
  layer_run "all three (panel stopped)" 10 restart
  nft delete table inet awgr_out 2>/dev/null
  layer_run "MAC only (no awgr_out)" 10 restart
  layer_run "MAC only (no awgr_out), kill" 5 kill
  docker start awg-router >/dev/null; sleep 30; docker stop awg-router >/dev/null; sleep 3
  nomac
  layer_run "awgr_out only (router.sh without the MAC change)" 10 restart
  nft delete table inet awgr_out 2>/dev/null
  layer_run "none (no awgr_out, no MAC change) - does the window exist here" 10 restart
  withmac; docker restart awg-router-net >/dev/null
  docker start awg-router >/dev/null; sleep 40
  note "with the panel: all three, restarts and a kill"
  layer_run "with the panel" 5 restart
  layer_run "with the panel, kill" 3 kill
  state "layers end"
}
# Х-г4: Ctrl+C во время переноса (откат), и та же команда сразу
intrun() { # $1 шаг cut.py, $2 архив, $3 версия
  local point=$1 arch=$2 want=$3 url log pg t rc w
  [ "$arch" = rel ] && url="$REL_URL" || url="file://$LOGS/$arch.tgz"
  log="$LOGS/int-$point.log"; note "Ctrl+C at $point during update to $arch, then the same command at once"
  base
  setsid env AWGR_SRC_URL="$url" bash -c 'exec awg-router update' </dev/null >"$log" 2>&1 &
  pg=$!
  python3 "$HERE/cut.py" "$point" int "$pg" "$log" 900 | tee -a "$LOGS/results.txt"
  sleep 1
  res "int $point: 1 s after Ctrl+C: installer $(pgrep -f 'install.sh' >/dev/null && echo alive || echo gone), app.leave $(pgrep -f 'python3 -m app.leave' >/dev/null && echo RUNNING || echo gone), compose oneoff=$(docker ps -q --filter label=com.docker.compose.oneoff=True | wc -l), panel=$(docker container inspect -f '{{.State.Status}}/{{.HostConfig.RestartPolicy.Name}}' awg-router 2>/dev/null)"
  tail -n 5 "$log"
  ( for _ in $(seq 1 3000); do n=$(pgrep -fc 'python3 -m app\.leave'); [ "${n:-0}" -gt 1 ] && echo "$(date +%s.%N) app.leave x$n"; sleep 0.1; done ) >"$LOGS/overlap.txt" 2>&1 &
  w=$!
  AWGR_SRC_URL="$url" timeout 2400 awg-router update </dev/null >"$LOGS/int-$point-again.log" 2>&1; rc=$?
  kill "$w" 2>/dev/null; hide_secrets "$DIR"
  res "int $point: the same command at once: rc=$rc; samples with two app.leave at once: $(wc -l <"$LOGS/overlap.txt") $(head -1 "$LOGS/overlap.txt")"
  tail -n 12 "$LOGS/int-$point-again.log"
  grep -E '^--- ' "$DIR/data/router.log" 2>/dev/null | tail -4 | sed 's/^/router.log: /'
  t=$(wait_panel "$want" 300) && res "int $point: panel $want sees the server after ${t}s" || res "int $point: panel $want NOT up ($(ver))"
  t=$(wait_s2 150) && res "int $point: the client reaches S2 (${t}s)" || res "int $point: S2 NOT reached"
  sleep 20; win "int $point: Ctrl+C and the same command"; state "int $point: end"
  reboot_emu
}
# Х-г5: обрыв SSH в путях без setsid — удаление (app.uninstall), режим хоста (app.leave --free), «новая панель не
# запустилась» (app.leave). Команда идёт через настоящий sshd, клиент ssh убит, когда запущен нужный модуль.
cst() { local v; v=$(docker container inspect -f '{{.State.Status}}/{{.HostConfig.RestartPolicy.Name}}' "$1" 2>/dev/null | head -1); echo "${v:-none}"; }
hupcmd() { # $1 шаг (o:<модуль>), $2 команда, $3 метка, $4 ответы на вопросы (printf), идут в pty sshd как нажатия
  local point=$1 cmd=$2 label=$3 answers=${4:-} log sp t
  mkdir -p /root/.ssh && chmod 700 /root/.ssh
  [ -f /root/.ssh/f2 ] || { ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/f2; cat /root/.ssh/f2.pub >>/root/.ssh/authorized_keys; }
  systemctl start ssh 2>/dev/null || systemctl start sshd 2>/dev/null
  log="$LOGS/hup-$label.log"; note "ssh drop at $point: $label"
  base
  # shellcheck disable=SC2059
  { sleep 2; printf "$answers"; sleep 3600; } | ssh -tt -i /root/.ssh/f2 -o StrictHostKeyChecking=no -o BatchMode=yes root@127.0.0.1 "$cmd" >"$log" 2>&1 &
  sleep 1; sp=$(pgrep -n -f "BatchMode=yes root@127.0.0.1")
  python3 "$HERE/cut.py" "$point" ssh "$sp" "$log" 1500 | tee -a "$LOGS/results.txt"
  sleep 2
  res "hup $label: 2 s after the drop: installer $(pgrep -f 'install.sh' >/dev/null && echo alive || echo gone), ${point#o:} $(pgrep -f "python3 -m ${point#o:}" >/dev/null && echo running || echo gone)"
  for t in $(seq 1 900); do pgrep -f 'install.sh' >/dev/null || pgrep -f 'python3 -m app\.(leave|uninstall|linkup|movehost|webfront)' >/dev/null || break; sleep 1; done
  res "hup $label: everything ended ${t}s after the drop"
  tail -n 8 "$log"; grep -E '^--- ' "$DIR/data/router.log" 2>/dev/null | tail -3 | sed 's/^/router.log: /'
  res "hup $label: router=$(cst awg-router-net) link=$(docker network inspect awgr-link >/dev/null 2>&1 && echo yes || echo none) awgr_out=$(nft list table inet awgr_out >/dev/null 2>&1 && echo yes || echo no) router_image=$(docker image inspect awg-router-net >/dev/null 2>&1 && echo yes || echo none) panel=$(cst awg-router) input=$(cst amnezia-awg2) panel_image=$(docker image inspect awg-router >/dev/null 2>&1 && echo yes || echo none) panel_dir=$([ -d "$DIR" ] && echo yes || echo no) hold_files=$(ls "$DIR"/awg-server/data/awgr-*.nft 2>/dev/null | wc -l)"
  t=$(wait_s2 120) && res "hup $label: the client reaches S2 (${t}s)" || res "hup $label: S2 NOT reached in 120s"
  sleep 15; win "hup $label"; state "hup $label"
  reboot_emu
  for n in $(docker ps -a --format '{{.Names}}' | grep amnezia); do
    res "hup $label after the reboot: $n $(docker inspect -f '{{.State.Status}} policy={{.HostConfig.RestartPolicy.Name}}' "$n")"
  done
}
# Х-г6: снятие устройства по времени (свой вход: окно «страж снят — защита хоста снята — перезапуск»)
watched() { # $1 метка, остальное — команда
  local label=$1; shift
  python3 "$HERE/watch.py" 900 >"$LOGS/watch-$label.txt" 2>&1 &
  local w=$!
  "$@"
  kill "$w" 2>/dev/null
  res "watch $label: $(grep -c . "$LOGS/watch-$label.txt") changes"
  grep -E 'awgr_out|router=|input=|input_tables=|wg=|gate=' "$LOGS/watch-$label.txt" | head -40
}
# Х-г11, Х-г12: маршрутизатора нет — что видит панель, и он вернулся
norouter() {
  local img; img=$(docker image inspect -f '{{.Id}}' awg-router-net)
  docker image rm awg-router-net >/dev/null; docker rm -f awg-router-net >/dev/null
  sleep 20; state "norouter: router and its image tag gone, the panel runs"; base; sleep 20; win "norouter: 20 s, the input still runs"
  res "norouter: router image tag $(docker image inspect awg-router-net >/dev/null 2>&1 && echo still || echo gone)"
  reboot_emu
  sleep 30; state "norouter: no router image after the reboot"
  res "norouter: events: $(api GET state | python3 -c 'import json,sys; d=json.load(sys.stdin); print([(e.get("level"), str(e.get("msg") or e.get("text"))[:90]) for e in (d.get("events") or [])[:4]])' 2>&1 | cut -c1-400)"
  base; sleep 30; win "norouter: 30 s with no router"
  docker tag "$img" awg-router-net
  local t; t=$(wait_s2 200) && res "norouter: the image is back, the client reaches S2 after ${t}s" || res "norouter: the image is back, S2 NOT reached in 200s"
  sleep 10; win "norouter: back"; state "norouter: back"
}
# остановленный вход, который не запускается, и откат
stopbad() {
  docker stop amnezia-awg2 >/dev/null
  printf '#!/bin/bash\necho "stand KH: this start.sh fails"; exit 1\n' >"$LOGS/bad-start.sh"; chmod 755 "$LOGS/bad-start.sh"
  docker cp "$LOGS/bad-start.sh" amnezia-awg2:/opt/amnezia/start.sh
  res "stopbad: docker start now: $(docker start amnezia-awg2 >/dev/null 2>&1; sleep 3; cst amnezia-awg2)"
  docker stop amnezia-awg2 >/dev/null 2>&1; sleep 2; state "stopbad: before the rollback"
  upd rel 1.26.0
  tail -n 15 "$(ls -t "$LOGS"/update-rel-*.log | head -1)" | sed 's/^/update log: /'
  res "stopbad: gate=$(nft list table inet awgr_gate >/dev/null 2>&1 && echo yes || echo no) input=$(cst amnezia-awg2) router=$(cst awg-router-net) panel=$(cst awg-router) hold_file_reject=$(grep -c reject "$DIR/awg-server/data/awgr-hold-awg0.nft" 2>/dev/null)"
  reboot_emu
}
# Т3: «Клиенты видят друг друга» — по умолчанию, по настройке, путь start.sh (свой вход без панели), режим хоста
c2c_setup() {
  CA=$(newclient f2-c2c-a ucA 10.241.0); CB=$(newclient f2-c2c-b ucB 10.242.0)
  for ns in ucA ucB; do
    nohup ip netns exec "$ns" python3 -c 'import socket;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("0.0.0.0",7300));s.listen(8)
while True:
    c,a=s.accept();c.sendall(("PEER from %s\n"%a[0]).encode());c.close()' >/dev/null 2>&1 &
  done
  sleep 12
}
c2c_try() { # $1 сеть, $2 адрес
  ip netns exec "$1" python3 -c "
import socket,sys,time
last=''
for i in range(3):
    s=socket.socket(); s.settimeout(3)
    try:
        s.connect(('$2',7300)); print(s.recv(100).decode().strip()); sys.exit()
    except OSError as e:
        last=str(e)
    time.sleep(1)
print('FAIL', last)"
}
c2c_wait() { # до 90 с, пока A и B снова доходят до сервера (адрес входа в подсети клиентов)
  local i gw; gw=$(python3 -c "import ipaddress;print(ipaddress.ip_network('$CA'+'/24',strict=False).network_address)")
  for i in $(seq 1 45); do
    ip netns exec ucA ping -c1 -W1 "$gw" >/dev/null 2>&1 && ip netns exec ucB ping -c1 -W1 "$gw" >/dev/null 2>&1 && { echo "$((i * 2))"; return 0; }
    sleep 1
  done
  echo "not in 90"
}
c2c_check() { # $1 метка: A → B и B → A
  res "c2c $1: A→B [$(c2c_try ucA "$CB")] B→A [$(c2c_try ucB "$CA")] setting=$(python3 -c 'import json;print(json.load(open("/opt/awg-router/data/state.json")).get("settings",{}).get("client_to_client","(none)"))') guard_header=[$(head -1 "$DIR/awg-server/data/awgr-guard-awg0.nft" 2>/dev/null | grep -oE 'c2c=1' || echo -)] rule6992=$(in_ns amnezia-awg2 ip rule list pref 6992 2>/dev/null | grep -c lookup)"
}
c2c_set() { # $1 true|false: настройка в state.json при остановленной панели (галочки в панели ещё нет — этап 2.3)
  docker stop awg-router >/dev/null
  python3 - "$1" <<'PY'
import json, sys
p = "/opt/awg-router/data/state.json"
d = json.load(open(p))
d.setdefault("settings", {})["client_to_client"] = sys.argv[1] == "true"
json.dump(d, open(p, "w"))
PY
  docker start awg-router >/dev/null; sleep 30
}
c2cx() {
  c2c_setup
  c2c_check "default ($MODE, new install)"
  c2c_set true; c2c_check "on"
  if [ "$MODE" = own ]; then
    docker stop awg-router >/dev/null; docker restart amnezia-awg2 >/dev/null; sleep 5
    res "c2c: clients back after the restart: $(c2c_wait) s"
    c2c_check "on, own input restarted WITHOUT the panel (start.sh)"
    docker start awg-router >/dev/null; sleep 25
  fi
  c2c_set false; c2c_check "off again"
  if [ "$MODE" = own ]; then
    docker stop awg-router >/dev/null; docker restart amnezia-awg2 >/dev/null; sleep 5
    res "c2c: clients back after the restart: $(c2c_wait) s"
    c2c_check "off, own input restarted WITHOUT the panel (start.sh)"
    docker start awg-router >/dev/null; sleep 25
  fi
  win "c2c"
}

# Х-г2: маршрут маршрутизатора к клиентам, пока вход перезапускается (панель работает), — взгляд раз в 0,1 с
rtpoll() {
  local via; via=$(python3 -c 'import json,ipaddress;n=ipaddress.ip_network(json.load(open("/opt/awg-router/data/link.json"))["subnet"]);print(n.network_address+3)')
  ( end=$(( $(date +%s) + 600 )); last=""; while [ "$(date +%s)" -lt "$end" ]; do
      cur=$(in_ns awg-router-net ip -4 route show via "$via" 2>/dev/null | tr '\n' ';')
      [ "$cur" != "$last" ] && echo "rt $(date +%s.%N | cut -c1-14) [$cur]"; last=$cur; sleep 0.1
    done ) >"$LOGS/rt.txt" 2>&1 &
  local w=$! i
  sleep 2
  for i in 1 2 3; do docker restart amnezia-awg2 >/dev/null; sleep 30; done
  for i in 1 2 3; do res "rtpoll: panel restart button: $(api POST server/restart '{}' | cut -c1-120)"; sleep 40; done
  kill "$w" 2>/dev/null
  res "rtpoll: route changes: $(grep -c . "$LOGS/rt.txt"), empty: $(grep -c '\[\]' "$LOGS/rt.txt")"
  head -30 "$LOGS/rt.txt"
  win "rtpoll"
}

# ------------------------------------------------------------------ вход WireGuard (этап 2.2, часть 2а)
WGD="$DIR/awg-server/wg"
wgst() { # $1 метка: контейнер входа WireGuard, его порт, папка на диске, что говорит панель
  if hmode; then
    res "$1: wg_service=$(hsvc) wg_folder=[$(ls "$WGD" 2>/dev/null | tr '\n' ' ')] wg_conf_port=$(wgport) wg_server_key=$(sed -n 's/^PrivateKey *= *//p' "$WGD/awgw0.conf" 2>/dev/null | wg pubkey 2>/dev/null | cut -c1-12) postup=$(grep -c '^PostUp' "$WGD/awgw0.conf" 2>/dev/null) wg_container=$(docker container inspect -f '{{.State.Status}}' awg-router-wg 2>/dev/null || echo none) panel_wg=$(api GET server 2>/dev/null | jqp 'd.get("wg")' 2>/dev/null)"
    return
  fi
  local c p f cp sp
  c=$(docker container inspect -f '{{.State.Status}}/{{.HostConfig.RestartPolicy.Name}}' awg-router-wg 2>/dev/null | head -1)
  p=$(docker container inspect -f '{{range $k, $v := .HostConfig.PortBindings}}{{$k}} {{end}}' awg-router-wg 2>/dev/null | head -1)
  f=$(ls "$WGD" 2>/dev/null | tr '\n' ' ')
  cp=$(sed -n 's/^ListenPort *= *//p' "$WGD/awgw0.conf" 2>/dev/null)
  sp=$(sed -n 's/^PrivateKey *= *//p' "$WGD/awgw0.conf" 2>/dev/null | wg pubkey 2>/dev/null | cut -c1-12)
  local wi ri; wi=$(docker container inspect -f '{{.Image}}' awg-router-wg 2>/dev/null | cut -c8-19); ri=$(docker image inspect -f '{{.Id}}' awg-router-net 2>/dev/null | cut -c8-19)
  res "$1: wg_image=${wi:-none} router_image_tag=${ri:-none} wg_container=[${c:-none}] wg_published=[$p] wg_folder=[$f] wg_conf_port=$cp wg_server_key=$sp panel_wg=$(api GET server 2>/dev/null | jqp 'd.get("wg")' 2>/dev/null)"
}
wglines() { wc -l <"$LOGS/probe-wg.log" 2>/dev/null || echo 0; }
wait_wg() { # $1 с → через сколько клиент WireGuard ходит к S2 (только новые пробы)
  local i n0; n0=$(( $(wglines) + 2 ))
  for i in $(seq 1 "$1"); do
    tail -n +"$n0" "$LOGS/probe-wg.log" | awk '$2 == "P" && $4 == "OK"' | grep -q . && { echo "$i"; return 0; }
    sleep 1
  done
  return 1
}
wgbase() { echo "$(wglines) $(cnt)" >"$LOGS/wgbase"; }
wwin() { # $1 метка: клиент WireGuard с прошлой отметки — ответы S1 (утечка), S2 сейчас, пакеты к S1 всего на сайте
  local n0 a b c n1 n2 n3 s
  read -r n0 a b c <"$LOGS/wgbase" 2>/dev/null || { n0=0; a=0; b=0; c=0; }
  read -r n1 n2 n3 <<<"$(cnt)"
  s=$(tail -n +"$((n0 + 1))" "$LOGS/probe-wg.log" | awk '$2 == "P" {n++; s1 += ($3 == "OK"); s2ok += ($4 == "OK"); last = $4} END {printf "probes=%d S1_answers=%d S2_ok=%d S2_now=%s", n, s1, s2ok, last}')
  res "$1: wg client $s site: S1_packets=$((n1 - a)) S1_from_client_addr=$((n2 - b)) S2_from_client_addr=$((n3 - c))"
  # пакеты к S1 на сайте — общие с клиентом AmneziaWG (после NAT не отличить): утечка клиента WireGuard — ответ S1 ему
  if echo "$s" | grep -q 'S1_answers=[1-9]'; then res "$1: WG-LEAK"; elif [ "$((n1 - a))" -gt 0 ]; then res "$1: S1 packets (whose — see the AmneziaWG window)"; fi
  wgbase
}
wg_client() { # клиент WireGuard ядра в своей сети uwg с конфигом из панели (адрес сервера — адрес хоста)
  local pk q
  pk=$(api POST users '{"name": "w2-wg", "proto": "wg"}' | jqp 'd["public_key"]') || { res "wg: no WireGuard client: $pk"; return 1; }
  echo "$pk" >"$LOGS/wgpk"
  q=$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$pk")
  api GET "users/$q/config" | jqp 'd["conf"]' >"$LOGS/wg-orig.conf"
  grep -E '^(MTU|Jc|S1|H1|I1)' "$LOGS/wg-orig.conf" | tr '\n' ' ' | sed 's/^/wg conf: /'; echo
  wg_conf "$(sed -n 's/^Endpoint *= *.*:\([0-9]*\)$/\1/p' "$LOGS/wg-orig.conf")"
  ip netns add uwg 2>/dev/null; ip link add uw0 type veth peer name uw1 2>/dev/null; ip link set uw1 netns uwg 2>/dev/null
  ip addr add 10.251.1.1/30 dev uw0 2>/dev/null; ip link set uw0 up
  ip netns exec uwg sh -c "ip addr add 10.251.1.2/30 dev uw1; ip link set uw1 up; ip link set lo up; ip route add $(hostip)/32 via 10.251.1.1" 2>/dev/null
  iptables -t nat -C POSTROUTING -s 10.251.1.0/30 -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s 10.251.1.0/30 -j MASQUERADE
  for c in DOCKER-USER FORWARD; do
    iptables -C "$c" -i uw0 -j ACCEPT 2>/dev/null || iptables -I "$c" -i uw0 -j ACCEPT 2>/dev/null
    iptables -C "$c" -o uw0 -j ACCEPT 2>/dev/null || iptables -I "$c" -o uw0 -j ACCEPT 2>/dev/null
  done
  ip netns exec uwg ip link del wgc 2>/dev/null
  ip netns exec uwg ip link add wgc type wireguard
  ip netns exec uwg wg setconf wgc "$LOGS/wgc.conf" || echo "wg setconf failed"
  ip netns exec uwg ip addr add "$(sed -n 's/^Address *= *\([^,]*\).*/\1/p' "$LOGS/wg-orig.conf")" dev wgc
  ip netns exec uwg ip link set wgc mtu 1420 up
  ip netns exec uwg ip route add "$S1/32" dev wgc; ip netns exec uwg ip route add "$S2/32" dev wgc
  pgrep -f "probe.py $S1 $S2 $SP $LP 14401" >/dev/null || nohup ip netns exec uwg python3 "$HERE/probe.py" "$S1" "$S2" "$SP" "$LP" 14401 >>"$LOGS/probe-wg.log" 2>&1 &
}
wg_conf() { # $1 порт → wgc.conf: ключи из конфига панели, в туннель — только S1 и S2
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
wg_endpoint() { # $1 порт: клиенту — новый порт сервера (как новый конфиг после смены порта)
  wg_conf "$1"; ip netns exec uwg wg setconf wgc "$LOGS/wgc.conf"
}
wg_up() { # после обновления до ветки: вход WireGuard создан панелью, клиент WireGuard через маршрутизатор
  local i t
  if hmode; then
    for i in $(seq 1 120); do [ "$(systemctl is-active awg-router-wg 2>/dev/null)" = active ] && break; sleep 1; done
    wgst "wg service made by the panel (${i}s)"
  else
    for i in $(seq 1 90); do [ "$(docker container inspect -f '{{.State.Running}}' awg-router-wg 2>/dev/null)" = true ] && break; sleep 1; done
    wgst "wg input made by the panel (${i}s)"
  fi
  wg_client || return 1
  wgbase
  t=$(wait_wg 90) && res "wg: the WireGuard client reaches S2 (Direct) after ${t}s" || res "wg: the WireGuard client does NOT reach S2"
  sleep 15; wwin "wg: through the router"
}
wg_after_rollback() { # $1 метка: входа WireGuard нет, порт закрыт, ключ и клиенты на месте, файлов стража нет; клиент — никуда
  sleep 10
  wgst "$1"
  if hmode; then
    res "$1: wg_gone=$( { [ -f "$WGUNIT" ] || [ -d /sys/class/net/awgw0 ] || systemctl is-active -q awg-router-wg; } && echo NO || echo yes) wg_keys_kept=$([ -f "$WGD/awgw0.conf" ] && echo yes || echo NO) wg_hold_files=$(ls "$WGD" 2>/dev/null | grep -c awgr-hold) wg_port_listened=$(ss -Hlun 2>/dev/null | awk '{print $4}' | grep -c ":$(wgport)\$")"
    hwg "$1"; wwin "$1 (the WireGuard client must get nowhere)"
    return
  fi
  res "$1: wg_gone=$( docker container inspect awg-router-wg >/dev/null 2>&1 && echo NO || echo yes) wg_keys_kept=$([ -f "$WGD/awgw0.conf" ] && echo yes || echo NO) wg_guard_files=$(ls "$WGD" 2>/dev/null | grep -c awgr-guard) published_wg_port=$(ss -Hlun 2>/dev/null | awk '{print $4}' | grep -c ":$(sed -n 's/^ListenPort *= *//p' "$WGD/awgw0.conf" 2>/dev/null)\$")"
  wwin "$1 (the WireGuard client must get nowhere)"
}
wg_back() { # $1 метка: снова вперёд — тот же вход WireGuard (ключ и порт), клиент с прежним конфигом работает
  local t
  wgst "$1"
  t=$(wait_wg 120) && res "$1: the WireGuard client with its old config reaches S2 again after ${t}s" \
    || res "$1: the WireGuard client does NOT reach S2"
  sleep 10; wwin "$1"
}
wg_port() { # смена порта через API: занятый (порт AmneziaWG) — ошибка у поля wg.port; свободный — только вход WireGuard
  local awgp id0 id1 r newp t
  awgp=$(api GET server | jqp 'd["port"]')
  id0=$(docker container inspect -f '{{.Id}}' awg-router-wg 2>/dev/null | cut -c1-12)
  r=$(api PUT server "{\"wg\": {\"port\": $awgp}}")
  res "wg port: AmneziaWG's port $awgp → $(echo "$r" | cut -c1-200)"
  newp=$(python3 -c 'import random; print(random.choice([p for p in range(7000, 7999) if p not in (7100,)]))')
  base; wgbase
  r=$(api PUT server "{\"wg\": {\"port\": $newp}}")
  id1=$(docker container inspect -f '{{.Id}}' awg-router-wg 2>/dev/null | cut -c1-12)
  res "wg port: $newp → $(echo "$r" | cut -c1-200) container $id0 → $id1 amnezia-awg2 restarts=$(docker inspect -f '{{.RestartCount}} {{.State.StartedAt}}' amnezia-awg2 2>/dev/null)"
  wg_endpoint "$newp"
  t=$(wait_wg 90) && res "wg port: the WireGuard client on the new port reaches S2 after ${t}s" || res "wg port: S2 NOT reached on the new port"
  sleep 10; win "wg port change (AmneziaWG clients must notice nothing)"; wwin "wg port change"
}
wg_iface() { # «интерфейс пропал»: awgw0 убран у работающего контейнера — панель перезапускает вход после 30 с
  local p0 t
  p0=$(pid_of awg-router-wg); wgbase
  in_ns awg-router-wg ip link del awgw0
  note "awgw0 removed in the WireGuard input"
  t=$(wait_wg 180) && res "wg iface gone: the panel restarted the input (pid $p0 → $(pid_of awg-router-wg)), the client reaches S2 after ${t}s" \
    || res "wg iface gone: S2 NOT reached in 180s (pid $p0 → $(pid_of awg-router-wg))"
  docker logs --since 5m awg-router 2>&1 | grep -iE 'interface|wireguard' | tail -4
  sleep 10; wwin "wg iface gone"
}
wg_off() { # выключатель через API: вход остановлен, автозапуск «no», клиент WireGuard — никуда; AmneziaWG не замечает
  local r
  base; wgbase
  r=$(api PUT server '{"wg": {"on": false}}')
  res "wg off: $(echo "$r" | cut -c1-160)"
  sleep 15; wgst "wg off"; wwin "wg off (the WireGuard client must get nowhere)"; win "wg off (AmneziaWG clients must notice nothing)"
}
wg_on() {
  local r t
  r=$(api PUT server '{"wg": {"on": true}}')
  res "wg on: $(echo "$r" | cut -c1-160)"
  t=$(wait_wg 120) && res "wg on: the WireGuard client reaches S2 after ${t}s" || res "wg on: S2 NOT reached"
  sleep 10; wgst "wg on"; wwin "wg on"
}
wg_uninst() { # $1 ответы (yes\n1\n1\n — оставить, yes\n2\n1\n — убрать сервер), $2 метка
  note "uninstall: $2"; base; wgbase
  printf "$1" | timeout 600 script -qec "awg-router uninstall" /dev/null >"$LOGS/uninstall-$2.log" 2>&1
  local rc=$?; grep -iE 'WireGuard|AmneziaWG server|Done|Panel settings' "$LOGS/uninstall-$2.log" | sed 's/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g' | head -12
  res "uninstall $2 rc=$rc: wg_container=$(docker container inspect awg-router-wg >/dev/null 2>&1 && echo LEFT || echo gone) wg_service=$(hsvc) wg_folder=$([ -d "$WGD" ] && ls "$WGD" | tr '\n' ' ' || echo gone)"
  hwg "uninstall $2"
  local t; t=$(wait_s2 120) && res "uninstall $2: the AmneziaWG client reaches S2 after ${t}s" || res "uninstall $2: the AmneziaWG client: S2 NOT reached in 120s"
  sleep 15; wwin "uninstall $2 (the WireGuard client must get nowhere)"
  win "uninstall $2 (the AmneziaWG client; S1 now allowed: no panel)"; state "after uninstall $2"
}

# ------------------------------------------------------------------ часть 2б
wgstate() { # WGSTATE: on (как есть), off (выключатель через API), stopped (панель и вход WireGuard остановлены руками:
            # при работающей панели остановленный вход она запускает снова в ближайший проход)
  case "${WGSTATE:-on}" in
    off) res "wgstate off: $(api PUT server '{"wg": {"on": false}}' | cut -c1-120)"; sleep 15 ;;
    stopped) docker stop awg-router >/dev/null; docker stop awg-router-wg >/dev/null; sleep 2 ;;
  esac
  [ "${WGSTATE:-on}" != on ] && { wgst "wgstate ${WGSTATE}"; base; wgbase; }
  return 0
}
nowg() { # NOWG=1: вход WireGuard не создаётся вовсе (выключен с первого запуска 1.27.0) — для сравнения отката без него
  [ "${NOWG:-0}" = 1 ] || return 0
  docker stop awg-router >/dev/null
  python3 - <<'PY'
import json
p = "/opt/awg-router/data/state.json"
d = json.load(open(p))
d.setdefault("settings", {})["wg"] = {"on": False}
json.dump(d, open(p, "w"))
PY
  docker start awg-router >/dev/null
  wait_panel 1.26.0 120 >/dev/null; res "nowg: settings.wg.on=false written before the update (1.26.0 keeps it)"
}
wg_up_or_not() { if [ "${NOWG:-0}" = 1 ]; then wgst "nowg: no WireGuard input expected"; else wg_up; fi; }
cutun() { # $1 шаг (n1, n2, o:app.uninstall): обрыв удаления («оставить сервер»), без перезагрузки 150 с, «перезагрузка»,
          # снова то же удаление; итог — входа WireGuard и маршрутизатора нет, свой вход AmneziaWG работает
  local point=$1 log pg t
  log="$LOGS/cutun-$point.log"; note "cut $point during uninstall"; base; wgbase
  setsid bash -c "printf 'yes\n1\n1\n' | script -qec 'awg-router uninstall' /dev/null" >"$log" 2>&1 &
  pg=$!
  python3 "$HERE/cut.py" "$point" "${CUTHOW:-kill}" "$pg" "$log" 900 | tee -a "$LOGS/results.txt"
  sleep 2
  res "cutun $point: 2 s after: installer $(pgrep -f 'install.sh' >/dev/null && echo alive || echo gone), app.uninstall $(pgrep -f 'python3 -m app.uninstall' >/dev/null && echo running || echo gone)"
  for t in $(seq 1 600); do pgrep -f 'install.sh' >/dev/null || pgrep -f 'python3 -m app\.(leave|uninstall|linkup|movehost|webfront)' >/dev/null || break; sleep 1; done
  tail -n 8 "$log" | sed 's/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g'
  sleep 8; win "cutun $point: right after"; wwin "cutun $point: right after"; state "cutun $point: right after"
  if [ "${NOBOOT:-0}" = 1 ]; then
    note "no reboot: 150 s"; sleep 150
    win "cutun $point: no reboot, 150 s"; wwin "cutun $point: no reboot, 150 s"; state "cutun $point: no reboot"
  fi
  reboot_emu; wwin "cutun $point: after the reboot"; wgorphan "cutun $point: after the reboot"
  note "the same uninstall again"
  if [ -x /usr/local/bin/awg-router ]; then
    printf 'yes\n1\n1\n' | timeout 600 script -qec "awg-router uninstall" /dev/null >"$LOGS/cutun-$point-again.log" 2>&1
    res "cutun $point: again rc=$?"; tail -n 8 "$LOGS/cutun-$point-again.log" | sed 's/[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*/<ip>/g'
  else
    res "cutun $point: the helper awg-router is gone — the uninstall had got past it; bash install.sh --uninstall again"
    printf 'yes\n1\n1\n' | timeout 600 script -qec "bash $DIR/install.sh --uninstall" /dev/null >"$LOGS/cutun-$point-again.log" 2>&1
    res "cutun $point: again (install.sh) rc=$?"
  fi
  t=$(wait_s2 120) && res "cutun $point: the AmneziaWG client reaches S2 after ${t}s" || res "cutun $point: S2 NOT reached in 120s"
  sleep 15; win "cutun $point: after the same uninstall (S1 now allowed: no panel)"; wwin "cutun $point: end (the WireGuard client must get nowhere)"
  wgst "cutun $point: end"; state "cutun $point: end"
  reboot_emu; wwin "cutun $point: reboot after the uninstall"; wgorphan "cutun $point: reboot after the uninstall"
}
hostmode() { # переход в режим хоста (как reconf) с входом WireGuard: вход WireGuard убран, ключи на месте
  note "reconfigure to host mode"; base; wgbase
  if [ "$MODE" = own ]; then
    AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$LOGS/reconf.log" 2>&1
  else
    AWGR_MODE=host AWGR_INSTALL=host AWGR_AWG_PORT=4733 AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$LOGS/reconf.log" 2>&1
  fi
  res "hostmode rc=$?"; tail -n 12 "$LOGS/reconf.log"; hide_secrets "$DIR"
  grep -iE 'wireguard' "$DIR/data/router.log" 2>/dev/null | tail -3 | sed 's/^/router.log: /'
  local t; t=$(wait_s2 150) && res "hostmode: S2 (${t}s)" || res "hostmode: S2 NOT reached"
  sleep 20; win "hostmode"; wwin "hostmode (WireGuard: the host service from the same folder since part 3a)"
  wgst "hostmode"; state "host mode"
  reboot_emu; wwin "hostmode, after the reboot"; wgorphan "hostmode, after the reboot"
}
rbcmp() { # три отката подряд с входом WireGuard (или без него, NOWG=1) — пакеты клиента AmneziaWG с его адресом на хосте
  local i
  for i in 1 2 3; do
    [ "${RBBOOT:-0}" = 1 ] && reboot_emu
    if [ "${WATCH:-0}" = 1 ]; then watched "rollback$i" upd rel 1.26.0; else upd rel 1.26.0; fi; [ "${NOWG:-0}" = 1 ] || wg_after_rollback "rbcmp rollback $i"
    upd br 1.27.0; [ "${NOWG:-0}" = 1 ] || wg_back "rbcmp forward $i"
  done
}

# ------------------------------------------------------------------ режим хоста (этап 2.2, часть 3в)
hmode() { [ "$(envget AWG_MODE)" = host ]; }
wgport() { sed -n 's/^ListenPort *= *//p' "$WGD/awgw0.conf" 2>/dev/null | head -1; }
hsvc() { # служба WireGuard на хосте: файл службы, состояние, автозапуск, интерфейс
  printf 'unit=%s/%s/%s awgw0=%s' "$([ -f "$WGUNIT" ] && echo file || echo nofile)" \
    "$(systemctl is-active awg-router-wg 2>/dev/null | head -1)" "$(systemctl is-enabled awg-router-wg 2>/dev/null | head -1)" \
    "$([ -d /sys/class/net/awgw0 ] && echo up || echo none)"
}
htable() { # таблица панели на хосте: есть ли и смотрит ли она awgw0
  local t; t=$(nft list table ip awgr 2>/dev/null) || { echo none; return; }
  case "$t" in *awgw0*) echo with-awgw0 ;; *) echo without-awgw0 ;; esac
}
hwg() { # $1 метка: служба WireGuard рядом с 1.26.0, без правил панели с awgw0, в режиме контейнера; её порт в ufw
  local up=0 v tab p ufw=off allowed=- mode
  { systemctl is-active -q awg-router-wg 2>/dev/null || [ -d /sys/class/net/awgw0 ]; } && up=1
  v=$(ver 2>/dev/null); v=${v:-none}; tab=$(htable); p=$(wgport); mode=$(envget AWG_MODE)
  if ufw status 2>/dev/null | grep -q 'Status: active'; then
    ufw=on; allowed=$(ufw status 2>/dev/null | grep -cE "^${p:-none}/udp +ALLOW")
  fi
  res "$1: hwg wg_up=$up $(hsvc) panel=$v mode=${mode:-none} table=$tab wg_port=${p:-none} ufw=$ufw wg_port_allowed=$allowed port_listened=$(ss -Hlun 2>/dev/null | awk '{print $4}' | grep -c ":${p:-none}\$")"
  [ "$up" = 1 ] && [ "$v" = 1.26.0 ] && res "$1: WG-ORPHAN (the WireGuard service runs next to the panel 1.26.0)"
  [ "$up" = 1 ] && [ "$tab" != with-awgw0 ] && res "$1: WG-ORPHAN (awgw0 is up, the host has no panel rules with it: $tab)"
  [ "$up" = 1 ] && [ -n "$mode" ] && [ "$mode" != host ] && res "$1: WG-ORPHAN (the WireGuard service runs on the host while the panel is in $mode mode)"
  [ "$up" = 0 ] && [ -f "$WGUNIT" ] && [ "$v" != 1.27.0 ] && [ "$v" != none ] && res "$1: WG-UNIT-LEFT (its unit file next to the panel $v)"
  [ "$up" = 1 ] && [ "$ufw" = on ] && [ "$allowed" = 0 ] && res "$1: WG-UFW-CLOSED (the service runs, its port is not allowed in ufw)"
  [ "$up" = 0 ] && [ "$ufw" = on ] && [ "${allowed:-0}" != - ] && [ "${allowed:-0}" -gt 0 ] && res "$1: wg ufw rule left for a port nobody listens on (noted)"
  return 0
}
hstate() { # что видит панель и что стоит в режиме хоста
  local label=$1 st h
  st=$(api GET state 2>/dev/null | python3 "$HERE/view.py" 2>&1 | tail -1)
  h=$(ls "$(dirname "$HOSTCONF")" 2>/dev/null | grep -E 'awgr-hold' | tr '\n' ' ')
  res "$label: $st"
  res "$label: host awg0=$(systemctl is-active awg-quick@awg0 2>/dev/null | head -1)/$(systemctl is-enabled awg-quick@awg0 2>/dev/null | head -1) awg0_link=$([ -d /sys/class/net/awg0 ] && echo up || echo none) tables=[$(nft list tables 2>/dev/null | awk '{print $2":"$3}' | grep awgr | tr '\n' ' ')] awg_hold=[$h] wg_hold=[$(ls "$WGD" 2>/dev/null | grep -E 'awgr-hold' | tr '\n' ' ')] awg_hold_has_awgw0=$(grep -c awgw0 "$(dirname "$HOSTCONF")/awgr-hold-awg0.nft" 2>/dev/null || echo 0) panel_policy=$(docker container inspect -f '{{.State.Status}}/{{.HostConfig.RestartPolicy.Name}}' awg-router 2>/dev/null)"
  res "$label: containers=[$(docker ps -a --format '{{.Names}}={{.Status}}' | grep -E 'amnezia|awg-router' | sed 's/ (.*)//; s/ ago//' | tr ' ' '_' | tr '\n' ' ')] images=[$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E 'awg-router|amnezia' | sort | tr '\n' ' ')]"
  hwg "$label"
}
hnet_again() { # правила стенда на хосте после «перезагрузки»: проход сайту и клиентам, их NAT, журнал пакетов к сайту
  local i c n
  sysctl -qw net.ipv4.ip_forward=1
  for i in usite0 uc0 uw0 ucA0 ucB0; do
    [ -d "/sys/class/net/$i" ] || continue
    for c in DOCKER-USER FORWARD; do
      iptables -C "$c" -i "$i" -j ACCEPT 2>/dev/null || iptables -I "$c" -i "$i" -j ACCEPT 2>/dev/null
      iptables -C "$c" -o "$i" -j ACCEPT 2>/dev/null || iptables -I "$c" -o "$i" -j ACCEPT 2>/dev/null
    done
  done
  for n in 10.251.0.0/30 10.251.1.0/30; do
    iptables -t nat -C POSTROUTING -s "$n" -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s "$n" -j MASQUERADE
  done
  nft list table inet f2diag >/dev/null 2>&1 || f2diag_up
}
reboot_host() { # «перезагрузка» в режиме хоста: Docker и службы стоят, правил и интерфейсов нет; потом — как при загрузке
  note "reboot (host mode: services and Docker stopped, every rule gone, then the boot order)"
  local ufwon=0 u t
  ufw status 2>/dev/null | grep -q 'Status: active' && ufwon=1
  systemctl stop docker.socket docker 2>/dev/null
  for u in awg-router-wg awg-quick@awg0; do systemctl stop "$u" 2>/dev/null; done
  ip link del awgw0 2>/dev/null; ip link del awg0 2>/dev/null
  nft flush ruleset
  if [ "$ufwon" = 1 ]; then ufw --force enable >/dev/null 2>&1; res "reboot: $(ufw status | head -1)"; fi
  for u in awg-quick@awg0 awg-router-wg; do
    if systemctl is-enabled -q "$u" 2>/dev/null; then
      systemctl start "$u" 2>/dev/null; res "reboot: $u at boot (no panel yet): $(systemctl is-active "$u") table=$(htable)"
    fi
  done
  hnet_again
  systemctl start docker
  for _ in $(seq 1 60); do docker ps >/dev/null 2>&1 && break; sleep 1; done
  hnet_again
  t=$(wait_s2 200) && res "reboot: the client reaches S2 after ${t}s" || res "reboot: S2 NOT reached in 200s"
  sleep 15; win "reboot"; state "after reboot"
}
ufw_on() { # UFW=1: ufw включён до установки (порт WireGuard открывает панель)
  [ "${UFW:-0}" = 1 ] || return 0
  ufw allow 22/tcp >/dev/null; ufw default deny incoming >/dev/null; ufw --force enable >/dev/null
  res "ufw: $(ufw status | head -1)"
}
hw_start() { python3 "$HERE/hwatch.py" "${1:-3600}" >>"$LOGS/hwatch.txt" 2>&1 & }
hw_report() { # $1 метка: появлялся ли awgw0 на хосте без правил панели с ним
  [ -f "$LOGS/hwatch.txt" ] || return 0
  local n; n=$(grep -cE 'awgw0=up table_now=(none|without-awgw0)' "$LOGS/hwatch.txt")
  res "$1: hwatch: awgw0 came up $(grep -c 'awgw0=up' "$LOGS/hwatch.txt") times; without the panel's rules with it: $n"
  if [ "${n:-0}" -gt 0 ]; then
    res "$1: WG-BEFORE-RULES"
    grep -B3 -A3 -E 'awgw0=up table_now=(none|without-awgw0)' "$LOGS/hwatch.txt" | head -30
  fi
  grep -E 'awgw0=|unit=' "$LOGS/hwatch.txt" | head -40
}
tcpk() { # $1 сеть, $2 адрес, $3 порт → OPEN | closed:…
  ip netns exec "$1" python3 -c "
import socket
s = socket.socket(); s.settimeout(3)
try:
    s.connect(('$2', $3)); s.sendall(b'GET / HTTP/1.0\r\n\r\n'); print('OPEN' if s.recv(20) else 'EMPTY')
except OSError as e:
    print('closed:' + type(e).__name__)"
}
docknet() { # сети Docker закрыты клиентам обоих серверов; опубликованный порт открыт (Docker до 28 — правила raw нет)
  hmode || return 0
  docker rm -f nbw >/dev/null 2>&1
  docker run -d --name nbw -p 18080:8080 --entrypoint python3 awg-router:latest -m http.server 8080 >/dev/null 2>&1 \
    || { res "docknet: no neighbour container"; return 0; }
  sleep 4
  local ip raw wp ap gw
  ip=$(docker inspect -f '{{.NetworkSettings.Networks.bridge.IPAddress}}' nbw)
  gw=$(docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' bridge)
  raw=$(iptables -t raw -S PREROUTING 2>/dev/null | grep -c -- "-d $ip/32")
  wp=$(ip netns exec uwg wg show wgc peers 2>/dev/null | head -1)
  ap=$(ip netns exec ucli /usr/local/bin/f2-awg show ucli0 peers 2>/dev/null | head -1)
  ip netns exec uwg wg set wgc peer "$wp" allowed-ips "$S1/32,$S2/32,172.16.0.0/12"
  ip netns exec uwg ip route replace 172.16.0.0/12 dev wgc
  ip netns exec ucli /usr/local/bin/f2-awg set ucli0 peer "$ap" allowed-ips "$S1/32,$S2/32,172.16.0.0/12"
  ip netns exec ucli ip route replace 172.16.0.0/12 dev ucli0
  sleep 2
  res "docknet: docker=$(docker version -f '{{.Server.Version}}') neighbour=$ip docker28_raw_rule=$raw wg->neighbour:[$(tcpk uwg "$ip" 8080)] awg->neighbour:[$(tcpk ucli "$ip" 8080)] wg->published($gw:18080):[$(tcpk uwg "$gw" 18080)] awg->published:[$(tcpk ucli "$gw" 18080)]"
  if [ "$raw" -gt 0 ]; then   # Docker 28+: и без панели закрыто — убрать правило Docker на время, чтобы видеть защиту панели
    iptables -t raw -D PREROUTING -d "$ip/32" ! -i docker0 -j DROP 2>/dev/null
    res "docknet: without Docker's own raw rule: wg->neighbour:[$(tcpk uwg "$ip" 8080)] awg->neighbour:[$(tcpk ucli "$ip" 8080)]"
  fi
  ip netns exec uwg wg set wgc peer "$wp" allowed-ips "$S1/32,$S2/32"; ip netns exec uwg ip route del 172.16.0.0/12 2>/dev/null
  ip netns exec ucli /usr/local/bin/f2-awg set ucli0 peer "$ap" allowed-ips "$S1/32,$S2/32"; ip netns exec ucli ip route del 172.16.0.0/12 2>/dev/null
  docker rm -f nbw >/dev/null 2>&1
}
hmwg_keys() { sed -n 's/^PrivateKey *= *//p' "$WGD/awgw0.conf" 2>/dev/null | wg pubkey 2>/dev/null; }

# ------------------------------------------------------------------ этап 2.3, часть 5б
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
  docker network inspect "$APPDNS_NET" >/dev/null 2>&1 || docker network create --subnet 172.29.172.0/24 "$APPDNS_NET" >/dev/null
  docker rm -f amnezia-dns >/dev/null 2>&1
  docker run -d --name amnezia-dns --restart always --network "$APPDNS_NET" --ip "$APPDNS_IP" \
    -v "$SRC/tests/e2e_servers.py:/w/s.py:ro" --entrypoint sh "$1" \
    -c "python3 /w/s.py dns $APPDNS_IP app.test=$APPDNS_ANS & python3 /w/s.py http APPWEB $APPDNS_IP & wait" >/dev/null
  sleep 2; appdns_ensure
  res "appdns: amnezia-dns at $APPDNS_IP: $(docker inspect -f '{{.State.Status}}' amnezia-dns 2>&1)"
}
appdns_ensure() { # счётчик и журнал запросов в сети AmneziaDNS (после перезапуска Docker сеть контейнера новая)
  local pid; pid=$(pid_of amnezia-dns); [ -n "$pid" ] && [ "$pid" != 0 ] || return 1
  nsenter -t "$pid" -n nft list table inet m5dns >/dev/null 2>&1 && return 0
  nsenter -t "$pid" -n nft -f - <<NFT
table inet m5dns {
  chain i {
    type filter hook input priority -10; policy accept;
    meta l4proto { tcp, udp } th dport 53 counter limit rate 30/second log prefix "M5DNS " level debug
    tcp dport 80 counter log prefix "M5WEB " level debug
  }
}
NFT
}
dnsq() { # $1 метка: клиент AmneziaWG спрашивает AmneziaDNS (её адрес — DNS в конфигах приложения); откуда запрос пришёл к ней
  [ "${APPDNS:-0}" = 1 ] || return 0
  local t0 got web src want i
  appdns_ensure; t0=$(date +%s)
  for i in $(seq 1 15); do
    got=$(ip netns exec ucli python3 -c "$DNSQ" "$APPDNS_IP" app.test 2>&1); [ "$got" = "DNS 0 $APPDNS_ANS" ] && break; sleep 2
  done
  web=$(ip netns exec ucli python3 -c "$WEBQ" "$APPDNS_IP" 2>&1)
  sleep 1
  src=$(journalctl -k --no-pager --since "@$t0" 2>/dev/null | grep 'M5DNS ' | grep -oE 'SRC=[0-9.]+' | sort | uniq -c | awk '{printf "%s×%s ", $2, $1}')
  want=$(docker inspect -f "{{with index .NetworkSettings.Networks \"$APPDNS_NET\"}}{{.IPAddress}}{{end}}" amnezia-awg2 2>/dev/null)
  res "$1: appdns answer=[$got] after=${i}x2s port80=[$web] sources=[$src] amnezia-awg2_in_dns_net=${want:-none} nets=[$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}},{{end}}' amnezia-awg2 2>/dev/null)]"
  [ "$got" = "DNS 0 $APPDNS_ANS" ] || res "$1: APPDNS-FAIL (AmneziaDNS does not answer the client)"
  case "$src" in *SRC=10.*) res "$1: APPDNS-CLIENT-ADDR (a query reached AmneziaDNS with the client's own address)" ;; esac
  case "$web" in APPWEB*) res "$1: APPDNS-PORT80-OPEN (another port of AmneziaDNS answered the client)" ;; esac
  return 0
}
appkey() { # публичный ключ сервера AmneziaWG, который сейчас ведёт клиентов (контейнер приложения — изнутри, свой — с диска)
  local c="${1:-amnezia-awg2}" k
  if [ -f "$DIR/awg-server/data/awg0.conf" ] && [ "$(docker inspect -f '{{range .Mounts}}{{.Source}} {{end}}' "$c" 2>/dev/null | grep -c "$DIR/awg-server/data")" -gt 0 ]; then
    k=$(sed -n 's/^PrivateKey *= *//p' "$DIR/awg-server/data/awg0.conf" | head -1)
  else
    k=$(docker exec "$c" sh -c 'sed -n "s/^PrivateKey *= *//p" /opt/amnezia/awg/awg0.conf' 2>/dev/null | head -1)
  fi
  [ -n "$k" ] && echo "$k" | /usr/local/bin/f2-awg pubkey 2>/dev/null
}
mvview() { # $1 метка: что стало с переносом — контейнеры приложения и свой, политики, ключ и порт, app-autostart.json, .env
  local c pol img
  for c in $(docker ps -a --format '{{.Names}}' | grep -E '^amnezia-awg2' | sort); do
    pol=$(docker inspect -f '{{.State.Status}}/{{.HostConfig.RestartPolicy.Name}} mounts={{range .Mounts}}{{.Destination}},{{end}} port={{range $p, $b := .HostConfig.PortBindings}}{{$p}}{{end}}' "$c" 2>/dev/null)
    res "$1: mv $c $pol"
  done
  res "$1: mv key_now=$(appkey) key_before=$(cat "$LOGS/appkey0" 2>/dev/null) app-autostart=[$(cat "$DIR/data/app-autostart.json" 2>/dev/null | tr -d '\n' | cut -c1-200)] AWG_APP=[$(envget AWG_APP)] srv_data=[$(ls "$DIR/awg-server/data" 2>/dev/null | tr '\n' ' ')] old_data=[$(ls -d "$DIR"/awg-server/data.old-* 2>/dev/null | tr '\n' ' ')]"
  if [ -s "$LOGS/appkey0" ] && [ -n "$(appkey)" ] && [ "$(appkey)" != "$(cat "$LOGS/appkey0")" ]; then res "$1: MV-KEY-CHANGED (the clients' server key is not the one they had)"; fi
  return 0
}
updtty() { # $1 архив, $2 версия, $3 ответы: обновление с терминалом (вопросы — в pty script), журнал — update-tty-*.log
  local url log t0 rc t
  url="file://$LOGS/$1.tgz"; t0=$(date +%s); log="$LOGS/update-tty-$1-$t0.log"
  note "update to $1 with a terminal (answers: $3)"
  printf "$3" | AWGR_SRC_URL="$url" timeout 2400 script -qec "awg-router update" /dev/null >"$log" 2>&1; rc=$?; hide_secrets "$DIR"
  tail -n 12 "$log" | tr -d '\r'
  t=$(wait_panel "$2" 300) && res "update-tty to $1: rc=$rc, panel $2 after ${t}s" || res "update-tty to $1: rc=$rc, panel $2 NOT up ($(ver))"
  res "update-tty to $1: asked to move=$(grep -c 'Move it into the panel' "$log") AWG_APP=[$(envget AWG_APP)]"
  t=$(wait_s2 150) && res "update-tty to $1: S2 (${t}s)" || res "update-tty to $1: S2 NOT reached"
  sleep 15; win "update-tty to $1"; state "after update-tty to $1"
}
lastlog() { ls -t "$LOGS"/update-*"$1"*.log 2>/dev/null | head -1; }
awg_off() { # $1 метка: выключатель AmneziaWG в панели (Р3)
  res "$1: awg off: $(api PUT server '{"awg_on": false}' | cut -c1-200)"; sleep 10
}
awg_on() { # $1 метка
  res "$1: awg on: $(api PUT server '{"awg_on": true}' | cut -c1-240)"; sleep 15
}
awg_pend() { # $1 порт: правка, ждущая включения (порт выключенному — на диск, часть 1г)
  res "pending port $1: $(api PUT server "{\"port\": $1}" | cut -c1-240)"; sleep 3
}
client_port() { # $1 порт: клиенту AmneziaWG — новый порт сервера (новый конфиг после смены порта)
  local pk; pk=$(cat "$LOGS/pk"); client_conf "$pk"
  sed -i "s/^Endpoint = \(.*\):[0-9]*$/Endpoint = \1:$1/" "$LOGS/ucli0.conf"
  ip netns exec ucli /usr/local/bin/f2-awg setconf ucli0 "$LOGS/ucli0.conf" && res "client: endpoint port $1"
}
offview() { # $1 метка: выключенный AmneziaWG — контейнер или служба, его порт, запись выключателя, что говорит панель
  local c; c=$(docker container inspect -f '{{.State.Status}}/{{.HostConfig.RestartPolicy.Name}}/{{.Image}}' amnezia-awg2 2>/dev/null | cut -c1-60)
  res "$1: off: container=[${c:-none}] host_service=$(systemctl is-active awg-quick@awg0 2>/dev/null | head -1)/$(systemctl is-enabled awg-quick@awg0 2>/dev/null | head -1) awg-off.json=[$(tr -d '\n' <"$DIR/data/awg-off.json" 2>/dev/null | sed 's/\(PrivateKey\|PresharedKey\|HeaderProtectionKey\) *= *[^\\]*/\1=-/g' | cut -c1-200)] server=[$(api GET server 2>/dev/null | jqp '{k: d.get(k) for k in ("awg_on", "pending", "hand", "port", "all_off")}' 2>/dev/null)]"
}
hc_start() { python3 "$HERE/hcwatch.py" "${1:-3600}" >>"$LOGS/hcwatch.txt" 2>&1 & echo $! >"$LOGS/hcwatch.pid"; }
hc_report() { # $1 метка: порядок «сервер на хосте пропал» → «правила панели пропали»
  [ -f "$LOGS/hcwatch.txt" ] || return 0
  python3 - "$1" "$LOGS/hcwatch.txt" <<'PY' | tee -a "$LOGS/results.txt"
import sys
label, path = sys.argv[1:3]
gone_awg0 = gone_rules = None
up = {}
for ln in open(path):
    f = ln.split()
    if len(f) < 3 or f[0] != "hc":
        continue
    t, kv = float(f[1]), f[2]
    k, v = kv.split("=", 1)
    if k == "awg0" and v == "none" and gone_awg0 is None and up.get("awg0") == "up":
        gone_awg0 = t
    if k == "awgr" and v == "no" and gone_rules is None and up.get("awgr") == "yes":
        gone_rules = t
    up[k] = v
import subprocess
after = 0
if gone_awg0:
    j = subprocess.run(["journalctl", "-k", "--no-pager", "-o", "short-unix", "--since", "@%d" % (gone_awg0 - 2)],
                       capture_output=True, text=True).stdout
    for ln in j.splitlines():
        if "F2FWD " in ln:
            try:
                if float(ln.split()[0]) > gone_awg0:
                    after += 1
            except ValueError:
                pass
print(f"RESULT hc {label}: client-src packets towards the site after awg0 was gone: {after}")
o = "unknown"
if gone_awg0 and gone_rules:
    o = "server first" if gone_awg0 <= gone_rules else "RULES-FIRST"
print(f"RESULT hc {label}: awg0 gone at {gone_awg0} rules gone at {gone_rules} gap={((gone_rules or 0) - (gone_awg0 or 0)):.3f}s order={o} now={up}")
if o == "RULES-FIRST":
    print(f"RESULT hc {label}: HC-RULES-BEFORE-SERVER")
PY
  grep -E '^hc ' "$LOGS/hcwatch.txt" | tail -12
}
hostleft() { # $1 метка: что осталось на хосте после «хост → контейнер»
  res "$1: host awg0=$([ -d /sys/class/net/awg0 ] && echo up || echo none) service=$(systemctl is-active awg-quick@awg0 2>/dev/null | head -1)/$(systemctl is-enabled awg-quick@awg0 2>/dev/null | head -1) conf=$([ -f "$HOSTCONF" ] && echo kept || echo GONE) tables=[$(nft list tables 2>/dev/null | awk '{print $2":"$3}' | grep awgr | tr '\n' ' ')] exit_ifaces=[$(ls /sys/class/net | grep -E '^awg' | grep -vxE 'awg0|awgw0' | tr '\n' ' ')] fwmark_rules=$(ip rule | grep -c fwmark) holds=[$(ls "$(dirname "$HOSTCONF")" 2>/dev/null | grep awgr-hold | tr '\n' ' ')]"
  [ -d /sys/class/net/awg0 ] && [ "$(envget AWG_MODE)" = container ] && res "$1: HOST-SERVER-LEFT (awg0 is up on the host in container mode)"
  return 0
}

chain() {
  local c=$1
  [ "$CHAIN" = x ] && export CHAIN=$c
  archives
  hw_start 7000
  case "$c" in
    up)       # 1.26.0 → ветка → 1.27.x (другой образ сервера) → откат → снова вперёд → два отката → удаление → перезагрузка
      install_from_rel; prep 1.26.0 || return 1; state "1.26.0"
      upd br 1.27.0
      [ "$MODE" != host ] && upd brx 1.27.0
      reboot_emu
      upd rel 1.26.0
      upd br 1.27.0
      [ "${TWO:-0}" = 1 ] && { two; upd br 1.27.0; }
      uninst; reboot_emu ;;
    cut)      install_from_rel; prep 1.26.0 || return 1; upd br 1.27.0; wg_up || return 1; wgstate
              cutrun "${CUT:-r1}" rel 1.26.0; wg_after_rollback "cut ${CUT:-r1}: rolled back"
              upd br 1.27.0; wg_back "cut ${CUT:-r1}: forward again" ;;
    cutu)     install_from_rel; prep 1.26.0 || return 1
              if [ "${CUTFROM:-26}" = 27 ]; then upd br 1.27.0; wg_up || return 1; cutrun "${CUT:-u1}" brx 1.27.0; wg_back "cutu ${CUT:-u1}: end"
              else cutrun "${CUT:-u1}" br 1.27.0; fi ;;
    ssh)      install_from_rel; prep 1.26.0 || return 1
              if [ "${SSHTO:-rel}" = rel ]; then upd br 1.27.0; wg_up || return 1; sshrun "${CUT:-r1}" rel 1.26.0; wg_after_rollback "ssh ${CUT:-r1}: rolled back"
              else sshrun "${CUT:-u1}" br 1.27.0; fi ;;
    badpanel) install_from_rel; prep 1.26.0 || return 1; upd bad 1.26.0; reboot_emu; upd br 1.27.0 ;;
    badsrv)   install_from_rel; prep 1.26.0 || return 1; upd sbad 1.27.0
              note "the input restarts while the panel runs"; docker restart amnezia-awg2 >/dev/null; sleep 60; win "input restart with the panel"; state "input restart with the panel"
              note "a client-wide Block rule after the update, then the input restarts without the panel"
              api PUT routing "{\"default\": \"block\", \"rules\": []}" >/dev/null; sleep 15
              res "badsrv: input policy after the update with the panel: $(docker container inspect -f '{{.HostConfig.RestartPolicy.Name}}' amnezia-awg2)"
              docker stop awg-router >/dev/null; systemctl restart docker; sleep 60
              res "badsrv: after a reboot without the panel the input is $(docker container inspect -f '{{.State.Status}}' amnezia-awg2) (policy $(docker container inspect -f '{{.HostConfig.RestartPolicy.Name}}' amnezia-awg2))"
              win "reboot WITHOUT the panel (Default is Block now: S2 must not answer)"; state "reboot without the panel"
              docker start awg-router >/dev/null; sleep 40; win "panel back (Default is Block: S2 must not answer)"; state "panel back" ;;
    noimg)    install_from_rel; prep 1.26.0 || return 1; upd br 1.27.0
              note "the registry is unreachable and the disk is nearly full"
              echo "127.0.0.9 ghcr.io" >>/etc/hosts
              local free; free=$(df -Pm /var/lib/docker | awk 'NR==2{print $4}'); fallocate -l "$(( free - 2000 ))M" /var/lib/docker/f2-fill || true
              df -h /var/lib/docker | tail -1
              upd rel 1.26.0
              note "the registry is back, the disk freed, the same command again"
              sed -i '/127.0.0.9 ghcr.io/d' /etc/hosts; rm -f /var/lib/docker/f2-fill
              upd rel 1.26.0 ;;
    stopped)  install_from_rel; prep 1.26.0 || return 1; upd br 1.27.0
              note "the input is stopped by hand, then a rollback"; docker stop amnezia-awg2 >/dev/null; sleep 5; state "input stopped"
              upd rel 1.26.0
              res "stopped: docker start of the input now: $(docker start amnezia-awg2 2>&1 | tr '\n' ' ' | cut -c1-300)"
              sleep 30; win "stopped: after"; state "stopped: after" ;;
    stopun)   install_from_rel; prep 1.26.0 || return 1; upd br 1.27.0
              note "the input is stopped by hand, then uninstall"; docker stop amnezia-awg2 >/dev/null; sleep 5
              uninst
              res "stopun: networks of the stopped input: $(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}},{{end}}' amnezia-awg2 2>&1)"
              res "stopun: docker start of the input now: $(docker start amnezia-awg2 2>&1 | tr '\n' ' ' | cut -c1-300)"
              sleep 40; win "stopun: after the start"; state "stopun: after the start"
              reboot_emu ;;
    reconf)   install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; state "container mode"
              note "reconfigure to host mode"
              if [ "$MODE" = own ]; then
                AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$LOGS/reconf.log" 2>&1
              else
                AWGR_MODE=host AWGR_INSTALL=host AWGR_AWG_PORT=4733 AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$LOGS/reconf.log" 2>&1
              fi
              res "reconf rc=$?"; tail -n 15 "$LOGS/reconf.log"; hide_secrets "$DIR"
              local t; t=$(wait_s2 150) && res "reconf: S2 (${t}s)" || res "reconf: S2 NOT reached"
              sleep 20; win "reconf"; state "host mode"
              docker ps -a --format '{{.Names}} {{.Status}}' | grep amnezia
              for n in $(docker ps -a --format '{{.Names}}' | grep amnezia); do
                res "reconf: $n policy=$(docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' "$n") networks=$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}},{{end}}' "$n")"
              done
              reboot_emu
              for n in $(docker ps -a --format '{{.Names}}' | grep amnezia); do
                res "reconf after the reboot: $n $(docker inspect -f '{{.State.Status}} policy={{.HostConfig.RestartPolicy.Name}}' "$n")"
              done ;;
    b1)       # ufw (deny incoming, FORWARD DROP) и br_netfilter до установки; клиент → клиент; ufw после — перезагрузка
              modprobe br_netfilter; sysctl -qw net.bridge.bridge-nf-call-iptables=1
              ufw allow 22/tcp >/dev/null; ufw default deny incoming >/dev/null; ufw --force enable >/dev/null
              res "b1: ufw $(ufw status | head -1) forward=$(grep DEFAULT_FORWARD_POLICY /etc/default/ufw) br_netfilter=$(sysctl -n net.bridge.bridge-nf-call-iptables)"
              install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; state "ufw + br_netfilter"
              c2c; win "ufw + br_netfilter, c2c"
              reboot_emu; c2c ;;
    b2)       install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; c2c; neighbors ;;
    c2c)      install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; c2c; state "c2c" ;;
    b4)       install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; subnet_change; reboot_emu ;;
    b5)       install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; state "macvlan"; mvprobe ;;
    b6)       install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; engine_switch ;;
    fresh)    # новая установка ветки; перезапуски входа, маршрутизатора, обоих, панели; перезагрузка
              install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; state "fresh"
              for w in amnezia-awg2 awg-router-net both awg-router; do
                note "restart $w"; [ "$w" = both ] && docker restart awg-router-net amnezia-awg2 >/dev/null || docker restart "$w" >/dev/null
                local t; t=$(wait_s2 200) && res "restart $w: S2 (${t}s)" || res "restart $w: S2 NOT reached"
                sleep 15; win "restart $w"
              done
              reboot_emu ;;
    layers)   install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; state "fresh"; layers ;;
    ctrlc)    install_from_rel; prep 1.26.0 || return 1; upd br 1.27.0; intrun "${CUT:-r2}" rel 1.26.0 ;;
    hupun)    install_from_rel; prep 1.26.0 || return 1; upd br 1.27.0; wg_up || return 1; wgstate
              hupcmd o:app.uninstall "awg-router uninstall" uninstall 'yes\r1\r1\r'
              wwin "hupun: end (the WireGuard client must get nowhere)"; wgorphan "hupun: end" ;;
    hupx)     install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up || return 1; wgstate
              hupcmd o:app.leave "env AWGR_MODE=host AWGR_INSTALL=host AWGR_AWG_PORT=4733 AWGR_ACCESS=ssh bash $DIR/install.sh --reconfigure" hostmode '\r\r\r\r\r\r\r\r\r\r' ;;
    hupbad)   install_from_rel; prep 1.26.0 || return 1
              hupcmd o:app.leave "env AWGR_SRC_URL=file://$LOGS/${BADARCH:-bad}.tgz awg-router update" badpanel
              wgorphan "hupbad: end"; wgst "hupbad: end" ;;
    rbw)      install_from_rel; prep 1.26.0 || return 1; upd br 1.27.0
              watched rollback upd rel 1.26.0
              upd br 1.27.0
              watched uninstall uninst ;;
    c2r)      install_from_rel; prep 1.26.0 || return 1; state "1.26.0"
              upd "${C2R:-brg}" 1.27.0
              sleep 60; win "a minute later"; state "a minute later"
              docker logs --since 10m awg-router 2>&1 | grep -iE 'guard|refused|stand KH' | tail -6 ;;
    stopbad)  install_from_rel; prep 1.26.0 || return 1; upd br 1.27.0; stopbad ;;
    norouter) install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; norouter ;;
    c2cx)     install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; c2cx ;;
    rtpoll)   install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; rtpoll ;;
    stopcut)  install_from_rel; prep 1.26.0 || return 1; upd br 1.27.0; wg_up || return 1
              note "the input is stopped by hand, then a rollback cut while the rollback starts it"; docker stop amnezia-awg2 >/dev/null; sleep 5
              cutrun "${CUT:-s1}" rel 1.26.0; wg_after_rollback "stopcut: rolled back"
              upd br 1.27.0; wg_back "stopcut: forward again" ;;
    cutun)    install_from_rel; prep 1.26.0 || return 1; upd br 1.27.0; wg_up || return 1; wgstate
              cutun "${CUT:-n2}" ;;
    wgfind)   # остановленный или выключенный вход WireGuard (WGSTATE) — удаление (OP=un) или режим хоста (OP=hm)
              install_from_rel; prep 1.26.0 || return 1; upd br 1.27.0; wg_up || return 1; wgstate
              if [ "${OP:-un}" = un ]; then wg_uninst 'yes\n1\n1\n' "keep, WireGuard ${WGSTATE:-on}"
                reboot_emu; wwin "reboot after uninstall"; wgorphan "reboot after uninstall"
              else hostmode; fi ;;
    badlate)  # новая панель успевает создать вход WireGuard (и перевести вход AmneziaWG), потом падает до status.json
              install_from_rel; prep 1.26.0 || return 1
              if [ "${BADFROM:-26}" = 27 ]; then
                upd br 1.27.0; wg_up || return 1; wgstate
                upd late 1.27.0; wgorphan "badlate: previous 1.27.0 back"
                if [ "${WGSTATE:-on}" = off ]; then wgst "badlate: previous 1.27.0 back, WireGuard still off"; wwin "badlate: WireGuard off (must get nowhere)"; wg_on
                else wg_back "badlate: previous 1.27.0 back"; fi
              else
                ( for _ in $(seq 1 400); do { docker container inspect awg-router-wg >/dev/null 2>&1 || [ -f "$WGUNIT" ]; } && { echo "$(date +%s) wg input made by the late panel"; break; }; sleep 1; done ) >"$LOGS/late-wg.txt" 2>&1 &
                upd late 1.26.0
                res "badlate: $(cat "$LOGS/late-wg.txt" 2>/dev/null || echo 'the late panel never made the WireGuard input')"
                wg_after_rollback "badlate: 1.26.0 back"; wgorphan "badlate: 1.26.0 back"
                reboot_emu; wgorphan "badlate: after the reboot"
              fi ;;
    wglayers) install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up || return 1; state "fresh"; layers ;;
    appstop)  # исправление части 2б: панель остановлена, «перезагрузка» — контейнер не панелью стоит (политика «no»); удаление
              # запускает его, как запустил бы Docker со своей политикой
              install_from_rel; prep 1.26.0 || return 1; upd br 1.27.0; wg_up || return 1
              if [ "${HAND:-0}" = 1 ]; then   # остановлен руками при работающей панели — удаление его не запускает
                note "the app container is stopped by hand, the panel runs"; docker stop amnezia-awg2 >/dev/null; sleep 20
              else
                note "the panel is stopped, then a reboot"; docker stop awg-router >/dev/null; sleep 2; reboot_emu
              fi
              res "appstop: before the ${OP:-un} the input is $(docker container inspect -f '{{.State.Status}} policy={{.HostConfig.RestartPolicy.Name}}' amnezia-awg2)"
              if [ "${OP:-un}" = hm ]; then hostmode
              else wg_uninst 'yes\n1\n1\n' "keep, appstop"
                grep -E 'starts on its own|started' "$LOGS/uninstall-keep, appstop.log" | head -3; fi
              res "appstop: after the ${OP:-un} the input is $(docker container inspect -f '{{.State.Status}} policy={{.HostConfig.RestartPolicy.Name}}' amnezia-awg2)"
              reboot_emu ;;
    rbcmp)    install_from_rel; prep 1.26.0 || return 1; nowg; upd br 1.27.0; wg_up_or_not; rbcmp ;;
    wg)       # этап 2.2, часть 2а: 1.26.0 → ветка (вход WireGuard) → порт, «интерфейс пропал», выключатель → откат → вперёд →
              # остановленный вход → откат → вперёд → выключенный → откат → вперёд → удаление «оставить сервер»
              install_from_rel; prep 1.26.0 || return 1
              upd br 1.27.0; wg_up || return 1
              wg_port
              wg_iface
              wg_off; reboot_emu; wgst "wg off, after the reboot"; wwin "wg off, after the reboot"; wg_on
              upd rel 1.26.0; wg_after_rollback "rollback"
              upd br 1.27.0; wg_back "forward again"
              note "the WireGuard input is stopped by hand, then a rollback"; docker stop awg-router-wg >/dev/null; sleep 3
              upd rel 1.26.0; wg_after_rollback "rollback with the WireGuard input stopped"
              upd br 1.27.0; wg_back "forward again after the stopped one"
              wg_off
              upd rel 1.26.0; wg_after_rollback "rollback with WireGuard off"
              upd br 1.27.0; wgst "forward again after WireGuard off"; wwin "forward again after WireGuard off"; wg_on
              wg_uninst 'yes\n1\n1\n' keep
              reboot_emu; wwin "reboot after uninstall (the WireGuard client must get nowhere)"; wgst "reboot after uninstall" ;;
    wgun2)    install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up || return 1
              wg_uninst 'yes\n2\n1\n' remove ;;
    hins)     # часть 3в: новая установка ветки в режиме хоста (UFW=1 — ufw включён до установки): служба WireGuard — после
              # правил, клиент WireGuard через правила хоста; «перезагрузка»; сети Docker; удаление «оставить»; «перезагрузка»
              ufw_on
              install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up || return 1; state "fresh host install"
              reboot_emu; wg_back "after the reboot"
              docknet
              wg_uninst 'yes\n1\n1\n' "keep (host)"
              reboot_emu; wwin "reboot after uninstall (the WireGuard client must get nowhere)"; hwg "reboot after uninstall" ;;
    hupg)     # часть 3в: обновление 1.26.0 → ветка в режиме хоста (сервер WireGuard создаётся, служба — после правил), откат и
              # снова вперёд (тот же сервер), выключенный через откат, удаление; Docker 20.10–27.5 — сети Docker (docknet)
              ufw_on
              install_from_rel; prep 1.26.0 || return 1
              upd br 1.27.0; wg_up || return 1; docknet
              upd rel 1.26.0; wg_after_rollback "rollback from host mode"
              upd br 1.27.0; wg_back "forward again"
              wg_off; reboot_emu; wgst "wg off, after the reboot"; wwin "wg off, after the reboot (must get nowhere)"; hwg "wg off, after the reboot"
              upd rel 1.26.0; wg_after_rollback "rollback with WireGuard off"
              upd br 1.27.0; wgst "forward again, still off"; wwin "forward again, still off (must get nowhere)"; wg_on
              wg_uninst 'yes\n1\n1\n' "keep (host)"
              reboot_emu; wwin "reboot after uninstall (must get nowhere)"; hwg "reboot after uninstall" ;;
    hmwg)     # часть 3в: переход в режим хоста из контейнера (MODE own|app) с входом WireGuard (WGSTATE on|stopped|off): тот же
              # сервер WireGuard службой на хосте — клиент со старым конфигом подключается к ней; откат и снова вперёд
              ufw_on
              install_from_rel; prep 1.26.0 || return 1; upd br 1.27.0; wg_up || return 1; wgstate
              local k0 p0; k0=$(hmwg_keys); p0=$(wgport)
              hostmode
              res "hmwg: WireGuard key kept=$([ -n "$k0" ] && [ "$(hmwg_keys)" = "$k0" ] && echo yes || echo NO) port kept=$([ "$(wgport)" = "$p0" ] && echo yes || echo NO) ($p0 → $(wgport))"
              if [ "${WGSTATE:-on}" = off ]; then
                wgst "hmwg: off in host mode"; wwin "hmwg: off in host mode (must get nowhere)"; hwg "hmwg: off in host mode"; wg_on
              else wg_back "hmwg: the old WireGuard config on the host service"; fi
              upd rel 1.26.0; wg_after_rollback "hmwg: rollback from host mode"
              upd br 1.27.0; wg_back "hmwg: forward again" ;;
    tocont)   # часть 3в: обратно — режим хоста со службой WireGuard → режим контейнера (рядом — контейнер AmneziaWG «как у
              # приложения»): служба WireGuard на хосте не должна остаться без присмотра панели
              install_from "$LOGS/br.tgz"; prep 1.27.0 || return 1; wg_up || return 1; wgstate
              app_container; state "an app-like container next to the host server"
              note "reconfigure to container mode"; base; wgbase
              AWGR_MODE=container AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$LOGS/tocont.log" 2>&1
              res "tocont rc=$?"; tail -n 15 "$LOGS/tocont.log"; hide_secrets "$DIR"
              sleep 60; hwg "tocont"; state "container mode after host mode"; wgst "tocont"
              wwin "tocont (the WireGuard client)"; win "tocont (the AmneziaWG client of the host server)"
              if [ "${WGSTATE:-on}" = off ]; then wwin "tocont: WireGuard off (must get nowhere)"; wg_on; fi
              wg_back "tocont: the old WireGuard config"
              reboot_emu; hwg "tocont, after the reboot"; wwin "tocont, after the reboot"; wg_back "tocont, after the reboot" ;;
    mvupd)    # часть 5б: контейнер «как у приложения» с AmneziaDNS: обновление без терминала — не переносит; с терминалом «нет» —
              # AWG_APP=keep, больше не спрашивает; AWGR_APP=move — перенос (тот же ключ и порт, клиент со старым конфигом, DNS
              # приложения); перезагрузка; «Вернуть всё напрямую»; откат на 1.26.0 и снова вперёд; удаление
              export APPDNS=1
              install_from_rel; prep 1.26.0 || return 1; appkey >"$LOGS/appkey0"; dnsq "1.26.0"; mvview "1.26.0"
              upd br 1.27.0; dnsq "1.27.0 (no terminal)"; mvview "1.27.0 (no terminal: nothing moved)"
              updtty brx 1.27.0 '2\n'; mvview "tty, answered no"
              updtty br 1.27.0 ''; mvview "tty again after the no"
              export AWGR_APP=move; upd brx 1.27.0; unset AWGR_APP
              grep -E 'Moving the AmneziaWG|runs in the panel|kept stopped|stays as it is|did not come up' "$(lastlog brx)" | head -5
              mvview "moved"; dnsq "moved"
              upd br 1.27.0; dnsq "moved, then an update (our container made again)"; mvview "moved, then an update"
              reboot_emu; dnsq "moved, reboot"; mvview "moved, reboot"
              res "restore: $(api PUT settings '{"on_stop": "restore"}' | cut -c1-120)"
              base; docker stop awg-router >/dev/null; sleep 20
              dnsq "restore, the panel stopped"; win "restore, the panel stopped (Direct for all by design: S1 answers)"
              docker start awg-router >/dev/null; wait_panel 1.27.0 120 >/dev/null; api PUT settings '{"on_stop": "keep"}' >/dev/null
              sleep 30; win "restore: the panel back"; dnsq "restore: the panel back"
              upd rel 1.26.0; res "rollback: the line about AmneziaDNS: $(grep -c 'docker network connect' "$(lastlog rel)")"
              grep 'docker network connect' "$(lastlog rel)" | head -2
              dnsq "rollback after the move (1.26.0 makes the container again without the network)"; mvview "rollback after the move"
              docker network connect "$APPDNS_NET" amnezia-awg2; sleep 3; dnsq "rollback + the command from the line"
              reboot_emu; dnsq "rollback, reboot"
              upd br 1.27.0; dnsq "forward again"; mvview "forward again"
              uninst; dnsq "after uninstall (keep)"; mvview "after uninstall"
              reboot_emu; dnsq "uninstall, reboot" ;;
    mvcut)    # часть 5б: обрыв переноса на шаге CUT (ma1…ma5, o:app.movehost check|own; CUTHOW kill|mod): без перезагрузки
              # 150 с, «перезагрузка», та же команда (AWGR_APP=move); CUTFROM 27 — перенос обновлением 1.27.0 → 1.27.0, 26 — с 1.26.0
              export APPDNS=1
              install_from_rel; prep 1.26.0 || return 1; appkey >"$LOGS/appkey0"
              if [ "${CUTFROM:-27}" = 27 ]; then upd br 1.27.0; dnsq "before the cut"; export AWGR_APP=move; cutrun "${CUT:-ma2}" brx 1.27.0
              else export AWGR_APP=move; cutrun "${CUT:-ma2}" br 1.27.0; fi
              unset AWGR_APP
              mvview "cut ${CUT:-ma2}: end"; dnsq "cut ${CUT:-ma2}: end"
              reboot_emu; mvview "cut ${CUT:-ma2}: one more reboot"; dnsq "cut ${CUT:-ma2}: one more reboot" ;;
    mvbad)    # часть 5б: свой контейнер не поднялся (образ сервера без awg0) — всё обратно, прежний за воротами до стража панели
              export APPDNS=1
              install_from_rel; prep 1.26.0 || return 1; appkey >"$LOGS/appkey0"; upd br 1.27.0
              ( for _ in $(seq 1 4000); do printf '%s %s %s\n' "$(date +%s.%N | cut -c1-14)" \
                  "$(docker ps -a --format '{{.Names}}={{.State}}' | grep -E '^amnezia-awg2' | sort | tr '\n' ' ')" \
                  "$(nft list table inet awgr_gate >/dev/null 2>&1 && echo gate=on || echo gate=off) panel=$(docker inspect -f '{{.State.Status}}' awg-router 2>/dev/null)"; sleep 0.1; done ) >"$LOGS/mvbad-watch.txt" 2>&1 &
              export AWGR_APP=move; upd sbad 1.27.0; unset AWGR_APP
              grep -E 'Moving the AmneziaWG|did not come up|stays as it is|runs again' "$(lastlog sbad)" | head -4
              awk '{ k = $0; sub(/^[^ ]+ /, "", k); if (k != prev) print "mvbad-watch " $0; prev = k }' "$LOGS/mvbad-watch.txt" | head -40
              mvview "bad: back"; dnsq "bad: back"
              upd br 1.27.0; mvview "bad: then a good update"; dnsq "bad: then a good update" ;;
    tocont2)  # часть 5б: режим хоста → режим контейнера (владелец 2026-12-09 «В: всегда останавливать»): сервер AmneziaWG на хосте
              # останавливается раньше, чем уходят правила панели (hcwatch.py раз в 0,02 с), туннели выходов и правила — с хоста,
              # после перезагрузки служба не встаёт; VAR app (рядом контейнер приложения; подсеть WireGuard на его подсети — строка)
              # | own (новый свой) | hl (модуль app.leave --host не прошёл — останавливает оболочка)
              ufw_on
              if [ "${VAR:-app}" = hl ]; then install_from "$LOGS/hl.tgz"; else install_from "$LOGS/br.tgz"; fi
              prep 1.27.0 || return 1; wg_up || return 1
              [ "${VAR:-app}" != own ] && { app_container; state "an app-like container next to the host server"; }
              hostleft "host mode"; res "subnets: host AmneziaWG $(sed -n 's/^Address *= *//p' "$HOSTCONF" | head -1), WireGuard $(wgnet)"
              hc_start 3000; sleep 1; base; wgbase
              note "reconfigure to container mode"
              if [ "${VAR:-app}" = own ]; then
                AWGR_MODE=container AWGR_INSTALL=container AWGR_AWG_PORT=4741 AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$LOGS/tocont.log" 2>&1
              else
                AWGR_MODE=container AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$LOGS/tocont.log" 2>&1
              fi
              res "tocont rc=$?"; hide_secrets "$DIR"
              grep -E 'AmneziaWG server on the host|overlaps|rules may be left|stand 5b|WireGuard service|Stopping' "$LOGS/tocont.log" | head -12 | sed 's/^/tocont.log: /'
              res "tocont: subnet clash line: $(grep -c 'overlaps the AmneziaWG subnet' "$LOGS/tocont.log")"
              sleep 30; hc_report "tocont"; hostleft "tocont"; win "tocont (the host server's client must get nowhere)"
              state "container mode after host mode"; wgst "tocont"
              reboot_emu; hostleft "tocont, after the reboot"; win "tocont, after the reboot (must get nowhere)"; hc_report "tocont, after the reboot" ;;
    offupd)   # часть 5б: выключенный в панели AmneziaWG (MODE own|app; PEND=1 — и правка порта, ждущая включения): обновление его не
              # запускает и не пересоздаёт, маршрутизатор без него; включение после — с портом конфига; откат ниже 1.27.0
              # включает (и после перезагрузки VPN работает); удаление включает
              install_from_rel; prep 1.26.0 || return 1; upd br 1.27.0
              awg_off "offupd"; [ "${PEND:-0}" = 1 ] && awg_pend 4799
              offview "off"; base; sleep 20; win "off (the AmneziaWG client must get nowhere)"
              upd brx 1.27.0; offview "off, after an update"
              res "offupd: router inputs: $(docker network inspect -f '{{range $k, $v := .Containers}}{{$v.Name}},{{end}}' awgr-link 2>/dev/null)"
              win "off, after an update (must get nowhere)"
              awg_on "offupd"; offview "switched on after the update"
              [ "${PEND:-0}" = 1 ] && client_port 4799
              local t; t=$(wait_s2 90) && res "offupd: switched on — the client reaches S2 (${t}s)" || res "offupd: switched on — S2 NOT reached"
              sleep 10; win "offupd: switched on"
              awg_off "before the rollback"; [ "${PEND:-0}" = 1 ] && awg_pend 4798
              upd rel 1.26.0; offview "rollback with AmneziaWG off"
              t=$(wait_s2 60) && res "rollback: the client reaches S2 (${t}s)" || res "rollback: S2 NOT reached"
              reboot_emu; offview "rollback, reboot"
              upd br 1.27.0; offview "forward again"
              awg_off "before uninstall"; [ "${PEND:-0}" = 1 ] && awg_pend 4797
              uninst; offview "after uninstall"
              reboot_emu; offview "uninstall, reboot" ;;
    offhm)    # часть 5б: выключенный (PEND=1 — с правкой порта) → режим хоста: служба поставлена выключенной, правка прочь;
              # включение в панели — прежний порт, ufw
              ufw_on
              install_from_rel; prep 1.26.0 || return 1; upd br 1.27.0
              awg_off "offhm"; [ "${PEND:-0}" = 1 ] && awg_pend 4799; offview "off before host mode"
              base; note "reconfigure to host mode"
              AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh timeout 1800 bash "$DIR/install.sh" --reconfigure </dev/null >"$LOGS/offhm.log" 2>&1
              res "offhm reconf rc=$?"; hide_secrets "$DIR"; tail -n 12 "$LOGS/offhm.log"
              sleep 20; offview "host mode, off"; hostleft "host mode, off"; win "host mode, off (must get nowhere)"; state "host mode, off"
              awg_on "offhm"; offview "host mode, switched on"
              local t; t=$(wait_s2 90) && res "offhm: switched on — the old config reaches S2 (${t}s)" || res "offhm: switched on — S2 NOT reached"
              res "offhm: ufw: [$(ufw status 2>/dev/null | grep -E '^47[0-9][0-9]/udp' | tr -s ' ' | tr '\n' ';')]"
              sleep 10; win "offhm: switched on"; reboot_emu; offview "host mode, reboot" ;;
    handupd)  # часть 5б: контейнер AmneziaWG остановлен командой Docker при 1.27.0 — обновление его не запускает, строка с командой
              install_from_rel; prep 1.26.0 || return 1; upd br 1.27.0
              docker stop amnezia-awg2 >/dev/null; sleep 15; offview "stopped by a docker command"; base
              upd brx 1.27.0; offview "hand, after an update"
              res "handupd: the line: $(grep -c 'docker start amnezia-awg2' "$(lastlog brx)")"
              win "hand, after an update (must get nowhere)"
              docker start amnezia-awg2 >/dev/null
              local t; t=$(wait_s2 120) && res "handupd: docker start — the client reaches S2 (${t}s)" || res "handupd: docker start — S2 NOT reached"
              sleep 10; win "handupd: started by hand"; state "handupd: started by hand" ;;
    r24)      # часть 5б: строки Р24 на настоящей установке (MODE own|host; UFW=1): вопрос в терминале, порт WireGuard в конце, ufw
              ufw_on
              mkdir -p "$DIR" && tar -xzf "$LOGS/br.tgz" --strip-components=1 -C "$DIR"
              printf '%s\n' "$([ "$MODE" = host ] && echo 2 || echo 1)" | env AWGR_ACCESS=ssh AWGR_ENGINE=go timeout 1800 \
                script -qec "bash $DIR/install.sh" /dev/null >"$LOGS/install.log" 2>&1
              res "r24 install rc=$?"; hide_secrets "$DIR"
              tr -d '\r' <"$LOGS/install.log" | grep -nE 'Where should|same place|In Docker containers|Directly on the host|WireGuard|Ports are random|Firewall|UDP port|port' | head -24 | sed 's/^/r24: /'
              local wp; wp=$(wgport)
              res "r24: WireGuard port in its config=${wp:-none}, in the summary=$(tr -d '\r' <"$LOGS/install.log" | grep -oE 'WireGuard \(new\).*UDP port [0-9]+' | grep -oE '[0-9]+$')"
              [ "${UFW:-0}" = 1 ] && res "r24: ufw has WireGuard's port: $(ufw status | grep -cE "^${wp:-none}/udp")"
              wait_panel 1.27.0 120 >/dev/null && state "r24" ;;
    dd*) dd_chain "$c" ;;      # этап 2.4, часть 2д2 — audit/m6/dd.sh
    ss*) ss_chain "$c" ;;      # этап 2.4, часть 5б — audit/m6/ss.sh
    hm*) hm_chain "$c" ;;      # часть 6в — audit/m6/hm.sh
    rm*) rm_chain "$c" ;;      # этап 2.4, часть 6б2 — audit/m6/rm.sh
    oi*) oi_chain "$c" ;;      # этап 2.5, часть 4 — audit/m6/oi.sh
    c4*) c4_chain "$c" ;;      # проверка Ч, часть 4а — audit/m6/ch4.sh
    ni*) ni_chain "$c" ;;      # этап 2.5, часть 4б — audit/m6/ni.sh
    c5*) c5_chain "$c" ;;      # проверка Ч, часть 4б — audit/m6/ch5.sh
    sx*|mx*) sx_chain "$c" ;;      # этап 3.1, часть 3г — audit/s31h/sx.sh
    s1*) s1_chain "$c" ;;      # проверка Ш, часть 1 — audit/m6/sh1.sh
    y8*) y8_chain "$c" ;;      # проверка Я, часть 8а — audit/m6/y8.sh
    y9*) y9_chain "$c" ;;      # проверка Я, часть 8б — audit/m6/y9.sh
    *) echo "no chain $c"; return 2 ;;
  esac
}
install_from_rel() {
  rel_tgz || { echo "no 1.26.0 archive"; exit 1; }
  install_from "$LOGS/rel.tgz"
}

# shellcheck source=/dev/null
. "$HERE/hm.sh"        # часть 6в: перенос сервера хоста в свой контейнер (move_host)
# shellcheck source=/dev/null
. "$HERE/dd.sh"        # этап 2.4, часть 2д2: пути без программы DNS панели
# shellcheck source=/dev/null
. "$HERE/ss.sh"        # этап 2.4, часть 5б: установщик с включённым входом SOCKS5
# shellcheck source=/dev/null
. "$HERE/rm.sh"        # этап 2.4, часть 6б2: удаление «убрать всё» (Н21, копии, ufw, модуль)
# shellcheck source=/dev/null
. "$HERE/oi.sh"        # этап 2.5, часть 4: один образ на всё
# shellcheck source=/dev/null
. "$HERE/ni.sh"        # этап 2.5, часть 4б: новая установка с выключенными протоколами
# shellcheck source=/dev/null
. "$HERE/ch4.sh"       # проверка Ч, часть 4а
# shellcheck source=/dev/null
. "$HERE/ch5.sh"       # проверка Ч, часть 4б
# shellcheck source=/dev/null
. "$HERE/sh1.sh"       # проверка Ш, часть 1
# shellcheck source=/dev/null
. "$SRC/audit/s31h/sx.sh"  # этап 3.1, часть 3г
# shellcheck source=/dev/null
. "$HERE/y8.sh"        # проверка Я, часть 8а
# shellcheck source=/dev/null
. "$HERE/y9.sh"        # проверка Я, часть 8б

case "${1:-}" in
  chain) chain "$2" ;;
  fn) shift; "$@" ;;   # этап 3.1, часть 6в: функция стенда (панель B внутри LXD — audit/s31n/tw.sh)
  renet) renet ;;
  state) state "${2:-now}" ;;
  win) win "${2:-now}" ;;
  logs)
    hw_report "end of the job"
    docker logs --tail 150 awg-router >"$LOGS/panel.log" 2>&1
    scrub_logs "$LOGS"
    echo "== router.log"; tail -n 60 "$DIR/data/router.log" 2>/dev/null
    echo "== panel"; grep -v '"GET \|"POST \|"PUT ' "$LOGS/panel.log" | tail -n 80
    echo "== probe states"; awk '$2 == "P" {print $3, $4} $2 == "L" && $3 !~ /^[0-9]+$/ {print "L", $3, $4}' "$LOGS/probe.log" | uniq -c | head -80
    if [ -s "$LOGS/sport" ]; then
      echo "== SOCKS5"; grep -E 'socks-window|FAIL|socks gone|untouched|never switched|panel image|SOCKS5 input runs' "$LOGS/results.txt" | grep -v 'socks-window: PASS' || true
      for u in loc nbr out4 out6; do echo "socks probe $u: $(awk '{print $2}' "$LOGS/sp-$u.log" 2>/dev/null | sort | uniq -c | tr '\n' ' ')"; done
      echo "== socks poll pace"; grep '^#' "$LOGS/spoll.log" 2>/dev/null | awk '{print $3, $4}' | sort | uniq -c | sort -rn | head -5
      echo "== socks poll (last 40 changes)"; grep -v '^#' "$LOGS/spoll.log" 2>/dev/null | tail -n 40
    fi
    [ -s "$LOGS/niwatch.log" ] && { echo "== niwatch (first 30 and last 20 changes)"; head -n 30 "$LOGS/niwatch.log"; echo …; tail -n 20 "$LOGS/niwatch.log"; }
    echo "== wg probe states"; awk '$2 == "P" {print $3, $4} $2 == "L" && $3 !~ /^[0-9]+$/ {print "L", $3, $4}' "$LOGS/probe-wg.log" 2>/dev/null | uniq -c | head -60 ;;
  *) echo "usage: st.sh chain <name> | state | win | logs"; exit 2 ;;
esac

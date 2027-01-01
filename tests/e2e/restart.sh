#!/usr/bin/env bash
# Перезапуск и «перезагрузка» сервера AWG с настоящей установкой панели (1.21.0): клиенты не идут мимо выходов,
# пока панель не поставила свои правила. Режим контейнера с 1.27.0: правила панели — в маршрутизаторе awg-router-net
# (его router.sh ставит их «до панели» сам), контейнер AmneziaWG — вход со стражем (только на адрес готовности
# маршрутизатора): перезапускаются и вход, и маршрутизатор.
#
#   1. ставит панель из этой копии кода (install.sh, образы собираются здесь), сервер AWG — E2E_MODE;
#   2. добавляет выход AWG без связи с резервом «Блокировать» и второй, по умолчанию, с резервом «Напрямую»
#      (полная проверка 1.25.0, П13): пока туннелей нет, клиенты в блоке, а не напрямую — «Напрямую» только у
#      выхода, который лежит дольше CONNECTING_SECS при работающей панели;
#   3. панель работает, сервер AWG перезапускается: правила есть сразу (контейнер ставит их сам), правила
#      панели — через секунды (события Docker), а не через проход;
#   4. «перезагрузка»: панель остановлена, правил нет, сервер AWG запускается — правила «до панели» ставит
#      сам сервер (свой контейнер: start.sh; хост: служба awg-quick); панель запускается — её правила;
#   5. на хосте панель не меняет общий rp_filter; удаление панели убирает файл правил.
#
# E2E_ONE=1 (режим контейнера) — вместо шагов 2–5 новая установка на сервере с **одним ядром**, как обычный VPS: протоколы
# включают, и настоящий клиент AmneziaWG доходит до сайта; потом выключают и включают ещё E2E_ROUNDS раз. На одном ядре
# start.sh входа опаздывал и клал закрытого стража поверх настоящего: телефон подключён, интернета нет ни у кого, панель зелёная
# (проверка Щ, Щ4.08). Сам по себе он опаздывает не на всякой машине (на трёх из восьми — ни разу за двадцать включений),
# поэтому первое включение и каждое второе — с опозданием нарочно (late): nft входа ждёт, пока правила поставит панель.
#
# E2E_SRC=file://<архив> — поставить готовый архив выпуска так, как его ставит человек впервые: командой из README, без папки
# рядом; образ — скачанный, из IMAGES внутри (release.yml, задание fresh; Я13б.28: до выпуска проверялось только обновление).
#
# Только на одноразовой машине (машина GitHub Actions): ставит панель и сервер AWG в систему.
#   sudo E2E_MODE=container|host bash tests/e2e/restart.sh
#   sudo E2E_ONE=1 E2E_ROUNDS=10 bash tests/e2e/restart.sh
set -uo pipefail

MODE="${E2E_MODE:-container}"
DIR=/opt/awg-router
LOGS="${E2E_LOGS:-/tmp/e2e-logs}"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mkdir -p "$LOGS"
# shellcheck source=tests/e2e/secrets.sh
. "$(dirname "${BASH_SOURCE[0]}")/secrets.sh"
trap 'scrub_logs "$LOGS"' EXIT
FAILS=0

step() { printf '\n\033[1m=== %s\033[0m\n' "$1"; }
ok() { printf '  \033[32mok\033[0m %s\n' "$1"; }
bad() { printf '  \033[31mFAIL\033[0m %s\n' "$1"; FAILS=$((FAILS + 1)); }
die() {
  printf '\n\033[31mFAIL: %s\033[0m\n' "$1"
  cp -f "$DIR"/data/*.log "$LOGS/" 2>/dev/null
  docker logs --tail 200 awg-router >"$LOGS/panel-container.log" 2>&1
  exit 1
}
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 2; }
[ -e "$DIR" ] && die "$DIR already exists: this test needs a clean machine"

if [ "$MODE" = host ] && command -v nft >/dev/null; then
  # без nft на хосте служба не может поставить правила «до панели»: установщик должен поставить его сам. Где от него зависит пакет Docker
  # (машина GitHub с Ubuntu 26.04), его не снять — вместе с ним ушёл бы Docker; людям без nft такая система и не встретится
  if apt-get -s remove nftables 2>/dev/null | grep -E '^Remv (docker|moby|containerd)' >/dev/null; then echo "  nft stays: Docker's package here needs it"
  else DEBIAN_FRONTEND=noninteractive apt-get remove -y -qq nftables >/dev/null 2>&1 || true; fi
fi
rp_all_before=$(sysctl -n net.ipv4.conf.all.rp_filter)
rp_def_before=$(sysctl -n net.ipv4.conf.default.rp_filter)

if [ "${E2E_ONE:-0}" = 1 ]; then          # до установки: на одном ядре у людей и она
  [ "$MODE" = container ] || die "E2E_ONE=1 is for the container mode"
  for c in /sys/devices/system/cpu/cpu[1-9]*/online; do echo 0 >"$c"; done 2>/dev/null
  [ "$(cat /sys/devices/system/cpu/online)" = 0 ] || die "the spare cores are not off: $(cat /sys/devices/system/cpu/online)"
  ok "one core is left"
fi

# ---------------------------------------------------------------- установка из этой копии
ARCHIVE="${E2E_SRC:-}"
step "Install from ${ARCHIVE:-this code} (AmneziaWG: $MODE)"
# порт панели 443 (с 1.27.0 можно, если он свободен). Одна машина GitHub из шести сама слушала 443 (2026-12-26, чем — не узнали): там
# установщик и должен отказать — ставим на другой порт и говорим, кто его занял
PP=443
if ss -Hltn | awk '{print $4}' | grep -E '[:.]443$' >/dev/null; then
  PP=4443; echo "  port 443 is taken on this machine, the panel goes to $PP:"; ss -Hltnp | awk '$4 ~ /[:.]443$/'
fi
export AWGR_INSTALL="$MODE" AWGR_ACCESS=ssh AWGR_PORT="$PP" AWGR_ENGINE=go
if [ -n "$ARCHIVE" ]; then
  # как `curl … install.sh | bash`: установщик приходит на вход, папки панели рядом нет — код он берёт сам
  (cd / && cat "$SRC/install.sh" | AWGR_SRC_URL="$ARCHIVE" bash; exit "${PIPESTATUS[1]}") >"$LOGS/install.log" 2>&1
else
  mkdir -p "$DIR"
  tar -C "$SRC" --exclude=.git -cf - . | tar -C "$DIR" -xf -
  bash "$DIR/install.sh" </dev/null >"$LOGS/install.log" 2>&1
fi
rc=$?
hide_secrets "$DIR"
tail -n 15 "$LOGS/install.log"
[ "$rc" = 0 ] || die "install.sh exit $rc"
ok "installed"
if [ -n "$ARCHIVE" ] && tar -tzf "${ARCHIVE#file://}" awg-router/IMAGES >/dev/null 2>&1; then
  ref=$(tar -xzOf "${ARCHIVE#file://}" awg-router/IMAGES | sed -n 's/^PANEL_IMAGE=//p')
  docker image inspect -f '{{join .RepoDigests " "}}' "$(docker inspect -f '{{.Image}}' awg-router)" 2>/dev/null | grep -F "${ref#*@}" >/dev/null \
    && ! grep "Building the panel" "$LOGS/install.log" >/dev/null && ok "the ready image was downloaded, nothing was built: $ref" \
    || bad "the running panel is not the image from IMAGES (${ref:-none})"
fi
grep -qx "PANEL_PORT=$PP" "$DIR/.env" && ss -Hltn | awk '{print $4}' | grep -x "127.0.0.1:$PP" >/dev/null \
  && ok "the panel is on port $PP" || bad "the panel is not on port $PP"
if [ "$MODE" = host ]; then
  command -v nft >/dev/null && ok "the installer put nft on the host" || bad "no nft on the host after install"
  systemctl is-enabled --quiet nftables 2>/dev/null && bad "nftables.service is enabled (it would flush rules at boot)" \
    || ok "nftables.service stays off"
  docker ps >/dev/null && ok "Docker works" || bad "Docker broke"
fi

envget() { grep -E "^$1=" "$DIR/.env" | tail -1 | cut -d= -f2-; }
api() { # $1 метод, $2 путь, $3 тело JSON → ответ JSON
  python3 - "$1" "$2" "${3:-}" <<PY
import http.cookiejar, json, sys, urllib.request
base = "http://127.0.0.1:$(envget PANEL_PORT)$(envget PANEL_BASE_PATH)/api/"
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                 urllib.request.ProxyHandler({}))
def call(m, p, body=None):
    r = urllib.request.Request(base + p, method=m, headers={"Content-Type": "application/json"},
                               data=json.dumps(body).encode() if body is not None else None)
    return json.loads(op.open(r, timeout=90).read() or b"{}")
call("POST", "login", {"password": "$(envget PANEL_PASSWORD)"})
m, p, b = sys.argv[1:4]
print(json.dumps(call(m, p, json.loads(b) if b else None)))
PY
}
jq_py() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
wait_panel() {
  for _ in $(seq 1 60); do
    s=$(api GET state 2>/dev/null) && [ "$(jq_py 'bool(d["target"] and d["target"]["exists"])' <<<"$s")" = True ] && return 0
    sleep 2
  done
  return 1
}

# правила панели: режим контейнера (1.27.0) — сеть маршрутизатора, хост — сеть хоста
pid_of() { docker inspect -f '{{.State.Pid}}' "$1" 2>/dev/null; }
srv_pid() { pid_of amnezia-awg2; }
rules() {
  if [ "$MODE" = container ]; then
    local pid; pid=$(pid_of awg-router-net)
    [ -n "$pid" ] && [ "$pid" != 0 ] && nsenter -t "$pid" -n nft list table ip awgr 2>/dev/null
  else
    nft list table ip awgr 2>/dev/null
  fi
}
# страж входа: трафик клиентов — только на адрес готовности маршрутизатора
guard_up() {
  local pid; pid=$(srv_pid)
  [ -n "$pid" ] && [ "$pid" != 0 ] && nsenter -t "$pid" -n nft list table ip awgr_guard 2>/dev/null | grep "rt ip nexthop" >/dev/null
}
has_rules() { rules >/dev/null; }
full_rules() { rules | grep "chain o_u1 " >/dev/null; }          # правила панели: туннель выхода 1 есть
hold_rules() { local r; r=$(rules) && ! grep -q "chain o_u1 " <<<"$r" && grep -q "chain o_block" <<<"$r"; }
# политика «По умолчанию» в правилах сети сервера; direct_now — клиенты идут напрямую (резерв выхода 2)
# grep и awk дочитывают до конца: с pipefail ранний выход (grep -q, exit в awk) убивал пишущего SIGPIPE, и ложное
# «нет» засчитывало «ничего не идёт напрямую», когда шло
p_global() { rules | awk '/chain p_global \{/ {f = 1} f {print} f && /^[[:space:]]*\}[[:space:]]*$/ {f = 0}'; }
direct_now() { p_global | grep "goto o_direct" >/dev/null; }
no_direct_for() { # $1 с: ни разу не «напрямую» (правил нет совсем — тоже не годится)
  local end=$(( $(date +%s) + $1 ))
  while [ "$(date +%s)" -lt "$end" ]; do
    { has_rules && ! direct_now; } || { p_global >"$LOGS/p_global-direct.txt" 2>&1; return 1; }
    sleep 0.2
  done
}
wait_for() { # $1 — сколько секунд ждать, дальше команда; печатает, через сколько секунд вышло
  local limit=$1; shift
  local t0; t0=$(date +%s.%N)
  while :; do
    if "$@"; then python3 -c "print(round($(date +%s.%N) - $t0, 1))"; return 0; fi
    python3 -c "import sys; sys.exit(0 if $(date +%s.%N) - $t0 < $limit else 1)" || return 1
    sleep 0.2
  done
}
panel() { (cd "$DIR" && docker compose "$@") >/dev/null 2>&1; }
awg_up() {
  if [ "$MODE" = container ]; then docker exec amnezia-awg2 ip link show awg0 >/dev/null 2>&1; else ip link show awg0 >/dev/null 2>&1; fi
}

# ---------------------------------------------------------------- одно ядро (E2E_ONE=1; Щ4.08)
CLI=e2e-cli; SITE=198.51.100.80; GATE=198.51.100.1; ANSWER=e2e-one-core          # адрес сайта — не из частных сетей: к ним панель пускает мимо правил
CLIW=$(mktemp -d)                                             # ключ клиента — не в папку журналов: её видят все
client_net() { # клиент и сайт — в своих сетевых пространствах
  local n h a b c
  mkdir -p "$CLIW/www" && echo "$ANSWER" >"$CLIW/www/index.html"
  docker cp awg-router:/usr/bin/awg "$CLIW/awg" >/dev/null && docker cp awg-router:/usr/bin/amneziawg-go "$CLIW/awg-go" >/dev/null || return 1
  for n in "$CLI c 10.251.0 2" "e2e-site s 198.51.100 80"; do
    read -r n h a b <<<"$n"
    ip netns add "$n" && ip link add "e2e${h}0" type veth peer name "e2e${h}1" && ip link set "e2e${h}1" netns "$n" || return 1
    ip addr add "$a.1/24" dev "e2e${h}0"; ip link set "e2e${h}0" up
    ip netns exec "$n" sh -c "ip link set lo up; ip addr add $a.$b/24 dev e2e${h}1; ip link set e2e${h}1 up; ip route add default via $a.1"
    for c in DOCKER-USER FORWARD; do iptables -I "$c" -i "e2e${h}0" -j ACCEPT; iptables -I "$c" -o "e2e${h}0" -j ACCEPT; done 2>/dev/null
  done
  (cd "$CLIW/www" && exec ip netns exec e2e-site setsid python3 -m http.server 80 --bind "$SITE" >/dev/null 2>&1) &
}
client_on() { # $1 — ключ клиента панели
  local port
  api GET "users/$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1")/config" | jq_py 'd["conf"]' >"$CLIW/orig.conf"
  port=$(sed -n 's/^Endpoint *= *.*:\([0-9]*\)$/\1/p' "$CLIW/orig.conf")
  (umask 077; sed -E "/^(DNS|Address|MTU|Table) *=/d; s#^AllowedIPs *=.*#AllowedIPs = $SITE/32, $GATE/32#; s#^Endpoint *=.*#Endpoint = 10.251.0.1:$port#" "$CLIW/orig.conf" >"$CLIW/c.conf")
  ip netns exec "$CLI" "$CLIW/awg-go" e2ec >"$LOGS/client.log" 2>&1; sleep 1
  ip netns exec "$CLI" "$CLIW/awg" setconf e2ec "$CLIW/c.conf" || return 1
  ip netns exec "$CLI" ip addr add "$(sed -n 's/^Address *= *\([^, ]*\).*/\1/p' "$CLIW/orig.conf")" dev e2ec
  ip netns exec "$CLI" ip link set e2ec up; ip netns exec "$CLI" ip route add "$SITE/32" dev e2ec; ip netns exec "$CLI" ip route add "$GATE/32" dev e2ec
}
# Панель на 443 открывают и через VPN: TCP 443 клиента с правилами по сайтам идёт в посредник, а он подключается к адресу этого же сервера.
# Панель здесь слушает 127.0.0.1, поэтому на адресе сервера — свой ответчик HTTPS: дорога та же. Сайт из правила «Блокировать» по тому же
# адресу не открывается — значит, запрос и правда шёл через посредник
tls_get() { # $1 — имя в запросе, пусто — по адресу
  if [ -n "$1" ]; then ip netns exec "$CLI" curl -sk --max-time 5 --resolve "$1:443:$GATE" "https://$1/" 2>/dev/null
  else ip netns exec "$CLI" curl -sk --max-time 5 "https://$GATE/" 2>/dev/null; fi | grep "Cipher" >/dev/null      # не -q: с pipefail ранний уход grep — отказ curl, раз из десяти
}
panel_443() {
  local id
  [ "$PP" = 443 ] || { echo "  port 443 is taken on this machine: not checked"; return; }
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=panel.test -keyout "$CLIW/k.pem" -out "$CLIW/crt.pem" >/dev/null 2>&1
  setsid openssl s_server -accept "$GATE:443" -key "$CLIW/k.pem" -cert "$CLIW/crt.pem" -www >/dev/null 2>&1 &
  id=$(api POST lists '{"kind": "domains", "name": "e2e", "source": "blocked.test"}' | jq_py 'd["id"]') || { bad "could not add a domain list"; return; }
  api PUT routing "{\"default\": \"direct\", \"balance\": {\"on\": false, \"skip\": []}, \"rules\": [{\"lists\": [\"$id\"], \"outbound\": \"block\"}]}" >/dev/null \
    || { bad "could not add a domain rule"; return; }
  wait_for 40 blocked_443 >/dev/null && ok "a domain rule works on port 443 of this server's address" || bad "the domain rule does not work on port 443"
  tls_get "" && ok "https to this server's address on port 443 through the VPN" || bad "port 443 of this server does not open through the VPN by address"
  tls_get panel.test && ok "and by name" || bad "port 443 of this server does not open through the VPN by name"
}
blocked_443() { tls_get panel.test && ! tls_get blocked.test; }
through() { # клиент дошёл до сайта; нет — сессия заново: сам он ещё ~15 с держался бы за ту, которой сервер после запуска не знает
  [ "$(ip netns exec "$CLI" curl -s --max-time 3 "http://$SITE/" 2>/dev/null)" = "$ANSWER" ] && return 0
  ip netns exec "$CLI" "$CLIW/awg" setconf e2ec "$CLIW/c.conf"
  return 1
}
guard_kind() { # $1 — контейнер входа: чей страж в нём стоит
  local pid t; pid=$(pid_of "$1"); { [ -n "$pid" ] && [ "$pid" != 0 ]; } || { echo "not running"; return; }
  t=$(nsenter -t "$pid" -n nft list table ip awgr_guard 2>/dev/null) || { echo none; return; }
  case "$t" in *"rt ip nexthop"*) echo real ;; *) echo closed ;; esac
}
both_real() { [ "$(guard_kind amnezia-awg2) $(guard_kind awg-router-wg)" = "real real" ]; }
LATE="$DIR/awg-server/data/e2e-late"                          # папка сервера — и в его контейнере
late_nft() { # nft в контейнере AmneziaWG: есть файл e2e-late — свои правила start.sh ставит после панели (она ставит из своего контейнера)
  docker cp amnezia-awg2:/usr/sbin/nft "$CLIW/nft" >/dev/null || return 1
  cat >"$CLIW/nft-late" <<'SH'
#!/bin/sh
L=/opt/amnezia/awg/e2e-late
if [ "$1 $2" = "-f -" ] && [ -f $L ]; then
  t=$(mktemp); cat >"$t"
  for _ in $(seq 1 100); do
    /usr/sbin/nft.real list table ip awgr_guard 2>/dev/null | grep "rt ip nexthop" >/dev/null && { echo late >$L; break; }
    sleep 0.1
  done
  exec /usr/sbin/nft.real -f "$t"
fi
exec /usr/sbin/nft.real "$@"
SH
  chmod 755 "$CLIW/nft-late"
  docker cp "$CLIW/nft" amnezia-awg2:/usr/sbin/nft.real >/dev/null && docker cp "$CLIW/nft-late" amnezia-awg2:/usr/sbin/nft >/dev/null
}
one_check() { # $1 — после чего
  local t
  # опоздания не вышло (контейнер пересоздан, панель ждёт сервер) — проверка ничего не проверила
  if [ -f "$LATE" ]; then
    wait_for 20 grep -q late "$LATE" >/dev/null || bad "$1: the server's start was not late, nothing was checked"
  fi
  if t=$(wait_for 60 through) && wait_for 30 both_real >/dev/null; then ok "$1: a real client gets to the site (${t}s)"; return 0; fi
  bad "$1: AmneziaWG and WireGuard are on, and clients have no connection; the guards: $(guard_kind amnezia-awg2), $(guard_kind awg-router-wg)"
  ip netns exec "$CLI" "$CLIW/awg" show e2ec latest-handshakes | awk '{print "  last handshake: " $2}'
  return 1
}
if [ "${E2E_ONE:-0}" = 1 ]; then
  step "One core: a new install, AmneziaWG and WireGuard switched on"
  wait_panel || die "the panel does not see the AmneziaWG server"
  client_net || die "could not make the test client"
  late_nft && : >"$LATE" || die "could not make the server's start late"
  api PUT server '{"awg_on": true, "wg": {"on": true}}' >/dev/null || die "could not switch AmneziaWG and WireGuard on"
  wait_for 60 awg_up >/dev/null || die "AmneziaWG did not come up after switching it on"
  pk=$(api POST users '{"name":"e2e-client"}' | jq_py 'd["public_key"]') || die "could not add a client"
  client_on "$pk" || die "could not start the test client"
  one_check "a new install, the server's rules come after the panel's" || die "a new install on one core has no connection"
  step "One core: both protocols off and on, ${E2E_ROUNDS:-10} times"
  for i in $(seq 1 "${E2E_ROUNDS:-10}"); do
    api PUT server '{"awg_on": false, "wg": {"on": false}}' >/dev/null || die "could not switch the protocols off"
    sleep 1
    through && bad "round $i: the protocols are off, and the client still gets through"
    rm -f "$LATE"; how=""; [ $((i % 2)) = 1 ] || { : >"$LATE"; how=", late"; }
    api PUT server '{"awg_on": true, "wg": {"on": true}}' >/dev/null || die "could not switch the protocols on"
    api PUT server '{"awg_on": true}' >/dev/null
    one_check "round $i$how" || die "no connection after the protocols were switched on again"
  done
  step "Port 443 of this server through the VPN, a client with domain rules"
  panel_443
  [ "$FAILS" = 0 ] || die "$FAILS checks"
  printf '\n\033[32mPASS\033[0m a new install and switching on, one core\n'
  exit 0
fi

# ---------------------------------------------------------------- новая установка: протоколы выключены (этап 2.5, часть 3б)
# Новая установка — AmneziaWG, WireGuard и SOCKS5 выключены, портов нет (владелец 2026-12-13): выключенный сервер AmneziaWG —
# его файлы (контейнер сделан, не запущен, без автозапуска; служба на хосте не включена), WireGuard и SOCKS5 ещё не сделаны.
# Включает их человек на «Сервере» — здесь тот же запрос API
step "A new install: every protocol is off, no port open"
wait_panel || die "the panel does not see the AmneziaWG server"
srv=$(api GET server) || die "no answer from /api/server"
[ "$(jq_py 'd.get("awg_on")' <<<"$srv")" = False ] && ok "AmneziaWG is off" || bad "AmneziaWG is not off after a new install"
[ "$(jq_py '(d.get("wg") or {}).get("on")' <<<"$srv")" = False ] && ok "WireGuard is off" \
  || bad "WireGuard is not off after a new install"
[ "$(jq_py '(d.get("socks") or {}).get("on")' <<<"$srv")" = False ] && ok "SOCKS5 is off" \
  || bad "SOCKS5 is not off after a new install"
awg_port=$(jq_py 'd.get("port") or ""' <<<"$srv")
sleep 8          # проходы панели после её запуска: выключенное так и стоит
udp_listen() { ss -Hlun 2>/dev/null | awk '{print $4}' | grep -E "[:.]$1\$" >/dev/null; }
if [ -n "$awg_port" ] && ! udp_listen "$awg_port"; then ok "nothing listens on the AmneziaWG port $awg_port"
else bad "the AmneziaWG port ${awg_port:-?} listens after a new install"; fi
if [ "$MODE" = container ]; then
  [ "$(docker container inspect -f '{{.State.Running}} {{.HostConfig.RestartPolicy.Name}}' amnezia-awg2 2>/dev/null)" = "false no" ] \
    && ok "the AmneziaWG container is made, not running, no restart policy" \
    || bad "the AmneziaWG container runs or would start at boot"
  docker container inspect awg-router-wg >/dev/null 2>&1 && bad "the WireGuard container is there" || ok "no WireGuard container"
else
  systemctl is-enabled --quiet awg-quick@awg0 2>/dev/null && bad "the AmneziaWG service is enabled" \
    || ok "the AmneziaWG service is not enabled"
  ip link show awg0 >/dev/null 2>&1 && bad "awg0 is up" || ok "no awg0"
  [ -f /etc/systemd/system/awg-router-wg.service ] && bad "the WireGuard service is there" || ok "no WireGuard service"
fi
docker container inspect awg-router-socks >/dev/null 2>&1 && bad "the SOCKS5 container is there" || ok "no SOCKS5 container"
# WireGuard и SOCKS5 выключенными — уже со своими файлами (этап 2.5, часть 3в): порт и подсеть видны до включения, порт молчит
tcp_listen() { ss -Hltn 2>/dev/null | awk '{print $4}' | grep -E "[:.]$1\$" >/dev/null; }
wg_port=""; socks_port=""
for _ in $(seq 1 30); do
  srv=$(api GET server) || break
  wg_port=$(jq_py '(d.get("wg") or {}).get("port") or ""' <<<"$srv")
  socks_port=$(jq_py '(d.get("socks") or {}).get("port") or ""' <<<"$srv")
  [ -n "$wg_port" ] && [ -n "$socks_port" ] && break
  sleep 2
done
if [ -n "$wg_port" ] && [ -n "$(jq_py '(d.get("wg") or {}).get("address") or ""' <<<"$srv")" ]; then
  ok "WireGuard, off, has its port $wg_port and subnet $(jq_py 'd["wg"]["address"]' <<<"$srv") already"
else bad "WireGuard, off, has no port or subnet after a new install"; fi
[ -n "$wg_port" ] && udp_listen "$wg_port" && bad "the WireGuard port $wg_port listens while it is off" \
  || ok "nothing listens on the WireGuard port"
if [ -n "$socks_port" ] && [ -n "$(jq_py '(d.get("socks") or {}).get("address") or ""' <<<"$srv")" ]; then
  ok "SOCKS5, off, has its port $socks_port and subnet $(jq_py 'd["socks"]["address"]' <<<"$srv") already"
else bad "SOCKS5, off, has no port or subnet after a new install"; fi
[ -n "$socks_port" ] && { tcp_listen "$socks_port" || udp_listen "$socks_port"; } \
  && bad "the SOCKS5 port $socks_port listens while it is off" || ok "nothing listens on the SOCKS5 port"
[ -n "$wg_port" ] && [ "$wg_port" != "$socks_port" ] && [ "$wg_port" != "$awg_port" ] && [ "$socks_port" != "$awg_port" ] \
  && ok "three different ports" || bad "the ports of the servers are not all different ($awg_port, $wg_port, $socks_port)"
# клиент — к выключенному протоколу (этап 3.2, часть 4): без «Включить …» конфиг выдаётся, а протокол как был; с ней включение и клиент —
# одним запросом, и ответ приходит, когда сервер уже работает
urlq() { python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1"; }
early=$(api POST users '{"name":"e2e-early","proto":"wg"}' | jq_py 'd["public_key"]') || die "could not add a client to WireGuard, which is off"
[ "$(api GET "users/$(urlq "$early")/config" | jq_py '":'"$wg_port"'\n" in d["conf"] + "\n"')" = True ] \
  && ok "a client added to WireGuard, which is off, has his config already" || bad "no config for a client of WireGuard, which is off"
[ "$(api GET server | jq_py '(d.get("wg") or {}).get("on")')" = False ] && ok "and WireGuard is still off" || bad "adding a client switched WireGuard on"
first=$(api POST users '{"name":"e2e-first","turn_on":["awg"]}' | jq_py 'd["public_key"]') || die "could not add a client together with switching AmneziaWG on"
awg_up && ok "«Turn AmneziaWG on» with the first client: the answer comes when the server runs" || bad "AmneziaWG does not run after «Turn AmneziaWG on» with a client"
api PUT server '{"wg": {"on": true}}' >/dev/null || die "could not switch WireGuard on"
t=$(wait_for 90 awg_up) && ok "switched on in the panel: AmneziaWG is up (${t}s)" || die "AmneziaWG did not come up after switching it on"
if [ "$MODE" = container ]; then
  [ "$(docker container inspect -f '{{.HostConfig.RestartPolicy.Name}}' amnezia-awg2 2>/dev/null)" = always ] \
    && ok "and starts at boot again (always)" || bad "the AmneziaWG container has no restart policy always after switching on"
else
  systemctl is-enabled --quiet awg-quick@awg0 2>/dev/null && ok "and its service is enabled" \
    || bad "the AmneziaWG service is not enabled after switching on"
  udp_listen "$awg_port" && ok "its port $awg_port listens" || bad "nothing listens on $awg_port after switching on"
fi
wg_now=$(api GET server | jq_py '(d.get("wg") or {}).get("port") or ""')
[ -n "$wg_port" ] && [ "$wg_now" = "$wg_port" ] && ok "WireGuard switched on on the port it had while off ($wg_port)" \
  || bad "WireGuard's port changed when it was switched on ($wg_port → $wg_now)"
early_in() { # клиент, добавленный до включения, — у работающего сервера WireGuard
  if [ "$MODE" = container ]; then docker exec awg-router-wg sh -c 'wg show awgw0 peers 2>/dev/null || awg show awgw0 peers'
  else /usr/local/lib/awg-router/bin/wg show awgw0 peers 2>/dev/null || awg show awgw0 peers; fi 2>/dev/null | grep -xF "$early" >/dev/null
}
t=$(wait_for 60 early_in) && ok "the client added while WireGuard was off is on its server now (${t}s)" || bad "WireGuard does not know the client added while it was off"
# клиент WireGuard — к уже работающему серверу (Я8а.14: на Ubuntu 26.04 система не давала программе wg прочесть её файл)
late=$(api POST users '{"name":"e2e-late","proto":"wg"}' | jq_py 'd["public_key"]') || late=""
[ -n "$late" ] && ok "a client is added to the running WireGuard server" || bad "could not add a client to the running WireGuard server"

step "A real client after a new install"
client_net || die "could not make the test client"
real=$(api POST users '{"name":"e2e-real"}' | jq_py 'd["public_key"]') || die "could not add a client"
client_on "$real" || die "could not start the test client"
by_vpn() { through && ip netns exec "$CLI" "$CLIW/awg" show e2ec latest-handshakes | awk '$2 > 0 {n = 1} END {exit !n}'; }      # сайт открыт — и по VPN, а не мимо
t=$(wait_for 60 by_vpn) && ok "a real client gets to the site through the VPN (${t}s)" || bad "a new install, AmneziaWG is on, and a real client has no connection"
ip netns exec "$CLI" ip link del e2ec 2>/dev/null
for k in "$early" "$first" $late "$real"; do api DELETE "users/$(urlq "$k")" >/dev/null || bad "could not delete a client"; done

step "Panel and an exit without a connection (fallback: block)"
wait_panel || die "the panel does not see the AmneziaWG server"
k1=$(docker exec awg-router awg genkey); k2=$(docker exec awg-router awg genkey | docker exec -i awg-router awg pubkey)
conf=$(printf '[Interface]\nPrivateKey = %s\nAddress = 10.99.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.10:51820\n' "$k1" "$k2")
body=$(python3 -c 'import json,sys; print(json.dumps({"name": "e2e-exit", "config": sys.argv[1], "fallback": "block", "make_default": True}))' "$conf")
api POST upstreams "$body" >/dev/null || die "could not add the exit"
api POST users '{"name":"e2e-client"}' >/dev/null || die "could not add a client"
t=$(wait_for 90 full_rules) && ok "the panel's rules with the exit tunnel are up (${t}s)" || die "no panel rules with the exit"
step "A second exit without a connection, by default, fallback: direct"
conf2=$(printf '[Interface]\nPrivateKey = %s\nAddress = 10.99.0.3/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.11:51820\n' "$k1" "$k2")
body=$(python3 -c 'import json,sys; print(json.dumps({"name": "e2e-direct", "config": sys.argv[1], "fallback": "direct"}))' "$conf2")
id2=$(api POST upstreams "$body" | jq_py 'd["id"]') || die "could not add the second exit"
# «По умолчанию» — второй выход (make_default ставит выход, только пока «По умолчанию» — «Напрямую» или «Блокировать»)
api PUT routing "{\"default\": \"up:$id2\", \"rules\": []}" >/dev/null || die "could not make the second exit the default"
# лежит дольше CONNECTING_SECS — его клиенты на резерве «Напрямую», так задумано (при работающей панели)
t=$(wait_for 120 direct_now) && ok "the second exit is down: its clients are on the fallback Direct (${t}s)" \
  || bad "the fallback Direct of the second exit did not come"
if [ "$MODE" = container ]; then
  # файл «до панели» маршрутизатора — в его томе (router.sh ставит его до адреса готовности); рядом с конфигом своего
  # входа — файл стража (start.sh ставит его до сервера)
  hold="$LOGS/router-hold.nft"
  fetch_hold() { docker exec awg-router-net cat /opt/awgr/awgr-hold.nft >"$hold" 2>/dev/null && [ -s "$hold" ]; }
  t=$(wait_for 30 fetch_hold) && ok "rules «before the panel» are saved in the router's volume" || bad "no router hold file"
  guard_file="$DIR/awg-server/data/awgr-guard-awg0.nft"
  [ -f "$guard_file" ] && grep "rt ip nexthop" "$guard_file" >/dev/null && ok "the guard file is next to the server's config" \
    || bad "no guard file next to the server's config"
  guard_up && ok "the guard of the AmneziaWG container is up" || bad "no guard in the AmneziaWG container"
  docker container inspect -f '{{.HostConfig.RestartPolicy.Name}}' awg-router-net 2>/dev/null | grep -x always >/dev/null \
    && ok "the router starts by itself (restart policy always)" || bad "the router has no restart policy always"
else
  hold=/etc/amnezia/amneziawg/awgr-hold-awg0.nft
  t=$(wait_for 30 test -f "$hold") && ok "rules «before the panel» are saved next to the server's config" || bad "no $hold"
fi
if [ -f "$hold" ] && ! grep -q "chain o_u1 " "$hold" && grep -q "goto o_block" "$hold"; then
  ok "in them the exit without a tunnel is a block"
else
  bad "the saved rules don't block the exit without a tunnel"; cp -f "$hold" "$LOGS/" 2>/dev/null
fi
if [ -f "$hold" ] && ! awk '/chain p_global \{/ {f = 1} f {print} f && /^[[:space:]]*\}/ {f = 0}' "$hold" | grep "goto o_direct" >/dev/null; then
  ok "and the exit with the fallback Direct is a block too: before the panel nobody knows if it works"
else
  bad "the saved rules send the clients of the second exit direct"; cp -f "$hold" "$LOGS/" 2>/dev/null
fi

# ---------------------------------------------------------------- перезапуск при работающей панели
if [ "$MODE" = container ]; then
  step "The AWG container (the input) restarts while the panel runs"
  # правила — в маршрутизаторе, а его сеть та же: решение панели («выход лежит — резерв») не меняется. Новая сеть — у
  # входа, и в ней до сервера встаёт страж (трафику клиентов — только маршрутизатору)
  before=$(p_global)
  docker restart -t 3 amnezia-awg2 >/dev/null
  t=$(wait_for 10 guard_up) && ok "its guard is up right after the start (${t}s): start.sh put it in before the server" \
    || bad "no guard in the new network of the AmneziaWG container"
  full_rules && ok "the router's rules stay as they were" || bad "the router's rules are gone after the input restarted"
  sleep 8
  [ "$(p_global)" = "$before" ] && ok "8 s after the restart — the router's policy is the same (the panel decided, not the restart)" \
    || { bad "the router's policy changed after the input restarted"; p_global >"$LOGS/p_global-after.txt"; }
  step "The router restarts while the panel runs"
  docker restart -t 3 awg-router-net >/dev/null
  t=$(wait_for 10 has_rules) && ok "rules are there right after the start (${t}s): router.sh put them in itself" \
    || bad "no rules in the new router network"
  no_direct_for 8 && ok "8 s after the restart — nothing direct, though the exit's fallback is Direct" \
    || bad "clients of the exit with the fallback Direct went direct after the router restarted"
  t=$(wait_for 30 full_rules) && ok "the panel's own rules followed in ${t}s (Docker events, not the next pass)" \
    || bad "the panel did not put its rules in within 30 s"
else
  step "The awg-quick service restarts while the panel runs"
  systemctl restart awg-quick@awg0
  full_rules && ok "the panel's rules stay: the service doesn't replace a table that is there" || bad "the panel's rules are gone"
fi

# ---------------------------------------------------------------- хост: сервер WireGuard (1.27.0, этап 2.2, часть 3)
wg_up() { systemctl is-active --quiet awg-router-wg && ip link show awgw0 >/dev/null 2>&1; }
wg_rules() { rules | grep -F 'iifname != { "awg0", "awgw0" } return' >/dev/null; }
WGD="$DIR/awg-server/wg"
if [ "$MODE" = host ]; then
  step "The WireGuard server on the host"
  t=$(wait_for 90 wg_up) && ok "the panel made and started its service awg-router-wg (${t}s)" \
    || { bad "no WireGuard service on the host"; systemctl status awg-router-wg >"$LOGS/wg-status.txt" 2>&1; }
  wg_rules && ok "the panel's rules look at both client interfaces" || bad "the panel's rules don't look at awgw0"
  iptables -C FORWARD -i awgw0 -j ACCEPT 2>/dev/null && ok "its forwarding is allowed (Docker's FORWARD is DROP)" \
    || bad "no FORWARD rule for awgw0"
  [ -f "$WGD/awgr-hold-awgw0.nft" ] && ok "its rules «before the panel» are next to its config" || bad "no $WGD/awgr-hold-awgw0.nft"
fi

# ---------------------------------------------------------------- «перезагрузка»
step "Reboot: the server starts before the panel"
panel stop
if [ "$MODE" = container ]; then
  # новые сети обоих контейнеров — правил панели в них нет; после перезагрузки Docker поднимает их сам, в любом порядке
  docker restart -t 3 awg-router-net amnezia-awg2 >/dev/null
  t=$(wait_for 10 guard_up) && ok "the input put its guard in by itself (${t}s)" || bad "no guard in the input without the panel"
else
  # сервер WireGuard без правил панели не запускается вовсе (файла «до панели» нет — его клиенты ждут панель)
  nft delete table ip awgr 2>/dev/null
  mv "$WGD/awgr-hold-awgw0.nft" "$WGD/hold.away"
  systemctl restart awg-router-wg 2>/dev/null && bad "the WireGuard service started without any rules of the panel" \
    || ok "without the panel's rules the WireGuard service doesn't start"
  ip link show awgw0 >/dev/null 2>&1 && bad "awgw0 is up without the panel's rules" || ok "and awgw0 is not up"
  mv "$WGD/hold.away" "$WGD/awgr-hold-awgw0.nft"
  nft delete table ip awgr 2>/dev/null                       # после перезагрузки таблицы нет
  systemctl restart awg-router-wg                            # служба WireGuard — первой: правила «до панели» ставит она
  wg_up && wg_rules && ok "the WireGuard service put the «before the panel» rules (both interfaces) in before its server" \
    || bad "the WireGuard service is not up with the rules «before the panel»"
  systemctl restart awg-quick@awg0
fi
t=$(wait_for 15 hold_rules) && ok "without the panel the server put the «before the panel» rules in (${t}s)" \
  || { bad "no rules while the panel is down"; rules >"$LOGS/rules-down.txt"; }
sleep 10
hold_rules && ok "10 s later — still the same: exit traffic is blocked, nothing goes past the exit" || bad "the rules changed without the panel"
! direct_now && ok "and nothing direct for the exit with the fallback Direct" || bad "without the panel the clients of the second exit go direct"
panel start
no_direct_for 8 && ok "the panel starts: 8 s — still nothing direct" \
  || bad "the panel's first pass sent the clients of the exit with the fallback Direct direct"
t=$(wait_for 90 full_rules) && ok "the panel started and put its rules in (${t}s)" || bad "the panel did not put its rules in"

# ---------------------------------------------------------------- хост: rp_filter
if [ "$MODE" = host ]; then
  step "rp_filter on the host"
  [ "$(sysctl -n net.ipv4.conf.all.rp_filter)" = "$rp_all_before" ] && [ "$(sysctl -n net.ipv4.conf.default.rp_filter)" = "$rp_def_before" ] \
    && ok "all/default unchanged ($rp_all_before/$rp_def_before)" || bad "the panel changed all/default rp_filter"
  [ "$(sysctl -n net.ipv4.conf.awg0.rp_filter)" = 2 ] && ok "awg0 has its own rp_filter=2" || bad "awg0 rp_filter is not 2"
fi

# ---------------------------------------------------------------- удаление панели
step "Uninstall removes the rules file"
panel down
(cd "$DIR" && timeout 120 docker compose run --rm --no-deps -T awg-router python3 -m app.uninstall) >"$LOGS/uninstall.log" 2>&1
if [ "$MODE" = container ]; then
  # 1.27.0: маршрутизатор с его правилами и сеть связи — прочь, стража со входа — тоже; свой вход перезапущен и снова
  # сам делает NAT
  docker container inspect awg-router-net >/dev/null 2>&1 && bad "the router is still there" || ok "the router is removed"
  docker network inspect awgr-link >/dev/null 2>&1 && bad "the link network is still there" || ok "the link network is removed"
  [ ! -f "$DIR/awg-server/data/awgr-guard-awg0.nft" ] && [ ! -f "$DIR/awg-server/data/awgr-hold-awg0.nft" ] \
    && ok "no guard or rules file next to the server's config" || bad "a guard or rules file is still next to the config"
  for _ in $(seq 1 30); do docker exec amnezia-awg2 ip link show awg0 >/dev/null 2>&1 && break; sleep 1; done
  pid=$(srv_pid)
  nsenter -t "$pid" -n nft list table ip awgr_guard >/dev/null 2>&1 && bad "the guard is still in the AmneziaWG container" \
    || ok "no guard in the AmneziaWG container"
  docker exec amnezia-awg2 iptables -t nat -S 2>/dev/null | grep MASQUERADE >/dev/null \
    && ok "the AmneziaWG container does its own NAT again" || bad "no NAT of its own in the AmneziaWG container"
else
  [ ! -f "$hold" ] && ok "no rules file after uninstall: without the panel the server won't block anything" || bad "$hold is still there"
  [ ! -f /etc/systemd/system/awg-router-wg.service ] && ! ip link show awgw0 >/dev/null 2>&1 \
    && ok "the WireGuard service is removed" || bad "the WireGuard service is still there"
  [ -f "$WGD/awgw0.conf" ] && ok "its keys and clients stay in $WGD" || bad "the WireGuard server's config is gone"
fi

[ "$FAILS" = 0 ] || { cp -f "$DIR"/data/*.log "$LOGS/" 2>/dev/null; docker logs --tail 200 awg-router >"$LOGS/panel-container.log" 2>&1
                      printf '\n\033[31mFAIL: %s checks\033[0m\n' "$FAILS"; exit 1; }
printf '\n\033[32mPASS\033[0m restart and reboot (%s)\n' "$MODE"

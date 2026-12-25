#!/usr/bin/env bash
# Сквозная проверка обновления — так, как его получает пользователь (issue #8: юнит-тесты были
# зелёными, а опубликованный архив терял IMAGES, и обновление молча уходило в сборку).
#
#   1. ставит опубликованную версию E2E_FROM из архива релиза, как install.sh (сервер AWG — E2E_MODE);
#   2. проверяет панель через API и заводит клиента;
#   3. запускает `awg-router update` — оно ставит последний опубликованный релиз;
#   4. проверяет: образ панели скачан, а не собран; версия — последняя; клиент и сервер AWG на месте;
#   5. с E2E_BACK=1 — весь круг, который проходят люди: настоящий клиент AmneziaWG ходит к сайту — напрямую, через выход SOCKS5 и через
#      выход с обычным WireGuard, прокси SOCKS5 включён → откат на
#      E2E_FROM (от новой версии не осталось ничего) → снова вперёд (всё вернулось) → «удалить всё» (на машине ничего нашего). После
#      каждого шага клиент доходит до сайта, «Блокировать» в панели его останавливает, а через выход сайт видит адрес выхода и
#      только его (1.27.0: выходы SOCKS5 ведёт своя программа панели, до неё — hev; выходы с обычным WireGuard — WireGuard ядра, до
#      неё — движок AmneziaWG). Клиент из двух устройств (#88) — телефон на AmneziaWG и роутер на WireGuard — ходит весь этот круг без
#      остановки: его выход, правило и лимит — с ним на каждом шаге, мимо выхода — ни одного ответа. Только одноразовая машина.
#
# Запуск от root на одноразовой машине (машина GitHub Actions) или на тестовом сервере:
#   E2E_MODE=container|host  E2E_FROM=previous|latest|vX.Y.Z  E2E_CLEANUP=1  E2E_BACK=1  bash tests/e2e/upgrade.sh
# E2E_FROM=latest — установка последней версии и обновление «на неё же»: путь обновления без сборки,
# когда у прошлой версии ещё нет готовых образов. E2E_CLEANUP=1 — убрать всё за собой (cleanup.sh).
# Обновление до кода, который ещё не выпущен: E2E_TO_SRC — адрес архива кода (AWGR_SRC_URL, можно file://;
# с IMAGES внутри — образы скачиваются, без — собираются здесь), E2E_TO_VERSION — версия этого кода. «previous» тогда — последний
# опубликованный выпуск: с него на этот код и обновятся люди (решения Ч, Ч0.03: раньше брался предпоследний).
# Свой контейнер сервера AWG (E2E_MODE=container) с 1.22.0 обновляется вместе с панелью: проверяется, что
# его образ сменился (при E2E_FROM=latest — что остался тем же), а порт, интерфейс и клиенты сервера — те же.
# Журналы — в $E2E_LOGS (по умолчанию /tmp/e2e-logs).
set -uo pipefail

REPO="${E2E_REPO:-r-slashslash/AWG-Router}"
MODE="${E2E_MODE:-container}"
FROM="${E2E_FROM:-previous}"
DIR=/opt/awg-router
LOGS="${E2E_LOGS:-/tmp/e2e-logs}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p "$LOGS"
# shellcheck source=tests/e2e/secrets.sh
. "$HERE/secrets.sh"
trap 'scrub_logs "$LOGS"' EXIT

step() { printf '\n\033[1m=== %s\033[0m\n' "$1"; }
fail() {
  printf '\n\033[31mFAIL: %s\033[0m\n' "$1"
  cp -f "$DIR"/data/*.log "$LOGS/" 2>/dev/null
  docker logs --tail 200 awg-router >"$LOGS/panel-container.log" 2>&1
  exit 1
}
ok() { printf '  \033[32mok\033[0m %s\n' "$1"; }

[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 2; }
if [ "${E2E_CLEANUP:-0}" = 1 ]; then
  bash "$HERE/cleanup.sh" >"$LOGS/cleanup-before.log" 2>&1
  trap 'bash "$HERE/cleanup.sh" >"$LOGS/cleanup-after.log" 2>&1; scrub_logs "$LOGS"' EXIT
fi

# ---------------------------------------------------------------- какие версии
step "Releases"
# без ключа API GitHub отвечает 403, когда с адреса машины CI спросили слишком много (адреса общие)
auth=(); [ -n "${E2E_GH_TOKEN:-}" ] && auth=(-H "Authorization: Bearer $E2E_GH_TOKEN")
rels=$(curl -fsSL --retry 3 "${auth[@]}" "https://api.github.com/repos/$REPO/releases?per_page=20") || fail "GitHub API is not reachable"
mapfile -t TAGS < <(python3 -c 'import json,sys; [print(r["tag_name"]) for r in json.load(sys.stdin) if not r["draft"] and not r["prerelease"]]' <<<"$rels")
LATEST="${TAGS[0]:-}"
[ -n "$LATEST" ] || fail "no published release"
TO_SRC="${E2E_TO_SRC:-}"; PREV="${TAGS[1]:-}"
if [ -n "$TO_SRC" ]; then
  PUBLISHED="$LATEST"; LATEST="v${E2E_TO_VERSION:?E2E_TO_VERSION is needed with E2E_TO_SRC}"
  [ "$PUBLISHED" = "$LATEST" ] || PREV="$PUBLISHED"        # код уже выпущенной версии (main) — с предпоследнего
fi
case "$FROM" in
  latest) FROM="$LATEST"; [ -z "$TO_SRC" ] || FROM="$PREV" ;;       # самого невыпущенного кода в выпусках нет
  previous) FROM="$PREV" ;;
esac
[ -n "$FROM" ] || fail "no previous release"
ver_ge() { [ "$(printf '%s\n%s\n' "${2#v}" "${1#v}" | sort -V | head -1)" = "${2#v}" ]; }   # $1 >= $2
ok "from $FROM to $LATEST, AmneziaWG: $MODE"
new_layout() { ver_ge "$1" 1.27.0; }       # маршрутизатор, серверы WireGuard и SOCKS5, свои дороги выходов
BACK="${E2E_BACK:-0}"

# ---------------------------------------------------------------- установка прошлой версии
step "Install $FROM"
[ -e "$DIR" ] && fail "$DIR already exists: this test needs a clean machine (or E2E_CLEANUP=1)"
tmp=$(mktemp -d)
url="https://github.com/$REPO/releases/download/$FROM/awg-router.tar.gz"
curl -fsSL --retry 3 -o "$tmp/a.tgz" "$url" || fail "download $url"
sum=$(curl -fsSL --retry 3 "$url.sha256" | awk '{print $1}')
echo "$sum  $tmp/a.tgz" | sha256sum -c --status || fail "checksum of $url"
mkdir -p "$DIR" && tar -xzf "$tmp/a.tgz" --strip-components=1 -C "$DIR"
if [ -f "$DIR/IMAGES" ]; then ok "the archive has IMAGES"; else echo "  (the archive has no IMAGES: $FROM is built here)"; fi
AWGR_INSTALL="$MODE" AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh" </dev/null >"$LOGS/install.log" 2>&1
rc=$?
hide_secrets "$DIR"
tail -n 25 "$LOGS/install.log"
[ "$rc" = 0 ] || fail "install.sh exit $rc"
ok "installed"

# ---------------------------------------------------------------- API панели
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
    return json.loads(op.open(r, timeout=30).read() or b"{}")
call("POST", "login", {"password": "$(envget PANEL_PASSWORD)"})
m, p, b = sys.argv[1:4]
print(json.dumps(call(m, p, json.loads(b) if b else None)))
PY
}
state() { api GET state; }
jq_py() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

wait_server() { # сервер AWG найден и существует (у host — после его установки панелью)
  local s
  for _ in $(seq 1 60); do
    s=$(state 2>/dev/null) && [ "$(jq_py 'bool(d["target"] and d["target"]["exists"])' <<<"$s")" = True ] && return 0
    sleep 3
  done
  echo "$s" | head -c 2000 >"$LOGS/state.json"
  return 1
}

step "Panel $FROM"
wait_server || fail "the panel does not see the AmneziaWG server (see state.json)"
s=$(state)
cur=$(jq_py 'd["version"]["current"]' <<<"$s")
[ "v$cur" = "$FROM" ] || fail "the panel says $cur, expected $FROM"
ok "version $cur, server: $(jq_py 'd["target"]["kind"]' <<<"$s")"
# с 1.27.0 новая установка оставляет протоколы выключенными (этап 2.5, часть 3б): включить, как человек на «Сервере»
srv=$(api GET server 2>/dev/null || echo '{}')
if [ "$(jq_py 'd.get("awg_on")' <<<"$srv")" = False ]; then
  api PUT server '{"awg_on": true, "wg": {"on": true}}' >/dev/null || fail "could not switch AmneziaWG and WireGuard on"
  awg_up() {
    if [ "$MODE" = container ]; then docker exec amnezia-awg2 ip link show awg0 >/dev/null 2>&1; else ip link show awg0 >/dev/null 2>&1; fi
  }
  for _ in $(seq 1 45); do awg_up && break; sleep 2; done
  awg_up || fail "AmneziaWG did not come up after switching it on"
  ok "AmneziaWG and WireGuard switched on (a new install leaves them off)"
fi
pk=$(api POST users '{"name":"e2e-client"}' | jq_py 'd["public_key"]') || fail "could not add a client"
ok "client added: $pk"
srv_box() { # свой контейнер сервера AWG: образ, порт и число клиентов в awg0
  local c=amnezia-awg2
  docker inspect -f '{{range .Mounts}}{{println .Source}}{{end}}' "$c" 2>/dev/null | grep -x "$DIR/awg-server/data" >/dev/null || return 1
  printf '%s %s %s\n' "$(docker inspect -f '{{.Image}}' "$c")" \
    "$(docker inspect -f '{{range $p, $_ := .NetworkSettings.Ports}}{{$p}} {{end}}' "$c" | tr -d ' ')" \
    "$(docker exec "$c" awg show awg0 peers 2>/dev/null | wc -l)"
}
BOX=$(srv_box || true)
[ -n "$BOX" ] && ok "own AWG container: port $(cut -d' ' -f2 <<<"$BOX"), $(cut -d' ' -f3 <<<"$BOX") clients"

# ---------------------------------------------------------------- настоящий клиент и сайт (E2E_BACK=1)
# Клиент AmneziaWG (amneziawg-go и awg — из образа панели) и сайт — в своих сетевых пространствах: их не трогают ни панель, ни Docker.
# Адрес сайта — не из частных сетей: к частным панель пускает мимо правил
CLI=e2e-cli; SITE=198.51.100.80; ANSWER="e2e-site-answer"
WHO=198.51.100.81; PROXY=198.51.101.2; WGX=198.51.101.3; EXIT=""; WGEXIT=""; REVEXIT=""; REVPORT=51830   # WHO отвечает адресом того, кто пришёл; прокси SOCKS5 и сервер выхода WireGuard — в своей сети
CLIW=$(mktemp -d)       # ключ клиента — не в папку журналов: её видят все
client_up() {
  local w="$CLIW" port
  mkdir -p "$w/www" && echo "$ANSWER" >"$w/www/index.html"
  docker cp awg-router:/usr/bin/awg "$w/awg" && docker cp awg-router:/usr/bin/amneziawg-go "$w/awg-go" || return 1
  local n h a b
  for n in "$CLI c 10.251.0" "e2e-site s 198.51.100" "e2e-px p 198.51.101"; do
    read -r n h a <<<"$n"; b=2; [ "$h" = s ] && b=80
    ip netns add "$n" && ip link add "e2e${h}0" type veth peer name "e2e${h}1" && ip link set "e2e${h}1" netns "$n" || return 1
    ip addr add "$a.1/24" dev "e2e${h}0"; ip link set "e2e${h}0" up
    ip netns exec "$n" sh -c "ip link set lo up; ip addr add $a.$b/24 dev e2e${h}1; ip link set e2e${h}1 up; ip route add default via $a.1"
    for c in DOCKER-USER FORWARD; do
      iptables -I "$c" -i "e2e${h}0" -j ACCEPT 2>/dev/null; iptables -I "$c" -o "e2e${h}0" -j ACCEPT 2>/dev/null
    done
  done
  (cd "$w/www" && exec ip netns exec e2e-site setsid python3 -m http.server 80 --bind "$SITE" >/dev/null 2>&1) &
  ip netns exec e2e-site ip addr add "$WHO/24" dev e2es1
  setsid ip netns exec e2e-site python3 "$HERE/../e2e_servers.py" http site "$WHO" >/dev/null 2>&1 &
  setsid ip netns exec e2e-px python3 "$HERE/../e2e_servers.py" socks "$PROXY" 1080 e2e-user e2e-pass >/dev/null 2>&1 &
  # сервер выхода WireGuard: amneziawg-go без маскировки — для выхода обычный WireGuard; к сайту выпускает своим адресом
  for n in s c; do (umask 077; "$w/awg" genkey >"$w/x$n"; "$w/awg" pubkey <"$w/x$n" >"$w/x$n.pub"); done
  (umask 077; printf '[Interface]\nPrivateKey = %s\nListenPort = 51820\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.252.0.2/32\n' "$(cat "$w/xs")" "$(cat "$w/xc.pub")" >"$w/x.conf")
  ip netns exec e2e-px "$w/awg-go" e2ex >"$w/xgo.log" 2>&1; sleep 1
  ip netns exec e2e-px "$w/awg" setconf e2ex "$w/x.conf" || return 1
  ip netns exec e2e-px sh -c "ip addr add $WGX/24 dev e2ep1; ip addr add 10.252.0.1/24 dev e2ex; ip link set e2ex up; sysctl -qw net.ipv4.ip_forward=1
    iptables -t nat -A POSTROUTING -s 10.252.0.0/24 -o e2ep1 -j SNAT --to-source $WGX" || return 1
  # сервер обратного выхода (этап 3.1, часть 6а): тот же сервер выхода сам звонит на порт REVPORT хоста — у выхода панели ListenPort, без
  # Endpoint; к сайту выпускает тем же адресом
  for n in s c; do (umask 077; "$w/awg" genkey >"$w/r$n"; "$w/awg" pubkey <"$w/r$n" >"$w/r$n.pub"); done
  (umask 077; printf '[Interface]\nPrivateKey = %s\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.253.0.2/32\nEndpoint = 198.51.101.1:%s\nPersistentKeepalive = 5\n' \
    "$(cat "$w/rs")" "$(cat "$w/rc.pub")" "$REVPORT" >"$w/r.conf")
  ip netns exec e2e-px "$w/awg-go" e2erx >"$w/rgo.log" 2>&1; sleep 1
  ip netns exec e2e-px "$w/awg" setconf e2erx "$w/r.conf" || return 1
  ip netns exec e2e-px sh -c "ip addr add 10.253.0.1/24 dev e2erx; ip link set e2erx up
    iptables -t nat -A POSTROUTING -s 10.253.0.0/24 -o e2ep1 -j SNAT --to-source $WGX" || return 1
  # проверка прокси панелью ходит через него в интернет; к сайту прокси приходит своим адресом
  iptables -t nat -A POSTROUTING -s "$PROXY" ! -d 198.51.100.0/24 -j MASQUERADE
  api GET "users/$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$pk")/config" | jq_py 'd["conf"]' >"$w/orig.conf"
  port=$(sed -n 's/^Endpoint *= *.*:\([0-9]*\)$/\1/p' "$w/orig.conf")
  (umask 077; sed -E "/^(DNS|Address|MTU|Table|PersistentKeepalive) *=/d; s#^AllowedIPs *=.*#AllowedIPs = $SITE/31#; s#^Endpoint *=.*#Endpoint = 10.251.0.1:$port#" "$w/orig.conf" >"$w/c.conf")
  ip netns exec "$CLI" "$w/awg-go" e2ec >"$w/go.log" 2>&1; sleep 1
  ip netns exec "$CLI" "$w/awg" setconf e2ec "$w/c.conf" || return 1
  ip netns exec "$CLI" ip addr add "$(sed -n 's/^Address *= *\([^, ]*\).*/\1/p' "$w/orig.conf")" dev e2ec
  ip netns exec "$CLI" ip link set e2ec up; ip netns exec "$CLI" ip route add "$SITE/31" dev e2ec
}
who() { ip netns exec "$CLI" timeout 4 bash -c 'cat <"/dev/tcp/$0/80"' "$WHO" 2>/dev/null; }      # «site from <адрес, который видит сайт>»
site() { [ "$(ip netns exec "$CLI" curl -s --max-time 3 "http://$SITE/" 2>/dev/null)" = "$ANSWER" ]; }
vpn_check() { # $1 после чего: клиент доходит до сайта; «По умолчанию — Блокировать» в панели его останавливает; назад — снова доходит
  local i good=0
  [ "$BACK" = 1 ] || return 0
  for i in $(seq 1 60); do
    # сервер пересоздавался: новое рукопожатие сразу, а не когда клиент заметит сам (до 15 с)
    [ $((i % 10)) != 5 ] || ip netns exec "$CLI" "$CLIW/awg" set e2ec listen-port $((20000 + RANDOM % 20000))
    site && { good=1; break; }; sleep 2
  done
  [ "$good" = 1 ] || fail "$1: the client doesn't get through the VPN"
  ok "$1: a real AmneziaWG client gets through"
  api PUT routing '{"default": "block", "rules": []}' >/dev/null || fail "$1: could not set Block in the panel"
  for i in $(seq 1 15); do site || break; sleep 2; done
  for i in 1 2 3 4; do site && fail "$1: Block is set in the panel, and the client still gets to the site"; done
  api PUT routing '{"default": "direct", "rules": []}' >/dev/null || fail "$1: could not set Direct in the panel"
  for i in $(seq 1 15); do site && break; sleep 2; done
  site || fail "$1: the client doesn't get through after Block was taken off"
  ok "$1: the panel's Block stops it"
  exit_check "$1"
}
exit_check() { # $1 после чего: через выход SOCKS5 и через выход WireGuard сайт видит адрес выхода и ни разу — другой
  [ -n "$EXIT" ] || EXIT=$(api POST upstreams "{\"name\": \"e2e-exit\", \"config\": \"socks5://e2e-user:e2e-pass@$PROXY:1080\", \"fallback\": \"block\"}" | jq_py 'd["id"]')
  [ -n "$EXIT" ] || fail "$1: could not add a SOCKS5 exit"
  [ -n "$WGEXIT" ] || WGEXIT=$(api POST upstreams "$(python3 -c 'import json, sys; k, p, ep = sys.argv[1:]
print(json.dumps({"name": "e2e-wgexit", "fallback": "block", "config": f"[Interface]\nPrivateKey = {k}\nAddress = 10.252.0.2/32\n\n[Peer]\nPublicKey = {p}\nAllowedIPs = 0.0.0.0/0\nEndpoint = {ep}\nPersistentKeepalive = 25\n"}))' \
    "$(cat "$CLIW/xc")" "$(cat "$CLIW/xs.pub")" "$PROXY:51820")" | jq_py 'd["id"]')
  [ -n "$WGEXIT" ] || fail "$1: could not add a WireGuard exit"
  through "$1" SOCKS5 "$EXIT" "$PROXY"
  through "$1" WireGuard "$WGEXIT" "$WGX"
  wgexit_kind "$1"
  rev_check "$1"
  api PUT routing '{"default": "direct", "rules": []}' >/dev/null || fail "$1: could not set Direct in the panel"
}
rev_check() { # $1 после чего: обратный выход (этап 3.1, часть 6а) — с 1.27.0 через него; версия до неё его конфиг не разберёт: его клиенты ждут
  local i w
  if [ -z "$REVEXIT" ] && new_layout "v$cur"; then
    REVEXIT=$(api POST upstreams "$(python3 -c 'import json, sys; k, p, port = sys.argv[1:]
print(json.dumps({"name": "e2e-revexit", "fallback": "direct", "config": f"[Interface]\nPrivateKey = {k}\nAddress = 10.253.0.2/32\nListenPort = {port}\n\n[Peer]\nPublicKey = {p}\nAllowedIPs = 0.0.0.0/0\n"}))' \
      "$(cat "$CLIW/rc")" "$(cat "$CLIW/rs.pub")" "$REVPORT")" | jq_py 'd["id"]')
    [ -n "$REVEXIT" ] || fail "$1: could not add a reverse exit"
  fi
  [ -n "$REVEXIT" ] || return 0
  if new_layout "v$cur"; then
    # его сервер звонит сам: сначала — что выход на связи (иначе его резерв «Напрямую» и «мимо выхода» ниже — без объяснения)
    w=""
    for i in $(seq 1 30); do
      [ "$(api GET state | jq_py "next((u.get('health') or {}).get('healthy') for u in d['upstreams'] if u['id'] == '$REVEXIT')")" = True ] && { w=up; break; }; sleep 2
    done
    [ -n "$w" ] || { rev_diag; fail "$1: the server of the reverse exit doesn't connect"; }
    through "$1" "reverse WireGuard" "$REVEXIT" "$WGX" || { rev_diag; fail "$1: the client went past the reverse WireGuard exit"; }
    return 0
  fi
  # его резерв — «Напрямую», но прежний выпуск видит «Блокировать» (revexit.to_disk): ни одного ответа мимо выхода
  api PUT routing "{\"default\": \"up:$REVEXIT\", \"rules\": []}" >/dev/null || fail "$1: could not send everything to the reverse exit"
  sleep 4
  for i in $(seq 1 8); do
    w=$(who); [ -z "$w" ] || fail "$1: version $cur doesn't know the reverse exit, and its client went on: $w"; sleep 1
  done
  ok "$1: version $cur doesn't know the reverse exit — its clients wait, nothing goes past"
}
through() { # $1 после чего, $2 вид выхода, $3 его id, $4 адрес, который должен видеть сайт; мимо выхода — код 1 (что видел сайт — на экран)
  local i w good=0
  # сайт видит один адрес за разными выходами: сперва «Блокировать», чтобы ответ ниже был не от прежнего правила — панель
  # применяет его в следующем проходе, а не в ответе API
  api PUT routing '{"default": "block", "rules": []}' >/dev/null || fail "$1: could not set Block in the panel"
  for i in $(seq 1 10); do [ -z "$(who)" ] && break; sleep 1; done
  api PUT routing "{\"default\": \"up:$3\", \"rules\": []}" >/dev/null || fail "$1: could not send everything to the $2 exit"
  for i in $(seq 1 60); do [ "$(who)" = "site from $4" ] && { good=1; break; }; sleep 2; done
  [ "$good" = 1 ] || fail "$1: the client doesn't get through the $2 exit"
  for i in $(seq 1 10); do
    w=$(who); [ -z "$w" ] || [ "$w" = "site from $4" ] || { echo "  the site saw: $w"; [ "$3" = "$REVEXIT" ] && return 1; fail "$1: the client went past the $2 exit"; }
  done
  ok "$1: through the $2 exit the site sees the exit's address"
}
rev_diag() { # обратный выход не на связи: что видят панель, ядро и его сервер (журнал прогона)
  echo "--- reverse exit: the panel's health"
  api GET state | jq_py "json.dumps(next({k: v for k, v in (u.get('health') or {}).items() if k != 'endpoint'} for u in d['upstreams'] if u['id'] == '$REVEXIT'), default=str)" 2>&1
  echo "--- sockets on port $REVPORT (the host; the router)"
  ss -Huan "sport = :$REVPORT" 2>&1
  docker container inspect awg-router-net >/dev/null 2>&1 && nsenter -t "$(docker inspect -f '{{.State.Pid}}' awg-router-net)" -n ss -Huan "sport = :$REVPORT" 2>&1
  echo "--- INPUT"; iptables -S INPUT 2>&1 | grep -n -- 'rexit\|DROP\|REJECT' | head
  echo "--- the exit server: handshake, bytes"
  ip netns exec e2e-px "$CLIW/awg" show e2erx latest-handshakes 2>&1 | awk '{print $2}'
  ip netns exec e2e-px "$CLIW/awg" show e2erx transfer 2>&1 | awk '{print $2, $3}'
  tail -5 "$CLIW/rgo.log" 2>&1
  echo "--- tunnels listening"
  for c in wg awg; do command -v "$c" >/dev/null && "$c" show all listen-port 2>&1; done
  docker exec awg-router sh -c 'wg show all listen-port; awg show all listen-port' 2>&1 | head
}
wgexit_kind() { # $1 после чего: с 1.27.0 выход с обычным WireGuard — на WireGuard ядра (есть в ядре), до неё — на движке AmneziaWG
  local i dev kind want=wireguard net=()
  dev=$(api GET state | jq_py "next(u['iface'] for u in d['upstreams'] if u['id'] == '$WGEXIT')")
  # где туннели выходов: у маршрутизатора (1.27.0), в контейнере сервера (до неё) или на хосте
  for i in awg-router-net amnezia-awg2; do
    [ "$MODE" = container ] && docker container inspect "$i" >/dev/null 2>&1 && { net=(nsenter -t "$(docker inspect -f '{{.State.Pid}}' "$i")" -n); break; }
  done
  kind=$("${net[@]}" ip -d link show "$dev" 2>/dev/null | awk 'NR > 2 && $1 ~ /^(wireguard|amneziawg|tun)$/ {print $1; exit}')
  new_layout "v$cur" && ip link add e2ewgt type wireguard 2>/dev/null && ip link del e2ewgt || want="tun|amneziawg"
  [[ "$kind" =~ ^($want)$ ]] || fail "$1: the WireGuard exit's tunnel is «$kind», expected $want"
  ok "$1: the WireGuard exit's tunnel is $kind"
}
# клиент из двух устройств (#88, этап 3.2): телефон (AmneziaWG) и роутер (WireGuard), у клиента свой выход (WGEXIT), «По умолчанию» —
# «Напрямую»: ответ не с адреса выхода — мимо. $CLIW/duo.log — что видел сайт у каждого, пока идёт duo_watch
DUO=""; DUOPK=""; DUOPID=""
duo_ns() { echo "e2e-d$1"; }
duo_net() { # $1 номер устройства: своя сеть, хост в ней — 10.251.<номер>.1
  local ns c a chain; ns=$(duo_ns "$1"); c="e2ed$1"; a="10.251.$1"
  ip netns add "$ns" && ip link add "${c}h" type veth peer name "${c}n" && ip link set "${c}n" netns "$ns" || return 1
  ip addr add "$a.1/24" dev "${c}h"; ip link set "${c}h" up
  ip netns exec "$ns" sh -c "ip link set lo up; ip addr add $a.2/24 dev ${c}n; ip link set ${c}n up"
  for chain in DOCKER-USER FORWARD; do
    iptables -I "$chain" -i "${c}h" -j ACCEPT 2>/dev/null; iptables -I "$chain" -o "${c}h" -j ACCEPT 2>/dev/null
  done
  return 0
}
duo_dev() { # $1 номер устройства, $2 его ключ: своя сеть, конфиг от панели, amneziawg-go (у WireGuard — без маскировки)
  local w="$CLIW" ns c a port n=$1; ns=$(duo_ns "$n"); c="e2ed$n"; a="10.251.$n"
  [ -e "/var/run/netns/$ns" ] || duo_net "$n" || return 1
  api GET "users/$(quoted "$2")/config" | jq_py 'd["conf"]' >"$w/duo$n.orig" || return 1
  port=$(sed -n 's/^Endpoint *= *.*:\([0-9]*\)$/\1/p' "$w/duo$n.orig")
  (umask 077; sed -E "/^(DNS|Address|MTU|Table|PersistentKeepalive) *=/d; s#^AllowedIPs *=.*#AllowedIPs = $SITE/31#; s#^Endpoint *=.*#Endpoint = $a.1:$port#" "$w/duo$n.orig" >"$w/duo$n.conf")
  ip netns exec "$ns" "$w/awg-go" "${c}w" >"$w/duo$n.go.log" 2>&1; sleep 1
  ip netns exec "$ns" "$w/awg" setconf "${c}w" "$w/duo$n.conf" || return 1
  ip netns exec "$ns" ip addr add "$(sed -n 's/^Address *= *\([^, ]*\).*/\1/p' "$w/duo$n.orig")" dev "${c}w"
  ip netns exec "$ns" ip link set "${c}w" up; ip netns exec "$ns" ip route add "$SITE/31" dev "${c}w"
}
quoted() { python3 -c "import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=''))" "$1"; }
duo_who() { ip netns exec "$(duo_ns "$1")" timeout 4 bash -c 'cat <"/dev/tcp/$0/80"' "$WHO" 2>/dev/null; }
duo_new() { # прежний сеанс мёртв (сервер пересоздан): рукопожатие сразу
  ip netns exec "$(duo_ns "$1")" "$CLIW/awg" setconf "e2ed$1w" "$CLIW/duo$1.conf" 2>/dev/null
}
duo_watch() { # on — оба устройства ходят к сайту без остановки, off — ни одного ответа мимо выхода
  local n
  if [ "$1" = on ]; then
    : >"$CLIW/duo.log"; touch "$CLIW/duo.on"
    for n in 1 2; do
      (while [ -e "$CLIW/duo.on" ]; do
        w=$(duo_who "$n"); echo "$(date +%T) $n ${w:--}" >>"$CLIW/duo.log"; [ -n "$w" ] || duo_new "$n"; sleep 0.3
      done) &
    done
    DUOPID=$(jobs -p | tail -2 | tr '\n' ' '); return 0
  fi
  rm -f "$CLIW/duo.on"
  # shellcheck disable=SC2086
  wait $DUOPID 2>/dev/null
  if grep -vE "^[0-9:]+ [12] (-|site from $WGX)\$" "$CLIW/duo.log"; then fail "$2: a device of the client of two devices went past the client's exit (the lines above)"; fi
  ok "$2: $(grep -c "site from $WGX" "$CLIW/duo.log") answers to the two devices, every one through the client's exit"
}
duo_through() { # $1 после чего, $2… устройства: сайт видит адрес выхода клиента
  local t=$1 n i w; shift
  for n in "$@"; do
    w=""
    for i in $(seq 1 60); do w=$(duo_who "$n"); [ -n "$w" ] && break; [ $((i % 4)) != 0 ] || duo_new "$n"; sleep 1; done
    [ "$w" = "site from $WGX" ] || fail "$t: device $n of the client of two devices: the site sees «$w», expected the client's exit"
  done
}
duo_up() { # завести: выход, своё правило (список WHO — тоже в выход) и лимит — у клиента
  local r l
  r=$(api POST users '{"name": "e2e-duo", "devices": [{"name": "Phone", "proto": "awg"}, {"name": "Router", "proto": "wg"}]}') || fail "could not add a client of two devices"
  DUO=$(jq_py 'd["client"]' <<<"$r"); DUOPK=$(jq_py 'd["devices"][0]["public_key"]' <<<"$r")
  l=$(api POST lists "{\"kind\": \"manual\", \"source\": \"203.0.113.0/24\", \"name\": \"e2e-duo\"}" | jq_py 'd["id"]')
  api PUT "clients/$DUO" "{\"outbound\": \"up:$WGEXIT\", \"rules_mode\": \"custom\", \"rules\": [{\"lists\": [\"$l\"], \"outbound\": \"block\", \"enabled\": true}]}" >/dev/null \
    || fail "could not give the client of two devices an exit"
  api PUT "limits/$DUO" '{"quota_gb": 5}' >/dev/null || fail "could not give the client of two devices a limit"
  sleep 3
  duo_dev 1 "$DUOPK" && duo_dev 2 "$(jq_py 'd["devices"][1]["public_key"]' <<<"$r")" || fail "could not make the devices"
  duo_through "$LATEST" 1 2; duo_have "$LATEST"
}
duo_have() { # $1 после чего: что панель знает о клиенте — с 1.27.0 он один, до неё его телефон — отдельный клиент с тем же
  local got want
  got=$(api GET state | python3 -c '
import json, sys
d, pk = json.load(sys.stdin), sys.argv[1]
c = next((c for c in d["clients"] if c["public_key"] == pk), None) or {"policy": {}, "limits": {}}
g = next((g for g in (d.get("groups") or {}).values() if g["name"] == "e2e-duo"), None)
print(json.dumps([c["policy"].get("outbound"), len(c["policy"].get("rules") or []), round(((c.get("limits") or {}).get("quota") or 0) / 2**30, 3), c.get("enabled"), len(g["devices"]) if g else 0]))' "$DUOPK")
  want="[\"up:$WGEXIT\", 1, 5.0, true, $(new_layout "v$cur" && echo 2 || echo 0)]"
  [ "$got" = "$want" ] || fail "$1: the client of two devices is $got, expected $want (exit, own rules, limit, on, devices)"
  ok "$1: the client of two devices has its exit, rule and limit"
}
# свой порт входящего адреса (#58, этап 4): клиент звонит на 10.251.3.1:OWNPORT — адрес и порт из конфига, который дала панель
OWNPORT=2443
own_up() {
  local k
  duo_net 3 || fail "could not make a network for the own port"
  api PUT server '{"extra_hosts": ["10.251.3.1"], "confirm": true}' >/dev/null || fail "could not add an incoming address"
  k=$(api POST users '{"name":"e2e-own"}' | jq_py 'd["public_key"]') || fail "could not add a client for the own port"
  api PUT addr-in "{\"host\": \"10.251.3.1\", \"main\": false, \"clients\": [\"$k\"], \"ports\": {\"awg\": $OWNPORT}}" >/dev/null || fail "could not give the address its own port"
  duo_dev 3 "$k" || fail "could not make the client of the own port"
  grep -q "^Endpoint *= *10.251.3.1:$OWNPORT\$" "$CLIW/duo3.orig" || fail "the client's config doesn't have the own port: $(grep ^Endpoint "$CLIW/duo3.orig")"
}
own_check() { # $1 после чего, $2 — порта быть не должно
  local i w="" ns; ns=$(duo_ns 3)
  # сервер помнит, где клиент, и звонит ему сам — клиент переходит на порт сервера (так устроен WireGuard), и закрытого порта не видно:
  # клиент — с другого адреса, которого сервер не знает
  [ -z "${2:-}" ] || ip netns exec "$ns" sh -c "ip addr del 10.251.3.2/24 dev e2ed3n; ip addr add 10.251.3.7/24 dev e2ed3n"
  for i in $(seq 1 30); do
    [ $((i % 5)) != 1 ] || duo_new 3
    w=$(duo_who 3); [ -n "$w" ] && break; [ -n "${2:-}" ] && [ "$i" -ge 8 ] && break; sleep 1
  done
  if [ -n "${2:-}" ]; then
    [ -z "$w" ] || fail "$1: port $OWNPORT of a version that knows nothing of it still leads to the server: $w"
    ok "$1: the own port of the address is closed"; return 0
  fi
  [ -n "$w" ] || { nft list table inet awgr_in 2>&1 | head -20; fail "$1: a client that calls the address's own port doesn't get through"; }
  ok "$1: a client gets through at the address's own port"
}
# серверы, которых прежняя версия не знает: ключ и порт WireGuard, порт SOCKS5; слушает ли кто порт
wg_file() { sed -n 's/^PrivateKey *= *//p;s/^ListenPort *= *//p' "$DIR/awg-server/wg/awgw0.conf" 2>/dev/null | sha256sum | cut -c1-12; }
listens() { ss -Hltnu 2>/dev/null | awk '{print $5}' | grep -E "[:.]$1\$" >/dev/null; }
if [ "$BACK" = 1 ]; then
  step "A real client"
  client_up || fail "could not make the test client"
  vpn_check "$FROM"
fi

# ---------------------------------------------------------------- обновление
forward() { # $1 который раз: awg-router update до $LATEST и всё, что должно быть после него
  local box_before panel_img_before build_mtime box_after pimg img ref err c i
  box_before=$(srv_box || true)
  panel_img_before=$(docker inspect -f '{{.Image}}' awg-router 2>/dev/null || true)
  step "awg-router update ($1)"
  build_mtime=$(stat -c %Y "$DIR/data/build.log" 2>/dev/null || echo none)
  AWGR_SRC_URL="$TO_SRC" awg-router update </dev/null >"$LOGS/update.log" 2>&1
  rc=$?
  hide_secrets "$DIR"
  tail -n 25 "$LOGS/update.log"
  [ "$rc" = 0 ] || fail "awg-router update exit $rc"
  if [ -z "$TO_SRC" ] || [ -f "$DIR/IMAGES" ]; then
    grep -q "Downloading the panel" "$LOGS/update.log" || fail "the update did not download the ready image"
    grep -q "Building the panel" "$LOGS/update.log" && fail "the update built the panel instead of downloading it"
    grep -q "no ready image" "$LOGS/update.log" && fail "the release archive has no IMAGES"
    [ "$(stat -c %Y "$DIR/data/build.log" 2>/dev/null || echo none)" = "$build_mtime" ] || fail "data/build.log changed: something was built"
    ok "the ready image was downloaded, nothing was built"
  else
    ok "code without IMAGES: the images were built here"
  fi

  step "Panel $LATEST"
  wait_server || fail "after the update the panel does not see the AmneziaWG server"
  s=$(state)
  cur=$(jq_py 'd["version"]["current"]' <<<"$s")
  [ "v$cur" = "$LATEST" ] || fail "after the update the panel says $cur, expected $LATEST"
  ok "version $cur"
  [ "$(jq_py "any(c['public_key'] == '$pk' for c in d['clients'])" <<<"$s")" = True ] || fail "the client disappeared"
  ok "the client is still there"
  # код без IMAGES (образы собраны здесь): сверять не с чем — пустой ref совпал бы с любым образом
  if [ -f "$DIR/IMAGES" ]; then
    img=$(docker inspect -f '{{.Image}}' awg-router)
    ref=$(grep -E '^PANEL_IMAGE=' "$DIR/IMAGES" | cut -d= -f2-)
    [ -n "$ref" ] || fail "IMAGES has no PANEL_IMAGE"
    docker image inspect -f '{{join .RepoDigests " "}}' "$img" | grep -F "${ref#*@}" >/dev/null || fail "the running panel is not the image from IMAGES ($ref)"
    ok "the running panel is $ref"
  else
    ok "the panel image was built here (the code has no IMAGES)"
  fi
  if [ -n "$box_before" ] && grep -q "refresh_own_server()" "$DIR/install.sh"; then
    for _ in $(seq 1 20); do docker exec amnezia-awg2 ip link show awg0 >/dev/null 2>&1 && break; sleep 1; done
    box_after=$(srv_box) || fail "the own AWG container is gone after the update"
    [ "$(cut -d' ' -f2 <<<"$box_after")" = "$(cut -d' ' -f2 <<<"$box_before")" ] || fail "the own AWG container has another port"
    [ "$(cut -d' ' -f3 <<<"$box_after")" = "$(cut -d' ' -f3 <<<"$box_before")" ] || fail "the own AWG container lost clients"
    if [ "$FROM" = "$LATEST" ]; then
      # обновление «на ту же версию»: образ сервера тот же, и refresh_own_server его справедливо не трогает
      [ "$(cut -d' ' -f1 <<<"$box_after")" = "$(cut -d' ' -f1 <<<"$box_before")" ] || fail "the same version replaced the own AWG container"
      ok "own AWG container: the same version keeps its image, port and clients"
    else
      [ "$(cut -d' ' -f1 <<<"$box_after")" != "$(cut -d' ' -f1 <<<"$box_before")" ] || fail "the own AWG container kept its old image"
      grep -q "AmneziaWG runs on the new image" "$LOGS/update.log" || fail "the installer did not report the new AWG image"
      ok "own AWG container: new image ($(docker exec amnezia-awg2 cat /etc/alpine-release 2>/dev/null | sed 's/^/Alpine /')), same port and clients"
    fi
  fi
  # один образ на всё (1.27.0, этап 2.5): маршрутизатор и свой контейнер AmneziaWG — на образе панели; второго образа
  # обновление не скачивает и не собирает; прежние образы ушли
  if grep -q '^panel_image() {' "$DIR/install.sh"; then
    pimg=$(docker inspect -f '{{.Image}}' awg-router)
    for c in awg-router-net ${box_before:+amnezia-awg2}; do
      docker container inspect "$c" >/dev/null 2>&1 || continue
      [ "$(docker inspect -f '{{.Image}}' "$c")" = "$pimg" ] || fail "$c runs another image than the panel"
    done
    grep -q "The AmneziaWG image" "$LOGS/update.log" && fail "the update got a second image"
    if [ "$FROM" != "$LATEST" ]; then
      for i in "$panel_img_before" ${box_before:+"$(cut -d' ' -f1 <<<"$box_before")"}; do
        [ -n "$i" ] && [ "$i" != "$pimg" ] && docker image inspect "$i" >/dev/null 2>&1 && fail "the previous image $i is still here"
      done
    fi
    ok "one image: the panel, the router and the AmneziaWG container; the previous images are gone"
  fi
  err=$(jq_py 'd["engine"]["last_error"]' <<<"$s")
  [ "$err" = None ] || fail "the panel reports: $err"
  ok "no errors"
  vpn_check "$LATEST, $1"
}
forward "the first time"

# ---------------------------------------------------------------- откат, снова вперёд, удаление (E2E_BACK=1; решения Ч, Ч4а.10)
servers_on() { # WireGuard и SOCKS5 работают: вход или служба, порты слушают
  local i wg socks srv
  for i in $(seq 1 45); do
    srv=$(api GET server 2>/dev/null || echo '{}')
    wg=$(jq_py '(d.get("wg") or {}).get("port") or ""' <<<"$srv"); socks=$(jq_py '(d.get("socks") or {}).get("port") or ""' <<<"$srv")
    if [ -n "$wg" ] && [ -n "$socks" ] && listens "$wg" && listens "$socks"; then echo "$wg $socks"; return 0; fi
    sleep 2
  done
  return 1
}
ours_left() { # что от новой версии на машине: контейнеры, сети, тома, служба, таблицы хоста
  docker ps -a --format '{{.Names}}' | grep -E '^awg-router-(net|wg|socks)$'
  docker network ls --format '{{.Name}}' | grep -x awgr-link; docker volume ls --format '{{.Name}}' | grep -x awgr-router
  ls /etc/systemd/system/awg-router-wg.service 2>/dev/null
  nft list tables 2>/dev/null | grep -E 'awgr_(out|gate|sport|in)'
  ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | cut -d@ -f1 | grep -E '^(awgw0|awgs0|awlink0)$'
  # дорога выходов SOCKS5 (этап 3.1): «к клиентам» ведёт main, метка выхода во входе хоста, дорога в саму машину
  ip rule show 2>/dev/null | grep '^19990:'; iptables -S INPUT 2>/dev/null | grep -E -- '--mark 0x2000/0xffffff00|-i awg[ws]0 '
  ip route show table all type local 2>/dev/null | grep '^local default .*table 20[0-9][0-9]'
  # обратные выходы (этап 3.1, часть 6а): правило INPUT их порта и сам порт
  iptables -S INPUT 2>/dev/null | grep -- '--comment awgr-rexit-'
  listens "$REVPORT" && echo "reverse exit port $REVPORT listens"
}
if [ "$BACK" = 1 ]; then
  if new_layout "$LATEST"; then
    step "WireGuard and SOCKS5 of $LATEST"
    api PUT server '{"wg": {"on": true}, "socks": {"on": true}}' >/dev/null || fail "could not switch WireGuard and SOCKS5 on"
    ports=$(servers_on) || fail "WireGuard or SOCKS5 doesn't listen on its port"
    api POST users '{"name":"e2e-wg","proto":"wg"}' >/dev/null || fail "could not add a WireGuard client"
    api POST users '{"name":"e2e-socks","proto":"socks"}' >/dev/null || fail "could not add a SOCKS5 user"
    wg_before=$(wg_file); ok "both listen, each has a client"
    step "A client of two devices"
    duo_up
    duo_watch on
    step "An address with its own port"
    own_up
    own_check "$LATEST"
  fi

  step "Back to $FROM"
  AWGR_SRC_URL="$url" awg-router update </dev/null >"$LOGS/back.log" 2>&1; rc=$?
  hide_secrets "$DIR"; tail -n 25 "$LOGS/back.log"
  [ "$rc" = 0 ] || fail "the rollback: exit $rc"
  wait_server || fail "after the rollback the panel does not see the AmneziaWG server"
  s=$(state); cur=$(jq_py 'd["version"]["current"]' <<<"$s")
  [ "v$cur" = "$FROM" ] || fail "after the rollback the panel says $cur, expected $FROM"
  [ "$(jq_py "any(c['public_key'] == '$pk' for c in d['clients'])" <<<"$s")" = True ] || fail "the client disappeared in the rollback"
  ok "version $cur, the client is still there"
  if new_layout "$LATEST" && ! new_layout "$FROM"; then
    left=$(ours_left | sort -u | tr '\n' ' ')
    [ -z "$left" ] || fail "left of $LATEST after the rollback: $left"
    for p in $ports; do listens "$p" && fail "port $p of a server $FROM knows nothing of still listens"; done
    ok "nothing of $LATEST is left, the WireGuard and SOCKS5 ports are closed"
    duo_through "the rollback to $FROM" 1
    duo_have "the rollback to $FROM"
    [ -z "$(duo_who 2)" ] || fail "the WireGuard device got to the site on $FROM, which knows nothing of WireGuard"
    own_check "the rollback to $FROM" no
  fi
  vpn_check "the rollback to $FROM"

  forward "after the rollback"
  if new_layout "$LATEST"; then
    again=$(servers_on) || fail "WireGuard or SOCKS5 did not come back"
    [ "$again" = "$ports" ] || fail "other ports after the rollback and the update: $ports → $again"
    [ "$(wg_file)" = "$wg_before" ] || fail "the WireGuard server has another key or port"
    [ "$(api GET state | jq_py 'sorted(c["name"] for c in d["clients"] if c["name"] in ("e2e-wg", "e2e-socks"))')" = "['e2e-socks', 'e2e-wg']" ] \
      || fail "the WireGuard client or the SOCKS5 user disappeared"
    ok "WireGuard and SOCKS5 are back: the same ports, key and users"
    duo_through "after the rollback" 1 2
    duo_have "after the rollback"
    own_check "after the rollback"
    duo_watch off "back to $FROM and forward"
  fi

  step "Uninstall: remove everything"
  had_etc=0; [ "$MODE" = container ] && [ -d /etc/amnezia ] && had_etc=1
  printf 'yes\n2\n2\n' | script -qec "awg-router uninstall" /dev/null >"$LOGS/uninstall.log" 2>&1; rc=$?
  tail -n 25 "$LOGS/uninstall.log"
  [ "$rc" = 0 ] || fail "the uninstall: exit $rc"
  left=$(ours_left; docker ps -a --format '{{.Names}}' | grep -E '^(awg-router|amnezia-awg2)'
         docker image ls --format '{{.Repository}}' | grep -E '^(awg-router|amnezia-awg2|ghcr\.io/r-slashslash/awg-router)'
         nft list tables 2>/dev/null | grep awgr; ip rule show | awk -F: '$1 >= 20000 && $1 < 21000'
         ip -o link show | awk -F': ' '{print $2}' | cut -d@ -f1 | grep -E '^(awg0|awgr[0-9]+)$'
         ls -d "$DIR" /usr/local/bin/awg-router /usr/local/lib/awg-router /etc/systemd/system/awg-quick@.service 2>/dev/null
         [ "$had_etc" = 1 ] || ls -d /etc/amnezia/amneziawg 2>/dev/null)
  left=$(sort -u <<<"$left" | tr '\n' ' ')
  [ -z "${left// /}" ] || fail "left after the uninstall: $left"
  site && fail "the client still gets through after everything was removed"
  ok "nothing of ours is left"
fi

[ "$BACK" = 1 ] && round=" → $FROM → $LATEST → removed" || round=""
printf '\n\033[32mPASS\033[0m %s → %s%s (%s)\n' "$FROM" "$LATEST" "$round" "$MODE"

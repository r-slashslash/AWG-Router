#!/bin/bash
# Проверка Щ, часть 4: вход запускается, пока панель работает, — чей страж остаётся: панели (к маршрутизатору) или закрытый (start.sh).
# Запуски: выключатель протокола на «Сервере» (выключить — включить), кнопка «Перезапустить», docker restart, пересоздание (новая установка).
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd); H=$ROOT/audit/m6; L=${F2_LOGS:-/root/sx}; N=${1:-40}
st() { bash "$H/st.sh" "$@"; }
r() { echo "RESULT $CHAIN $*"; }
ns() { local p; p=$(docker inspect -f '{{.State.Pid}}' "$1" 2>/dev/null); shift; [ -n "$p" ] && [ "$p" != 0 ] && nsenter -t "$p" -n "$@"; }
kind() { # страж входа: open — ведёт к маршрутизатору, closed — отказ всем, none
  local t; t=$(ns "$1" nft list table ip awgr_guard 2>/dev/null) || { echo none; return; }
  case "$t" in *"rt ip nexthop"*) echo open ;; *) echo closed ;; esac; }
said() { docker logs --since "$2" "$1" 2>&1 | grep -v '^\[#\]' | grep -iE 'guard|error|nft|busy|No such|link' | head -6 | tr '\n' '|' | cut -c1-500; }
settle() { # $1 вход: до 6 с ждать, пока страж станет открытым; закрытый — посмотреть ещё через 25 с (два прохода панели)
  local i k; for i in $(seq 1 30); do k=$(kind "$1"); [ "$k" = open ] && { sleep 0.7; k=$(kind "$1"); [ "$k" = open ] && { echo open; return; }; }; sleep 0.2; done
  sleep 25; echo "$(kind "$1")-31s"; }
one() { # $1 вход, $2 как, остальное — команда
  local c=$1 how=$2 t0 k; shift 2; t0=$(date -u +%Y-%m-%dT%H:%M:%SZ); "$@" >/dev/null 2>&1; k=$(settle "$c")
  local s; s=$(said "$c" "$t0"); echo "$how $c $k | $s"
  if [ "$k" != open ]; then
    r "STUCK: $how, $c: $k; the container said: $s"
    docker logs --since "$t0" --timestamps "$c" 2>&1 | cut -c1-200 | head -40; docker logs --since "$t0" --timestamps awg-router 2>&1 | grep -v '"GET \|"POST \|"PUT ' | cut -c1-220 | head -20
    ns "$c" ip -4 -br addr; ns "$c" nft list table ip awgr_guard
    r "STUCK: the panel's view: $(st fn api GET state 2>/dev/null | python3 "$H/view.py" 2>&1 | tail -1 | cut -c1-400)"
    if [ "${LONG:-0}" = 0 ]; then LONG=1; sleep 180; r "STUCK: 3 more minutes later: $(kind "$c")"; fi
    docker restart awg-router >/dev/null; sleep 12; r "STUCK: after docker restart awg-router: $(kind "$c")"
  fi; }
# shellcheck source=/dev/null
. "$ROOT/tests/e2e/secrets.sh"
st fn archives >/dev/null 2>&1; st fn install_from "$L/br.tgz" | grep RESULT; hide_secrets /opt/awg-router
st fn prep 1.27.0 >"$L/prep.txt" 2>&1; grep RESULT "$L/prep.txt" | cut -c1-300; r "after the install: awg $(kind amnezia-awg2) wg $(kind awg-router-wg); said: $(said amnezia-awg2 2020-01-01T00:00:00Z)"
[ "$(kind amnezia-awg2)" = open ] || { r "the install itself: closed"; docker restart awg-router >/dev/null; sleep 12; }
put() { st fn api PUT server "$1"; }
off_on() { put '{"awg_on": false}'; sleep 1; put '{"awg_on": true}'; }
off_on_wg() { put '{"wg": {"on": false}}'; sleep 1; put '{"wg": {"on": true}}'; }
both() { put '{"awg_on": false, "wg": {"on": false}}'; sleep 1; put '{"awg_on": true, "wg": {"on": true}}'; put '{"awg_on": true}'; }
if [ "${ONE:-0}" = 1 ]; then for c in /sys/devices/system/cpu/cpu[1-9]*/online; do echo 0 >"$c"; done; fi; r "cpus online: $(cat /sys/devices/system/cpu/online)"
slow_awg() { put '{"awg_on": false}'; sleep 8; put '{"awg_on": true}'; }                                   # человек: выключил, подождал, включил
slow_both() { put '{"awg_on": false}'; sleep 3; put '{"wg": {"on": false}}'; sleep 6; put '{"awg_on": true}'; sleep 3; put '{"wg": {"on": true}}'; }
if [ "${ONLY:-}" = human ]; then
  for i in $(seq 1 "$N"); do one amnezia-awg2 slowawg slow_awg; one amnezia-awg2 slowboth slow_both; done | tee "$L/all.txt"
elif [ "${ONLY:-}" = both ]; then
  for i in $(seq 1 "$N"); do one amnezia-awg2 both both; k=$(settle awg-router-wg); [ "$k" = open ] || r "STUCK: both, awg-router-wg: $k"; done | tee "$L/all.txt"
else
for i in $(seq 1 "$N"); do
  one amnezia-awg2 switch off_on; one awg-router-wg switch off_on_wg
  one amnezia-awg2 button st fn api POST server/restart '{}'
  one amnezia-awg2 docker docker restart amnezia-awg2; one awg-router-wg docker docker restart awg-router-wg
done | tee "$L/all.txt"
fi
for h in switch button docker both slowawg slowboth; do for c in amnezia-awg2 awg-router-wg; do n=$(grep -c "^$h $c " "$L/all.txt"); [ "$n" = 0 ] || r "SUM $h $c: starts $n, stuck $(grep "^$h $c " "$L/all.txt" | grep -vc " open |"), start.sh put the closed one $(grep "^$h $c " "$L/all.txt" | grep -c 'clients wait for it')"; done; done

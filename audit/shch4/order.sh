#!/bin/bash
# Проверка Щ, часть 4: одно ядро, первая установка на машине — кто за кем: когда start.sh ставит закрытого стража и когда панель — настоящего.
# nft monitor в сети входа (с запуска контейнера) и часы контейнера панели.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd); H=$ROOT/audit/m6; L=${F2_LOGS:-/root/sx}
st() { bash "$H/st.sh" "$@"; }
r() { echo "RESULT $CHAIN $*"; }
# shellcheck source=/dev/null
. "$ROOT/tests/e2e/secrets.sh"
[ "${ONE:-0}" = 1 ] && for c in /sys/devices/system/cpu/cpu[1-9]*/online; do echo 0 >"$c"; done
r "cpus online: $(cat /sys/devices/system/cpu/online)"
st fn archives >/dev/null 2>&1
st fn install_from "$L/br.tgz" | grep RESULT; hide_secrets /opt/awg-router
for _ in $(seq 1 120); do [ "$(st fn ver)" = 1.27.0 ] && break; sleep 1; done
( for _ in $(seq 1 3000); do p=$(docker inspect -f '{{.State.Pid}}' amnezia-awg2 2>/dev/null); [ -n "$p" ] && [ "$p" != 0 ] && break; sleep 0.01; done
  echo "$(date +%s.%N) container pid"; exec timeout 60 nsenter -t "$p" -n nft monitor ) 2>/dev/null | while read -r l; do echo "$(date +%s.%N) $l"; done >"$L/mon.txt" &
# HOW: both — оба выключателя, awg — один AmneziaWG; page — то же с открытой страницей (опрос состояния раз в 2 с) и новым клиентом через 3 с;
# rush — сразу клиент, выход и правило (как стенд fresh.sh)
date +%s.%N >"$L/t0"
case "${HOW:-both}" in
  both) st fn api PUT server '{"awg_on": true, "wg": {"on": true}}' | cut -c1-60 ;;
  awg) st fn api PUT server '{"awg_on": true}' | cut -c1-60 ;;
  page) ( for _ in $(seq 1 15); do st fn api GET state >/dev/null 2>&1; sleep 2; done ) & sleep 1; date +%s.%N >"$L/t0"; st fn api PUT server '{"awg_on": true}' | cut -c1-60; sleep 3; st fn api POST users '{"name":"phone"}' | cut -c1-40 ;;
  rush) st fn api PUT server '{"awg_on": true, "wg": {"on": true}}' | cut -c1-60; st fn api POST users '{"name":"phone"}' | cut -c1-40; st fn api POST lists '{"kind": "manual", "source": "203.0.113.81/32", "name": "site2"}' | cut -c1-40 ;;
esac
# как человек: ничего больше не нажимать; через 40 с — чей страж
sleep 40; p=$(docker inspect -f '{{.State.Pid}}' amnezia-awg2); k=$(nsenter -t "$p" -n nft list table ip awgr_guard 2>/dev/null | grep -c 'rt ip nexthop')
r "40 s after switching on, nothing else touched: $([ "$k" -gt 0 ] && echo open || echo CLOSED)"
t0=$(cat "$L/t0"); grep -E "add table|delete table|admin-prohibited|nexthop|container pid" "$L/mon.txt" | awk -v t="$t0" '{printf "%+.3f ", $1 - t; $1 = ""; print}' | head -24
docker logs --timestamps awg-router 2>&1 | grep -v '"GET \|"POST \|"PUT ' | grep -E "ev\.|guard|router ready|started" | cut -c1-150 | tail -12
if [ "$k" = 0 ]; then sleep 120; k=$(nsenter -t "$p" -n nft list table ip awgr_guard 2>/dev/null | grep -c 'rt ip nexthop'); r "2 more minutes: $([ "$k" -gt 0 ] && echo open || echo CLOSED)"; fi

#!/bin/bash
# Проверка Щ, часть 4: новая установка в режиме контейнера много раз подряд — доходит ли клиент до сайта сразу после включения AmneziaWG и
# WireGuard. Журнал задания mxmode3-c прогона 50939198461: рукопожатие есть, а связи не было ни у кого ~8 минут, до смены режима.
# Не дошёл — что стоит в сетях панели, маршрутизатора и входов, где теряются пакеты и что возвращает связь.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd); H=$ROOT/audit/m6; L=${F2_LOGS:-/root/sx}; N=${1:-6}
st() { bash "$H/st.sh" "$@"; }
r() { echo "RESULT $CHAIN $*"; }
ns() { local p; p=$(docker inspect -f '{{.State.Pid}}' "$1" 2>/dev/null); shift; [ -n "$p" ] && [ "$p" != 0 ] && nsenter -t "$p" -n "$@"; }
# shellcheck source=/dev/null
. "$ROOT/tests/e2e/secrets.sh"
diag() {
  local c; hide_secrets /opt/awg-router
  { echo "== docker ps"; docker ps -a --format '{{.Names}} {{.Status}}'
  echo "== link.json"; cat /opt/awg-router/data/link.json 2>/dev/null; echo; docker network inspect -f '{{.Name}} {{.Driver}} {{json .Options}} {{json .IPAM.Config}} {{range $k, $v := .Containers}}{{$v.Name}}={{$v.IPv4Address}}/{{$v.MacAddress}} {{end}}' awgr-link awgr-out 2>&1
  for c in amnezia-awg2 awg-router-net awg-router-wg; do
    echo "== $c"; ns $c ip -br addr; ns $c ip -s -br link; ns $c ip rule; ns $c ip route show table all | grep -vE '^(local|broadcast|multicast|fe80|ff00)' | head -40; ns $c ip neigh
    ns $c sh -c 'grep . /proc/sys/net/ipv4/ip_forward /proc/sys/net/ipv4/conf/*/rp_filter' | tr '\n' ' '; echo
    ns $c nft list ruleset 2>/dev/null | grep -v '^$' | head -260
    ns $c iptables-save -c 2>/dev/null | grep -vE '^#' | head -60
    ns $c conntrack -L 2>/dev/null | head -12
    echo "-- packets, 4 s"; ns $c timeout 4 tcpdump -nni any -c 30 2>/dev/null | cut -c1-170
  done
  echo "== host"; ip -br addr; iptables-save -c -t filter | grep -E 'DOCKER-USER|DOCKER-FORWARD|FORWARD|usite|uc0' | head -40; nft list table inet awgr_out 2>/dev/null
  echo "-- packets, 4 s"; timeout 4 tcpdump -nni any -c 40 'net 203.0.113.0/24' 2>/dev/null | cut -c1-170
  echo "== panel"; st state "not reached"
  docker logs --timestamps --tail 160 awg-router 2>&1 | grep -v '"GET \|"POST \|"PUT ' | cut -c1-260
  echo "== kernel"; journalctl -k --no-pager --since -3min 2>/dev/null | grep -vE 'F2FWD|F2S|SXLEAK|audit' | tail -40 | cut -c1-200
  } >"$L/diag.txt" 2>&1
  scrub_logs "$L"; cat "$L/diag.txt"
}
clean() {
  # shellcheck disable=SC2059
  printf 'yes\n2\n2\n' | timeout 600 script -qec "awg-router uninstall" /dev/null >"$L/un.log" 2>&1; echo "uninstall rc=$?"
  pkill -f "probe.py " ; pkill -f "site.py "; pkill -f "f2-awg-go"; ip netns del ucli 2>/dev/null; ip netns del usite 2>/dev/null; ip link del uc0 2>/dev/null; ip link del usite0 2>/dev/null
  rm -f "$L"/prep-done "$L"/probe.log "$L"/ucli0.conf "$L"/client-addr "$L"/base; docker ps -a --format '{{.Names}}' | tr '\n' ' '
}
st fn archives >/dev/null 2>&1; ls "$L"/br.tgz || exit 1
if [ "${ONE:-0}" = 1 ]; then for c in /sys/devices/system/cpu/cpu[1-9]*/online; do echo 0 >"$c"; done; fi; r "cpus online: $(cat /sys/devices/system/cpu/online)"
for i in $(seq 1 "$N"); do
  echo "--- $(date +%T) round $i"
  st fn install_from "$L/br.tgz" | grep RESULT
  st fn prep 1.27.0 >"$L/prep.txt" 2>&1; grep RESULT "$L/prep.txt" | cut -c1-600
  if grep -q 'does NOT reach' "$L/prep.txt"; then
    r "round $i: NOT REACHED"; docker logs --timestamps amnezia-awg2 2>&1 | cut -c1-200 | head -30; diag
    t=$(st fn wait_s2 60) && r "round $i: came back by itself (${t}s)" || r "round $i: still not reached 60 s later"
    for w in "restart awg-router" "restart amnezia-awg2" "restart awg-router-net"; do
      # shellcheck disable=SC2086
      docker $w >/dev/null; t=$(st fn wait_s2 90) && { r "round $i: reached after docker $w (${t}s)"; break; } || r "round $i: docker $w doesn't help in 90 s"
    done
    exit 0
  fi
  grep -q 'the client reaches S2' "$L/prep.txt" && r "round $i: reached" || { r "round $i: ??"; tail -20 "$L/prep.txt"; }
  [ "$i" = "$N" ] || clean
done
r "all $N rounds: reached"

#!/bin/bash
# ВРЕМЕННЫЙ стенд этапа 2.4, часть 6 (1.27.0): сети и пробы тестового VPS. Запускает его служба awgr24-probe при загрузке — до
# Docker и до служб серверов (видно окно с первых секунд загрузки), а между перезагрузками — шаг live стенда через
# systemd-run (процессы задания раннер убивает в конце задания, а пробы должны жить между заданиями).
# Часть 6в (phase:g): клиент WireGuard ядра (сеть uwg) — его DNS к той же программе; запросы имён клиентов — к 77.88.8.8 (DNS
# на сервере их перехватывает); без взгляда spoll ($P/nopoll) — на 1 vCPU он мешал бы замеру программы DNS.
#   boot.sh <секунд>
P=/opt/awgr24; L=/var/lib/awgr24
DUR=${1:-7200}
S1=203.0.113.80; S2=203.0.113.81; SP=8088; SP5=8090; DNSIP=77.88.8.8
NM=$(cat "$P/mode" 2>/dev/null || echo container)
export PATH="$P/bin:$PATH"
mkdir -p "$L"
echo "$(date +%s.%N) boot.sh start mode=$NM uptime=$(cut -d' ' -f1 /proc/uptime)" >>"$L/marks.txt"
pkill -f "python3 $P/" 2>/dev/null; pkill -f "$P/bin/amneziawg-go" 2>/dev/null; pkill -f "http.server --bind 203.0.113.8" 2>/dev/null
for n in usite ucli uout unbr uwg; do ip netns del "$n" 2>/dev/null; done
for i in usite0 uc0 uo0 un0 uw0; do ip link del "$i" 2>/dev/null; done
# сайт: SITE1 — за мёртвым выходом «По умолчанию» (любой пакет к нему — утечка), SITE2 — «Напрямую»
ip netns add usite; ip link add usite0 type veth peer name usite1; ip link set usite1 netns usite
ip addr add 203.0.113.1/24 dev usite0; ip link set usite0 up
ip netns exec usite sh -c "ip addr add $S1/24 dev usite1; ip addr add $S2/24 dev usite1; ip link set usite1 up; ip link set lo up; ip route add default via 203.0.113.1"
ip netns exec usite nft -f - <<NFT
table inet cnt {
  counter s1t {}
  counter s1u {}
  counter s2t {}
  counter s2u {}
  chain i {
    type filter hook input priority 0; policy accept;
    ip daddr $S1 tcp flags syn counter name s1t
    ip daddr $S1 meta l4proto udp counter name s1u
    ip daddr $S2 tcp dport $SP5 tcp flags syn counter name s2t
    ip daddr $S2 udp dport 17 counter name s2u
  }
}
NFT
for s in $S1 $S2; do for p in $SP $SP5; do
  nohup ip netns exec usite python3 -m http.server --bind "$s" "$p" --directory "$P/site" >/dev/null 2>&1 &
done; done
nohup ip netns exec usite python3 "$P/echo.py" "$S2" 17 >/dev/null 2>&1 &
# «интернет» (uout: 192.0.2.2 и 2001:db8:e2e::2 — не частные, не адреса сервера) и сосед по частной сети (unbr)
ip netns add uout; ip link add uo0 type veth peer name uo1; ip link set uo1 netns uout
ip addr add 192.0.2.1/24 dev uo0; ip -6 addr add 2001:db8:e2e::1/64 dev uo0 nodad; ip link set uo0 up
ip netns exec uout sh -c "ip addr add 192.0.2.2/24 dev uo1; ip -6 addr add 2001:db8:e2e::2/64 dev uo1 nodad; ip link set uo1 up; ip link set lo up; ip route add default via 192.0.2.1; ip -6 route add default via 2001:db8:e2e::1"
ip netns add unbr; ip link add un0 type veth peer name un1; ip link set un1 netns unbr
ip addr add 192.168.77.1/24 dev un0; ip link set un0 up
ip netns exec unbr sh -c "ip addr add 192.168.77.2/24 dev un1; ip link set un1 up; ip link set lo up"
# клиент AmneziaWG (регрессия: SOCKS5 ему не мешает)
if [ -s "$P/ucli0.conf" ]; then
  ip netns add ucli; ip link add uc0 type veth peer name uc1; ip link set uc1 netns ucli
  ip addr add 10.251.0.1/30 dev uc0; ip link set uc0 up
  ip netns exec ucli sh -c "ip addr add 10.251.0.2/30 dev uc1; ip link set uc1 up; ip link set lo up; ip route add default via 10.251.0.1"
  ip netns exec ucli "$P/bin/amneziawg-go" ucli0 >/dev/null 2>&1
  sleep 0.5
  ip netns exec ucli "$P/bin/awg" setconf ucli0 "$P/ucli0.conf"
  ip netns exec ucli ip addr add "$(cat "$P/client-addr")" dev ucli0
  ip netns exec ucli ip link set ucli0 up
  for a in $S1 $S2 $DNSIP; do ip netns exec ucli ip route add "$a/32" dev ucli0; done
  nohup ip netns exec ucli python3 "$P/probe.py" "$S1" "$S2" "$SP" "$DUR" >>"$L/probe.log" 2>&1 &
fi
# клиент WireGuard (часть 6в): WireGuard ядра; нет его — amneziawg-go без маскировки
if [ -s "$P/wgc.conf" ]; then
  ip netns add uwg; ip link add uw0 type veth peer name uw1; ip link set uw1 netns uwg
  ip addr add 10.251.1.1/30 dev uw0; ip link set uw0 up
  ip netns exec uwg sh -c "ip addr add 10.251.1.2/30 dev uw1; ip link set uw1 up; ip link set lo up; ip route add default via 10.251.1.1"
  if ip netns exec uwg ip link add wgc type wireguard 2>/dev/null; then T=wg; else ip netns exec uwg "$P/bin/amneziawg-go" wgc >/dev/null 2>&1; sleep 0.5; T=awg; fi
  echo "$T" >"$L/wgtool"
  ip netns exec uwg "$P/bin/$T" setconf wgc "$P/wgc.conf"
  ip netns exec uwg ip addr add "$(cat "$P/wg-addr")" dev wgc
  ip netns exec uwg ip link set wgc mtu 1420 up
  for a in $S1 $S2 $DNSIP; do ip netns exec uwg ip route add "$a/32" dev wgc; done
  nohup ip netns exec uwg python3 "$P/probe.py" "$S1" "$S2" "$SP" "$DUR" >>"$L/probe-wg.log" 2>&1 &
fi
# взгляд за входом SOCKS5 и пробы со всех сторон (на 1 vCPU — раз в 0,05 с и 0,5 с)
[ -f "$P/nopoll" ] || { SPOLL_SLEEP=0.05 nohup python3 "$P/spoll.py" "$DUR" "$NM" >>"$L/spoll.log" 2>&1 & }
if [ -s "$L/sport" ]; then
  for who in loc nbr out4 out6; do
    case $who in
      loc) ns=""; ip=127.0.0.1 ;;
      nbr) ns="ip netns exec unbr"; ip=192.168.77.1 ;;
      out4) ns="ip netns exec uout"; ip=$(cat "$P/hostip") ;;
      out6) ns="ip netns exec uout"; ip=$(cat "$P/hostip6") ;;
    esac
    [ -n "$ip" ] || continue
    nohup $ns python3 "$P/sprobe.py" "$ip" "$L/sport" "p6$who" "$(cat "$P/pw-$who")" "$S1" "$S2" "$SP5" 17 0.5 "$DUR" >>"$L/sp-$who.log" 2>&1 &
  done
fi
echo "$(date +%s.%N) boot.sh done" >>"$L/marks.txt"

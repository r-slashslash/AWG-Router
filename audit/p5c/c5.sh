#!/bin/bash
# ВРЕМЕННЫЙ стенд этапа 2.4, часть 5в (1.27.0): настоящие клиенты SOCKS5 и открытый порт под нагрузкой. Новая установка ветки
# (образы собирает установщик на месте — так в задание поломки входит код с поломкой) в режиме контейнера или хоста; мёртвый
# выход «По умолчанию» (SITE1 — ответ значит утечку), SITE2 и DNS стенда — «Напрямую»; сторона «интернет» uout (IPv4 и IPv6,
# много адресов и сетей /64 и /48), за ней два «телефона» ucl и ucl2 за NAT с подменой порта (один публичный адрес), сервер
# «за NAT 1:1 облака» (198.51.100.200 → частный адрес на хосте). Сценарии — c5.py. Шаги: sudo bash c5.sh <container|host> <шаг>.
# Удалить с веткой audit-tmp-24o.
set -uo pipefail
MODE=$1; STEP=$2
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$(cd "$HERE/../.." && pwd)"
DIR=/opt/awg-router
LOGS=${C5_LOGS:-/tmp/c5}
S1=203.0.113.80; S2=203.0.113.81; SDNS=203.0.113.53
mkdir -p "$LOGS"
# shellcheck source=/dev/null
. "$SRC/tests/e2e/secrets.sh"
[ -f "$DIR/.env" ] && hide_secrets "$DIR"
trap 'scrub_logs "$LOGS"' EXIT
res() { printf 'RESULT %s %s\n' "$MODE" "$*" | tee -a "$LOGS/results.txt"; }
note() { printf '\n--- %s %s\n' "$(date +%T)" "$*"; }

fwd_open() { # Docker ставит пересылке DROP — сети сайта нужен проход (режим хоста: хост и есть маршрутизатор)
  local i c
  sysctl -qw net.ipv4.ip_forward=1
  for i in usite0 uo0; do
    [ -d "/sys/class/net/$i" ] || continue
    for c in DOCKER-USER FORWARD; do
      iptables -C "$c" -i "$i" -j ACCEPT 2>/dev/null || iptables -I "$c" -i "$i" -j ACCEPT 2>/dev/null
      iptables -C "$c" -o "$i" -j ACCEPT 2>/dev/null || iptables -I "$c" -o "$i" -j ACCEPT 2>/dev/null
    done
  done
}

site_up() { # сайт — своя сеть за хостом: SITE1 (за мёртвым выходом), SITE2 и DNS стенда («Напрямую»)
  ip netns list | grep -qw usite && return 0
  ip netns add usite; ip link add usite0 type veth peer name usite1; ip link set usite1 netns usite
  ip addr add 203.0.113.1/24 dev usite0; ip link set usite0 up
  ip netns exec usite sh -c "ip addr add $S1/24 dev usite1; ip addr add $S2/24 dev usite1; ip addr add $SDNS/24 dev usite1; ip link set usite1 up; ip link set lo up; ip route add default via 203.0.113.1"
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
    ip daddr $S2 tcp flags syn counter name s2t
    ip daddr $S2 meta l4proto udp counter name s2u
  }
}
NFT
  mkdir -p /tmp/c5site && echo SITE-ANSWER >/tmp/c5site/x
  for s in $S1 $S2; do
    nohup ip netns exec usite python3 -m http.server --bind "$s" 8090 --directory /tmp/c5site >"$LOGS/http-$s.log" 2>&1 &
    nohup ip netns exec usite python3 "$HERE/srv.py" hold "$s" 8091 >"$LOGS/hold-$s.log" 2>&1 &
  done
  nohup ip netns exec usite python3 "$HERE/srv.py" echo "$S2" 17 "$LOGS/echo-s2.log" >/dev/null 2>&1 &
  nohup ip netns exec usite python3 "$HERE/srv.py" echo "$S1" 29 "$LOGS/echo-s1.log" >/dev/null 2>&1 &
  nohup ip netns exec usite python3 "$HERE/srv.py" dns "$SDNS" "$LOGS/dns.log" \
    "site2.p5c=A:$S2" "s2-out4.p5c=A:$S2" "s2-out6.p5c=A:$S2" "s2-loc.p5c=A:$S2" "s2-nat.p5c=A:$S2" "site1.p5c=A:$S1" "v6only.p5c=AAAA:2001:db8:5c::1" "both.p5c=A:$S2" "both.p5c=AAAA:2001:db8:5c::1" \
    >"$LOGS/dns-srv.log" 2>&1 &
  for s in $S1 $S2; do # http.server слушает только после обратного поиска своего имени — бывает долго
    for _ in $(seq 90); do ip netns exec usite curl -s -m 2 -o /dev/null "http://$s:8090/x" && break; sleep 1; done
  done
}

outside_up() { # «интернет» uout: много адресов IPv4, сети /64 одной /48 и другая /48; за ним — два «телефона» за NAT
  ip netns list | grep -qw uout && return 0
  local i
  ip netns add uout; ip link add uo0 type veth peer name uo1; ip link set uo1 netns uout
  ip addr add 192.0.2.1/24 dev uo0; ip -6 addr add 2001:db8:e2e::1/64 dev uo0 nodad; ip link set uo0 up
  ip -6 route add 2001:db8:e2e::/48 dev uo0 2>/dev/null; ip -6 route add 2001:db8:e2f::/48 dev uo0
  ip netns exec uout sh -c "ip link set uo1 up; ip link set lo up; sysctl -qw net.ipv4.ip_forward=1"
  for i in $(seq 2 60); do ip -n uout addr add "192.0.2.$i/24" dev uo1; done
  for i in 2 3 4 5; do ip -n uout -6 addr add "2001:db8:e2e::$i/64" dev uo1 nodad; done
  for i in $(seq 1 40); do ip -n uout -6 addr add "2001:db8:e2e:$(printf %x "$i")::2/64" dev uo1 nodad; done
  ip -n uout -6 addr add 2001:db8:e2f::2/64 dev uo1 nodad
  ip -n uout -6 addr add 2001:db8:e2f:1::2/64 dev uo1 nodad
  ip -n uout route add default via 192.0.2.1
  ip -n uout -6 route add default via 2001:db8:e2e::1
  # два «телефона» за домашним NAT: один публичный адрес 192.0.2.50, порт отправителя подменяется (fully-random)
  for n in 1 2; do
    ip netns add "ucl$n"; ip link add "ul$n" type veth peer name "ulc$n"; ip link set "ul$n" netns uout; ip link set "ulc$n" netns "ucl$n"
    ip -n uout addr add "10.77.$n.1/30" dev "ul$n"; ip -n uout link set "ul$n" up
    ip -n "ucl$n" addr add "10.77.$n.2/30" dev "ulc$n"; ip -n "ucl$n" link set "ulc$n" up; ip -n "ucl$n" link set lo up
    ip -n "ucl$n" route add default via "10.77.$n.1"
  done
  ip netns exec uout nft -f - <<'NFT'
table ip c5nat {
  chain post {
    type nat hook postrouting priority 100; policy accept;
    ip saddr 10.77.0.0/16 oifname "uo1" snat to 192.0.2.50 fully-random
  }
}
NFT
  # сервер «в облаке с NAT 1:1»: клиенты знают публичный 198.51.100.200, на интерфейсе сервера — частный 10.240.0.1
  ip link add c5d0 type dummy; ip addr add 10.240.0.1/32 dev c5d0; ip link set c5d0 up
}

cloud_nat() { # $1 порт входа: 198.51.100.200:порт → 10.240.0.1:порт (TCP и UDP)
  nft delete table ip c5cloud 2>/dev/null
  nft -f - <<NFT
table ip c5cloud {
  chain pre {
    type nat hook prerouting priority -100; policy accept;
    ip daddr 198.51.100.200 tcp dport $1 dnat to 10.240.0.1
    ip daddr 198.51.100.200 udp dport $1 dnat to 10.240.0.1
  }
}
NFT
}

envget() { grep -E "^$1=" "$DIR/.env" 2>/dev/null | tail -1 | cut -d= -f2-; }

case "$STEP" in
diag)
  docker version -f 'docker {{.Server.Version}}' 2>/dev/null; uname -r; uname -m; nproc; free -m | head -2
  command -v nmap curl google-chrome 2>/dev/null ;;

install)
  note "a new install of the branch, mode $MODE (the installer builds the images here)"
  mkdir -p "$DIR" && tar -xzf /root/c5/branch.tgz --strip-components=1 -C "$DIR"
  rm -f "$DIR/IMAGES"
  t0=$(date +%s)
  env AWGR_INSTALL="$MODE" AWGR_ACCESS=ssh AWGR_ENGINE=go AWGR_AWG_PORT=4712 bash "$DIR/install.sh" </dev/null >"$LOGS/install.log" 2>&1
  rc=$?; hide_secrets "$DIR"; [ "$rc" = 0 ] || tail -n 12 "$LOGS/install.log" | grep -viE "password|http"
  res "install rc=$rc in $(( $(date +%s) - t0 ))s docker=$(docker version -f '{{.Server.Version}}') kernel=$(uname -r) arch=$(uname -m)"
  [ "$rc" = 0 ] ;;

net)
  site_up; outside_up; fwd_open
  res "net: site, outside (IPv4 192.0.2.2-60, IPv6 2001:db8:e2e::/48 and 2001:db8:e2f::/48), two phones behind NAT, cloud dummy" ;;

prep|socks|clients|guess|scan|k1000|summary|state)
  fwd_open
  PANEL_PORT=$(envget PANEL_PORT) PANEL_BASE=$(envget PANEL_BASE_PATH) PANEL_PW=$(envget PANEL_PASSWORD) \
    C5_MODE="$MODE" C5_LOGS="$LOGS" C5_HERE="$HERE" python3 "$HERE/c5.py" "$STEP" ;;

cloud) cloud_nat "$3"; res "cloud: 198.51.100.200:$3 -> 10.240.0.1:$3" ;;

ch3a)  # проверка Ч, часть 3а: сценарии audit/ch3a/g3a.py на той же установке
  fwd_open
  PANEL_PORT=$(envget PANEL_PORT) PANEL_BASE=$(envget PANEL_BASE_PATH) PANEL_PW=$(envget PANEL_PASSWORD) \
    C5_MODE="$MODE" C5_LOGS="$LOGS" C5_HERE="$HERE" G3A_ONLY="${G3A_ONLY:-}" python3 "$SRC/audit/ch3a/g3a.py" ;;

ch3b)  # проверка Ч, часть 3б: сценарии audit/ch3b/g3b.py (G3B — группа)
  fwd_open
  PANEL_PORT=$(envget PANEL_PORT) PANEL_BASE=$(envget PANEL_BASE_PATH) PANEL_PW=$(envget PANEL_PASSWORD) \
    C5_MODE="$MODE" C5_LOGS="$LOGS" C5_HERE="$HERE" G3B="$3" python3 "$SRC/audit/ch3b/g3b.py" ;;

leave3b)  # проверка Ч, часть 3б: уход панели (audit/ch3b/leave3b.py): $3 — что, $4 — второй контейнер
  fwd_open
  PANEL_PORT=$(envget PANEL_PORT) PANEL_BASE=$(envget PANEL_BASE_PATH) PANEL_PW=$(envget PANEL_PASSWORD) \
    C5_MODE="$MODE" C5_LOGS="$LOGS" C5_HERE="$HERE" LEAVE="$3" APP="$4" python3 "$SRC/audit/ch3b/leave3b.py" ;;

sh2)  # проверка Ш, часть 2: audit/sh2/g2.py: $3 — группа, $4 — вид
  fwd_open
  PANEL_PORT=$(envget PANEL_PORT) PANEL_BASE=$(envget PANEL_BASE_PATH) PANEL_PW=$(envget PANEL_PASSWORD) HEV_UDP=60000 SB_UDP=5m \
    C5_MODE="$MODE" C5_LOGS="$LOGS" C5_HERE="$HERE" G2="$3" G2V="${4:-}" python3 "$SRC/audit/sh2/g2.py" ;;

logs)
  for f in "$LOGS"/*.log; do echo "===== $f"; tail -n 60 "$f"; done
  echo "===== socks input log"; tail -n 80 "$DIR/awg-server/socks/run/socks.log" 2>/dev/null
  echo "===== results"; cat "$LOGS/results.txt" ;;
*) echo "step?"; exit 2 ;;
esac

#!/bin/bash
# Стенд 2 этапа 2.1 (1.27.0): связь входа и маршрутизатора. Клиент — отдельный контейнер за входом (как телефон
# за awg0): его пакеты вход ПЕРЕСЫЛАЕТ в сеть связи. Печатает строки RESULT.
#   MODE=plain   — обычная сеть Docker без NAT (не internal)
#   MODE=macvlan — macvlan --internal без родителя (Docker делает свой dummy)
# Проверяет: проходит ли трафик с чужим адресом источника; шлюз по умолчанию маршрутизатора и входа (и после
# docker restart); «адрес готовности» (вход шлёт на адрес, который маршрутизатор ставит после правил);
# страж входа с `rt ip nexthop`.
set -u
LINK_NET=10.255.255.240/28
R_IP=10.255.255.242      # маршрутизатор (постоянный)
I_IP=10.255.255.243      # вход
READY=10.255.255.254     # адрес готовности (aux-address), его ставит маршрутизатор после своих правил
CLNET=10.99.0.0/24; CL=10.99.0.5; I_CL=10.99.0.2
MODE=${MODE:-plain}
LN=awgr-link; [ "$MODE" = plain-zz ] && LN=zz-awgr-link
IMG=alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
res() { echo "RESULT $MODE $*"; }
x() { docker exec "$@"; }
docker version --format 'docker {{.Server.Version}}' | sed 's/^/INFO /'
echo "INFO br_netfilter=$(lsmod | grep -c '^br_netfilter') call-iptables=$(cat /proc/sys/net/bridge/bridge-nf-call-iptables 2>/dev/null || echo none)"
docker rm -f p-r p-i p-c >/dev/null 2>&1
for n in $LN amnezia-dns-net p-cl; do docker network rm $n >/dev/null 2>&1; done
case "$MODE" in
  plain|plain-zz) docker network create -o com.docker.network.bridge.enable_ip_masquerade=false \
           --subnet $LINK_NET --aux-address ready=$READY $LN >/dev/null || { res "create FAIL"; exit 0; } ;;
  macvlan) docker network create -d macvlan --internal --subnet $LINK_NET --aux-address ready=$READY $LN \
           >/dev/null 2>/tmp/err || { res "create FAIL $(head -c 200 /tmp/err)"; exit 0; } ;;
esac
res "create ok"
docker network create amnezia-dns-net >/dev/null           # как у приложения: вход живёт в своей сети
docker network create -o com.docker.network.bridge.enable_ip_masquerade=false --subnet $CLNET p-cl >/dev/null
docker pull -q "$IMG" >/dev/null
# маршрутизатор: WAN — сеть bridge по умолчанию, связь подключается после создания (как у установщика)
docker run -d --name p-r --cap-add NET_ADMIN "$IMG" sleep 3600 >/dev/null
# вход: своя сеть, как контейнер приложения; связь — после
docker run -d --name p-i --network amnezia-dns-net --cap-add NET_ADMIN "$IMG" sleep 3600 >/dev/null
# «телефон» за входом
# (пакеты ставятся, пока он в сети bridge с интернетом; потом — только сеть за входом)
docker run -d --name p-c --cap-add NET_ADMIN "$IMG" sleep 3600 >/dev/null
for c in p-r p-i p-c; do x $c apk add -q --no-cache iproute2 nftables curl iputils-arping >/dev/null 2>&1 || res "apk $c FAIL"; done
docker network disconnect bridge p-c; docker network connect --ip $CL p-cl p-c
docker network connect --ip $R_IP $LN p-r
docker network connect --ip $I_IP $LN p-i
docker network connect --ip $I_CL p-cl p-i
dev() { x "$1" sh -c "ip -o -4 addr | awk '\$4 ~ /^$2\\// {print \$2}'"; }
gw() { x "$1" ip -4 route show default | head -1; }
RL=$(dev p-r $R_IP); IL=$(dev p-i $I_IP); ICL=$(dev p-i $I_CL)
res "router-default '$(gw p-r)' input-default '$(gw p-i)' fwd-r=$(x p-r cat /proc/sys/net/ipv4/ip_forward) fwd-i=$(x p-i cat /proc/sys/net/ipv4/ip_forward)"
x p-c sh -c "ip route replace default via $I_CL"
setup_input() {
  IL=$(dev p-i $I_IP); ICL=$(dev p-i $I_CL)
  x p-i sh -c "ip rule del from $CLNET lookup 100 2>/dev/null; ip rule add from $CLNET iif $ICL lookup 100 prio 100; \
    ip route replace default via $READY dev $IL onlink table 100; \
    nft delete table ip guard 2>/dev/null; nft -f - <<NFT
table ip guard {
  chain gfwd {
    type filter hook forward priority -5; policy drop;
    iifname \"$ICL\" oifname \"$IL\" rt ip nexthop $READY counter accept
    iifname \"$ICL\" counter
    iifname \"$IL\" oifname \"$ICL\" ct state established,related accept
  }
}
NFT"
}
setup_router() {   # то, что сделает скрипт маршрутизатора: правила (здесь — NAT), маршрут к клиентам, адрес готовности
  RL=$(dev p-r $R_IP)
  x p-r sh -c "ip route replace $CLNET via $I_IP dev $RL; nft delete table ip r 2>/dev/null; nft -f - <<NFT
table ip r {
  chain post {
    type nat hook postrouting priority 100;
    ip saddr $CLNET oifname != \"$RL\" masquerade
  }
}
NFT"
}
ready_on() { x p-r sh -c "ip addr add $READY/28 dev $(dev p-r $R_IP) 2>/dev/null; arping -q -U -c 2 -I $(dev p-r $R_IP) -s $READY $READY >/dev/null 2>&1 || true"; }
probe() { x p-c curl -s -m "${1:-6}" -o /dev/null -w '%{http_code}' http://1.1.1.1/cdn-cgi/trace; }
setup_input; setup_router
c=$(probe 5); res "before-ready http=$c (want 000)"
ready_on
c=000; for i in 1 2 3; do c=$(probe 8); [ "$c" = 301 ] || [ "$c" = 200 ] && break; sleep 1; done
res "after-ready http=$c (want 301)"
echo "INFO guard:"; x p-i nft list chain ip guard gfwd | grep counter | sed 's/^/INFO   /'
# страж: вход не выпускает клиента ни в какой другой next hop (подменим маршрут на шлюз Docker сети связи)
GWL=$(docker network inspect -f '{{range .IPAM.Config}}{{.Gateway}}{{end}}' $LN)
if [ -n "$GWL" ]; then
  x p-i ip route replace default via "$GWL" dev "$IL" table 100
  c=$(probe 5); res "nexthop-guard via-link-gateway($GWL) http=$c (want 000)"
  x p-i ip route replace default via $READY dev "$IL" onlink table 100
else res "nexthop-guard no link gateway (internal)"; fi
# маршрутизатора нет — трафику некуда идти
docker stop -t 1 p-r >/dev/null
c=$(probe 5); res "router-stopped http=$c (want 000)"
# перезапуск маршрутизатора: адреса готовности нет, пока «скрипт» его не поставит
docker start p-r >/dev/null; sleep 1
res "router-restarted default '$(gw p-r)'"
c=$(probe 4); res "restarted-no-ready http=$c (want 000)"
setup_router; t0=$(date +%s%N); ready_on
c=000; for i in $(seq 1 30); do c=$(probe 2); [ "$c" = 301 ] && break; done
res "restarted-ready http=$c after $(( ($(date +%s%N) - t0) / 1000000 )) ms"
# перезапуск входа: шлюз по умолчанию входа после restart
docker restart -t 1 p-i >/dev/null; sleep 1
res "input-restarted default '$(gw p-i)'"
setup_input; c=000; for i in $(seq 1 15); do c=$(probe 2); [ "$c" = 301 ] && break; done
res "input-restarted http=$c"
# Docker 28+: приоритет шлюза
if docker network connect --help 2>/dev/null | grep -q gw-priority; then res "gw-priority supported"; else res "gw-priority none"; fi
# перезапуск Docker целиком: контейнеры с restart — шлюзы после
docker update --restart always p-r p-i p-c >/dev/null
systemctl restart docker; sleep 5
res "docker-restarted router-default '$(gw p-r)' input-default '$(gw p-i)'"
echo "INFO host rules for the link:"
BR=$(docker network inspect -f '{{.Id}}' $LN | cut -c1-12)
iptables-save 2>/dev/null | grep -- "br-$BR" | sed 's/^/INFO   /'
ip -o link | grep -E "dm-$BR|br-$BR" | sed 's/^/INFO   /' | cut -c1-120
docker rm -f p-r p-i p-c >/dev/null
for n in $LN amnezia-dns-net p-cl; do docker network rm $n >/dev/null 2>&1; done
exit 0

#!/bin/bash
# Стенд этапа 2.1 (1.27.0): проходит ли трафик клиентов с «чужими» адресами по внутренней сети Docker
# между входом (контейнер AmneziaWG) и маршрутизатором. Печатает строки RESULT.
set -u
LINK_NET=${LINK_NET:-10.255.255.240/28}
R_IP=${R_IP:-10.255.255.242}
I_IP=${I_IP:-10.255.255.243}
CL=10.99.0.5
MODE=${MODE:-internal}          # internal | plain
IMG=alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
res() { echo "RESULT $*"; }
docker version --format 'docker {{.Server.Version}}' | sed 's/^/INFO /'
uname -r | sed 's/^/INFO kernel /'
echo "INFO br_netfilter: $(lsmod | grep -c '^br_netfilter') bridge-nf-call-iptables=$(cat /proc/sys/net/bridge/bridge-nf-call-iptables 2>/dev/null || echo none)"
docker rm -f lnk-r lnk-i lnk-g >/dev/null 2>&1; docker network rm lnk >/dev/null 2>&1
opt=""; [ "$MODE" = internal ] && opt="--internal"
[ "$MODE" = plain ] && opt="-o com.docker.network.bridge.enable_ip_masquerade=false"
docker network create $opt --subnet "$LINK_NET" lnk >/dev/null || { res "net-create FAIL"; exit 0; }
docker pull -q "$IMG" >/dev/null
# маршрутизатор: пересылка выключена при создании — включится после правил (как задумано)
docker run -d --name lnk-r --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=0 "$IMG" sleep 3600 >/dev/null
docker network connect --ip "$R_IP" lnk lnk-r
docker exec lnk-r apk add -q --no-cache iproute2 nftables curl >/dev/null 2>&1
echo "INFO router default: $(docker exec lnk-r ip -4 route show default)"
echo "INFO router ip_forward at start: $(docker exec lnk-r cat /proc/sys/net/ipv4/ip_forward)"
if docker exec lnk-r sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward' 2>/dev/null; then res "sysctl-in-container WRITABLE"; else res "sysctl-in-container READONLY"; fi
# тот же контейнер с systempaths=unconfined
docker run -d --name lnk-g --cap-add NET_ADMIN --security-opt systempaths=unconfined --sysctl net.ipv4.ip_forward=0 "$IMG" sleep 3600 >/dev/null
if docker exec lnk-g sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward && cat /proc/sys/net/ipv4/ip_forward' 2>/dev/null | grep -q 1; then res "sysctl-unconfined WRITABLE"; else res "sysctl-unconfined READONLY"; fi
echo "INFO host ip_forward still: $(cat /proc/sys/net/ipv4/ip_forward)"
docker rm -f lnk-g >/dev/null
# вход: «клиент» 10.99.0.5 на dummy, его трафик — по своей таблице через маршрутизатор
docker run -d --name lnk-i --cap-add NET_ADMIN "$IMG" sleep 3600 >/dev/null
docker network connect --ip "$I_IP" lnk lnk-i
docker exec lnk-i apk add -q --no-cache iproute2 nftables curl >/dev/null 2>&1
RL=$(docker exec lnk-r sh -c "ip -o -4 addr | awk '\$4 ~ /^$R_IP\\// {print \$2}'")
IL=$(docker exec lnk-i sh -c "ip -o -4 addr | awk '\$4 ~ /^$I_IP\\// {print \$2}'")
echo "INFO router link=$RL input link=$IL"
echo "INFO input default: $(docker exec lnk-i ip -4 route show default)"
docker exec lnk-i sh -c "ip link add cl0 type dummy && ip addr add $CL/32 dev cl0 && ip link set cl0 up && \
  ip rule add from $CL lookup 100 prio 100 && ip route add default via $R_IP dev $IL table 100"
docker exec lnk-r sh -c "ip route add 10.99.0.0/24 via $I_IP dev $RL && nft -f - <<NFT
table ip t {
  chain fw { type filter hook forward priority 0; ip saddr $CL counter; ip daddr $CL counter; }
  chain post { type nat hook postrouting priority 100; ip saddr 10.99.0.0/24 oifname != \"$RL\" masquerade; }
}
NFT"
# 1) пересылка выключена — ничего не проходит
if docker exec lnk-i curl -s -m 6 --interface $CL -o /dev/null -w '%{http_code}' http://1.1.1.1/cdn-cgi/trace | grep -q 200; then res "$MODE forward-off PASSED(bad)"; else res "$MODE forward-off blocked(ok)"; fi
# включить пересылку снаружи (как panel nsenter) — проверка сути: проходит ли по внутренней сети
PID=$(docker inspect -f '{{.State.Pid}}' lnk-r)
sudo nsenter -t "$PID" -n sysctl -qw net.ipv4.ip_forward=1
for i in 1 2 3; do
  code=$(docker exec lnk-i curl -s -m 8 --interface $CL -o /dev/null -w '%{http_code}' http://1.1.1.1/cdn-cgi/trace)
  [ "$code" = 200 ] && break; sleep 2
done
res "$MODE client-via-link http=$code"
pg=$(docker exec lnk-i ping -c 2 -W 3 -I $CL 1.1.1.1 2>&1 | grep -c 'bytes from')
res "$MODE client-ping replies=$pg"
echo "INFO router counters:"; docker exec lnk-r nft list chain ip t fw | grep counter
# 2) маршрутизатор остановлен — трафику некуда идти
docker stop -t 1 lnk-r >/dev/null
if docker exec lnk-i curl -s -m 6 --interface $CL -o /dev/null -w '%{http_code}' http://1.1.1.1/cdn-cgi/trace | grep -q 200; then res "$MODE router-stopped PASSED(bad)"; else res "$MODE router-stopped blocked(ok)"; fi
# 3) снова: сети подключены Docker'ом после перезапуска, адреса те же
docker start lnk-r >/dev/null; sleep 1
echo "INFO after restart router addrs: $(docker exec lnk-r ip -o -4 addr | awk '{print $2, $4}' | tr '\n' ' ')"
echo "INFO host rules for the link bridge:"
BR=br-$(docker network inspect -f '{{.Id}}' lnk | cut -c1-12)
sudo iptables-save 2>/dev/null | grep -- "$BR" | sed 's/^/INFO   /'
ip -4 addr show "$BR" 2>/dev/null | grep inet | sed 's/^/INFO host-on-bridge /'
docker rm -f lnk-r lnk-i >/dev/null; docker network rm lnk >/dev/null

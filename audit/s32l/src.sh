#!/bin/bash
# С какого адреса отвечает amneziawg-go, когда у сервера их два (этап 3.2, часть 8 — для этапа 4). Сеть: сервер (два адреса) — NAT — клиент.
# src.sh <папка программ>; программа без правки — amneziawg-go, с правкой в одну строку — amneziawg-go-fixed. Итог — строки RESULT.
set -u
B=$1; P=47823; A1=198.51.100.10; A2=198.51.100.20
export PATH="$B:$PATH"
ns() { ip netns exec "$@"; }
down() { for n in s n c; do ip netns pids $n 2>/dev/null | xargs -r kill 2>/dev/null; done; sleep 0.5; for n in s n c; do ip netns del $n 2>/dev/null; done; sleep 0.3; }
up() {      # $1 = nat | open: за NAT клиент или прямо в интернете
  for n in s n c; do ip netns add $n; ns $n ip link set lo up; done
  ip link add wan netns s type veth peer name out netns n; ip link add in netns n type veth peer name e netns c
  ns s ip addr add $A1/24 dev wan; ns s ip addr add $A2/24 dev wan; ns s ip link set wan up
  ns n ip addr add 198.51.100.100/24 dev out; ns n ip addr add 10.9.0.1/24 dev in; ns n ip link set out up; ns n ip link set in up
  ns n sysctl -qw net.ipv4.ip_forward=1
  ns c ip addr add 10.9.0.2/24 dev e; ns c ip link set e up; ns c ip route add default via 10.9.0.1
  if [ "$1" = nat ]; then ns n iptables -t nat -A POSTROUTING -o out -j MASQUERADE; else ns s ip route add 10.9.0.0/24 via 198.51.100.100; fi
  ns s nft -f - <<N
table inet cnt {
 counter to_a2 {
 }
 counter from_a1 {
 }
 counter from_a2 {
 }
 chain i {
  type filter hook prerouting priority -300; policy accept;
  ip daddr $A2 meta l4proto udp counter name "to_a2"
 }
 chain o {
  type filter hook postrouting priority 300; policy accept;
  ip saddr $A1 meta l4proto udp counter name "from_a1"
  ip saddr $A2 meta l4proto udp counter name "from_a2"
 }
}
N
}
cnt() { ns s nft list counter inet cnt "$1" | grep -oE 'packets [0-9]+' | cut -d' ' -f2; }
SK=$(awg genkey); SP=$(awg pubkey <<<"$SK"); CK=$(awg genkey); CP=$(awg pubkey <<<"$CK")
MASK=$'Jc = 4\nJmin = 40\nJmax = 70\nS1 = 30\nS2 = 40\nH1 = 1234567\nH2 = 2345678\nH3 = 3456789\nH4 = 4567890'
serve() {   # $1 = go | fixed | kernel
  local m="$MASK" t=awg i=srv0
  case $1 in
    go) ns s "$B/amneziawg-go" -f $i >/tmp/srv.log 2>&1 & ;;
    fixed) ns s "$B/amneziawg-go-fixed" -f $i >/tmp/srv.log 2>&1 & ;;
    kernel) ns s ip link add $i type wireguard; m=; t=wg ;;
  esac
  sleep 1
  printf '[Interface]\nPrivateKey = %s\nListenPort = %s\n%s\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.77.0.2/32\n' "$SK" $P "$m" "$CP" > /tmp/s.conf
  ns s $t setconf $i /tmp/s.conf && ns s ip addr add 10.77.0.1/24 dev $i && ns s ip link set $i up
}
call() {    # $1 = go | kernel (вид сервера), $2 = адрес, $3 = порт
  local m="$MASK" t=awg i=cli0
  if [ "$1" = kernel ]; then ns c ip link add $i type wireguard; m=; t=wg; else ns c "$B/amneziawg-go" -f $i >/tmp/cli.log 2>&1 & sleep 1; fi
  printf '[Interface]\nPrivateKey = %s\n%s\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.77.0.0/24\nEndpoint = %s:%s\nPersistentKeepalive = 5\n' "$CK" "$m" "$SP" "$2" "$3" > /tmp/c.conf
  ns c $t setconf $i /tmp/c.conf && ns c ip addr add 10.77.0.2/24 dev $i && ns c ip link set $i up
  local ok=0; for _ in $(seq 1 20); do ns c ping -c1 -W1 10.77.0.1 >/dev/null 2>&1 && ok=$((ok+1)); [ $ok -ge 3 ] && break; done
  echo $ok
}
one() {     # $1 имя, $2 nat|open, $3 сервер, $4 адрес, $5 порт, $6 правило nft (пусто — нет), $7 ждём yes|no
  down; up "$2"; serve "$3"
  [ -n "$6" ] && ns s nft -f - <<N
table ip fix {
 chain pre {
  type nat hook prerouting priority -100; policy accept;
  $6
 }
}
N
  [ $? = 0 ] || echo "FAIL nft rule for: $1"
  local k=go; [ "$3" = kernel ] && k=kernel
  local ok; ok=$(call $k "$4" "$5" | tail -1); local got=no; [ "${ok:-0}" -ge 3 ] && got=yes
  echo "RESULT $([ $got = "$7" ] && echo AS-EXPECTED || echo UNEXPECTED) | $1 | connected=$got | to second=$(cnt to_a2) from main=$(cnt from_a1) from second=$(cnt from_a2)"
}
uname -r
one "go, main address, NAT (control)"            nat  go     $A1 $P "" yes
one "go, SECOND address, NAT"                    nat  go     $A2 $P "" no
one "go, SECOND address, no NAT in between"      open go     $A2 $P "" yes
one "go with one line fixed, SECOND, NAT"        nat  fixed  $A2 $P "" yes
one "kernel WireGuard, SECOND, NAT (control)"    nat  kernel $A2 $P "" yes
one "go, SECOND, NAT, dnat to the main address"  nat  go     $A2 $P "ip daddr $A2 udp dport $P dnat to $A1" yes
one "go, SECOND and its own port 45000, dnat"    nat  go     $A2 45000 "ip daddr $A2 udp dport 45000 dnat to $A1:$P" yes
one "go, main and its own port 45000, dnat"      nat  go     $A1 45000 "ip daddr $A1 udp dport 45000 dnat to $A1:$P" yes
one "go, SECOND, own port, dnat to :port only"   nat  go     $A2 45000 "ip daddr $A2 udp dport 45000 dnat to :$P" no
one "kernel, SECOND, own port, dnat to main"     nat  kernel $A2 45000 "ip daddr $A2 udp dport 45000 dnat to $A1:$P" yes
down

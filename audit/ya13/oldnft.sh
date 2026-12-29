#!/bin/bash
# round 2: what stands on the host with that table loaded: the service's own ExecStartPre lines, fail2ban, nftables.service, Docker
set -u
D=$(mktemp -d); chmod 755 "$D"; python3 audit/ya13/oldnft.py "$D" || exit 1
docker build -q -t newnft - <<X
FROM alpine:3.25
RUN apk add --no-cache nftables
X
for i in debian:11 debian:12 ubuntu:22.04; do
  docker build -q -t "old-${i/:/-}" - <<X >/dev/null || echo "RESULT $i image FAILED"
FROM $i
RUN apt-get update -qq && apt-get install -y -qq nftables iptables ufw fail2ban >/dev/null 2>&1
X
done
cat >"$D/unit.sh" <<'X'
nft list table ip awgr >/dev/null 2>&1; echo "list table rc=$?"
sh -c 'nft list table ip awgr >/dev/null 2>&1 && { echo "unit: the rules stand"; exit 0; }; [ -f "$0" ] && nft -f "$0" && { echo "unit: the file BEFORE THE PANEL is loaded over the rules"; exit 0; }; echo "unit: NOT STARTED"; exit 1' /d/hold.nft; echo "unit rc=$?"
X
cat >"$D/f2b.sh" <<'X'
nft add table inet f2b-table; nft add chain inet f2b-table f2b-chain '{ type filter hook input priority -1; }'; echo "f2b start rc=$?"
nft add set inet f2b-table addr-set-sshd '{ type ipv4_addr; }'; nft add rule inet f2b-table f2b-chain tcp dport 22 ip saddr @addr-set-sshd reject; echo "f2b rule rc=$?"
nft add element inet f2b-table addr-set-sshd '{ 203.0.113.5 }'; echo "f2b ban rc=$?"
nft -a list chain inet f2b-table f2b-chain >/dev/null; echo "f2b stop (list chain) rc=$?"
X
printf 'nft list ruleset >/tmp/save; echo "save rc=$?"; printf "flush ruleset\ntable inet filter { chain input { type filter hook input priority 0; } }\n" | nft -f -; echo "nftables.service (flush + load) rc=$?"\n' >"$D/svc.sh"
printf 'iptables -A INPUT -p tcp --dport 22 -j ACCEPT; echo "iptables ($(iptables --version)) rc=$?"; iptables -S >/dev/null; echo "iptables -S rc=$?"; iptables-restore --help >/dev/null 2>&1\n' >"$D/ipt.sh"
for i in debian:11 debian:12 ubuntu:22.04; do for f in plain shared fixed; do for s in unit f2b ipt svc; do
  docker rm -f ns >/dev/null 2>&1; docker run -d --name ns --cap-add NET_ADMIN -v "$D:/d:ro" newnft sleep 900 >/dev/null; docker exec ns nft -f /d/$f.nft
  docker run --rm --network container:ns --cap-add NET_ADMIN --cap-add NET_RAW -v "$D:/d:ro" "old-${i/:/-}" bash -c "bash /d/$s.sh" 2>&1 | tr '\n' ';' | sed "s#^#RESULT $i | $f | $s | #"; echo
done; done; done

# таблица соединений ядра: предел у каждой сети свой? (ядро 6.18)
P=/proc/sys/net/netfilter/nf_conntrack_max
was=$(cat $P); echo "kernel $(uname -r): host max $was"
echo 8192 > $P
unshare -n bash -c 'nft add table ip t; nft "add chain ip t p { type filter hook prerouting priority 0; }"; nft "add rule ip t p ct state new counter"; echo $$ >/tmp/ctns.pid; sleep 60' &
sleep 1; n=$(cat /tmp/ctns.pid)
rd(){ nsenter -t $n -n -m cat $P 2>/dev/null || nsenter -t $n -n sh -c "mount -t proc proc /mnt 2>/dev/null; cat $P"; }
echo "child made while the host had 8192: child sees $(nsenter -t $n -n cat $P)"
echo 65536 > $P
echo "host raised to 65536: host $(cat $P), child $(nsenter -t $n -n cat $P)"
nsenter -t $n -n ls -l $P
unshare -n cat $P | sed 's/^/a child made after the raise: /'
echo $was > $P; kill %1 2>/dev/null; kill $n
echo "--- a container made while the host had 8192, the host raised later: how many connections fit in its network"
W2=$(cat $P); echo 8192 > $P
docker run -d --name ctm --privileged alpine:3 sh -c 'apk add -q nftables python3; nft add table ip t; nft "add chain ip t p { type filter hook output priority 0; }"; nft "add rule ip t p ct state new counter"; sleep 600' >/dev/null; sleep 25
echo "in the container before: $(docker exec ctm cat $P)"; echo 65536 > $P
echo "after the raise: host $(cat $P), container $(docker exec ctm cat $P)"
docker exec ctm python3 -c "
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); n=0; e=0
for a in range(1,60):
  for p in range(1,400):
    try: s.sendto(b'x',('198.18.0.%d'%a,p+1000)); n+=1
    except OSError: e+=1
print('sent',n,'refused',e,'count',open('/proc/sys/net/netfilter/nf_conntrack_count').read().strip())"
dmesg | grep -c "table full" ; echo $W2 > $P; docker rm -f ctm >/dev/null

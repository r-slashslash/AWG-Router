#!/usr/bin/env bash
# ВРЕМЕННЫЙ стенд проверки Я, часть 11б: две машины Ubuntu 24.04 в QEMU — «здесь» 198.51.100.5 и «за границей» 198.51.100.44 — на мосту
# машины GitHub. Root. PANEL_REF — образ ветки в ghcr.io. Код и установщик раздаёт машина: http://198.51.100.1:8000.
set -eu
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"; W=/root/road; mkdir -p $W/www; cd $W
apt-get update -qq; apt-get install -y -qq qemu-system-x86 qemu-utils cloud-image-utils tcpdump sshpass >/dev/null
ip link add vbr type bridge; ip addr add 198.51.100.1/24 dev vbr; ip link set vbr up
sysctl -qw net.ipv4.ip_forward=1
up=$(ip -4 route show default | awk '{print $5; exit}')
iptables -t nat -I POSTROUTING -s 198.51.100.0/24 -o "$up" -j MASQUERADE
for c in FORWARD DOCKER-USER; do iptables -w -I $c -i vbr -j ACCEPT; iptables -w -I $c -o vbr -j ACCEPT; done
curl -fsSL --retry 3 -o base.img https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img
[ -f key ] || ssh-keygen -q -t ed25519 -N '' -f key
i=1
for v in here:198.51.100.5 abroad:198.51.100.44; do
  n=${v%%:*}; ip=${v#*:}; mac=52:54:00:11:22:0$i
  qemu-img create -q -f qcow2 -b base.img -F qcow2 $n.img 20G
  cat >ud-$n <<EOF
#cloud-config
hostname: $n
disable_root: false
ssh_authorized_keys: ["$(cat key.pub)"]
users: [{name: root, ssh_authorized_keys: ["$(cat key.pub)"]}]
EOF
  printf 'instance-id: %s\nlocal-hostname: %s\n' $n $n >md-$n
  cat >nc-$n <<EOF
version: 2
ethernets:
  e0: {match: {macaddress: "$mac"}, set-name: eth0, addresses: [$ip/24], routes: [{to: default, via: 198.51.100.1}], nameservers: {addresses: [8.8.8.8, 1.1.1.1]}}
EOF
  cloud-localds -N nc-$n seed-$n.img ud-$n md-$n
  ip tuntap add tap$i mode tap; ip link set tap$i master vbr up
  nohup qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 3072 -drive file=$n.img,if=virtio -drive file=seed-$n.img,if=virtio,format=raw \
    -netdev tap,id=n,ifname=tap$i,script=no,downscript=no -device virtio-net-pci,netdev=n,mac=$mac -display none -serial file:serial-$n.log >qemu-$n.log 2>&1 &
  i=$((i+1))
done
d=$(mktemp -d); mkdir $d/awg-router; git -c safe.directory='*' -C "$SRC" archive HEAD | tar -x -C $d/awg-router; rm -rf $d/awg-router/audit
echo "PANEL_IMAGE=$PANEL_REF" >$d/awg-router/IMAGES; tar -czf www/awg-router.tar.gz -C $d awg-router; cp $d/awg-router/install.sh www/; rm -rf $d
(cd www && nohup python3 -m http.server 8000 --bind 198.51.100.1 >/dev/null 2>&1 &)
for ip in 198.51.100.5 198.51.100.44; do
  for t in $(seq 90); do ssh -i key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=3 -o LogLevel=ERROR root@$ip 'cloud-init status --wait >/dev/null 2>&1; . /etc/os-release; echo "$PRETTY_NAME $(uname -r) $(nproc) vCPU"' && break; sleep 3; done
  # внешний адрес этих машин — общий с машиной GitHub: спросить его негде, и установщик берёт адрес самой машины, как на обычном сервере
  ssh -i key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR root@$ip 'echo "127.0.0.1 api.ipify.org ifconfig.me ipv4.icanhazip.com" >>/etc/hosts'
done
# клиент: свой участок сети с «домашним» адресом
ip netns add cl; ip link add clh type veth peer name eth0 netns cl; ip addr add 5.45.100.1/24 dev clh; ip link set clh up
ip -n cl link set lo up; ip -n cl addr add 5.45.100.2/24 dev eth0; ip -n cl addr add 5.45.100.3/24 dev eth0; ip -n cl link set eth0 up; ip -n cl route add default via 5.45.100.1
iptables -t nat -I POSTROUTING -s 5.45.100.0/24 -o "$up" -j MASQUERADE
for c in FORWARD DOCKER-USER; do iptables -w -I $c -i clh -j ACCEPT; iptables -w -I $c -o clh -j ACCEPT; done
mkdir -p bin /etc/netns/cl; echo "nameserver 8.8.8.8" >/etc/netns/cl/resolv.conf
for s in awg-go awg-tools wg-tools; do docker build -q --target $s -t e2e-$s "$SRC" >/dev/null; c=$(docker create e2e-$s); docker cp $c:/out/. bin/; docker rm $c >/dev/null; done; ls bin
modprobe wireguard

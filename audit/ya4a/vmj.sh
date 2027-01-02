#!/bin/bash
# ВРЕМЕННЫЙ стенд исправлений Я, чат 4а: Jmin больше Jmax у модуля ядра AmneziaWG. Ядро и модуль этой машины — в QEMU, чтобы было видно, что с ними стало.
set -u
W=/tmp/vmj; sudo rm -rf $W; mkdir -p $W/i/{bin,lib,mod,proc,sys,dev,etc,run,tmp,usr/bin}
sudo apt-get install -y -qq busybox-static qemu-system-x86 cpio >/dev/null 2>&1
cp /bin/busybox $W/i/bin/busybox
id=$(docker create awgr-lab true); docker cp -L $id:/usr/bin/awg $W/i/bin/awg; docker cp -L $id:/lib/ld-musl-x86_64.so.1 $W/i/lib/; docker rm $id >/dev/null
cp "$(readlink -f "$(command -v ip)")" $W/i/bin/ip; for l in $(ldd "$(readlink -f "$(command -v ip)")" | grep -oE '/[^ ]+'); do mkdir -p $W/i$(dirname $l); cp -L $l $W/i$l; done
n=0
for m in $(sudo modprobe --show-depends amneziawg | awk '$1=="insmod"{print $2}'); do n=$((n+1)); f=$W/i/mod/$(printf %02d $n).ko; case $m in *.zst) zstd -dqf $m -o $f;; *.xz) xz -dc $m >$f;; *) sudo cat $m >$f;; esac; done
echo "modules: $(ls $W/i/mod | wc -l), kernel $(uname -r), module $(cat /sys/module/amneziawg/version)"
cat >$W/i/init <<'INIT'
#!/bin/busybox sh
/bin/busybox --install -s /usr/bin 2>/dev/null; export PATH=/bin:/usr/bin
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
for m in /mod/*.ko; do insmod $m 2>/dev/null; done
set -- $(cat /proc/cmdline | tr ' ' '\n' | sed -n 's/^J=//p' | tr , ' ')
ip link set lo up; ip link add d0 type dummy; ip addr add 192.0.2.1/24 dev d0; ip link set d0 up
if [ "$3" = srv ]; then        # свой сервер: файл с Jmin больше Jmax, клиент исправный; клиент пропал (телефон без сети), а ему шлют
  A=$(awg genkey); B=$(awg genkey)
  printf '[Interface]\nPrivateKey = %s\nListenPort = 51820\nJc = 4\nJmin = %s\nJmax = %s\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.8.0.2/32\n' "$A" $1 $2 "$(echo $B | awg pubkey)" >/tmp/s
  printf '[Interface]\nPrivateKey = %s\nJc = 4\nJmin = 40\nJmax = 70\n\n[Peer]\nPublicKey = %s\nEndpoint = 127.0.0.1:51820\nAllowedIPs = 10.8.0.0/24\nPersistentKeepalive = 1\n' "$B" "$(echo $A | awg pubkey)" >/tmp/c
  ip link add s0 type amneziawg; awg setconf s0 /tmp/s; echo "setconf code $?"; ip addr add 10.8.0.1/24 dev s0; ip link set s0 up; echo "up code $?"
  ip link add c0 type amneziawg; awg setconf c0 /tmp/c; ip link set c0 up; sleep 4
  echo "code: handshake at the server $(awg show s0 latest-handshakes | awk '{print ($2>0)}')"; ip link del c0
  for i in $(seq 1 40); do ping -c1 -W1 10.8.0.2 >/dev/null 2>&1; sleep 0.3; [ $((i%10)) = 0 ] && echo "alive $i, code sent $(cat /sys/class/net/lo/statistics/tx_packets)"; done
  echo FINISHED; poweroff -f
fi
ip link add t0 type amneziawg && echo "interface made"
printf '[Interface]\nPrivateKey = %s\nJc = 4\nJmin = %s\nJmax = %s\n\n[Peer]\nPublicKey = %s\nEndpoint = 192.0.2.2:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n' "$(awg genkey)" $1 $2 "$(awg genkey | awg pubkey)" >/tmp/c
awg setconf t0 /tmp/c; echo "setconf code $?"; ip addr add 10.1.0.2/32 dev t0; ip link set t0 up; echo "up code $?"
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do sleep 1; echo "alive $i, sent $(cat /sys/class/net/d0/statistics/tx_packets)"; done
echo FINISHED; poweroff -f
INIT
chmod +x $W/i/init; (cd $W/i && find . | cpio -o -H newc 2>/dev/null | gzip) >$W/initrd
sudo cp /boot/vmlinuz-$(uname -r) $W/k; sudo chmod a+r $W/k
for J in ${VMJ:-40,70 40,0 71,70 900,70 70,40 40,70,srv 71,70,srv 900,70,srv}; do
  echo "RESULT === Jmin,Jmax = $J"
  sudo timeout 120 qemu-system-x86_64 -enable-kvm -cpu host -m 512 -smp 1 -nographic -no-reboot -kernel $W/k -initrd $W/initrd -append "console=ttyS0 quiet loglevel=7 panic=3 oops=panic J=$J" 2>&1 | tr -d '\r' | grep -aE "interface made|code|alive (1|5|10|12|20|30|40),|FINISHED|BUG|Oops|RIP|panic|Call Trace|amneziawg|general protection|overflow|lockup|stall" | head -25 | cut -c1-200 | sed 's/^/RESULT   /'
done
echo "RESULT === the module's source"; sudo grep -rnE "jmin|jmax|junk_packet" /usr/src/amneziawg-*/ --include=*.c --include=*.h | grep -v "^.*uapi" | head -50 | sed 's#^/usr/src/##' | cut -c1-220 | sed 's/^/RESULT   /'

#!/usr/bin/env bash
# ВРЕМЕННЫЙ стенд на тестовом VPS (1 vCPU): всё в своих сетевых пространствах, систему не меняет; модули и файлы — как были
R=/tmp/s31root; lsmod | awk 'NR>1{print $1}' | sort >/tmp/s31.mods
modprobe -a tcp_bbr ifb sch_htb sch_fq_codel act_mirred cls_matchall sch_netem wireguard nft_tproxy nft_socket
bash audit/s31/job.sh "$1"; rc=$?
for n in s31c s31r s31p s31s; do ip netns del $n 2>/dev/null; done; sleep 1
for m in "$R$PWD" "$R/tmp/s31" "$R/proc"; do mountpoint -q "$m" && umount "$m"; done
if grep -q " $R" /proc/mounts; then echo "still mounted: left alone"; else rm -rf --one-file-system /tmp/s31root /tmp/s31; fi
docker image rm -f "$1" >/dev/null 2>&1
for i in 1 2 3; do lsmod | awk 'NR>1{print $1}' | sort | comm -13 /tmp/s31.mods - | while read -r m; do rmmod "$m" 2>/dev/null; done; done
echo "left modules: $(lsmod | awk 'NR>1{print $1}' | sort | comm -13 /tmp/s31.mods - | tr '\n' ' ')"; rm -f /tmp/s31.mods
echo "left netns: $(ip netns list | tr '\n' ' ')"; df -h / | tail -1; exit $rc

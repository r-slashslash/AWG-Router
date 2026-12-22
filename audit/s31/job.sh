#!/usr/bin/env bash
# ВРЕМЕННЫЙ стенд: rootfs образа — папкой, инструменты — из него, own.py — Python образа панели (musl, как у людей)
set -e
R=/tmp/s31root; mkdir -p "$R" /tmp/s31
id=$(docker create "$1" true); docker export "$id" | tar -x -C "$R"; docker rm "$id" >/dev/null
mkdir -p "$R/$PWD" "$R/tmp/s31"; mount --bind "$PWD" "$R/$PWD"; mount --bind /tmp/s31 "$R/tmp/s31"; mount -t proc proc "$R/proc"
cp "$R/usr/local/bin/nt" /tmp/s31/
if [ "$ONECPU" = 1 ]; then for c in /sys/devices/system/cpu/cpu[1-9]*/online; do echo 0 >"$c" || echo "no offline $c"; done; fi
[ -n "$SYSMEM" ] && { sysctl -qw net.ipv4.tcp_mem="$SYSMEM"; sysctl net.ipv4.tcp_mem; }
nproc; lscpu | grep 'Model name'; uname -r; free -m | head -2; "$R/usr/local/bin/python3" -V 2>/dev/null || chroot "$R" python3 -V
if ! command -v wg >/dev/null; then mkdir -p /tmp/s31/bin; printf '#!/bin/sh\nexec chroot %s /usr/bin/wg "$@"\n' "$R" >/tmp/s31/bin/wg; chmod +x /tmp/s31/bin/wg; export PATH=/tmp/s31/bin:$PATH; fi
export OWNPY="chroot $R /usr/local/bin/python3"
python3 ${STAND:-audit/s31/stand.py} || { tail -n 20 /tmp/s31/*.log; exit 1; }
grep -h PARTS /tmp/s31/new.log /tmp/s31/sni.log | head -4000
for f in /tmp/s31/*.log; do echo "== $f"; sort "$f" | uniq -c | sort -rn | head -5; done

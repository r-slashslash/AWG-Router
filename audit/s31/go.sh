#!/bin/bash
# песочница: стенд целиком здесь. Переменные — как у stand.py
cd /home/claude/s31e/b; export PATH=$PWD/tools:$PATH CODE=${CODE:-/home/claude/awg-router} WIRE=$PWD/wire NT=$PWD/nt WORK=/tmp/s31 NOTC=1 PYTHONDONTWRITEBYTECODE=1
mkdir -p /tmp/s31; rm -f /tmp/s31/*.log
timeout ${T:-500} python3 stand.py
for f in /tmp/s31/{new,own,cli,proxy}.log; do [ -s $f ] && { echo "== $f"; sort $f | uniq -c | sort -rn | head -12; }; done; true

#!/bin/bash
# speed.sh — замер в своей новой папке; переменные — как у stand.py
cd /tmp/s31/audit/s31
export PATH=$PWD/tools:$PATH WIRE=$PWD/wire NT=$PWD/nt NOTC=1 PYTHONDONTWRITEBYTECODE=1 ALONE=1 CODE=/home/claude/awg-router
WORK=$(mktemp -d /tmp/s31w.XXXXXX); export WORK
timeout 560 python3 hand.py 2>&1 | grep "RESULT\|group\|Error\|error" | sed 's/RESULT //' > "$WORK/out.txt"
python3 - "$WORK/out.txt" <<'P'
import sys, json
for l in open(sys.argv[1]):
    try: d = json.loads(l)
    except ValueError: print(l.strip()); continue
    skip = ("tag", "prog", "scn")
    print(f"{d['prog']:11} {d['scn']:13}", " ".join(f"{k}={v}" for k, v in d.items() if k not in skip))
P
for f in "$WORK"/{sni,new,cli,proxy}.log; do [ -s "$f" ] && { echo "== $f"; sort "$f" | uniq -c | sort -rn | head -5; }; done; true

#!/usr/bin/env bash
# Часы самой машины: другие даты, край суток и года, часы, которые каждые 20 с возвращаются на 23:59:50. Время потом — назад.
set -u
PYX=$(which python); D="$PYX -B audit/ya13b/drive.py"
off() { python3 -c "import time;print(time.time()-time.monotonic())"; }
OFF=$(off)
back() { sudo date -s "@$(python3 -c "import time;print(int(time.monotonic()+$OFF))")" >/dev/null; }
trap back EXIT
sudo timedatectl set-ntp false 2>/dev/null; sudo systemctl stop chrony systemd-timesyncd 2>/dev/null
run() { # $1 имя, $2 дата, $3 пояс
  sudo date -s "$2" >/dev/null; echo "== $1: $(date -u)"
  sudo env PATH="$PATH" TZ="${3:-UTC}" YAJ=8 YACOND=load $D flake 0 1 1 2>&1 | cut -c1-700; sudo mv /w/out/flake-0.jsonl "/w/out/clock-$1.jsonl"
  back; sleep 45; echo "   назад: $(date -u)"
}
run day "2026-12-30 23:59:40 UTC"
run year "2026-12-31 23:59:40 UTC"
run jan31 "2027-01-31 12:00:00 UTC"
run dst "2027-03-28 00:59:40 UTC" Europe/Berlin
run leap "2028-02-29 12:00:00 UTC"
run sg "2026-12-31 15:59:40 UTC" Asia/Singapore
( while :; do sudo date -s "2026-12-31 23:59:50 UTC" >/dev/null; sleep 20; done ) & L=$!
sudo env PATH="$PATH" YAJ=6 YACOND=load $D flake 0 1 1 2>&1 | cut -c1-700; kill $L; back
echo "== край суток раз в 20 с — выше"

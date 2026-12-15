#!/usr/bin/env bash
# A new install of this code (tests/e2e/restart.sh's way), then what the Server tab sees after every Save.
set -uo pipefail
MODE="${1:?mode}"; DIR=/opt/awg-router; SRC="$(cd "$(dirname "$0")/../.." && pwd)"; L=/tmp/e2e-logs; mkdir -p "$L" "$DIR"
. "$SRC/tests/e2e/secrets.sh"
tar -C "$SRC" --exclude=.git --exclude=audit -cf - . | tar -C "$DIR" -xf -
AWGR_INSTALL="$MODE" AWGR_ACCESS=ssh AWGR_ENGINE=go bash "$DIR/install.sh" </dev/null >"$L/install.log" 2>&1; rc=$?
hide_secrets "$DIR"; tail -n 12 "$L/install.log"; [ "$rc" = 0 ] || { echo "RESULT FAIL install $rc"; exit 1; }
envget() { grep -E "^$1=" "$DIR/.env" | tail -1 | cut -d= -f2-; }
sleep 5
echo "RESULT cores: host $(nproc) lscpu $(grep -c ^processor /proc/cpuinfo); panel container: $(docker exec awg-router python3 -c 'import os;print(os.cpu_count(), os.process_cpu_count(), open("/proc/loadavg").read().strip())'); host loadavg $(cat /proc/loadavg)"
docker run --rm --cpus 0.5 --cpuset-cpus 0 --entrypoint python3 "$(docker inspect -f '{{.Image}}' awg-router)" -c 'import os;print("RESULT a container limited to one CPU: cpu_count", os.cpu_count(), "process_cpu_count", os.process_cpu_count())'
if [ "${STAGE:-tab}" = api ]; then python3 "$SRC/audit/ch2b2/sw.py" "http://127.0.0.1:$(envget PANEL_PORT)$(envget PANEL_BASE_PATH)/api/" "$(envget PANEL_PASSWORD)"; fi
python3 -m venv /tmp/pwv && /tmp/pwv/bin/pip -q install playwright 2>&1 | tail -1
/tmp/pwv/bin/python "$SRC/audit/ch2b2/tab.py" "http://127.0.0.1:$(envget PANEL_PORT)$(envget PANEL_BASE_PATH)/" "$(envget PANEL_PASSWORD)" "$MODE"
echo "RESULT end $MODE rc=$?"

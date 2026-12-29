#!/usr/bin/env bash
# ВРЕМЕННЫЙ стенд проверки Я, часть 8б, на тестовом VPS в России (1 vCPU, 1 ГБ): шаги поверх audit/vps25/vps.sh (его функции — без его «case»).
#   sudo bash audit/ya8b/vps8.sh own <шаг> [аргументы]
#   web      — сколько отвечает каждый сайт, который нужен установщику и панели (по 10 раз)
#   readme   — установка 1.26.0 ровно командой README: $3 container | host
#   old      — $3 ссылка на образ с номером 1.25.9: архив кода ветки с этим номером (для кнопки «Обновить» есть «новая» версия)
#   upd      — $3 метка, $4 архив (old | branch | rel), $5 версия: обновление с замером и с «грязной» памятью (сколько не дошло до диска)
#   btn      — кнопка «Обновить»: $3 branch | real (настоящий GitHub), $4 версия, которая должна получиться
#   stop     — сколько останавливается и запускается панель
#   mid      — $3 слова журнала: через 60 с само — `awg-router update`, на этих словах — перезагрузка сервера
#   aftermid — после такой перезагрузки: кто работает, целы ли файлы образа, та же команда
#   killed   — панель убита и убрана, правила остались: tests/e2e/cleanup.sh и что после неё лежит
set -uo pipefail
H8="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; V25="$H8/../vps25"
sed -n '1,/^case "$STEP" in$/p' "$V25/vps.sh" | sed '$d' >"$V25/fns8.sh"
# shellcheck source=/dev/null
. "$V25/fns8.sh"
SAMP='
import re, sys, time
log, out = sys.argv[1], sys.argv[2]
seen, t0 = 0, time.time()
def mem():
    d = {}
    for ln in open("/proc/meminfo"):
        k, v = ln.split(":"); d[k] = int(v.split()[0])
    return d["Dirty"] + d["Writeback"], d["MemAvailable"], d["SwapFree"]
with open(out, "a") as o:
    while time.time() - t0 < 3600:
        d = mem(); t = time.time()
        print(f"M {t:.1f} {d[0]} {d[1]} {d[2]}", file=o, flush=True)
        try:
            ls = [re.sub(r"\x1b\[[0-9;]*m", "", x) for x in open(log, errors="replace").read().split("\n")[:-1]]
        except OSError:
            ls = []
        for x in ls[seen:]:
            print(f"L {t:.1f} {x.strip()[:90]}", file=o, flush=True)
        seen = len(ls); time.sleep(0.5)
'
dirtysum() { python3 - "$1" "$2" <<'PY'
import sys
M, L = [], []
for ln in open(sys.argv[1]):
    k, t, rest = ln.rstrip("\n").split(" ", 2)
    (M if k == "M" else L).append((float(t), rest))
M = [(t, *map(int, r.split())) for t, r in M]
if not M: sys.exit()
t0 = M[0][0]
print(f"RESULT own {sys.argv[2]}: steps: " + " | ".join(f"+{t - t0:.0f}s {x[:46]}" for t, x in L if x and x[0] in "▸✓!✗" or "ready" in x)[:900])
print(f"RESULT own {sys.argv[2]}: memory available min {min(m[2] for m in M) // 1024} MB, not yet on the disk max {max(m[1] for m in M) // 1024} MB")
done = [t for t, x in L if "Done" in x]
for t in done[:3]:
    after = [m for m in M if m[0] >= t]
    if not after: continue
    low = next((m[0] for m in after if m[1] < 2048), None)
    print(f"RESULT own {sys.argv[2]}: at «Done» (+{t - t0:.0f}s) not on the disk {after[0][1] // 1024} MB; under 2 MB after {'—' if low is None else round(low - t)}s")
PY
}
u8() { # $1 метка, $2 адрес архива, $3 версия
  rm -f "$L/dirty-$1.log" "$L/update-$1.log"; python3 -c "$SAMP" "$L/update-$1.log" "$L/dirty-$1.log" >/dev/null 2>&1 & local sp=$!
  upd "$1" "$2" "$3"; local rc=$?; kill "$sp" 2>/dev/null; dirtysum "$L/dirty-$1.log" "$1" | noip; return $rc
}
arch() { case "$1" in rel) echo "$REL_URL" ;; *) echo "file://$P/$1.tgz" ;; esac; }
zero() { # $1 метка: файлы образа из одних нулей или пустые
  docker run --rm --network none --entrypoint python3 awg-router:latest -c 'import os
n = z = 0
for d, ds, fs in os.walk("/"):
    ds[:] = [x for x in ds if os.path.join(d, x) not in ("/proc", "/sys", "/dev")]
    for f in fs:
        p = os.path.join(d, f)
        if os.path.islink(p) or not os.path.isfile(p): continue
        n += 1
        b = open(p, "rb").read()
        if p.startswith("/opt/awg-router") and (not b or not b.strip(b"\0")): z += 1; print("Z", len(b), p)
print("N", n, z)' >"$L/zero.txt" 2>&1; res "$1: files in the image: $(tail -n 1 "$L/zero.txt" | cut -c1-160); empty: $(grep '^Z' "$L/zero.txt" | head -5 | tr '\n' ' ' | cut -c1-240)"; }
case "$STEP" in
web)
  python3 - <<'PY' | noip
import subprocess, statistics as st
R = "r-slashslash/AWG-Router"
U = {"github.com releases/latest (page)": ["-L", f"https://github.com/{R}/releases/latest"], "github.com archive": ["-L", f"https://github.com/{R}/releases/latest/download/awg-router.tar.gz"],
     "github.com archive .sha256": ["-L", f"https://github.com/{R}/releases/latest/download/awg-router.tar.gz.sha256"], "api.github.com latest": [f"https://api.github.com/repos/{R}/releases/latest"],
     "raw.githubusercontent.com install.sh": [f"https://raw.githubusercontent.com/{R}/main/install.sh"], "codeload.github.com": [f"https://codeload.github.com/{R}/tar.gz/refs/heads/main"],
     "ghcr.io/v2": ["https://ghcr.io/v2/"], "docker.io registry": ["https://registry-1.docker.io/v2/"], "api.ipify.org": ["https://api.ipify.org"], "ifconfig.me": ["https://ifconfig.me/ip"],
     "ipv4.icanhazip.com": ["https://ipv4.icanhazip.com"], "ppa.launchpadcontent.net": ["https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu/dists/"], "keyserver.ubuntu.com": ["https://keyserver.ubuntu.com/"],
     "api.telegram.org": ["https://api.telegram.org/"], "dl-cdn.alpinelinux.org": ["https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64/APKINDEX.tar.gz"], "pypi.org": ["https://pypi.org/simple/pip/"]}
for n, a in U.items():
    t, c = [], []
    for i in range(10):
        p = subprocess.run(["curl", "-4", "-s", "-o", "/dev/null", "-m", "30", "--connect-timeout", "15", "-w", "%{http_code} %{time_total}", *a], capture_output=True, text=True).stdout.split()
        c.append(p[0] if p else "?"); t.append(float(p[1]) if len(p) > 1 else 30.0)
    bad = sum(x in ("000", "?") or x[0] == "5" for x in c)
    print(f"RESULT own web: {n}: {10 - bad} of 10 answered; seconds min {min(t):.1f} median {st.median(t):.1f} max {max(t):.1f}; codes {sorted(set(c))}", flush=True)
PY
  ;;
readme)
  [ -e "$DIR" ] && { res "readme: $DIR exists - the VPS is not clean, stop"; exit 1; }
  ufw status 2>/dev/null | grep -E '^[0-9]+(/(udp|tcp))?' | awk '{print $1}' | sort -u >"$P/ufw-before"; echo "$3" >"$P/mode"; rm -f "$P/sport" "$P/wgc.conf"
  for k in 1 2 3; do
    t0=$(date +%s.%N); r0=$(rxb); d0=$(dused); mark "install 1.26.0 with the README's command ($3), try $k"; rm -f "$L/dirty-readme.log"
    python3 -c "$SAMP" "$L/install.log" "$L/dirty-readme.log" >/dev/null 2>&1 & sp=$!
    curl -fsSL https://raw.githubusercontent.com/r-slashslash/AWG-Router/main/install.sh | env AWGR_INSTALL="$3" AWGR_ACCESS=ssh bash >"$L/install.log" 2>&1; rc=$?; kill "$sp" 2>/dev/null; hide_secrets "$DIR" 2>/dev/null
    res "readme: try $k rc=$rc in $(since "$t0")s, rx $(mb $(( $(rxb) - r0 ))) MB, / used +$(( $(dused) - d0 )) MB: $(sed 's/\x1b\[[0-9;]*m//g' "$L/install.log" | grep -E '✗|ready|Could not' | tail -n 2 | tr '\n' '|' | cut -c1-300 | noip)"
    dirtysum "$L/dirty-readme.log" readme | noip; [ "$rc" = 0 ] && break; tail -n 6 "$L/install.log" | noip; sleep 20
  done
  t=$(wait_panel 1.26.0 300) && res "readme: the panel 1.26.0 sees the server (${t}s)" || { res "readme: FAIL the panel does not see the server"; exit 1; } ;;
old)
  t=$(mktemp -d); tar -xzf "$P/branch.tgz" -C "$t"; sed -i 's/^VERSION = .*/VERSION = "1.25.9"/' "$t/awg-router/app/version.py"; printf 'PANEL_IMAGE=%s\n' "$3" >"$t/awg-router/IMAGES"; tar -C "$t" -czf "$P/old.tgz" awg-router; rm -rf "$t"; res "old: the archive numbered 1.25.9 is ready" ;;
upd) u8 "$3" "$(arch "$4")" "$5"; [ "$5" = 1.26.0 ] || others "$3" ;;
btn)
  [ "$3" = real ] && systemctl unset-environment AWGR_SRC_URL || systemctl set-environment "AWGR_SRC_URL=$(arch "$3")"
  t=$(date +%s.%N); r=$(api POST update/check '{}'); res "btn $3: «Check» in $(since "$t")s: $(echo "$r" | cut -c1-200)"
  t0=$(date +%s.%N); mark "button $3"; python3 "$H8/../m6/y9poll.py" "http://127.0.0.1:$(envget PANEL_PORT)$(envget PANEL_BASE_PATH)/api/" "$(envget PANEL_PASSWORD)" 1500 run | sed -E "s#$(envget PANEL_BASE_PATH | head -c 60)#/<path>#g" | noip | tee "$L/btn-$3.log" | sed 's/^/sees: /'; t1=$(date +%s.%N); hide_secrets "$DIR"
  python3 - "$L/btn-$3.log" "$4" "$3" <<'PY'
import re, sys
rows = [(float(m.group(1)), m.group(2)) for ln in open(sys.argv[1]) if (m := re.match(r"t\+\s*([\d.]+) (.*)", ln))]
new = next((t for t, x in rows if x.startswith(f"panel {sys.argv[2]}") and "update=running" in x), None)
end = next((t for t, x in rows if "update=done" in x or "update=failed" in x), None)
gone = next((t for t, x in rows if x.startswith("no answer")), None)
print(f"RESULT own btn {sys.argv[3]}: the old panel gone at +{gone}s, the new one answers «running» at +{new}s, «done» at +{end}s: the page reloads for {'—' if None in (new, end) else round(end - new, 1)}s")
PY
  systemctl unset-environment AWGR_SRC_URL
  t=$(wait_panel "$4" 300) && res "btn $3: the panel $4 sees the server (${t}s): $(api GET state | jq_py 'json.dumps(d["version"])' | cut -c1-300)" || res "btn $3: FAIL the panel is $(ver)"
  t=$(wait_site2 120) && res "btn $3: the AmneziaWG client reaches SITE2 (${t}s); meanwhile $(gap "$L/probe.log" "$t0" "$t1" 3)" || res "btn $3: FAIL the AmneziaWG client does NOT reach SITE2"
  [ "$4" = 1.26.0 ] || others "btn $3"; disk "after btn $3" ;;
stop)
  for k in 1 2 3; do t=$(date +%s.%N); docker stop awg-router >/dev/null; a=$(since "$t"); c=$(docker inspect -f '{{.State.ExitCode}}' awg-router); t=$(date +%s.%N); docker start awg-router >/dev/null; w=$(wait_panel 1.27.0 200); res "stop $k: docker stop ${a}s, exit code $c (Docker waits 10 s); after the start the panel sees the server in $(since "$t")s"; sleep 5; done
  t=$(wait_site2 60) && res "stop: the AmneziaWG client reaches SITE2" || res "stop: FAIL the client does not reach SITE2" ;;
mid)
  cat >"$P/mid.sh" <<EOF
#!/bin/bash
export AWGR_SRC_URL=$(arch branch)
echo "\$(date +%s.%N) mid started" >>$L/marks.txt
setsid awg-router update </dev/null >$L/mid.log 2>&1 &
for i in \$(seq 1 3000); do sed 's/\x1b\[[0-9;]*m//g' $L/mid.log | tr '\n' ' ' | tr -s ' ' | grep -q -- '$3' && { echo "\$(date +%s.%N) mid: reboot at $3 after \$i looks" >>$L/marks.txt; systemctl reboot; exit; }; sleep 0.05; done
echo "\$(date +%s.%N) mid: the words were never seen, no reboot" >>$L/marks.txt
EOF
  chmod 755 "$P/mid.sh"; sitecnt "$L/seg-$(date +%s).json"; systemctl enable awgr25-probe.service >/dev/null 2>&1; date +%s.%N >"$P/mid-t0"; systemctl stop awgr25-mid.service awgr25-mid.timer >/dev/null 2>&1; systemctl reset-failed awgr25-mid.service >/dev/null 2>&1
  systemd-run --unit=awgr25-mid --on-active=60 --timer-property=AccuracySec=1s "$P/mid.sh" >/dev/null 2>&1 && res "mid: in 60 s an update starts, at «$3» the server reboots" ;;
aftermid)
  while [ "$(cut -d. -f1 /proc/uptime)" -lt 120 ]; do sleep 5; done; hide_secrets "$DIR"
  res "aftermid $3: $(grep 'mid' "$L/marks.txt" | tail -n 2 | cut -d' ' -f2- | tr '\n' '|'); up $(cut -d. -f1 /proc/uptime)s; the installer got to: $(sed 's/\x1b\[[0-9;]*m//g' "$L/mid.log" | grep -E '▸|✓|✗' | tail -n 2 | tr -s ' ' | tr '\n' '|' | noip)"
  res "aftermid $3: panel $(ver || echo NONE), containers $(docker ps -a --format '{{.Names}}={{.State}}' | grep -E 'awg|amnezia' | sort | tr '\n' ' '), marks $(ls "$DIR/data" | grep -E 'installing|pull|host-move|old-images' | tr '\n' ' ')"
  t=$(wait_site2 200) && res "aftermid $3: before anybody: the AmneziaWG client reaches SITE2 (${t}s)" || res "aftermid $3: before anybody: FAIL the AmneziaWG client does NOT reach SITE2"
  others "aftermid $3, before anybody"; zero "aftermid $3"
  u8 "again" "$(arch branch)" 1.27.0; others "aftermid $3, the same command again"; zero "aftermid $3, again" ;;
dead)  # контейнер без имени (Dead): что о нём говорит Docker и что с ним делает код панели, когда сервер AmneziaWG не работает
  curl -s --unix-socket /var/run/docker.sock 'http://localhost/containers/json?all=1' | python3 -c 'import json, sys
for c in json.load(sys.stdin):
    if not c.get("Names"): print("RESULT own dead: a container without a name: Names =", json.dumps(c.get("Names")), "State =", c.get("State"), "Image =", c.get("Image", "")[:60], "Status =", c.get("Status"))'
  res "dead: docker ps -a: $(docker ps -a --format '{{.ID}}|{{.Names}}|{{.Status}}' | grep '||' | tr '\n' ' ')"
  if docker container inspect awg-router >/dev/null 2>&1; then docker exec awg-router python3 -c 'from app import system
for f in (system.docker_containers, system.find_amnezia_container, system.recover_renamed):
    try: print("RESULT own dead:", f.__name__, "->", str(f())[:120])
    except Exception as e: print("RESULT own dead:", f.__name__, "->", type(e).__name__, str(e)[:120])
real = system.find_amnezia_container; system.find_amnezia_container = lambda: None
try: print("RESULT own dead: find_amnezia_any (the server is not running) ->", system.find_amnezia_any())
except Exception as e: print("RESULT own dead: find_amnezia_any (the server is not running) ->", type(e).__name__, str(e)[:120])' 2>&1 | tail -n 5; fi ;;
killed)
  mark "the panel killed"; docker kill awg-router >/dev/null; docker rm -f awg-router >/dev/null; docker rmi -f awg-router:latest >/dev/null 2>&1; systemctl stop awgr25-live.service >/dev/null 2>&1
  k8() { echo "nft $(nft list tables 2>/dev/null | grep awg | awk '{print $2":"$3}' | tr '\n' ' ')| iptables $({ iptables-save; ip6tables-save; } 2>/dev/null | grep -cE 'awgr|awg0|awgw0|awgs0') | links $(ip -o link | awk -F': ' '{print $2}' | cut -d@ -f1 | grep -E '^awg' | tr '\n' ' ')| rules $(ip rule | awk -F: '$1 >= 7000 && $1 < 21000 {print $1}' | tr '\n' ' ')| files $(ls /etc/modprobe.d/awg-router* /etc/sysctl.d/90-awg-router-panic.conf /etc/modules-load.d/amneziawg.conf /etc/systemd/system/awg* 2>/dev/null | tr '\n' ' ')| containers $(docker ps -a --format '{{.Names}}' | grep -E 'awg|amnezia' | tr '\n' ' ')| images $(docker images --format '{{.Repository}}' | grep -E 'awg|amnezia' | sort -u | tr '\n' ' ')"; }
  res "killed: before the clean-up: $(k8)"; bash "$SRC/tests/e2e/cleanup.sh" 2>&1 | tail -n 3 | noip; res "killed: after tests/e2e/cleanup.sh: $(k8)" ;;
*) echo "no such step: $STEP"; exit 1 ;;
esac

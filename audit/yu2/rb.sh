#!/usr/bin/env bash
# ВРЕМЕННЫЙ стенд проверки Ю, часть 2: настоящая перезагрузка тестового VPS (основа — audit/vps25/vps.sh: установка, клиент, уборка).
#   rb.sh prep | boot <dead|quick> | post <метка> | off
# dead  — при загрузке DNS самого сервера молчит 4 минуты (таблица yu_dead, сама уходит; перезагрузка её тоже снимает); серверы DNS — именами;
# quick — стояло «Вернуть всё напрямую», человек выбрал «Оставить правила» и тут же перезагрузил сервер (Ю2.03).
set -uo pipefail
P=/opt/awgr25; L=/var/lib/awgr25; DIR=/opt/awg-router
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
S1=203.0.113.80; DNSIP=77.88.8.8
HIF=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1)}')
HIP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}')
[ -n "$HIP" ] && echo "::add-mask::$HIP"
res() { printf 'RESULT %s\n' "$*" | sed -E "s/${HIP//./\\.}/<server>/g" | tee -a "$L/yu-results.txt"; }
api() { python3 -I "$P/rbapi.py" "$@"; }
case "$1" in
  prep)
    cp "$HERE/rbwatch.py" "$P/"
    cat >"$P/rbapi.py" <<'PY'
import http.cookiejar, json, sys, urllib.error, urllib.request
env = dict(x.rstrip("\n").split("=", 1) for x in open("/opt/awg-router/.env") if "=" in x and not x.startswith("#"))
base = f"http://127.0.0.1:{env['PANEL_PORT']}{env.get('PANEL_BASE_PATH', '')}/api/"
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), urllib.request.ProxyHandler({}))
def call(m, p, b=None):
    r = urllib.request.Request(base + p, method=m, headers={"Content-Type": "application/json"}, data=b.encode() if b else None)
    try:
        return op.open(r, timeout=180).read().decode()
    except urllib.error.HTTPError as e:
        return json.dumps({"http_error": e.code, "body": e.read()[:300].decode("utf-8", "replace")})
call("POST", "login", json.dumps({"password": env["PANEL_PASSWORD"]}))
print(call(*sys.argv[1:4]))
PY
    chmod 600 "$P/rbapi.py"
    lid=$(cat "$P/lid2")
    r=$(api PUT routing "{\"default\": \"block\", \"rules\": [{\"lists\": [\"$lid\"], \"outbound\": \"direct\"}]}"); res "routing: Default Block, SITE2 Direct: $(echo "$r" | grep -c http_error) refusals"
    r=$(api PUT server '{"client_dns": ["https://common.dot.dns.yandex.net/dns-query", "https://dns.google/dns-query"], "panel_dns": true, "panel_dns_enc": "doh", "confirm": true}')
    res "DNS servers by name: $(echo "$r" | grep -c http_error) refusals $(echo "$r" | grep http_error | cut -c1-200)"
    cat >"$P/yuboot.sh" <<PY
#!/bin/bash
[ -f $P/yu-on ] || exit 0
echo "\$(date +%s.%N) boot \$(cat $P/yu-on) uptime=\$(cut -d' ' -f1 /proc/uptime)" >>$L/yu-marks.txt
if [ "\$(cat $P/yu-on)" = dead ]; then
  nft -f - <<NFT
table inet yu_dead {
  chain o { type filter hook output priority 0; policy accept; meta l4proto { tcp, udp } th dport 53 ip daddr != 127.0.0.0/8 drop; meta l4proto { tcp, udp } th dport 53 ip6 daddr != ::1 drop; }
}
NFT
  (sleep 240; nft delete table inet yu_dead; echo "\$(date +%s.%N) resolver back" >>$L/yu-marks.txt) &
fi
nohup python3 -I $P/rbwatch.py ucli $DNSIP $HIF $L 600 >>$L/yu-watch.log 2>&1 &
exit 0
PY
    chmod 755 "$P/yuboot.sh"
    cat >/etc/systemd/system/awgr25-yu.service <<EOT
[Unit]
Description=AWG Router check, names from the first second (temporary)
DefaultDependencies=no
After=awgr25-probe.service local-fs.target
Before=docker.service containerd.service awg-quick@awg0.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$P/yuboot.sh
[Install]
WantedBy=multi-user.target
EOT
    systemctl daemon-reload; systemctl enable awgr25-yu.service >/dev/null 2>&1
    sleep 15; echo now >"$P/yu-on"; bash "$P/yuboot.sh"; sleep 20
    res "before the reboot: names of the Block client: $(awk '{print $2}' "$L/yu-ask.log" | sort | uniq -c | tr -s ' \n' ' '); past the panel $(grep -c out "$L/yu-sniff.log")"
    res "the names file: $(python3 -c "import json; print(sorted(json.load(open('$DIR/data/dns-names.json'))))" 2>&1 | cut -c1-200)" ;;
  boot)
    pkill -f "$P/[r]bwatch.py"; rm -f "$L"/yu-*.log; echo "$2" >"$P/yu-on"
    systemctl enable awgr25-probe.service >/dev/null 2>&1
    if [ "$2" = quick ]; then
      api PUT settings '{"on_stop": "restore"}' | grep -c http_error; sleep 15
      res "«Вернуть всё напрямую»: файлов «до панели» $(find / -xdev -name 'awgr-hold*.nft' 2>/dev/null | wc -l)"
      cat >"$P/yu-quick.sh" <<PY
python3 -I $P/rbapi.py PUT settings '{"on_stop": "keep"}' | cut -c1-60
echo "\$(date +%s.%N) «Оставить правила» saved, files \$(find / -xdev -name 'awgr-hold*.nft' 2>/dev/null | wc -l)" >>$L/yu-marks.txt
systemctl reboot
PY
      systemd-run --on-active=90 --timer-property=AccuracySec=1s /bin/bash "$P/yu-quick.sh" >/dev/null 2>&1
    else
      api PUT settings '{"on_stop": "keep"}' | grep -c http_error; sleep 12
      res "«Оставить правила»: файлов «до панели» $(find / -xdev -name 'awgr-hold*.nft' 2>/dev/null | wc -l)"
      systemd-run --on-active=90 --timer-property=AccuracySec=1s /bin/systemctl reboot >/dev/null 2>&1
    fi
    res "reboot in 90 s ($2)" ;;
  post)
    while [ "$(cut -d. -f1 /proc/uptime)" -lt 330 ]; do sleep 5; done
    python3 -I - "$L" "$2" <<'PY' | sed -E "s/${HIP//./\\.}/<server>/g" | tee -a "$L/yu-results.txt"
import sys, time
L, what = sys.argv[1:3]
b0 = time.time() - float(open("/proc/uptime").read().split()[0])
def rows(f):
    try:
        return [x.split(None, 2) for x in open(f"{L}/{f}") if x[:1].isdigit() and float(x.split()[0]) >= b0]
    except OSError:
        return []
print(f"RESULT {what}: marks {[(round(float(x[0]) - b0, 1), ' '.join(x[1:]).strip()) for x in rows('yu-marks.txt')]}")
for x in rows("yu-state.log"):
    print(f"STATE {what}: +{float(x[0]) - b0:.1f}s {' '.join(x[1:]).strip()}")
p = [(float(x[0]) - b0, x[1], x[2].strip()) for x in rows("probe.log") if len(x) > 2]
leak = [t for t, a, b in p if a == "OK"]
ok2 = [t for t, a, b in p if b == "OK"]
print(f"RESULT {'FAIL' if leak else 'PASS'} {what}: a client with «Block» reached a site {len(leak)} times" + (f", +{leak[0]:.1f}…+{leak[-1]:.1f}s after the kernel" if leak else "")
      + f"; the site the rule allows: first +{ok2[0]:.1f}s" if ok2 else "; the allowed site never")
a = rows("yu-ask.log")
seen = {}
for x in a:
    seen.setdefault(x[1], []).append(float(x[0]) - b0)
print(f"RESULT {what}: names {({k: (len(v), round(v[0], 1), round(v[-1], 1)) for k, v in seen.items()})}")
s = [float(x[0]) - b0 for x in rows("yu-sniff.log") if "out" in x[1]]
print(f"RESULT {what}: the card is listened to since {[round(float(x[0]) - b0, 1) for x in rows('yu-sniff.log') if 'start' in x[1]]}")
print(f"RESULT {'FAIL' if s else 'PASS'} {what}: names straight from the server {len(s)}" + (f", +{s[0]:.1f}…+{s[-1]:.1f}s" if s else ""))
PY
    res "$2: the DNS state in the panel: $(api GET server | python3 -c "import json,sys; d=json.load(sys.stdin); s=d.get('panel_dns_state') or {}; print(s.get('state'), [(x['server'], x.get('ms'), x.get('down')) for x in s.get('servers') or []])" 2>&1 | cut -c1-300)" ;;
  off)
    systemctl disable --now awgr25-yu.service >/dev/null 2>&1; rm -f /etc/systemd/system/awgr25-yu.service; systemctl daemon-reload; pkill -f "$P/[r]bwatch.py"
    nft delete table inet yu_dead 2>/dev/null; echo "off: units $(find /etc/systemd -name '*awgr25-yu*' | wc -l)" ;;
esac

"""Проверка Ч, часть 1б (1б.07, 1б.18): настоящий Firefox и его DoH «по умолчанию» против сигнала use-application-dns.net.

Сеть Firefox — своё пространство ffns (veth к хосту, NAT в интернет машины), DNS устройства — dnsf.py на 10.77.0.1:53
(пересылает настоящему 1.1.1.1; сигнал — «нет такого имени», как программа панели, или пересылает, как первый сервер DNS,
когда панели нет). Firefox — с doh-rollout.enabled (как у человека в стране, где Mozilla включила DoH по умолчанию):
эвристики решают сами. Доказательства — SYN к адресам DoH Cloudflare на 443 (счётчик в ffns), таблица DNS Firefox
(about:networking#dns, столбец TRR — имя через DoH) и настройки doh-rollout.* в prefs.js профиля после выхода.
    ff.py <nx|fwd> <секунд>"""
import json
import subprocess
import sys

mode, secs = sys.argv[1], float(sys.argv[2])
inner = r"""
import os, sys, tempfile, time
from selenium import webdriver
from selenium.webdriver.firefox.options import Options
mode, secs = sys.argv[1], float(sys.argv[2])
prof = tempfile.mkdtemp(prefix=f"ff-{mode}-", dir="/tmp")
with open(os.path.join(prof, "user.js"), "w") as f:
    for k, v in (("doh-rollout.enabled", "true"), ("network.trr.mode", "0"),
                 ("doh-rollout.uri", '"https://mozilla.cloudflare-dns.com/dns-query"'),
                 ("browser.shell.checkDefaultBrowser", "false"), ("app.normandy.enabled", "false"),
                 ("datareporting.policy.dataSubmissionEnabled", "false")):
        f.write(f'user_pref("{k}", {v});\n')
o = Options()
o.add_argument("-headless")
o.add_argument("-profile")
o.add_argument(prof)
d = webdriver.Firefox(options=o)
end, n = time.time() + secs, 0
while time.time() < end:
    for u in ("http://example.com/", "http://neverssl.com/", "http://info.cern.ch/", f"http://n{n}.example.org/"):
        try:
            d.get(u)
        except Exception as e:
            pass
        n += 1
    time.sleep(3)
dns = ""
try:
    d.get("about:networking#dns")
    time.sleep(2)
    dns = d.find_element("tag name", "body").text
except Exception as e:
    dns = f"about:networking not read: {type(e).__name__}: {e}"[:300]
print("PAGES", n)
print("DNSTABLE " + " | ".join(ln for ln in dns.splitlines() if ln.strip())[:3000])
d.quit()
time.sleep(1)
try:
    prefs = open(os.path.join(prof, "prefs.js")).read()
except OSError as e:
    prefs = str(e)
print("PREFS " + " | ".join(ln for ln in prefs.splitlines() if "doh-rollout" in ln or "network.trr" in ln))
"""
p = subprocess.run(["ip", "netns", "exec", "ffns", "sudo", "-u", "runner", "env", "HOME=/tmp", sys.executable, "-c", inner,
                    mode, str(secs)], capture_output=True, text=True, timeout=secs + 180)
for ln in p.stdout.splitlines():
    if ln.startswith(("PAGES", "DNSTABLE", "PREFS")):
        print(f"RESULT ff {mode}: {ln}")
if p.returncode:
    print(f"RESULT ff {mode}: firefox run rc={p.returncode} {p.stderr.strip()[-600:]}")
c = subprocess.run(["ip", "netns", "exec", "ffns", "nft", "-j", "list", "counters", "table", "inet", "ff"], capture_output=True,
                   text=True).stdout
got = {x["counter"]["name"]: x["counter"]["packets"] for x in json.loads(c or "{}").get("nftables", []) if "counter" in x}
print(f"RESULT ff {mode}: SYN to DoH (Cloudflare 443)={got.get('doh', '?')} plain DNS queries={got.get('dns', '?')}")

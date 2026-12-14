"""Проверка Ч, часть 1б (1б.07, 1б.18): настоящий Firefox и его DoH «по умолчанию» против сигнала use-application-dns.net.

Сеть Firefox — своё пространство ffns (veth к хосту, NAT в интернет машины), DNS устройства — dnsf.py на 10.77.0.1:53
(пересылает настоящему 1.1.1.1; сигнал — «нет такого имени», как программа панели, или пересылает, как первый сервер
DNS, когда панели нет). Firefox — с doh-rollout.enabled (как у человека в стране, где Mozilla включила DoH по умолчанию):
эвристики решают сами. Доказательства — запросы к dnsf.py (имена), SYN к адресам DoH Cloudflare на 443 (счётчик в ffns) и
настройки doh-rollout.* в prefs.js профиля после выхода.
    ff.py <nx|fwd> <секунд>"""
import json
import os
import subprocess
import sys
import tempfile
import time

mode, secs = sys.argv[1], float(sys.argv[2])
prof = tempfile.mkdtemp(prefix=f"ff-{mode}-", dir="/tmp")
os.chmod(prof, 0o777)
with open(os.path.join(prof, "user.js"), "w") as f:
    for k, v in (("doh-rollout.enabled", "true"), ("network.trr.mode", "0"),
                 ("doh-rollout.uri", '"https://mozilla.cloudflare-dns.com/dns-query"'),
                 ("browser.shell.checkDefaultBrowser", "false"), ("datareporting.policy.dataSubmissionEnabled", "false"),
                 ("app.normandy.enabled", "false")):
        f.write(f'user_pref("{k}", {v});\n')
script = f"""
import time
from selenium import webdriver
from selenium.webdriver.firefox.options import Options
o = Options()
o.add_argument("-headless")
o.add_argument("-profile")
o.add_argument({prof!r})
d = webdriver.Firefox(options=o)
end = time.time() + {secs}
n = 0
while time.time() < end:
    for u in ("http://example.com/", "http://neverssl.com/", "http://info.cern.ch/"):
        try:
            d.get(u)
        except Exception as e:
            print("get", u, type(e).__name__)
        n += 1
    time.sleep(3)
print("pages", n)
d.quit()
"""
t0 = time.time()
p = subprocess.run(["ip", "netns", "exec", "ffns", "sudo", "-u", "runner", "env", "HOME=/tmp", sys.executable, "-c", script],
                   capture_output=True, text=True, timeout=secs + 180)
print(f"RESULT ff {mode}: firefox run rc={p.returncode} {p.stdout.strip()[-200:]} {p.stderr.strip()[-300:] if p.returncode else ''}")
prefs = ""
try:
    prefs = open(os.path.join(prof, "prefs.js")).read()
except OSError as e:
    prefs = f"no prefs.js ({e})"
doh = [ln for ln in prefs.splitlines() if "doh-rollout" in ln or "network.trr" in ln]
print(f"RESULT ff {mode}: prefs " + " | ".join(doh))
c = subprocess.run(["ip", "netns", "exec", "ffns", "nft", "-j", "list", "counters", "table", "inet", "ff"], capture_output=True,
                   text=True).stdout
got = {x["counter"]["name"]: x["counter"]["packets"] for x in json.loads(c or "{}").get("nftables", []) if "counter" in x}
print(f"RESULT ff {mode}: SYN to DoH (Cloudflare 443)={got.get('doh', '?')} plain DNS queries={got.get('dns', '?')}")

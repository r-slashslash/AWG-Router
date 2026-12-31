"""Отвечают ли серверы DNS из «Для одного сервера» серверу за границей и каким шифрованием: проверкой самой панели (dnsproxy.probe)."""
import asyncio, json, os, sys, time, urllib.request
sys.path.insert(0, os.getcwd())
from app import dnsproxy
S = {"Cloudflare": ["1.1.1.1", "1.0.0.1"], "Yandex": ["77.88.8.8", "77.88.8.1"], "Alibaba": ["223.5.5.5", "223.6.6.6"], "Shecan": ["178.22.122.100", "185.51.200.2"]}
try: print("from", urllib.request.urlopen("https://ipinfo.io/json", timeout=8).read().decode().replace("\n", " ")[:300])
except OSError as e: print("ipinfo", e)
for name, ips in S.items():
    for mode in ("doh", "dot"):
        for n in range(3):
            t = time.time()
            try: r = asyncio.run(dnsproxy.probe(ips, mode))
            except Exception as e: r = repr(e)
            print(f"RESULT {name} {mode} #{n + 1} {time.time() - t:.1f}s {json.dumps(r, default=str)}", flush=True)
print("RESULT Google", json.dumps(asyncio.run(dnsproxy.probe(["8.8.8.8", "8.8.4.4"], "doh"))))
print("RESULT Quad9", json.dumps(asyncio.run(dnsproxy.probe(["9.9.9.9", "149.112.112.112"], "doh"))))
# что Shecan отдаёт на обычные зарубежные сайты: свои адреса или настоящие
import subprocess
subprocess.run("sudo apt-get install -y -q dnsutils >/dev/null 2>&1", shell=True)
D = ("www.youtube.com", "www.google.com", "www.instagram.com", "www.facebook.com", "x.com", "telegram.org", "web.whatsapp.com", "discord.com", "chatgpt.com", "www.netflix.com", "www.wikipedia.org", "www.bbc.com", "meduza.io", "rutracker.org", "signal.org", "www.linkedin.com")
seen = {}
for d in D:
    row = []
    for name, s in (("CF", "1.1.1.1"), ("Yandex", "77.88.8.8"), ("Alibaba", "223.5.5.5"), ("Shecan", "178.22.122.100")):
        out = subprocess.run(["dig", "+short", "+time=3", "+tries=2", "A", d, "@" + s], capture_output=True, text=True).stdout.split()
        ip = next((x for x in out if x[0].isdigit()), "-")
        if ip not in seen and ip != "-":
            try: j = json.load(urllib.request.urlopen(f"https://ipinfo.io/{ip}/json", timeout=8)); seen[ip] = f"{j.get('country')} {str(j.get('org'))[:26]}"
            except OSError: seen[ip] = "?"
        # отдаёт ли этот адрес сертификат сайта: отравленный ответ его не отдаст
        ok = "-"
        if ip != "-":
            r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-m", "7", "-w", "%{http_code}", "--resolve", f"{d}:443:{ip}", f"https://{d}/"], capture_output=True, text=True)
            ok = "TLS ok" if r.returncode == 0 else f"curl {r.returncode}"
        row.append(f"{name} {ip} [{seen.get(ip, '')}] {ok}")
    print("RESULT site", d, " | ".join(row), flush=True)

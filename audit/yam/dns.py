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
seen = {}
for d in ("spotify.com", "chatgpt.com", "developer.android.com", "www.nvidia.com", "www.docker.com", "github.com", "www.youtube.com", "www.wikipedia.org", "example.com"):
    row = []
    for s in ("178.22.122.100", "1.1.1.1"):
        out = subprocess.run(["dig", "+short", "+time=3", "+tries=2", "A", d, "@" + s], capture_output=True, text=True).stdout.split()
        ip = next((x for x in out if x[0].isdigit()), "-")
        if ip not in seen and ip != "-":
            try: j = json.load(urllib.request.urlopen(f"https://ipinfo.io/{ip}/json", timeout=8)); seen[ip] = f"{j.get('country')} {j.get('org')}"
            except OSError as e: seen[ip] = "?"
        row.append(f"{s}: {ip} ({seen.get(ip, '')})")
    print("RESULT site", d, " | ".join(row), flush=True)

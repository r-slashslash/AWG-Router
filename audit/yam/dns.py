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

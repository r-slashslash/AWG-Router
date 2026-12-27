"""Панель демо с настоящими файлами v2fly вместо скачивания: run.py <папка кода>"""
import sys, os, runpy, random, ipaddress, urllib.parse
R = sys.argv[1]; sys.path.insert(0, R); D = "/home/claude/ext/dlc/data/"
from app import lists
N = {"ru": 11840, "cn": 8960, "ir": 1720}
def fetch(url, timeout=30, **kw):
    f = D + urllib.parse.unquote(url.rsplit("/", 1)[-1])
    if "v2fly" in url and os.path.exists(f):
        if os.path.exists("/home/claude/mock/offline"): raise OSError("[Errno 101] Network is unreachable")
        return open(f, encoding="utf-8").read()
    cc = next((c for c in N if f"/{c}/" in url or f"/{c}-" in url), None)
    if not cc: raise OSError("offline")
    rnd = random.Random(cc); nets = set()
    while len(nets) < N[cc]:
        p = rnd.choice([24, 24, 23, 22, 21, 20]); n = ipaddress.IPv4Network((rnd.randrange(16777216, 3758096384) >> (32 - p) << (32 - p), p))
        if n.is_global: nets.add(str(n))
    return "\n".join(sorted(nets))
lists._fetch = fetch
sys.argv = ["awg-router"]; runpy.run_module("app.main", run_name="__main__")

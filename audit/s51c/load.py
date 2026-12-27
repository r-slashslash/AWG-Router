"""Нагрузка посредника имён: «Готовые правила» (сайты проверки IP — блок, зоны .ru — напрямую) против того же без правил по доменам.
Сеть — из tests/domains_socks_e2e.py: cli — amz — inet. sudo env PYTHONPATH=<pyroute2>:. python3 audit/s51c/load.py"""
import os
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "tests"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
import domains_socks_e2e as d  # noqa: E402
from app import config, countries, lists, nftgen  # noqa: E402

CPS = r"""
import socket,ssl,sys,threading,time
ip,name,secs,n=sys.argv[1],sys.argv[2],float(sys.argv[3]),int(sys.argv[4])
i,o=ssl.MemoryBIO(),ssl.MemoryBIO(); obj=ssl.create_default_context().wrap_bio(i,o,server_hostname=name)
try: obj.do_handshake()
except ssl.SSLWantReadError: pass
h=o.read(); end=time.monotonic()+secs; ok=[0]*n; bad=[0]*n; ms=[]
def one(k):
    while time.monotonic()<end:
        t=time.monotonic()
        try:
            s=socket.create_connection((ip,443),timeout=5); s.sendall(h); r=s.recv(10); s.close()
            if r: ok[k]+=1
            else: bad[k]+=1
            ms.append((time.monotonic()-t)*1000)
        except OSError: bad[k]+=1
ts=[threading.Thread(target=one,args=(k,)) for k in range(n)]; [t.start() for t in ts]; [t.join() for t in ts]
ms.sort(); print(sum(ok)/secs, sum(bad)/secs, round(ms[len(ms)//2],1) if ms else 0)
"""


def cpu(p) -> float:
    pid = subprocess.run(["pgrep", "-f", "app/sniproxy.py"], capture_output=True, text=True).stdout.split()
    t = 0
    for x in pid:
        try:
            f = open(f"/proc/{x}/stat").read().rsplit(")", 1)[1].split()
            t += int(f[11]) + int(f[12])
        except OSError:
            pass
    return t / os.sysconf("SC_CLK_TCK")


names, errors = lists.fetch_domains({"source": countries.IPCHECK_URL})
print("список с GitHub:", len(names), "ошибок:", errors, flush=True)
assert len(names) > 1500
for u in ("category-ru", "category-ads-all", "google", "category-games", "meta"):
    t = time.time()
    n, e = lists.fetch_domains({"source": countries.IPCHECK_URL.rsplit("/", 1)[0] + "/" + u})
    print(f"  {u}: {len(n)} сайтов, {time.time() - t:.1f} с, ошибок {len(e)} {e[:2]}", flush=True)

procs = d.setup()
d.sh("inet", "ip", "addr", "add", "9.9.9.9/32", "dev", "lo")
procs["inet-stream"] = d.bg("inet", sys.executable, d.SRV, "stream", "9.9.9.9:443", log="inet-stream")
time.sleep(0.5)
policy = {"rules": [], "default": "direct"}
NOLIST = policy
RULES = {"rules": [], "domain": [], "default": "direct"}
for f, text in (("ip.domains", "\n".join(names)), ("zone.domains", "\n".join(countries.zones("ru")))):
    with open(os.path.join(d.TMP, f), "w") as fh:
        fh.write(text + "\n")


def nset(on: bool):
    pol = {"rules": [], "domain": [(["ip"], "block"), (["zone"], "direct")] if on else [], "default": "direct"}
    d.nft("amz", nftgen.generate("awg0", {}, [], pol, {}, config.SNI_PROXY_PORT if on else None, sox_reject=d.REJECT))
    if not on:
        return None
    pols, cmap = nftgen.layout(pol, {}, set())
    marks = nftgen.sniff_marks(pols)
    import json
    cfg = {"listen": d.SRV_IP, "port": config.SNI_PROXY_PORT, "clients": "10.8.1.0/24", "stats": os.path.join(d.TMP, "s.json"),
           "lists": {x: os.path.join(d.TMP, x + ".domains") for x in ("ip", "zone")}, "client_policy": cmap,
           "policies": {n: {"mark": m, "rules": [{"lists": l, "to": {"block": True} if o == "block" else {"mark": 0, "acct": "direct"}, "qmark": config.MARK_BLOCK} for l, o in pols[n]["domain"]]}
                        for n, m in marks.items()}}
    p = os.path.join(d.TMP, "load.json")
    with open(p, "w") as f:
        json.dump(cfg, f)
    return d.start_sni(p)


def measure(label, name, pin=True):
    c0, t0 = cpu(None), time.time()
    v = d.speed("9.9.9.9", 443, name, 6.0)
    c1 = cpu(None)
    vs = []
    ts = [threading.Thread(target=lambda: vs.append(d.speed("9.9.9.9", 443, name, 6.0))) for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    c2 = cpu(None)
    cps = d.sh("cli", sys.executable, "-c", CPS, "8.8.4.4", name, "5", "8", timeout=60).stdout.strip()
    c3 = cpu(None)
    print(f"{label:46} один файл {v:8.0f} Мбит/с; восемь {sum(vs):8.0f}; новых соединений/с (открылось, закрыто, мс): {cps}; "
          f"ЦП посредника, с: {c1 - c0:.1f} / {c2 - c1:.1f} / {c3 - c2:.1f}", flush=True)


try:
    d.bg("inet", "true")
    nset(False)
    measure("без правил по доменам (ядро)", "shop.ru")
    p = nset(True)
    print("посредник:", p.poll(), open(os.path.join(d.TMP, "sniproxy.log")).read()[-300:], flush=True)
    measure("готовые правила: сайт .ru", "shop.ru")
    measure("готовые правила: сайт не из правил", "www.example.org")
    measure("готовые правила: закрытый сайт", "2ip.ru")
    p.kill()
finally:
    for x in procs.values():
        x.kill()

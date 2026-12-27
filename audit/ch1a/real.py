"""Часть 1а (1а.25 на настоящих серверах): программа DNS как есть, серверы — настоящие; один клиент — 10 обычных новых имён в секунду, другой —
обратные имена случайных адресов (0, 10, 30, 60 в секунду); оба повторяют, как устройства."""
import json
import os
import subprocess
import sys
import time

H = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(H, "..", "..", "app")
for enc, ups in (("doh", ["1.1.1.1", "1.0.0.1"]), ("doh", ["8.8.8.8", "8.8.4.4"]), ("dot", ["1.1.1.1", "9.9.9.9"]), ("doh", ["77.88.8.8", "77.88.8.1"]),
                 ("plain", ["1.1.1.1", "9.9.9.9"])):
    for rate in (0, 10, 30, 60):
        cfg = {"listen": ["127.0.0.1"], "port": 5353, "clients": "127.0.0.0/8", "client_nets": ["127.0.0.0/8"], "stats": "/tmp/st.json", "upstreams": ups,
               "encrypt": enc, "default": {"mark": 0, "tcp": False}, "routes": {}, "dom": {}, "self": [], "addr_marks": [1, 0]}
        json.dump(cfg, open("/tmp/dns.json", "w"))
        p = subprocess.Popen([sys.executable, os.path.join(APP, "dnsproxy.py"), "/tmp/dns.json"], stdout=subprocess.DEVNULL)
        time.sleep(1.5)

        def load(r, suf, src, rep):
            return subprocess.Popen([sys.executable, f"{H}/dnsload.py", "127.0.0.1", str(r), "30", suf, "x", "8"], stdout=subprocess.PIPE, text=True,
                                    env={**os.environ, "DPORT": "5353", "DSRC": src, "REPEAT": rep})
        a = load(10, "awgr6.test", "127.0.0.1", "1")
        b = load(rate, "PTR", "127.0.9.9", "5") if rate else None
        oa = next(x for x in a.communicate()[0].splitlines() if x.startswith("RESULT"))
        ob = next(x for x in b.communicate()[0].splitlines() if x.startswith("RESULT")) if b else "-"
        p.terminate()
        p.wait()
        print(f"RESULT REAL {enc} {','.join(ups)}; another client's reverse names {rate}/s | ordinary client 10/s: {oa.split('; answered ')[1]} | that client: "
              f"{ob.split('; answered ')[-1]}", flush=True)

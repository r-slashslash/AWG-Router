"""ВРЕМЕННЫЙ стенд: программа выходов (app/socksout.py) с настоящими прокси — дорогой метка → local → tproxy. От root."""
import json
import os
import socket
import subprocess
import sys
import threading
import time

os.environ["AWGR_S31E_INNER"] = "1"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
from app import socks  # noqa: E402
from app import socksout as so  # noqa: E402
from tests import test_v127_s31e as T  # noqa: E402

P = {"dante": 2001, "microsocks": 2002, "xray": 2003, "sing-box": 2004, "hev-socks5-server": 2005, "3proxy": 2006, "gost": 2007, "ssh -D": 2008, "ss-local": 2009}
NOAUTH = {"ssh -D", "ss-local"}
SITE = "198.51.100.7"
subprocess.run(["ip", "addr", "add", SITE + "/32", "dev", "lo"], check=True)


def echo():
    s = socket.create_server((SITE, 7007), backlog=200)

    def one(c):
        try:
            while d := c.recv(65536):
                c.sendall(d)
        except OSError:
            pass
        c.close()
    while True:
        threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()


def uecho():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((SITE, 7007))
    while True:
        d, a = s.recvfrom(65536)
        s.sendto(d, a)


class C(T.Road, T.Case):
    def runTest(self):
        pass


for f in (echo, uecho):
    threading.Thread(target=f, daemon=True).start()
time.sleep(0.2)
for name, port in P.items():
    auth = name not in NOAUTH
    cred = {} if not auth else {"user": "pxu", "password": "pxpass12"}
    t = C()
    t.setUp()
    out = {"check": socks.burst_check("127.0.0.1", port, cred.get("user", ""), cred.get("password", ""), (SITE, 7007))}
    for burst in (True, False):
        b = T.Box({"e1": {"ip": "127.0.0.1", "port": port, "burst": burst, **cred}})
        t.rules(b)
        ok, ms = 0, []
        for i in range(10):
            c = t.client()
            c.settimeout(8)
            try:
                t0 = time.monotonic()
                c.connect((SITE, 7007))
                d = os.urandom(100_000)
                c.sendall(d)
                ok += T.recvn(c, len(d), 8) == d
                ms.append(round((time.monotonic() - t0) * 1000, 1))
            except OSError as e:
                out["err"] = repr(e)
            c.close()
        u = t.client(socket.SOCK_DGRAM)
        u.settimeout(2)
        uok = 0
        for i in range(60):
            d = os.urandom(20 + 20 * i)
            try:
                u.sendto(d, (SITE, 7007))
                r = u.recvfrom(3000)
                uok += r == (d, (SITE, 7007))
            except OSError:
                if not uok:
                    break
        u.close()
        st = b.stat()
        out["burst" if burst else "steps"] = dict(tcp=ok, ms=sorted(ms)[len(ms) // 2] if ms else None, first=ms[0] if ms else None, udp=uok, learned=st["burst"], fails=st["fails"], error=st["error"])
        b.close()
    print("RESULT " + json.dumps({"prog": name, "scn": "real proxy", **out}, ensure_ascii=False), flush=True)

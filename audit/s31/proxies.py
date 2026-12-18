"""ВРЕМЕННЫЙ стенд: настоящий прокси и рукопожатие одной пачкой. Виды: normal — по шагам; pipe — приветствие, логин и CONNECT разом;
early — и первые байты клиента; idle N — запас: логин, N с молчания, потом CONNECT."""
import json
import socket
import struct
import threading
import time

P = {"dante": 2001, "microsocks": 2002, "xray": 2003, "sing-box": 2004, "hev-socks5-server": 2005, "3proxy": 2006, "gost": 2007, "ssh -D": 2008, "ss-local": 2009}
NOAUTH = {"ssh -D", "ss-local"}
U, W = b"pxu", b"pxpass12"


def echo():
    s = socket.create_server(("0.0.0.0", 7007))

    def one(c):
        try:
            while d := c.recv(65536):
                c.sendall(d)
        except OSError:
            pass
        c.close()
    while True:
        threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()


def rn(s, n):
    b = b""
    while len(b) < n:
        d = s.recv(n - len(b))
        if not d:
            raise OSError(f"closed after {b.hex() or '-'}")
        b += d
    return b


def tail(s):
    h = rn(s, 4)
    if h[1]:
        raise OSError(f"refused {h[1]}")
    rn(s, {1: 4, 4: 16}.get(h[3]) or rn(s, 1)[0])
    rn(s, 2)


def go(name, port, kind):
    auth = name not in NOAUTH
    s = socket.create_connection(("127.0.0.1", port), 5)
    s.setsockopt(6, 1, 1)
    s.settimeout(5)
    hi, lg = b"\x05\x01\x02" if auth else b"\x05\x01\x00", b"\x01" + bytes([len(U)]) + U + bytes([len(W)]) + W if auth else b""
    rq = b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", 7007)
    data = b"hello-first-bytes" * 20
    t = time.monotonic()
    if kind in ("pipe", "early"):
        s.sendall(hi + lg + rq + (data if kind == "early" else b""))
    else:
        s.sendall(hi)
    r = rn(s, 2)
    if r[1] != (2 if auth else 0):
        raise OSError(f"method {r.hex()}")
    if kind not in ("pipe", "early") and auth:
        s.sendall(lg)
    if auth and rn(s, 2)[1]:
        raise OSError("login")
    if kind.startswith("idle"):
        time.sleep(float(kind.split()[1]))
    if kind not in ("pipe", "early"):
        s.sendall(rq)
    tail(s)
    if kind != "early":
        s.sendall(data)
    if rn(s, len(data)) != data:
        raise OSError("wrong data")
    return round((time.monotonic() - t) * 1000, 1)


threading.Thread(target=echo, daemon=True).start()
time.sleep(0.2)
for n, p in P.items():
    out = {}
    for k in ("normal", "pipe", "early", "idle 3", "idle 10", "idle 30"):
        ok, err = 0, ""
        for _ in range(1 if k.startswith("idle") else 10):
            try:
                go(n, p, k)
                ok += 1
            except OSError as e:
                err = repr(e)[:70]
        out[k] = ok if not err else f"{ok} ({err})"
    print("RESULT " + json.dumps({"tag": "proxies", "prog": n, "scn": "handshake", **out}), flush=True)

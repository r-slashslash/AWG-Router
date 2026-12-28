"""hev-socks5-tunnel из образа 1.26.0 (в его контейнере, без сети): соединение молчит 330 с; приложение не читает 330 с."""
import contextlib, socket, struct, subprocess, sys, threading, time
def rn(s, n):
    b = b""
    while len(b) < n:
        d = s.recv(n - len(b))
        if not d: raise OSError
        b += d
    return b
def one(c):
    with contextlib.suppress(OSError):
        rn(c, rn(c, 2)[1]); c.sendall(b"\5\0"); h = rn(c, 4); rn(c, {1: 4, 4: 16}.get(h[3]) or rn(c, 1)[0]); p = struct.unpack("!H", rn(c, 2))[0]; c.sendall(b"\5\0\0\1" + bytes(6))
        if p == 5001:
            while True: c.sendall(bytes(65536))
        while d := c.recv(65536): c.sendall(b"PROXY " + d)
t = socket.create_server(("127.0.0.1", 1080))
threading.Thread(target=lambda: [threading.Thread(target=one, args=(t.accept()[0],), daemon=True).start() for _ in range(1000)], daemon=True).start()
subprocess.Popen(["hev-socks5-tunnel", "/h.yml"]); time.sleep(1)
for c in ("addr add 10.9.9.9/32 dev lo", "link set lo up", "link set awgr9 up", "route add 198.51.100.0/24 dev awgr9 src 10.9.9.9"): subprocess.run(["ip", *c.split()])
def dial(p):
    s = socket.create_connection(("198.51.100.80", p), 5); s.settimeout(5); return s
a, b = dial(443), dial(5001); a.sendall(b"hi"); print("RESULT hev молчащее, сначала:", a.recv(100), flush=True)
n = 0; t0 = time.monotonic()
while time.monotonic() - t0 < 1: n += len(b.recv(1 << 18))
print("RESULT hev загрузка до паузы:", n, flush=True)
time.sleep(330)
try: a.sendall(b"hi"); print("RESULT hev молчало 330 с:", a.recv(100) or "КОНЕЦ", flush=True)
except OSError as e: print("RESULT hev молчало 330 с: ОБРЫВ", type(e).__name__, flush=True)
n, t0, e_ = 0, time.monotonic(), "идёт"
try:
    while time.monotonic() - t0 < 5:
        d = b.recv(1 << 18); n += len(d)
        if not d: e_ = "КОНЕЦ"; break
except OSError as e: e_ = "ОБРЫВ " + type(e).__name__
print("RESULT hev приложение не читало 330 с:", n, e_, flush=True)

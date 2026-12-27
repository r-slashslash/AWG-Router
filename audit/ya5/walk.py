"""Ходок стенда части 5: из сети клиента раз в 0,2 с спрашивает «сайт» (UDP, эхо с адресом спросившего) — новым сокетом (n) и одним и тем же (l), раз в секунду — TCP (t).
Строка: <время> <вид> <адрес, который видел сайт | -> .   walk.py <сайт> <файл>      сервер: walk.py serve <сайт>"""
import socket, sys, threading, time
if sys.argv[1] == "serve":
    a = sys.argv[2]
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind((a, 7000))
    t = socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); t.bind((a, 7001)); t.listen(64)
    def tcp():
        while True:
            c, p = t.accept()
            try: c.sendall(p[0].encode()); c.close()
            except OSError: pass
    threading.Thread(target=tcp, daemon=True).start()
    while True:
        d, p = u.recvfrom(100)
        u.sendto(d + b" " + p[0].encode(), p)
site, out = sys.argv[1], open(sys.argv[2], "a", buffering=1)
long = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); long.settimeout(0.6)
n = 0
def say(k, v, t0): out.write(f"{t0:.3f} {k} {v}\n")
def one(s, k):
    global n
    n += 1; tag, t0 = f"{k}{n}", time.time()
    try:
        s.sendto(tag.encode(), (site, 7000))
        while True:
            d = s.recv(200).decode().split()
            if d[0] == tag: return say(k, d[1], t0)
    except OSError: say(k, "-", t0)
def tcp():
    while True:
        t0 = time.time()
        try:
            c = socket.create_connection((site, 7001), timeout=2); v = c.recv(100).decode() or "-"; c.close()
        except OSError: v = "-"
        say("t", v, t0); time.sleep(max(0, 1 - (time.time() - t0)))
threading.Thread(target=tcp, daemon=True).start()
def loop(k, mk):
    while True:
        t0 = time.time(); s = mk()
        one(s, k)
        if s is not long: s.close()
        time.sleep(max(0, 0.2 - (time.time() - t0)))
def fresh():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(0.6); return s
threading.Thread(target=loop, args=("l", lambda: long), daemon=True).start()
loop("n", fresh)

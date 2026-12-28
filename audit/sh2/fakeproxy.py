#!/usr/bin/env python3
"""ВРЕМЕННЫЙ стенд проверки Ш, часть 2: вход SOCKS5, который закрывает связку UDP, не дождавшись датаграммы, — что делает программа потом.
fakeproxy.py <адрес> <порт> <журнал>: каждую связку закрывает через 3 с; UDP слушает дальше и пишет всё, что пришло."""
import socket, struct, sys, threading, time
ip, port, log = sys.argv[1], int(sys.argv[2]), open(sys.argv[3], "a", buffering=1)
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind((ip, port)); n = [0]
def w(*x): print(f"{time.time():.3f}", *x, file=log)
def udp():
    while True:
        d, a = u.recvfrom(65535); w("UDP from port", a[1], d[10:34].split(b" ")[0].decode("latin-1"))
def rd(c, k):
    b = b""
    while len(b) < k:
        x = c.recv(k - len(b))
        if not x: raise ConnectionError
        b += x
    return b
def one(c):
    try:
        v, m = rd(c, 2); rd(c, m); c.sendall(b"\5\2"); rd(c, 1); rd(c, rd(c, 1)[0]); rd(c, rd(c, 1)[0]); c.sendall(b"\1\0")
        h = rd(c, 4); rd(c, 6) if h[3] == 1 else rd(c, rd(c, 1)[0] + 2); n[0] += 1; k = n[0]; w("ASSOC", k, "cmd", h[1])
        c.sendall(b"\5\0\0\1" + socket.inet_aton(ip) + struct.pack("!H", port)); c.settimeout(3)
        try: x = c.recv(10); w("the program closed", k, x)
        except TimeoutError: w("WE CLOSE", k)
        c.close()
    except (OSError, ConnectionError): c.close()
threading.Thread(target=udp, daemon=True).start()
s = socket.socket(); s.setsockopt(1, 2, 1); s.bind((ip, port)); s.listen(64)
while True: c, _ = s.accept(); threading.Thread(target=one, args=(c,), daemon=True).start()

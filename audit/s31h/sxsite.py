"""Сайт стенда части 3г (в сети usite): адреса S3, S4, S5 — чьим адресом к нему пришли, тем и отвечает.
  TCP :80 и :8088 — «PEER <адрес>»; :7200 — долгое соединение: «PEER <адрес>», потом строка раз в 0,5 с; :7201 — поток 20 Мбит/с;
  :7202 — поток без предела; UDP :7300 — эхо «<что прислали>|<адрес>».
Каждый, кто пришёл не с адреса прокси, — строка в журнал «чужие» (время, куда, откуда, вид).
    sxsite.py <адрес прокси> <журнал> <S3> <S4> <S5> <S6>"""
import resource
import socket
import sys
import threading
import time

PROXY, LOG, IPS = sys.argv[1], sys.argv[2], sys.argv[3:]
lock = threading.Lock()
n = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
resource.setrlimit(resource.RLIMIT_NOFILE, (n, n))


def seen(ip, peer, kind):
    if peer != PROXY:
        with lock, open(LOG, "a") as f:
            f.write(f"{time.time():.2f} {ip} {peer} {kind}\n")


def serve(ip, port, fn):
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind((ip, port))
    ls.listen(512)
    while True:
        c, a = ls.accept()
        seen(ip, a[0], f"tcp{port}")
        threading.Thread(target=run, args=(fn, c, a[0]), daemon=True).start()


def run(fn, c, peer):
    try:
        fn(c, peer)
    except OSError:
        pass
    finally:
        c.close()


def answer(c, peer):
    c.settimeout(3)
    if c.recv(4096).startswith(b"GET /push"):      # долгое соединение по имени сайта (:80, через посредника правил по доменам)
        c.settimeout(None)
        return push(c, peer)
    body = f"PEER {peer} END"
    c.sendall(f"HTTP/1.0 200 OK\r\nContent-Length: {len(body)}\r\n\r\n{body}".encode())


def push(c, peer):
    c.sendall(f"PEER {peer}\n".encode())
    k = 0
    while True:
        k += 1
        c.sendall(f"{k}\n".encode())
        time.sleep(0.5)


def bulk(rate):
    buf = b"x" * 62500

    def fn(c, peer):
        t = time.monotonic()
        while True:
            c.sendall(buf)
            if rate:
                t += len(buf) / rate
                time.sleep(max(0.0, t - time.monotonic()))
    return fn


def uecho(ip):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind((ip, 7300))
    last = {}
    while True:
        d, a = u.recvfrom(2048)
        if a[0] != PROXY and time.time() - last.get(a[0], 0) > 1:
            last[a[0]] = time.time()
            seen(ip, a[0], "udp")
        u.sendto(d + b"|" + a[0].encode(), a)


for ip in IPS:
    for port, fn in ((80, answer), (8088, answer), (7200, push), (7201, bulk(2_500_000)), (7202, bulk(0))):
        threading.Thread(target=serve, args=(ip, port, fn), daemon=True).start()
    threading.Thread(target=uecho, args=(ip,), daemon=True).start()
threading.Event().wait()

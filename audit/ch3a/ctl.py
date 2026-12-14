"""ВРЕМЕННЫЙ стенд проверки Ч, часть 3а (Н36): «контрольные» порты рядом с портом SOCKS5 — отличить фильтр на пути, который
ищет SOCKS5, от потерь пути вообще. Те же размеры пакетов, что у SOCKS5 (3 → 2, логин → 2, запрос 10 → 10, HTTP):
  RAW  — другие байты (не похожие на SOCKS5): на 3 байта — «ok», на любые следующие — по 2 байта, на 10 — 10, на GET — ответ;
  FAKE — не программа панели, а 30 строк: отвечает ровно как SOCKS5 (05 02, 01 00, 05 00 …) и на GET — «SITE-ANSWER».
    ctl.py <порт RAW> <порт FAKE>"""
import socket
import sys
import threading


def recvn(c, n):
    b = b""
    while len(b) < n:
        x = c.recv(n - len(b))
        if not x:
            raise ConnectionError
        b += x
    return b


def raw(c):
    recvn(c, 3)
    c.sendall(b"ok")
    recvn(c, 27)
    c.sendall(b"ok")
    recvn(c, 10)
    c.sendall(b"0123456789")
    c.recv(512)
    c.sendall(b"HTTP/1.0 200 OK\r\n\r\nSITE-ANSWER")


def fake(c):
    g = recvn(c, 3)
    if g[0] != 5:
        return
    c.sendall(b"\x05\x02")
    v, ul = recvn(c, 2)
    recvn(c, ul)
    (pl,) = recvn(c, 1)
    recvn(c, pl)
    c.sendall(b"\x01\x00")
    h = recvn(c, 4)
    recvn(c, {1: 4, 4: 16}.get(h[3], 0) + 2)
    c.sendall(b"\x05\x00\x00\x01" + bytes(6))
    if h[1] == 1:
        c.recv(512)
        c.sendall(b"HTTP/1.0 200 OK\r\n\r\nSITE-ANSWER")


def serve(port, fn):
    try:
        ls = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        ls.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        host = "::"
    except OSError:                     # без IPv6 в ядре
        ls, host = socket.socket(socket.AF_INET, socket.SOCK_STREAM), "0.0.0.0"
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind((host, port))
    ls.listen(1024)
    while True:
        c, _ = ls.accept()

        def one(c=c):
            try:
                c.settimeout(15)
                fn(c)
            except (OSError, ConnectionError, IndexError, ValueError):
                pass
            finally:
                c.close()
        threading.Thread(target=one, daemon=True).start()


threading.Thread(target=serve, args=(int(sys.argv[1]), raw), daemon=True).start()
serve(int(sys.argv[2]), fake)

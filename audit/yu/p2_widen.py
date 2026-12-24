"""Проверка Ю, часть 1, П2: Ceiling._widen на настоящих соединениях ядра этой машины. python3 -I p2_widen.py <дерево>.
Окно приёма зажато (как в тесноте) → отпущено и раздвинуто в неудобный миг: байт меньше порога, пусто, FIN, RST, закрытый сокет, читатель спит в epoll."""
import os
import platform
import select
import socket
import struct
import sys
import threading
import time
sys.path.insert(0, sys.argv[1])
from app import tcpmem  # noqa: E402


def pair(rtt=0):
    s = socket.create_server(("127.0.0.1", 0))
    a = socket.create_connection(s.getsockname())
    b, _ = s.accept()
    s.close()
    b.setblocking(False)
    return a, b


def ceil():
    c = tcpmem.Ceiling(lambda *a: None, tcp_mem=[10 ** 9] * 3 if False else None)
    return c


def lowat(sk):
    return sk.getsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT)


print("ядро", platform.release(), "| возвращает подбор:", ceil()._back(pair()[1]))
bad = 0


def say(name, ok, more=""):
    global bad
    bad += not ok
    print(("PASS " if ok else "FAIL ") + name, more)


for name in ("empty", "one byte waiting", "one byte after", "fin before", "rst before", "closed"):
    a, b = pair()
    c = ceil()
    was = c._size(b, 0)
    c._set(b, 0, 65536)
    c.tight[(b, 0)] = was
    ep = select.epoll()
    ep.register(b, select.EPOLLIN | select.EPOLLRDHUP | select.EPOLLET)
    ep.poll(0)
    if name == "one byte waiting":
        a.send(b"x")
    if name == "fin before":
        a.shutdown(socket.SHUT_WR)
    if name == "rst before":
        a.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        a.close()
    time.sleep(0.05)
    if name == "closed":
        ep.close()
        b.close()
    try:
        c._free(b, 0, was)
        c._widen(b, was)
        err = ""
    except Exception as e:  # noqa: BLE001
        err = repr(e)
    if name == "closed":
        say(name, not err, err)
        continue
    if name == "one byte after":
        a.send(b"x")
    got = ep.poll(1)
    try:
        d = b.recv(10)
    except BlockingIOError:
        d = "пусто"
    except OSError as e:
        d = type(e).__name__
    want = {"empty": "пусто", "one byte waiting": b"x", "one byte after": b"x", "fin before": b"", "rst before": "ConnectionResetError"}[name]
    say(name, not err and d == want and (bool(got) or name == "empty") and lowat(b) == 1, f"прочитано {d!r}, epoll {bool(got)}, порог {lowat(b)}, окно {c._size(b, 0)} (было {was}) {err}")

# гонка: данные идут всё время, окно то зажимают, то отпускают; ни байта не потеряно, соединение не замирает. Контроль — то же без _widen
def churn(widen, secs=8, gap=0.02):
    a, b = pair()
    c = ceil()
    was, sent, stop = c._size(b, 0), [0], time.time() + secs

    def feed():
        while time.time() < stop:
            sent[0] += a.send(b"z" * 65536)
        a.shutdown(socket.SHUT_WR)
    th = threading.Thread(target=feed, daemon=True)
    th.start()
    ep = select.epoll()
    ep.register(b, select.EPOLLIN)
    got = n = 0
    worst, last, nxt = 0.0, time.time(), time.time()
    while time.time() < stop + 15:
        ok = ep.poll(0.01)
        t = time.time()
        if ok:
            d = b.recv(262144)
            worst, last = max(worst, t - last), t
            if not d:
                break
            got += len(d)
        if t > nxt and t < stop:
            n, nxt = n + 1, t + gap
            if n % 2:
                c._set(b, 0, 65536)
                c.tight[(b, 0)] = was
            else:
                c._free(b, 0, was)
                if widen:
                    c._widen(b, was)
    th.join(3)
    return got == sent[0], got // 2 ** 20, n, round(worst, 2), lowat(b)


for gap in (0.02, 0.2, 1.0):
    w, k = churn(True, gap=gap), churn(False, gap=gap)
    say(f"churn every {gap} s", w[0] and w[4] == 1 and w[3] <= max(1.0, 2 * k[3]), f"с _widen: всё дошло {w[0]}, {w[1]} МБ, смен {w[2]}, дольше всего без данных {w[3]} с; без него: {k[0]}, {k[1]} МБ, {k[2]}, {k[3]} с")
sys.exit(bool(bad))

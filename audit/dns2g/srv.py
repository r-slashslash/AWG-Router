"""Стенд части 2г (этап 2.3): «серверы DNS в интернете» — обычный DNS (UDP и TCP 53), DoT (TLS 853) и DoH по HTTP/2 (TLS
443, ALPN h2; без ALPN на 443 — тоже DoT) на каждом адресе из списка. Только стандартная библиотека.

Ответ на имя — запись A 198.18.<сервер>.<путь>: сервер — номер адреса в списке (с 1), путь — откуда пришёл запрос
(10.99.1.2 — «напрямую», 1; 10.99.2.2 — «через выход», 2; другое — 9). По ответу клиент видит, какой сервер и каким путём
ответил. «. NS» (контрольный запрос проверки пути П31 — имён клиентов в нём нет) считается отдельно.

Управление — файл JSON (argv: файл), перечитывается при смене: {"<адрес>": {"lose": доля 0..1 ответов не отдавать (сервер
теряет ответы: соединение живо; «losens»: true — и ответы «. NS» проверок), "slow": {"имя.": секунд}, "slowpfx": {"начало имени": секунд}, "delay": секунд до каждого ответа}}.
Счётчики — в файл (argv: файл) раз в 0,2 с: {"<адрес>|<путь>|<name|ns>": n, "conns|<адрес>|<путь>": n}.

python3 srv.py <cert> <key> <control.json> <counters.json> <port_plain> <port_tls> <адрес>[,<адрес>…]
port_tls — 443 и 853 одним числом «443,853» или один порт (на машине без сети — всё на одном)."""
import json
import os
import random
import socket
import ssl
import struct
import sys
import threading
import time

CRT, KEY, CTL, CNT = sys.argv[1:5]
PLAIN = int(sys.argv[5])
TLS_PORTS = [int(x) for x in sys.argv[6].split(",")]
ADDRS = sys.argv[7].split(",")
PATHS = {"10.99.1.2": 1, "10.99.2.2": 2}
lock = threading.Lock()
counts: dict = {}
ctl = {"m": None, "v": {}}


def control(addr):
    try:
        m = os.stat(CTL).st_mtime_ns
        if m != ctl["m"]:
            with open(CTL) as f:
                ctl["v"], ctl["m"] = json.load(f), m
    except (OSError, ValueError):
        pass
    return ctl["v"].get(addr) or {}


def count(key, n=1):
    with lock:
        counts[key] = counts.get(key, 0) + n


def writer():
    while True:
        with lock:
            data = dict(counts)
        try:
            with open(CNT + ".tmp", "w") as f:
                json.dump(data, f)
            os.replace(CNT + ".tmp", CNT)
        except OSError:
            pass
        time.sleep(0.2)


def qname(msg):
    i, out = 12, []
    while msg[i]:
        n = msg[i]
        out.append(msg[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
    qtype = struct.unpack("!H", msg[i + 1:i + 3])[0]
    return ".".join(out).lower() + ".", qtype, i + 5


def answer(addr, src, msg):
    """Ответ на запрос msg или None — не отвечать (потерян, «медленное» имя, которое отменят)."""
    try:
        name, qtype, end = qname(msg)
    except (IndexError, struct.error):
        return None
    path = PATHS.get(src, 9)
    kind = "ns" if name == "." else "name"
    count(f"{addr}|{path}|{kind}")
    c = control(addr)
    if (kind == "name" or c.get("losens")) and c.get("lose") and random.random() < float(c["lose"]):
        count(f"lost|{addr}|{path}")
        return None
    delay = float(c.get("delay") or 0) + float((c.get("slow") or {}).get(name, 0))
    for pfx, secs in (c.get("slowpfx") or {}).items():          # часть 2д: поток медленных имён — по началу имени
        if kind == "name" and name.startswith(pfx):
            delay += float(secs)
            break
    if delay:
        time.sleep(delay)
    qid = struct.unpack("!H", msg[:2])[0]
    flags = 0x8180
    body = msg[12:end]
    if qtype == 1 and kind == "name":
        ip = bytes([198, 18, ADDRS.index(addr) + 1, path])
        return struct.pack("!6H", qid, flags, 1, 1, 0, 0) + body + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + ip
    return struct.pack("!6H", qid, flags, 1, 0, 0, 0) + body


def recvn(s, n):
    b = b""
    while len(b) < n:
        d = s.recv(n - len(b))
        if not d:
            raise ConnectionError
        b += d
    return b


def frame(typ, flags, sid, payload=b""):
    return len(payload).to_bytes(3, "big") + bytes([typ, flags]) + struct.pack("!I", sid) + payload


def tls_conn(raw, addr, src, ctx):
    s = raw
    try:
        s = ctx.wrap_socket(raw, server_side=True)
        count(f"conns|{addr}|{PATHS.get(src, 9)}")
        if s.selected_alpn_protocol() != "h2":                 # DoT: длина и запрос
            while True:
                q = recvn(s, struct.unpack("!H", recvn(s, 2))[0])
                r = answer(addr, src, q)
                if r is not None:
                    s.sendall(struct.pack("!H", len(r)) + r)
        if recvn(s, 24) != b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n":
            return
        s.sendall(frame(4, 0, 0, struct.pack("!HI", 3, 100)))
        wl = threading.Lock()
        streams = {}
        while True:
            head = recvn(s, 9)
            n = int.from_bytes(head[:3], "big")
            typ, flags, sid = head[3], head[4], struct.unpack("!I", head[5:])[0] & 0x7FFFFFFF
            payload = recvn(s, n) if n else b""
            if typ == 1:
                streams[sid] = b""
            elif typ == 0 and sid in streams:
                streams[sid] += payload
                if flags & 1:
                    q = streams.pop(sid)
                    threading.Thread(target=h2_answer, args=(s, wl, sid, addr, src, q), daemon=True).start()
            elif typ == 4 and not flags & 1:
                with wl:
                    s.sendall(frame(4, 1, 0))
            elif typ == 6 and not flags & 1:
                with wl:
                    s.sendall(frame(6, 1, 0, payload))
    except (OSError, ConnectionError, ssl.SSLError, struct.error, ValueError):
        pass
    finally:
        try:
            s.close()
        except OSError:
            pass


def h2_answer(s, wl, sid, addr, src, q):
    r = answer(addr, src, q)
    if r is None:
        return
    try:
        with wl:
            s.sendall(frame(1, 0x4, sid, b"\x88") + frame(0, 0x1, sid, r))
    except OSError:
        pass


def tls_loop(addr, port, ctx):
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind((addr, port))
    ls.listen(512)
    while True:
        c, a = ls.accept()
        threading.Thread(target=tls_conn, args=(c, addr, a[0], ctx), daemon=True).start()


def udp_loop(addr):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((addr, PLAIN))
    def one(d, a):
        r = answer(addr, a[0], d)
        if r is not None:
            s.sendto(r, a)
    while True:
        d, a = s.recvfrom(4096)
        threading.Thread(target=one, args=(d, a), daemon=True).start()


def tcp_plain(addr):
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind((addr, PLAIN))
    ls.listen(64)

    def one(c, src):
        try:
            while True:
                q = recvn(c, struct.unpack("!H", recvn(c, 2))[0])
                r = answer(addr, src, q)
                if r is not None:
                    c.sendall(struct.pack("!H", len(r)) + r)
        except (OSError, ConnectionError, struct.error):
            pass
        finally:
            c.close()
    while True:
        c, a = ls.accept()
        threading.Thread(target=one, args=(c, a[0]), daemon=True).start()


def main():
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(CRT, KEY)
    ctx.set_alpn_protocols(["h2"])
    threading.Thread(target=writer, daemon=True).start()
    for a in ADDRS:
        for p in TLS_PORTS:
            threading.Thread(target=tls_loop, args=(a, p, ctx), daemon=True).start()
        threading.Thread(target=udp_loop, args=(a,), daemon=True).start()
        if PLAIN not in TLS_PORTS:
            threading.Thread(target=tcp_plain, args=(a,), daemon=True).start()
    print("ready", flush=True)
    while True:
        time.sleep(3600)


main()

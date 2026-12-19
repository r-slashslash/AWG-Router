"""Маленькие серверы для сквозных проверок (tests/domains_socks_e2e.py): запускаются в своих
сетевых пространствах как отдельные процессы.

    python3 e2e_servers.py http  <ответ> <ip> [<ip>…]      TCP :80 и :443 → «<ответ> from <адрес клиента>»
    python3 e2e_servers.py echo  <ответ> <ip> [<ip>…]      UDP :7 и :443 → «<ответ>»
    python3 e2e_servers.py dns   <ip> <имя>=<A|CNAME:имя> …  DNS :53 (UDP и TCP), зона из аргументов
    python3 e2e_servers.py dot   <ip> <сертификат> <ключ> <имя>=… DNS по TLS (DoT) :853, та же зона; соединение живёт,
                                                         пока клиент его не закроет (как у настоящих серверов)
    В зоне: «*.<зона>» — любое имя в ней (у каждого запроса новое имя — кэш спрашивающего его не знает); «<A>~<с>» —
    ответ через столько секунд (запрос долго «в пути»; UDP и DoT).
    python3 e2e_servers.py socks <ip> <порт> [<логин> <пароль> [<имя>=<ip> …]]   SOCKS5: CONNECT
                                                         (в т. ч. по имени из списка) и UDP ASSOCIATE
С переменной AWGR_PEERS=<файл> SOCKS5 дописывает туда адрес каждого, кто подключился (tests/addrs_e2e.py: с какого
адреса сервера пришёл выход).
"""
import os
import select
import socket
import ssl
import struct
import sys
import threading
import time

HOSTS: dict[str, str] = {}      # имена, которые «знает» тестовый SOCKS5 (CONNECT по имени)


def http(answer, ips):
    def serve(ip, port):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((ip, port))
        s.listen(32)
        while True:
            c, a = s.accept()
            c.sendall(f"{answer} from {a[0]}".encode())
            c.close()
    for ip in ips:
        threading.Thread(target=serve, args=(ip, 80), daemon=True).start()
        threading.Thread(target=serve, args=(ip, 443), daemon=True).start()   # цель проверки socks.check
    threading.Event().wait()


def echo(answer, ips):
    def serve(ip, port):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((ip, port))
        while True:
            _, a = s.recvfrom(2048)
            s.sendto(answer.encode(), a)
    for ip in ips:
        threading.Thread(target=serve, args=(ip, 7), daemon=True).start()
        threading.Thread(target=serve, args=(ip, 443), daemon=True).start()   # «QUIC»
    threading.Event().wait()


# ------------------------------------------------------------------ DNS
def _name(msg, off):
    labels = []
    while True:
        n = msg[off]
        if n & 0xC0 == 0xC0:
            name, _ = _name(msg, ((n & 0x3F) << 8) | msg[off + 1])
            return ".".join(labels + ([name] if name else [])), off + 2
        off += 1
        if n == 0:
            return ".".join(labels), off
        labels.append(msg[off:off + n].decode().lower())
        off += n


def _enc(name):
    return b"".join(bytes([len(x)]) + x.encode() for x in name.split(".") if x) + b"\0"


def _zone_get(zone, name):
    """Запись имени: своя или «*.<родитель>»; без задержки «~<с>»."""
    v = zone.get(name)
    if v is None and "." in name:
        v = zone.get("*." + name.split(".", 1)[1])
    return v.split("~", 1)[0] if v is not None else None


def dns_delay(q, zone) -> float:
    """Через сколько секунд отвечать на запрос (запись «<A>~<с>»; нет — сразу)."""
    try:
        name = _name(q, 12)[0]
    except (IndexError, UnicodeDecodeError):
        return 0.0
    v = zone.get(name)
    if v is None and "." in name:
        v = zone.get("*." + name.split(".", 1)[1])
    return float(v.split("~", 1)[1]) if v and "~" in v else 0.0


def dns_answer(q, zone):
    qid, flags = struct.unpack("!HH", q[:4])
    name, off = _name(q, 12)
    qtype = struct.unpack("!H", q[off:off + 2])[0]
    question = q[12:off + 4]
    rrs, cur = [], name
    for _ in range(8):
        v = _zone_get(zone, cur)
        if v is None:
            break
        if v.startswith("CNAME:"):
            target = v[6:]
            rrs.append(_enc(cur) + struct.pack("!HHIH", 5, 1, 60, len(_enc(target))) + _enc(target))
            cur = target
            continue
        if qtype == 1:
            rrs.append(_enc(cur) + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(v))
        elif qtype == 28:
            rrs.append(_enc(cur) + struct.pack("!HHIH", 28, 1, 60, 16) + socket.inet_pton(socket.AF_INET6, "2001:db8::1"))
        break
    rcode = 0 if _zone_get(zone, cur) is not None or rrs else 3
    return struct.pack("!HHHHHH", qid, 0x8180 | (flags & 0x0100) | rcode, 1, len(rrs), 0, 0) + question + b"".join(rrs)


def dns(ip, entries):
    zone = dict(e.split("=", 1) for e in entries)

    def udp():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((ip, 53))
        while True:
            q, a = s.recvfrom(4096)
            d = dns_delay(q, zone)
            if d:
                threading.Timer(d, s.sendto, (dns_answer(q, zone), a)).start()
            else:
                s.sendto(dns_answer(q, zone), a)

    def tcp():
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((ip, 53))
        s.listen(16)
        while True:
            c, _ = s.accept()
            try:
                n = struct.unpack("!H", c.recv(2))[0]
                q = b""
                while len(q) < n:
                    q += c.recv(n - len(q))
                r = dns_answer(q, zone)
                c.sendall(struct.pack("!H", len(r)) + r)
            finally:
                c.close()
    threading.Thread(target=udp, daemon=True).start()
    threading.Thread(target=tcp, daemon=True).start()
    threading.Event().wait()


def dot(ip, crt, key, entries):
    """DNS по TLS (DoT, порт 853): запросы одного соединения — по очереди, соединение — пока клиент его держит (пул
    соединений программы DNS на сервере переиспользует его — так видно, открывает ли она новые)."""
    zone = dict(e.split("=", 1) for e in entries)
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(crt, key)
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, 853))
    s.listen(16)

    def conn(c):
        try:
            c = ctx.wrap_socket(c, server_side=True)
            while True:
                head = _recv(c, 2)
                q = _recv(c, struct.unpack("!H", head)[0])
                d = dns_delay(q, zone)
                if d:
                    time.sleep(d)
                r = dns_answer(q, zone)
                c.sendall(struct.pack("!H", len(r)) + r)
        except (OSError, ConnectionError, struct.error, ssl.SSLError):
            pass
        finally:
            c.close()
    while True:
        c, _ = s.accept()
        threading.Thread(target=conn, args=(c,), daemon=True).start()


# ---------------------------------------------------------------- SOCKS5
def _recv(c, n):
    b = b""
    while len(b) < n:
        x = c.recv(n - len(b))
        if not x:
            raise OSError("closed")
        b += x
    return b


def _pipe(a, b):
    socks_ = [a, b]
    try:
        while socks_:
            r, _, _ = select.select(socks_, [], [], 60)
            if not r:
                return
            for s in r:
                d, to = s.recv(65536), b if s is a else a
                if d:
                    to.sendall(d)
                else:                       # одна сторона закончила — другая ещё отвечает (отдача файла и ответ сайта)
                    socks_.remove(s)
                    to.shutdown(socket.SHUT_WR)
    except OSError:
        pass
    finally:
        a.close()
        b.close()


def _addr(c):
    atyp = _recv(c, 1)[0]
    if atyp == 1:
        host = socket.inet_ntoa(_recv(c, 4))
    elif atyp == 3:
        host = _recv(c, _recv(c, 1)[0]).decode()
    else:
        host = socket.inet_ntop(socket.AF_INET6, _recv(c, 16))
    return host, struct.unpack("!H", _recv(c, 2))[0]


def socks_client(c, user, pw):
    try:
        ver, n = _recv(c, 2)
        methods = _recv(c, n)
        want = 2 if user else 0
        if want not in methods:
            c.sendall(b"\x05\xff")
            return
        c.sendall(bytes([5, want]))
        if user:
            _recv(c, 1)
            u = _recv(c, _recv(c, 1)[0]).decode()
            p = _recv(c, _recv(c, 1)[0]).decode()
            if (u, p) != (user, pw):
                c.sendall(b"\x01\x01")
                return
            c.sendall(b"\x01\x00")
        _, cmd, _ = _recv(c, 3)
        host, port = _addr(c)
        if cmd == 1:
            try:
                r = socket.create_connection((HOSTS.get(host, host), port), timeout=5)
            except OSError:
                c.sendall(b"\x05\x05\x00\x01\0\0\0\0\0\0")
                return
            c.sendall(b"\x05\x00\x00\x01" + socket.inet_aton(r.getsockname()[0]) + struct.pack("!H", r.getsockname()[1]))
            _pipe(c, r)
        elif cmd == 3:
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.bind((c.getsockname()[0], 0))
            c.sendall(b"\x05\x00\x00\x01" + socket.inet_aton(u.getsockname()[0]) + struct.pack("!H", u.getsockname()[1]))
            client = None
            while True:
                r, _, _ = select.select([u, c], [], [], 60)
                if not r or c in r and not c.recv(1):
                    return
                if u not in r:
                    continue
                d, a = u.recvfrom(65536)
                if client is None or a == client:
                    client = a
                    off = 3
                    atyp = d[off]
                    off += 1
                    if atyp == 1:
                        dst = socket.inet_ntoa(d[off:off + 4]); off += 4
                    elif atyp == 3:
                        ln = d[off]; dst = d[off + 1:off + 1 + ln].decode(); off += 1 + ln
                    else:
                        continue
                    dport = struct.unpack("!H", d[off:off + 2])[0]
                    u.sendto(d[off + 2:], (dst, dport))
                else:
                    u.sendto(b"\0\0\0\x01" + socket.inet_aton(a[0]) + struct.pack("!H", a[1]) + d, client)
        else:
            c.sendall(b"\x05\x07\x00\x01\0\0\0\0\0\0")
    except OSError:
        pass
    finally:
        c.close()


def stream(addrs):
    """Поток данных без конца (замер скорости): адреса «ip:порт». Что прислал клиент, не читается."""
    def client(c):
        try:
            buf = b"x" * 65536
            while True:
                c.sendall(buf)
        except OSError:
            pass

    def serve(ip, port):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((ip, port))
        s.listen(16)
        while True:
            c, _ = s.accept()
            threading.Thread(target=client, args=(c,), daemon=True).start()
    for a in addrs:
        ip, port = a.rsplit(":", 1)
        threading.Thread(target=serve, args=(ip, int(port)), daemon=True).start()
    threading.Event().wait()


def socks5(ip, port, user="", pw=""):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, int(port)))
    s.listen(64)
    peers = os.environ.get("AWGR_PEERS")
    while True:
        c, a = s.accept()
        if peers:
            with open(peers, "a") as f:
                f.write(a[0] + "\n")
        threading.Thread(target=socks_client, args=(c, user, pw), daemon=True).start()


if __name__ == "__main__":
    kind, args = sys.argv[1], sys.argv[2:]
    if kind == "http":
        http(args[0], args[1:])
    elif kind == "echo":
        echo(args[0], args[1:])
    elif kind == "stream":
        stream(args)
    elif kind == "dns":
        dns(args[0], args[1:])
    elif kind == "dot":
        dot(args[0], args[1], args[2], args[3:])
    elif kind == "socks":
        HOSTS.update(a.split("=", 1) for a in args[4:])
        socks5(*args[:4])

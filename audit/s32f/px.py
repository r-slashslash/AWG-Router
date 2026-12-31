"""ВРЕМЕННЫЙ стенд проверки Я, часть 4б: прокси SOCKS5 с причудами. px.py <адрес> <порт> <логин|-> <пароль> <файл причуд JSON> [адрес отправителя]
Причуды (файл читается на каждое соединение): drop, refuse, open — списки адресов сайтов (пакеты теряются, отказ, «открыто» и тишина); udp — false: не умеет;
relay — какой адрес назвать для UDP; login_wait — с перед ответом на логин; hold — не закрывать вслед за клиентом; dead — принять и молчать. В <файл>.n — счётчики."""
import contextlib, json, os, resource, select, socket, struct, sys, threading, time

IP, PORT, USER, PW, CTL = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
SRC = sys.argv[6] if len(sys.argv) > 6 else IP
N = {"open": 0, "all": 0, "udp": 0, "peak": 0, "login": 0}
MU = threading.Lock()


def ctl():
    try:
        return json.load(open(CTL))
    except (OSError, ValueError):
        return {}


def rn(s, n):
    b = b""
    while len(b) < n:
        d = s.recv(n - len(b))
        if not d:
            raise OSError("end")
        b += d
    return b


def addr(s, t):
    if t == 1:
        a = socket.inet_ntoa(rn(s, 4))
    elif t == 3:
        a = rn(s, rn(s, 1)[0]).decode()
        a = {"rule.t.test": "198.51.100.81"}.get(a, a)
    else:
        a = socket.inet_ntop(socket.AF_INET6, rn(s, 16))
    return a, struct.unpack("!H", rn(s, 2))[0]


def relay(s, c):
    """UDP ASSOCIATE: один сокет к клиенту, один — к сайтам."""
    u, o = socket.socket(socket.AF_INET6 if ":" in IP else socket.AF_INET, socket.SOCK_DGRAM), socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind((IP, 0))
    o.bind((SRC, 0))
    s.sendall((b"\5\0\0\4" + socket.inet_pton(socket.AF_INET6, IP) if ":" in IP else b"\5\0\0\1" + socket.inet_aton(c.get("relay") or IP)) + struct.pack("!H", u.getsockname()[1]))
    with MU:
        N["udp"] += 1
    who = None
    try:
        while True:
            po = select.poll()
            [po.register(z, select.POLLIN) for z in (s, u, o)]
            fds = {z.fileno(): z for z in (s, u, o)}
            for x in [fds[f] for f, _ in po.poll(300000)]:
                if x is s:
                    if not s.recv(100):
                        return
                elif x is u:
                    d, who = u.recvfrom(65536)
                    if d[3] == 1:
                        with contextlib.suppress(OSError):
                            o.sendto(d[10:], (socket.inet_ntoa(d[4:8]), struct.unpack("!H", d[8:10])[0]))
                else:
                    d, a = o.recvfrom(65536)
                    if who:
                        u.sendto(b"\0\0\0\1" + socket.inet_aton(a[0]) + struct.pack("!H", a[1]) + d, who)
    finally:
        u.close()
        o.close()


def pump(a, b, hold):
    with contextlib.suppress(OSError):
        while d := a.recv(262144):
            b.sendall(d)
    if not hold:
        with contextlib.suppress(OSError):
            b.shutdown(socket.SHUT_WR)


def one(s):
    c = ctl()
    o = None
    with MU:
        N["open"] += 1
        N["all"] += 1
        N["peak"] = max(N["peak"], N["open"])
    try:
        s.settimeout(900)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if c.get("dead"):                     # молчит, пока не закроет другая сторона: иначе потоки копятся тысячами
            while s.recv(4096):
                pass
            return
        _, k = rn(s, 2)
        ms = rn(s, k)
        want = 0 if USER == "-" else 2
        if want not in ms:
            s.sendall(b"\5\xff")
            return
        s.sendall(bytes([5, want]))
        if want:
            u = rn(s, rn(s, 2)[1])
            p = rn(s, rn(s, 1)[0])
            with MU:
                N["login"] += 1
            time.sleep(c.get("login_wait") or 0)
            ok = u == USER.encode() and p == PW.encode()
            s.sendall(bytes([1, not ok]))
            if not ok:
                return
        _, cmd, _, t = rn(s, 4)
        a, port = addr(s, t)
        if cmd == 3:
            if c.get("udp") is False:
                s.sendall(b"\5\7\0\1" + bytes(6))
                return
            return relay(s, c)
        if a in c.get("drop", ()):
            time.sleep(120)
            return
        if a in c.get("refuse", ()):
            s.sendall(b"\5\5\0\1" + bytes(6))
            return
        if a in c.get("open", ()):
            s.sendall(b"\5\0\0\1" + bytes(6))
            time.sleep(120)
            return
        try:
            o = socket.create_connection((a, port), 20, source_address=(SRC, 0))
        except OSError:
            s.sendall(b"\5\4\0\1" + bytes(6))
            return
        o.settimeout(900)
        o.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.sendall(b"\5\0\0\1" + socket.inet_aton(SRC) + struct.pack("!H", o.getsockname()[1]))
        h = threading.Thread(target=pump, args=(o, s, c.get("hold")), daemon=True)
        h.start()
        pump(s, o, c.get("hold"))
        h.join()
    except (OSError, IndexError, struct.error):
        pass
    finally:
        for x in (s, o):
            if x is not None:
                x.close()
        with MU:
            N["open"] -= 1


def tell():
    while True:
        time.sleep(0.5)
        with open(CTL + ".n~", "w") as f:
            json.dump(N, f)
        os.replace(CTL + ".n~", CTL + ".n")


threading.stack_size(262144)
try:
    resource.setrlimit(resource.RLIMIT_NOFILE, (200000, 200000))
except ValueError:
    resource.setrlimit(resource.RLIMIT_NOFILE, (resource.getrlimit(resource.RLIMIT_NOFILE)[1],) * 2)
t = socket.create_server((IP, PORT), family=socket.AF_INET6 if ":" in IP else socket.AF_INET, backlog=4096)
threading.Thread(target=tell, daemon=True).start()
while True:
    try:
        threading.Thread(target=one, args=(t.accept()[0],), daemon=True).start()
    except (OSError, RuntimeError) as e:
        print(time.strftime("%H:%M:%S"), repr(e), file=sys.stderr, flush=True)
        time.sleep(0.05)

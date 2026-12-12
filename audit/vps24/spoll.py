"""Стенд части 5 этапа 2.4: взгляд за входом SOCKS5 раз в ~0,02 с без запуска программ (основа — poll.py части 6г).

Что видно в каждой строке (строка — при каждой смене):
- port — ListenPort файла панели (awg-server/socks/socks.conf; перечитывается, когда файл поменялся);
- tcp, udp — слушает ли кто-то этот порт в сети хоста (/proc/net/tcp{,6} — LISTEN, /proc/net/udp{,6}): сокеты открывает
  панель в сети хоста и отдаёт программе входа (С25), так что «слушает» и есть «порт открыт программой»;
- fw — таблица inet awgr_sport на хосте (первый слой «Принимать подключения»; есть только при одной галочке);
- sp — Pid главного процесса входа (awg-router-socks), sg — его страж inet awgr_sguard: full (есть правило с rt — «только
  к адресу готовности»), closed (таблица без rt — закрытый страж), none, ?;
- режим контейнера: rt — Pid маршрутизатора, ready — адрес готовности на нём;
- режим хоста: cable — есть ли awgs0, htab — таблица панели ip awgr с awgs0 (with) или без (without) — только пока кабель есть.
Порядок чтения — обратный порядку панели (порт → файрвол → страж → маршрутизатор): иначе смена между чтениями дала бы
ложное окно «порт без стража».
    spoll.py <секунд> [container|host]"""
import ctypes
import http.client
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time

CONF = "/opt/awg-router/awg-server/socks/socks.conf"
LINK = "/opt/awg-router/data/link.json"
libc = ctypes.CDLL(None, use_errno=True)
SLEEP = float(os.environ.get("SPOLL_SLEEP", "0.02"))   # тестовый VPS (1 vCPU) — 0,05
CLONE_NEWNET = 0x40000000
ME = os.open("/proc/self/ns/net", os.O_RDONLY)
FAM = {2: "ip", 10: "ip6", 1: "inet"}
RT_EXPR = b"\x07\x00\x01\x00rt\x00"          # NFTA_EXPR_NAME "rt" — выражение rt ip nexthop полного стража


class UHTTP(http.client.HTTPConnection):
    def __init__(self):
        super().__init__("localhost", timeout=0.15)

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(0.15)
        s.connect("/var/run/docker.sock")
        self.sock = s


def docker_state(name):
    try:
        c = UHTTP()
        c.request("GET", f"/containers/{name}/json")
        r = c.getresponse()
        d = json.loads(r.read() or b"{}")
        c.close()
        st = d.get("State") or {}
        return (int(st.get("Pid") or 0) if st.get("Running") else 0), d.get("Id") or ""
    except Exception:  # noqa: BLE001
        return None


def scan(cid):
    for p in os.listdir("/proc"):
        if not p.isdigit():
            continue
        try:
            with open(f"/proc/{p}/cgroup") as f:
                if cid not in f.read():
                    continue
            with open(f"/proc/{p}/status") as f:
                ns = re.search(r"^NSpid:\s+(.*)$", f.read(), re.M)
        except OSError:
            continue
        if ns and ns[1].split()[-1] == "1" and len(ns[1].split()) > 1:
            return int(p)
    return 0


class Box:
    def __init__(self, name):
        self.name, self.pid, self.at, self.cid = name, 0, 0.0, ""

    def get(self):
        now = time.time()
        if self.pid > 0 and os.path.exists(f"/proc/{self.pid}/ns/net") and now - self.at < 1:
            return self.pid
        st = docker_state(self.name)
        if st is not None:
            self.pid, self.cid = st
            self.at = now
        elif self.pid > 0 and os.path.exists(f"/proc/{self.pid}/ns/net"):
            self.at = now - 0.8
        else:
            self.pid = scan(self.cid) if self.cid else -1
            self.at = now
        return self.pid


def nl(pid, msg):
    """Ответы netlink nf_tables на запрос-дамп в сети процесса (None — своя): список (тип, данные сообщения) или None."""
    fd = None
    try:
        if pid:
            fd = os.open(f"/proc/{pid}/ns/net", os.O_RDONLY)
            if libc.setns(fd, CLONE_NEWNET):
                return None
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)
    except OSError:
        return None
    finally:
        if fd is not None:
            libc.setns(ME, CLONE_NEWNET)
            os.close(fd)
    out = []
    try:
        s.settimeout(1)
        s.bind((0, 0))
        s.send(msg)
        while True:
            data = s.recv(262144)
            off = 0
            while off + 16 <= len(data):
                ln, typ = struct.unpack_from("=IH", data, off)
                if typ == 3:
                    return out
                if typ == 2:
                    err = struct.unpack_from("=i", data, off + 16)[0]
                    return out if err == 0 else ("ENOENT" if err == -2 else None)
                if ln < 16:
                    return None
                out.append((typ, data[off:off + ln]))
                off += (ln + 3) & ~3
    except OSError:
        return None
    finally:
        s.close()


def tables(pid=None):
    got = nl(pid, struct.pack("=IHHII", 20, (10 << 8) | 1, 0x301, 1, 0) + struct.pack("=BBH", 0, 0, 0))
    if got is None or got == "ENOENT":
        return None
    out = set()
    for _, m in got:
        fam, a = m[16], 20
        while a + 4 <= len(m):
            alen, atype = struct.unpack_from("=HH", m, a)
            if alen < 4:
                break
            if atype & 0x7FFF == 1:
                out.add(f"{FAM.get(fam, fam)} {m[a + 4:a + alen].rstrip(bytes(1)).decode()}")
            a += (alen + 3) & ~3
    return out


def guard(pid):
    """Страж входа: full | closed | none | ?  (дамп правил таблицы inet awgr_sguard; NFT_MSG_GETRULE = 7)."""
    name = b"awgr_sguard\x00"
    attr = struct.pack("=HH", 4 + len(name), 1) + name + bytes((-len(name)) % 4)
    body = struct.pack("=BBH", 1, 0, 0) + attr                       # nfgenmsg: семейство inet
    msg = struct.pack("=IHHII", 16 + len(body), (10 << 8) | 7, 0x301, 2, 0) + body
    got = nl(pid, msg)
    if got == "ENOENT":
        return "none"
    if got is None:
        return "?"
    mine = [m for _, m in got if b"awgr_sguard\x00" in m]
    if not mine:
        t = tables(pid)
        if t is None:
            return "?"
        return "closed" if "inet awgr_sguard" in t else "none"
    return "full" if any(RT_EXPR in m for m in mine) else "closed"


def read(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return None


class Port:
    def __init__(self):
        self.mt, self.port = None, None

    def get(self):
        try:
            mt = os.stat(CONF).st_mtime_ns
        except OSError:
            self.mt, self.port = None, None
            return None
        if mt != self.mt:
            m = re.search(r"^ListenPort\s*=\s*(\d+)", read(CONF) or "", re.M)
            self.mt, self.port = mt, (int(m[1]) if m else None)
        return self.port


def listening(port):
    """(tcp, udp): слушает ли кто-то порт в сети хоста."""
    if not port:
        return False, False
    hx = f":{port:04X}"
    tcp = udp = False
    for f in ("/proc/net/tcp", "/proc/net/tcp6"):
        for ln in (read(f) or "").splitlines()[1:]:
            p = ln.split()
            if len(p) > 3 and p[1].endswith(hx) and p[3] == "0A":
                tcp = True
                break
    for f in ("/proc/net/udp", "/proc/net/udp6"):
        for ln in (read(f) or "").splitlines()[1:]:
            p = ln.split()
            if len(p) > 3 and p[1].endswith(hx) and p[2].endswith(":0000"):
                udp = True
                break
    return tcp, udp


def ready_ip():
    try:
        n = ipaddress.ip_network(json.loads(read(LINK) or "{}")["subnet"])
        return str(n.network_address + 14)
    except Exception:  # noqa: BLE001
        return None


def gen():
    """Поколение правил nftables хоста (NFT_MSG_GETGEN = 16): меняется при любой смене правил — таблицу панели перечитывать
    только тогда (nft -t со списками стран — десятые доли секунды)."""
    got = nl(None, struct.pack("=IHHII", 20, (10 << 8) | 16, 0x5, 3, 0) + struct.pack("=BBH", 0, 0, 0))
    if not got or got == "ENOENT":
        return None
    m = got[0][1]
    a = 20
    while a + 8 <= len(m):
        alen, atype = struct.unpack_from("=HH", m, a)
        if atype & 0x7FFF == 1 and alen >= 8:
            return struct.unpack_from(">I", m, a + 4)[0]
        a += (alen + 3) & ~3
    return None


HTAB = {"gen": None, "val": "?"}


def host_tab():
    g = gen()
    if g is not None and g == HTAB["gen"]:
        return HTAB["val"]
    v = host_tab_read()
    if g is not None and g == gen():          # за чтение правила не менялись — запомнить
        HTAB.update(gen=g, val=v)
    return v


def host_tab_read():
    t = tables()
    if t is None:
        return "?"
    if "ip awgr" not in t:
        return "none"
    try:
        p = subprocess.run(["nft", "-t", "list", "table", "ip", "awgr"], capture_output=True, text=True, timeout=5)
    except Exception:  # noqa: BLE001
        return "?"
    if p.returncode:
        return "none"
    return "with" if "awgs0" in p.stdout else "without"


def yn(v):
    return "?" if v is None else ("yes" if v else "no")


if len(sys.argv) > 2 and sys.argv[2] == "selftest":
    sp = Box("awg-router-socks").get()
    print("own:", sorted(tables() or []), "gen:", gen(), "port:", Port().get(), "listen:", listening(Port().get()),
          "socks pid:", sp, "guard:", guard(sp) if sp > 0 else "-")
    sys.exit(0)
end = time.time() + float(sys.argv[1])
host = len(sys.argv) > 2 and sys.argv[2] == "host"
sx, rt, pt = Box("awg-router-socks"), Box("awg-router-net"), Port()
prev = None
n, last, worst, since = 0, time.time(), 0.0, time.time()
while time.time() < end:
    now = time.time()
    n, worst, last = n + 1, max(worst, now - last), now
    if now - since >= 5:
        print(f"# {now:.3f} avg={(now - since) / n:.4f} max={worst:.3f}", flush=True)
        n, worst, since = 0, 0.0, now
    port = pt.get()
    tcp, udp = listening(port)
    t = tables()
    fw = None if t is None else "inet awgr_sport" in t
    sp = sx.get()
    sg = guard(sp) if sp > 0 else "none"
    if host:
        cable = os.path.isdir("/sys/class/net/awgs0")
        htab = host_tab() if cable else "-"
        if cable and htab != "with":
            cable = os.path.isdir("/sys/class/net/awgs0")       # ушёл между чтениями — не окно
            htab = htab if cable else "-"
        cur = (port, yn(tcp), yn(udp), yn(fw), sp, sg, yn(cable), htab)
        line = (f"port={port} tcp={cur[1]} udp={cur[2]} fw={cur[3]} sp={sp} sg={sg} cable={cur[6]} htab={htab}")
    else:
        pr = rt.get()
        ready = False
        if pr > 0:
            rip, fib = ready_ip(), read(f"/proc/{pr}/net/fib_trie")
            ready = None if fib is None else bool(rip and re.search(r"\|-- " + re.escape(rip) + r"\n\s+/32 host LOCAL", fib))
        cur = (port, yn(tcp), yn(udp), yn(fw), sp, sg, pr, yn(ready))
        line = f"port={port} tcp={cur[1]} udp={cur[2]} fw={cur[3]} sp={sp} sg={sg} rt={pr} ready={cur[7]}"
    if cur != prev:
        print(f"{time.time():.3f} {line}", flush=True)
        prev = cur
    time.sleep(SLEEP)

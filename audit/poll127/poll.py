"""Стенд части 2б: опрос раз в ~0,03 с без запуска программ. Вход (amnezia-awg2): Pid, awg0 в его сети, страж (table ip
awgr_guard), прежняя таблица панели (table ip awgr — устройство до 1.27.0). Маршрутизатор (awg-router-net): Pid, правила
(table ip awgr), адрес готовности (локальный адрес в его сети). Ворота на хосте (inet awgr_gate с портами). Таблицы
nftables — запросом netlink из сети процесса (сокет открывается и закрывается за один взгляд: сеть умершего контейнера
опрос не держит). Строка — при каждой смене состояния; строки «# …» — темп самого опроса."""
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

LINK = "/opt/awg-router/data/link.json"
libc = ctypes.CDLL(None, use_errno=True)
CLONE_NEWNET = 0x40000000
ME = os.open("/proc/self/ns/net", os.O_RDONLY)
FAM = {2: "ip", 10: "ip6", 1: "inet"}


class UHTTP(http.client.HTTPConnection):
    def __init__(self):
        super().__init__("localhost", timeout=0.15)

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(0.15)
        s.connect("/var/run/docker.sock")
        self.sock = s


def docker_state(name):
    """(Pid или 0, Id контейнера); None — Docker не ответил (перезапускается: контейнеры он запускает раньше, чем
    начинает отвечать)."""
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
    """Главный процесс контейнера без Docker: процесс с номером 1 в своём пространстве и Id контейнера в cgroup."""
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
    """Pid контейнера: пока процесс жив — без Docker (раз в секунду сверка); умер или не запущен — у Docker каждый раз, а
    пока Docker не отвечает — по /proc (Id контейнера при перезапуске тот же)."""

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
            self.at = now - 0.8                    # жив, Docker занят: сверить чуть позже
        elif self.cid and now - self.at >= 0.05:          # Docker молчит (загрузка): /proc, не чаще раза в 0,05 с
            self.pid = scan(self.cid)
            self.at = now
        elif not self.cid:
            self.pid = -1
        return self.pid


def tables(pid=None):
    """Таблицы nftables в сети процесса (None — в своей): {"ip awgr", …}; None — узнать не вышло."""
    fd = None
    try:
        if pid:
            fd = os.open(f"/proc/{pid}/ns/net", os.O_RDONLY)
            if libc.setns(fd, CLONE_NEWNET):
                return None
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)          # NETLINK_NETFILTER
    except OSError:
        return None
    finally:
        if fd is not None:
            libc.setns(ME, CLONE_NEWNET)
            os.close(fd)
    try:
        s.settimeout(1)
        s.bind((0, 0))
        # NFT_MSG_GETTABLE (подсистема nf_tables — 10), NLM_F_REQUEST | NLM_F_DUMP; nfgenmsg: семейство 0 — все
        s.send(struct.pack("=IHHII", 20, (10 << 8) | 1, 0x301, 1, 0) + struct.pack("=BBH", 0, 0, 0))
        out = set()
        while True:
            data = s.recv(65536)
            off = 0
            while off + 16 <= len(data):
                ln, typ = struct.unpack_from("=IH", data, off)
                if typ == 3:                                               # NLMSG_DONE
                    return out
                if typ == 2 or ln < 16:                                    # NLMSG_ERROR
                    return None
                fam, a = data[off + 16], off + 20
                while a + 4 <= off + ln:
                    alen, atype = struct.unpack_from("=HH", data, a)
                    if alen < 4:
                        break
                    if atype & 0x7FFF == 1:                                # NFTA_TABLE_NAME
                        out.add(f"{FAM.get(fam, fam)} {data[a + 4:a + alen].rstrip(bytes(1)).decode()}")
                    a += (alen + 3) & ~3
                off += (ln + 3) & ~3
    except OSError:
        return None
    finally:
        s.close()


def read(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return None


def ready_ip():
    try:
        n = ipaddress.ip_network(json.loads(read(LINK) or "{}")["subnet"])
        return str(n.network_address + 14)
    except Exception:  # noqa: BLE001
        return None


def yn(v):
    return "?" if v is None else ("yes" if v else "no")


def gate_closed():
    """Ворота: таблица есть (netlink) — тогда уже программой nft, есть ли порты в наборе (такое бывает секунды)."""
    t = tables()
    if not t or "inet awgr_gate" not in t:
        return False
    try:
        g = subprocess.run(["nft", "list", "set", "inet", "awgr_gate", "ports"], capture_output=True, text=True,
                           timeout=3).stdout
    except Exception:  # noqa: BLE001
        return False
    return "elements" in g


if len(sys.argv) > 2 and sys.argv[2] == "selftest":
    print("own:", sorted(tables() or []), "pid 1:", sorted(tables(1) or []))
    sys.exit(0)
end = time.time() + float(sys.argv[1])
inp, rt = Box("amnezia-awg2"), Box("awg-router-net")
# часть 3 (VPS, загрузка): Id контейнеров с прошлой загрузки — пока Docker не отвечает, их процессы ищутся по /proc
for ln in (read(os.environ.get("POLL_IDS", "")) or "").splitlines() if os.environ.get("POLL_IDS") else []:
    nm, _, cid = ln.partition(" ")
    for b in (inp, rt):
        if b.name == nm and cid.strip():
            b.cid = cid.strip()
prev = None
n, last, worst, since = 0, time.time(), 0.0, time.time()
while time.time() < end:
    now = time.time()
    n, worst, last = n + 1, max(worst, now - last), now
    if now - since >= 5:
        print(f"# {now:.3f} avg={(now - since) / n:.4f} max={worst:.3f}", flush=True)
        n, worst, since = 0, 0.0, now
    gate = "yes" if gate_closed() else "no"       # ворота — раньше входа: панель открывает их после стража
    pi, pr = inp.get(), rt.get()
    up = guard = old = rules = ready = False
    if pi > 0:
        dev = read(f"/proc/{pi}/net/dev")
        up = None if dev is None else "awg0:" in dev
        t = tables(pi)
        guard = None if t is None else "ip awgr_guard" in t
        old = None if t is None else "ip awgr" in t
    if pr > 0:
        rip, fib = ready_ip(), read(f"/proc/{pr}/net/fib_trie")          # адрес готовности — раньше правил: панель ставит
        ready = None if fib is None else bool(rip and re.search(r"\|-- " + re.escape(rip) + r"\n\s+/32 host LOCAL", fib))
        t = tables(pr)                                                    # его после правил
        rules = None if t is None else "ip awgr" in t
    cur = (pi, yn(up), yn(guard), yn(old), pr, yn(rules), yn(ready), gate)
    if cur != prev:
        print(f"{time.time():.3f} in={pi} up={cur[1]} guard={cur[2]} old={cur[3]} rt={pr} rules={cur[5]} ready={cur[6]} "
              f"gate={gate}", flush=True)
        prev = cur
    time.sleep(0.02)

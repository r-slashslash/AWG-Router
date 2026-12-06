"""Стенд части 4а этапа 2.2 (1.27.0; часть 4б — тот же на тестовом VPS, с POLL_IDS при загрузке): опрос раз в ~0,02 с
без запуска программ — оба входа сразу.

Режим контейнера: вход AmneziaWG (amnezia-awg2) — Pid, awg0, страж (ip awgr_guard), прежняя таблица панели (ip awgr,
устройство до 1.27.0); вход WireGuard (awg-router-wg) — Pid, awgw0, страж; маршрутизатор (awg-router-net) — Pid,
правила (ip awgr), адрес готовности; ворота на хосте (inet awgr_gate): закрыт ли порт AmneziaWG (любой порт набора,
кроме порта WireGuard) и порт WireGuard (ListenPort его конфига на диске). Таблицы nftables — запросом netlink из сети
процесса (сокет открывается и закрывается за один взгляд).
Режим хоста (второй аргумент host): awg0 и awgw0 (/sys/class/net), таблица панели ip awgr — есть ли и с awgw0 ли
(nft -t: без элементов именованных наборов — быстро и со списками стран).
Строка — при каждой смене состояния; строки «# …» — темп самого опроса.
    poll.py <секунд> [container|host]"""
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
WGCONF = "/opt/awg-router/awg-server/wg/awgw0.conf"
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
    """(Pid или 0, Id контейнера); None — Docker не ответил (контейнеры он запускает раньше, чем начинает отвечать)."""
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
        elif self.cid and now - self.at >= 0.05:   # Docker молчит (загрузка): /proc, не чаще раза в 0,05 с (1 vCPU)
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


class WgPort:
    """ListenPort сервера WireGuard из его конфига на диске (перечитывается, когда файл поменялся)."""

    def __init__(self):
        self.mt, self.port = None, None

    def get(self):
        try:
            mt = os.stat(WGCONF).st_mtime_ns
        except OSError:
            self.mt, self.port = None, None
            return None
        if mt != self.mt:
            m = re.search(r"^ListenPort\s*=\s*(\d+)", read(WGCONF) or "", re.M)
            self.mt, self.port = mt, (int(m[1]) if m else None)
        return self.port


def yn(v):
    return "?" if v is None else ("yes" if v else "no")


def gate_ports():
    """Порты в воротах: таблица есть (netlink) — тогда уже программой nft, какие порты в наборе (такое бывает секунды)."""
    t = tables()
    if not t or "inet awgr_gate" not in t:
        return set()
    try:
        g = subprocess.run(["nft", "list", "set", "inet", "awgr_gate", "ports"], capture_output=True, text=True,
                           timeout=3).stdout
    except Exception:  # noqa: BLE001
        return set()
    m = re.search(r"elements\s*=\s*\{([^}]*)\}", g, re.S)
    if not m:
        return set()
    return {int(x) for x in re.findall(r"(?<![\w.])(\d{2,5})(?![\w.])", re.sub(r"(timeout|expires)\s+\S+", "", m[1]))}


def host_table():
    """Таблица панели на хосте: none | without | with (awgw0 в её правилах); ? — узнать не вышло."""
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
    if "awgw0" in p.stdout:
        return "with"
    try:                                       # часть 4б: что взгляд прочитал как «без awgw0» (стенд, загрузка VPS)
        with open(f"/var/lib/awgr4b/poll-without-{time.time():.3f}.txt", "w") as f:
            f.write(f"rc={p.returncode} stdout_lines={len(p.stdout.splitlines())} stderr={p.stderr[:500]!r}\n")
            f.write("\n".join([ln for ln in p.stdout.splitlines() if "iifname" in ln or "table" in ln][:30]))
    except OSError:
        pass
    return "without"


if len(sys.argv) > 2 and sys.argv[2] == "selftest":
    print("own:", sorted(tables() or []), "pid 1:", sorted(tables(1) or []), "gate:", gate_ports())
    sys.exit(0)
end = time.time() + float(sys.argv[1])
host = len(sys.argv) > 2 and sys.argv[2] == "host"
inp, wgi, rt, wport = Box("amnezia-awg2"), Box("awg-router-wg"), Box("awg-router-net"), WgPort()
# часть 4б (VPS, загрузка): Id контейнеров с прошлой загрузки — пока Docker не отвечает, их процессы ищутся по /proc
for ln in (read(os.environ.get("POLL_IDS", "")) or "").splitlines() if os.environ.get("POLL_IDS") else []:
    nm, _, cid = ln.partition(" ")
    for b in (inp, wgi, rt):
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
    if host:
        # интерфейсы — раньше таблицы: панель ставит правила раньше службы, и смена между двумя чтениями не даст ложного окна
        a0 = os.path.isdir("/sys/class/net/awg0")
        w0 = os.path.isdir("/sys/class/net/awgw0")
        tab = host_table()
        if w0 and tab != "with":
            # уход идёт в обратном порядке (служба стоп, потом правила без awgw0): смена между двумя чтениями дала бы ложное
            # окно — awgw0 перечитать после таблицы
            w0 = os.path.isdir("/sys/class/net/awgw0")
        cur = (yn(a0), yn(w0), tab)
        if cur != prev:
            print(f"{time.time():.3f} awg0={cur[0]} awgw0={cur[1]} tab={tab}", flush=True)
            prev = cur
        time.sleep(0.02)
        continue
    # ворота — раньше входов: панель открывает их после стража; адрес готовности — раньше правил: панель ставит его после
    wp = wport.get()
    gp = gate_ports()
    ga = "yes" if any(p != wp for p in gp) else "no"
    gw = "yes" if wp is not None and wp in gp else "no"
    pi, pw, pr = inp.get(), wgi.get(), rt.get()
    up = guard = old = rules = ready = wup = wguard = False
    if pi > 0:
        dev = read(f"/proc/{pi}/net/dev")
        up = None if dev is None else "awg0:" in dev
        t = tables(pi)
        guard = None if t is None else "ip awgr_guard" in t
        old = None if t is None else "ip awgr" in t
    if pw > 0:
        dev = read(f"/proc/{pw}/net/dev")
        wup = None if dev is None else "awgw0:" in dev
        t = tables(pw)
        wguard = None if t is None else "ip awgr_guard" in t
    if pr > 0:
        rip, fib = ready_ip(), read(f"/proc/{pr}/net/fib_trie")
        ready = None if fib is None else bool(rip and re.search(r"\|-- " + re.escape(rip) + r"\n\s+/32 host LOCAL", fib))
        t = tables(pr)
        rules = None if t is None else "ip awgr" in t
    cur = (pi, yn(up), yn(guard), yn(old), pw, yn(wup), yn(wguard), pr, yn(rules), yn(ready), ga, gw, wp)
    if cur != prev:
        print(f"{time.time():.3f} in={pi} up={cur[1]} guard={cur[2]} old={cur[3]} win={pw} wup={cur[5]} wguard={cur[6]} "
              f"rt={pr} rules={cur[8]} ready={cur[9]} ga={ga} gw={gw} wport={wp}", flush=True)
        prev = cur
    time.sleep(0.02)

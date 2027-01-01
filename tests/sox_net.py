"""Своя сеть для проверок выходов SOCKS5 в настоящем ядре (tests/test_v127_s31f.py, только root, `unshare -n`): клиент — в своём
сетевом пространстве за veth, «сервер» — здесь, с правилами панели, таблицами маршрутов и программой выходов. iproute2 не нужен:
то, что зовёт движок (`ip -batch`, `ip -j rule show`), исполняет Ip — через netlink."""
import ctypes
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import threading

NEWLINK, NEWADDR, NEWROUTE, DELROUTE, NEWRULE, DELRULE, GETRULE = 16, 20, 24, 25, 32, 33, 34
CREATE, EXCL, REPLACE, DUMP = 0x400, 0x200, 0x100, 0x300
NETS = {"main": 254, "local": 255}
_libc = ctypes.CDLL(None, use_errno=True)


def attr(t, d):
    return struct.pack("HH", len(d) + 4, t) + d + b"\0" * (-len(d) % 4)


def ask(typ, flags, body):
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0) as s:
        s.bind((0, 0))
        s.send(struct.pack("IHHII", 16 + len(body), typ, 5 | flags, 1, 0) + body)
        if flags & DUMP != DUMP:
            e = struct.unpack("i", s.recv(65536)[16:20])[0]
            if e:
                raise OSError(-e, os.strerror(-e))
            return []
        out = []
        while True:
            d = s.recv(1 << 18)
            while d:
                n, t = struct.unpack("IH", d[:6])
                if t in (2, 3):
                    return out
                out.append(d[16:n])
                d = d[(n + 3) & ~3:]


def net(x):
    a, _, p = x.partition("/")
    return socket.inet_aton(a), int(p or 32)


def link_up(name, mtu=0):
    ask(NEWLINK, 0, struct.pack("BxHiII", 0, 0, socket.if_nametoindex(name), 1, 1) + (attr(4, struct.pack("I", mtu)) if mtu else b""))


def addr(name, cidr):
    a, p = net(cidr)
    ask(NEWADDR, CREATE | REPLACE, struct.pack("BBBBi", 2, p, 0, 0, socket.if_nametoindex(name)) + attr(2, a) + attr(1, a))


def route(dst="0.0.0.0/0", via=None, dev=None, table=254, kind=1, src=None, metric=0, typ=NEWROUTE, mtu=0):
    a, p = net(dst)
    b = struct.pack("BBBBBBBBI", 2, p, 0, 0, table if table < 256 else 0, 4, 0 if via or kind == 7 else 254 if kind == 2 else 253, kind, 0)
    b += attr(15, struct.pack("I", table)) + (attr(1, a) if p else b"") + (attr(5, socket.inet_aton(via)) if via else b"")
    b += attr(4, struct.pack("i", socket.if_nametoindex(dev))) if dev else b""
    b += attr(7, socket.inet_aton(src)) if src else b""
    b += attr(8, attr(1, struct.pack("I", 1 << 2)) + attr(2, struct.pack("I", mtu))) if mtu else b""      # `mtu lock N`
    ask(typ, CREATE | REPLACE if typ == NEWROUTE else 0, b + (attr(6, struct.pack("I", metric)) if metric else b""))


def rule(typ, prio, table=254, mark=None, to=None, src=None, iif=None):
    a, p = net(to) if to else (b"", 0)
    f, n = net(src) if src else (b"", 0)
    b = struct.pack("BBBBBBBBI", 2, p, n, 0, table if table < 256 else 0, 0, 0, 1, 0) + attr(15, struct.pack("I", table))
    b += (attr(2, f) if src else b"") + (attr(3, iif.encode() + b"\0") if iif else b"")
    b += attr(6, struct.pack("I", prio)) + (attr(1, a) if to else b"") + (attr(10, struct.pack("I", mark)) if mark is not None else b"")
    ask(typ, CREATE | EXCL if typ == NEWRULE else 0, b)


def rules():
    """Как `ip -j rule show`."""
    out = []
    for b in ask(GETRULE, DUMP, struct.pack("BBBBBBBBI", 2, *[0] * 8)):
        fam, dlen = b[0], b[1]
        at, i = {}, 12
        while i + 4 <= len(b):
            n, t = struct.unpack("HH", b[i:i + 4])
            at[t] = b[i + 4:i + n]
            i += (n + 3) & ~3
        num = lambda t, d=0: struct.unpack("I", at[t])[0] if t in at else d  # noqa: E731
        if fam != 2:
            continue
        table = {v: k for k, v in NETS.items()}.get(num(15), str(num(15)))
        out.append({"priority": num(6), "src": "all", "table": table, **({"fwmark": hex(num(10))} if 10 in at else {}),
                    **({"dst": socket.inet_ntoa(at[1]), **({"dstlen": dlen} if dlen != 32 else {})} if 1 in at else {})})
    return out


def batch(line):
    """Одна строка `ip -batch`, какие пишет Engine._sync_rules."""
    w = line.split()
    opt = {k: w[i + 1] for i, k in enumerate(w[:-1]) if k in ("to", "fwmark", "lookup", "table", "priority", "pref", "from", "iif", "via", "dev",
                                                              "src", "metric")}
    opt.setdefault("priority", opt.get("pref"))
    table = opt.get("table") or opt.get("lookup") or "main"
    table = NETS.get(table) or int(table)
    if w[:2] == ["addr", "add"]:
        return addr(opt["dev"], w[2])
    if w[0] == "rule":
        if w[1] == "del":
            for r in rules():
                if r["priority"] == int(opt["priority"]) and ("to" not in opt or opt["to"] == f"{r.get('dst')}/{r.get('dstlen', 32)}"):
                    t = NETS.get(r["table"]) or int(r["table"])
                    return rule(DELRULE, r["priority"], t, int(r["fwmark"], 0) if "fwmark" in r else None,
                                f"{r['dst']}/{r.get('dstlen', 32)}" if "dst" in r else None)
            raise OSError("no such rule")
        return rule(NEWRULE, int(opt["priority"]), table, int(opt["fwmark"], 0) if "fwmark" in opt else None, opt.get("to"),
                    opt.get("from"), opt.get("iif"))
    if w[1] == "flush":
        for kind, dev in ((7, None), (2, "lo")):
            try:
                route(table=table, kind=kind, dev=dev, metric=4096 if kind == 7 else 0, typ=DELROUTE)
            except OSError:
                pass
        return None
    kind = {"unreachable": 7, "local": 2}.get(w[2], 1)
    dst = "0.0.0.0/0" if kind != 1 or w[2] == "default" else w[2]
    return route(dst, opt.get("via"), opt.get("dev"), table, kind, opt.get("src"), int(opt.get("metric", 0)),
                 DELROUTE if w[1] == "del" else NEWROUTE, int(w[w.index("lock") + 1]) if "lock" in w else 0)


def ip(args, text=None):
    """`ip …` → CompletedProcess."""
    bad, out = [], ""
    if "-batch" in args:
        if text is None:                        # команды — файлом, а не на вход
            with open(args[-1], encoding="utf-8") as f:
                text = f.read()
        for ln in (text or "").splitlines():
            try:
                batch(ln)
            except OSError as e:
                bad.append(f"{ln}: {e}")
    elif "rule" in args and "show" in args:
        out = json.dumps(rules())
    elif args[:2] == ["rule", "del"]:
        batch(" ".join(args))
    elif args[:2] == ["route", "flush"]:
        batch(" ".join(args))
    return subprocess.CompletedProcess(args, 1 if bad else 0, out, "\n".join(bad))


class Space:
    """Другое сетевое пространство (процесс `unshare -n`): run(fn) — fn в потоке, который живёт в нём; сокеты, открытые там, —
    его, откуда бы их потом ни читали."""

    def __init__(self):
        self.p = subprocess.Popen(["unshare", "-n", sys.executable, "-c", "import sys,time; print(1, flush=True); time.sleep(600)"],
                                  stdout=subprocess.PIPE)
        self.p.stdout.read(1)
        self.fd = os.open(f"/proc/{self.p.pid}/ns/net", os.O_RDONLY)

    def run(self, fn, *a):
        out = {}

        def go():
            try:
                if _libc.setns(self.fd, 0x40000000):
                    raise OSError(ctypes.get_errno(), "setns")
                out["v"] = fn(*a)
            except BaseException as e:  # noqa: BLE001
                out["e"] = e
        t = threading.Thread(target=go)
        t.start()
        t.join()
        if "e" in out:
            raise out["e"]
        return out.get("v")

    def wire(self, here, there, other=None):
        """Пара veth: here — в этом пространстве (или в other), there — в нём."""
        def make():
            b = struct.pack("BxHiII", 0, 0, 0, 0, 0)
            peer = b + attr(3, there.encode() + b"\0") + attr(28, struct.pack("I", self.fd))
            ask(NEWLINK, CREATE | EXCL, b + attr(3, here.encode() + b"\0") + attr(18, attr(1, b"veth\0") + attr(2, attr(1, peer))))
        other.run(make) if other else make()

    def close(self):
        os.close(self.fd)
        self.p.send_signal(signal.SIGKILL)
        self.p.wait()
        self.p.stdout.close()


def sysctl(key, val):
    with open("/proc/sys/" + key.replace(".", "/"), "w") as f:
        f.write(str(val))

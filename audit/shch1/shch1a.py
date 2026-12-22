"""ВРЕМЕННЫЙ стенд проверки Щ, часть 1а (ветка audit-tmp-shch-1-net; код панели — 38b8460). Случаи:
matrix — 1.01, 1.02, 1.15: клиенты AmneziaWG, WireGuard, SOCKS5 × «По умолчанию» (WG ядра, AWG, SOCKS5, балансировка, «Блокировать»,
         «Напрямую»), личные настройки, правила «только для …», правила по доменам; у выходов резерв «Напрямую» — видно уход мимо;
spare  — 1.03, 1.04: внутренняя основная дорога и запасная, 3 с тишины, череда обрывов, молчат обе (сроки настоящие), имя сменило адрес;
bal    — 1.06: балансировка, панель остановлена и запущена заново (новый Engine), панель убита вместе с программами, один выход
         подключается дольше; в режиме контейнера — новый контейнер маршрутизатора;
rev    — 1.08, 1.09, 1.11: обратный выход — свой DROP, iptables -F, новый контейнер маршрутизатора.
Сайт X_SITE за хостом отвечает PAST: пришедшее туда прошло мимо выхода."""
import contextlib
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import traceback

import exit_srv as sx
import shch1
from app import config, lists, protos, socksbox
from app.engine import Engine
from app.store import Store

say = shch1.say
M = sys.modules["__main__"]
HOSTM = lambda: os.environ.get("SHCH_KIND") == "host"  # noqa: E731

# сайт: на первые байты клиента отвечает своим именем (TCP 80, 5354; UDP 5353), дальше — на каждые
MULTI = r"""
import socket,sys,threading
name,ip=sys.argv[1].encode(),sys.argv[2]
def one(c):
    try:
        while c.recv(3000): c.sendall(name+b"\n")
    except OSError: pass
def tcp(p):
    t=socket.socket(); t.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); t.bind((ip,p)); t.listen(64)
    while True: threading.Thread(target=one,args=(t.accept()[0],),daemon=True).start()
for p in (80,5354): threading.Thread(target=tcp,args=(p,),daemon=True).start()
u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.bind((ip,5353))
while True:
    try: d,a=u.recvfrom(3000); u.sendto(name,a)
    except OSError: pass
"""
# клиент: tcp|udp, порт, Host; через вход SOCKS5 — host port login pw
ASK = r"""
import socket,struct,sys
ip,how,port,hh=sys.argv[1],sys.argv[2],int(sys.argv[3]),sys.argv[4]
px=sys.argv[5:]
data=("GET / HTTP/1.1\r\nHost: %s\r\n\r\n"%hh).encode() if hh!="-" else b"x"
def rd(s,n):
    b=b""
    while len(b)<n:
        p=s.recv(n-len(b))
        if not p: raise OSError("closed")
        b+=p
    return b
def proxy(cmd,dst,dp):
    s=socket.create_connection((px[0],int(px[1])),5); s.settimeout(5)
    s.sendall(b"\x05\x01\x02"); rd(s,2)
    l,p=px[2].encode(),px[3].encode()
    s.sendall(bytes([1,len(l)])+l+bytes([len(p)])+p)
    if rd(s,2)!=b"\x01\x00": raise OSError("authfail")
    s.sendall(b"\x05"+bytes([cmd])+b"\x00\x01"+socket.inet_aton(dst)+struct.pack(">H",dp))
    r=rd(s,10)
    if r[1]: raise OSError("refused %d"%r[1])
    b=socket.inet_ntoa(r[4:8]); return s,(px[0] if b=="0.0.0.0" else b,struct.unpack(">H",r[8:10])[0])
try:
    if how=="tcp":
        if px: s,_=proxy(1,ip,port)
        else: s=socket.create_connection((ip,port),3)
        s.settimeout(3); s.sendall(data); print(s.recv(100).decode().strip() or "EMPTY")
    else:
        u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.settimeout(1); head=b""; to=(ip,port)
        if px:
            c,to=proxy(3,"0.0.0.0",0); head=b"\0\0\0\x01"+socket.inet_aton(ip)+struct.pack(">H",port)
        for _ in range(3):
            u.sendto(head+data,to)
            try: print(u.recvfrom(2000)[0][len(head):].decode().strip()); break
            except OSError as e: err=e
        else: print("FAIL",err)
except OSError as e: print("FAIL",e)
"""


class Bed:
    """Выходы WGR (WireGuard ядра), AWGR (AmneziaWG на amneziawg-go), SOX (SOCKS5) и сайт за хостом (PAST)."""

    def __init__(self, check, eng, passes, site_ns, site_gw, clients, socks=True):
        self.check, self.eng, self.passes, self.site_ns, self.site_gw = check, eng, passes, site_ns, site_gw
        self.clients, self.procs, self.talks, self.exits, self.tap = clients, [], [], [], None
        self.was, self.want_socks, self.users, self.spy = eng.store.snapshot(), socks, {}, None

    def spawn(self, ns, *cmd):
        p = subprocess.Popen(["nsenter", f"--net=/var/run/netns/{ns}", "--", sys.executable, *cmd])
        self.procs.append(p)
        return p

    def up(self):
        nx, sh = sx.nx, sx.sh
        nx(self.site_ns, "ip", "addr", "add", f"{sx.X_SITE}/32", "dev", "lo", check=False)
        sh("ip", "route", "replace", f"{sx.X_SITE}/32", "via", self.site_gw)
        for ns, dev in self.clients.values():
            nx(ns, "ip", "route", "replace", f"{sx.X_SITE}/32", "dev", dev)
        self.w, self.a = sx.Exit(6, "WGR", False), sx.Exit(7, "AWGR", True)
        for x in (self.w, self.a):
            x.up()
            self.exits.append(x)
            x.procs[0].kill()               # его http на порту 80 — вместо него MULTI
            x.procs[0].wait()
            self.spawn(x.ns, "-c", MULTI, x.name, sx.X_SITE)
            self.spawn(x.ns, os.path.join(sx.HERE, "e2e_servers.py"), "http", x.name, "1.1.1.1")
            self.spawn(x.ns, "-c", sx.DNS, "1.1.1.1")
        self.spawn(self.site_ns, "-c", MULTI, "PAST", sx.X_SITE)
        # прокси SOCKS5
        ns, host, ip = "shchpx", "192.0.8.49", "192.0.8.50"
        self.px = ns
        sh("ip", "netns", "add", ns)
        sh("ip", "link", "add", "shchpxh", "type", "veth", "peer", "name", "eth0", "netns", ns)
        sh("ip", "addr", "add", f"{host}/30", "dev", "shchpxh")
        sh("ip", "link", "set", "shchpxh", "up")
        for c in (["addr", "add", f"{ip}/30", "dev", "eth0"], ["link", "set", "eth0", "up"], ["link", "set", "lo", "up"],
                  ["route", "add", "default", "via", host], ["addr", "add", f"{sx.X_SITE}/32", "dev", "lo"],
                  ["addr", "add", "1.1.1.1/32", "dev", "lo"], ["addr", "add", "8.8.8.8/32", "dev", "lo"]):
            nx(ns, "ip", *c)
        srv = os.path.join(sx.HERE, "e2e_servers.py")
        for cmd in ([srv, "http", "CHECK", "1.1.1.1", "8.8.8.8"], ["-c", MULTI, "SOX", sx.X_SITE], [srv, "socks", ip, "1080", "px", "p-shch", f"dom.shch={sx.X_SITE}", f"other.shch={sx.X_SITE}"]):
            self.spawn(ns, *cmd)

        def add(s):
            for uid, name, conf in (("ux6", "X WireGuard", self.w.conf()), ("ux7", "X AmneziaWG", self.a.conf()),
                                    ("ux12", "X SOCKS5", f"socks5://px:p-shch@{ip}:1080")):
                s["upstreams"].append({"id": uid, "name": name, "num": Store.free_num(s), "config": conf, "enabled": True,
                                       "fallback": "direct", "created": time.time()})
            s["routing"].update(default="block", rules=[])
            s["routing"].pop("balance", None)
        self.eng.store.mutate(add)
        if self.want_socks:
            self.socks_up()
        end = time.time() + 90
        while time.time() < end and any(self.state(u) != "up" for u in ("ux6", "ux7", "ux12")):
            self.passes(1)
        self.check("bed: the three exits are up", all(self.state(u) == "up" for u in ("ux6", "ux7", "ux12")),
                   {u: self.eng.health.get(u) for u in ("ux6", "ux7", "ux12")})
        self.keys = {c.get("proto") or "awg": c["public_key"] for c in reversed(self.eng.clients) if c.get("ip") and c.get("proto") != "socks"}
        self.live_keys()
        self.tap = shch1.SiteTap(self.site_ns)
        time.sleep(1)
        return self

    def live_keys(self):
        """Ключ того клиента, который и правда подключён (у стенда хоста клиентов WireGuard двое)."""
        for p, (ns, dev) in self.clients.items():
            out = sx.nx(ns, "ip", "-4", "-o", "addr", "show", "dev", dev, check=False).stdout
            ip = (re.search(r"inet (\S+?)/", out) or [None, ""])[1]
            k = next((c["public_key"] for c in self.eng.clients if c.get("ip") == ip), None)
            say("SHCH", f"client {p}: {ip} key {str(k)[:8]}")
            if k:
                self.keys[p] = k

    def socks_up(self):
        if HOSTM():
            config.SOCKS_HOST_DIR, config.SOCKS_IMAGE = tempfile.mkdtemp(prefix="awgr-socks-"), M.SOCKS_IMAGE
            M.socks_image()
            M.ns_link(M.SK_NS, "awgrhk0", "awgrhk1", M.SK_HOST, M.SK_IP)
            self.sns, self.shost = M.SK_NS, M.SK_HOST
        else:
            self.sns, self.shost = M.CLI_NS, M.CLI_HOST
        self.eng.store.mutate(lambda s: s["settings"].update({"socks": {"on": True}}))
        self.passes(3)
        for n in ("plain", "block", "own"):
            pk = self.eng.srv.add_client("shch-" + n, "socks")
            c = self.eng.srv.client_config(pk)
            self.users[n] = (pk, c["login"], c["password"])
        self.port = socksbox.read_conf(config.SOCKS_HOST_DIR).port
        self.passes(2)

    def state(self, uid):
        return (self.eng.health.get(uid) or {}).get("state")

    def ask(self, who, how="tcp", port=None, hh="-"):
        port = port or (5354 if how == "tcp" else 5353)
        if who in self.clients:
            ns, px = self.clients[who][0], []
        else:
            u = self.users[who.partition(":")[2] or "plain"]
            ns, px = self.sns, [self.shost, str(self.port), u[1], u[2]]
        return sx.nx(ns, sys.executable, "-c", ASK, sx.X_SITE, how, str(port), hh, *px, check=False, timeout=40).stdout.strip() or "?"

    @staticmethod
    def no(got):
        """Отказ: не соединилось, сброс или закрыто без единого байта (посредник)."""
        return got.startswith("FAIL") or got == "EMPTY"

    def expect(self, tag, who, want, secs=25, **kw):
        """want — множество имён; пусто — отказ. Пока не ответит кто надо; чужой ответ (не тот выход, PAST) по дороге — запоминается."""
        odd, got, t0 = [], "", time.time()
        while time.time() - t0 < secs:
            got = self.ask(who, **kw)
            if (got in want) if want else self.no(got):
                break
            if not self.no(got):
                odd.append(got)
            self.passes(1)
        ok = (got in want) if want else self.no(got)
        self.check(f"{tag}: {who} {kw.get('how', 'tcp')}{'/' + kw['hh'] if 'hh' in kw else ''} → {'/'.join(sorted(want)) or 'refused'}",
                   ok and not odd, (got, odd, round(time.time() - t0, 1)))
        return ok

    def talk(self, who):
        t = sx.Talk(self.clients[who][0])
        self.talks.append(t)
        return t

    def past(self, t0, tag, legit=None):
        """Кто пришёл к сайту мимо выхода с t0: никто (legit None) или только с этих адресов."""
        time.sleep(1)
        got = {f"{s}/{k}": n for (s, k), n in self.tap.between(t0, time.time()).items() if legit is None or s not in legit}
        self.check(f"{tag}: nothing past the exits" if legit is None else f"{tag}: past the exits only from {sorted(legit)}", not got, got)
        return got

    def legit(self):
        got = re.search(r"\bsrc (\S+)", shch1.run(["ip", "route", "get", sx.X_SITE]))
        out = {got.group(1)} if got else set()
        if HOSTM():
            out |= {c.get("ip") for c in self.eng.clients if c.get("ip")}        # сайт стенда за интерфейсом без NAT (host_e2e.py)
        return out

    def down(self):
        if self.tap:
            self.tap.stop()
        for t in self.talks:
            if t.p.poll() is None:
                t.stop()
        with contextlib.suppress(Exception):
            self.eng.store.mutate(lambda s: s.update(routing=self.was["routing"], upstreams=self.was["upstreams"], settings=self.was["settings"],
                                                     clients=self.was["clients"], lists=self.was["lists"]))
            self.passes(2)
        for p in self.procs:
            p.kill()
        for x in self.exits:
            x.down()
        sx.sh("ip", "netns", "del", "shchpx", check=False)
        sx.sh("ip", "link", "del", "shchpxh", check=False)


def line(t, kind="U"):
    m = {"SOX": "S", "PAST": "P", "WGR": "W", "AWGR": "A", "-": "-", "OPEN": "o"}
    return "".join(m.get(v, "x") for v in t.got(kind))


# ================================================================================================ matrix
def matrix(b: Bed):
    eng, passes, check = b.eng, b.passes, b.check
    P3 = ("awg", "wg", "socks")
    ALL = {"WGR", "AWGR", "SOX"}
    name = {"up:ux6": {"WGR"}, "up:ux7": {"AWGR"}, "up:ux12": {"SOX"}, "block": set(), "bal": ALL, "direct": {"PAST"}}

    def put(s, p, out):
        if out == "bal":
            skip = [u["id"] for u in s["upstreams"] if u["id"] not in ("ux6", "ux7", "ux12")]
            protos.set_route(s, p, "direct", {"on": True, "skip": skip})      # резерв «Напрямую»: видно уход мимо
        else:
            protos.set_route(s, p, out)

    def routes(d, rules=()):
        def fn(s):
            s["routing"]["rules"] = [dict(r) for r in rules]
            for p, o in d.items():
                put(s, p, o)
        old = eng.store.snapshot()
        eng.store.mutate(fn)
        eng.note_change(old, eng.store.snapshot())      # как put_routing: человек сменил путь
        passes(2)
    # ---- пять «По умолчанию» по кругу у каждого протокола, под звонком и долгим TCP; «Напрямую» нет ни у кого — у сайта никого
    talks = {p: b.talk(p) for p in ("awg", "wg")}
    ring = ["up:ux6", "up:ux12", "up:ux7", "bal", "block"]
    t0 = time.time()
    for k in range(len(ring)):
        d = {p: ring[(k + i * 2) % len(ring)] for i, p in enumerate(P3)}
        for t in talks.values():
            t.mark()
        routes(d)
        for p in P3:
            for how in ("tcp", "udp"):
                b.expect(f"matrix {k} {p}:{d[p]}", p, name[d[p]], how=how)
        time.sleep(3)
        for p, t in talks.items():
            u, tt = t.got("U")[-4:], [x for x in t.got("T") if not x.startswith("END")][-3:]
            good = set(u) <= name[d[p]] and set(tt) <= name[d[p]] | {"OPEN"} if name[d[p]] else set(u) == {"-"}
            check(f"matrix {k} {p}:{d[p]}: the open call and the long TCP follow the new path", good, (line(t), line(t, "T")[-40:], u, tt))
            say("SHCH", f"matrix {k} {p}:{d[p]} U {line(t)} T {line(t, 'T')[:60]}")
        got = b.tap.between(t0, time.time())
        say("SITE", f"matrix {k}", json.dumps({f"{s}/{x}": n for (s, x), n in got.items()}))
    b.past(t0, "matrix: all defaults and every change between them")
    # ---- «Напрямую» у одного протокола, у остальных — выходы
    for i, p in enumerate(P3):
        d = dict(zip([x for x in P3 if x != p], ("up:ux12", "up:ux6"))) | {p: "direct"}
        routes(d)
        for q in P3:
            b.expect(f"direct only for {p}, {q}:{d[q]}", q, name[d[q]], secs=30)
    for t in talks.values():
        t.stop()
    # ---- личные настройки: у всех «Напрямую», у одного клиента — «Блокировать», свой выход
    routes(dict.fromkeys(P3, "direct"))
    who = {"awg": b.keys["awg"], "wg": b.keys["wg"], "socks:block": b.users["block"][0], "socks:own": b.users["own"][0]}
    for out in ("block", "up:ux12", "up:ux6", "up:ux7"):
        def own(s, _o=out):
            for pk in who.values():
                s["clients"].setdefault(pk, {}).update(outbound=_o, rules_mode="inherit")
        eng.store.mutate(own)
        passes(2)
        t0 = time.time()
        for w in who:
            for how in ("tcp", "udp"):
                b.expect(f"own {out}", w, name[out], how=how)
        b.past(t0, f"own {out}, the general one is Direct")
        b.expect(f"own {out}: the neighbour without his own settings", "socks:plain", {"PAST"})
    eng.store.mutate(lambda s: [s["clients"].pop(pk, None) for pk in who.values()])
    # ---- правила «только для …» по адресам
    def lst(lid, kind, src):
        x = {"id": lid, "kind": kind, "source": src, "name": lid}
        x.update(lists.refresh(x))
        return x
    eng.store.mutate(lambda s: s["lists"].extend([lst("lxip", "manual", sx.X_SITE + "/32\n"), lst("lxdom", "domains", "dom.shch\n")]))
    rule = lambda lid, out, ps=None: {"id": "r_" + lid + "_" + "".join(ps or ["all"]), "lists": [lid], "outbound": out, "enabled": True,  # noqa: E731
                                      "comment": "", **({"protos": ps} if ps else {})}
    for only in P3:
        routes(dict.fromkeys(P3, "up:ux7"), [rule("lxip", "up:ux12", [only])])
        t0 = time.time()
        for p in P3:
            b.expect(f"rule by address only for {only}", p, {"SOX"} if p == only else {"AWGR"})
        b.past(t0, f"rule by address only for {only}")
    routes(dict.fromkeys(P3, "up:ux6"), [rule("lxip", "block", ["awg"]), rule("lxip", "up:ux12", ["wg", "socks"])])
    t0 = time.time()
    for p in P3:
        b.expect("two rules on one list", p, set() if p == "awg" else {"SOX"})
    b.past(t0, "two rules on one list")
    # ---- правила по доменам: всем и только одному протоколу; «По умолчанию» — «Блокировать»
    for ps in (None, ["wg"], ["awg", "socks"]):
        for out in ("up:ux12", "up:ux6"):
            routes(dict.fromkeys(P3, "block"), [rule("lxdom", out, ps)])
            t0 = time.time()
            for p in P3:
                b.expect(f"domain rule → {out} for {ps or 'all'}", p, name[out] if not ps or p in ps else set(), port=80, hh="dom.shch",
                         secs=80)
                b.expect(f"domain rule → {out} for {ps or 'all'}, another site", p, set(), port=80, hh="other.shch")
            b.past(t0, f"domain rule → {out} for {ps or 'all'}")
    # ---- выход правила лёг (выключен) — резерв «Напрямую» у каждого протокола; личное «Блокировать» — раньше общего правила
    routes(dict.fromkeys(P3, "block"), [rule("lxdom", "up:ux12")])
    eng.store.mutate(lambda s: [u.update(enabled=False) for u in s["upstreams"] if u["id"] == "ux12"])
    passes(2)
    for p in P3:
        b.expect("domain rule, its exit is off — the fallback Direct", p, {"PAST"}, port=80, hh="dom.shch")
    eng.store.mutate(lambda s: [u.update(enabled=True, fallback="block") for u in s["upstreams"] if u["id"] == "ux12"])
    eng.store.mutate(lambda s: [u.update(enabled=False) for u in s["upstreams"] if u["id"] == "ux12"])
    passes(2)
    t0 = time.time()
    for p in P3:
        b.expect("domain rule, its exit is off — the fallback Block", p, set(), port=80, hh="dom.shch")
    b.past(t0, "domain rule, its exit is off — the fallback Block")


# ================================================================================================ spare
def spare(b: Bed):
    eng, passes, check, w = b.eng, b.passes, b.check, b.w
    from app.engine import roads
    threading.Thread(target=eng._watch_spare, name="exit-spare", daemon=True).start()
    hosts = open("/etc/hosts").read()
    beat = lambda secs: [(passes(1), time.sleep(4)) for _ in range(int(secs / 5) + 1)]  # noqa: E731 — проход раз в ~5 с

    def conf(host, sp):
        def fn(s):
            for u in s["upstreams"]:
                if u["id"] == "ux6":
                    u.update(config=w.conf(host=host), spare=sp, fallback="direct")
            s["routing"]["default"] = "up:ux6"
            protos.set_route(s, "wg", "up:ux6")
        eng.store.mutate(fn)
        passes(2)
        end = time.time() + 40
        while time.time() < end and b.state("ux6") != "up":
            passes(1)

    def drop(dev, on):
        t = f"shch_{dev}"
        if on:
            sx.nx(w.ns, "nft", "-f", "-", input=f"table netdev {t} {{\n chain c {{\n  type filter hook ingress device {dev} priority 0;\n"
                  f"  ether type ip drop\n }}\n}}\n")
        else:
            sx.nx(w.ns, "nft", "delete", "table", "netdev", t, check=False)
    try:
        conf(w.in_ip, w.ip)
        t = b.talk("wg")
        a = b.talk("awg")
        ok = t.wait("WGR", 40) and a.wait("WGR", 40)
        beat(10)
        check("spare: starts on the inner road", ok and w.peer().startswith(w.in_host + ":"), (w.peer(), line(t)))

        def step(tag, act, secs, road=None, past=False):
            for x in (t, a):
                x.mark()
            t0, n0 = time.time(), len(eng.events)
            act()
            beat(secs)
            r1, st = w.peer(), b.state("ux6")
            u = line(t)
            hole = max(len(x) for x in re.split(r"[^-]", u) or [""])
            ends = sum(x.startswith("END") for x in t.got("T"))
            say("SHCH", f"spare: {tag}: peer {r1} state {st} hole {hole} ({hole * 0.7:.1f} s) END {ends} U {u} T {line(t, 'T')[:80]}",
                [str(getattr(e["msg"], "key", e["msg"])) for e in eng.events if e["t"] >= t0])
            if not past:
                b.past(t0, f"spare: {tag}")
            if road:
                check(f"spare: {tag}: the tunnel is on {road}", r1.startswith(road + ":") and t.got("U")[-3:] == ["WGR"] * 3, (r1, st, u[-20:]))
            return u, ends, n0, t0

        def blink(secs):
            drop("in0", True)
            time.sleep(secs)
            drop("in0", False)
        u, ends, *_ = step("the main road is silent for 3 s", lambda: blink(3), 15)
        check("spare: 3 s of silence — the long TCP lives", ends == 0, u)
        # куда ушёл, оттуда вернётся не раньше BACK; дальше — основная снова
        from app.engine import spare as sp_
        sp_.BACK = 6
        eng.rt["ux6"].road.wait = 6
        step("back on the main road", lambda: None, 40, w.in_host)

        def series():
            for _ in range(8):
                blink(1.5)
                time.sleep(1.5)
        u, ends, *_ = step("the main road blinks 8 times, 1.5 s each", series, 40)
        check("spare: blinking — the long TCP lives", ends == 0, u)
        step("the main road is gone", lambda: drop("in0", True), 25, w.host)
        # молчат обе, сроки настоящие: выход «не отвечает» через 3–4 минуты
        legit = b.legit()
        u, ends, n0, t0 = step("both roads are silent, 280 s", lambda: drop("eth0", True), 280, past=True)
        b.past(t0, "spare: both roads silent", legit)
        check("spare: both silent — in the end the fallback Direct", t.got("U")[-3:] == ["PAST"] * 3 and b.state("ux6") == "stale", (b.state("ux6"), u[-30:]))
        first = next((i for i, v in enumerate(t.got("U")) if v == "PAST"), None)
        say("SHCH", f"spare: the first answer by the fallback after ~{first and round(first * 0.7)} s")
        step("the spare road is back", lambda: drop("eth0", False), 60, w.host, past=True)
        step("the main road is back too", lambda: drop("in0", False), 60, w.in_host)
        # ---- имя сервера сменило адрес: основная — имя, запасной нет
        def name_at(ip):
            with open("/etc/hosts", "w") as f:
                f.write(hosts + f"\n{ip} exit.shch.test\n")
        name_at(w.ip)
        conf("exit.shch.test", "")
        ok = t.wait("WGR", 60)
        check("name: the exit by its name works", ok and w.peer().startswith(w.host + ":"), (w.peer(), eng.health.get("ux6")))
        r0 = eng.rt.get("ux6")

        def moved():
            name_at(w.in_ip)
            drop("eth0", True)
        u, ends, n0, t0 = step(f"the name has a new address (asked every {roads.RERESOLVE_EVERY} s), the old one is dead", moved, 300, past=True)
        b.past(t0, "name: a new address", legit)
        check("name: the exit is at the new address", w.peer().startswith(w.in_host + ":") and t.got("U")[-3:] == ["WGR"] * 3,
              (w.peer(), eng.health.get("ux6"), u[-40:]))
        n = t.got("U")
        say("SHCH", f"name: no answer until ~{round(0.7 * next((i for i, v in enumerate(n) if v != '-' and i > 5), len(n)))} s, first {[v for v in n if v != '-'][:3]}, "
            f"the same tunnel: {eng.rt.get('ux6') is r0}")
    finally:
        with open("/etc/hosts", "w") as f:
            f.write(hosts)
        drop("eth0", False)
        drop("in0", False)


# ================================================================================================ bal
def kill_helpers(eng):
    """Как смерть контейнера панели: всё, что она запускала, — разом."""
    for d in (eng.sox, eng.sni, eng.dns):
        if d is not None and d.proc.poll() is None:
            os.kill(d.proc.pid, signal.SIGKILL)
    for r in eng.rt.values():
        p = getattr(r, "proc", None)
        if p is not None and p.poll() is None:
            os.kill(p.pid, signal.SIGKILL)


def bal(b: Bed):
    check, w = b.check, b.w
    box = {"eng": b.eng}

    def passes(n=1, gap=1.0):
        for _ in range(n):
            try:
                box["eng"].reconcile()
            except Exception as e:  # noqa: BLE001
                say("PASS", type(e).__name__, str(e)[:200])
            time.sleep(gap)

    def on(s):
        skip = [u["id"] for u in s["upstreams"] if u["id"] not in ("ux6", "ux7", "ux12")]
        for p in ("awg", "wg", "socks"):
            protos.set_route(s, p, "direct", {"on": True, "skip": skip})
    b.eng.store.mutate(on)
    passes(4)
    homes = lambda: {c["name"] or c["ip"]: (box["eng"].bal or {}).get(c["public_key"]) for c in box["eng"].clients if c.get("ip")}  # noqa: E731
    name = {"ux6": "WGR", "ux7": "AWGR", "ux12": "SOX"}
    h0 = homes()
    f = os.path.join(config.DATA_DIR, "balance.json")
    say("SHCH", "bal: homes", h0, "file", open(f).read()[:600] if os.path.exists(f) else f"no {f}")
    check("bal: every client has an exit, all three are used", all(h0.values()) and len(set(h0.values())) == 3, h0)
    key = lambda p: (box["eng"].bal or {}).get(b.keys[p])  # noqa: E731
    path = b.eng.store.path

    def round_(tag, act, late=0.0):
        """act — что случилось с панелью или маршрутизатором; late — столько секунд выход WireGuard не слышит звонков."""
        t = {p: b.talk(p) for p in ("awg", "wg")}
        own = {p: name[key(p)] for p in t}
        ok = all(t[p].wait(own[p], 40) for p in t)
        check(f"bal, {tag}: before — the calls go through their exits {own}", ok, {p: line(t[p])[-20:] for p in t})
        for x in t.values():
            x.mark()
        stop, news = threading.Event(), {p: [] for p in ("awg", "wg", "socks")}

        def fresh(p):
            while not stop.is_set():
                news[p].append(b.ask(p))
                time.sleep(0.3)
        ths = [threading.Thread(target=fresh, args=(p,), daemon=True) for p in news]
        for x in ths:
            x.start()
        t0 = time.time()
        if late:
            sx.nx(w.ns, "nft", "-f", "-", input=("table ip shch_late {\n chain c {\n  type filter hook prerouting priority -300;\n"
                                                 f"  iifname eth0 udp dport {w.port} counter drop\n }}\n}}\n"))
        try:
            act()
            end = time.time() + (late or 1)
            while time.time() < end:
                passes(1)
        finally:
            if late:
                sx.nx(w.ns, "nft", "delete", "table", "ip", "shch_late", check=False)
        end = time.time() + 90
        while time.time() < end and any(b_state(u) != "up" for u in name):
            passes(1)
        passes(5)
        time.sleep(6)
        stop.set()
        for x in ths:
            x.join(45)
        h1 = homes()
        for p in t:
            say("SHCH", f"bal, {tag}: {p} own {own[p]} U {line(t[p])} T {line(t[p], 'T')[:100]}")
        for p, v in news.items():
            seq = []
            for x in v:
                if not seq or seq[-1][0] != x[:12]:
                    seq.append([x[:12], 0])
                seq[-1][1] += 1
            say("SHCH", f"bal, {tag}: new connections of {p}: {seq}")
        b.past(t0, f"bal, {tag}")
        check(f"bal, {tag}: every client is on his own exit again", h1 == h0, (h0, h1))
        check(f"bal, {tag}: the calls go on through their own exits", all(set(t[p].got("U")[-4:]) == {own[p]} for p in t),
              {p: line(t[p])[-30:] for p in t})
        other = {p: sorted(set(t[p].got("U")) - {own[p], "-"}) for p in t}
        check(f"bal, {tag}: the open call never left through another exit", not any(other.values()), other)
        for x in t.values():
            x.stop()
    b_state = lambda uid: (box["eng"].health.get(uid) or {}).get("state")  # noqa: E731

    def restart(clean):
        old = box["eng"]
        if clean:
            old.shutdown()
        else:
            old.stop_ev.set()
        kill_helpers(old)
        time.sleep(4)
        box["eng"] = Engine(Store(path))
        b.eng = box["eng"]
        passes(1)
    round_("the panel stopped and started", lambda: restart(True))
    round_("the panel killed with its programs", lambda: restart(False))
    round_("the panel killed, one exit connects for 14 s", lambda: restart(False), late=14)
    if not HOSTM():
        def router():
            sx.sh("docker", "rm", "-f", config.ROUTER_NAME, check=False, timeout=90)
            passes(3)
        round_("the router container made anew", router)
        round_("the router container restarted", lambda: sx.sh("docker", "restart", "-t", "2", config.ROUTER_NAME, check=False, timeout=90))
    if HOSTM():
        round_("nft flush ruleset", lambda: sx.sh("nft", "delete", "table", "ip", config.NFT_TABLE, check=False))
    b.eng, b.passes = box["eng"], passes


# ================================================================================================ rev
def rev(b: Bed):
    eng, passes, check, w = b.eng, b.passes, b.check, b.w
    port = 51936

    def calls(on):
        sx.nx(w.ns, "wg", "set", w.dev, "peer", w.cpub, "endpoint", f"{w.host}:{port}", "persistent-keepalive", "5" if on else "0",
              "allowed-ips", f"{w.inner}.2/32")
    ours = lambda: [ln for ln in sx.sh("iptables", "-S", "INPUT").stdout.splitlines() if "awgr-rexit" in ln]  # noqa: E731
    drop = ["INPUT", "-p", "udp", "--dport", str(port), "-j", "DROP"]
    conf = (f"[Interface]\nPrivateKey = {w.cpriv}\nAddress = {w.inner}.2/32\nListenPort = {port}\nMTU = 1380\n\n"
            f"[Peer]\nPublicKey = {w.spub}\nAllowedIPs = 0.0.0.0/0, ::/0\n")

    def put(s):
        for u in s["upstreams"]:
            if u["id"] == "ux6":
                u.update(config=conf, fallback="direct")
        s["routing"]["default"] = "up:ux6"
        protos.set_route(s, "wg", "up:ux6")
    eng.store.mutate(put)
    passes(2)               # прежний туннель закрыт: иначе его последний пакет вернул бы сервер к прежнему адресу
    w.forget()
    calls(True)
    end = time.time() + 60
    while time.time() < end and b.state("ux6") != "up":
        passes(1)
    t = b.talk("wg")
    ok = t.wait("WGR", 40)
    check("rev: the reverse exit works", ok and b.state("ux6") == "up", (b.state("ux6"), eng.health.get("ux6"), ours()))

    def step(tag, act, secs, past=False, end="WGR"):
        t.mark()
        t0 = time.time()
        act()
        seen, stop = [], time.time() + secs
        while time.time() < stop:
            passes(1)
            seen.append((round(time.time() - t0), len(ours()), b.state("ux6")))
            time.sleep(3)
        u = line(t)
        hole = max(len(x) for x in re.split(r"[^-]", u) or [""])
        rule = next((s for s, n, _ in seen if n), None)
        say("SHCH", f"rev: {tag}: hole {hole * 0.7:.1f} s, the panel's INPUT rule seen from {rule} s, states {sorted({x for *_, x in seen}, key=str)}, U {u}",
            [str(getattr(e["msg"], "key", e["msg"])) for e in eng.events if e["t"] >= t0])
        if not past:
            b.past(t0, f"rev: {tag}")
        check(f"rev: {tag}: in the end through {end}", t.got("U")[-3:] == [end] * 3, (u[-40:], ours(), eng.health.get("ux6")))
        return hole
    try:
        sx.sh("iptables", "-A", *drop)
        step("a DROP of the owner after the panel's rule", lambda: None, 20)
        def flush():
            for ln in ours():
                sx.sh("iptables", *ln.replace("-A", "-D", 1).split(), check=False)
        step("the panel's rule flushed, the DROP stays (iptables -F and ufw again)", flush, 110)
        if not HOSTM():
            def router():
                sx.sh("docker", "rm", "-f", config.ROUTER_NAME, check=False, timeout=90)
                passes(2)
            step("the router container made anew", router, 60)
            step("the router container restarted", lambda: sx.sh("docker", "restart", "-t", "2", config.ROUTER_NAME, check=False, timeout=90), 60)

        def tunnel():
            eng._stop_up("ux6")
        step("the tunnel restarted, the server's session is fresh", tunnel, 40)
        # чужой звонит на порт: пакеты без ключа, сотня, — выход не замечает
        junk = r"""
import socket,sys,os
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(1); n=0
for i in range(300):
    s.sendto(b"\x01\0\0\0"+os.urandom(144),(sys.argv[1],int(sys.argv[2])))
s.settimeout(2)
try:
    while True: s.recvfrom(2000); n+=1
except OSError: print(n)
"""
        out = {}

        def stranger():
            out["n"] = sx.nx("shchpx", sys.executable, "-c", junk, "192.0.8.49", str(port), check=False).stdout.strip()
        step("300 packets of a stranger", stranger, 15)
        check("rev: a stranger hears nothing", out.get("n") == "0", out)
        # DROP владельца ПЕРЕД правилом панели (iptables -I): звонок закрыт — настоящий срок, резерв «Напрямую»
        legit = b.legit()
        t1 = time.time()
        sx.sh("iptables", "-I", *drop)
        hole = step("the owner's DROP inserted before the panel's rule", lambda: None, 290, past=True, end="WGR")
        b.past(t1, "rev: the owner's DROP first", legit)
        say("SHCH", "rev: INPUT", sx.sh("iptables", "-S", "INPUT").stdout[-900:], hole)
    finally:
        for _ in range(4):
            sx.sh("iptables", "-D", *drop, check=False)


# ================================================================================================ udpcut
FLOWS = r"""
import select,socket,sys,time
ip,n=sys.argv[1],int(sys.argv[2])
ss=[socket.socket(socket.AF_INET,socket.SOCK_DGRAM) for _ in range(n)]
for s in ss: s.connect((ip,5353)); s.setblocking(False)
got=["-"]*n; t1=time.time()+0.5; k=0
while True:
    s=ss[k%n]; k+=1
    try: s.send(b"x")
    except OSError: pass
    r,_,_=select.select(ss,[],[],0)
    for x in r:
        try: got[ss.index(x)]=x.recv(100).decode()[:1]
        except OSError: pass
    if time.time()>=t1:
        print(round(time.time(),2),"".join(got),flush=True); got=["-"]*n; t1+=0.5
    time.sleep(0.02/n)
"""


def udpcut(b: Bed):
    """Звонки (20 сокетов UDP у каждого клиента, 50 пакетов в секунду) под сменой пути с выхода SOCKS5 и без него: сколько сокетов
    отвечают через 6 и 40 с, и записи conntrack молчащих. Молчат после смены «с SOCKS5» и живы после «без SOCKS5» — гонка ctflush и cut."""
    eng, passes, check = b.eng, b.passes, b.check
    n = 20
    ip = {p: next(c["ip"] for c in eng.clients if c["public_key"] == b.keys[p]) for p in ("awg", "wg")}
    first = {"up:ux6": "W", "up:ux7": "A", "up:ux12": "S", "direct": "P", "block": "-"}
    logs = {}

    def start():
        ps = []
        for p in ip:
            logs[p] = os.path.join(tempfile.mkdtemp(), "flows")
            ps.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{b.clients[p][0]}", "--", sys.executable, "-c", FLOWS, sx.X_SITE, str(n)],
                                       stdout=open(logs[p], "w")))
        b.procs.extend(ps)
        return ps

    def last(p):
        """По каждому сокету — кто отвечал в последние 1,5 с («-» — никто)."""
        rows = [ln.split()[1] for ln in open(logs[p]).read().splitlines()[-4:-1]]
        return "".join(next((r[i] for r in reversed(rows) if r[i] != "-"), "-") for i in range(n))

    def set_(out, wait=0):
        old = eng.store.snapshot()

        def fn(s):
            for p in ("awg", "wg"):
                protos.set_route(s, p, out)
        eng.store.mutate(fn)
        eng.note_change(old, eng.store.snapshot())
        passes(1)

    def look(tag, want, secs=(6, 40)):
        t0 = time.time()
        for sec in secs:
            while time.time() < t0 + sec:
                passes(1)
            now = {p: last(p) for p in ip}
            dead = {p: v.count("-") for p, v in now.items()}
            say("SHCH", f"udpcut {tag}: after {sec} s: {now}")
        good = all(set(v) == {want} for v in now.values())
        check(f"udpcut {tag}: all {n} calls of each client go on (answer {want})", good, (dead, now))
        if not good:
            for p in ip:
                p_ = eng.target.ns(["conntrack", "-L", "-p", "udp", "-s", ip[p], "-d", sx.X_SITE], check=False)
                rows = (p_.stdout or p_.stderr or "").splitlines()
                bare = [r for r in rows if f"dst={ip[p]} " in r]
                say("CT", f"{tag} {p}: {len(rows)} records, {len(bare)} without the address change; e.g.", (bare or rows)[:2])
        return dead
    total = {}
    for src, dst in (("up:ux7", "up:ux6"), ("up:ux12", "up:ux7"), ("up:ux12", "up:ux6"), ("up:ux12", "direct"), ("up:ux6", "up:ux12"),
                     ("up:ux12", "up:ux7"), ("up:ux7", "up:ux6")):
        set_(src)
        passes(1)
        ps = start()
        time.sleep(3)
        say("SHCH", f"udpcut {src} -> {dst}: before {({p: last(p) for p in ip})}")
        set_(dst)
        d = look(f"{src} -> {dst} (a person changed it)", first[dst])
        total.setdefault((src, dst), []).append(d)
        for x in ps:
            x.kill()
    # выход SOCKS5 упал сам: прокси не отвечает — резерв (выход AmneziaWG), потом вернулся
    for fb in ("up:ux7", "direct"):
        eng.store.mutate(lambda s, _f=fb: [u.update(fallback=_f) for u in s["upstreams"] if u["id"] == "ux12"])
        set_("up:ux12")
        end = time.time() + 60
        while time.time() < end and b.state("ux12") != "up":
            passes(1)
        ps = start()
        time.sleep(3)
        say("SHCH", f"udpcut SOCKS5 falls, fallback {fb}: before {({p: last(p) for p in ip})}")
        sx.nx("shchpx", "nft", "-f", "-", input="table ip shch_px {\n chain c {\n  type filter hook prerouting priority -300;\n  iifname eth0 counter drop\n }\n}\n")
        t0 = time.time()
        while time.time() < t0 + 240 and b.state("ux12") == "up":
            passes(1)
        say("SHCH", f"udpcut: the exit is {b.state('ux12')} after {round(time.time() - t0)} s")
        look(f"the SOCKS5 exit fell, fallback {fb}", first[fb])
        sx.nx("shchpx", "nft", "delete", "table", "ip", "shch_px")
        t0 = time.time()
        while time.time() < t0 + 240 and b.state("ux12") != "up":
            passes(1)
        say("SHCH", f"udpcut: the exit is {b.state('ux12')} again after {round(time.time() - t0)} s")
        look(f"the SOCKS5 exit is back from {fb}", "S")
        for x in ps:
            x.kill()
    say("SHCH", "udpcut: silent calls by change:", {f"{a}->{c}": v for (a, c), v in total.items()})


# ================================================================================================ mainaddr
def mainaddr(b: Bed):
    """1.02 (srcaddr.tag): основной адрес у протоколов разный (у WireGuard — второй адрес сервера) — с какого адреса сайт видит клиентов:
    правило по доменам «Напрямую», правило по доменам в лежащий выход с резервом «Напрямую», «По умолчанию» в лежащий выход, «Напрямую»."""
    eng, passes, check = b.eng, b.passes, b.check
    P3 = ("awg", "wg", "socks")
    second, dev = (M.HOST2, "awgrhs0") if HOSTM() else (M.SECOND, "awgrsite0")
    sx.sh("ip", "addr", "add", f"{second}/32", "dev", dev, "label", f"{dev}:aw", check=False)
    wan, pr = eng._wan, eng._addr_probe
    eng._addr_probe = lambda ip, k=None: {"ok": True, "ip": ip, "cc": "ZZ", "latency_ms": 1}
    if HOSTM():
        eng._wan = lambda: {"dev": dev, "gw": M.S_DIRECT}
    got = re.search(r"\bsrc (\S+)", shch1.run(["ip", "route", "get", sx.X_SITE]))
    own = got.group(1)
    ips = {c["public_key"]: c["ip"] for c in eng.clients if c.get("ip")}
    plain = {"awg": ips[b.keys["awg"]], "wg": ips[b.keys["wg"]], "socks": ips[b.users["plain"][0]]}
    x = {"id": "lxdom", "kind": "domains", "source": "dom.shch\n", "name": "lxdom"}
    x.update(lists.refresh(x))
    fine = lambda: eng.addr_rt().__setitem__(second, {"state": "ok", "seen": second, "cc": "ZZ", "at": time.time()})  # noqa: E731
    try:
        def st(s):
            s["lists"].append(x)
            protos.edit(s, "wg").update(out_hosts=[second], out_main=second)
            for u in s["upstreams"]:
                if u["id"] == "ux6":
                    u.update(enabled=False, fallback="direct")
        eng.store.mutate(st)
        fine()

        def look(tag, port, hh, handler):
            for p in P3:
                want = {second} if p == "wg" else {own}
                if HOSTM() and p != "wg" and not handler:
                    want = {plain[p]}               # сайт стенда хоста за интерфейсом без NAT: виден адрес клиента
                ans, src, end = "", set(), time.time() + 75
                while time.time() < end:
                    t0 = time.time()
                    ans = b.ask(p, port=port, hh=hh)
                    time.sleep(0.7)
                    src = {a for a, _ in b.tap.between(t0, time.time())}
                    if ans == "PAST" and src == want:
                        break
                    fine()
                    passes(1)
                check(f"mainaddr: {tag}: {p} — the site sees {sorted(want)}", ans == "PAST" and src == want, (ans, sorted(src)))
        for tag, default, rules in (("Direct by default", "direct", []), ("default is an exit that is off, its fallback Direct", "up:ux6", []),
                                    ("domain rule Direct", "block", "direct"), ("domain rule to an exit that is off, its fallback Direct", "block", "up:ux6")):
            def fn(s, _d=default, _r=rules):
                s["routing"]["rules"] = [{"id": "r_dom1", "lists": ["lxdom"], "outbound": _r, "enabled": True, "comment": ""}] if _r else []
                for p in P3:
                    protos.set_route(s, p, _d)
            eng.store.mutate(fn)
            fine()
            passes(3)
            look(tag, 80 if rules else 5354, "dom.shch" if rules else "-", bool(rules))
    finally:
        eng._wan, eng._addr_probe = wan, pr
        eng.addr_rt().clear()
        sx.sh("ip", "addr", "del", f"{second}/32", "dev", dev, check=False)


# ================================================================================================ width
FLOOD = r"""
import socket,sys,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.connect((sys.argv[1],5399)); d=b"x"*1100; gap=1100*8/(float(sys.argv[2])*1e6); t=time.time()
while True:
    try: s.send(d)
    except OSError: pass
    t+=gap; w=t-time.time()
    if w>0: time.sleep(w)
"""


def width(b: Bed):
    """1.07 (#89): клиенты AmneziaWG и WireGuard со своими балансировками на одном узком выходе (10 Мбит/с), у каждого 4 Мбит/с отдачи;
    рядом широкий пустой. Сроки настоящие: одного (и только одного) перенесут, событие — одно, открытый звонок остаётся на своём выходе."""
    eng, passes, check = b.eng, b.passes, b.check

    def bal(s, skip):
        for p in ("awg", "wg"):
            protos.set_route(s, p, "direct", {"on": True, "skip": [u["id"] for u in s["upstreams"] if u["id"] not in ("ux6", "ux7")] + skip})
        for u in s["upstreams"]:
            u.update({"ux6": {"width_up": 10, "width_down": 10}, "ux7": {"width_up": 100, "width_down": 100}}.get(u["id"], {}))
    eng.store.mutate(lambda s: bal(s, ["ux7"]))
    passes(3)
    home = lambda: {p: eng.bal.get(b.keys[p]) for p in ("awg", "wg")}  # noqa: E731
    check("width: both clients start on the narrow exit", set(home().values()) == {"ux6"}, home())
    eng.store.mutate(lambda s: bal(s, []))
    passes(3)
    check("width: the wide exit joins — nobody is moved for nothing", set(home().values()) == {"ux6"}, home())
    t = {p: b.talk(p) for p in ("awg", "wg")}
    ok = all(x.wait("WGR", 30) for x in t.values())
    for x in t.values():
        x.mark()
    for p in ("awg", "wg"):
        b.procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{b.clients[p][0]}", "--", sys.executable, "-c", FLOOD, sx.X_SITE, "4"]))
    t0, moves, last = time.time(), [], home()
    while time.time() - t0 < 900:
        passes(1)
        time.sleep(3)
        now = home()
        if now != last:
            moves.append((round(time.time() - t0), last, now))
            say("SHCH", f"width: after {moves[-1][0]} s: {last} -> {now}; avg {({k: [round(v * 8 / 1e6, 1) for v in r] for k, r in eng.balancer.exits.avg.items()})}")
            last = now
        if moves and time.time() - t0 > moves[0][0] + 260:
            break
    ev = [str(getattr(e["msg"], "key", "")) for e in eng.events if e["t"] >= t0]
    say("SHCH", f"width: moves {moves}; events {ev}; U awg {sorted(set(t['awg'].got('U')))} wg {sorted(set(t['wg'].got('U')))}")
    check("width: one client moved to the wide exit, and only one", len(moves) == 1 and sorted(last.values()) == ["ux6", "ux7"], (moves, last))
    check("width: one event about it", ev.count("ev.balance_move") == 1, ev)
    check("width: the open calls and the long TCP never left their exit", ok and all(set(x.got("U")) <= {"WGR", "-"} and not any(v.startswith("END") for v in x.got("T"))
          for x in t.values()), {p: (sorted(set(x.got("U"))), [v for v in x.got("T") if v.startswith("END")]) for p, x in t.items()})
    moved = next((p for p, u in last.items() if u == "ux7"), None)
    if moved:
        b.expect("width: a new connection of the moved client", moved, {"AWGR"})


# ================================================================================================ dialoff
def dialoff(b: Bed):
    """1.11: сервер панели звонит клиентам сам; клиента выключили и включили, сервер (WireGuard, потом AmneziaWG) выключили и включили —
    пока выключено, к устройству ни пакета, потом звонит снова. Устройство само начать не может (от него — только ответы)."""
    eng, passes, check = b.eng, b.passes, b.check
    P, N, devs, made = {"awg": 51940, "wg": 51941}, {"awg": 9, "wg": 10}, {}, {}
    try:
        for p in P:
            made[p] = eng.srv.add_client(f"dialoff {p}", p)
        eng.store.mutate(lambda s: s.setdefault("dial", {}).update({made[p]: f"192.0.8.{4 * N[p] + 2}:{P[p]}" for p in P}))
        for p in P:
            d = devs[p] = sx.Device(N[p], eng.srv.client_config(made[p])["conf"]).up()
            sx.nx(d.ns, "nft", "-f", "-", input=("table inet shch_dev {\n counter calls { }\n chain o { type filter hook output priority 0;\n  meta l4proto udp ct state new drop\n }\n"
                                                 f" chain i {{ type filter hook prerouting priority -300;\n  iifname eth0 udp dport {P[p]} counter name calls\n }}\n}}\n"))

        def calls(p):
            out = sx.nx(devs[p].ns, "nft", "list", "counter", "inet", "shch_dev", "calls", check=False).stdout
            return int((re.findall(r"packets (\d+)", out) or ["-1"])[0])

        def heard(p, secs, since=None):
            c0, h0 = since or (calls(p), devs[p].handshake())
            t0 = time.time()
            while time.time() - t0 < secs:
                if calls(p) > c0 and devs[p].handshake() > h0:
                    return round(time.time() - t0)
                passes(1)
                time.sleep(1)
            return None
        for p in P:
            t = heard(p, 60)
            check(f"dialoff: {p}: the server calls", t is not None or devs[p].handshake() > 0, (t, calls(p)))

        def off_on(tag, p, off, on, secs=60):
            off()
            passes(2)
            time.sleep(2)
            c0 = calls(p)
            t0 = time.time()
            while time.time() - t0 < secs:
                passes(1)
                time.sleep(2)
            c1 = calls(p)
            check(f"dialoff: {tag}: off for {secs} s — not a packet to the device", c1 == c0, (c0, c1))
            since = calls(p), devs[p].handshake()       # до включения: звонок бывает сразу
            on()
            t = heard(p, 90, since)
            check(f"dialoff: {tag}: on again — the server calls again", t is not None, (t, calls(p), eng.events[-3:]))
            say("SHCH", f"dialoff: {tag}: called again after {t} s; dial {list((eng.store.snapshot().get('dial') or {}).values())}")
        for p in P:
            off_on(f"{p}: the client", p, lambda _p=p: eng.srv.update_client(made[_p], enabled=False), lambda _p=p: eng.srv.update_client(made[_p], enabled=True))
        off_on("wg: the WireGuard server", "wg", lambda: eng.srv.update_wg({"on": False}), lambda: eng.srv.update_wg({"on": True}))
        off_on("awg: the AmneziaWG server", "awg", lambda: eng.srv.update_server({"awg_on": False}), lambda: eng.srv.update_server({"awg_on": True}))
    finally:
        for pk in made.values():
            with contextlib.suppress(Exception):
                eng.srv.delete_client(pk)
        eng.store.mutate(lambda s: s.pop("dial", None))
        for d in devs.values():
            d.down()


def main(check, eng, passes, site_ns, site_gw, clients):
    case = os.environ["SHCH"]
    b = Bed(check, eng, passes, site_ns, site_gw, clients, socks=case in ("matrix", "bal", "mainaddr"))
    try:
        b.up()
        {"matrix": matrix, "spare": spare, "bal": bal, "rev": rev, "udpcut": udpcut, "mainaddr": mainaddr, "width": width, "dialoff": dialoff}[case](b)
    except Exception as e:  # noqa: BLE001
        traceback.print_exc()
        check(f"{case}: ran to the end", False, repr(e))
    finally:
        b.down()

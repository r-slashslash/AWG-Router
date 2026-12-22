"""ВРЕМЕННЫЙ стенд проверки Щ, часть 2 (ветка audit-tmp-shch-2-net; код панели — 38b8460). Зовётся крючком audit/shch2/patch.py.
SHCH=lim — 2.04: лимит кончился на выходе WireGuard ядра и на обратном, под одним сокетом TCP и одним UDP.
SHCH=ports — 2.06: состояние «как после копии» — порт обратного выхода у двоих (сервер WireGuard, второй обратный, 53)."""
import json
import os
import subprocess
import sys
import tempfile
import time

import exit_srv as X
from app import config, protos, wginput
from app.store import Store

LONG = r"""
import socket,sys,threading,time
ip=sys.argv[1]; t0=time.time()
def tcp():
    s=None
    while True:
        try:
            if s is None:
                s=socket.create_connection((ip,5354),3); s.settimeout(3); print(f"{time.time()-t0:.1f} T open",flush=True)
            s.sendall(b"x"); d=s.recv(100)
            if not d: raise OSError("eof")
            print(f"{time.time()-t0:.1f} T {d.decode().strip()}",flush=True)
        except OSError as e:
            print(f"{time.time()-t0:.1f} T FAIL {type(e).__name__} {e}",flush=True)
            if not isinstance(e, TimeoutError) or s is None: s=None
        time.sleep(0.5)
threading.Thread(target=tcp,daemon=True).start()
u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.settimeout(0.5); u.connect((ip,5353))
while True:
    try: u.send(b"x"); print(f"{time.time()-t0:.1f} U {u.recv(100).decode()}",flush=True); time.sleep(0.5)
    except OSError as e: print(f"{time.time()-t0:.1f} U FAIL {type(e).__name__}",flush=True)
"""


def short(path):
    """Строки подряд одинаковые — одной: «с какого времени, сколько раз»."""
    out = []
    for ln in open(path).read().splitlines():
        t, _, what = ln.partition(" ")
        if out and out[-1][1] == what:
            out[-1][2] += 1
        else:
            k = next((x for x in reversed(out) if x[1][:1] == what[:1]), None)
            if k and k[1] == what:
                k[2] += 1
            else:
                out.append([t, what, 1])
    return "; ".join(f"{t}s {w} x{n}" for t, w, n in out)


def common_up(site_ns, site_gw, clients, exits, procs):
    X.nx(site_ns, "ip", "addr", "add", f"{X.X_SITE}/32", "dev", "lo", check=False)
    X.sh("ip", "route", "replace", f"{X.X_SITE}/32", "via", site_gw)
    for ns, dev in clients.values():
        X.nx(ns, "ip", "route", "replace", f"{X.X_SITE}/32", "dev", dev)
    for x in exits:
        x.up()
    for ns, name in [(site_ns, "PAST"), *((x.ns, x.name) for x in exits)]:
        procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{ns}", "--", sys.executable, "-c", X.ECHO, name, X.X_SITE]))


def down(site_ns, clients, exits, procs):
    for p in procs:
        p.kill()
    for x in exits:
        x.down()
    X.sh("ip", "route", "del", f"{X.X_SITE}/32", check=False)
    X.nx(site_ns, "ip", "addr", "del", f"{X.X_SITE}/32", "dev", "lo", check=False)
    for ns, dev in clients.values():
        X.nx(ns, "ip", "route", "del", f"{X.X_SITE}/32", "dev", dev, check=False)


def rev_conf(x, port):
    return (f"[Interface]\nPrivateKey = {x.cpriv}\nAddress = {x.inner}.2/32\nListenPort = {port}\nMTU = 1380\n\n"
            f"[Peer]\nPublicKey = {x.spub}\nAllowedIPs = 0.0.0.0/0, ::/0\n")


def calls(x, port):
    X.nx(x.ns, "wg", "set", x.dev, "peer", x.cpub, "endpoint", f"{x.host}:{port}", "persistent-keepalive", "5", "allowed-ips", f"{x.inner}.2/32")


def lim(check, eng, passes, site_ns, site_gw, clients):
    was, procs = eng.store.snapshot(), []
    w, r = X.Exit(6, "LWG", False), X.Exit(7, "LREV", False)
    try:
        common_up(site_ns, site_gw, clients, [w, r], procs)

        def add(s):
            for uid, x, conf in (("ul6", w, w.conf()), ("ul7", r, rev_conf(r, 51937))):
                s["upstreams"].append({"id": uid, "name": x.name, "num": Store.free_num(s), "config": conf, "enabled": True, "fallback": "block", "created": time.time()})
            s["routing"].update(default="up:ul7", rules=[])
            protos.set_route(s, "wg", "up:ul6")
        eng.store.mutate(add)
        passes(2)
        calls(r, 51937)
        end = time.time() + 60
        while time.time() < end and not all((eng.health.get(u) or {}).get("state") == "up" for u in ("ul6", "ul7")):
            passes(1)
            time.sleep(0.5)
        print("SHCH2 health", {u: (eng.health.get(u) or {}).get("state") for u in ("ul6", "ul7")}, flush=True)
        for to in ("direct", "block"):
            passes(2)
            logs, ps = {}, []
            for who, (ns, _) in clients.items():
                logs[who] = tempfile.mktemp()
                ps.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{ns}", "--", sys.executable, "-c", LONG, X.X_SITE], stdout=open(logs[who], "w")))
            time.sleep(6)
            st = eng.store.snapshot()
            real = eng.__dict__.get("over_quota"), eng.__dict__.get("quota_target")
            eng.over_quota = lambda u: u["id"] in ("ul6", "ul7")
            eng.quota_target = lambda u: to if u["id"] in ("ul6", "ul7") else None
            eng.limit_reached(st, exits={"ul6": to, "ul7": to})
            t = time.time()
            passes(1)
            print(f"SHCH2 limit -> {to}: at ~6 s, the pass took {time.time() - t:.1f} s", flush=True)
            time.sleep(12)
            for p in ps:
                p.kill()
            for k, v in zip(("over_quota", "quota_target"), real):
                eng.__dict__.pop(k, None)
                if v is not None:
                    setattr(eng, k, v)
            for who, exit_name in (("wg", "LWG"), ("awg", "LREV")):
                text = short(logs[who])
                print(f"SHCH2 {to} {who}: {text}", flush=True)
                tail = [ln.split(" ", 1)[1] for ln in open(logs[who]).read().splitlines() if float(ln.split()[0]) > 13]
                want = (lambda x: "PAST" in x or "open" in x) if to == "direct" else (lambda x: "FAIL" in x)
                check(f"лимит -> {to}, {who} через {exit_name}: через 7 с и дальше всё новым путём", tail and all(want(x) for x in tail), text)
            passes(3)
    finally:
        eng.store.mutate(lambda s: s.update(routing=was["routing"], upstreams=was["upstreams"], settings=was["settings"]))
        passes(3)
        down(site_ns, clients, [w, r], procs)


def ports(check, eng, passes, site_ns, site_gw, clients):
    was, procs = eng.store.snapshot(), []
    a, b = X.Exit(6, "PA", False), X.Exit(7, "PB", False)
    wport = (wginput.read_conf() or type("N", (), {"port": 0})).port
    awg = users_port(eng)
    try:
        common_up(site_ns, site_gw, clients, [a, b], procs)
        for name, pp in (("порт сервера WireGuard", [(a, wport)]), ("порт сервера AmneziaWG", [(a, awg)]), ("порт 53", [(a, 53)]), ("два обратных на одном", [(a, 51936), (b, 51936)])):
            if not all(p for _, p in pp):
                print(f"SHCH2 {name}: нет такого порта", pp, flush=True)
                continue
            n0 = time.time()

            def put(s, pp=pp):
                s["upstreams"] = [u for u in s["upstreams"] if u["id"] not in ("upa", "upb")]
                for x, p in pp:
                    s["upstreams"].append({"id": "up" + x.name[1].lower(), "name": x.name, "num": Store.free_num(s), "config": rev_conf(x, p), "enabled": True, "fallback": "block", "created": time.time()})
            eng.store.mutate(put)
            for _ in range(6):
                passes(1)
                time.sleep(1)
            for x, p in pp:
                calls(x, p)
            time.sleep(8)
            passes(2)
            ev = [str(m["msg"])[:160] for m in eng.events if m["t"] >= n0]
            print(f"SHCH2 {name} {[p for _, p in pp]}: выходы {json.dumps({u: {k: str((eng.health.get(u) or {}).get(k))[:150] for k in ('state', 'error')} for u in ('upa', 'upb')}, ensure_ascii=False)} | события {ev} | слушают {X.sh('ss', '-Huanp', check=False).stdout.count(':' + str(pp[0][1]) + ' ')} | INPUT {[ln for ln in X.sh('iptables', '-S', 'INPUT').stdout.splitlines() if 'rexit' in ln]}", flush=True)
            # сервер WireGuard перезапустили, пока порт у выхода
            if pp[0][1] == wport and getattr(eng.target, "wg", None) is not None:
                try:
                    eng.target.wg.restart()
                    r = "ok"
                except Exception as e:  # noqa: BLE001
                    r = repr(e)[:200]
                time.sleep(5)
                passes(2)
                print("SHCH2 сервер WireGuard перезапущен:", r, "| выход:", (eng.health.get("upa") or {}).get("state"), "| порт сервера:", (wginput.read_conf() or None) and wginput.read_conf().port, "| события", [str(m["msg"])[:160] for m in eng.events if m["t"] >= n0][-4:], flush=True)
        check("порты: стенд дошёл до конца", True)
    finally:
        eng.store.mutate(lambda s: s.update(routing=was["routing"], upstreams=was["upstreams"], settings=was["settings"]))
        passes(3)
        down(site_ns, clients, [a, b], procs)


STREAM = r"""
import socket,sys,threading
t=socket.socket(); t.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); t.bind((sys.argv[1],5355)); t.listen(16)
def one(c):
    try:
        while True: c.sendall(bytes(65536))
    except OSError: pass
while True: threading.Thread(target=one,args=(t.accept()[0],),daemon=True).start()
"""
LOAD = r"""
import socket,sys,time
s=socket.create_connection((sys.argv[1],5355),5); s.settimeout(5); time.sleep(0); t0=time.time(); n=0; skip=float(sys.argv[2]); secs=float(sys.argv[3])
try:
    while time.time()-t0 < skip+secs:
        k=len(s.recv(1<<18))
        if time.time()-t0 > skip: n+=k
        if not k: break
    print(f"{n*8/secs/1e6:.1f}")
except OSError as e: print("FAIL",e)
"""


def rlim(check, eng, passes, site_ns, site_gw, clients):
    """Правило «не больше 8 Мбит/с» с балансировкой между выходом WireGuard и выходом SOCKS5: сколько получают двое вместе."""
    from app import lists
    was, procs = eng.store.snapshot(), []
    w, p = X.Exit(6, "RWG", False), X.Exit(7, "RPX", False)
    import threading
    threading.Thread(target=eng._watch_share, daemon=True).start()          # в панели его запускает Engine.start
    try:
        common_up(site_ns, site_gw, clients, [w, p], procs)
        for x in (w, p):
            procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{x.ns}", "--", sys.executable, "-c", STREAM, X.X_SITE]))
        procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{p.ns}", "--", sys.executable, os.path.join(X.HERE, "e2e_servers.py"), "socks", p.ip, "1080"]))
        os.makedirs(os.path.dirname(lists.path_for("shx")), exist_ok=True)
        with open(lists.path_for("shx"), "w") as f:
            f.write(f"{X.X_SITE}/32\n")

        def add(s):
            s["lists"].append({"id": "shx", "kind": "manual", "name": "shx", "source": f"{X.X_SITE}/32"})
            for uid, name, conf in (("ul6", "RWG", w.conf()), ("ul7", "RPX", f"socks5://{p.ip}:1080")):
                s["upstreams"].append({"id": uid, "name": name, "num": Store.free_num(s), "config": conf, "enabled": True, "fallback": "block", "created": time.time()})
            s["routing"].update(default="block", rules=[{"id": "r_shx", "lists": ["shx"], "outbound": "up:ul6", "enabled": True, "comment": "", "rate_down": 8.0}])
            protos.set_route(s, "wg", "block")
        eng.store.mutate(add)
        for what, rule in (("один выход WireGuard", {"outbound": "up:ul6"}), ("один выход SOCKS5", {"outbound": "up:ul7"}),
                           ("балансировка между ними", {"outbound": "up:ul6", "balance": ["ul6", "ul7"], "balance_fb": "block"})):
            def put(s, rule=rule):
                r = s["routing"]["rules"][0]
                r.pop("balance", None)
                r.pop("balance_fb", None)
                r.update(rule)
            eng.store.mutate(put)
            end = time.time() + 60
            while time.time() < end:
                passes(1)
                if all((eng.health.get(u) or {}).get("state") == "up" for u in ("ul6", "ul7")):
                    break
                time.sleep(1)
            for _ in range(8):
                passes(1)
                time.sleep(1)
            plan = (getattr(eng, "rbal_plan", None) or {}).get("r_shx") or {}
            ps = {who: subprocess.Popen(["nsenter", f"--net=/var/run/netns/{ns}", "--", sys.executable, "-c", LOAD, X.X_SITE, "3", "8"], stdout=subprocess.PIPE, text=True)
                  for who, (ns, _) in clients.items()}
            got = {who: x.communicate(timeout=40)[0].strip() for who, x in ps.items()}
            total = sum(float(v) for v in got.values() if not v.startswith("FAIL") and v)
            print(f"SHCH2 правило 8 Мбит/с, {what}: по клиентам {got}, вместе {total:.1f} Мбит/с; кто где {sorted(plan.values())}; выходы { {u: (eng.health.get(u) or {}).get('state') for u in ('ul6', 'ul7')} }", flush=True)
        check("rlim: стенд дошёл до конца", True)
    finally:
        eng.store.mutate(lambda s: s.update(routing=was["routing"], upstreams=was["upstreams"], settings=was["settings"], lists=was["lists"]))
        passes(3)
        down(site_ns, clients, [w, p], procs)


# ---- проверка Э, В2: один предел на два вида выходов — настоящие клиенты AmneziaWG и WireGuard, три вида выходов, TCP и UDP, туда и обратно
SINK = r"""
import socket,sys,threading,time
ip=sys.argv[1]; n=[0,0]; mu=threading.Lock()
t=socket.socket(); t.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); t.bind((ip,5356)); t.listen(16)
def one(c):
    try:
        while (k:=len(c.recv(1<<18))):
            with mu: n[0]+=k
    except OSError: pass
def tcp():
    while True: threading.Thread(target=one,args=(t.accept()[0],),daemon=True).start()
u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.setsockopt(1,8,1<<22); u.bind((ip,5357))
def udp():
    while True:
        k=len(u.recv(2000))
        with mu: n[1]+=k+28
for f in (tcp,udp): threading.Thread(target=f,daemon=True).start()
while True:
    time.sleep(0.25-time.time()%0.25)
    with mu: a=n[:]; n[:]=[0,0]
    print("%.2f %d %d"%(time.time(),*a),flush=True)
"""
WORK = r"""
import socket,sys,threading,time
ip,how,secs=sys.argv[1],sys.argv[2],float(sys.argv[3]); end=time.time()+secs; n=[0]; mu=threading.Lock()
def down():
    try:
        s=socket.create_connection((ip,5355),5); s.settimeout(3)
        while time.time()<end:
            k=len(s.recv(1<<17))
            with mu: n[0]+=k
            if not k: break
    except OSError as e: print("ERR",e,file=sys.stderr)
def up():
    try:
        s=socket.create_connection((ip,5356),5); s.settimeout(3)
        while time.time()<end: s.send(bytes(65536))
    except OSError as e: print("ERR",e,file=sys.stderr)
def udp():
    u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.connect((ip,5357)); t0=time.time(); k=0
    while time.time()<end:
        while k<(time.time()-t0)*3_000_000:      # 24 Мбит/с от каждого
            try: u.send(bytes(1200))
            except OSError: pass
            k+=1228
        time.sleep(0.004)
for h in how.split("+"):
    f={"down":down,"up":up,"udp":udp}[h]
    for _ in range(1 if h=="udp" else 3): threading.Thread(target=f,daemon=True).start()
while time.time()<end:
    time.sleep(0.25-time.time()%0.25)
    with mu: a=n[0]; n[0]=0
    print("%.2f %d"%(time.time(),a),flush=True)
"""


def eshare(check, eng, passes, site_ns, site_gw, clients):
    from app import lists
    import threading
    was, procs = eng.store.snapshot(), []
    w, p, r = X.Exit(6, "EWG", False), X.Exit(7, "EPX", False), X.Exit(8, "ERV", False)
    threading.Thread(target=eng._watch_share, daemon=True).start()
    d = tempfile.mkdtemp()
    try:
        common_up(site_ns, site_gw, clients, [w, p, r], procs)
        for x in (w, p, r):
            procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{x.ns}", "--", sys.executable, "-c", STREAM, X.X_SITE]))
            procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{x.ns}", "--", sys.executable, "-c", SINK, X.X_SITE], stdout=open(f"{d}/{x.name}", "w")))
        procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{p.ns}", "--", sys.executable, os.path.join(X.HERE, "e2e_servers.py"), "socks", p.ip, "1080"]))
        os.makedirs(os.path.dirname(lists.path_for("shx")), exist_ok=True)
        with open(lists.path_for("shx"), "w") as f:
            f.write(f"{X.X_SITE}/32\n")

        def add(s):
            s["lists"].append({"id": "shx", "kind": "manual", "name": "shx", "source": f"{X.X_SITE}/32"})
            for uid, name, conf in (("ul6", "EWG", w.conf()), ("ul7", "EPX", f"socks5://{p.ip}:1080"), ("ul8", "ERV", rev_conf(r, 51938))):
                s["upstreams"].append({"id": uid, "name": name, "num": Store.free_num(s), "config": conf, "enabled": True, "fallback": "block", "created": time.time()})
            s["routing"].update(default="block", rules=[{"id": "r_shx", "lists": ["shx"], "outbound": "up:ul6", "enabled": True, "comment": ""}])
            protos.set_route(s, "wg", "block")
        eng.store.mutate(add)
        passes(2)
        calls(r, 51938)
        end = time.time() + 90
        while time.time() < end and not all((eng.health.get(u) or {}).get("state") == "up" for u in ("ul6", "ul7", "ul8")):
            passes(1)
            time.sleep(0.5)
        print("EH health", {u: (eng.health.get(u) or {}).get("state") for u in ("ul6", "ul7", "ul8")}, flush=True)

        def put(rule):
            def fn(s):
                x = s["routing"]["rules"][0]
                for k in ("balance", "balance_fb", "rate_up", "rate_down"):
                    x.pop(k, None)
                x.update(rule)
            eng.store.mutate(fn)

        def measure(what, how, lim, secs=14, change=None):
            """Сумма обоих клиентов посекундно, доля предела. change: (на какой секунде, новый предел)."""
            t0 = time.time()
            ps = {who: subprocess.Popen(["nsenter", f"--net=/var/run/netns/{ns}", "--", sys.executable, "-c", WORK, X.X_SITE, how, str(secs)], stdout=open(f"{d}/{who}", "w"), stderr=subprocess.DEVNULL) for who, (ns, _) in clients.items()}
            lims, nxt = [(0, lim)], 0
            while time.time() - t0 < secs + 1:
                if change and len(lims) == 1 and time.time() - t0 >= change[0]:
                    put({**change[2], **{k: change[1] for k in ("rate_up", "rate_down")}})
                    passes(1)
                    lims.append((time.time() - t0, change[1]))
                if time.time() - t0 >= nxt:
                    passes(1)
                    nxt = time.time() - t0 + 3
                time.sleep(0.05)
            [x.wait(20) for x in ps.values()]
            up, dn = {}, {}
            for name in ("EWG", "EPX", "ERV"):
                for ln in open(f"{d}/{name}").read().splitlines():
                    t, a, b = ln.split()
                    if 0 <= float(t) - t0 < secs + 1:
                        up.setdefault(int(float(t) - t0), {}).setdefault(name, [0, 0])
                        v = up[int(float(t) - t0)][name]
                        v[0] += int(a)
                        v[1] += int(b)
            for who in ps:
                for ln in open(f"{d}/{who}").read().splitlines():
                    t, a = ln.split()
                    dn.setdefault(int(float(t) - t0), {}).setdefault(who, 0)
                    dn[int(float(t) - t0)][who] += int(a)
            at = lambda s: next(v for t, v in reversed(lims) if t <= s)
            line = lambda get: " ".join(f"{get(s) * 8e-6 / at(s):.2f}" for s in range(1, secs))
            plan = (getattr(eng, "rbal_plan", None) or {}).get("r_shx") or {}
            msg = f"EH {what}, {how}, предел {' → '.join(str(v) + f' (с {t:.0f} с)' * bool(t) for t, v in lims)} Мбит/с, кто где {plan}:"
            ok = []
            if "down" in how:
                f = lambda s: sum(dn.get(s, {}).values())
                per = {who: sum(dn.get(s, {}).get(who, 0) for s in range(4, secs)) * 8e-6 / (secs - 4) for who in ps}
                msg += f"\n   к клиентам, доля предела по секундам: {line(f)}; по клиентам {({k: round(v, 1) for k, v in per.items()})}"
                ok.append(sum(f(s) * 8e-6 / at(s) for s in range(4, secs)) / (secs - 4))
            if "up" in how or "udp" in how:
                f = lambda s: sum(sum(v) for v in up.get(s, {}).values())
                per = {n: [round(sum(up.get(s, {}).get(n, [0, 0])[i] for s in range(4, secs)) * 8e-6 / (secs - 4), 1) for i in (0, 1)] for n in ("EWG", "EPX", "ERV")}
                msg += f"\n   от клиентов, доля предела по секундам: {line(f)}; по выходам [TCP, UDP] {per}"
                ok.append(sum(f(s) * 8e-6 / at(s) for s in range(4, secs)) / (secs - 4))
            print(msg, flush=True)
            return ok

        L = 8.0
        for what, bal in (("WireGuard + SOCKS5", ["ul6", "ul7"]), ("обратный + SOCKS5", ["ul8", "ul7"]), ("WireGuard + обратный", ["ul6", "ul8"]), ("все три", ["ul6", "ul7", "ul8"])):
            rule = {"outbound": "up:" + bal[0], "balance": bal, "balance_fb": "block"}
            put({**rule, "rate_up": L, "rate_down": L})
            for _ in range(5):
                passes(1)
                time.sleep(1)
            for how in ("down", "up", "udp", "down+up", "up+udp"):
                ok = measure(what, how, L)
                check(f"{what}, {how}: среднее 0,8–1,15 предела", all(0.8 <= x <= 1.15 for x in ok), str([round(x, 2) for x in ok]))
        rule = {"outbound": "up:ul6", "balance": ["ul6", "ul7"], "balance_fb": "block"}
        for a, b in ((8.0, 32.0), (32.0, 8.0), (8.0, 2.0)):
            put({**rule, "rate_up": a, "rate_down": a})
            for _ in range(4):
                passes(1)
                time.sleep(1)
            measure("предел меняют на ходу", "down+up", a, secs=18, change=(7, b, rule))
        print("EH учёт: правило", json.dumps({k: v for k, v in eng.traffic.rules.items() if "shx" in k})[:300], flush=True)
        check("eshare: стенд дошёл до конца", True)
    finally:
        eng.store.mutate(lambda s: s.update(routing=was["routing"], upstreams=was["upstreams"], settings=was["settings"], lists=was["lists"]))
        passes(3)
        down(site_ns, clients, [w, p, r], procs)


def users_port(eng):
    from app import awgserver
    try:
        return awgserver.parse(eng.target.read_file(eng.target.conf_path)).port
    except Exception as e:  # noqa: BLE001
        print("SHCH2 no AmneziaWG port:", e, flush=True)
        return 0


CASES = {"lim": lim, "ports": ports, "rlim": rlim, "eshare": eshare}


def run_container(results, eng, passes, site_ns, site_gw, clients, kind, wg, second):
    check = lambda name, good, detail="": results.append((f"shch: {name}", bool(good), detail))  # noqa: E731
    print("SHCH2 container mode", kind, "wg input:", wg.get("on"), flush=True)
    CASES[os.environ["SHCH"]](check, eng, passes, site_ns, site_gw, clients)


def run_host(check, eng, passes, site_ns, site_gw, clients, host2):
    print("SHCH2 host mode", flush=True)
    CASES[os.environ["SHCH"]](check, eng, passes, site_ns, site_gw, clients)

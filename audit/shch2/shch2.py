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
from app import protos, wginput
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


def users_port(eng):
    from app import awgserver
    try:
        return awgserver.parse(eng.target.read_file(eng.target.conf_path)).port
    except Exception as e:  # noqa: BLE001
        print("SHCH2 no AmneziaWG port:", e, flush=True)
        return 0


ONCE = r"""
import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3); s.connect((sys.argv[1],5353)); s.send(b"x")
try: print(s.recv(100).decode())
except OSError as e: print("FAIL", type(e).__name__)
"""


def rexit_rules():
    return [ln for t in ("iptables", "ip6tables") for ln in X.sh(t, "-S", "INPUT", check=False).stdout.splitlines() if "rexit" in ln]


def restore(check, eng, passes, site_ns, site_gw, clients):
    """«Решения Щ», часть 3: настоящее восстановление копии (app/api/backup) на этой машине. Щ2.04 — порт сервера WireGuard держит
    обратный выход, которого в копии нет; Щ2.02 — порт выхода копии занят сервером, DNS, программой, опубликован Docker; Щ4.09 — INPUT."""
    os.environ.setdefault("PANEL_PASSWORD", "x-test-pass")
    from app import awgserver, users
    from app.api import backup, routing
    for m in (backup, routing):
        m.engine, m.store = eng, eng.store
    R = lambda b: type("R", (), {"json": lambda s, *a: b})()
    was, procs = eng.store.snapshot(), []
    a = X.Exit(6, "PA", False)
    port_now = lambda: wginput.read_conf().port
    srv = lambda: users.server_of(eng.target, "wg")

    def live():
        t = srv()
        return int(t.native([t.awg_bin, "show", t.iface, "listen-port"], check=False).stdout.strip() or 0) if t else 0

    def settle(secs=6):
        for _ in range(secs):
            passes(1)
            time.sleep(1)

    def go(b, **kw):
        t0 = time.time()
        r = backup.restore_backup(R({"backup": json.loads(json.dumps(b)), "server": False, "server_wg": False, **kw}))
        notes = [str(m) for m in r.get("notes") or ()]
        print(f"SHCH3 restore {kw}: {time.time() - t0:.1f} s, ports {r.get('ports')}, notes {notes}", flush=True)
        return r, notes

    def state(uid="upa"):
        h = eng.health.get(uid) or {}
        return h.get("state"), str(h.get("error"))
    try:
        common_up(site_ns, site_gw, clients, [a], procs)
        eng.store.mutate(lambda s: (s["routing"].update(default="direct", rules=[]), protos.set_route(s, "wg", "direct")))
        settle(2)
        copy = backup.make_backup()                             # сервер WireGuard на W0, обратных выходов нет
        w0 = port_now()
        w1 = wginput.pick_port()
        print("SHCH3 WireGuard port", w0, "live", live(), "other", w1, flush=True)
        c1 = json.loads(json.dumps(copy))
        f = c1["server_wg"]["files"]
        sc = awgserver.parse(f["awgw0.conf"])
        sc.set("ListenPort", str(w1))
        f["awgw0.conf"] = sc.render()
        r, notes = go(c1, server_wg=True)
        settle()
        check("копия: сервер WireGuard переехал на другой порт", port_now() == w1 and live() == w1 and not notes, (port_now(), live(), notes))
        e = {"id": "upa", "name": "PA", "num": 6, "config": rev_conf(a, w0), "enabled": True, "fallback": "block", "created": time.time()}
        eng.store.mutate(lambda s: s["upstreams"].append(dict(e, num=Store.free_num(s))))
        passes(2)
        calls(a, w0)
        end = time.time() + 40
        while time.time() < end and state()[0] != "up":
            settle(1)
        busy = lambda p: X.sh("ss", "-Huan", f"sport = :{p}", check=False).stdout.strip()
        check("на прежнем порту сервера — обратный выход, работает, порт открыт", state()[0] == "up" and busy(w0) and len(rexit_rules()) == 2, (state(), busy(w0), rexit_rules()))
        r, notes = go(copy, server_wg=True)
        t0 = time.time()
        first = (port_now(), "upa" in eng.rt, wginput.EXIT_PORTS)
        settle()
        check("Щ2.04: копия вернула сервер на его порт, выхода нет, правила INPUT нет", first == (w0, False, frozenset()) and live() == w0 and not r.get("ports")
              and not notes and not rexit_rules(), (first, live(), r.get("ports"), notes, rexit_rules()))
        ns, dev = clients["wg"]
        ok, end = "", time.time() + 60
        while time.time() < end and not ok.startswith("PAST"):
            ok = X.nx(ns, sys.executable, "-c", ONCE, X.X_SITE, check=False, timeout=20).stdout.strip()
            settle(1)
        check("Щ2.04: клиент со старым конфигом (порт из копии) снова в сети", ok.startswith("PAST"), (ok, round(time.time() - t0)))
        own = backup.make_backup()
        # ---- порт выхода копии занят
        dock, prog = 47333, 47334
        X.sh("docker", "run", "-d", "--rm", "--name", "shch3-udp", "-p", f"{dock}:{dock}/udp", "alpine:3.22", "sleep", "900", check=False)
        procs.append(subprocess.Popen([sys.executable, "-c", f"import socket,time; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('0.0.0.0', {prog})); time.sleep(3600)"]))
        time.sleep(1)
        for name, p, why in (("сервер WireGuard", w0, "sys.exit_port_busy"), ("DNS", 53, "srv.port_dns"), ("порт, опубликованный Docker (как у своего AmneziaWG)", dock, "sys.exit_port_busy"),
                             ("чужая программа", prog, "sys.exit_port_busy"), ("свободный", 51936, "")):
            b = json.loads(json.dumps(own))
            b["state"]["upstreams"] = [{**e, "config": rev_conf(a, p)}]
            r, notes = go(b)
            settle(3)
            rules = rexit_rules()
            if why:
                check(f"Щ2.02: порт выхода из копии — {name}: сказано", len(notes) == 1 and why in notes[0], notes)
                check(f"Щ4.09: {name}: выход не запустился, порт в файрволе закрыт", state()[0] == "error" and not rules, (state(), rules))
            else:
                calls(a, p)
                end = time.time() + 40
                while time.time() < end and state()[0] != "up":
                    settle(1)
                check("порт свободен: ни слова, выход работает, порт открыт", not notes and state()[0] == "up" and len(rexit_rules()) == 2, (notes, state(), rexit_rules()))
        b = backup.make_backup()
        r, notes = go(b)
        same = "upa" in eng.rt
        settle(3)
        check("своя копия с работающим выходом: ни слова, туннель не тронут", not notes and same and state()[0] == "up", (notes, same, state()))
        check("сервер WireGuard работает на своём порту", live() == w0, live())
    finally:
        X.sh("docker", "rm", "-f", "shch3-udp", check=False)
        eng.store.mutate(lambda s: s.update(routing=was["routing"], upstreams=was["upstreams"], settings=was["settings"]))
        passes(3)
        down(site_ns, clients, [a], procs)


CASES = {"lim": lim, "ports": ports, "rlim": rlim, "restore": restore}


def run_container(results, eng, passes, site_ns, site_gw, clients, kind, wg, second):
    check = lambda name, good, detail="": results.append((f"shch: {name}", bool(good), detail))  # noqa: E731
    print("SHCH2 container mode", kind, "wg input:", wg.get("on"), flush=True)
    CASES[os.environ["SHCH"]](check, eng, passes, site_ns, site_gw, clients)


def run_host(check, eng, passes, site_ns, site_gw, clients, host2):
    print("SHCH2 host mode", flush=True)
    CASES[os.environ["SHCH"]](check, eng, passes, site_ns, site_gw, clients)

# ВРЕМЕННЫЙ стенд проверки Я, часть 2а: посредник правил по сайтам на настоящей панели. Подключается в конце dv.py (exec), видит его, yu.py, ya.py и yb.py. Удалить с веткой.
SRV = r"""
import socket, sys, threading, time
def one(c, a):
    try:
        c.recv(65536)
        while True: c.sendall(a[0].encode() + b"\n"); time.sleep(.1)
    except OSError: c.close()
def big(c, a):
    try:
        c.recv(65536)
        for _ in range(800): c.sendall(b"x" * 65536)
        c.close()
    except OSError: c.close()
def serve(ip, port, fn):
    s = socket.create_server((ip, port), backlog=256)
    while True: threading.Thread(target=fn, args=s.accept(), daemon=True).start()
for ip in sys.argv[1:]:
    threading.Thread(target=serve, args=(ip, 443, one), daemon=True).start(); threading.Thread(target=serve, args=(ip, 8443, big), daemon=True).start()
time.sleep(1e6)
"""
LONG = r"""
import socket, sys, time
ip, host, secs = sys.argv[1], sys.argv[2], float(sys.argv[3]); t0 = time.time(); last = None
s = socket.create_connection((ip, 443), timeout=8); s.sendall(b"GET / HTTP/1.1\r\nHost: %s\r\n\r\n" % host.encode()); s.settimeout(8)
try:
    while time.time() - t0 < secs:
        d = s.recv(4096)
        if not d: print("%.2f END" % time.time()); break
        a = d.decode().split("\n")[0]
        if a != last: print("%.2f from %s" % (time.time(), a), flush=True); last = a
    else: print("%.2f alive" % time.time())
except OSError as e: print("%.2f %s" % (time.time(), type(e).__name__))
"""


def ysite():
    if not getattr(T, "ysrv", None):
        T.ysrv = spawn("ds", sys.executable, "-I", "-c", SRV, SITE, RNAME, log=f"{W}/ysite.err")
        time.sleep(1)


def ylong(d, ip, host, secs):
    p = subprocess.Popen(["ip", "netns", "exec", d.ns, sys.executable, "-I", "-c", LONG, ip, host, str(secs)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return p


def yout(p, t0):
    o = p.communicate(timeout=300)[0]
    for ip, n in NAMES.items():
        o = o.replace("from " + ip + "\n", "from " + n + "\n")
    rows = []
    for x in o.strip().split("\n"):
        a, _, b = x.partition(" ")
        try:
            rows.append(f"{float(a) - t0:+.1f}s {b}")
        except ValueError:
            rows.append(mask(x)[:150])
    return "; ".join(rows[-6:])


def yglob(outbound="direct", rules=None, **kw):
    """Глеб: своё «По умолчанию» и правило «сайт rule.t.test → E2»."""
    if T.ldom not in {x["id"] for x in state()["lists"]}:          # ненужный список панель убирает сама
        new = api("POST", "lists", {"kind": "domains", "source": "rule.t.test", "name": "dv-dom"})["id"]
        for r in rules or []:
            r["lists"] = [new if x == T.ldom else x for x in r["lists"]]
        T.ldom = new
    return api("PUT", f"clients/{q(T.gleb)}", {"outbound": outbound, "rules_mode": "custom", "rules": rules if rules is not None else [{"lists": [T.ldom], "outbound": T.up2, "enabled": True}], **kw})


GD = W_("D", h=["E2"])
MEDS = lambda: [int(p) for p in sh("pgrep", "-f", "sniproxy.py", check=False).stdout.split() if "python" in open(f"/proc/{p}/comm").read()]  # noqa: E731


def yview():
    s = api("GET", "state", quiet=True, tries=5) or {}
    v = next((s[k] for k in ("sni", "domains", "sniproxy") if isinstance(s.get(k), dict)), None) or (s.get("engine") or {}).get("sni") or {}
    return {k: v.get(k) for k in ("state", "error", "quic", "strict") if v.get(k) is not None}


def ytab(chain="c_quic"):
    a = ("nft", "list", "chain", "ip", "awgr", chain)
    return (inns(RT, *a) if CONT else sh(*a, check=False)).returncode == 0


def yready():
    ysite()
    ok = settle(T.gl, GD, 60)
    res(ok is not None, "own rules «site by name — E2, the rest Direct» from every device", f"{ok}s; {yview()}")
    kicks(fast=True) if False else None


def yhole(t0, t1=None, what=""):
    """Сайт правила: сколько раз пришёл не через E2 и когда."""
    v = [e for e in seen.of({d.tag for d in T.gl}, t0, t1) if e[2] == "h" and e[3] != "E2"]
    return v


def medkill():
    """Посредник убит, завис, убит дважды подряд — с галочкой «строго» и без: куда идёт сайт из правила."""
    yglob()
    yready()
    n = int(os.environ.get("N", "8"))
    for strict in (False, True):
        api("PUT", "routing", {"default": "direct", "rules": [], "strict": strict})
        settle(T.gl, GD, 60)
        time.sleep(12)
        for what, sig, gap_ in (("killed", signal.SIGKILL, 13), ("frozen", signal.SIGSTOP, 40), ("killed again within 10 s", signal.SIGKILL, 3)):
            t0, holes, down = time.time(), [], []
            for _ in range(n if gap_ < 20 else 2):
                t = time.time()
                for p in MEDS():
                    os.kill(p, sig)
                t9 = t + (75 if gap_ == 3 else gap_)
                if gap_ == 3:
                    for _ in range(40):                 # поднялся — убить сразу
                        time.sleep(0.25)
                        if MEDS() and time.time() - t > 0.6:
                            break
                    time.sleep(1.5)
                    for p in MEDS():
                        os.kill(p, sig)
                    t = time.time()
                    seen_v = yview()
                    time.sleep(6)
                    note(f"strict={strict}: the panel says right after the second death {seen_v}, 6 s later {yview()}; clients meanwhile {tally(seen.of({d.tag for d in T.gl}, t + 3))[:260]}")
                time.sleep(max(0, t9 - time.time()))
                hs = [e for e in seen.of({d.tag for d in T.gl}, t) if e[2] == "h" and e[3] == "E2"]
                down.append(round(min([e[0] for e in hs if e[0] > t + .3] or [t + 99]) - t, 1))
                holes += yhole(t)
                if gap_ == 3:
                    break
            res(not holes, f"strict={strict}: the handler {what}: the rule's site never goes another way",
                f"{len(holes)} past" + (f" from {min(e[0] for e in holes) - t0:.1f} to {max(e[0] for e in holes) - t0:.1f}s after the blow" if holes else "") + f"; back in {down} s; events {evc(t0)}")
    api("PUT", "routing", {"default": "direct", "rules": [], "strict": False})


def medquic():
    """Г10: посредник поднялся — через сколько секунд HTTP/3 снова идёт (очередь в наборе)."""
    yglob()
    yready()
    time.sleep(12)
    rows = []
    for _ in range(4):
        for p in MEDS():
            os.kill(p, signal.SIGKILL)
        t = time.time()
        gone = back = None
        while time.time() - t < 40:
            on = ytab()
            if not on and gone is None:
                gone = round(time.time() - t, 1)
            if on and gone is not None:
                back = round(time.time() - t, 1)
                break
            time.sleep(0.1)
        rows.append((gone, back))
        time.sleep(14)
    note(f"the queue is out of the ruleset / back, seconds after the death: {rows}")


def medport():
    """Порт 10443 занят чужой программой, когда посредник поднимается; потом освободился."""
    yglob(rules=[])
    settle(T.gl, W_("D"), 60)
    cmd = [sys.executable, "-I", "-c", "import socket,time; s=socket.create_server(('0.0.0.0',10443)); time.sleep(600)"]
    p = subprocess.Popen(["nsenter", "-t", str(pid_of(RT)), "-n", "--", *cmd] if CONT else cmd)
    time.sleep(1)
    t0 = time.time()
    yglob()
    time.sleep(20)
    v = yhole(t0 + 3)
    res(not v, "port 10443 taken: the rule's site is blocked, not let past", f"{len(v)} past; {tally(seen.of({d.tag for d in T.gl}, time.time() - 5))[:300]}; the panel: {yview()}; events {evc(t0)}")
    p.kill()
    p.wait()
    t = time.time()
    ok = settle(T.gl, GD, 100)
    res(ok is not None, "the port is free again: the rules work by themselves", f"{ok}s; {yview()}")


def medswitch():
    """Выключатель одного протокола: длинное соединение клиента другого протокола через посредника живо."""
    yglob()
    yready()
    ph, ro = T.gl[0], T.gl[1]
    for a, b, off in ((ph, ro, "wg"), (ro, ph, "awg")):
        t0 = time.time()
        ps = [ylong(a, RNAME, "rule.t.test", 55), ylong(a, SITE, "other.t.test", 55)]
        time.sleep(6)
        setp(off, False)
        time.sleep(18)
        setp(off, True)
        out_ = [yout(p, t0) for p in ps]
        res(all(x.endswith("alive") for x in out_), f"{off} off and on: open connections of the other protocol go on", str(out_))
        settle(T.gl, GD, 60)


def medblink():
    """Выход с резервом «Напрямую» лёг и вернулся: соединения с сайтом из правила «Напрямую» (Я2а.01)."""
    ysite()
    yglob(T.up1, [{"lists": [T.ldom], "outbound": "direct", "enabled": True}])
    settle(T.gl, W_("E1", h=["D"]), 60)
    t0 = time.time()
    p = ylong(T.gl[0], RNAME, "rule.t.test", 330)
    time.sleep(5)
    T.e1.link(False)
    t1 = time.time()
    ok = settle(T.gl, W_("D"), 300)
    time.sleep(5)
    T.e1.link(True)
    note(f"the exit fell at +{t1 - t0:.0f}s, everything went Direct after {ok}s; the open connection with the site of the rule «Direct»: {yout(p, t0)}; handlers {len(MEDS())}")
    settle(T.gl, W_("E1", h=["D"]), 120)
    # последнее правило по сайтам убрали: у чужого сайта путь прежний
    t0 = time.time()
    p = ylong(T.gl[0], SITE, "other.t.test", 25)
    time.sleep(5)
    yglob(T.up1, [])
    note(f"the last rule by site taken off at +5s: the open connection with another site (same exit before and after): {yout(p, t0)}")


def medacct():
    """Учёт: 50 МБ через сайт из правила и мимо — у выхода, клиента и правила."""
    yglob()
    yready()
    pick = lambda: (lambda s: ({u["name"]: sum((u.get("traffic") or {}).get(k) or 0 for k in ("month_rx", "month_tx")) for u in s["upstreams"]}, sum((s["groups"][T.gleb]["traffic"] or {}).get(k) or 0 for k in ("month_rx", "month_tx"))))(state())  # noqa: E731
    time.sleep(20)
    a, t = pick(), time.time()
    note(f"traffic before {a}")
    get = r"""
import socket, sys
s = socket.create_connection((sys.argv[1], 80), timeout=20); s.sendall(b"GET /down HTTP/1.1\r\nHost: " + sys.argv[2].encode() + b"\r\n\r\n"); n = 0
while n < 50_000_000: n += len(s.recv(262144))
print(n)
"""
    for ip, host in ((RNAME, "rule.t.test"), (SITE, "other.t.test")):
        r = nx(T.gl[0].ns, sys.executable, "-I", "-c", get, ip, host, check=False, timeout=120)
        note(f"{host}: {r.stdout.strip()} bytes {mask(r.stderr[-100:])}")
    time.sleep(25)
    b = pick()
    note(f"after 50 MB of the rule's site (E2) and 50 MB of another (Direct): exits {({k: round((b[0][k] - a[0].get(k, 0)) / 1e6, 1) for k in b[0]})} MB, client +{(b[1] - a[1]) / 1e6:.1f} MB")


def medpanel():
    """Перезапуск панели и ещё раз через 45 с: сайт из правила — только через выход."""
    yglob()
    yready()
    t0 = time.time()
    p = ylong(T.gl[0], RNAME, "rule.t.test", 40)
    time.sleep(3)
    sh("docker", "restart", "awg-router", timeout=120)
    time.sleep(45)
    sh("docker", "restart", "awg-router", timeout=120)
    settle(T.gl, GD, 90)
    time.sleep(5)
    v = yhole(t0) + bad(T.bo, NONE, t0)
    res(not v, "the panel restarted twice 45 s apart: the rule's site only by its exit", f"{len(v)} past {tally(v)[:200]}; the open one: {yout(p, t0)}; events {evc(t0)}")


def medswap():
    """Правило меняют туда и обратно под нагрузкой: сайт из правила — только прежним или новым выходом."""
    yglob()
    yready()
    t0, sets = time.time(), [(T.up1, "E1"), ("block", None), (T.up2, "E2")]
    prev, v, times = "E2", [], []
    for k in range(int(os.environ.get("N", "8")) * 3):
        to, lab = sets[k % 3]
        t = time.time()
        yglob(rules=[{"lists": [T.ldom], "outbound": to, "enabled": True}])
        times.append(round(time.time() - t, 2))
        time.sleep(random.choice((0.2, 1, 3, 5)))
        v += [e for e in seen.of({d.tag for d in T.gl}, t) if e[2] == "h" and e[3] not in ("E1", "E2")]
    ok = settle(T.gl, GD, 60)
    res(not v and ok is not None, "the rule swapped under load: the site never goes Direct", f"{len(v)} past: {tally(v)[:200]}; answers {max(times)}s at worst; settled {ok}s; events {evc(t0)}")

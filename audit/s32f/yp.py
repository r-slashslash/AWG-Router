# ВРЕМЕННЫЙ стенд проверки Я, часть 6а: серверы AmneziaWG и WireGuard на настоящей панели. Подключается в конце dv.py (exec). Удалить с веткой audit-tmp-ya-6a.
HOST = MODE == "host"
IFN = {"awg": "awg0", "wg": "awgw0"}
UNIT = {"awg": "awg-quick@awg0", "wg": "awg-router-wg"}
BOX = {"awg": "amnezia-awg2", "wg": "awg-router-wg"}


def srv():
    return api("GET", "server", tries=8)


def sview(p, s=None):
    s = s or srv()
    return s if p == "awg" else s[p]


def cfile(p):
    if p == "wg":
        return f"{DIR}/awg-server/wg/awgw0.conf"
    if HOST:
        return "/etc/amnezia/amneziawg/awg0.conf"
    return next(x for x in sh("find", f"{DIR}/awg-server", "-name", "awg0.conf").stdout.split())


def put(body):
    """→ (ok | текст ошибки, секунд, ответ)"""
    t = time.time()
    try:
        r = api("PUT", "server", {"confirm": True, **body})
        return "ok", round(time.time() - t, 1), r
    except RuntimeError as e:
        return mask(str(e))[12:260], round(time.time() - t, 1), {}


def pbody(p, f):
    return f if p == "awg" else {p: f}


def iup(p):
    c = ["ip", "link", "show", IFN[p]]
    return (sh(*c, check=False) if HOST else inns(BOX[p], *c) if pid_of(BOX[p]) else types.SimpleNamespace(returncode=1)).returncode == 0


def bounce(p, wait=True):
    if HOST:
        sh("systemctl", "restart", UNIT[p], check=False, timeout=120)
    else:
        sh("docker", "restart", "-t", "1", BOX[p], check=False, timeout=120)


def wup(p, want=True, secs=60):
    t = time.time()
    while time.time() - t < secs:
        if iup(p) == want:
            return round(time.time() - t, 1)
        time.sleep(0.3)
    return None


def fresh_conf(ds):
    """Новые конфиги тем же устройствам (порт, маскировка сменились)."""
    for d in ds:
        d.configure(api("GET", f"users/{q(d.key)}/config", tries=5)["conf"])


def renew(ds):
    """Конфиг другой версии маскировки: прежние значения интерфейс помнит (setconf их не убирает) — туннель устройства с нуля."""
    for d in ds:
        d.halt()
        if d.go:
            d.go.kill()
            d.go.wait()
        nx(d.ns, "ip", "link", "del", d.dev, check=False)
        d.link()
        d.start()


def of_p(p, ds=None):
    return [d for d in (ds or T.iv + T.bo + T.ve + T.gl + T.pe) if d.proto == p]


def want(d):
    return allowed_of(d)


def listens(port):
    return bool(re.search(rf"[:.]{port}\s", sh("ss", "-Hlun").stdout))


def wrote(p, text):
    path = cfile(p)
    st = os.stat(path)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, st.st_mode & 0o777)


# ---------------------------------------------------------------- Ф6.4: значения маскировки на живом сервере (Г1, Г2)
def gjmax():
    base = {k: v for k, v in srv()["params"].items() if v}
    path, old = cfile("awg"), open(cfile("awg")).read()
    pe = T.pe
    note(f"masking {sorted(base)}; engine {(state().get('awg_engine') or {}).get('server')}")
    try:
        t0 = time.time()
        r = put({"params": {"Jmax": ""}})
        time.sleep(8)
        note(f"Jmax emptied: the answer {r[0]} in {r[1]}s; the control phone's hole {ehole(pe, t0)}")
        t0 = time.time()
        bounce("awg")
        up = wup("awg", secs=25)
        time.sleep(3)
        res(iup("awg"), "Г1: Jmax emptied, saved; the server restarts as after a reboot — it comes up", f"up {up}, {iup('awg')}; head {head()}")
        if not iup("awg"):
            time.sleep(100)
            note(f"after {round(time.time() - t0)}s: interface {iup('awg')}, holes {ehole(pe + T.iv, t0)}; head {head()}; events {evs_of(t0)}")
            t1 = time.time()
            r = put({"params": {"Jmax": base["Jmax"]}})
            time.sleep(10)
            res(iup("awg"), "Г1: the person puts Jmax back on the tab — the server is alive again", f"{r[0]} in {r[1]}s; up {iup('awg')}; the file has {re.findall(r'Jm.. = [0-9]+', open(path).read())}")
            if not iup("awg"):
                r = put({"params": {"Jmax": base["Jmax"], "H1": "11", "H2": "12", "H3": "13", "H4": "14"}})
                note(f"…together with a server-side value: {r[0]} in {r[1]}s; up {iup('awg')}; events {evc(t1)}")
    finally:
        wrote("awg", old)
        bounce("awg")
        note(f"the old file by hand: {wup('awg')}s, control {settle(pe, D, 90)}s")
    # Г2 и прочие значения, которых сервер не берёт
    for what, p in (("S1 = 5 with the header key", {"S1": "5"}), ("S4 empty with the header key", {"S4": ""}), ("H2 = 1 and H1 empty", {"H1": "", "H2": "1"}),
                    ("S4 = 65000", {"S4": "65000"}), ("Jc = 126, Jmin = Jmax = 1280", {"Jc": "126", "Jmin": "1280", "Jmax": "1280"})):
        if settle(pe, D, 90) is None:
            note("the control phone is not there")
        t0 = time.time()
        r = put({"params": p})
        ok = settle(pe, D, 60)
        s = srv()["params"]
        same = all(s.get(k, "") == base.get(k, "") for k in p)
        note(f"{what}: {r[0]} in {r[1]}s; the control phone's hole {ehole(pe, t0)}, back {ok}; the other server's {ehole(of_p('wg', T.iv), t0)}; the values are the previous ones: {same}; events {evc(t0)}")
        if not same:
            r = put({"params": {k: base.get(k, "") for k in p}})
            note(f"   put back: {r[0]} in {r[1]}s, {settle(pe, D, 90)}s")


def gkeep():
    """Г17: сервер не взял маскировку — «панель вернула прежние»: вернула ли; что дальше само и как выбраться со вкладки."""
    pe, old = of_p("awg"), srv()["params"]
    t0 = time.time()
    r = put({"params": {"S1": "5"}})
    time.sleep(5)
    s1 = re.findall(r"^S1 = \S+", open(cfile("awg")).read(), re.M)
    lines = [x[-160:] for x in sh("sh", "-c", f"docker logs --since {int(time.time() - t0) + 1}s awg-router 2>&1", check=False).stdout.split("\n") if "config" in x and ("put" in x or "back" in x)]
    res(r[0] != "ok" and s1 == [f"S1 = {old['S1']}"], "Г17: the server did not take S1 = 5 — the previous config is back", f"{r[0]} in {r[1]}s; the file {s1}, was {old['S1']}; the tab {srv()['params'].get('S1')}; the panel's log {[mask(x) for x in lines]}")
    time.sleep(200)
    note(f"200 s later by itself: up {iup('awg')}, holes {ehole(pe, t0)}, head {head()}; events {evc(t0)}")
    if not iup("awg"):
        r = put({"params": {"Jc": "6"}})
        note(f"the person changes a client-side value: {r[0]} in {r[1]}s; up {iup('awg')}")
        t1 = time.time()
        u = None
        try:
            u = api("POST", "users", {"name": "While down", "proto": "awg"})
        except RuntimeError as e:
            note(f"add a client while the server is down: {mask(str(e))[:200]}")
        r = put({"params": {"S1": old["S1"]}})
        note(f"the person puts S1 back: {r[0]} in {r[1]}s; the clients are back in {settle(pe, D, 90)}s")
        if u:
            api("DELETE", f"users/{q(u['public_key'])}", quiet=True)


def ggen():
    """«Сгенерировать новые»: прежние конфиги — нет, новые — да, другой протокол не замечает."""
    ph, wg = of_p("awg"), of_p("wg", T.iv)
    new = api("POST", "server/generate", {})["params"]
    t0 = time.time()
    r = put({"params": new})
    time.sleep(12)
    t1 = time.time()
    time.sleep(6)
    late = [e for e in seen.of({d.tag for d in ph}, t1)]
    res(r[0] == "ok" and not late, "new masking: saved, configs handed out before do not work any more", f"{r[0]} in {r[1]}s; arrivals {tally(late)[:200]}; WireGuard's holes {ehole(wg, t0)}")
    fresh_conf(ph)
    ok = settle(T.pe, D, 60), settle(of_p("awg", T.iv), E1, 60)
    res(None not in ok, "new masking: the new configs connect", f"{ok}; {span(bad(of_p('awg', T.iv), E1, t0) + bad(of_p('awg', T.bo), NONE, t0))}")
    # только клиентские: без перезапуска, прежние конфиги работают
    t0 = time.time()
    r = put({"params": {"Jc": "7", "Jmin": "20", "Jmax": "90", "I1": "<b 0x0102><r 20>", "I2": "<r 1400>"}})
    time.sleep(8)
    h = ehole(T.pe, t0)
    res(r[0] == "ok" and not r[2].get("restarted") and h["petya"] < 3, "client-side masking: no restart, old configs go on", f"{r[0]} in {r[1]}s, holes {h}")
    fresh_conf(T.pe)
    res(settle(T.pe, D, 60) is not None, "…and a new config with them connects", f"{[x for x in T.pe[0].conf.splitlines() if x[:2] in ('Jc', 'Jm', 'I1', 'I2')]}"[:200])


# ---------------------------------------------------------------- Ф6.3: порт
def free_port():
    while True:
        n = random.randint(2000, 9000)
        if not listens(n):
            return n


def gport():
    for p in ("awg", "wg"):
        mine, other = of_p(p), of_p("wg" if p == "awg" else "awg", T.iv)
        was, new = sview(p)["port"], free_port()
        t0 = time.time()
        r = put(pbody(p, {"port": new}))
        time.sleep(3)
        note(f"{p}: port {was} → {new}: {r[0]} in {r[1]}s")
        fresh_conf(mine)
        ok = settle([d for d in mine if d in T.iv], E1, 60), settle(T.pe, D, 60)
        res(r[0] == "ok" and None not in ok, f"{p}: a new port — new configs connect", f"{ok}")
        res(not listens(was) and listens(new), f"{p}: the old port is not listened to any more, the new one is", f"{listens(was)} {listens(new)}")
        h = ehole(other, t0)
        res(max(h.values()) < 3, f"{p}: the other server's clients notice nothing", h)
        res(not past_all(t0), f"{p}: a new port — nothing past", span(past_all(t0)))
        r = put(pbody(p, {"port": was}))
        fresh_conf(mine)
        note(f"{p}: the port back: {r[0]} in {r[1]}s, {settle(T.iv, E1, 60)}s")


def gportx():
    """Порт заняли между проверкой и запуском; в том же сохранении — MTU и keepalive (Г7)."""
    for p in ("awg", "wg"):
        s0 = sview(p)
        done = False
        for delay in (0.05, 0.12, 0.25, 0.5, 0.9, 1.5, 2.2):
            new = free_port()
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

            def grab():
                time.sleep(delay)
                end = time.time() + 8
                while time.time() < end:
                    try:
                        return s.bind(("0.0.0.0", new))
                    except OSError:
                        time.sleep(0.01)
            th = threading.Thread(target=grab)
            th.start()
            t0 = time.time()
            mtu, ka = (1333, "17") if s0["client_mtu"] != 1333 else (1334, "18")
            r = put(pbody(p, {"port": new, "client_mtu": mtu, "client_keepalive": ka}))
            th.join()
            s.close()
            s1 = sview(p)
            if "port_failed" in r[0]:
                done = True
                ok = settle([d for d in of_p(p, T.iv)], E1, 90)
                res(s1["port"] == s0["port"] and ok is not None, f"{p}: the port taken in the last moment — the previous one works", f"after {delay}s taken; {r[0][:120]} in {r[1]}s; back in {ok}s; hole {ehole(of_p(p, T.iv), t0)}; {span(past_all(t0))}; events {evc(t0)}")
                res((s1["client_mtu"], s1["client_keepalive"]) == (s0["client_mtu"], s0["client_keepalive"]), f"Г7: {p}: the answer is an error — the other fields of the same Save are not changed",
                    f"MTU {s0['client_mtu']} → {s1['client_mtu']}, keepalive {s0['client_keepalive']!r} → {s1['client_keepalive']!r}")
                break
            note(f"{p}: taken after {delay}s: {r[0][:90]}, port {s1['port']}")
            put(pbody(p, {"port": s0["port"]}))
        if not done:
            note(f"{p}: could not take the port between the check and the start")
        put(pbody(p, {"client_mtu": s0["client_mtu"], "client_keepalive": s0["client_keepalive"], "port": s0["port"]}))
        fresh_conf(of_p(p))
        settle(T.iv, E1, 90)


BAD = [("port", v) for v in (0, "", None, 53, 70000, -1, "1e3", 1.5, True, "²", "80 80", [], {})] + \
      [("address", v) for v in ("", None, "10.8.9.0/30", "10.0.0.0/7", "127.0.0.0/24", "169.254.1.0/24", "224.0.0.0/24", "fd00::/64", "10.8.9.0", "10.8.9.0/33", "x", 5, "172.17.0.0/24", [])] + \
      [("client_mtu", v) for v in (1099, 1501, "1400.5", "", None, "x", 1e9)] + [("client_keepalive", v) for v in ("35-25", "70000", "-1", "x", "1-2-3", "25 - 35", 5.5)] + \
      [("docker_visible", v) for v in ("no", 1, None)] + [("client_to_client", "true")] + [("on", v) for v in ("false", 0, None)] + [("nonsense", 1)]


def gbad():
    """Странный ввод каждого поля у каждого протокола: 400 с полем, ничего не поменялось, не 500."""
    for p in ("awg", "wg"):
        keep = ("port", "address", "client_mtu", "client_keepalive", "docker_visible", "client_to_client")
        was = {k: sview(p).get(k) for k in keep}
        odd, n = [], 0
        for k, v in [*BAD, ("port", sview("wg" if p == "awg" else "awg")["port"]), ("address", sview("wg" if p == "awg" else "awg")["address"])]:
            f = "awg_on" if k == "on" and p == "awg" else k
            r = put(pbody(p, {f: v}))
            n += 1
            now = {x: sview(p).get(x) for x in keep}
            good = r[0].startswith("400") and '"field"' in r[0]
            if not good or now != was:
                odd.append((f, v, r[0][:110], {x: now[x] for x in keep if now[x] != was[x]}))
                if now != was:
                    put(pbody(p, {x: was[x] for x in keep if now[x] != was[x]}))
        res(not [x for x in odd if x[2][:1] == "5"], f"{p}: {n} strange values — never an internal error", "")
        note(f"{p}: not «400 with a field»: {odd}")
    both = put({"awg_on": "x", "wg": {"client_mtu": 1300}})
    note(f"one Save, WireGuard right and AmneziaWG wrong: {both[0][:120]}; WireGuard's MTU now {sview('wg')['client_mtu']}")
    put({"wg": {"client_mtu": 1420}})


# ---------------------------------------------------------------- Ф6.2: выключатели
def gonoff():
    if os.environ.get("KERN") == "1":
        onmod()
        settle(T.iv, E1, 90)
    kicks(True)
    for p in ("awg", "wg"):
        o = "wg" if p == "awg" else "awg"
        rows = []
        for i in range(4):
            t0 = time.time()
            r = put(pbody(p, {"awg_on" if p == "awg" else "on": False}))
            t1 = time.time()
            time.sleep(12)
            on = [e for e in seen.of({d.tag for d in of_p(p)}, t1 + 0.5)]
            port = listens(sview(p)["port"])
            t2 = time.time()
            r2 = put(pbody(p, {"awg_on" if p == "awg" else "on": True}))
            ok = settle(of_p(p, T.iv), E1, 90)
            rows.append((r[1], r2[1], ok, max(ehole(of_p(o, T.iv), t0).values()), len(on), port, len(past_all(t0))))
        res(all(x[2] is not None and x[4] == 0 and not x[5] and x[6] == 0 for x in rows) and max(x[3] for x in rows) < 3, f"{p}: off and on ×4 — nobody gets in while it is off, the others notice nothing, nothing past",
            f"[off s, on s, clients back s, the other server's longest hole, arrivals while off, port listened, past] {rows}")
    # выключить и сразу включить; с двух устройств; оба одним запросом
    for what, act in (("off and on at once", lambda p, k: (put(pbody(p, {k: False})), put(pbody(p, {k: True})))),
                      ("off from one device, on from the other, together", lambda p, k: par(lambda: put(pbody(p, {k: False})), lambda: put(pbody(p, {k: True})))),
                      ("off during the switch-on", lambda p, k: (put(pbody(p, {k: False})), time.sleep(12), put(pbody(p, {k: True})), time.sleep(0.6), put(pbody(p, {k: False}))))):
        for p in ("awg", "wg"):
            t0 = time.time()
            r = act(p, "awg_on" if p == "awg" else "on")
            time.sleep(25)
            s = sview(p)
            on = s["awg_on"] if p == "awg" else s["on"]
            res(iup(p) == bool(on) and not past_all(t0), f"{p}: {what} — the server is what the switch says", f"switch {on}, interface {iup(p)}, head {head()}; {[x[0] for x in r if isinstance(x, tuple)]}; {span(past_all(t0))}")
            put(pbody(p, {"awg_on" if p == "awg" else "on": True}))
            settle(of_p(p, T.iv), E1, 90)
    t0 = time.time()
    r = put({"awg_on": False, "wg": {"on": False}})
    time.sleep(6)
    note(f"both off in one request: {r[0]} in {r[1]}s; up {iup('awg')}, {iup('wg')}; {head()}")
    r = put({"awg_on": True, "wg": {"on": True}})
    ok = settle(T.iv, E1, 90)
    res(ok is not None and not past_all(t0), "both on in one request — everybody is back, nothing past", f"{r[0]} in {r[1]}s, {ok}s; {span(past_all(t0))}")
    kicks(False)


def par(*fns):
    out = [None] * len(fns)

    def run(i, f):
        out[i] = f()
    th = [threading.Thread(target=run, args=(i, f)) for i, f in enumerate(fns)]
    [x.start() for x in th]
    [x.join() for x in th]
    return out


def gkill():
    """Панель убита в случайный миг выключения, включения, смены порта и маскировки: потом всё сходится само."""
    kicks(True)
    n = int(os.environ.get("N", "8"))
    for what, mk in (("off", lambda p: {"awg_on" if p == "awg" else "on": False}), ("on", lambda p: {"awg_on" if p == "awg" else "on": True}), ("port", lambda p: {"port": free_port()}),
                     ("masking", lambda p: {"params": {"S1": str(random.randint(12, 90)), "Jc": str(random.randint(3, 9))}})):
        for p in ("awg", "wg"):
            if what == "masking" and p == "wg":
                continue
            rows, bad_ = [], []
            for i in range(n):
                if what == "on":
                    put(pbody(p, {"awg_on" if p == "awg" else "on": False}))
                    time.sleep(3)
                t0 = time.time()
                th = threading.Thread(target=lambda: api("PUT", "server", {"confirm": True, **pbody(p, mk(p))}, quiet=True), daemon=True)
                th.start()
                w = random.random() * (4 if what in ("port", "masking", "on") else 2)
                time.sleep(w)
                sh("docker", "kill", "awg-router", check=False)
                time.sleep(1)
                sh("docker", "start", "awg-router")
                api.op = None
                time.sleep(12)
                s = sview(p)
                on = bool(s["awg_on"] if p == "awg" else s["on"])
                end = time.time() + 100
                while time.time() < end and (iup(p) != on or on and not listens(sview(p)["port"])):
                    time.sleep(2)
                got = iup(p)
                ok = True
                if on:
                    fresh_conf(of_p(p))
                    ok = settle(of_p(p, T.iv), E1, 60) is not None
                v = past_all(t0)
                port_ok = listens(sview(p)["port"]) == on
                rows.append((round(w, 2), on, round(time.time() - t0)))
                if got != on or not ok or v or not port_ok:
                    bad_.append((round(w, 2), f"switch {on} interface {got} clients {ok} port {port_ok} {span(v)} head {head()} {evc(t0)}"))
                put(pbody(p, {"awg_on" if p == "awg" else "on": True}))
                if not on:
                    settle(of_p(p, T.iv), E1, 90)
            res(not bad_, f"{p}: the panel killed in the middle of «{what}» ×{n} — it settles by itself, nothing past", f"{rows}" + (f"; wrong: {bad_}" if bad_ else ""))
    left = sh("sh", "-c", "docker ps -a --format '{{.Names}} {{.Status}}'; docker images --format '{{.Repository}}:{{.Tag}}' | grep -c router-port; ls -A " + f"{DIR}/data | grep -E 'port-change|awg-off'", check=False).stdout
    note(f"left behind: {left.split(chr(10))}")
    kicks(False)


# ---------------------------------------------------------------- Ф6.5: руками и сбоями
def ghand():
    kicks(True)
    acts = []
    if HOST:
        acts = [(p, w, c, on) for p in ("awg", "wg") for w, c, on in (
            ("systemctl stop", ["systemctl", "stop", UNIT[p]], True), ("the interface deleted", ["ip", "link", "del", IFN[p]], True), ("systemctl disable --now", ["systemctl", "disable", "--now", UNIT[p]], True),
            ("off, then systemctl start by hand", ["systemctl", "start", UNIT[p]], False))]
    else:
        acts = [(p, w, c, on) for p in ("awg", "wg") for w, c, on in (
            ("docker restart", ["docker", "restart", BOX[p]], True), ("the interface deleted", ["nsenter", "-t", "PID", "-n", "ip", "link", "del", IFN[p]], True),
            ("off, then docker start by hand", ["docker", "start", BOX[p]], False), ("docker kill", ["docker", "kill", BOX[p]], True), ("docker rm -f", ["docker", "rm", "-f", BOX["wg"]], True)) if not (p == "awg" and w in ("docker rm -f",))]
    for p, what, cmd, on in acts:
        if not on:
            put(pbody(p, {"awg_on" if p == "awg" else "on": False}))
            time.sleep(5)
        t0 = time.time()
        sh(*[str(pid_of(BOX[p])) if x == "PID" else x for x in cmd], check=False, timeout=90)
        if on:
            ok = settle(of_p(p, T.iv), E1, 150)
            hand = p == "awg" and not HOST and what == "docker kill"
            v = past_all(t0)
            res((ok is not None or hand) and not v, f"{p}: {what} — comes back by itself, nothing past", f"{ok}s, hole {ehole(of_p(p, T.iv), t0)}, the other {max(ehole(of_p('wg' if p == 'awg' else 'awg', T.iv), t0).values())}s; {span(v)}; head {head()}; events {evc(t0)}")
            if ok is None:
                sh("docker", "start", BOX[p], check=False) if not HOST else sh("systemctl", "start", UNIT[p], check=False)
                note(f"started by hand: {settle(of_p(p, T.iv), E1, 90)}s; {evc(t0)}")
        else:
            time.sleep(15)
            arr = seen.of({d.tag for d in of_p(p)}, t0)
            res(not arr and not iup(p), f"{p}: {what} — nobody gets anywhere, the panel stops it again", f"arrivals {tally(arr)[:200]}; interface {iup(p)}; events {evc(t0)}")
            put(pbody(p, {"awg_on" if p == "awg" else "on": True}))
            settle(of_p(p, T.iv), E1, 90)
    # программа сервера убита — раз и ещё раз через 45 с
    for p in ("awg", "wg"):
        pids = [x for x in sh("pgrep", "-f", f"amneziawg-go {IFN[p]}", check=False).stdout.split()]
        if not pids:
            note(f"{p}: no amneziawg-go (the kernel does it)")
            continue
        t0 = time.time()
        for _ in range(2):
            for x in sh("pgrep", "-f", f"amneziawg-go {IFN[p]}", check=False).stdout.split():
                sh("kill", "-9", x, check=False)
            time.sleep(45)
        ok = settle(of_p(p, T.iv), E1, 150)
        res(ok is not None and not past_all(t0), f"{p}: amneziawg-go killed twice, 45 s apart — back, nothing past", f"{ok}s after the second wait, hole {ehole(of_p(p, T.iv), t0)}; {span(past_all(t0))}; events {evs_of(t0)}")
    if HOST:
        note(f"rules of the servers left: {collections.Counter(x for x in sh('iptables', '-S', 'FORWARD').stdout.split(chr(10)) if 'awg0' in x or 'awgw0' in x)}; {collections.Counter(x for x in sh('iptables', '-t', 'nat', '-S', 'POSTROUTING').stdout.split(chr(10)) if '10.8.' in x)}"[:900])
    kicks(False)
    # кнопка дважды, вместе с сохранением
    t0 = time.time()
    r = par(lambda: api("POST", "server/restart", {}, quiet=True), lambda: api("POST", "server/restart", {}, quiet=True), lambda: put({"client_mtu": 1350}))
    ok = settle(of_p("awg", T.iv), E1, 90)
    res(ok is not None and max(ehole(of_p("wg", T.iv), t0).values()) < 3, "the button twice and Save together", f"{r[0]}, {r[1]}, {r[2][0]}; {ok}s; WireGuard's hole {ehole(of_p('wg', T.iv), t0)}")
    put({"client_mtu": 1376})


def onmod():
    """Сервер — на модуле ядра: выбрать его в панели и дождаться."""
    r = api("POST", "engine/choose", {"engine": "kernel"}, quiet=True)
    for _ in range(100):
        time.sleep(3)
        e = state().get("awg_engine") or {}
        if (e.get("install") or {}).get("state") != "running":
            if e.get("server") == "kernel":
                break
            if (e.get("module") or {}).get("loaded"):
                api("POST", "server/restart", {}, quiet=True)
                time.sleep(12)
    note(f"the kernel module chosen: {r}; server on {e.get('server')}, module {e.get('module')}")


def gmod():
    """Г9, Г11: сервер не встаёт не из-за модуля — порт занят или опечатка: что делает панель с модулем ядра и что говорит."""
    onmod()
    eng = lambda: (lambda e: (e.get("server"), e.get("module"), bool(e.get("disabled")), e.get("notice")))(state().get("awg_engine") or {})  # noqa: E731
    settle(T.iv, E1, 90)
    note(f"engine {eng()}")
    cases = [("a typo in the file (Jc = abc)", "typo")] + ([("its port taken by another program", "port")] if HOST else [])
    for what, k in cases:
        old = open(cfile("awg")).read()
        port = sview("awg")["port"]
        t0 = time.time()
        s = None
        if k == "typo":
            wrote("awg", old.replace("[Interface]\n", "[Interface]\nJc = abc\n", 1))
            bounce("awg")
        else:
            sh("systemctl", "stop", UNIT["awg"], check=False)
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            for _ in range(100):
                try:
                    s.bind(("0.0.0.0", port))
                    break
                except OSError:
                    time.sleep(0.05)
        rows = []
        while time.time() - t0 < 330:
            time.sleep(5)
            e = eng()
            if not rows or rows[-1][1:] != (e, iup("awg")):
                rows.append((round(time.time() - t0), e, iup("awg")))
        mod = os.path.isdir("/sys/module/amneziawg")
        res(mod, f"Г9: {what} — the kernel module is left alone", f"loaded {mod}; {rows}; head {head()}; events {evs_of(t0)}")
        ban = sh("sh", "-c", "grep -rl amneziawg /etc/modprobe.d /etc/modules-load.d 2>/dev/null", check=False).stdout.split()
        t1 = time.time()
        if s:
            s.close()
        else:
            wrote("awg", old)
        ok = settle(of_p("awg", T.iv), E1, 400)
        note(f"{what}: the cause is gone — back by itself in {ok}s; engine {eng()}; files {ban}; events {evc(t1)}")
        if ok is None:
            bounce("awg")
        if not os.path.isdir("/sys/module/amneziawg"):
            api("POST", "engine/choose", {"engine": "kernel"}, quiet=True)
            for _ in range(80):
                time.sleep(3)
                if (state().get("awg_engine") or {}).get("install", {}).get("state") != "running":
                    break
            api("POST", "server/restart", {}, quiet=True)
            time.sleep(15)
            note(f"the module again by the button: {eng()}")
        settle(T.iv, E1, 120)


def gbusy():
    """Г11: порт сервера занят к загрузке (служба остановлена, порт взяла чужая программа): что говорит панель; освободился — через сколько."""
    for p in ("awg", "wg"):
        port = sview(p)["port"]
        sh("systemctl", "stop", UNIT[p], check=False) if HOST else sh("docker", "stop", "-t", "1", BOX[p])
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        t0 = time.time()
        for _ in range(200):
            try:
                s.bind(("0.0.0.0", port))
                break
            except OSError:
                if not HOST and p == "wg":          # панель тут же запускает вход снова — отнять порт
                    sh("docker", "stop", "-t", "0", BOX[p], check=False)
                time.sleep(0.05)
        t0 = time.time()
        time.sleep(100)
        lp = lambda: sh(*(["nsenter", "-t", str(pid_of(BOX[p])), "-n"] if not HOST else []), "awg" if p == "awg" else "wg", "show", IFN[p], "listen-port", check=False).stdout.strip() if iup(p) else None
        note(f"{p}: the config's port {port}, the interface is up {iup(p)} and listens on {lp()}; systemd {sh('systemctl', 'is-active', UNIT[p], check=False).stdout.strip() if HOST else ''}; the clients' hole so far {ehole(of_p(p, T.iv), t0)}")
        said = json.dumps(evs_of(t0), ensure_ascii=False) + json.dumps(head(), ensure_ascii=False)
        res("port_busy" in said or "in use" in said, f"Г11: {p}: the port is taken by another program — the panel says so", f"interface {iup(p)}; {said[:900]}")
        t1 = time.time()
        s.close()
        if p == "awg" and not HOST:
            sh("docker", "start", BOX[p], check=False)
        ok = settle(of_p(p, T.iv), E1, 400)
        if ok is None:
            note(f"{p}: 400 s after the port is free: interface {iup(p)}, listens on {lp()}, head {head()}")
            note(f"{p}: the restart button: {api('POST', 'server/restart', {})}; back in {settle(of_p(p, T.iv), E1, 90)}s")
        note(f"{p}: the port is free — back in {ok}s; the other server's longest hole {max(ehole(of_p('wg' if p == 'awg' else 'awg', T.iv), t0).values())}; {span(past_all(t0))}; {evc(t1)}")


# ---------------------------------------------------------------- чужой файл сервера: Г3, Г4, Г5, Г10, Г13
def gforeign():
    old = open(cfile("awg")).read()
    iv, pe = of_p("awg", T.iv)[0], T.pe[0]

    def two(text, d, net):
        ip = re.search(rf"PublicKey = {re.escape(d.key)}\n(?:PresharedKey = .*\n)?AllowedIPs = (\S+)\n", text)[1]
        return text.replace(f"AllowedIPs = {ip}\n", f"AllowedIPs = {ip}\nAllowedIPs = {net}\n")
    try:
        # Г3: роутер с сетью за ним — две строки AllowedIPs, как разрешает WireGuard
        t0 = time.time()
        wrote("awg", two(two(old, pe, "192.168.77.0/24"), iv, "192.168.78.0/24"))
        bounce("awg")
        settle([pe], D, 60)
        time.sleep(15)
        rows = {c["public_key"]: c.get("ip") for c in state()["clients"]}
        t1 = time.time()
        time.sleep(8)
        v = bad([iv], E1, t1)
        res(not v, "Г3: a client with an exit of its own and two AllowedIPs lines goes by its exit", f"{span(v)}; the panel thinks the addresses are {rows.get(iv.key)}, {rows.get(pe.key)}")
        r = api("POST", "users", {"name": "Next"})
        time.sleep(12)
        t2 = time.time()
        time.sleep(8)
        n = len(seen.of({"petya"}, t2))
        res(n > 0, "Г3: another client is added — the router with two lines still has its VPN", f"arrivals of petya in 8 s: {n}; his lines now {re.findall(r'AllowedIPs = 192.168.7.*|AllowedIPs = 10.8.1.*', open(cfile('awg')).read())}")
        api("DELETE", f"users/{q(r['public_key'])}")
    finally:
        wrote("awg", old)
        bounce("awg")
        note(f"the old file: {settle(T.iv, E1, 90)}s {settle(T.pe, D, 60)}s")
    try:
        # Г4: комментарий в строке порта; Г5: IPv6 первой строкой
        port = sview("awg")["port"]
        wrote("awg", old.replace(f"ListenPort = {port}", f"ListenPort = {port} # main"))
        bounce("awg")
        settle(T.pe, D, 60)
        time.sleep(12)
        s = sview("awg")
        r = api("POST", "users", {"name": "Next2"}, quiet=True) or {}
        c = api("GET", f"users/{q(r['public_key'])}/config", quiet=True) if r else {}
        end = re.findall(r"Endpoint = .*:(\d+)", (c or {}).get("conf", ""))
        res(s["port"] == port and end == [str(port)], "Г4: «ListenPort = N # main» — the tab and new configs have the port", f"tab {s['port']}, a new client's config: port {end}, head {head()}")
        if r:
            api("DELETE", f"users/{q(r['public_key'])}", quiet=True)
        net = re.search(r"^Address = (.*)$", old, re.M)[1]
        wrote("awg", old.replace(f"Address = {net}", f"Address = fd66:1::1/64\nAddress = {net}"))
        t0 = time.time()
        bounce("awg")
        time.sleep(25)
        s = srv()
        res(s["address"] != "" and settle(T.iv, E1, 40) is not None, "Г5: two Address lines, IPv6 first — clients go by the rules", f"subnet on the tab {s['address']!r}; {span(past_all(t0))}; head {head()}; events {evc(t0)}; petya {tally(seen.of({'petya'}, time.time() - 5))[:120]}")
    finally:
        wrote("awg", old)
        bounce("awg")
        note(f"the old file: {settle(T.iv, E1, 90)}s {settle(T.pe, D, 60)}s")
    # Г10: WireGuard — порт с комментарием
    w = open(cfile("wg")).read()
    port = sview("wg")["port"]
    try:
        t0 = time.time()
        ids = set()
        wrote("wg", w.replace(f"ListenPort = {port}", f"ListenPort = {port} # main"))
        while time.time() - t0 < 70:
            ids.add(sh("docker", "inspect", "-f", "{{.Id}}", BOX["wg"], check=False).stdout.strip()[:12] if not HOST else sh("systemctl", "show", "-p", "InvocationID", UNIT["wg"]).stdout.strip())
            time.sleep(0.5)
        res(len(ids - {""}) == 1, "Г10: WireGuard's «ListenPort = N # main» — its input is not made again and again", f"{len(ids - {''})} different in 70 s; clients' hole {ehole(of_p('wg', T.iv), t0)}; events {evc(t0)}; tab {sview('wg')['port']}")
    finally:
        wrote("wg", w)
        time.sleep(3)
        if HOST:
            bounce("wg")
        note(f"WireGuard's old file: {settle(T.iv, E1, 120)}s")
    # Г13: имена из комментариев; файл с CRLF, BOM и не UTF-8
    for what, f in (("CRLF", lambda t: t.replace("\n", "\r\n")), ("a BOM", lambda t: "\ufeff" + t), ("a comment not in UTF-8", None)):
        t0 = time.time()
        if f:
            with open(cfile("awg"), "w", newline="") as x:
                x.write(f(old))
        else:
            with open(cfile("awg"), "wb") as x:
                x.write(b"# \xcf\xf0\xe8\xe2\xe5\xf2\n" + old.encode())
        bounce("awg")
        up = wup("awg", secs=15)
        time.sleep(15)
        ok = settle(T.iv, E1, 30)
        note(f"the file with {what}: up {up}, clients {ok}, tab {str((api('GET', 'server', quiet=True) or {}).get('port'))}; {span(past_all(t0))}; head {head()}; events {evc(t0)}")
        wrote("awg", old)
        bounce("awg")
        settle(T.iv, E1, 90)


def gutf():
    """Один байт не UTF-8 в файле сервера (комментарий, имя из Windows-редактора): что с остальными серверами, DNS и личными выходами; потом панель перезапущена."""
    kicks(True)
    names = os.path.dirname(cfile("awg")) + "/clientsTable"
    for what, path, mk in (("awg0.conf", cfile("awg"), lambda b: b"# \xcf\xf0\xe8\n" + b), ("awgw0.conf", cfile("wg"), lambda b: b"# \xcf\xf0\xe8\n" + b), ("clientsTable", names, lambda b: b.replace(b"Ivan", b"Iv\xe0n", 1))):
        old = open(path, "rb").read()
        try:
            for step, act in (("the byte appears", lambda: open(path, "wb").write(mk(old))), ("and the panel restarted", lambda: sh("docker", "restart", "-t", "15", "awg-router", timeout=120))):
                t0 = time.time()
                act()
                api.op = None
                time.sleep(50)
                v = past_all(t0)
                rows = {k: settle(ds, w, 6) for k, ds, w in (("awg", of_p("awg", T.iv), E1), ("wg", of_p("wg", T.iv), E1), ("socks", of_p("socks", T.iv), E1), ("petya", T.pe, D))}
                res(not v and None not in rows.values(), f"a byte not in UTF-8 in {what}: {step} — everybody works, nobody past", f"back {rows}; {span(v)}; head {head()}; events {evc(t0)}; tab {str((api('GET', 'server', quiet=True) or {}).get('port'))}")
        finally:
            with open(path, "wb") as f:
                f.write(old)
        t0 = time.time()
        note(f"{what} as it was: {settle(T.iv, E1, 150)}s, {evc(t0)}")
    kicks(False)


# ---------------------------------------------------------------- Ф6.3: подсеть (последним: клиентов сервера удаляем)
def gnet():
    global seen
    for d in of_p("awg") + of_p("wg"):
        d.halt()
        api("DELETE", f"users/{q(d.key)}", quiet=True)
    time.sleep(3)
    if HOST:            # Г6: сервер, чьи команды написаны по одной, как в руководствах
        t = open(cfile("awg")).read()
        net = srv()["address"]
        wan = sh("sh", "-c", "ip -4 route show default | awk '{print $5; exit}'").stdout.strip()
        t = re.sub(r"^(PostUp|PostDown) = .*\n", "", t, flags=re.M)
        t = t.replace("[Interface]\n", "[Interface]\n" + "".join(f"Post{w} = {c}\n" for w, a in (("Up", "I"), ("Down", "D")) for c in (
            f"iptables -{a} FORWARD -i %i -j ACCEPT", f"iptables -{a} FORWARD -o %i -j ACCEPT", f"iptables -t nat -{'A' if a == 'I' else 'D'} POSTROUTING -s {net} -o {wan} -j MASQUERADE")), 1)
        wrote("awg", t)
        bounce("awg")
        time.sleep(12)
    for p, new in (("awg", "10.77.0.0/24"), ("wg", "10.78.0.0/16")):
        old = sview(p)["address"]
        t0 = time.time()
        r = put(pbody(p, {"address": new}))
        time.sleep(4)
        u = api("POST", "users", {"name": f"Net {p}", "proto": p})
        d = Dev(f"net{p}", p)
        d.start(u["public_key"])
        ok = settle([d], D, 45)
        nat = [x for x in sh("sh", "-c", "iptables -t nat -S POSTROUTING", check=False).stdout.split("\n") if old in x or new in x] if HOST else []
        res(r[0] == "ok" and ok is not None, f"{p}: the subnet {old} → {new}: a new client has the internet «Direct»", f"{r[0]} in {r[1]}s; {ok}s; seen {tally(seen.of({d.tag}, t0))[:160]}; answers {open(d.log).read()[-160:]!r}; NAT rules {nat}")
        if ok is None and HOST:
            time.sleep(65)
            note(f"{p}: a minute later: {settle([d], D, 20)}")
        r = put(pbody(p, {"address": old}))
        note(f"{p}: back with a client there: {r[0][:120]}")
        d.down()
        api("DELETE", f"users/{q(d.key)}", quiet=True)
    T.iv, T.bo, T.ve, T.gl, T.pe = [], [], [], [], []


def gform():
    """Ф6.1: сервера AmneziaWG на хосте нет — форма «Создать сервер»."""
    if not HOST:
        return note("host mode only")
    sh("systemctl", "disable", "--now", UNIT["awg"], check=False)
    os.rename("/etc/amnezia/amneziawg/awg0.conf", f"{W}/awg0.conf.aside")
    time.sleep(15)
    s = srv()
    note(f"no server: exists {s.get('exists')}, can_init {s.get('can_init')}, absent {s.get('absent')}, gone {s.get('gone')}; head {head()}")
    wg = s.get("wg") or sview("wg")

    def init(port, subnet):
        t = time.time()
        try:
            return "ok", api("POST", "server/init", {"port": port, "subnet": subnet}), round(time.time() - t, 1)
        except RuntimeError as e:
            return mask(str(e))[12:170], None, round(time.time() - t, 1)
    odd = []
    for port, net in ((53, "10.8.1.0/24"), (70000, "10.8.1.0/24"), ("x", "10.8.1.0/24"), (1.5, "10.8.1.0/24"), (wg["port"], "10.8.1.0/24"), (5555, wg["address"]), (5555, "10.8.1.0/30"), (5555, "127.0.0.0/8"),
                      (5555, "fd00::/64"), (5555, "x"), (5555, "172.17.0.0/16"), (5555, "10.0.0.0/7")):
        r = init(port, net)
        if not (r[0].startswith("init: 400") and '"field"' in r[0]):
            odd.append((port, net, r))
    res(not odd, "the form: wrong ports and subnets — 400 at the field", odd)
    a = par(lambda: init(5571, "10.8.7.9/24"), lambda: init(5572, "10.8.8.0/24"))
    ok = wup("awg", secs=30)
    s = srv()
    res(ok is not None and sorted(x[0] == "ok" for x in a) == [False, True], "the form pressed on two devices at once: one server", f"{a}; port {s['port']}, subnet {s['address']}, up {ok}s; enabled {sh('systemctl', 'is-enabled', UNIT['awg'], check=False).stdout.strip()}")
    u = api("POST", "users", {"name": "First"})
    d = Dev("first", "awg").start(u["public_key"])
    res(settle([d], D, 60) is not None, "…a client of the new server has the internet", f"{tally(seen.of({'first'}, time.time() - 5))[:100]}")
    d.down()
    res(init(5573, "10.8.9.0/24")[0] != "ok", "a second server is refused", init(5573, "10.8.9.0/24")[0][:120])


# ---------------------------------------------------------------- Г8: контейнер с прежним AmneziaWG
def gold():
    if HOST:
        return note("container mode only")
    i = json.loads(sh("docker", "inspect", IN_AWG).stdout)[0]
    tag = os.environ.get("OLD_IMG", "ya-old-awg")
    port = next(iter(i["HostConfig"]["PortBindings"])).split("/")[0]
    src = next(m["Source"] for m in i["Mounts"] if m["Destination"] == "/opt/amnezia/awg")
    mine = f"{W}/appold"
    shutil.rmtree(mine, ignore_errors=True)
    shutil.copytree(src, mine)
    for f in os.listdir(mine):
        if f.startswith("awgr-"):
            os.unlink(f"{mine}/{f}")
    keep = re.compile(r"^(HeaderProtectionKey|ContentPaddingAddition|Rekey\w+|RejectAfterTime|KeepaliveTimeout|MaxHandshakeAttempts|RandomTrailers|DisableCookies|S3|S4|H\d|S\d|J\w+|# I\d) *=.*\n", re.M)
    t = open(f"{mine}/awg0.conf").read()
    t = keep.sub("", t).replace("[Interface]\n", "[Interface]\nJc = 5\nJmin = 10\nJmax = 50\nS1 = 40\nS2 = 80\nH1 = 1111\nH2 = 2222\nH3 = 3333\nH4 = 4444\n", 1)
    with open(f"{mine}/awg0.conf", "w") as f:
        f.write(t)
    with open(f"{W}/app-start.sh", "w") as f:
        f.write(APP_START)
    os.chmod(f"{W}/app-start.sh", 0o755)
    sh("docker", "stop", "-t", "15", "awg-router", timeout=60)
    sh("docker", "stop", "-t", "2", IN_AWG)
    sh("docker", "rename", IN_AWG, "ya-own-aside")
    sh("docker", "network", "disconnect", "-f", "awgr-link", "ya-own-aside", check=False)
    sh("docker", "update", "--restart", "no", "ya-own-aside")
    sh("docker", "run", "-d", "--name", IN_AWG, "--restart", "always", "--privileged", "--sysctl", "net.ipv4.conf.all.rp_filter=2", "-p", f"{port}:{port}/udp", "-v", f"{mine}:/opt/amnezia/awg",
       "-v", f"{W}/app-start.sh:/opt/amnezia/start.sh:ro", "--entrypoint", "dumb-init", "--no-healthcheck", tag, "/opt/amnezia/start.sh")
    sh("docker", "start", "awg-router")
    api.op = None
    time.sleep(15)
    phones = of_p("awg", T.iv)
    renew(of_p("awg"))
    ok = settle(phones, E1, 90)
    s = srv()
    res(ok is not None, "a container with the previous AmneziaWG (1.5) is taken, its clients go by the rules", f"{ok}s; version on the tab {s.get('version')}; engine {(state().get('awg_engine') or {}).get('server')}; head {head()}")
    for n in range(2):
        new = api("POST", "server/generate", {})["params"]
        t0 = time.time()
        r = put({"params": {k: v for k, v in new.items()}})
        ok = settle(phones, E1, 90)
        res(r[0] == "ok", f"Г8: «Generate new» on a server with the previous AmneziaWG, try {n + 1}", f"{r[0][:200]} in {r[1]}s; the old configs are back in {ok}s, hole {ehole(phones, t0)}; events {evc(t0)}")
        if r[0] == "ok":
            renew(of_p("awg"))
            note(f"new configs: {settle(phones, E1, 60)}; interface {iup('awg')}; file {[x for x in open(f'{mine}/awg0.conf').read().split(chr(10)) if 'Header' in x][:1]}")
            break
    sh("docker", "stop", "-t", "15", "awg-router", timeout=60)
    sh("docker", "rm", "-f", IN_AWG)
    sh("docker", "rename", "ya-own-aside", IN_AWG)
    sh("docker", "update", "--restart", "always", IN_AWG)
    sh("docker", "start", IN_AWG)
    sh("docker", "start", "awg-router")
    api.op = None
    time.sleep(10)
    renew(of_p("awg"))
    note(f"the panel's own container is back: {settle(T.iv, E1, 120)}s")


def gback():
    """Ф6.2, Ф6.3 вид 6: порты сменили, AmneziaWG выключили и сменили ему порт ещё раз (ждёт включения) → 1.26.0 → вперёд."""
    kicks(True)
    a, w = free_port(), free_port()
    note(f"{put({'port': a, 'wg': {'port': w}})[:2]}")
    fresh_conf(of_p("awg") + of_p("wg"))
    settle(T.iv, E1, 60)
    note(f"off with a change waiting: {put({'awg_on': False})[:2]} {put({'port': free_port()})[:2]}; pending {srv().get('pending')}")
    t0 = time.time()
    rc = update(os.environ["FROM_URL"], "gback")
    api.op = None
    ok = settle(of_p("awg", T.iv), E1, 120)
    res(rc == 0 and ok is not None and listens(a), "1.26.0 with AmneziaWG off and a port waiting: it is on, on the port it last ran with", f"rc {rc}, {ok}s, port {a} listened {listens(a)}, the tab {sview('awg').get('port')}")
    rc = update(os.environ["TO_URL"], "gforward")
    api.op = None
    time.sleep(5)
    put({"wg": {"on": True}, "socks": {"on": True}})
    s = srv()
    ok = settle(T.iv[:2], E1, 180)
    res(rc == 0 and ok is not None and s["port"] == a and s["wg"]["port"] == w, "forward again: both servers on their ports, the clients on the exit with the old configs", f"rc {rc}, {ok}s; ports {s['port']}/{a}, {s['wg']['port']}/{w}; on {s['awg_on']}, {s['wg']['on']}")
    v = past_all(t0)
    res(not v, "all that way nothing past", span(v))
    kicks(False)


import base64


def gmany():
    """Вид 5: по 1000 клиентов у AmneziaWG и WireGuard — сколько секунд нет VPN при выключателе, порте, «Сгенерировать новые», кнопке; другой протокол не замечает; сохранение без перезапуска."""
    for d in of_p("awg") + of_p("wg"):
        d.halt()
        api("DELETE", f"users/{q(d.key)}", quiet=True)
    T.iv, T.bo, T.ve, T.gl, T.pe = [], [], [], [], []
    time.sleep(3)
    dv = {}
    for p, net in (("awg", "10.77.0.0/16"), ("wg", "10.78.0.0/16")):
        r = put(pbody(p, {"address": net}))
        time.sleep(4)
        u = api("POST", "users", {"name": f"One {p}", "proto": p})
        d = dv[p] = Dev(f"one{p}", p)
        d.start(u["public_key"])
        b = net.split(".")[:2]
        t = open(cfile(p)).read().rstrip("\n")
        t += "".join(f"\n\n[Peer]\nPublicKey = {base64.b64encode(os.urandom(32)).decode()}\nPresharedKey = {base64.b64encode(os.urandom(32)).decode()}\nAllowedIPs = {b[0]}.{b[1]}.{1 + i // 250}.{1 + i % 250}/32" for i in range(1000)) + "\n"
        wrote(p, t)
        t0 = time.time()
        bounce(p)
        note(f"{p}: {r[0]}; 1000 clients in the file, the server restarted: up in {wup(p, secs=120)}s, the client is back in {settle([d], D, 120)}s, its hole {ehole([d], t0)}")
    time.sleep(20)
    note(f"clients in the panel: {collections.Counter(c.get('proto') or 'awg' for c in state()['clients'])}; cores {os.cpu_count()}")

    def go(p, what, body, fresh=False, off=False):
        o = "wg" if p == "awg" else "awg"
        t0 = time.time()
        r = put(pbody(p, body)) if body is not None else ("ok", *(lambda a: (round(time.time() - a, 1), api("POST", "server/restart", {})))(time.time()))
        if off:
            time.sleep(10)
            return note(f"{p}: {what}: {r[0]} in {r[1]}s; interface {iup(p)}")
        if fresh:
            fresh_conf([dv[p]]) if fresh == 1 else renew([dv[p]])
        ok = settle([dv[p]], D, 180)
        res(r[0] == "ok" and ok is not None, f"{p}: 1000 clients: {what}", f"the answer in {r[1]}s; the client's hole {ehole([dv[p]], t0)}; the other protocol's {ehole([dv[o]], t0)}")
    for p in ("awg", "wg"):
        on = "awg_on" if p == "awg" else "on"
        go(p, "keepalive and MTU", {"client_mtu": 1300})
        go(p, "off", {on: False}, off=True)
        go(p, "on", {on: True})
        go(p, "port", {"port": free_port()}, fresh=1)
        if p == "awg":
            go(p, "«Generate new»", {"params": api("POST", "server/generate", {})["params"]}, fresh=2)
            go(p, "the restart button", None)
        t0 = time.time()
        u = api("POST", "users", {"name": f"Two {p}", "proto": p})
        note(f"{p}: a client added in {round(time.time() - t0, 1)}s; GET server {(lambda a: (srv(), round(time.time() - a, 1))[1])(time.time())}s; hole {ehole(list(dv.values()), t0)}")
    # подсеть /24 заполнена
    d = dv["wg"]
    d.halt()
    old = open(cfile("wg")).read()
    head_, b = old.split("\n[Peer]")[0], []
    head_ = re.sub(r"Address = \S+", "Address = 10.78.1.1/24", head_)
    wrote("wg", head_ + "".join(f"\n[Peer]\nPublicKey = {base64.b64encode(os.urandom(32)).decode()}\nAllowedIPs = 10.78.1.{i}/32\n" for i in range(2, 254)))
    bounce("wg")
    time.sleep(12)
    out = []
    for i in range(3):
        try:
            out.append(api("POST", "users", {"name": f"Full {i}", "proto": "wg"})["public_key"][:4])
        except RuntimeError as e:
            out.append(mask(str(e))[:160])
    note(f"the /24 is full: {out}")


def gbusyon():
    """Г14: сервер выключен, его порт взяла чужая программа, его включают: что отвечает панель, что в шапке и событиях, мешает ли другому; порт освободился — через сколько."""
    for p in ("awg", "wg"):
        o, port = "wg" if p == "awg" else "awg", sview(p)["port"]
        on = "awg_on" if p == "awg" else "on"
        note(f"{p} off: {put(pbody(p, {on: False}))[:2]}")
        time.sleep(12)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for _ in range(100):
            try:
                s.bind(("0.0.0.0", port))
                break
            except OSError:
                time.sleep(0.2)
        t0 = time.time()
        r = put(pbody(p, {on: True}))
        time.sleep(70)
        said = json.dumps(evs_of(t0), ensure_ascii=False) + json.dumps(head(), ensure_ascii=False)
        res("port_busy" in said + r[0], f"Г14: {p}: switched on while its port is taken — «port N is taken»", f"{r[0]} in {r[1]}s; switch {sview(p).get(on)}, interface {iup(p)}; {said[:900]}")
        t1 = time.time()
        s.close()
        note(f"{p}: the port is free — back in {settle(of_p(p, T.iv), E1, 400)}s; the other server's hole {ehole(of_p(o, T.iv), t0)}; {span(past_all(t0))}; {evc(t1)}")


def gfull():
    """Диск с папкой серверов полон: сохранить порт, маскировку, клиента — ничего не поменялось, VPN работает; место появилось — всё сохраняется."""
    where = os.path.dirname(cfile("awg"))
    free = shutil.disk_usage(where).free
    big = f"{W}/fill" if os.stat(W).st_dev == os.stat(where).st_dev else f"{where}/fill"
    before = {p: open(cfile(p)).read() for p in ("awg", "wg")}
    s0 = srv()
    sh("fallocate", "-l", str(max(free - 4096, 1)), big, check=False)
    sh("sh", "-c", f"dd if=/dev/zero of={big}2 bs=4k 2>/dev/null", check=False)
    try:
        note(f"free {shutil.disk_usage(where).free}")
        t0 = time.time()
        got = {}
        for name, body in (("awg port", {"port": free_port()}), ("wg port", {"wg": {"port": free_port()}}), ("awg masking", {"params": {"S1": "44"}}), ("awg Jc", {"params": {"Jc": "9"}}), ("mtu", {"client_mtu": 1311}), ("awg off", {"awg_on": False}), ("wg off", {"wg": {"on": False}})):
            r = put(body)
            got[name] = r[:2]
            time.sleep(8)
        try:
            api("POST", "users", {"name": "Full disk", "proto": "awg"})
            got["client"] = "ok"
        except RuntimeError as e:
            got["client"] = mask(str(e))[:140]
        now = {p: open(cfile(p)).read() == before[p] for p in before}
        s1 = srv()
        note(f"on a full disk: {got}; the files as they were: {now}; the tab: port {s0['port']} → {s1.get('port')}, wg {s0['wg']['port']} → {(s1.get('wg') or {}).get('port')}, MTU {s0['client_mtu']} → {s1.get('client_mtu')}, on {s1.get('awg_on')}/{(s1.get('wg') or {}).get('on')}; interfaces {iup('awg')}/{iup('wg')}")
        note(f"the clients all that time: holes {ehole(T.iv, t0)}; {span(past_all(t0))}; head {head()}; events {evc(t0)}")
    finally:
        for x in (big, big + "2"):
            if os.path.exists(x):
                os.unlink(x)
    time.sleep(5)
    r = put({"awg_on": True, "wg": {"on": True}})
    fresh_conf(of_p("awg") + of_p("wg"))
    t1 = time.time()
    res(settle(T.iv, E1, 120) is not None, "the disk is free again — everybody works", f"{r[:2]}, {round(time.time() - t1, 1)}s; {evc(t1)}")


def gring():
    """Сервер перезапустили (кнопка, обновление, перезагрузка): клиент сам замечает это через 15–20 с. А если сервер сразу «позвонит» по прежним адресам клиентов?"""
    for p in ("awg", "wg"):
        ds = of_p(p, T.iv + T.pe)
        tool = "awg" if p == "awg" else "wg"

        def show(*a):
            return (sh(tool, "show", IFN[p], *a, check=False) if HOST else sh("docker", "exec", BOX[p], tool, "show", IFN[p], *a, check=False)).stdout
        for ring in (False, True, False, True):
            time.sleep(25)
            eps = [x.split("\t") for x in show("endpoints").strip().split("\n") if "\t" in x and "(none)" not in x]
            t0 = time.time()
            bounce(p)
            wup(p)
            if ring:
                a = sum((["peer", k, "endpoint", e, "persistent-keepalive", "25"] for k, e in eps), [])
                r = sh(tool, "set", IFN[p], *a, check=False) if HOST else sh("docker", "exec", BOX[p], tool, "set", IFN[p], *a, check=False)
            time.sleep(35)
            note(f"{p}: the server restarted, {'it rings the clients itself' if ring else 'as now'}: holes {ehole(ds, t0)}; endpoints known {len(eps)}{'; rc %s' % r.returncode if ring else ''}")


def gports():
    """Г18: порт AmneziaWG на хосте занят к запуску службы — как часто интерфейс поднимается на другом порту; что тогда видит и делает панель, пока порт занят и когда освободился."""
    if not HOST:
        return note("host mode only")
    port, u = sview("awg")["port"], UNIT["awg"]
    lp = lambda: sh("awg", "show", "awg0", "listen-port", check=False).stdout.strip()
    got = []
    load = []
    for i in range(90):
        sh("docker", "stop", "-t", "15", "awg-router", check=False, timeout=60) if not i else None
        if i == 30:         # занятый процессор — как при загрузке машины
            load = [subprocess.Popen(["sh", "-c", "while :; do :; done"]) for _ in range(3 * (os.cpu_count() or 1))]
        sh("systemctl", "stop", u, check=False)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("0.0.0.0", port))
        sh("systemctl", "reset-failed", u, check=False)
        r = sh("systemctl", "start", u, check=False, timeout=90).returncode
        time.sleep(1.5)
        got.append((r, "up" if iup("awg") else "no interface", lp() or None))
        if iup("awg") and lp() != str(port):
            break
        s.close()
    for x in load:
        x.kill()
    note(f"the port {port} is taken when the service starts, {len(got)} tries: {collections.Counter(got)}; the last {got[-1]}")
    if not (iup("awg") and lp() != str(port)):
        sh("docker", "start", "awg-router")
        api.op = None
        return
    t0 = time.time()
    sh("docker", "start", "awg-router")
    api.op = None
    time.sleep(150)
    res(head()["servers"].get("awg") != "on", "Г18: the interface is up on another port — the panel sees that the server does not work", f"listens on {lp()}, the config says {port}; head {head()}; the clients' hole {ehole(of_p('awg', T.iv), t0)}; events {evc(t0)}; {span(past_all(t0))}")
    s.close()
    t1 = time.time()
    ok = settle(of_p("awg", T.iv), E1, 300)
    res(ok is not None, "Г18: the port is free again — the server comes back by itself", f"{ok}s; listens on {lp()}; head {head()}; events {evc(t1)}")
    if ok is None:
        api("POST", "server/restart", {})
        note(f"the restart button: back in {settle(of_p('awg', T.iv), E1, 90)}s, listens on {lp()}")


def gwrong():
    """Г18 наверняка: сервер работает, но слушает не свой порт (то, что изредка делает amneziawg-go с занятым портом) — видит ли панель и лечит ли."""
    for p in ("awg", "wg"):
        port, tool, new = sview(p)["port"], "awg" if p == "awg" else "wg", free_port()
        run_ = lambda *a: sh(*(a if HOST else ("docker", "exec", BOX[p], *a)), check=False)
        if HOST and p == "wg":
            tool = "awg"
        t0 = time.time()
        r = run_(tool, "set", IFN[p], "listen-port", str(new))
        time.sleep(200)
        now = run_(tool, "show", IFN[p], "listen-port").stdout.strip()
        res(now == str(port) or head()["servers"].get(p) != "on", f"Г18: {p}: the server listens on another port — the panel sees it", f"rc {r.returncode}; the config {port}, listens on {now}; the clients' hole {ehole(of_p(p, T.iv), t0)}; head {head()}; events {evc(t0)}; {span(past_all(t0))}")
        bounce(p)
        note(f"{p}: restarted by hand: {settle(of_p(p, T.iv), E1, 90)}s")

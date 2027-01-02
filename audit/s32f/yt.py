# ВРЕМЕННЫЕ сценарии исправлений Я, чат 4а: окно выхода и его конфиг (исполняется в dv.py)
def tsay(path, body, method="POST"):
    """→ (код, ключ ошибки, поле) или (200, ответ, None) — что увидит окно."""
    try:
        return 200, api(method, path, body), None
    except Exception as e:  # noqa: BLE001
        m = re.search(r"\{.*\}", str(e), re.S)
        with contextlib.suppress(Exception):
            d = json.loads(m[0])
            x = d.get("detail")
            return 400, (x.get("$t") if isinstance(x, dict) else x), d.get("field")
        return 0, str(e)[:160], None


def tconf():
    """Я4а.02, 03, 11, Я13б.05: что окно не берёт и что берёт — и выход с таким конфигом работает."""
    iv = evpn(T.iv)
    x, y = Ex(9, True), Ex(8, kern=True)
    rows = []
    for what, text in (("port 99999", x.conf().replace(f":{x.port}\n", ":99999\n")), ("port abc", x.conf().replace(f":{x.port}\n", ":abc\n")), ("IPv6 without a port", x.conf(ep="2001:db8::1").replace(f":{x.port}\n", "\n")),
                       ("H1 = H2", re.sub(r"(?m)^H1 = .*$", "H1 = 22", re.sub(r"(?m)^H2 = .*$", "H2 = 22", x.conf()))), ("a short PresharedKey", x.conf().replace("AllowedIPs", "PresharedKey = abc\nAllowedIPs"))):
        rows.append((what, tsay("upstreams", {"name": "bad", "config": text, "fallback": "block"})))
    res(all(r[1][0] == 400 and r[1][2] == "config" for r in rows), "a typo in the config of a new exit — an error at the field", rows)
    res(not [u for u in state()["upstreams"] if u["name"] == "bad"], "nothing was saved")
    noted = lambda t: "\n".join(f"{ln} # дом" if ln.strip() else ln for ln in t.split("\n"))  # noqa: E731
    ways = {"notes at every line, AmneziaWG": (x, noted(x.conf())), "small letters, AmneziaWG": (x, x.conf().replace("[Interface]", "[interface]").replace("[Peer]", "[peer]")),
            "JSON": (x, json.dumps({"containers": [{"awg": {"last_config": json.dumps({"config": x.conf()})}}]})), "notes at every line, WireGuard": (y, noted(y.conf()))}
    for what, (e, text) in ways.items():
        e.uid = api("POST", "upstreams", {"name": "noted", "config": text, "fallback": "block"})["id"]
        up = ewait(e.uid, True, 60)
        a = change(f"{what}: a client through this exit", iv, lambda e=e: eout(T.ivan, e.uid), E1, W_("SX"), secs=60)
        u = next(u for u in state()["upstreams"] if u["id"] == e.uid)
        raw = api("GET", f"upstreams/{e.uid}/config")["config"]
        res(up is not None and not re.search(r"(?m)^[^#\n]+#", raw) and "[Interface]" in raw, f"{what}: the exit is up, the stored config is one 1.26.0 reads", f"{up}s; engine {eeng()}; {(u.get('health') or {}).get('state')}; {a}")
        change(f"{what}: back", iv, lambda: eout(T.ivan, T.e1.uid), W_("SX"), E1, secs=60)
        api("DELETE", f"upstreams/{e.uid}", {})
    x.gone()
    y.gone()


def tport():
    """Я4а.14: опечатка в порту сохранена раньше (прежней версией или из копии): «Блокировать» другому клиенту — сразу."""
    iv, got, errs = evpn(T.iv), [], []
    for masked in (False, True):
        x = Ex(9, masked)
        uid = api("POST", "upstreams", {"name": "port-typo", "config": x.conf(), "fallback": "block", "enabled": True})["id"]
        api("PUT", f"upstreams/{uid}", {"enabled": False})
        sh("docker", "stop", "-t", "15", "awg-router", timeout=90)
        st = disk()
        u = next(u for u in st["upstreams"] if u["id"] == uid)
        u["config"] = u["config"].replace(f":{x.port}\n", ":99999\n")
        with open(f"{DIR}/data/state.json", "w") as f:
            json.dump(st, f)
        sh("docker", "start", "awg-router")
        settle(iv, E1, 120)
        time.sleep(12)
        for _ in range(2):
            api("PUT", f"upstreams/{uid}", {"enabled": True})
            time.sleep(1.5)
            t0 = time.time()
            api("PUT", f"clients/{q(T.ivan)}", {"outbound": "block"})
            a = round(time.time() - t0, 1)
            ok = settle(iv, NONE, 150)
            last = max([e[0] - t0 for e in seen.of({d.tag for d in iv}, t0)] or [0])
            got.append((a, ok, round(last, 1)))
            errs.append(euh(uid)[::3])
            api("PUT", f"upstreams/{uid}", {"enabled": False})
            api("PUT", f"clients/{q(T.ivan)}", {"outbound": f"up:{T.e1.uid}"})
            settle(iv, E1, 150)
            time.sleep(8)
        api("DELETE", f"upstreams/{uid}", {})
        x.gone()
    res(all(z[2] < 5 for z in got), "«Block» acts at once while an exit saved with a typo in its port is being started", f"(answer, settled, the last packet), s: {got}; the card says {errs}")


def tkern():
    """Я4а.19: модуль ядра загружен, сервер AmneziaWG не поднимается. Живой выход на модуле не трогается; после перезапуска панели клиенты WireGuard
    получают свой выход AmneziaWG не позже чем через минуту — и когда модуль не выгрузить (его держит чужой интерфейс)."""
    iv, E2W = evpn(T.iv), W_("E2")
    rt = [d for d in iv if d.proto == "wg"]
    note(f"engines {eeng()}")
    change("the client goes to the AmneziaWG exit", iv, lambda: eout(T.ivan, T.e2.uid), E1, E2W, secs=60)
    path = cfile("awg")
    old = open(path).read()
    broken = old.replace("[Interface]\n", "[Interface]\nJc = nonsense\n", 1)
    for held in (False, True):
        if held:
            sh("ip", "link", "add", "tkeep", "type", "amneziawg")
        try:
            wrote("awg", broken)
            t0 = time.time()
            bounce("awg")
            time.sleep(75)
            note(f"held {held}: the server is down, the panel wasn't restarted: engines {eeng()}, exit {euh(T.e2.uid)}, holes of the WireGuard client {ehole(rt, t0, src='E2')}; roads {eroads(rt, t0)}")
            t0 = time.time()
            sh("docker", "restart", "-t", "15", "awg-router", timeout=120)
            rows, ok = [], None
            while time.time() - t0 < 420 and ok is None:
                time.sleep(3)
                k = (euh(T.e2.uid), eeng().get("server"), eeng().get("exits"), (eeng().get("module") or "-"))
                if not rows or rows[-1][1] != k:
                    rows.append((round(time.time() - t0), k))
                if time.time() - t0 > 12 and any(e[3] == "E2" for e in seen.of({d.tag for d in rt}, time.time() - 3)):
                    ok = round(time.time() - t0)
            res(ok is not None and ok < 75, f"module held {held}: the server doesn't come up — the WireGuard client gets to its AmneziaWG exit", f"in {ok}s; states {rows}; roads {eroads(rt, t0)}")
            v = [e for e in bad(rt, E2W, t0)]
            res(not v, f"module held {held}: and nothing past the exit meanwhile", f"{len(v)}")
            t1 = time.time()
            time.sleep(220)
            note(f"module held {held}: 220 s more: holes {ehole(rt, t1, src='E2')}, roads {eroads(rt, t1)}, engines {eeng()}, events {evc(t0)}")
        finally:
            wrote("awg", old)
            bounce("awg")
            if held:
                sh("ip", "link", "del", "tkeep", check=False)
        ok = settle(iv, E2W, 240)
        time.sleep(70)
        note(f"module held {held}: the config is right again: {ok}s, engines {eeng()}, exit {euh(T.e2.uid)}")
        res(ok is not None, f"module held {held}: everybody is back", f"{ok}s")
        if eeng().get("server") != "kernel":               # панель отключила модуль — вернуть для второго круга
            sh("bash", f"{DIR}/install.sh", "--install-kernel", check=False, timeout=900)
            sh("modprobe", "amneziawg", check=False)
            bounce("awg")
            settle(iv, E2W, 240)
            time.sleep(70)
            note(f"the module again: engines {eeng()}")
    change("back to the WireGuard exit", iv, lambda: eout(T.ivan, T.e1.uid), E2W, E1, secs=60)


def tkeep():
    """Я4а.12: PersistentKeepalive = 3600 — путь пропал на 4 минуты и вернулся: выход оживает за полминуты."""
    xs = [Ex(9, True), Ex(8, kern=True)]
    for x in xs:
        x.uid = api("POST", "upstreams", {"name": f"rare{x.n}", "config": x.conf().replace("PersistentKeepalive = 5", "PersistentKeepalive = 3600"), "fallback": "block"})["id"]
    up = [ewait(x.uid, True, 90) for x in xs]
    rule = lambda x: ("INPUT", "-i", "eth0", "-p", "udp", "--dport", str(x.port), "-j", "DROP")  # noqa: E731
    for x in xs:
        edrop(True, *rule(x))
    time.sleep(240)
    down = [euh(x.uid)[:2] for x in xs]
    for x in xs:
        edrop(False, *rule(x))
    t0, back = time.time(), {}
    while time.time() - t0 < 180 and len(back) < len(xs):
        time.sleep(1)
        for x in xs:
            if x.n not in back and euh(x.uid)[1]:
                back[x.n] = round(time.time() - t0)
    res(len(back) == 2 and max(back.values()) < 60, "PersistentKeepalive = 3600: the exit is back soon after its server", f"up {up}s; while cut {down}; back in {back}s")
    for x in xs:
        api("DELETE", f"upstreams/{x.uid}", {})
        x.gone()


def tjunk():
    """Jmin больше Jmax у выхода, сохранённого раньше, на сервере с модулем ядра: модуль портит память ядра, и падает весь сервер (vmj.sh). Панель такой выход
    не запускает: причина на карточке, сервер жив, остальные выходы работают. На прежнем коде не гонять: умрёт машина."""
    iv = evpn(T.iv)
    note(f"engines {eeng()}")
    x = Ex(9, True)
    bad_conf = re.sub(r"(?m)^Jmin = .*$", "Jmin = 900", x.conf())
    said_ = tsay("upstreams", {"name": "junk", "config": bad_conf, "fallback": "block"})
    res(said_[0] == 400 and said_[1] == "srv.jmin_jmax", "Jmin above Jmax in the window — an error at the field", said_)
    uid = api("POST", "upstreams", {"name": "junk", "config": x.conf(), "fallback": "block"})["id"]
    ewait(uid, True, 60)
    sh("docker", "stop", "-t", "15", "awg-router", timeout=90)
    st = disk()
    u = next(u for u in st["upstreams"] if u["id"] == uid)
    u["config"] = re.sub(r"(?m)^Jmin = .*$", "Jmin = 900", u["config"])
    with open(f"{DIR}/data/state.json", "w") as f:
        json.dump(st, f)
    t0 = time.time()
    sh("docker", "start", "awg-router")
    ok = settle(iv, E1, 120)
    time.sleep(60)
    taint = open("/proc/sys/kernel/tainted").read().strip()
    res(ok is not None and euh(uid)[0] == "error" and euh(uid)[3] == "srv.jmin_jmax", "an exit saved with Jmin above Jmax: the reason is on its card, nobody else notices", f"{ok}s; {euh(uid)}; engines {eeng()}; taint {taint}; events {evc(t0)}")
    api("PUT", f"upstreams/{uid}", {"config": x.conf()})
    res(ewait(uid, True, 60) is not None, "the config is put right — the exit works", euh(uid))
    api("DELETE", f"upstreams/{uid}", {})
    x.gone()

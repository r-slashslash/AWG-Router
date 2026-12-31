# ВРЕМЕННЫЕ сценарии исправлений Я, чат 3а: файл сервера — чтение и запуск (исполняется в dv.py; помощники — yb.py и yp.py)


def lp(p="awg"):
    c = ["awg" if p == "awg" else "wg", "show", IFN[p], "listen-port"]
    return (sh(*c, check=False) if HOST else inns(BOX[p], *c)).stdout.strip() if iup(p) else None


def ways(secs=6):
    return {k: settle(ds, w, secs) for k, ds, w in (("awg", of_p("awg", T.iv), E1), ("wg", of_p("wg", T.iv), E1), ("socks", of_p("socks", T.iv), E1), ("petya", T.pe, D), ("blocked", T.bo, NONE))}


def panel(act):
    r = sh("docker", *act.split(), "awg-router", timeout=120, check=False).returncode
    api.op = None
    return r


def unread():
    """Файл сервера не читается вовсе, а панель запускается: правил без клиентов быть не должно — ни при запуске, ни при остановке."""
    kicks(True)
    path = cfile("awg")
    t0 = time.time()
    os.rename(path, path + ".ya")
    os.mkdir(path)                                  # открыть нельзя: ошибка чтения, сервер при этом работает
    try:
        time.sleep(30)
        v = past_all(t0)
        res(not v, "the server file can't be read: the panel that runs keeps the clients it knows", f"{span(v)}; {ways()}; head {head()}; events {evc(t0)}")
        res(evc(t0).get("ev.clients_failed", 0) <= 1, "…and says so once", evc(t0))
        t1 = time.time()
        rc = panel("restart -t 15")
        time.sleep(60)
        v, h = past_all(t1), head()
        res(not v, "…the panel restarted: nobody past", f"rc {rc}; {span(v)}; {ways()}; events {evs_of(t1)[:6]}")
        res("clients_failed" in str(h.get("target")), "…and the header names the reason", h)
        t2 = time.time()
        panel("stop -t 15")
        time.sleep(12)
        v = past_all(t2)
        res(not v, "…the panel stopped: nobody past", span(v))
        panel("start")
        time.sleep(25)
    finally:
        os.rmdir(path)
        os.rename(path + ".ya", path)
    t3 = time.time()
    ok = settle(T.iv, E1, 90)
    res(ok is not None, "the file is back: everything works by itself", f"{ok}s; {ways()}; {span(past_all(t0))}; head {head()}")
    time.sleep(12)
    res(not head().get("target"), "…and the header is clean", f"{head()}; events {evc(t3)}")
    kicks(False)


def notes_():
    """Подписи человека в файле сервера: копия байт в байт до первой записи панели, одна."""
    path = cfile("awg")
    old = open(path, "rb").read()
    mine = old.replace(b"[Peer]\n", b"### Client \xc0\xed\xed\xe0\n[Peer]\n")
    with open(path, "wb") as f:
        f.write(mine)
    time.sleep(12)
    t0 = time.time()
    r = [api("POST", "users", {"name": f"Note{i}"}) for i in range(2)]
    got = sorted(x for x in os.listdir(os.path.dirname(path)) if ".before-" in x)
    same = [open(os.path.join(os.path.dirname(path), x), "rb").read() == mine for x in got]
    mode = [oct(os.stat(os.path.join(os.path.dirname(path), x)).st_mode & 0o777) for x in got]
    res(same == [True] and mode == ["0o600"], "notes in the server file: one copy, byte for byte, for root only", f"{got} {same} {mode}; events {[x[1:] for x in evs_of(t0) if 'notes' in x[1]]}")
    res(b"### Client" not in open(path, "rb").read(), "…the panel's own file has none", "")
    for x in r:
        api("DELETE", f"users/{q(x['public_key'])}", quiet=True)
    for x in got:
        os.remove(os.path.join(os.path.dirname(path), x))
    res(settle(T.iv, E1, 60) is not None, "…the clients go on", f"{ways()}")


def wgport():
    """Порт WireGuard стёрли из файла: одна ошибка, а не контейнер заново дважды в секунду; вернули — вернулся сам."""
    path = cfile("wg")
    old = open(path).read()
    ident = lambda: sh("docker", "inspect", "-f", "{{.Id}}", BOX["wg"], check=False).stdout.strip()[:12] if not HOST else sh("systemctl", "show", "-p", "InvocationID", UNIT["wg"]).stdout.strip()  # noqa: E731
    t0, ids = time.time(), set()
    try:
        wrote("wg", re.sub(r"^ListenPort = .*\n", "", old, flags=re.M))
        while time.time() - t0 < 60:
            ids.add(ident())
            time.sleep(0.5)
        e = [x[1] for x in evs_of(t0)]
        res(len(ids - {""}) == 1 and e.count("ev.wg_input_failed") <= 1, "WireGuard's file without a port: one error, its input is not made again and again", f"{len(ids - {''})} different in 60 s; events {evs_of(t0)[:6]}; head {head()}")
        o = gap([d.tag for d in of_p("awg", T.iv)], t0)
        note(f"meanwhile: AmneziaWG's longest gap {o}; WireGuard's {gap([d.tag for d in of_p('wg', T.iv)], t0)}; {span(past_all(t0))}")
    finally:
        wrote("wg", old)
    ok = settle(of_p("wg", T.iv), E1, 90)
    res(ok is not None, "…the port is back: it works by itself", f"{ok}s; head {head()}")


def wport():
    """Сервер на хосте на чужом порту (как у amneziawg-go, чей порт занят): шапка, возврат сам; порт держит другая программа — причина и тоже сам."""
    if not HOST:
        return note("host mode only")
    port = sview("awg")["port"]
    kicks(True)
    t0 = time.time()
    sh("awg", "set", "awg0", "listen-port", "40001")
    time.sleep(22)
    h = head()
    res((h.get("servers") or {}).get("awg") == "down", "awg0 listens on another port: the header doesn't say «on»", f"{h}; listens on {lp()}")
    while time.time() - t0 < 75 and lp() != str(port):         # клиенты и так на связи: сервер зовёт их с нового порта сам
        time.sleep(0.5)
    ok = settle(of_p("awg", T.iv), E1, 60)
    res(ok is not None and lp() == str(port), "…and the server comes back by itself", f"{round(time.time() - t0, 1)}s after; listens on {lp()} of {port}; events {evs_of(t0)}; {span(past_all(t0))}; the others' gap {gap([d.tag for d in of_p('wg', T.iv)], t0)}")
    # порт взяла другая программа
    t0 = time.time()
    sh("awg", "set", "awg0", "listen-port", "40002")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", port))
    mod = os.path.isdir("/sys/module/amneziawg")
    time.sleep(200)
    said = evs_of(t0)
    busy = [x for x in said if "srv.port_busy" in x[3]]
    res(len(busy) == 1, "its port is taken by another program for 200 s: said with the reason, once", f"{said[:8]}; head {head()}; the interface {iup('awg')} on {lp()}")
    res(not [x for x in said if "kernel" in x[1]] and os.path.isdir("/sys/module/amneziawg") == mod, "…and the kernel module is left alone", f"loaded {mod} → {os.path.isdir('/sys/module/amneziawg')}")
    t1 = time.time()
    s.close()
    ok = settle(of_p("awg", T.iv), E1, 90)
    res(ok is not None and ok < 45, "…the port is free: back by itself at once, not at the next try", f"{ok}s; listens on {lp()}; events {evs_of(t1)}; {span(past_all(t0))}")
    note(f"WireGuard's gaps meanwhile {gap([d.tag for d in of_p('wg', T.iv)], t0)}")
    # поправили порт в файле руками и не перезапустили: панель сделает это сама
    old = open(cfile("awg")).read()
    t2 = time.time()
    wrote("awg", old.replace(f"ListenPort = {port}", "ListenPort = 40003 # new"))
    while time.time() - t2 < 60 and lp() != "40003":
        time.sleep(1)
    res(lp() == "40003" and sview("awg")["port"] == 40003, "the port changed in the file by hand: the panel restarts the server", f"{round(time.time() - t2, 1)}s; {lp()}; the tab {sview('awg')['port']}")
    wrote("awg", old)
    res(settle(of_p("awg", T.iv), E1, 90) is not None, "…and back", f"{lp()}")
    kicks(False)


def gmodp():
    """Г9 на модуле ядра: порт занят — модуль остаётся, причина названа; ушла та программа — сервер сразу и на том же модуле."""
    onmod()
    settle(T.iv, E1, 90)
    port = sview("awg")["port"]
    t0 = time.time()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sh("systemctl", "stop", UNIT["awg"], check=False)
    for _ in range(200):
        try:
            s.bind(("0.0.0.0", port))
            break
        except OSError:
            time.sleep(0.02)
    time.sleep(260)
    e = evs_of(t0)
    res(os.path.isdir("/sys/module/amneziawg") and not [x for x in e if "kernel" in x[1]], "Г9: the port is taken for 260 s — the kernel module is left alone", f"events {e[:8]}; head {head()}")
    t1 = time.time()
    s.close()
    ok = settle(of_p("awg", T.iv), E1, 120)
    res(ok is not None and (state().get("awg_engine") or {}).get("server") == "kernel", "…the port is free: back on the kernel module", f"{ok}s; engine {(state().get('awg_engine') or {}).get('server')}; events {evs_of(t1)}; {span(past_all(t0))}")


def updutf():
    """Обновление с подписью не в UTF-8 в файле сервера: раньше кончалось «готово», а VPN в режиме контейнера не было ни у кого."""
    kicks(True)
    path = cfile("awg")
    old = open(path, "rb").read()
    t0 = time.time()
    try:
        with open(path, "wb") as f:
            f.write(b"# \xcf\xf0\xe8\xe2\xe5\xf2\n" + old)
        rc = update(os.environ["TO_URL"], "utf")
        api.op = None
        wait_on()
        ok = settle(T.iv, E1, 120)
        v = past_all(t0)
        log = open(f"{W}/utf.log").read()
        res(rc == 0 and ok is not None and not v, "an update with a comment not in UTF-8: everybody works, nobody past", f"rc {rc}, {ok}s, {ways()}; {span(v)}; head {head()}")
        res("codec" not in log and "Traceback" not in log, "…and the installer says nothing in Python", [x for x in log.split("\n") if "codec" in x or "Traceback" in x][:3])
    finally:
        with open(path, "wb") as f:
            f.write(old)
    kicks(False)

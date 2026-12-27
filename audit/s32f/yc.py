# ВРЕМЕННЫЙ стенд проверки Я, часть 9: копии, обрыв восстановления, копия при молчащем Docker, копия 1.26.0 рядом с SOCKS5. Подключается в конце dv.py (exec).
# Удалить с веткой audit-tmp-ya-9.
ALLB = lambda b: {"backup": b, "server": True, "server_wg": True, "server_socks": True}  # noqa: E731


def conf_files():
    return [x for x in sh("find", f"{DIR}/awg-server", "/etc/amnezia", "-maxdepth", "4", "(", "-name", "awg0.conf", "-o", "-name", "awgw0.conf", "-o", "-name", "socks.conf", ")", check=False).stdout.split() if x]


def panel_pid():
    return pid_of("awg-router")


def up_again(secs=120):
    t = time.time()
    while time.time() - t < secs:
        s = api("GET", "state", quiet=True) or {}
        if s.get("version"):
            return round(time.time() - t, 1)
        time.sleep(0.5)
    return None


def newer():
    """Клиенты новее копии: Зоя — «Блокировать», Ян — выход E1. Устройства — телефоны AmneziaWG и роутеры WireGuard."""
    z, k = new_client("Zoe", [("Phone", "awg"), ("Router", "wg")], {"outbound": "block"})
    y, m = new_client("Yan", [("Phone", "awg"), ("Router", "wg")], {"outbound": T.up1})
    time.sleep(2)
    T.zo = [Dev(t, p).start(x) for t, p, x in zip(("zophone", "zorouter"), ("awg", "wg"), k, strict=True)]
    T.ya = [Dev(t, p).start(x) for t, p, x in zip(("yaphone", "yarouter"), ("awg", "wg"), m, strict=True)]
    for d in T.zo + T.ya:
        T.devs[d.tag] = d
        d.kick()
    res(settle(T.ya, E1, 60) is not None and settle(T.zo, NONE, 30) is not None, "newer clients: Yan by E1, Zoe nowhere")


def older():
    for d in getattr(T, "zo", []) + getattr(T, "ya", []):
        d.down()
        T.devs.pop(d.tag, None)
    T.zo, T.ya = [], []


def cutr():
    """Файл сервера не записался (место, права): «восстановлена не полностью» — а кто где ходит, пока не повторили."""
    b = api("GET", "backup")
    newer()
    f = [x for x in conf_files() if x.endswith("awg0.conf")]
    note(f"server files: {f}")
    for x in f:
        sh("chattr", "+i", x)
    kicks()
    t0 = time.time()
    try:
        r = api("POST", "restore", ALLB(b))
    except RuntimeError as e:
        r = str(e)
    finally:
        for x in f:
            sh("chattr", "-i", x)
    note(f"the answer: {mask(str(r))[:300]}")
    time.sleep(20)
    note(f"events: {evs_of(t0)[:8]}")
    vz, vy = bad(T.zo, NONE, t0), bad(T.ya, E1, t0)
    res(not vz, "a restore cut at the server's file: the newer Block client gets nowhere", span(vz))
    res(not vy, "a restore cut at the server's file: the newer client with an exit stays on it", span(vy))
    v = bad(T.iv, E1, t0) + bad(T.bo, NONE, t0)
    res(not v, "a restore cut: the clients of the copy — nothing past", span(v))
    t1 = time.time()
    api("POST", "restore", ALLB(b))
    res(settle(T.iv, E1, 120) is not None and settle(T.bo, NONE, 30) is not None, "the same copy again finishes it", evs_of(t1)[:4])
    v = bad(T.iv, E1, t1) + bad(T.bo, NONE, t1) + bad(T.zo, NONE, t1 + 8)
    res(not v, "the second restore: nothing past", span(v))
    older()
    kicks(False)


def killr():
    """Панель убита (kill -9) в случайный миг восстановления: что сказал следующий запуск, мимо ли кто, доводит ли повтор."""
    n = int(os.environ.get("N", "8")) * 2
    b = api("GET", "backup")
    was = shape(state())
    t = time.time()
    api("POST", "restore", ALLB(b))
    took = time.time() - t
    settle(T.iv, E1, 90)
    kicks()
    t0, said, marks, late = time.time(), collections.Counter(), [], []
    for i in range(n):
        a = Api()
        a("GET", "state")
        s0 = os.stat(f"{DIR}/data/state.json").st_ino
        th = threading.Thread(target=lambda a=a: a("POST", "restore", ALLB(b), quiet=True), daemon=True)
        p = panel_pid()
        t1 = time.time()
        th.start()
        if i % 2:           # сразу после записи настроек
            while os.stat(f"{DIR}/data/state.json").st_ino == s0 and time.time() - t1 < 20:
                time.sleep(0.0005)
            time.sleep(random.choice([0, 0.002, 0.01, 0.05, 0.3]))
        else:
            time.sleep(random.uniform(0.02, took * 1.1))
        if p:
            os.kill(p, signal.SIGKILL)
        time.sleep(0.05)
        left = os.path.exists(f"{DIR}/data/restoring")
        marks.append((round(time.time() - t1, 2), left))
        api.op = None
        time.sleep(1)
        late.append(up_again())
        time.sleep(3)
        k = [x[1] for x in evs_of(t1)]
        said["cut said" if "ev.restore_cut" in k else "not said"] += 1
        if left != ("ev.restore_cut" in k):
            note(f"blow {i}: the mark {left}, events {k}")
        api("POST", "restore", ALLB(b), quiet=True)
        if settle(T.iv, E1, 120) is None:
            res(False, f"blow {i}: the copy again — Ivan is not on his exit", tally(seen.of({d.tag for d in T.iv}, time.time() - 3)))
    v = bad(T.iv, E1, t0) + bad(T.bo, NONE, t0) + (bad(T.gl, GL, t0) if T.gl else [])
    res(not v, f"the panel killed ×{n} in the middle of a restore: nothing past", span(v))
    res(shape(state()) == was, "after all of them and the copy again: the clients are the same")
    note(f"a restore takes {took:.1f}s; blows (after s, the mark left): {marks}; {dict(said)}; back in {late} s")
    bad_json = [x for x in ("state.json", "traffic.json") if json.load(open(f"{DIR}/data/{x}")) is None]
    note(f"files: {bad_json}; left over: {[x for x in os.listdir(f'{DIR}/data') if '.tmp' in x or 'awgr-' in x]}")
    kicks(False)


def sect(b):
    return {k: (sorted(b[k]["files"]) if isinstance(b.get(k), dict) else None) for k in ("server", "server_wg", "server_socks")}


def dockr():
    """Что в копии, когда сервер остановлен, исчез, Docker молчит, панель только запустилась."""
    note(f"copy, all well: {sect(api('GET', 'backup'))}")
    full = sect(api("GET", "backup"))

    def look(what, tries=1):
        out = []
        for _ in range(tries):
            b = api("GET", "backup", quiet=True)
            out.append("no answer" if b is None else "whole" if sect(b) == full else str({k: v for k, v in sect(b).items() if v != full[k]}))
            time.sleep(0.5)
        c = collections.Counter(out)
        res(set(c) <= {"whole", "no answer"}, f"copy — {what}: whole", dict(c))
    # панель только запустилась: первые секунды
    sh("docker", "restart", "-t", "5", "awg-router")
    api.op = None
    look("the first 15 s of the panel", 30)
    time.sleep(5)
    if CONT:
        for how, off, on in (("the AmneziaWG container stopped by hand", ["docker", "stop", "-t", "2", IN_AWG], ["docker", "start", IN_AWG]), ("the AmneziaWG container killed", ["docker", "kill", IN_AWG], ["docker", "start", IN_AWG]),
                             ("the WireGuard container stopped", ["docker", "stop", "-t", "2", IN_WG], ["docker", "start", IN_WG])):
            sh(*off, check=False)
            look(how + ", at once", 6)
            time.sleep(8)
            look(how + ", 10 s later", 2)
            sh(*on, check=False)
            time.sleep(6)
    else:
        sh("systemctl", "stop", "awg-quick@awg0")
        look("the AmneziaWG service stopped", 4)
        sh("systemctl", "start", "awg-quick@awg0")
    wait_on()
    # Docker молчит: демон заморожен; панель жива — и панель запустилась при молчащем
    dp = sh("pidof", "dockerd").stdout.split()
    for p in dp:
        os.kill(int(p), signal.SIGSTOP)
    try:
        look("Docker silent, the panel was running", 3)
        time.sleep(30)
        look("Docker silent for 30 s", 2)
    finally:
        for p in dp:
            os.kill(int(p), signal.SIGCONT)
    time.sleep(5)
    # сокет Docker отвечает ошибкой, пока панель запускается: замораживаем сразу после её запуска
    sh("docker", "restart", "-t", "2", "awg-router")
    for p in dp:
        os.kill(int(p), signal.SIGSTOP)
    try:
        api.op = None
        t = up_again(60)
        note(f"the panel started with Docker silent: answers after {t}s; head {head()}")
        look("the panel started, Docker is silent", 4)
    finally:
        for p in dp:
            os.kill(int(p), signal.SIGCONT)
    api.op = None
    up_again()
    time.sleep(10)
    look("Docker is back")
    settle(T.iv, E1, 120)


def oldcopy():
    """Копия 1.26.0 (сделана в back) — на панель, где SOCKS5 включён «только из локальной сети»: серверы, порт, что сказано."""
    b = json.load(open(f"{W}/copy-126.json"))
    api("PUT", "server", {"socks": {"on": True, "accept": {"internet": True, "local": True}}, "confirm": True}, quiet=True)
    settle(T.iv, E1, 60)
    s = api("GET", "server")
    port = (s.get("socks") or {}).get("port")
    t0 = time.time()
    r = api("POST", "restore", {"backup": b, "server": False, "server_wg": False, "server_socks": False})
    time.sleep(8)
    got = api("GET", "state")["servers"]
    listen = bool(re.search(rf"[:.]{port}\s", sh("ss", "-Hltn").stdout))
    res(got.get("socks") == "on" and listen, "a copy of 1.26.0 leaves the SOCKS5 server as it was", f"servers {got}, the port listens {listen}, answer {mask(str(r))[:200]}, events {[x[1] for x in evs_of(t0)]}")
    v = bad(T.iv, E1, t0) + bad(T.bo, NONE, t0)
    res(not v, "meanwhile nothing past", span(v))
    api("PUT", "server", {"socks": {"on": True}, "confirm": True}, quiet=True)
    wait_on()
    settle(T.iv, E1, 60)


def lockr():
    """Отвечает ли панель, пока идёт восстановление."""
    b = api("GET", "backup")
    lat, done = [], threading.Event()

    def poll():
        a = Api()
        while not done.is_set():
            t = time.time()
            ok = a("GET", "state", quiet=True) is not None
            lat.append((round(time.time() - t, 2), ok))
            time.sleep(0.1)
    th = threading.Thread(target=poll)
    th.start()
    out = []
    for _ in range(3):
        t = time.time()
        api("POST", "restore", ALLB(b))
        out.append(round(time.time() - t, 1))
        settle(T.iv, E1, 90)
    done.set()
    th.join()
    w = max(lat)
    res(w[0] < 5 and all(ok for _, ok in lat), "the panel answers while a restore goes on", f"restores {out} s; the slowest answer of {len(lat)}: {w}; failed {sum(not ok for _, ok in lat)}")
    t0 = time.time()
    two = [threading.Thread(target=lambda: Api()("POST", "restore", ALLB(b), quiet=True)) for _ in range(2)]
    [x.start() for x in two]
    [x.join() for x in two]
    res(settle(T.iv, E1, 120) is not None and settle(T.bo, NONE, 30) is not None, "two restores at once", evc(t0))
    v = bad(T.iv, E1, t0) + bad(T.bo, NONE, t0)
    res(not v, "two restores at once: nothing past", span(v))

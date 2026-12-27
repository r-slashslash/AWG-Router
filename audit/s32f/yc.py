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


def pure26():
    """Копия, сделанная в 1.26.0, где 1.27.0 никогда не было (Я9.02): блоков других серверов в ней нет. SOCKS5 — «только из локальной сети»."""
    b = json.load(open(f"{W}/copy-127.json"))
    st = b["state"]
    for k in ("socks", "wg", "awg_on", "client_to_client", "rule_protos"):
        st["settings"].pop(k, None)
    for k in ("groups", "devices", "dial", "lhost"):
        st.pop(k, None)
    st["upgraded"] = ["rule_names", "client_bot", "bot_switch"]
    b.pop("server_wg", None)
    b.pop("server_socks", None)
    b["panel_version"] = "1.26.0"
    now = api("GET", "backup")
    api("PUT", "server", {"socks": {"on": True, "accept": {"internet": False, "local": True}}, "confirm": True}, quiet=True)
    time.sleep(6)
    s = api("GET", "server").get("socks") or {}
    note(f"before: servers {state()['servers']}, accept {s.get('accept')}")
    port = s.get("port")
    t0 = time.time()
    r = api("POST", "restore", {"backup": b, "server": False, "server_wg": False, "server_socks": False})
    time.sleep(10)
    got = state()["servers"]
    listen = bool(re.search(rf"[:.]{port}\s", sh("ss", "-Hltn").stdout)) if port else None
    s = api("GET", "server").get("socks") or {}
    res(got.get("socks") == "on", "a true copy of 1.26.0 leaves the SOCKS5 server on", f"servers {got}, listens {listen}, accept {s.get('accept')}, answer {mask(str(r))[:200]}, events {[x[1] for x in evs_of(t0)]}")
    api("PUT", "server", {"socks": {"on": True}, "confirm": True}, quiet=True)
    time.sleep(8)
    s = api("GET", "server").get("socks") or {}
    res(not (s.get("accept") or {}).get("internet", True), "switched on again it still takes only the local network", f"accept {s.get('accept')}")
    # выключенные здесь WireGuard и AmneziaWG
    api("PUT", "server", {"wg": {"on": False}, "confirm": True}, quiet=True)
    time.sleep(8)
    api("POST", "restore", {"backup": b, "server": False, "server_wg": False, "server_socks": False})
    time.sleep(10)
    got = state()["servers"]
    res(got.get("wg") == "off", "a true copy of 1.26.0 leaves the switched off WireGuard off", f"servers {got}")
    api("POST", "restore", ALLB(now))
    wait_on()
    settle(T.iv, E1, 120)


def lost():
    """state.json пропал, прежняя версия рядом (Я9.11): куда ходят «Блокировать» и свой выход после запуска панели."""
    d = f"{DIR}/data"
    kicks()
    sh("docker", "stop", "-t", "5", "awg-router")
    shutil.copy2(f"{d}/state.json", f"{W}/state.keep")
    shutil.copytree(f"{d}/texts", f"{W}/texts.keep", dirs_exist_ok=True)
    was = sorted(os.listdir(f"{d}/texts"))
    os.unlink(f"{d}/state.json")
    note(f"next to it: {sorted(x for x in os.listdir(d) if x.startswith('state'))}")
    t0 = time.time()
    sh("docker", "start", "awg-router")
    api.op = None
    up_again()
    time.sleep(20)
    vb, vi = bad(T.bo, NONE, t0), bad(T.iv, E1, t0)
    st = state()
    res(not vb and not vi, "state.json lost, its previous version next to it: Block and the own exit hold", f"Block: {span(vb)}; own exit: {span(vi)}; exits in the panel {len(st['upstreams'])}, events {[x[1] for x in evs_of(t0)][:6]}")
    sh("docker", "stop", "-t", "5", "awg-router")
    note(f"texts of the lists: were {len(was)}, now {len(os.listdir(f'{d}/texts')) if os.path.isdir(f'{d}/texts') else 0}; .bak now: exits {len(json.load(open(f'{d}/state.json.bak'))['upstreams']) if os.path.exists(f'{d}/state.json.bak') else None}")
    shutil.copy2(f"{W}/state.keep", f"{d}/state.json")
    shutil.copytree(f"{W}/texts.keep", f"{d}/texts", dirs_exist_ok=True)
    os.unlink(f"{W}/state.keep")
    sh("docker", "start", "awg-router")
    api.op = None
    up_again()
    res(settle(T.iv, E1, 120) is not None and settle(T.bo, NONE, 60) is not None, "the file is back: as before")
    kicks(False)


def killn():
    """Панель убита посреди восстановления, а клиенты Zoe и Yan новее копии (Я9.03)."""
    n = int(os.environ.get("N", "8"))
    rows = []
    for i in range(n):
        b = api("GET", "backup")
        newer()
        s0 = os.stat(f"{DIR}/data/state.json").st_ino
        a = Api()
        a("GET", "state")
        p = panel_pid()
        t0 = time.time()
        th = threading.Thread(target=lambda a=a, b=b: a("POST", "restore", ALLB(b), quiet=True), daemon=True)
        th.start()
        while os.stat(f"{DIR}/data/state.json").st_ino == s0 and time.time() - t0 < 20:
            time.sleep(0.0005)
        gap = [0, 0.005, 0.02, 0.05, 0.1, 0.2, 0.3, 0.45][i % 8]
        time.sleep(gap)
        if p:
            os.kill(p, signal.SIGKILL)
        api.op = None
        time.sleep(1)
        up_again()
        time.sleep(12)
        there = [c["name"] for c in state()["clients"] if c["name"].startswith(("Zoe", "Yan"))]
        vz, vy = bad(T.zo, NONE, t0), bad(T.ya, E1, t0)
        rows.append((gap, len(there), len(vz), len(vy), "ev.restore_cut" in [x[1] for x in evs_of(t0)]))
        try:
            api("POST", "restore", ALLB(b))
        except RuntimeError as e:
            note(f"the copy again: {mask(str(e))[:200]}")
        settle(T.iv, E1, 120)
        older()
    res(not [r for r in rows if r[2] or r[3]], f"the panel killed ×{n} midway, newer clients hold", f"(after s, still on the server, Block past, exit past, said): {rows}")


def after(ve, what):
    """Возврат на 1.26.0 без «стука»: через сколько телефон с выходом снова ходит, откуда приходил до этого."""
    t = time.time()
    rc = update(os.environ["FROM_URL"], "bal-back")
    t1 = time.time()
    ok = settle(ve[:1], W_("E1", "E2"), 120)
    for i in range(0 if ok is not None else 6):
        now = time.time()
        note(f"{what} +{round(now - t1)}s: Vera {tally(seen.of({ve[0].tag}, now - 5))[:160]}; Ivan {tally(seen.of({T.iv[0].tag}, now - 5))[:160]}; Petya {tally(seen.of({T.pe[0].tag}, now - 5))[:120]}; "
             f"health {[(u['name'], (u.get('health') or {}).get('state')) for u in state()['upstreams']]}")
        time.sleep(10)
    v = bad(ve[:1], W_("E1", "E2"), t)
    res(rc == 0 and ok is not None and not v, f"1.26.0, {what}: the phone of Vera by one of her exits, never past", f"rc {rc}, settled {ok}s, {span(v)}")


def bal26b():
    """То же без падения выхода перед возвратом."""
    api("PUT", f"upstreams/{T.e2.uid}", {"fallback": "direct"})
    time.sleep(3)
    settle(T.ve, W_("E1", "E2"), 60)
    after(T.ve, "nothing before")
    rc = update(os.environ["TO_URL"], "balb-forward")
    wait_on()
    res(rc == 0 and settle(T.ve, W_("E1", "E2"), 180) is not None, "forward again", rc)


def bal26():
    """1.26.0: у клиента своя балансировка и «Блокировать», у обоих выходов резерв «Напрямую»; выход упал (Я9.05). Контроль — 1.27.0."""
    api("PUT", f"upstreams/{T.e2.uid}", {"fallback": "direct"})
    time.sleep(3)
    ve = T.ve
    res(settle(ve, W_("E1", "E2"), 60) is not None, "Vera by her balancing")
    def fall(what):
        now = {e[3] for e in seen.of({d.tag for d in ve}, time.time() - 4)}
        if len(now) != 1:
            return res(False, f"{what}: one exit before the fall", now)
        a = T.e1 if now == {"E1"} else T.e2
        for d in ve:
            d.kick()
        t = time.time()
        a.link(False)
        time.sleep(300)
        v = bad(ve, W_("E1", "E2"), t)
        st = state()
        note(f"{what}: health {[(u['name'], (u.get('health') or {}).get('state'), u.get('fallback')) for u in st['upstreams']]}; the last seconds {tally(seen.of({d.tag for d in ve}, time.time() - 5))[:200]}; policy {[c.get('policy') for c in st['clients'] if c['public_key'] == ve[0].key]}")
        res(not v, f"{what}: {'E1' if a.n == 1 else 'E2'} down, the other one is up — never past", span(v))
        a.link(True)
        for d in ve:
            d.kick(False)
        settle(ve, W_("E1", "E2"), 120)
    fall("1.27.0")
    after(ve, "after the fall")
    ve = ve[:1]
    fall("1.26.0")
    rc = update(os.environ["TO_URL"], "bal-forward")
    wait_on()
    res(rc == 0 and settle(T.ve, W_("E1", "E2"), 180) is not None, "forward again: both devices by the balancing", rc)
    api("PUT", f"upstreams/{T.e2.uid}", {"fallback": "block"})


def ct(ip):
    """Записи conntrack «звонка» этого устройства (UDP 5353) в сети сервера: куда подменён адрес."""
    pre = [] if not CONT else ["nsenter", "-t", str(pid_of(IN_AWG) or 0), "-n"]
    out = []
    for ln in sh(*pre, "cat", "/proc/net/nf_conntrack", check=False).stdout.splitlines():
        if f"src={ip} " in ln and "dport=5353" in ln and "udp" in ln:
            d = re.findall(r"(src|dst|sport|dport)=(\S+)", ln)
            back = dict(d[4:8]).get("dst", "?")
            out.append(f"sport {dict(d[:4]).get('sport')} to {dict(d[:4]).get('dst')} snat {back} {'UNREPLIED' if 'UNREPLIED' in ln else ''} mark {re.findall(r'mark=(\\d+)', ln)}")
    return out[:6]


def watch(what, secs=60):
    """Ivan (свой выход E1) и Vera (балансировка): через сколько ходит каждый вид, что с «звонком»."""
    a = settle(T.iv[:2], E1, secs)
    b = settle(T.ve, W_("E1", "E2"), 20 if a is None else secs)
    now = time.time()
    ips = {d.tag: re.search(r"^Address *= *([0-9.]+)", d.conf, re.M).group(1) for d in (T.iv[0], T.iv[1], T.ve[0])}
    note(f"{what}: Ivan {tally(seen.of({d.tag for d in T.iv[:2]}, now - 5))[:330]}; Vera {tally(seen.of({d.tag for d in T.ve}, now - 5))[:330]}; health {[(u['name'], (u.get('health') or {}).get('state')) for u in state()['upstreams']]}")
    for t, i in ips.items():
        note(f"{what}: conntrack of {t}: {ct(i)}")
    res(a is not None, f"{what}: Ivan's phone and router on E1, every kind, the call too", f"{a}s")
    res(b is not None, f"{what}: Vera's devices on one of her exits, every kind, the call too", f"{b}s")


def udpback():
    """Звонок (одно долгое UDP) у клиента со своим выходом и у балансировки: выход упал и вернулся; потом возврат на 1.26.0 и вперёд."""
    sh("sysctl", "-qw", "net.netfilter.nf_conntrack_acct=1", check=False)
    api("PUT", f"upstreams/{T.e2.uid}", {"fallback": "direct"})
    time.sleep(3)
    watch("1.27.0, before")
    for i in range(2):
        T.e1.link(False)
        time.sleep(230)
        note(f"1.27.0, E1 is down, {i + 1}: Ivan {tally(seen.of({d.tag for d in T.iv[:2]}, time.time() - 5))[:300]}")
        T.e1.link(True)
        time.sleep(15)
        watch(f"1.27.0, E1 is back, {i + 1}", 90)
    rc = update(os.environ["FROM_URL"], "udp-back")
    watch("1.26.0 after the rollback", 60)
    rc = update(os.environ["TO_URL"], "udp-forward")
    wait_on()
    watch("1.27.0 again", 90)

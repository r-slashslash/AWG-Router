# ВРЕМЕННЫЕ сценарии исправлений Я, чат 1г: Docker и контейнер маршрутизатора (исполняется в dv.py; помощники — yb.py)

def nets_of(c):
    """{сеть: выданный адрес} контейнера."""
    r = sh("docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", c, check=False).stdout.strip()
    return {k: v.get("IPAddress") for k, v in (json.loads(r) if r else {}).items()}


def link_lab():
    return sh("docker", "network", "inspect", "-f", '{{.Driver}} label=[{{index .Labels "awg-router"}}] {{range $k, $v := .Containers}}{{$v.Name}} {{end}}', "awgr-link", check=False).stdout.strip()


def linkx():
    """Адрес входа в связи занят чужим контейнером: остальные серверы не замечают; панель говорит; вернулось само, как адрес освободился."""
    if not CONT:
        return note("container mode only")
    kind, base = link_()
    if kind == "veth":
        return note("no Docker network")
    kicks()
    img = sh("docker", "inspect", "-f", "{{.Config.Image}}", RT).stdout.strip()
    for proto, c, n, key in (("awg", IN_AWG, 3, "ev.guard_closed"), ("wg", IN_WG, 4, "ev.guard_closed_wg"), ("socks", "awg-router-socks", 5, "ev.guard_closed_socks")):
        settle(T.iv, E1, 60)
        mine, rest = [d for d in T.iv if d.proto == proto], [d for d in T.iv if d.proto != proto]
        t0 = time.time()
        sh("docker", "network", "disconnect", "-f", "awgr-link", c)
        r = sh("docker", "run", "-d", "--name", "ya-thief", "--network", "awgr-link", "--ip", str(base + n), "--entrypoint", "sleep", img, "600", check=False)
        note(f"{proto}: thief rc {r.returncode} {(r.stderr or '')[-120:]}")
        time.sleep(45)
        h, t1 = head(), time.time()
        e = evs_of(t0)
        g = gap([d.tag for d in rest], t0, t1)
        res(max(g.values()) < 6, f"the {proto} input can't join the link for 45 s: clients of the other servers notice nothing", f"longest gaps {g}; {views(rest, t1 - 3)}")
        bad_ = [x for x in e if x[2] in ("error", "warn")]
        res(1 <= len(bad_) <= 3 and max(collections.Counter(x[1] for x in bad_).values()) == 1, f"the {proto} input can't join the link: said, and once", f"{[(x[0], x[1], x[3][:170]) for x in bad_]}")
        res((h.get("servers") or {}).get(proto) == "down", f"the {proto} input can't join the link: the header says it doesn't work", f"{h}; its nets {nets_of(c)}")
        v = past_all(t0)
        res(not v and not seen.of({d.tag for d in mine}, t0 + 5, t1), f"the {proto} input can't join the link: nothing past, its own clients have nothing", f"{span(v)}; {views(mine, t0 + 5)}")
        sh("docker", "rm", "-f", "ya-thief", check=False)
        t2 = time.time()
        a = settle(mine, E1, 90)
        h = head()
        res(a is not None and a < 25, f"the {proto} input: back by itself after the address is free", f"{a}s; nets {nets_of(c)}; head {h}; events {[x[:2] for x in evs_of(t0)][-6:]}")
        if a is None:
            sh("docker", "restart", "-t", "1", c, check=False)
            note(f"{proto}: restarted by hand: {settle(mine, E1, 90)}s")
        time.sleep(12)
        res(head().get("servers") == {"awg": "on", "wg": "on", "socks": "on"}, f"the {proto} input: the header is green again", f"{head()}; {time.time() - t2:.0f}s")
        n0 = sh("docker", "logs", "--since", "10s", "awg-router", check=False)
        note(f"{proto}: after it the panel's log: {len((n0.stdout + n0.stderr).splitlines())} lines in 10 s")
    kicks(False)


def bridgex():
    """Маршрутизатор без bridge: по факту — каждый раз сам, правила и туннели живы (контейнер тот же), нигде мимо."""
    if not CONT:
        return note("container mode only")
    kicks()
    pid, t00 = pid_of(RT), time.time()
    for i in range(4):
        t0 = time.time()
        sh("docker", "network", "disconnect", "-f", "bridge", RT)
        if i == 3:
            sh("docker", "stop", "-t", "1", RT)                      # и остановлен без него
        a, b = settle(T.iv, E1, 60), settle(T.pe, D, 30)
        res(a is not None and b is not None and not past_all(t0), f"the router out of its bridge, time {i + 1}: back by itself, nothing past",
            f"exit {a}s, Direct {b}s after; {span(past_all(t0))}; nets {nets_of(RT)}; default {inns(RT, 'ip', 'route', 'show', 'default').stdout.strip()}; events {evc(t0)}; head {head()}")
        if i == 2:
            res(pid_of(RT) == pid, "the same router all the time: its tunnels were not made again", f"{pid} {pid_of(RT)}")
        time.sleep(3)
    res(not past_all(t00), "the router out of its bridge: nothing past in all this time", span(past_all(t00)))
    kicks(False)


def uninst(log):
    r = subprocess.run(["sh", "-c", f"printf 'yes\\n2\\n2\\n' | timeout 900 script -qec 'awg-router uninstall' /dev/null >{log} 2>&1"])
    left = sh("sh", "-c", "docker ps -a --format '{{.Names}}'; ls -d /opt/awg-router 2>/dev/null; true", check=False).stdout.split()
    return r.returncode, left


def his_there(what):
    r = sh("docker", "exec", "his", "ip", "-o", "-4", "addr", check=False).stdout
    ok = "10.200." in r and "his" in link_lab() and "label=[]" in link_lab()
    res(ok, f"{what}: the person's network «awgr-link» and his container in it are as they were", f"{link_lab()}; {[x.split()[3] for x in r.splitlines()]}")


def his_make(img="alpine:3.22"):
    sh("docker", "network", "create", "--subnet", "10.200.0.0/16", "awgr-link")
    sh("docker", "run", "-d", "--name", "his", "--network", "awgr-link", "--restart", "always", "--entrypoint", "sleep", img, "100000")


def clockx():
    """Часы сервера перевели назад на час, когда срок уже отсчитан: сервер без интерфейса и пересылка хоста — в свой срок. Последним: метки времени
    стенда после него не верны."""
    mono = time.monotonic
    sh("timedatectl", "set-ntp", "false", check=False)

    def wait(ok, secs):
        t = mono()
        while mono() - t < secs:
            if ok():
                return round(mono() - t)
            time.sleep(1)
    kicks(False)
    if CONT:
        for c, i, stamp in ((IN_WG, "awgw0", "WireGuard"), (IN_AWG, "awg0", "AmneziaWG")):
            old = pid_of(c)
            inns(c, "ip", "link", "del", i)
            time.sleep(12)                          # панель увидела пропажу и отсчитывает срок
            sh("date", "-s", "-1 hour")
            try:
                a = wait(lambda: pid_of(c) not in (0, old), 150)
                res(a is not None, f"the {stamp} interface is gone and the clock went an hour back: the panel starts the server in its time", f"{a}s")
                a = wait(lambda: head().get("servers") == {"awg": "on", "wg": "on", "socks": "on"}, 60)
                res(a is not None, f"… {stamp} works again", f"{a}s; {head()}")
            finally:
                sh("date", "-s", "+1 hour")
            time.sleep(15)
        return
    rules = [x for x in sh("iptables", "-w", "-S", "FORWARD").stdout.splitlines() if " awg0 " in x or x.endswith(" awg0")]
    note(f"the forwarding of the service: {rules}")
    time.sleep(65)
    sh("date", "-s", "-1 hour")
    try:
        for x in rules:
            sh("iptables", "-w", "-D", *x.split()[1:], check=False)
        have = lambda: set(rules) <= set(sh("iptables", "-w", "-S", "FORWARD").stdout.splitlines())  # noqa: E731
        res(bool(rules) and not have(), "the forwarding rules are taken away")
        a = wait(have, 150)
        res(a is not None, "the clock went an hour back: the forwarding of the host's server is put back in its time", f"{a}s")
    finally:
        sh("date", "-s", "+1 hour")


def hisx():
    """Чужая сеть Docker с именем связи: рядом с работающей панелью (запасная связь veth) или до установки; удаление панели её не трогает.
    Последним: панель удаляется."""
    if not CONT:
        return note("container mode only")
    kind, _ = link_()
    arc = "/root/dv-arc"
    if kind == "veth":
        kicks()
        t0 = time.time()
        his_make()
        time.sleep(25)
        sh("docker", "restart", "-t", "5", "awg-router")
        a = settle(T.iv, E1, 60)
        time.sleep(15)
        h = head()
        res(a is not None and not h.get("error") and not h.get("target") and not past_all(t0), "a veth link: a foreign network with the link's name disturbs nothing", f"{a}s; head {h}; {span(past_all(t0))}; events {evc(t0)}")
        his_there("next to the working panel")
        kicks(False)
        rc, left = uninst("/root/un1.log")
        res("awg-router" not in left and "awg-router-net" not in left, f"the panel is removed (rc {rc})", f"{left}")
        his_there("after the removal of the panel")
        return
    kicks(False)
    rc, left = uninst("/root/un1.log")
    res("awg-router-net" not in left and not link_lab(), f"the panel is removed with its own link network (rc {rc})", f"{left}; [{link_lab()}]")
    his_make()
    os.makedirs(DIR, exist_ok=True)
    sh("tar", "-xzf", f"{arc}/branch.tgz", "--strip-components=1", "-C", DIR)
    e = {**os.environ, "AWGR_INSTALL": "container", "AWGR_ACCESS": "ssh", "AWGR_ENGINE": "go"}

    def inst(n):
        with open(f"/root/{n}.log", "w") as f:
            r = subprocess.run(["bash", f"{DIR}/install.sh"], stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT, env=e, timeout=1500)
        t = re.sub(r"\x1b\[[0-9;]*m", "", open(f"/root/{n}.log").read())
        return r.returncode, [mask(x.strip()) for x in t.splitlines() if "awgr-link" in x or "sys." in x or "Traceback" in x or "WARN" in x or "✗" in x or "!" in x[:3]][-8:]
    rc, said = inst("in1")
    log = sh("tail", "-n", "1", f"{DIR}/data/router.log", check=False).stdout.strip()
    time.sleep(8)
    try:
        t = (Api()("GET", "state") or {}).get("target_error")
    except Exception as x:  # noqa: BLE001
        t = f"{type(x).__name__} {x}"
    res(rc == 0 and "exists but is not the panel's" in log and isinstance(t, dict) and t.get("$t") == "sys.link_foreign",
        "an installation next to the person's network of this name: the header says it in words, and so does the installer's log", f"rc {rc}; header {t}; log «{log}»; {said}")
    his_there("after that installation")
    rc, left = uninst("/root/un2.log")
    res("awg-router" not in left and "awg-router-net" not in left, f"… and removed again (rc {rc})", f"{left}")
    his_there("after the removal of the panel")
    sh("docker", "rm", "-f", "his")
    sh("docker", "network", "rm", "awgr-link")
    os.makedirs(DIR, exist_ok=True)
    sh("tar", "-xzf", f"{arc}/branch.tgz", "--strip-components=1", "-C", DIR)
    rc, said = inst("in2")
    res(rc == 0 and "label=[link]" in link_lab() and "awg-router-net" in link_lab(), "the person's network is gone: a new installation works", f"rc {rc}; {said[-3:]}; {link_lab()}")


_helpers = helpers


def helpers(*names):
    """pgrep принимал «-m app» за ключ и не находил никого: midf не замораживал панель ни у проверки Я, ни здесь."""
    return _helpers(*["app[.]main" if x == "-m app" else x for x in names])


def midawg():
    """Как midf, только вход AmneziaWG и чаще: что говорит панель, когда процесс умер до списка клиентов."""
    kicks()
    main_ = [p for p in helpers("-m app") if "python" in open(f"/proc/{p}/comm").read()]
    t0, hits, dead = time.time(), 150, []
    for _ in range(hits):
        t = time.time()
        old = pid_of(IN_AWG)
        threading.Thread(target=lambda: Api()("POST", "reapply", {}, quiet=True), daemon=True).start()
        time.sleep(random.uniform(0.02, 0.16))
        for p in main_:
            os.kill(p, signal.SIGSTOP)
        sh("docker", "restart", "-t", "1", IN_AWG, timeout=60)
        for p in main_:
            os.kill(p, signal.SIGCONT)
        settle(T.iv, E1, 40)
        time.sleep(max(0.2, 4 - (time.time() - t)))
        dead.append(old)
    e = evc(t0)
    note(f"{hits} blows, frozen {main_}: {e}")
    log = sh("sh", "-c", f"docker logs --since {int(time.time() - t0) + 1}s awg-router 2>&1 | grep -v 'GET\\|POST'").stdout.splitlines()
    for i, x in enumerate(log):
        if "target_lost" in x or "Traceback" in x:
            print("LOG", mask(" | ".join(log[max(0, i - 6):i + 8]))[:3000], flush=True)
    res(not past_all(t0), "nothing past", span(past_all(t0)))
    kicks(False)

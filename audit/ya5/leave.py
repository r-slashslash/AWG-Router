# часть pa.py: каждый уход панели — что работает и что осталось на сервере (свои порты, адрес, поставленный панелью, его сеть Docker, ip rule)
def left():
    t = sh("nft", "list", "tables").stdout
    fw = sh("sh", "-c", "iptables-save; ip6tables-save", check=False).stdout
    return {"nft": sorted(x.split()[-1] for x in t.splitlines() if "awgr" in x), "address": here(A3), "nets": zz(),
            "rules": [ln.strip() for ln in sh("ip", "rule", "show").stdout.splitlines() if not re.match(r"(0|32766|32767):", ln)],
            "tables": sorted(set(re.findall(r"table (2[0-9]{3}|1[0-9]{4})\b", sh("ip", "route", "show", "table", "all").stdout))),
            "iptables": sorted(set(re.findall(r"awgr[\w-]*|awg0|awgw0", fw))),
            "containers": sorted(sh("docker", "ps", "-a", "--format", "{{.Names}}={{.State}}").stdout.split()),
            "dir": os.path.exists(DIR), "addrs.json": os.path.exists(f"{DIR}/data/addrs.json")}


def cmd(name, *c, env_=None, inp=None, timeout=1500):
    t = time.time()
    if inp is not None:
        r = subprocess.run(["script", "-qec", " ".join(c), "/dev/null"], input=inp, capture_output=True, text=True, timeout=timeout, env={**os.environ, **(env_ or {})})
    else:
        r = subprocess.run(list(c), stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, env={**os.environ, **(env_ or {})})
    log = r.stdout + r.stderr
    open(f"{W}/{name}.log", "w").write(log)
    for k in ("PANEL_PASSWORD", "PANEL_BASE_PATH"):
        if os.path.exists(f"{DIR}/.env") and len(env(k)) > 5:
            print(f"::add-mask::{env(k)}")
    if r.returncode:
        print(mask("\n".join(x for x in log.splitlines()[-25:] if "assword" not in x and "http" not in x)))
    say(name, "rc", r.returncode, f"{time.time() - t:.0f}s")
    return r.returncode


def setup5():
    prov()
    api("PUT", "server", {"client_host": MAIN, "wg": {"client_host": MAIN}, "confirm": True})
    P5 = {A2: {"awg": 443, "wg": 8443}, MAIN: {"awg": 4443}, DOM: {"wg": 2444}}
    say("own ports:", own(P5, {A2: [KA, KW]}), "s")
    api("PUT", "server", {"out_hosts": [A3], "confirm": True})
    say("the address works:", wait(lambda: (addr_of_view(A3) or {}).get("state") == "ok", 90), "s")
    api("PUT", f"clients/{q(CA)}", {"outbound": "direct@" + A3})


def check(name, a3=True, own_=True):
    """Свои порты и адрес — по-настоящему: конфиг панели как он есть."""
    global op
    op = None
    e0 = time.time()
    for _ in range(40):
        try:
            s = S()
            if s["servers"].get("awg") == "on" and s["servers"].get("wg") == "on":
                break
        except Exception:  # noqa: BLE001
            pass
        time.sleep(2)
    k = wait(lambda: len(mine()) == 4 and (addr_of_view(A3) or {}).get("state") == "ok", 90, 1)
    c, w = Cli(conf_of(KA)), Cli(conf_of(KW))
    wa, ww = Walk(c, "k" + str(Cli.n)), Walk(w, "k" + str(Cli.n) + "w")
    got = [c.ep == (A2, 443) and wa.ready(30, A3) is not None, w.ep == (A2, 8443) and ww.ready(30, MAIN) is not None]
    res(got, [True, True], f"{name}: both own ports and the second outgoing address work", mask(f"servers {time.time() - e0:.0f}s, ports and address {k}s; {mine()} {addr_of_view(A3)} {left()}"))
    for z in (wa, ww):
        z.stop()
    c.down(), w.down()


def stops():
    """Остановлена, убита, «Вернуть всё напрямую» — таблица и клиенты на своих портах."""
    c = Cli(conf_of(KA))
    w = Walk(c, "s")
    w.ready()
    for what, restore, act in (("stopped", False, ["stop", "-t", "10"]), ("killed", False, ["kill", "-s", "KILL"]), ("stopped with «Send everything direct»", True, ["stop", "-t", "10"])):
        api("PUT", "settings", {"on_stop": "restore" if restore else "keep"})
        time.sleep(12)
        t0 = time.time()
        before = mine()
        sh("docker", *act, "awg-router", timeout=90)
        time.sleep(20)
        n = Cli(conf0[KA])
        up_ = n.up(20)
        n.down()
        res([mine() == before, up_, [v for v in w.gaps(t0 + 12)["n"] if v[1] > 5]], [True, True, []], f"the panel is {what}: own ports stand, a new and an old client are connected",
            mask(f"{w.tally(t0)} gaps {w.gaps(t0)}"))
        sh("docker", "start", "awg-router", timeout=90)
        time.sleep(30)
    api("PUT", "settings", {"on_stop": "keep"})
    w.stop()
    c.down()


def leave():
    global conf0
    setup5()
    conf0 = {KA: conf_of(KA), KW: conf_of(KW)}
    check("before")
    say("what is there:", left())
    stops()
    if MODE == "container":
        rc = cmd("to-host", "awg-router", "reconfigure", env_={"AWGR_MODE": "host", "AWGR_MOVE": "yes", "AWGR_ACCESS": "ssh", "AWGR_ENGINE": "go"})
        globals()["MODE"] = "host"
        time.sleep(25)
        check("container → host")
        l1 = left()
        res([rc, l1["nets"]], [0, []], "container → host: the outgoing address's Docker network is gone", mask(json.dumps(l1)))
        rc = cmd("to-container", "awg-router", "reconfigure", env_={"AWGR_MODE": "container", "AWGR_ACCESS": "ssh"})
        globals()["MODE"] = "container"
        time.sleep(25)
        check("host → container")
        l2 = left()
        res([rc, l2["rules"], l2["tables"]], [0, [], []], "host → container: no ip rule and route table of the outgoing address left on the host", mask(json.dumps(l2)))
    # удаление «оставить сервер и настройки»
    rc = cmd("un-keep", "awg-router uninstall", inp="yes\n1\n1\n")
    l3 = left()
    c = Cli(conf0[KA], A2, PORTS["awg"])
    ok = c.up(25)
    c.down()
    c = Cli(conf0[KA])
    was = c.up(12)
    c.down()
    res([rc, ok, was, l3["address"], l3["nets"], "awgr_in" in l3["nft"], l3["rules"]], [0, True, False, False, [], False, []], "uninstall, «keep the server»: the server works at its port, own ports, the address and its network are gone", mask(json.dumps(l3)))
    # поставили снова поверх оставленного
    rc = cmd("again", "bash", "-c", f"mkdir -p {DIR} && tar -xzf /root/dv-arc/branch.tgz --strip-components=1 -C {DIR} && AWGR_ACCESS=ssh AWGR_ENGINE=go bash {DIR}/install.sh")
    time.sleep(20)
    check("installed again over what was kept")
    # образа панели нет: удаление без её модуля
    sh("docker", "rm", "-f", "awg-router")
    for i in sh("docker", "images", "--format", "{{.Repository}}:{{.Tag}} {{.ID}}").stdout.splitlines():
        if "awg-router" in i or "awgr" in i:
            sh("docker", "rmi", "-f", i.split()[1], check=False)
    rc = cmd("un-noimage", "awg-router uninstall", inp="yes\n2\n2\n")
    l4 = left()
    res([l4["address"], l4["nets"], l4["nft"]], [False, [], []], "uninstall «Remove everything» without the panel's image: the address, its network and tables are gone", mask(f"rc {rc} " + json.dumps(l4)))


def back26():
    """Откат на 1.26.0 и снова вперёд со своими портами и вторым исходящим адресом (установка — обновлением с 1.26.0)."""
    global conf0
    setup5()
    conf0 = {KA: conf_of(KA), KW: conf_of(KW)}
    check("before")
    A = "/root/dv-arc"
    rc = cmd("back", "awg-router", "update", env_={"AWGR_SRC_URL": f"file://{A}/from.tgz"})
    global op
    op = None
    time.sleep(25)
    v = S()["version"]["current"]
    l1 = left()
    c = Cli(conf0[KA], A2, PORTS["awg"])
    ok = c.up(25)
    w = Walk(c, "b26")
    a3 = w.ready(40, A3)
    w.stop()
    c.down()
    c = Cli(conf0[KA])
    was = c.up(12)
    c.down()
    e = re.search(r"^Endpoint *= *(\S+)", conf_of(KA), re.M).group(1)
    res([rc, v, "awgr_in" in l1["nft"], ok, was, a3 is not None, e], [0, "1.26.0", False, True, False, True, f"{A2}:{PORTS['awg']}"], "the rollback to 1.26.0: no table, the server's port at the second address works, «Direct — address» too, the config has the server's port", mask(json.dumps(l1)))
    rc = cmd("forward", "awg-router", "update", env_={"AWGR_SRC_URL": f"file://{A}/branch.tgz"})
    op = None
    time.sleep(25)
    check("forward again")
    for _ in range(3):
        rc = cmd("again-back", "awg-router", "update", env_={"AWGR_SRC_URL": f"file://{A}/from.tgz"})
        op = None
        time.sleep(20)
        api("PUT", "server", {"extra_hosts": [], "confirm": True})      # адрес убран в 1.26.0
        time.sleep(3)
        rc = cmd("again-forward", "awg-router", "update", env_={"AWGR_SRC_URL": f"file://{A}/branch.tgz"})
        op = None
        time.sleep(25)
        res([rc, [e for e in mine() if e.startswith("awg ")], (S()["hosts"]["ports"].get(A2) or {}).get("awg")], [0, [], None], "the address was removed in 1.26.0: its AmneziaWG port didn't come back", mask(str(mine())))
        break


GROUPS.update({"leave": leave, "back26": back26})

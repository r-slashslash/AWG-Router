# часть pa.py: исходящие адреса — «Напрямую — адрес», которого в системе не было, у настоящего (в сети prov) провайдера
def prov():
    gw = json.loads(sh("ip", "-j", "-4", "route", "show", "default").stdout)[0]["gateway"]
    mac = re.search(r"lladdr (\S+)", sh("ip", "neigh", "show", gw, "dev", WAN).stdout).group(1)
    sh("ip", "netns", "add", "prov")
    sh("ip", "link", "add", "pvh", "type", "veth", "peer", "name", "pvn", "netns", "prov")
    sh("ip", "link", "add", "puh", "type", "veth", "peer", "name", "pun", "netns", "prov")
    nx("prov", "ip", "link", "set", "pvn", "address", mac)
    hw = "02:5a:00:00:00:51"        # свой: udev меняет адрес новой карты через миг после создания
    sh("ip", "link", "set", "pvh", "address", hw)
    sh("ip", "addr", "add", "10.251.0.1/30", "dev", "puh")
    nx("prov", "ip", "addr", "add", "10.251.0.2/30", "dev", "pun")
    nx("prov", "ip", "addr", "add", "203.0.113.250/32", "dev", "pvn")
    for x in ("pvh", "puh"):
        sh("ip", "link", "set", x, "up")
        sh("sysctl", "-qw", f"net.ipv4.conf.{x}.rp_filter=0")
    for x in ("lo", "pvn", "pun"):
        nx("prov", "ip", "link", "set", x, "up")
    nx("prov", "sh", "-c", "for f in all default pvn pun; do echo 0 > /proc/sys/net/ipv4/conf/$f/rp_filter; done; echo 1 > /proc/sys/net/ipv4/ip_forward")
    nx("prov", "ip", "route", "add", "default", "via", "10.251.0.1", "dev", "pun")
    for a in (A3, A4, A5, *WIDE):
        nx("prov", "ip", "route", "add", a + "/32", "dev", "pvn")
        nx("prov", "ip", "neigh", "add", a, "lladdr", hw, "dev", "pvn", "nud", "permanent")
    nx("prov", "nft", "-f", "-", inp=f"table ip p {{\n counter own {{\n }}\n counter alien {{\n }}\n chain f {{\n  type filter hook forward priority 0;\n  iifname \"pvn\" ip saddr != {{ {", ".join([A3, A4, A5, *WIDE])} }} counter name \"alien\" drop\n"
       "  iifname \"pvn\" tcp dport 443 counter name \"own\"\n }\n chain cut {\n  type filter hook forward priority -10;\n }\n chain n {\n  type nat hook postrouting priority 100;\n  oifname \"pun\" masquerade\n }\n}\n")
    sh("tc", "qdisc", "add", "dev", "pvh", "clsact")
    sh("tc", "filter", "add", "dev", "pvh", "ingress", "protocol", "ip", "u32", "match", "u32", "0", "0", "action", "mirred", "ingress", "redirect", "dev", WAN)
    sh("nft", "-f", "-", inp=f"table ip prn {{\n chain n {{\n  type nat hook postrouting priority 90;\n  ip saddr 10.251.0.0/30 oifname \"{WAN}\" masquerade\n }}\n}}\n")
    for d in ("-s", "-d"):
        sh("iptables", "-I", "FORWARD", "1", d, "10.251.0.0/30", "-j", "ACCEPT")
    egress(True)
    # прибор: с адреса, поставленного руками, интернет есть — тем же путём, каким его проверяет панель
    sh("ip", "addr", "add", A5 + "/32", "dev", WAN)
    ok = sh("curl", "-sS", "-m", "8", "--interface", A5, "-o", "/dev/null", "-w", "%{http_code}", "https://1.1.1.1/cdn-cgi/trace", check=False)
    say("the hoster of the stand: from a second address by hand —", ok.stdout, ok.stderr.strip()[:200], "|", nx("prov", "nft", "list", "ruleset").stdout.count("packets"), nx("prov", "ip", "neigh").stdout.strip()[:200])
    if ok.stdout != "200":
        print(mask(sh("sh", "-c", "ip -d link show pvh; tc -s filter show dev pvh ingress; nft list table netdev st; iptables -S FORWARD | head -5; conntrack -L 2>/dev/null | grep -E '198.51.100|10.251' | head").stdout))
        print(mask(nx("prov", "sh", "-c", "ip -s link; nft list ruleset; ip route").stdout)[:2500])
    sh("ip", "addr", "del", A5 + "/32", "dev", WAN)


def pown():
    return int(re.search(r"packets (\d+)", nx("prov", "nft", "list", "counter", "ip", "p", "own").stdout).group(1))


def cut(on):
    nx("prov", "nft", "-f", "-", inp="flush chain ip p cut\n" + ("add rule ip p cut drop\n" if on else ""))


def wait(f, secs, step=0.3):
    t = time.time()
    while time.time() - t < secs:
        if f():
            return round(time.time() - t, 1)
        time.sleep(step)
    return None


def rt_ns():
    return ["nsenter", "-t", sh("docker", "inspect", "-f", "{{.State.Pid}}", "awg-router-net").stdout.strip(), "-n"] if MODE == "container" else []


def zz():
    return sorted(sh("docker", "network", "ls", "--format", "{{.Name}}").stdout.split()) and [x for x in sh("docker", "network", "ls", "--format", "{{.Name}}").stdout.split() if x.startswith("zz-awgr")]


def paths5(wa, ww, t0, name, detail="", back=60, want_a=A3, want_w=None):
    """Что было с t0: клиент адреса ни разу не вышел с адреса системы, второй — ни разу с A3; связь вернулась."""
    want_w = want_w or MAIN
    a = wa.ready(back, want_a)
    w = ww.ready(back, want_w)
    ta, tw = wa.tally(t0), ww.tally(t0)
    ga, gw_ = wa.gaps(t0), ww.gaps(t0)
    past = {k: v for k, v in ta.items() if k.endswith(":sys") or (":" in k and k.split(":")[1] not in ("sys", "A3", "-"))}
    alien = {k: v for k, v in tw.items() if k.endswith(":A3")} if want_w == MAIN else {}
    res([past, alien, a is not None, w is not None], [{}, {}, True, True], name, mask(f"address client {ta} gaps {ga}; other client {tw} gaps {gw_}; wire {c5()} {detail}"))


def out():
    prov()
    t0 = time.time()
    x = Watch(lambda: here(A3))
    api("PUT", "server", {"out_hosts": [A3], "confirm": True})
    took = wait(lambda: (addr_of_view(A3) or {}).get("state") == "ok", 90)
    lab = [a.get("label") for l_ in json.loads(sh("ip", "-j", "-4", "addr", "show", "dev", WAN).stdout) for a in l_["addr_info"] if a.get("local") == A3]
    res(took is not None, True, "an outgoing address that wasn't on the server: added, checked its own way, works", mask(f"{took}s label {lab} view {addr_of_view(A3)} on the interface {x.end(t0)} nets {zz()} places {json.dumps(api('GET', 'addr-places'))[:300]}"))
    api("PUT", f"clients/{q(CA)}", {"outbound": "direct@" + A3})
    a, w = Cli(conf_of(KA)), Cli(conf_of(KW))
    wa, ww = Walk(a, "a"), Walk(w, "w")
    time.sleep(3)
    paths5(wa, ww, time.time(), "«Direct — address» of one client, «Direct» of the other")
    # адрес сняли
    t0 = time.time()
    sh("ip", "addr", "del", A3 + "/32", "dev", WAN)
    time.sleep(35)
    paths5(wa, ww, t0, "the address is taken off the interface: nothing from the system's address, and it comes back", str(evs(t0, "ev.addr")))
    for how in ("restart", "kill"):
        t0 = time.time()
        restart_panel(how)
        time.sleep(25)
        paths5(wa, ww, t0, f"the panel's {how}")
    if MODE == "container":
        for what, cmds in (("its Docker network is disconnected", [["docker", "network", "disconnect", "-f", "zz-awgr-out-1", "awg-router-net"]]),
                           ("its Docker network is removed", [["docker", "network", "disconnect", "-f", "zz-awgr-out-1", "awg-router-net"], ["docker", "network", "rm", "zz-awgr-out-1"]])):
            t0 = time.time()
            for c in cmds:
                sh(*c)
            time.sleep(75)
            paths5(wa, ww, t0, what)
        t0 = time.time()
        sh("docker", "restart", "-t", "3", "awg-router-net", timeout=90)
        time.sleep(30)
        paths5(wa, ww, t0, "the router is restarted")
    for what, cmd in (("ip rule of the address is deleted", ["ip", "rule", "del", "priority", "20301"]), ("the address's route table is flushed", ["ip", "route", "flush", "table", "2301"])):
        t0 = time.time()
        sh(*rt_ns(), *cmd)
        time.sleep(70)
        paths5(wa, ww, t0, what)
    t0 = time.time()
    sh("systemctl", "restart", "docker", timeout=200)
    time.sleep(60)
    paths5(wa, ww, t0, "Docker is restarted")
    # Docker молчит дольше, чем живёт память о сетях адресов
    t0 = time.time()
    pid = sh("sh", "-c", "pidof dockerd | tr ' ' '\\n' | head -1").stdout.strip()
    sh("kill", "-STOP", pid)
    time.sleep(80)
    g = wa.gaps(t0)
    sh("kill", "-CONT", pid)
    time.sleep(15)
    paths5(wa, ww, t0, "Docker is silent for 80 s", f"before it answered: {g}")
    # свои соединения сервера
    n0 = pown()
    api("PUT", "settings", {"own_src": A3})
    api("POST", "update/check", {})
    time.sleep(5)
    v = S()["addrs"]
    res([pown() > n0, v["own_src"], v["own_now"]], [True, A3, A3], "«What address the server itself goes out from»: the update check leaves from it", f"packets {pown() - n0}")
    # провайдер перестал выпускать адрес
    t0 = time.time()
    cut(True)
    took = wait(lambda: (addr_of_view(A3) or {}).get("state") == "failed", 420, 1)
    v = S()["addrs"]
    time.sleep(12)
    ta = wa.tally(t0)
    res([took is not None, {k: n for k, n in ta.items() if k.endswith(":sys")}], [True, {}], "the hoster stops letting the address out: it is said, nothing leaves from the system's address", mask(f"noticed in {took}s, {ta}, events {evs(t0, 'ev.addr')}"))
    api("POST", "update/check", {})
    note("…the server's own connections meanwhile: own_src, own_now (the window shows its warning only when own_now is another address)", [v["own_src"], v["own_now"]], str(S()["version"])[:200])
    cut(False)
    paths5(wa, ww, time.time() + 1, "…and lets it out again", f"after the cut: {wait(lambda: (addr_of_view(A3) or {}).get('state') == 'ok', 120, 1)}s events {evs(t0, 'ev.addr')}", back=130)
    api("PUT", "settings", {"own_src": ""})
    # основной исходящий у WireGuard
    t0 = time.time()
    api("PUT", "server", {"wg": {"out_hosts": [A3], "out_main": A3}, "confirm": True})
    time.sleep(15)
    paths5(wa, ww, time.time() - 5, "the main outgoing address of WireGuard is the second one: its clients' «Direct» — from it, AmneziaWG's — not", want_w=A3)
    api("PUT", f"clients/{q(CA)}", {"outbound": "direct"})
    time.sleep(12)
    r = wa.ready(20, MAIN)
    res(r is not None, True, "…a client of AmneziaWG with plain «Direct» goes from the system's address", str(wa.tally(time.time() - 4)))
    api("PUT", f"clients/{q(CA)}", {"outbound": "direct@" + A3})
    # убрали из списков
    t0 = time.time()
    r = api("PUT", "server", {"out_hosts": [], "wg": {"out_hosts": [], "out_main": ""}, "confirm": False})
    note("removing it asks", mask(json.dumps(r, ensure_ascii=False))[:400])
    api("PUT", "server", {"out_hosts": [], "wg": {"out_hosts": [], "out_main": ""}, "confirm": True})
    time.sleep(25)
    left = [here(A3), zz(), [ln for ln in sh(*rt_ns(), "ip", "rule", "show").stdout.splitlines() if re.match(r"203\d\d:", ln)]]
    res([left, wa.ready(20, MAIN) is not None, ww.ready(20, MAIN) is not None], [[False, [], []], True, True], "the address is removed from the lists: nothing of it is left, everybody goes from the system's address", str(evs(t0, "ev.")))
    killadd()
    for z in (wa, ww):
        z.stop()
    a.down(), w.down()
    if MODE == "host":
        onlink()


def killadd():
    """Панель убита сразу после `ip addr add`: чей адрес — она помнит? Второй адрес списка молчит на ping (2 с) — запись ждёт его."""
    for n in range(3):
        mon = subprocess.Popen(["ip", "-o", "monitor", "address"], stdout=subprocess.PIPE, text=True)
        time.sleep(0.5)
        api("PUT", "server", {"extra_hosts": [A4, A5], "confirm": True})
        for ln in mon.stdout:
            if A4 in ln:
                break
        sh("docker", "kill", "-s", "KILL", "awg-router")
        mon.kill()
        rec = json.load(open(f"{DIR}/data/addrs.json"))["ours"] if os.path.exists(f"{DIR}/data/addrs.json") else None
        sh("docker", "start", "awg-router", timeout=90)
        time.sleep(30)
        v = addr_of_view(A4)
        api("PUT", "server", {"extra_hosts": [], "confirm": True})
        time.sleep(35)
        res([here(A4), here(A5)], [False, False], f"the panel is killed right after it put an address on the server ({n + 1}): removed from the list — gone from the server", f"its record then: {rec}; after the start: {v}")
        for x in (A4, A5):
            sh("ip", "addr", "del", x + "/32", "dev", WAN, check=False)
        time.sleep(3)


def onlink():
    """Шлюз хостера вне подсети («on-link: true», адрес /32) — режим хоста."""
    r = json.loads(sh("ip", "-j", "-4", "route", "show", "default").stdout)[0]
    net_ = [x["dst"] for x in json.loads(sh("ip", "-j", "-4", "route", "show", "dev", WAN, "scope", "link").stdout)]
    say("routes before:", sh("ip", "-4", "route", "show").stdout.strip()[:600])
    sh("ip", "route", "replace", "default", "via", r["gateway"], "dev", WAN, "onlink", *(["src", r["prefsrc"]] if r.get("prefsrc") else []), *(["metric", str(r["metric"])] if r.get("metric") else []))
    for d in net_:
        sh("ip", "route", "del", d, "dev", WAN, check=False)
    say("routes now:", sh("ip", "-4", "route", "show").stdout.strip()[:600])
    ok = sh("curl", "-sS", "-m", "8", "-o", "/dev/null", "-w", "%{http_code}", "https://1.1.1.1/cdn-cgi/trace", check=False).stdout
    t0 = time.time()
    x = Watch(lambda: json.dumps((addr_of_view(A3), addr_of_view(A4))))
    api("PUT", "server", {"out_hosts": [A3], "extra_hosts": [A4], "confirm": True})
    api("PUT", f"clients/{q(CA)}", {"outbound": "direct@" + A3})
    time.sleep(100)
    direct = sh("curl", "-sS", "-m", "8", "--interface", A3, "-o", "/dev/null", "-w", "%{http_code}", "https://1.1.1.1/cdn-cgi/trace", check=False).stdout
    c = Cli(conf_of(KA))
    w = Walk(c, "o")
    got = w.ready(20, A3)
    res([(addr_of_view(A3) or {}).get("state"), got is not None, here(A4)], ["ok", True, True], "the hoster's gateway is on-link (host mode): «Direct — address» works, a new incoming address is put on the server",
        mask(f"the server's internet {ok}, from the address itself {direct}; view {x.end(t0)}; table 2301: {sh('ip', 'route', 'show', 'table', '2301', check=False).stdout.strip()} client {w.tally(time.time() - 5)}"))
    w.stop()
    c.down()


def nat():
    """Чужая подмена адреса на хосте встала раньше Docker (скрипт другого VPN: «MASQUERADE всему, что уходит в интернет»), nat хоста сбросили."""
    prov()
    api("PUT", "server", {"out_hosts": [A3], "confirm": True})
    say("the address works:", wait(lambda: (addr_of_view(A3) or {}).get("state") == "ok", 90), "s")
    api("PUT", f"clients/{q(CA)}", {"outbound": "direct@" + A3})
    a, w = Cli(conf_of(KA)), Cli(conf_of(KW))
    wa, ww = Walk(a, "a"), Walk(w, "w")
    paths5(wa, ww, time.time() + 5, "control: «Direct — address» of one client, «Direct» of the other", back=40)
    for what, on, off in (("a MASQUERADE of everything to the internet is put first in POSTROUTING", ["-I", "POSTROUTING", "1", "-o", WAN, "-j", "MASQUERADE"], ["-D", "POSTROUTING", "-o", WAN, "-j", "MASQUERADE"]),
                          ("the host's POSTROUTING is flushed", ["-F", "POSTROUTING"], None)):
        t0 = time.time()
        sh("iptables", "-t", "nat", *on)
        time.sleep(40)
        early = wa.tally(t0)
        took = wait(lambda: (addr_of_view(A3) or {}).get("state") == "failed", 420, 1) if off else None
        time.sleep(12)
        last = wa.tally(time.time() - 4)
        full = wa.tally(t0)
        leak = [t for t, _, v in wa.got(t0) if v == MAIN]
        res({k: n for k, n in full.items() if k.endswith(":sys")}, {}, f"{what}: «Direct — address» never leaves from the system's address",
            mask(f"first 40 s {early}; the panel noticed in {took}s ({addr_of_view(A3)}); past from +{leak[0] - t0:.1f}s to +{leak[-1] - t0:.1f}s" if leak else f"first 40 s {early}, state {addr_of_view(A3)}") + mask(f"; now {last}; events {evs(t0, 'ev.addr')}; wire {c5()}"))
        if off:
            sh("iptables", "-t", "nat", *off)
            say("back:", wait(lambda: (addr_of_view(A3) or {}).get("state") == "ok", 150, 1), "s", wa.ready(30, A3))
    for z in (wa, ww):
        z.stop()
    a.down(), w.down()


GROUPS["out"] = out
GROUPS["nat"] = nat

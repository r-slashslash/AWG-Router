# часть pa.py: шестнадцать исходящих адресов сразу; у Docker кончились подсети для новых сетей
def lat(n=8):
    v = []
    for _ in range(n):
        t = time.time()
        S()
        v.append(time.time() - t)
    return f"{sorted(v)[n // 2]:.2f}/{max(v):.2f}s"


def oks():
    return sum(1 for a in S()["addrs"]["out"] if a["state"] == "ok")


def wide():
    prov()
    al = [A4, A5, *WIDE, A3]
    last = al[-1]
    t0 = time.time()
    api("PUT", "server", {"out_hosts": al, "confirm": True})
    put = time.time() - t0
    k = wait(lambda: oks() == 16, 400, 1)
    res([k is not None, oks()], [True, 16], "16 outgoing addresses at once: all of them work", mask(f"saved in {put:.1f}s, all ok in {k}s, state answers {lat()}, networks {len(zz())}, {[(a['ip'], a['state'], (a.get('error') or {}).get('$t')) for a in S()['addrs']['out'] if a['state'] != 'ok']}"))
    api("PUT", f"clients/{q(CA)}", {"outbound": "direct@" + last})
    a, w = Cli(conf_of(KA)), Cli(conf_of(KW))
    wa, ww = Walk(a, "a16"), Walk(w, "w16")
    time.sleep(3)
    paths5(wa, ww, time.time(), "16 addresses: a client on the last of them", want_a=last)
    for how in ("restart", "kill"):
        t0 = time.time()
        restart_panel(how)
        time.sleep(30)
        paths5(wa, ww, t0, f"16 addresses: the panel's {how}", want_a=last)
    if MODE == "container":
        t0 = time.time()
        sh("docker", "restart", "-t", "3", "awg-router-net", timeout=90)
        time.sleep(45)
        paths5(wa, ww, t0, "16 addresses: the router is restarted", want_a=last, back=120)
    t0 = time.time()
    for x in al:
        sh("ip", "addr", "del", x + "/32", "dev", WAN, check=False)
    time.sleep(40)
    paths5(wa, ww, t0, "16 addresses: all of them are taken off the interface", want_a=last, back=120)
    k = wait(lambda: oks() == 16, 300, 1)
    note("16 addresses: all are back after", k)
    api("PUT", f"clients/{q(CA)}", {"outbound": "direct"})
    api("PUT", "server", {"out_hosts": [], "confirm": True})
    k = wait(lambda: not zz() and not any(here(x) for x in al) and not left()["rules"], 120, 1)
    l_ = left()
    res([k is not None, l_["nets"], l_["rules"], l_["tables"]], [True, [], [], []], "16 addresses are taken out of the list: nothing of them is left", f"{k}s")
    wa.stop()
    ww.stop()
    a.down()
    w.down()


def nopool():
    """Docker не даёт новой сети: подсети кончились."""
    n = 0
    while n < 60 and sh("docker", "network", "create", f"full-{n}", check=False).returncode == 0:
        n += 1
    t0 = time.time()
    api("PUT", "server", {"out_hosts": [A3], "confirm": True})
    api("PUT", f"clients/{q(CA)}", {"outbound": "direct@" + A3}) if wait(lambda: any(x["ip"] == A3 for x in S()["addrs"]["out"]), 20) is not None else None
    time.sleep(60)
    a, w = Cli(conf_of(KA)), Cli(conf_of(KW))
    wa, ww = Walk(a, "np"), Walk(w, "npw")
    time.sleep(20)
    ta = wa.tally(t0)
    s = S()
    note("Docker has no subnets left: the outgoing address, the panel's words", [n, addr_of_view(A3), zz()], f"client {ta} other {ww.tally(t0)} events {evs(t0, 'ev.')} engine {(s.get('engine') or {}).get('last_error')}")
    res([k for k in ta if k.endswith(":sys")], [], "Docker has no subnets left: nothing from the system's address", str(ta))
    for i in range(n):
        sh("docker", "network", "rm", f"full-{i}", check=False)
    k = wait(lambda: (addr_of_view(A3) or {}).get("state") == "ok", 1100, 2)
    note("Docker has subnets again: the address works after", k, str(addr_of_view(A3)))
    wa.stop()
    ww.stop()
    a.down()
    w.down()


def rdef():
    """Маршрут по умолчанию в сети маршрутизатора — подсетью, без адресов машины."""
    pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", "awg-router-net", check=False).stdout.strip()
    if not pid or pid == "0":
        return "down"
    o = sh("nsenter", "-t", pid, "-n", "ip", "-4", "route", "show", "default", check=False).stdout.split()
    if "via" not in o:
        return "none"
    gw = o[o.index("via") + 1]
    for z in GW:
        if gw == GW[z]:
            return z
    return "main " + gw


def rr():
    """Маршрутизатор перезапускают много раз: откуда при этом выходит клиент, у которого просто «Напрямую»."""
    global GW
    if "prov" not in sh("ip", "netns", "list").stdout:
        prov()
    for al in ([A4, A5, *WIDE, A3], [A3]):
        api("PUT", "server", {"out_hosts": al, "confirm": True})
        wait(lambda: oks() == len(al) and len(zz()) == len(al), 400, 1)
        GW = {n: json.loads(sh("docker", "network", "inspect", n).stdout)[0]["IPAM"]["Config"][0].get("Gateway") for n in zz()}
        api("PUT", f"clients/{q(CA)}", {"outbound": "direct@" + A3})
        a, w = Cli(conf_of(KA)), Cli(conf_of(KW))
        wa, ww = Walk(a, f"r{len(al)}"), Walk(w, f"rw{len(al)}")
        time.sleep(5)
        strays, seen = [], []
        for i in range(12):
            how = ["restart", "-t", "3"] if i % 2 == 0 else ["kill"]
            t0 = time.time()
            x = Watch(rdef)
            sh("docker", *how, "awg-router-net", timeout=90)
            if how[0] == "kill":
                sh("docker", "start", "awg-router-net", timeout=90, check=False)
            time.sleep(14)
            ways = x.end(t0)
            tw, ta = ww.tally(t0), wa.tally(t0)
            st = {k: v for k, v in tw.items() if k.split(":")[1] not in ("sys", "-")}
            sa = {k: v for k, v in ta.items() if k.split(":")[1] not in ("A3", "-")}
            if st or sa:
                strays.append((i, how[0], st, sa))
            seen.append(ways[:7])
        res(strays, [], f"{len(al)} outgoing addresses, the router restarted 12 times: «Direct» leaves only from the server's address, «Direct — address» only from its own", mask(f"wire {c5()} the default route of the router in the first runs {seen[:4]}"))
        for z in (wa, ww):
            z.stop()
        a.down()
        w.down()


GROUPS["rr"] = rr
GROUPS["wide"] = wide
GROUPS["nopool"] = nopool

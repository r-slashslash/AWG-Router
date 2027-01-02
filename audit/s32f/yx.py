# ВРЕМЕННЫЕ сценарии исправлений Я, чат 3г: сеть за роутером-клиентом, файл сервера и приложение, чужой комментарий и ufw (исполняется в dv.py)
class Pc:
    """Компьютер за роутером-клиентом d, адрес его роутер не подменяет: такой же ходок, как устройство."""
    N = 0

    def __init__(self, d, ip):
        Pc.N += 1
        self.n, self.d, self.ip, self.proto, self.tag, self.cli = Pc.N, d, ip, d.proto, f"pc{Pc.N}{d.tag}", None
        self.ns, gw, veth = f"xp{self.n}", f"192.0.2.{self.n * 4 + 1}", f"xr{self.n}"
        sh("ip", "netns", "add", self.ns)
        sh("ip", "link", "add", veth, "netns", d.ns, "type", "veth", "peer", "name", "eth0", "netns", self.ns)
        for c in (["ip", "addr", "add", f"{gw}/32", "dev", veth], ["ip", "link", "set", veth, "mtu", "1280", "up"], ["ip", "route", "add", f"{ip}/32", "dev", veth],
                  ["sysctl", "-qw", "net.ipv4.ip_forward=1"]):
            nx(d.ns, *c)
        for c in (["ip", "link", "set", "lo", "up"], ["ip", "addr", "add", f"{ip}/32", "dev", "eth0"], ["ip", "link", "set", "eth0", "mtu", "1280", "up"],
                  ["ip", "route", "add", f"{gw}/32", "dev", "eth0"], ["ip", "route", "add", "default", "via", gw]):
            nx(self.ns, *c)

    def run(self):
        self.cli = subprocess.Popen(["ip", "netns", "exec", self.ns, sys.executable, "-I", f"{HERE}/cli.py", f"{W}/{self.tag}.log", "vpn", self.tag, SITE, RIP, RNAME, dns_of(self.d.conf)])
        return self

    def halt(self):
        if self.cli:
            self.cli.kill()
            self.cli.wait()
            self.cli = None

    def down(self):
        self.halt()
        sh("ip", "netns", "del", self.ns, check=False)


def xadd(text, key, net):
    ip = re.search(rf"PublicKey = {re.escape(key)}\n(?:PresharedKey = .*\n)?AllowedIPs = (\S+)\n", text)[1]
    return text.replace(f"AllowedIPs = {ip}\n", f"AllowedIPs = {ip}, {net}\n")


def xlan():
    """Я6б.13, Я14.10: за роутером-клиентом — компьютер со вторым адресом VPN (оба режима) и из своей сети (хост; в контейнере такой закрыт)."""
    hsink()
    old = {p: open(cfile(p)).read() for p in ("awg", "wg")}
    kicks(True)
    gl = [d for d in T.gl if d.proto != "socks"]
    pick = [(d, w) for ds, w in ((T.iv[:2], E1), (T.bo, NONE), (gl, GL), (T.pe, D)) for d in ds]
    pcs = []
    try:
        for p in ("awg", "wg"):
            t = old[p]
            for i, (d, w) in enumerate(pick):
                if d.proto != p:
                    continue
                vpn = re.search(r"^Address *= *(\d+\.\d+\.\d+)\.", d.conf, re.M)[1]
                t = xadd(t, d.key, f"{vpn}.{200 + i}/32, 192.168.{101 + i}.0/24")
                pcs += [(Pc(d, f"{vpn}.{200 + i}"), w, "second address"), (Pc(d, f"192.168.{101 + i}.2"), w if HOST else NONE, "its network")]
            wrote(p, t)
            bounce(p)
        settle(T.iv, E1, 90)
        time.sleep(14)
        t0 = time.time()
        for x, _, _ in pcs:
            x.run()
        for x, w, what in pcs:
            ok = settle([x], w, 40)
            res(ok is not None, f"{x.d.tag}: a computer behind it, {what} ({x.ip}) — where its client goes: sites, names, a site by a rule, calls", f"{ok}s; {tally(seen.of({x.tag}, time.time() - 3))[:300]}")
        time.sleep(5)
        v = [e for x, w, _ in pcs for e in bad([x], w, t0)]
        res(not v, "…and from its very first packet: past — 0", tally(v)[:300])
        # дорогу клиента меняют: компьютеры — вместе с роутером, и долгие соединения тоже
        cl, rules = f"clients/{q(T.ivan)}", xrules()
        mine = [x for x, w, what in pcs if x.d in T.iv and (HOST or what == "second address")]
        for what, body, a, b in (("the client's exit E1 → E2", {"outbound": T.up2}, E1, E2), ("E2 → Block", {"outbound": "block"}, E2, NONE), ("Block → own rules", {"outbound": T.up1, "rules_mode": "custom", "rules": rules}, NONE, GL),
                                 ("own rules → E1", {"outbound": T.up1, "rules_mode": "inherit"}, GL, E1)):
            change(f"{what}: the router and the computers behind it move together", T.iv[:2] + mine, lambda body=body: api("PUT", cl, body), a, b)
        pet = [x for x, w, what in pcs if x.d in T.pe and (HOST or what == "second address")]
        change("Default Direct → E1: the computers of a client on general rules too", T.pe + pet, lambda: api("PUT", "routing", {"default": T.up1}), D, E1)
        change("general rules: a site by address and by name — E2", T.pe + pet, lambda: api("PUT", "routing", {"rules": xrules()}), E1, GL)
        change("back to Direct", T.pe + pet, lambda: api("PUT", "routing", {"default": "direct", "rules": []}), GL, D)
        # панель и серверы перезапускаются
        for what, act in (("the panel restarted", lambda: sh("docker", "restart", "-t", "15", "awg-router", timeout=120)), ("the AmneziaWG server restarted", lambda: bounce("awg")), ("the WireGuard server restarted", lambda: bounce("wg"))):
            t0 = time.time()
            act()
            time.sleep(25)
            ok = [settle([x], w, 40) for x, w, _ in pcs]
            v = [e for x, w, _ in pcs for e in bad([x], w, t0)]
            res(None not in ok and not v, f"{what}: the computers go as before, past — 0", f"{ok}; {tally(v)[:300]}; events {evc(t0)}")
        # предел скорости и счёт
        for x, _, _ in pcs:
            x.halt()
        for d in T.pe[:1] + T.iv[1:2]:
            who = groups_of(d)
            for x in [x for x, w, what in pcs if x.d is d and (HOST or what == "second address")]:
                free = nt(x.ns, "down", SITE, "2", "6", "2").get("mbps")
                api("PUT", f"limits/{q(who)}", {"rate_down": 5, "rate_up": 5})
                time.sleep(4)
                a, b = nt(x.ns, "down", SITE, "2", "8", "2").get("mbps"), nt(x.ns, "up", SITE, "2", "8", "2").get("mbps")
                box = {}
                th = [threading.Thread(target=lambda n=n: box.__setitem__(n, nt(n, "down", SITE, "2", "8", "2").get("mbps"))) for n in (d.ns, x.ns)]
                [y.start() for y in th]
                [y.join() for y in th]
                api("PUT", f"limits/{q(who)}", {"rate_down": "", "rate_up": ""})
                time.sleep(3)
                res(free and free > 8 and all(y and 3.2 <= y <= 5.8 for y in (a, b)) and 3.2 <= sum(y or 0 for y in box.values()) <= 6.2, f"{d.tag}: the client's limit of 5 Mbit/s holds for the computer behind it ({x.ip}), and for both together",
                    f"free {free}; down {a}, up {b}; the router and the computer at once {list(box.values())}")
        d = T.iv[1]
        tr0 = hrow(d.key)["traffic"]
        x = next(x for x, w, what in pcs if x.d is d and what == "second address")
        r = nt(x.ns, "down", SITE, "2", "8", "0")
        time.sleep(14)
        tr1 = hrow(d.key)["traffic"]
        got, want = (tr1["month_tx"] - tr0["month_tx"]) / 1e6, (r.get("mbps") or 0) * 8 / 8
        res(want > 5 and 0.8 * want < got < 1.4 * want, "what the computer downloaded is on its client's account", f"downloaded ≈{round(want)} MB, counted {round(got)} MB")
        ex = [u.get("month") or u.get("traffic") for u in state()["upstreams"]]
        note(f"the exits' own account: {str(ex)[:300]}")
        log = sh("sh", "-c", "docker logs --since 20m awg-router 2>&1 | grep -E 'WARN|ERROR|Traceback' | cut -c1-200 | sort | uniq -c | sort -rn | head -12", check=False).stdout
        note(f"the panel: {head()}; its log: {log}")
        print("    rules:", sh("sh", "-c", "(docker exec awg-router-net nft list table ip awgr 2>/dev/null || nft list ruleset) | grep -E 'saddr (192.168|10.8.[0-9]+.2[0-9][0-9])' | head -20", check=False).stdout)
        print("    tc:", sh("sh", "-c", "tc filter show dev awg0 2>/dev/null | grep -c 'pref 15'", check=False).stdout)
    finally:
        for x, _, _ in pcs:
            x.down()
        for p in ("awg", "wg"):
            wrote(p, old[p])
            bounce(p)
        api("PUT", f"clients/{q(T.ivan)}", {"outbound": T.up1, "rules_mode": "inherit"})
        api("PUT", "routing", {"default": "direct", "rules": []})
        note(f"files as they were: {settle(T.iv, E1, 120)}s")
        kicks(False)


def xrules():
    """Те же правила на новых списках: список, который больше никто не держит, панель убирает."""
    a = api("POST", "lists", {"kind": "manual", "source": RIP, "name": "xl-ip"})["id"]
    b = api("POST", "lists", {"kind": "domains", "source": "rule.t.test", "name": "xl-dom"})["id"]
    return [{"lists": [x], "outbound": T.up2, "enabled": True} for x in (a, b)]


def groups_of(d):
    c = hrow(d.key)
    return c.get("client") or d.key


def xsox():
    """Компьютер за роутером-клиентом, у которого свой выход — SOCKS5; и лимит выхода по правилам."""
    sox()
    old = {p: open(cfile(p)).read() for p in ("awg", "wg")}
    kicks(True)
    pcs = []
    SXW = {"*": {"SX"}}
    try:
        for p in ("awg", "wg"):
            d = next(x for x in T.iv if x.proto == p)
            vpn = re.search(r"^Address *= *(\d+\.\d+\.\d+)\.", d.conf, re.M)[1]
            wrote(p, xadd(old[p], d.key, f"{vpn}.210/32, 192.168.110.0/24" if p == "awg" else f"{vpn}.211/32, 192.168.111.0/24"))
            pcs += [Pc(d, f"{vpn}.{210 if p == 'awg' else 211}"), *([Pc(d, f"192.168.{110 if p == 'awg' else 111}.2")] if HOST else [])]
            bounce(p)
        settle(T.iv, E1, 90)
        time.sleep(14)
        [x.run() for x in pcs]
        res(settle(pcs, E1, 40) is not None, "the computers go by the client's exit E1")
        t0 = time.time()
        api("PUT", f"clients/{q(T.ivan)}", {"outbound": f"up:{T.sx}"})
        ok = settle(T.iv[:2], SXW, 60)
        ok2 = settle(pcs, SXW, 20)
        time.sleep(3)
        v = bad(pcs + T.iv[:2], plus(E1, SXW), t0)
        res(ok is not None and ok2 is not None and not v, "the client's exit → a SOCKS5 exit: the computers behind it too, past — 0", f"the routers {ok}s, the computers {ok2}s; {tally(seen.of({x.tag for x in pcs}, time.time() - 3))[:400]}; past {tally(v)[:300]}")
        t0 = time.time()
        api("PUT", f"clients/{q(T.ivan)}", {"outbound": T.up1})
        ok = settle(pcs + T.iv[:2], E1, 60)
        time.sleep(3)
        v = bad(pcs + T.iv[:2], plus(E1, SXW), t0)
        res(ok is not None and not v, "…and back to E1", f"{ok}s; past {tally(v)[:300]}")
    finally:
        [x.down() for x in pcs]
        for p in ("awg", "wg"):
            wrote(p, old[p])
            bounce(p)
        api("PUT", f"clients/{q(T.ivan)}", {"outbound": T.up1})
        note(f"files as they were: {settle(T.iv, E1, 120)}s")
        kicks(False)


def xips(text):
    return re.findall(r"^(?:# )?AllowedIPs = (\d+\.\d+\.\d+\.\d+)", text, re.M)


def xapp():
    """Файл сервера правят панель и приложение вперемежку: адреса не совпадают, никто не потерян, сервер поднимается. Файл 1.26.0, уже порезанный, — тоже."""
    f = Fake()
    old, names = f.text(), open(f.names).read() if os.path.exists(f.names) else None
    like = of_p("awg", T.pe)[0].conf
    kicks(True)
    ds = []
    try:
        a, b, c = (hnew(f"xa{i}", "awg") for i in range(3))
        ds += [a, b, c]
        settle(ds, D, 60)
        api("PUT", f"users/{q(c.key)}", {"enabled": False})         # отключён самый новый: его адрес — последний занятый
        time.sleep(3)
        t0 = time.time()
        k, conf, r = f.add("AppNew", like)
        n = Dev("xappnew", "awg")
        n.key = k
        n.configure(conf)
        n.run(dns_of(conf))
        ds.append(n)
        ok = settle([n], D, 40)
        ips = xips(f.text())
        res(ok is not None and r[0] == 0 and len(set(ips)) == len(ips), "the newest client is off in the panel, the app adds one — an address of its own, it works", f"syncconf {r}; {ok}s; addresses {ips}")
        api("PUT", f"users/{q(c.key)}", {"enabled": True})
        ok = settle(ds, D, 40)
        res(ok is not None, "…the switched-off one is on again: everyone works", f"{ok}s; {tailof(f.text(), *((x.tag, x.key) for x in ds))[-400:]}")
        # приложение удаляет последнего и добавляет ещё одного, а отключённый в панели — с адресом старше
        api("PUT", f"users/{q(c.key)}", {"enabled": False})
        time.sleep(3)
        r1 = f.revoke(n.key)
        k, conf, r2 = f.add("AppMore", like)
        n.halt()
        n.key = k
        n.configure(conf)
        n.run(dns_of(conf))
        n.kick()
        ok = settle([n, a, b], D, 40)
        ips = xips(f.text())
        res(ok is not None and (r1[0], r2[0]) == (0, 0) and len(set(ips)) == len(ips), "the app deletes its last client and adds another — again an address of its own", f"{r1} {r2}; {ok}s; addresses {ips}")
        # удаляет соседей и самого отключённого
        r = [f.revoke(b.key), f.revoke(c.key)]
        time.sleep(14)
        rows = [hrow(x.key) is not None for x in (a, b, c, n)]
        t1 = time.time()
        bounce("awg")
        up = wup("awg", secs=40)
        ok = settle([a, n] + of_p("awg", T.iv), plus(E1, D), 60)
        res(r[0][0] == r[1][0] == 0 and rows == [True, False, False, True] and up is not None and ok is not None, "the app deletes a neighbour and the switched-off one himself; the server restarts — it comes up, the rest work", f"{r}; rows {rows}; up {up}; {ok}s; events {evc(t1)}")
        # файл прежнего вида, который приложение уже порезало: панель запускается с ним (обновление) и чинит
        api("PUT", f"users/{q(n.key)}", {"enabled": False})
        time.sleep(3)
        text = f.text()
        blk = re.search(r"#awgr:disabled\n(?:# .*\n)+#\[end\]\n", text)[0]
        rest = text.replace(blk + "\n", "")
        live = re.search(rf"\[Peer\]\nPublicKey = {re.escape(a.key)}\n(?:.+\n)*", rest)[0]
        was = rest.replace(live, live + "\n" + blk.replace("#[end]\n", ""))                 # как писала 1.26.0: по порядку и без конца
        parts = [x for x in was.split("[") if x]
        parts.remove(next(x for x in parts if a.key in x))
        f.put("[" + "[".join(parts))
        t1 = time.time()
        bounce("awg")
        time.sleep(6)
        lying = iup("awg")
        sh("docker", "restart", "-t", "15", "awg-router", timeout=120)
        up = wup("awg", secs=90)
        ok = settle(of_p("awg", T.iv), E1, 90)
        row = hrow(n.key) or {}
        res(up is not None and ok is not None and row.get("enabled") is False and "#[end]" in f.text(), "a file of 1.26.0 the app has already cut, the server lies: the panel starts — mends it, the server is up, the switched-off client is in the list", f"before: interface {lying}; up {up}, {ok}s; row {row.get('enabled')}; head {head()}; events {evc(t1)}")
        api("PUT", f"users/{q(n.key)}", {"enabled": True})
        res(settle([n], D, 40) is not None, "…and he is switched on again")
    finally:
        f.put(old)
        if names is not None:
            open(f.names, "w").write(names)
        bounce("awg")
        wup("awg")
        time.sleep(12)
        note(f"the file as it was: {settle(T.iv, E1, 90)}s")
        for x in ds:
            x.down()
        kicks(False)


def xfw():
    """Я13а.01: в файрволе хоста чужое правило с комментарием не в UTF-8. Я14.11: ufw не отвечает."""
    rule = ["INPUT", "-p", "tcp", "--dport", "59999", "-m", "comment", "--comment", b"\xcf\xf0\xe8\xe2\xe5\xf2", "-j", "ACCEPT"]
    kicks(True)
    ufw = shutil.which("ufw")
    try:
        for ch in ("INPUT", "FORWARD"):
            subprocess.run(["iptables", "-w", "-I", ch, *rule[1:]], check=True)
        t0 = time.time()
        sh("docker", "restart", "-t", "15", "awg-router", timeout=120)
        time.sleep(20)
        port = free_port()
        r = put({"port": port})[:2]
        fresh_conf(of_p("awg", T.iv + T.pe))
        ok = settle(T.iv + T.pe, plus(E1, D), 90)
        log = sh("sh", "-c", f"docker logs --since {int(time.time() - t0) + 2}s awg-router 2>&1 | grep -c UnicodeDecodeError", check=False).stdout.strip()
        res(ok is not None and log == "0" and not evc(t0).get("ev.apply_failed"), "a foreign firewall rule with a comment not in UTF-8: the panel starts, a new port works", f"{r}; {ok}s; decode errors {log}; head {head()}; events {evc(t0)}")
        t0 = time.time()
        port = free_port()
        r = put(pbody("socks", {"port": port}))[:2]
        b = next(x for x in T.iv if x.proto == "socks")
        b.halt()
        time.sleep(3)
        b.start()
        ok = settle([b], E1, 60)
        res(ok is not None, "…and SOCKS5's new port opens for its clients", f"{r}; {ok}s; events {evc(t0)}")
        if HOST and ufw:
            shutil.move(ufw, ufw + ".dv")
            with open(ufw, "w") as g:
                g.write("#!/bin/sh\nexec sleep 600\n")
            os.chmod(ufw, 0o755)
            t0 = time.time()
            port = free_port()
            r = put({"port": port})[:2]
            fresh_conf(of_p("awg", T.iv + T.pe))
            ok = settle(T.iv + T.pe, plus(E1, D), 90)
            res(r[0] == "ok" and ok is not None and srv()["port"] == port, "ufw does not answer: a new port is saved and works", f"{r}; {ok}s; events {evc(t0)}")
    finally:
        if os.path.exists((ufw or "") + ".dv"):
            shutil.move(ufw + ".dv", ufw)
        for ch in ("INPUT", "FORWARD"):
            subprocess.run(["iptables", "-w", "-D", ch, *rule[1:]], check=False)
        kicks(False)

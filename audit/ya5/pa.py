"""ВРЕМЕННЫЙ стенд части 5 проверки Я: второй адрес сервера и свои порты на настоящей панели — то, чего прежний стенд (audit/s4/pan.py) не смотрел.
  MODE=container|host python3 pa.py <сценарии через запятую>       Итог — строки RESULT.
Снаружи всё — в сети nat (как у pan.py): клиенты за NAT, «сайт» 203.0.113.80 (эхо с адресом), пересыльщик 203.0.113.50, второй внешний адрес облака 203.0.113.78.
Провайдер второго адреса сервера (сеть prov): всё, что уходит с карты интернета с адреса A3, идёт через него и настоящий интернет; чужой адрес он не возьмёт."""
import json, os, re, subprocess, sys, threading, time
HERE = os.path.dirname(os.path.abspath(__file__))
_src = open(os.path.join(HERE, "..", "s4", "pan.py"), encoding="utf-8").read()
exec(compile(_src.split("\ntry:\n    main()")[0], "pan.py", "exec"))          # sh, nx, api, net, Cli, ask, table, entries, own, res, odd …
SITE, FWD, PUB2, A3, A4, A5 = "203.0.113.80", "203.0.113.50", "203.0.113.78", "198.51.100.33", "198.51.100.44", "198.51.100.45"
WIDE = [f"198.51.100.{i}" for i in range(101, 114)]      # с A3, A4, A5 — шестнадцать
ALL16 = ", ".join([A3, A4, A5, *WIDE])
PUB = [""]
_mask0 = mask


def mask(x):  # noqa: F811
    x = _mask0(x)
    return x.replace(PUB[0], "<pub>") if PUB[0] else x


def say(*a):
    print(time.strftime("%H:%M:%S"), *[mask(x) for x in a], flush=True)


def note(name, got, detail=""):
    res(got if not isinstance(got, str) else mask(got), None, name, mask(detail))


def S():
    return api("GET", "state")


def far():
    """Сайт, пересыльщик, второй внешний адрес — в сети nat; туда и обратно — через карту интернета."""
    for a in (SITE, FWD, PUB2):
        nx("nat", "ip", "addr", "add", a + "/32", "dev", "wout")
        sh("tc", "filter", "add", "dev", "wcli", "ingress", "protocol", "ip", "u32", "match", "ip", "src", a + "/32", "action", "mirred", "ingress", "redirect", "dev", WAN)
    sh("nft", "delete", "table", "netdev", "st")
    egress()
    log = open("/tmp/site.log", "w")
    subprocess.Popen(["ip", "netns", "exec", "nat", sys.executable, f"{HERE}/walk.py", "serve", SITE], stdout=log, stderr=log)
    sh("nft", "-f", "-", inp="table inet cn5 {\n counter sys {\n }\n counter a3 {\n }\n counter other {\n }\n chain o {\n  type filter hook postrouting priority 300;\n"
       f"  ip daddr {SITE} ip saddr {MAIN} counter name \"sys\"\n  ip daddr {SITE} ip saddr {A3} counter name \"a3\"\n  ip daddr {SITE} ip saddr != {{ {MAIN}, {A3} }} counter name \"other\"\n }}\n}}\n")


def egress(prov=False):
    p = f"  ip saddr {{ {ALL16} }} fwd to \"pvh\"\n" if prov else ""
    sh("nft", "-f", "-", inp=f"table netdev st\ndelete table netdev st\ntable netdev st {{\n chain e {{\n  type filter hook egress device \"{WAN}\" priority 0; policy accept;\n"
       f"  ip daddr {{ {NAT}, {SITE}, {FWD}, {PUB2} }} fwd to \"wcli\"\n{p} }}\n}}\n")


def c5():
    return {k: int(re.search(r"packets (\d+)", sh("nft", "list", "counter", "inet", "cn5", k).stdout).group(1)) for k in ("sys", "a3", "other")}


class Walk:
    def __init__(self, cli, name):
        self.f = f"{W}/walk-{name}.txt"
        open(self.f, "w").close()
        nx(cli.ns, "ip", "route", "add", SITE + "/32", "dev", cli.dev, check=False)
        self.p = subprocess.Popen(["ip", "netns", "exec", cli.ns, sys.executable, f"{HERE}/walk.py", SITE, self.f], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def got(self, t0=0.0, t1=9e18, kinds="nlt"):
        out = []
        for ln in open(self.f):
            x = ln.split()
            if len(x) == 3 and x[1] in kinds and t0 <= float(x[0]) <= t1:
                out.append((float(x[0]), x[1], x[2]))
        return out

    def tally(self, t0=0.0, t1=9e18, kinds="nlt"):
        d = {}
        for _, k, v in self.got(t0, t1, kinds):
            v = {MAIN: "sys", A3: "A3"}.get(v, v)
            d[k + ":" + v] = d.get(k + ":" + v, 0) + 1
        return d

    def gaps(self, t0=0.0, t1=9e18, kinds="nl", least=1.0):
        """Перерывы связи не короче least: [(начало от t0, длина)] — между удачными ответами."""
        out = {}
        for k in kinds:
            ok = [t for t, _, v in self.got(t0, t1, k) if v != "-"]
            ends = [t0, *ok, min(t1, time.time())]
            out[k] = [(round(a - t0, 1), round(b - a, 1)) for a, b in zip(ends, ends[1:]) if b - a >= least]
        return out

    def ready(self, secs=25, want=None):
        t = time.time()
        while time.time() - t < secs:
            g = self.got(time.time() - 1.2, kinds="nl")
            if len(g) > 3 and all(v != "-" and (want is None or v == want) for _, _, v in g):
                return round(time.time() - t, 1)
            time.sleep(0.2)
        return None

    def stop(self):
        self.p.kill()
        self.p.wait()


class Watch(threading.Thread):
    """Каждые 0,15 с: f() → строка; запоминает перемены."""
    def __init__(self, f):
        super().__init__(daemon=True)
        self.f, self.log, self.on = f, [], True
        self.start()

    def run(self):
        last = None
        while self.on:
            try:
                v = self.f()
            except Exception as e:  # noqa: BLE001
                v = f"?{e}"[:60]
            if v != last:
                self.log.append((time.time(), v))
                last = v
            time.sleep(0.15)

    def end(self, t0):
        self.on = False
        self.join()
        return [(round(t - t0, 1), v) for t, v in self.log]


def mine():
    return sorted(e for e in entries() if e.split()[0] in ("awg", "wg"))


def here(ip):
    return ip in sh("ip", "-4", "-o", "addr", "show", "dev", WAN).stdout


def extra(hosts, **kw):
    api("PUT", "server", {"extra_hosts": hosts, "wg": {"extra_hosts": hosts, **kw.pop("wg", {})}, **kw, "confirm": True})


def addr_of_view(ip):
    a = S()["addrs"]
    x = next((x for x in a["in"] + a["out"] if x["ip"] == ip), None)
    return None if x is None else {"state": x["state"], "err": (x.get("error") or {}).get("$t"), "ours": x["ours"]}


def evs(t0, *keys):
    out = []
    for e in S()["events"]:
        m = e.get("msg") or e.get("text") or {}
        k = m.get("$t") if isinstance(m, dict) else str(m)
        if k and (not keys or any(k.startswith(x) for x in keys)) and float(e.get("t") or 0) >= t0 - 1:
            out.append(k + " " + json.dumps((m.get("p") if isinstance(m, dict) else None) or {}, ensure_ascii=False)[:160])
    return out


def restart_panel(how="restart"):
    if how == "kill":
        sh("docker", "kill", "-s", "KILL", "awg-router")
        sh("docker", "start", "awg-router", timeout=90)
    else:
        sh("docker", "restart", "-t", "10", "awg-router", timeout=90)


def conf_of(k):
    return api("GET", f"users/{q(k)}/config")["conf"]


def base():
    global KA, KW, CA, CW, PORTS
    net()
    far()
    r = api("POST", "users", {"name": "Ivan", "devices": [{"name": "Phone", "proto": "awg"}], "turn_on": ["awg"]})
    KA = r["public_key"] if "public_key" in r else r["devices"][0]["public_key"]
    CA = r.get("client") or KA
    r = api("POST", "users", {"name": "Olga", "devices": [{"name": "Router", "proto": "wg"}], "turn_on": ["wg"]})
    KW = r["public_key"] if "public_key" in r else r["devices"][0]["public_key"]
    CW = r.get("client") or KW
    for _ in range(60):
        s = S()
        if s["servers"].get("awg") == "on" and s["servers"].get("wg") == "on" and (s["addrs"]["system"] or {}).get("seen"):
            break
        time.sleep(1)
    PUB[0] = (s["addrs"]["system"] or {}).get("seen") or ""
    if PUB[0]:
        print(f"::add-mask::{PUB[0]}")
    v = api("GET", "server")
    PORTS = {"awg": v["port"], "wg": v["wg"]["port"]}
    api("PUT", "routing", {"default": "direct", "rules": []})
    # облако: пакеты на внешние адреса сервера хостинг отдаёт на внутренние — PUB → MAIN, PUB2 → A2
    nx("nat", "nft", "-f", "-", inp="table ip cloud {\n set mute {\n  type ipv4_addr\n }\n chain p {\n  type nat hook prerouting priority -100;\n"
       + (f"  ip daddr {PUB[0]} meta l4proto udp dnat to {MAIN}\n" if PUB[0] else "") + f"  ip daddr {PUB2} meta l4proto udp dnat to {A2}\n"
       f"  ip daddr {FWD} udp dport 5000 dnat to {MAIN}:{PORTS['awg']}\n }}\n chain o {{\n  type nat hook postrouting priority 90;\n  ct original ip daddr {FWD} snat to {FWD}\n }}\n"
       f" chain i {{\n  type filter hook input priority 0;\n  ip daddr @mute icmp type echo-request drop\n }}\n}}\n")
    say("servers", s["servers"], "ports", PORTS, "system", s["addrs"]["system"], "mains", s["hosts"]["default"])


def mute(ip, on=True):
    nx("nat", "nft", "add" if on else "delete", "element", "ip", "cloud", "mute", "{", ip, "}")


# ------------------------------------------------------------------------------------------------ облако
def cloud():
    """Внешнего адреса в системе нет (машина GitHub — такая и есть): свой порт на нём; перезапуск панели при живом клиенте."""
    pub = PUB[0]
    extra([pub], client_host=pub, wg={"client_host": pub})
    api("PUT", "addr-in", {"host": pub, "main": False, "clients": [KA, KW], "ports": {"awg": 443, "wg": 8443}, "relay": False})
    time.sleep(12)
    say("the table's lines:", mine(), "| the address:", addr_of_view(pub))
    c, w = Cli(conf_of(KA)), Cli(conf_of(KW))
    wa, ww = Walk(c, "ca"), Walk(w, "cw")
    res([wa.ready() is not None, ww.ready() is not None], [True, True], "cloud: own ports at the outside address, both protocols", str(mine()).replace(pub, "<pub>"))
    for how in ("restart", "kill", "restart"):
        t0 = time.time()
        x = Watch(lambda: " ; ".join(mine()))
        restart_panel(how)
        time.sleep(45)
        lost = wa.gaps(t0), ww.gaps(t0)
        res(not any(g for d in lost for v in d.values() for g in v), True, f"cloud: the panel's {how} with clients on their own ports: nobody is cut off", mask(f"gaps awg {lost[0]} wg {lost[1]}; the table: {x.end(t0)}"))
    # адрес сервера не узнать: сайты, которые его называют, закрыты
    sh("nft", "-f", "-", inp="table inet blk {\n chain f {\n  type filter hook forward priority -200;\n  ip daddr { 1.1.1.1, 8.8.8.8 } tcp dport 443 drop\n }\n chain o {\n  type filter hook output priority -200;\n"
       "  ip daddr { 1.1.1.1, 8.8.8.8 } tcp dport 443 drop\n }\n}\n")
    t0 = time.time()
    x = Watch(lambda: " ; ".join(mine()))
    restart_panel()
    time.sleep(100)
    ok = wa.ready(3), ww.ready(3)
    st = S()
    res([k is not None for k in ok], [True, True], "cloud: the panel restarted, 1.1.1.1 and 8.8.8.8 are closed: own ports work",
        mask(f"gaps {wa.gaps(t0)}; the table: {x.end(t0)}; view {addr_of_view(pub)} err {st['hosts']['ports']} on the interface={here(pub)}"))
    sh("nft", "delete", "table", "inet", "blk")
    t1 = time.time()
    note("cloud: …and once they are open again", wa.ready(60), mask(f"{time.time() - t1:.0f}s {mine()}"))
    for z in (wa, ww):
        z.stop()
    c.down(), w.down()


def cloud2():
    """Второй внешний адрес облака: в системе у сервера стоит его внутренний (A2). ping снаружи открыт и закрыт."""
    a = conf_of(KA)
    for quiet in (False, True):
        extra([])
        time.sleep(17)
        if quiet:
            mute(PUB2)
        name = "ping " + ("closed" if quiet else "open")
        t0 = time.time()
        x = Watch(lambda: here(PUB2))
        extra([PUB2])
        api("PUT", "addr-in", {"host": PUB2, "main": False, "clients": [KA], "ports": {"awg": 443}, "relay": False})
        time.sleep(75)
        v = addr_of_view(PUB2)
        c = Cli(conf_of(KA))
        got = c.up(20)
        res([got, v["state"] if v else None], [True, "ok"], f"cloud, the second outside address, {name}: its own port works and the panel says so", mask(f"view {v} lines {mine()} put on the interface {x.end(t0)} events {evs(t0, 'ev.addr', 'ev.in_port')}"))
        c.down()
        c = Cli(a, PUB2, PORTS["awg"])
        res(c.up(20), True, f"cloud, the second outside address, {name}: the server's own port there (control)")
        c.down()
        # панель перезапустили
        t1 = time.time()
        restart_panel()
        time.sleep(40)
        c = Cli(conf_of(KA))
        note(f"cloud, the second outside address, {name}, after the panel's restart: connected", c.up(20), mask(f"{addr_of_view(PUB2)} {mine()} {evs(t1, 'ev.addr')}"))
        c.down()
    mute(PUB2, False)
    extra([])


# ------------------------------------------------------------------------------------------------ пересыльщик
def fwd():
    """Настоящий пересыльщик (DNAT и подмена адреса): порт 5000 → сюда. Галочки «пересылка» нет. Отвечает на ping и молчит; ждём и повтор через 15 минут."""
    for quiet in (False, True):
        name = "drops pings" if quiet else "answers pings"
        extra([])
        time.sleep(17)
        if quiet:
            mute(FWD)
        c = Cli(conf_of(KA), FWD, 5000)
        w = Walk(c, "f")
        res(w.ready() is not None, True, f"forwarder, {name}: a client through it (control)")
        t0 = time.time()
        x = Watch(lambda: here(FWD))
        extra([FWD])
        api("PUT", "addr-in", {"host": FWD, "main": False, "clients": [KA], "ports": {"awg": 5000}, "relay": False})
        time.sleep(75 if not quiet else 1050)
        g = w.gaps(t0)
        seen = x.end(t0)
        res([[v for _, v in seen], g["n"]], [[False], []], f"forwarder without the tick, {name}: never on this server, nobody is cut off", mask(f"on this server {seen} gaps {g} view {addr_of_view(FWD)} events {evs(t0, 'ev.addr', 'ev.in_port')}"))
        t0 = time.time()
        api("PUT", "addr-in", {"host": FWD, "main": False, "clients": [KA], "ports": {"awg": 5000}, "relay": True})
        time.sleep(20)
        res([here(FWD), [e for e in mine() if FWD in e or " 5000 " in e]], [False, []], f"forwarder, {name}: ticked — not here, no line", str(conf_of(KA).count(f"{FWD}:5000")))
        w.stop()
        c.down()
    mute(FWD, False)
    # пересыльщика выбрали «Входящим адресом сервера»: что в конфиге у клиента «как у всех»
    api("PUT", "server", {"client_host": FWD, "confirm": True})
    api("PUT", "addr-in", {"host": FWD, "main": False, "clients": [], "ports": {"awg": 5000}, "relay": True})
    e = re.search(r"^Endpoint *= *(\S+)", conf_of(KA), re.M).group(1)
    c = Cli(conf_of(KA))
    res([e, c.up(15)], [f"{FWD}:5000", True], "forwarder picked as the server's incoming address: a client «as everyone» gets a config that connects")
    c.down()
    api("PUT", "server", {"client_host": MAIN, "confirm": True})
    extra([])


GROUPS = {"cloud": cloud, "cloud2": cloud2, "fwd": fwd}


def run(todo):
    base()
    for g in todo:
        say("=====", g)
        t = time.time()
        try:
            GROUPS[g]()
        except Exception as e:  # noqa: BLE001
            import traceback
            print(mask(traceback.format_exc())[-1800:])
            res("broke", "whole", f"{g}: {type(e).__name__}", mask(str(e))[:400])
        say(f"===== {g} took {time.time() - t:.0f}s; the panel's error:", (S().get("engine") or {}).get("last_error"))


if __name__ == "__main__":
    for f in ("out.py", "leave.py", "live.py", "wide.py"):
        if os.path.exists(f"{HERE}/{f}"):
            exec(compile(open(f"{HERE}/{f}", encoding="utf-8").read(), f, "exec"))
    try:
        run(sys.argv[1].split(","))
    except Exception as e:  # noqa: BLE001
        import traceback
        print(mask(traceback.format_exc())[-1800:])
        odd.append("broke: " + mask(str(e))[:200])
        print(mask(sh("docker", "logs", "--tail", "40", "awg-router", check=False).stderr)[-3000:])
    print("SUMMARY", MODE, "all as expected" if not odd else "UNEXPECTED: " + "; ".join(odd))
    sys.exit(bool(odd))

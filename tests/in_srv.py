"""Свои порты дополнительных входящих адресов — сценарий сетевых тестов (#58; 1.27.0, этап 4, часть 2): один и тот же на хосте (host_e2e.py) и в
маршрутизаторе на настоящем Docker (container_e2e.py router). Клиенты — с конфигом панели, как он есть: адрес и порт — из него.

Far — устройство «из интернета»: его пакеты приходят на интерфейс интернета (tc), и сервер отвечает ему своей главной дорогой (исходящее с этого
интерфейса заворачивает к устройству nft, крючок egress): адрес для ответа ядро выбирает то же, что людям. Чужой ответ устройство не берёт, как
телефон за NAT. Без этого беды amneziawg-go не видно: клиент сам переходит на тот адрес, с которого ему ответили."""
import os
import re
import subprocess
import sys
import tempfile
import time

from app import awgconf, inaddr, protos, system, users
from app.store import Store

from exit_srv import GET, HERE, MASK, X_SITE, nx, sh

A2 = "198.51.100.220"
NAME = "in.test"                # домен без «пересылки»: порт — на любом адресе сервера


class Far:
    n = 0
    dev = gw_mac = ""           # интерфейс интернета и адрес оборудования шлюза: завёрнутый кадр устройство примет за свой

    def __init__(self, conf: str, addr: str | None = None, port: int | None = None):
        Far.n += 1
        n = self.n = Far.n
        self.pc = awgconf.parse_upstream(conf)
        if addr or port:
            h, p = re.search(r"(?m)^Endpoint *= *(\S+):(\d+)", conf).groups()
            self.pc = awgconf.parse_upstream(re.sub(r"(?m)^Endpoint *=.*$", f"Endpoint = {addr or h}:{port or p}", conf))
        self.ns, self.if_, self.veth, self.ip = f"awgrxf{n}", f"awgrf{n}", f"awgrxfh{n}", f"192.0.12.{100 + n}"
        self.tool, self.proc = "wg" if self.pc.plain else "awg", None

    def up(self) -> "Far":
        sh("ip", "netns", "add", self.ns)
        sh("ip", "link", "add", self.veth, "type", "veth", "peer", "name", "eth0", "netns", self.ns)
        host = f"192.0.11.{4 * self.n + 1}"
        sh("ip", "addr", "add", f"{host}/32", "dev", self.veth)
        sh("ip", "link", "set", self.veth, "up")
        sh("sysctl", "-qw", f"net.ipv4.conf.{self.veth}.rp_filter=0")
        for c in (["link", "set", "eth0", "address", Far.gw_mac], ["addr", "add", f"{self.ip}/32", "dev", "eth0"], ["link", "set", "eth0", "up"],
                  ["link", "set", "lo", "up"], ["route", "add", host, "dev", "eth0"], ["route", "add", "default", "via", host]):
            nx(self.ns, "ip", *c)
        nx(self.ns, "nft", "-f", "-", input="table inet fw {\n chain i {\n  type filter hook input priority 0;\n  ct state established,related accept\n"
                                           "  iifname \"eth0\" meta l4proto udp counter drop\n }\n}\n")
        # туда — тоже через интерфейс интернета: WireGuard ядра забывает, куда ему позвонили, когда дорога ответа — другой интерфейс
        sh("tc", "qdisc", "add", "dev", self.veth, "clsact")
        sh("tc", "filter", "add", "dev", self.veth, "ingress", "protocol", "ip", "u32", "match", "ip", "src", f"{self.ip}/32",
           "action", "mirred", "ingress", "redirect", "dev", Far.dev)
        # обратно — не tc: на машинах GitHub первой на выходе стоит чужая программа BPF, и до наших фильтров tc дело не доходит
        sh("nft", "-f", "-", input=f'table netdev {self.veth} {{\n chain e {{\n  type filter hook egress device "{Far.dev}" priority 0; policy accept;\n'
                                   f'  ip daddr {self.ip} fwd to "{self.veth}"\n }}\n}}\n')
        if self.pc.plain:
            nx(self.ns, "ip", "link", "add", self.if_, "type", "wireguard")
        else:
            sock = f"/var/run/amneziawg/{self.if_}.sock"
            if os.path.exists(sock):
                os.unlink(sock)
            with open(f"/tmp/{self.if_}.log", "w") as log:
                self.proc = subprocess.Popen(["nsenter", f"--net=/var/run/netns/{self.ns}", "--", "amneziawg-go", "-f", self.if_], stdout=log, stderr=log)
            for _ in range(50):
                if os.path.exists(sock):
                    break
                time.sleep(0.1)
        self.dial()
        nx(self.ns, "ip", "addr", "add", f"{self.pc.address}/32", "dev", self.if_)
        nx(self.ns, "ip", "link", "set", self.if_, "mtu", str(self.pc.mtu or 1376), "up")
        nx(self.ns, "ip", "route", "add", f"{X_SITE}/32", "dev", self.if_)
        return self

    def dial(self) -> None:
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
            f.write(re.sub(r"(?m)^PersistentKeepalive *=.*$", "PersistentKeepalive = 3", self.pc.setconf))
        nx(self.ns, self.tool, "setconf", self.if_, f.name)
        os.unlink(f.name)

    def handshake(self) -> int:
        out = nx(self.ns, self.tool, "show", self.if_, "latest-handshakes", check=False).stdout.split()
        return int(out[1]) if len(out) > 1 and out[1].isdigit() else 0

    def called(self, secs: float, after: int = 0) -> bool:
        end = time.time() + secs
        while time.time() < end:
            if self.handshake() > after:
                return True
            time.sleep(0.5)
        return False

    def site(self) -> str:
        return nx(self.ns, sys.executable, "-c", GET, X_SITE, check=False, timeout=20).stdout.strip()

    def other(self) -> int:
        """Сколько ответов пришло не с того адреса, на который звонили."""
        out = nx(self.ns, "nft", "list", "table", "inet", "fw").stdout
        return int(re.search(r"packets (\d+)", out).group(1))

    def down(self) -> None:
        if self.proc:
            self.proc.kill()
            self.proc.wait()
        sh("nft", "delete", "table", "netdev", self.veth, check=False)
        sh("ip", "netns", "del", self.ns, check=False)
        sh("ip", "link", "del", self.veth, check=False)


def socks_bbr(port: int) -> tuple:
    """Порт прокси SOCKS5 слушает с BBR (принятые соединения наследуют; Я7.05), а настройку самого сервера панель не трогает. Ядро не умеет —
    проверять нечего."""
    def cc(what):
        with open(f"/proc/sys/net/ipv4/tcp_{what}congestion_control") as f:
            return f.read().split()
    got = sh("ss", "-Hlnti", f"sport = :{port}", check=False).stdout
    usual, can = cc(""), cc("available_")
    return "bbr" in got.split() and usual != ["bbr"] or "bbr" not in can, (got[-200:], usual, can)


def own_ports(check, eng, passes, site_ns: str, site_gw: str, again=None) -> None:
    """Второй адрес сервера и свои порты: оба протокола, тот же адрес второй раз, домен; клиент, который стучался раньше правила; «Блокировать»;
    порт убрали; адрес входа сменился (режим контейнера); сервер обратного выхода звонит на второй адрес, и после перезагрузки к нему стучатся с
    него же. Мимо правил — 0. again — постоянные клиенты стенда: вход перезапускался, пусть звонят заново."""
    was, said = eng.store.snapshot(), list(eng.events)
    fars, keys, procs = [], [], []
    wan = eng._wan()
    main, router = wan["src"], eng.target.kind == "router"

    def far(conf, addr=None, port=None) -> Far:
        fars.append(Far(conf, addr, port))
        return fars[-1].up()

    def conf(pk) -> str:
        return eng.srv.client_config(pk)["conf"]

    def put(ports, hosts=None, awg=(A2,), wg=(A2,)):
        def fn(s):
            s["settings"].update(client_host=main, extra_hosts=list(awg))
            protos.edit(s, "wg").update(client_host=main, extra_hosts=list(wg))
            s["settings"].pop(inaddr.KEY, None)
            if ports:
                s["settings"][inaddr.KEY] = ports
            if hosts is not None:
                s["chost"] = dict(hosts)
        eng.store.mutate(fn)
        passes(1)

    def past() -> int:
        out = sh("nft", "list", "table", "inet", "e2e_in", check=False).stdout
        return sum(int(x) for x in re.findall(r"packets (\d+)", out))

    def works(f: Far, secs=25) -> str:
        if not f.called(secs):
            return "нет рукопожатия"
        got = f.site()
        return "ok" if got.startswith("PAST ") else got
    try:
        gw = wan.get("gw") or ""
        sh("ping", "-c1", "-W1", gw, check=False)
        Far.dev = wan["dev"]
        Far.gw_mac = re.search(r"lladdr (\S+)", sh("ip", "neigh", "show", gw, "dev", wan["dev"]).stdout).group(1)
        sh("ip", "addr", "add", f"{A2}/32", "dev", wan["dev"], check=False)
        nx(site_ns, "ip", "addr", "add", f"{X_SITE}/32", "dev", "lo", check=False)
        sh("ip", "route", "replace", f"{X_SITE}/32", "via", site_gw)
        procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{site_ns}", "--", sys.executable, os.path.join(HERE, "e2e_servers.py"), "http", "PAST", X_SITE]))
        eng.store.mutate(lambda s: (s["routing"].update(default="direct", rules=[]), s["routing"].pop("balance", None), protos.set_route(s, "wg", "direct")))
        for name, proto in (("Own a", "awg"), ("Own w", "wg"), ("Own same", "awg"), ("Own name", "awg"), ("Own block", "awg")):
            keys.append(eng.srv.add_client(name, proto))
        a, w, same, named, block = keys
        eng.store.mutate(lambda s: s["clients"].__setitem__(block, {"outbound": "block", "rules_mode": "inherit", "rules": [], "note": ""}))
        sh("nft", "-f", "-", input=("table inet e2e_in {\n chain f {\n  type filter hook postrouting priority -10; policy accept;\n"
                                    f"  ip daddr {X_SITE} counter\n }}\n}}\n"))
        passes(1)

        # ---- второй адрес, порт сервера: на amneziawg-go отвечал не с того адреса — и на хосте, и в 1.26.0
        put({}, {a: A2, w: A2})
        good = [f"Endpoint = {A2}:{eng.srv.server_port(p)}" in conf(k) for k, p in ((a, "awg"), (w, "wg"))]
        fa, fw = far(conf(a)), far(conf(w))
        got = works(fa), works(fw), fa.other(), fw.other()
        check("второй адрес: клиент AmneziaWG и клиент WireGuard подключаются, ответы — с него", got == ("ok", "ok", 0, 0) and all(good), (got, good, eng.server_engine))
        if not router:
            t = inaddr.standing()
            check("второй адрес: таблица — только когда сервер на amneziawg-go", {e.who for e in t} == ({"go"} if eng.server_engine == "go" else set()),
                  (eng.server_engine, sorted(t)))
        for f in (fa, fw):
            f.down()

        # ---- свои порты; один клиент уже стучится на порт, которого ещё нет
        early = far(conf(a), A2, 443)
        silent = not early.called(6)
        put({A2: {"awg": 443, "wg": 8443}, main: {"awg": 4443}, NAME: {"awg": 5443}}, {a: A2, w: A2, same: main, named: NAME, block: A2}, awg=(A2, main, NAME))
        good = [bool(re.search(rf"(?m)^Endpoint = {re.escape(x)}$", conf(k))) for k, x in
                ((a, f"{A2}:443"), (w, f"{A2}:8443"), (same, f"{main}:4443"), (named, f"{NAME}:5443"))]
        check("свой порт — в конфигах обоих протоколов, у того же адреса и у домена", all(good), good)
        got = works(early)
        check("клиент, который стучался раньше правила, подключился", silent and got == "ok", (silent, got))
        fw, fs, fb = far(conf(w)), far(conf(same)), far(conf(block))
        got = {"wg": works(fw), "тот же адрес": works(fs)}
        fn = far(conf(named), A2)                       # один ключ — одно место: сервер отвечает тому, кто позвонил последним
        got["домен на втором"] = works(fn)
        wrong = {fn.if_: fn.other()}
        fn.down()
        fm = far(conf(named), main)
        got["домен на главном"] = works(fm)
        check("свои порты: WireGuard, основной адрес второй раз, домен — на любом адресе", set(got.values()) == {"ok"}, (got, inaddr.listing()[-1500:]))
        wrong |= {f.if_: f.other() for f in (early, fw, fs, fm)}
        check("ответы — только с того адреса, на который звонили", not any(wrong.values()), wrong)
        # к сайту сейчас ходит только он: в режиме контейнера адрес клиента из-за подмены в маршрутизаторе не виден — считать всё, что к
        # сайту, а не с его адреса (так счётчик не сдвинулся бы никогда, Я13б.10)
        p0 = past()
        got = fb.called(25), fb.site(), past() - p0
        check("«Блокировать» и через свой порт: на связи, сайт закрыт, мимо — 0", got[0] and got[1].startswith("FAIL") and got[2] == 0 and p0 > 0, (got, p0))

        # ---- адрес входа сменился: Docker перезапустился и раздал адреса заново
        if router:
            name = system.server_of(eng.target, "wg").name              # у контейнера AmneziaWG этого стенда адрес постоянный
            dest = lambda: {e.dest for e in inaddr.standing() if e.who == "wg"}  # noqa: E731
            before = dest()
            sh("docker", "stop", "-t", "2", name, timeout=90)
            sh("docker", "rm", "-f", "awgr-e2e-sit", check=False)
            img = sh("docker", "container", "inspect", "-f", "{{.Config.Image}}", name).stdout.strip()
            sh("docker", "run", "-d", "--name", "awgr-e2e-sit", "--entrypoint", "sleep", "--no-healthcheck", img, "300", timeout=90)       # сел на его адрес
            sh("docker", "start", name, timeout=90)
            passes(3)
            now = dest()
            fw.dial()
            got = works(fw, 40)
            check("вход перезапущен с другим адресом — свой порт ведёт на новый", got == "ok" and now != before and len(now) == 1, (got, before, now))
            sh("docker", "rm", "-f", "awgr-e2e-sit", check=False)

        # ---- порт убрали: открытое соединение — тоже; прокси и сами порты серверов работают
        put({A2: {"wg": 8443}})
        z = early.handshake()
        time.sleep(4)
        got = early.site(), works(fw), {(e.who, e.port) for e in inaddr.standing() if e.who in protos.CONFIGS}
        check("порт убрали: открытое соединение не идёт, порт WireGuard работает", got[0].startswith("FAIL") and got[1] == "ok" and got[2] == {("wg", 8443)}, (got, z))

        # ---- обратный выход: его сервер звонит на второй адрес
        for f in fars:
            f.down()
        fars.clear()
        k = {x: sh("awg", "genkey").stdout.strip() for x in "ab"}
        pub = {x: sh("awg", "pubkey", input=v + "\n").stdout.strip() for x, v in k.items()}
        rc = f"[Interface]\nPrivateKey = {k['a']}\nAddress = 10.96.7.2/32\nListenPort = 51977\nMTU = 1380\n{MASK}\n[Peer]\nPublicKey = {pub['b']}\nAllowedIPs = 0.0.0.0/0\n"
        bc = (f"[Interface]\nPrivateKey = {k['b']}\nAddress = 10.96.7.1/32\n{MASK}\n[Peer]\nPublicKey = {pub['a']}\nEndpoint = {A2}:51977\nAllowedIPs = 10.96.7.2/32\n"
              "PersistentKeepalive = 25\n")
        eng.store.mutate(lambda s: s["upstreams"].append({"id": "uin", "name": "X reverse second", "num": Store.free_num(s), "config": rc, "enabled": True,
                                                          "fallback": "block", "created": time.time(), "call": A2}))
        passes(2)
        b = far(bc)
        up1 = b.called(20)
        passes(1)
        check("обратный выход: сервер звонит на второй адрес — выход работает", up1 and b.other() == 0 and (eng.health.get("uin") or {}).get("state") == "up",
              (up1, b.other(), eng.health.get("uin"), sorted(inaddr.standing())))
        # по таблице, а не только по связи: сервер выхода звонит и сам, и без этого правила связь иногда успевала вернуться
        check("обратный выход: стучаться к серверу — с того адреса, на который он звонит", (main, 51977, A2) in inaddr.called(inaddr.listing()), inaddr.listing()[-900:])
        time.sleep(3)
        z, t0 = b.handshake(), time.time()
        eng._stop_up("uin")                             # как после перезагрузки: туннель новый, записей соединений нет
        inaddr.flush({inaddr.Entry("exit", A2, 51977, 51977)}, [])
        passes(1)
        back = b.called(40, z)
        check("обратный выход после перезагрузки: стучится с того адреса, на который ему звонили", back, (back, round(time.time() - t0), z, b.other(), inaddr.listing()[-500:]))
        eng.store.mutate(lambda s: s["upstreams"].remove(next(u for u in s["upstreams"] if u["id"] == "uin")))

        # ---- панель уходит: ни таблицы, ни открытых соединений
        put({A2: {"awg": 443}}, {a: A2})
        f = far(conf(a))
        got = [works(f), inaddr.drop()]
        time.sleep(3)
        got += [f.site(), sh("nft", "list", "table", "inet", inaddr.TABLE, check=False).returncode != 0]
        check("панель уходит: таблицы нет, открытое соединение не идёт", got[0] == "ok" and got[2].startswith("FAIL") and got[3], got)
        put({})
        left = {e.who for e in inaddr.standing()} - {"go"}
        check("вести нечего — своих портов в таблице нет", not left, left)
        bad = [str(m["msg"]) for m in eng.events if m not in said and m["level"] == "error"]
        check("свои порты: ни одной ошибки в событиях", not bad, bad)
    finally:
        for f in fars:
            f.down()
        for p in procs:
            p.kill()
        sh("nft", "delete", "table", "inet", "e2e_in", check=False)
        sh("docker", "rm", "-f", "awgr-e2e-sit", check=False)
        for pk in keys:
            try:
                eng.srv.delete_client(pk)
            except Exception as e:  # noqa: BLE001
                print("own_ports: the client stays:", e)
        eng.store.mutate(lambda s: (s.clear(), s.update(was)))
        passes(2)
        sh("ip", "addr", "del", f"{A2}/32", "dev", wan["dev"], check=False)
        if again:
            again()
        eng.events[:] = said
    assert users

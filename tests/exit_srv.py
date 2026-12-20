"""Выходы WireGuard и AmneziaWG рядом — сценарий сетевых тестов (1.27.0, этап 3.1, часть 4; Р25, С6, С19): один и тот же в режиме
хоста (host_e2e.py) и в маршрутизаторе на настоящем Docker (container_e2e.py router).

Выходные серверы — в соседних сетях за хостом: обычный WireGuard на WireGuard ядра и AmneziaWG с маскировкой (amneziawg-go).
Сайт X_SITE есть у каждого внутри (отвечает своим именем: видно, через какой выход пришёл клиент) и за хостом — туда попадает
только то, что прошло мимо выхода (счётчик: должно быть 0). X_PUSH — сайт правила по доменам внутри выхода WireGuard: шлёт без конца.
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time

from app import config, lists, protos
from app.engine import tunnels
from app.store import Store

HERE = os.path.dirname(os.path.abspath(__file__))
X_SITE = "198.51.100.90"
X_PUSH = "198.51.100.91"
MASK = "Jc = 4\nJmin = 40\nJmax = 70\nS1 = 50\nS2 = 60\nH1 = 11\nH2 = 22\nH3 = 33\nH4 = 44\n"
GET = r"""
import socket,sys
s=socket.socket(); s.settimeout(2)
try:
    s.connect((sys.argv[1], 80)); print(s.recv(100).decode() or "EMPTY")
except OSError as e: print("FAIL", e)
"""
PUSH = r"""
import socket,sys,threading,time
ls=socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind((sys.argv[1], 80)); ls.listen(8)
def one(c):
    try:
        print("OPEN", c.recv(2000)[:5], flush=True)
        while True: c.sendall(b"x"*100); time.sleep(0.2)
    except OSError as e: print("END", type(e).__name__, flush=True)
while True: threading.Thread(target=one, args=(ls.accept()[0],), daemon=True).start()
"""
HOLD = r"""
import socket,sys
s=socket.create_connection((sys.argv[1], 80), 5); s.sendall(b"GET / HTTP/1.1\r\nHost: push.test\r\n\r\n"); s.settimeout(90)
while s.recv(4096): pass
"""


def sh(*cmd, check=True, **kw):
    r = subprocess.run(list(cmd), capture_output=True, text=True, timeout=kw.pop("timeout", 60), **kw)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(cmd)}: {(r.stderr or r.stdout).strip()[-400:]}")
    return r


def nx(ns, *cmd, **kw):
    return sh("nsenter", f"--net=/var/run/netns/{ns}", "--", *cmd, **kw)


class Exit:
    """Выходной сервер в своей сети за хостом. n — номер: сети 192.0.8.<4n>/30 и 10.98.<n>.0/24. masked — AmneziaWG с
    маскировкой на amneziawg-go, иначе — обычный WireGuard ядра."""

    def __init__(self, n: int, name: str, masked: bool):
        self.n, self.name, self.masked, self.procs = n, name, masked, []
        self.ns, self.dev, self.port = f"awgrxs{n}", f"awgrsrv{n}", 51900 + n
        self.host, self.ip = f"192.0.8.{4 * n + 1}", f"192.0.8.{4 * n + 2}"
        self.inner = f"10.98.{n}"
        tool = "awg" if masked else "wg"
        self.spriv, self.cpriv = (sh(tool, "genkey").stdout.strip() for _ in range(2))
        self.spub, self.cpub = (sh(tool, "pubkey", input=k + "\n").stdout.strip() for k in (self.spriv, self.cpriv))

    def up(self) -> "Exit":
        sh("ip", "netns", "add", self.ns)
        sh("ip", "link", "add", f"awgrxh{self.n}", "type", "veth", "peer", "name", "eth0", "netns", self.ns)
        sh("ip", "addr", "add", f"{self.host}/30", "dev", f"awgrxh{self.n}")
        sh("ip", "link", "set", f"awgrxh{self.n}", "up")
        for c in (["addr", "add", f"{self.ip}/30", "dev", "eth0"], ["link", "set", "eth0", "up"], ["link", "set", "lo", "up"],
                  ["route", "add", "default", "via", self.host], ["addr", "add", f"{X_SITE}/32", "dev", "lo"],
                  ["addr", "add", "1.1.1.1/32", "dev", "lo"]):
            nx(self.ns, "ip", *c)
        srv = os.path.join(HERE, "e2e_servers.py")
        self.procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{self.ns}", "--", sys.executable, srv, "http", self.name,
                                            X_SITE, "1.1.1.1"]))
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
            f.write(f"[Interface]\nPrivateKey = {self.spriv}\nListenPort = {self.port}\n{MASK if self.masked else ''}\n"
                    f"[Peer]\nPublicKey = {self.cpub}\nAllowedIPs = {self.inner}.2/32\n")
        if self.masked:
            log = open(f"/tmp/{self.dev}.log", "w")
            self.procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{self.ns}", "--", "amneziawg-go", "-f", self.dev],
                                               stdout=log, stderr=log))
            for _ in range(50):
                if os.path.exists(f"/var/run/amneziawg/{self.dev}.sock"):
                    break
                time.sleep(0.1)
            nx(self.ns, "awg", "setconf", self.dev, f.name)
        else:
            nx(self.ns, "ip", "link", "add", self.dev, "type", "wireguard")
            nx(self.ns, "wg", "setconf", self.dev, f.name)
        os.unlink(f.name)
        nx(self.ns, "ip", "addr", "add", f"{self.inner}.1/24", "dev", self.dev)
        nx(self.ns, "ip", "link", "set", self.dev, "up")
        return self

    def conf(self, port: int | None = None) -> str:
        """Конфиг выхода, как его дал бы хозяин сервера."""
        return (f"[Interface]\nPrivateKey = {self.cpriv}\nAddress = {self.inner}.2/32\nMTU = 1380\n{MASK if self.masked else ''}\n"
                f"[Peer]\nPublicKey = {self.spub}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {self.ip}:{port or self.port}\n"
                f"PersistentKeepalive = 5\n")

    def down(self) -> None:
        for p in self.procs:
            p.kill()
        sh("ip", "netns", "del", self.ns, check=False)
        sh("ip", "link", "del", f"awgrxh{self.n}", check=False)


class Visits:
    """Клиент ходит на сайт каждые 0,3 с, пока идёт действие: что ему отвечали."""

    def __init__(self, get):
        self.got, self.stop = [], threading.Event()

        def run():
            while not self.stop.is_set():
                self.got.append(get())
                time.sleep(0.3)
        self.th = threading.Thread(target=run, daemon=True)
        self.th.start()

    def done(self) -> list[str]:
        self.stop.set()
        self.th.join(10)
        return self.got


def kind_of(t, iface: str) -> str:
    """Чем работает туннель: wireguard, amneziawg, tun; нет интерфейса — «»."""
    p = t.ns(["ip", "-d", "-j", "link", "show", iface], check=False)
    try:
        links = json.loads(p.stdout or "[]")
    except ValueError:
        links = []
    return (links[0].get("linkinfo") or {}).get("info_kind") or "?" if links else ""


def side_by_side(check, eng, passes, site_ns: str, site_gw: str, clients: dict[str, tuple[str, str]]) -> None:
    """clients — {"awg": (сеть, интерфейс туннеля), "wg": …}; site_gw — адрес сети сайта на связи с хостом."""
    was = eng.store.snapshot()
    said = list(eng.events)
    procs, exits = [], []
    push_log = os.path.join(tempfile.mkdtemp(), "push")
    get = lambda who: nx(clients[who][0], sys.executable, "-c", GET, X_SITE, check=False, timeout=20).stdout.strip()  # noqa: E731

    def past() -> int:
        p = sh("nft", "-j", "list", "table", "inet", "e2e_x", check=False)
        return sum(e["counter"]["packets"] for x in json.loads(p.stdout or "{}").get("nftables", [])
                   for e in (x.get("rule", {}).get("expr") or []) if "counter" in e)

    def route(awg, wg, n=2):
        def fn(s):
            s["routing"]["default"] = awg
            protos.set_route(s, "wg", wg)
        eng.store.mutate(fn)
        passes(n)

    def see(who, want, secs=45) -> str:
        """Пока не ответит тот, кого ждём (want — имя выхода; None — никто), с проходами панели; → «ok» или последний ответ."""
        end = time.time() + secs
        while True:
            got = get(who)
            if (got.startswith(want + " ") if want else got.startswith("FAIL")):
                return "ok"
            if time.time() > end:
                return got or "?"
            passes(1)
    rt = lambda uid: eng.rt.get(uid)  # noqa: E731
    try:
        # сайт за хостом: сюда приходит только прошедшее мимо выхода
        nx(site_ns, "ip", "addr", "add", f"{X_SITE}/32", "dev", "lo", check=False)
        sh("ip", "route", "replace", f"{X_SITE}/32", "via", site_gw)
        procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{site_ns}", "--", sys.executable,
                                       os.path.join(HERE, "e2e_servers.py"), "http", "PAST", X_SITE]))
        tunnels_of = ", ".join(f'"{config.IFACE_PREFIX}{n}"' for n in range(1, 10))      # awgr* — и кабели самого теста
        sh("nft", "-f", "-", input=("table inet e2e_x {\n chain f {\n  type filter hook postrouting priority -10; policy accept;\n"
                                    f"  oifname != {{ {tunnels_of} }} ip daddr {{ {X_SITE}, {X_PUSH} }} counter\n }}\n}}\n"))
        for ns, dev in clients.values():
            nx(ns, "ip", "route", "replace", f"{X_SITE}/32", "dev", dev)
        exits += [Exit(1, "WGX", False).up(), Exit(2, "AWGX", True).up()]
        w, a = exits

        def add(s):
            for uid, name, conf, fb in (("uxwg", "X WireGuard", w.conf(), "block"), ("uxawg", "X AmneziaWG", a.conf(), "block")):
                s["upstreams"].append({"id": uid, "name": name, "num": Store.free_num(s), "config": conf, "enabled": True,
                                       "fallback": fb, "created": time.time()})
            # без правил сценария: с правилом по сайтам TCP 80 берёт посредник и ждёт, что первым заговорит клиент, а GET здесь молчит
            s["routing"]["rules"] = []
        eng.store.mutate(add)

        # ---- тест видит дорогу мимо
        route("direct", "direct")
        got, n = (see("awg", "PAST"), see("wg", "PAST")), past()
        check("выходы рядом: «Напрямую» оба клиента приходят к сайту за хостом (тест видит дорогу мимо)", got == ("ok", "ok") and n > 0,
              (got, n))

        # ---- каждый — через свой, потом накрест
        route("up:uxwg", "up:uxawg")
        zero = past()
        got = see("awg", "WGX"), see("wg", "AWGX")
        check("выходы рядом: клиент AmneziaWG — через выход WireGuard, клиент WireGuard — через выход AmneziaWG", got == ("ok", "ok"),
              (got, eng.health.get("uxwg"), eng.health.get("uxawg"), eng.events[-5:]))
        t = eng.target
        kinds = kind_of(t, rt("uxwg").iface) if rt("uxwg") else "", kind_of(t, rt("uxawg").iface) if rt("uxawg") else ""
        check("выходы рядом: выход WireGuard — на WireGuard ядра, выход AmneziaWG — на своём движке", kinds[0] == "wireguard"
              and kinds[1] in ("tun", "amneziawg") and eng.wg_exits_engine() == "wg", kinds)
        check("выходы рядом: пробного интерфейса не осталось", not kind_of(t, tunnels.WG_PROBE_IF), kind_of(t, tunnels.WG_PROBE_IF))
        route("up:uxawg", "up:uxwg")
        got = see("awg", "AWGX"), see("wg", "WGX")
        check("выходы рядом: …и накрест", got == ("ok", "ok"), got)

        # ---- что видит панель: рукопожатие, трафик, адрес — у обоих видов
        passes(2)
        h = {u: eng.health.get(u) or {} for u in ("uxwg", "uxawg")}
        check("выходы рядом: панель видит оба — работает, трафик в обе стороны, адрес сервера",
              all(x.get("state") == "up" and x.get("rx", 0) > 0 and x.get("tx", 0) > 0 for x in h.values())
              and h["uxwg"].get("endpoint") == f"{w.ip}:{w.port}" and h["uxawg"].get("endpoint") == f"{a.ip}:{a.port}", h)
        month = {u: eng.traffic.out_month(u) for u in h}
        check("выходы рядом: учёт трафика у обоих", all(min(v) > 0 for v in month.values()), month)
        kept = rt("uxwg"), rt("uxawg")
        passes(3)
        check("выходы рядом: проходы туннелей не перезапускают", (rt("uxwg"), rt("uxawg")) == kept, "")

        # ---- движок AmneziaWG меняют: его выходы перезапускаются, клиенты выхода WireGuard ничего не замечают
        v = Visits(lambda: get("wg"))
        eng._stop_awg()
        blocked = get("awg")
        passes(3)
        got = see("awg", "AWGX")
        seen = v.done()
        check("выходы рядом: выход AmneziaWG перезапущен со своим движком — его клиент ждал, а не шёл мимо",
              blocked.startswith("FAIL") and got == "ok" and rt("uxawg") is not kept[1], (blocked, got))
        check("выходы рядом: …а выход WireGuard работал без перерыва", rt("uxwg") is kept[0] and len(seen) > 3
              and all(x.startswith("WGX ") for x in seen), [x for x in seen if not x.startswith("WGX ")] or len(seen))

        # ---- туннель пропал из ядра: отказ, а не мимо; проход поднимает его снова
        rt("uxwg").started -= tunnels.FLAP_SECS + 1            # работал долго: иначе — пауза, как у неудачного запуска
        t.ns(["ip", "link", "del", rt("uxwg").iface])
        got = get("wg")
        check("выходы рядом: туннель WireGuard пропал — отказ, мимо — 0", got.startswith("FAIL") and past() == zero, (got, past() - zero))
        got = see("wg", "WGX")
        check("выходы рядом: …следующий проход поднял его", got == "ok" and kind_of(t, rt("uxwg").iface) == "wireguard", got)

        # ---- панель запущена заново (новая цель): до ответа выходов — отказ, а не мимо
        eng.target.exists = False
        v1, v2 = Visits(lambda: get("wg")), Visits(lambda: get("awg"))
        passes(3)
        got = see("wg", "WGX"), see("awg", "AWGX")
        s1, s2 = v1.done(), v2.done()
        check("выходы рядом: правила и туннели ставятся заново — клиенты ждут, мимо — 0", got == ("ok", "ok") and past() == zero
              and not any(x.startswith("PAST") for x in s1 + s2), (got, past() - zero, s1[:4], s2[:4]))

        # ---- правило по доменам в выход WireGuard; посредник и туннель перезапускаются вместе (перезапуск панели), сайт шлёт
        # дальше: сброс ядра — через выход (сайт узнаёт, что соединения нет), а не мимо него с адресом туннеля
        nx(w.ns, "ip", "addr", "add", f"{X_PUSH}/32", "dev", "lo")
        with open(push_log, "w") as f:
            procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{w.ns}", "--", sys.executable, "-c", PUSH, X_PUSH], stdout=f))
        sh("ip", "route", "replace", f"{X_PUSH}/32", "via", site_gw)
        cns, cdev = clients["awg"]
        nx(cns, "ip", "route", "replace", f"{X_PUSH}/32", "dev", cdev)
        lst = {"id": "lxpush", "kind": "domains", "source": "push.test\n", "name": "X push"}
        lst.update(lists.refresh(lst))

        def by_name(s):
            s["lists"].append(lst)
            s["routing"].update(default="block", rules=[{"id": "r_xpush", "lists": ["lxpush"], "outbound": "up:uxwg", "enabled": True, "comment": ""}])
        eng.store.mutate(by_name)
        passes(2)
        push = lambda: open(push_log).read().split("\n")  # noqa: E731
        hold = None
        for _ in range(10):
            hold = subprocess.Popen(["nsenter", f"--net=/var/run/netns/{cns}", "--", sys.executable, "-c", HOLD, X_PUSH], stderr=subprocess.DEVNULL)
            procs.append(hold)
            time.sleep(2)
            if any(x.startswith("OPEN") for x in push()) and hold.poll() is None:
                break
            passes(1)
        opened = [x for x in push() if x.startswith("OPEN")]
        n = past()
        rt("uxwg").started -= tunnels.FLAP_SECS + 1
        t.ns(["ip", "link", "del", rt("uxwg").iface])
        eng.sni.proc.kill()
        eng.sni.proc.wait(10)
        time.sleep(1)
        passes(2)
        end = time.time() + 30
        while time.time() < end and not any(x.startswith("END") for x in push()):
            time.sleep(0.5)
        check("выходы рядом: посредник и туннель перезапущены — сброс пришёл сайту через выход, мимо — 0",
              bool(opened) and any(x.startswith("END") for x in push()) and past() == n, (push(), past() - n))
        # правило — прочь: посредник, упавший сразу после запуска, вернётся через минуту и взял бы TCP 80 остальных шагов (GET молчит)
        eng.store.mutate(lambda s: s["routing"].update(rules=[]))
        route("up:uxawg", "up:uxwg")

        # ---- ядро без WireGuard (OpenVZ, LXC): тот же выход на движке AmneziaWG, сервер его тот же
        eng.wg_kernel = lambda t: False
        passes(2)
        got = see("wg", "WGX")
        k = kind_of(t, rt("uxwg").iface) if rt("uxwg") else ""
        del eng.wg_kernel
        check("выходы рядом: ядро без WireGuard — тот же выход на движке AmneziaWG", got == "ok" and k in ("tun", "amneziawg"), (got, k))
        passes(2)
        got = see("wg", "WGX")
        k = kind_of(t, rt("uxwg").iface) if rt("uxwg") else ""
        check("выходы рядом: …и снова на WireGuard ядра", got == "ok" and k == "wireguard", (got, k))

        # ---- выход WireGuard, который не отвечает: сначала клиенты ждут, потом идут по его резерву
        eng.store.mutate(lambda s: s["upstreams"].append({"id": "uxdead", "name": "X dead", "num": Store.free_num(s), "enabled": True,
                                                          "config": w.conf(port=9), "fallback": "up:uxawg", "created": time.time()}))
        route("direct", "up:uxdead", n=1)
        got, st = get("wg"), (eng.health.get("uxdead") or {}).get("state")
        check("выходы рядом: выход WireGuard подключается — его клиенты ждут, а не на резерве", got.startswith("FAIL") and st == "connecting",
              (got, st))
        got = see("wg", "AWGX", secs=tunnels.CONNECTING_SECS + 20)
        check("выходы рядом: …не ответил — его клиенты на резервном выходе", got == "ok", (got, eng.health.get("uxdead")))
        n = past()
        route("block", "block")
        got = get("awg"), get("wg")
        check("выходы рядом: за всё время мимо выходов — ни пакета", n == zero, n - zero)
        check("выходы рядом: «Блокировать» — отказ, мимо — 0", all(x.startswith("FAIL") for x in got) and past() == n, (got, past() - n))

        # ---- выход выключили: туннеля нет
        num = rt("uxwg").iface
        eng.store.mutate(lambda s: [u.update(enabled=False) for u in s["upstreams"] if u["id"] == "uxwg"])
        passes(1)
        check("выходы рядом: выключенный выход WireGuard — интерфейса нет", not kind_of(t, num), kind_of(t, num))
    finally:
        eng.__dict__.pop("wg_kernel", None)
        eng.store.mutate(lambda s: s.update(routing=was["routing"], upstreams=was["upstreams"], settings=was["settings"], lists=was["lists"]))
        passes(3)
        eng.events[:] = said
        for p in procs:
            p.kill()
        for x in exits:
            x.down()
        sh("nft", "delete", "table", "inet", "e2e_x", check=False)
        for x in (X_SITE, X_PUSH):
            sh("ip", "route", "del", f"{x}/32", check=False)
        nx(clients["awg"][0], "ip", "route", "del", f"{X_PUSH}/32", "dev", clients["awg"][1], check=False)
        nx(site_ns, "ip", "addr", "del", f"{X_SITE}/32", "dev", "lo", check=False)
        for ns, dev in clients.values():
            nx(ns, "ip", "route", "del", f"{X_SITE}/32", "dev", dev, check=False)
    left = [i for i in (f"{config.IFACE_PREFIX}{n}" for n in range(1, 9)) if kind_of(eng.target, i)
            and i not in {r.iface for r in eng.rt.values()}]
    check("выходы рядом: убрали — туннелей выходов не осталось", not left, left)

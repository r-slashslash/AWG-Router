"""Выходы WireGuard и AmneziaWG рядом — сценарий сетевых тестов (1.27.0, этап 3.1, часть 4; Р25, С6, С19): один и тот же в режиме
хоста (host_e2e.py) и в маршрутизаторе на настоящем Docker (container_e2e.py router).

Выходные серверы — в соседних сетях за хостом: обычный WireGuard на WireGuard ядра и AmneziaWG с маскировкой (amneziawg-go).
Сайт X_SITE есть у каждого внутри (отвечает своим именем: видно, через какой выход пришёл клиент) и за хостом — туда попадает
только то, что прошло мимо выхода (счётчик: должно быть 0). X_PUSH — сайт правила по доменам внутри выхода WireGuard: шлёт без конца.

devices (этап 3.2, часть 3б): клиент из двух устройств на разных протоколах — один выход, одна балансировка, смена обрывает оба.

new_devices (часть 3г): новое устройство клиента со своим выходом и заблокированного стучится, пока правил с его адресом ещё нет, — и другой
протокол устройства, и устройство, которое вернула копия: ни пакета мимо, прежний ключ не работает.

dial_clients (часть 6б): сервер панели сам звонит клиенту (сторона B обратного выхода) — устройству с конфигом, который выдала панель.

road_changes (часть 5): дорога выхода меняется на ходу. Выход упал или вернулся — открытые соединения («звонок» по UDP одним сокетом и
долгое TCP) не молчат; сервер выхода во внутренней сети (#70) — через неё, что бы ни было с исходящими адресами; режут поток (адрес и
порт отправителя, #75, #76) — новый порт; у сервера выхода два адреса (#70) — переход на запасной и обратно без обрыва.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time

from app import awgconf, config, groups, lists, protos, users
from app.engine import common, roads, spare, tunnels
from app.store import TEXT_KINDS, Store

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
# то же, как браузер: первым говорит клиент. С общим правилом по сайтам TCP 80 берёт посредник и ждёт имени, а GET молчит (Щ1.02)
ASK = GET.replace("80)); print", "80)); s.sendall(b'GET / HTTP/1.1\\r\\nHost: dial.test\\r\\n\\r\\n'); print")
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

# сайт: эхо UDP и TCP с именем того, кто отвечает
ECHO = r"""
import socket,sys,threading
name,ip=sys.argv[1].encode(),sys.argv[2]
u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.bind((ip,5353))
t=socket.socket(); t.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); t.bind((ip,5354)); t.listen(16)
def one(c):
    try:
        while c.recv(100): c.sendall(name+b"\n")
    except OSError: pass
def tcp():
    while True: threading.Thread(target=one,args=(t.accept()[0],),daemon=True).start()
threading.Thread(target=tcp,daemon=True).start()
while True:
    try: d,a=u.recvfrom(2000); u.sendto(name,a)
    except OSError: pass
"""
# сервер DNS за выходом: на любой вопрос — ответ (свои вопросы панели, spare.py)
DNS = r"""
import socket,sys
u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.bind((sys.argv[1],53))
while True:
    try: d,a=u.recvfrom(2000); u.sendto(d,a)
    except OSError: pass
"""
# клиент: «звонок» — один сокет UDP на весь прогон; долгое TCP: END — оборвалось, приложение открывает новое
CALL = r"""
import socket,sys,threading,time
ip=sys.argv[1]
def out(*a): print(round(time.time(),2),*a,flush=True)
def udp():
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(0.5); s.connect((ip,5353))
    while True:
        try: s.send(b"x"); out("U",s.recv(100).decode())
        except OSError: out("U","-")
        time.sleep(0.2)
def tcp():
    while True:
        s=socket.socket(); s.settimeout(2)
        try:
            s.connect((ip,5354)); out("T","OPEN")
            while True:
                s.sendall(b"x")
                try: out("T",s.recv(100).decode().split()[0])
                except socket.timeout: out("T","-")
                time.sleep(0.3)
        except (OSError,IndexError) as e: out("T","END",type(e).__name__)
        s.close(); time.sleep(0.3)
threading.Thread(target=udp,daemon=True).start(); tcp()
"""

# устройство, которое не ждёт ответа: пакеты к сайту без остановки
KNOCK = r"""
import socket,sys,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
while True:
    try: s.sendto(b"x",(sys.argv[1],5353))
    except OSError: pass
    time.sleep(0.02)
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
    маскировкой на amneziawg-go, иначе — обычный WireGuard ядра. Есть у него и внутренняя сеть с хостом, как у одного провайдера:
    10.77.<n>.0/30 (веха awgrxi<n> ↔ in0)."""

    def __init__(self, n: int, name: str, masked: bool):
        self.n, self.name, self.masked, self.procs = n, name, masked, []
        self.ns, self.dev, self.port = f"awgrxs{n}", f"awgrsrv{n}", 51900 + n
        self.host, self.ip = f"192.0.8.{4 * n + 1}", f"192.0.8.{4 * n + 2}"
        self.inner = f"10.98.{n}"
        self.in_host, self.in_ip = f"10.77.{n}.1", f"10.77.{n}.2"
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
        sh("ip", "link", "add", f"awgrxi{self.n}", "type", "veth", "peer", "name", "in0", "netns", self.ns)
        sh("ip", "addr", "add", f"{self.in_host}/30", "dev", f"awgrxi{self.n}")
        sh("ip", "link", "set", f"awgrxi{self.n}", "up")
        nx(self.ns, "ip", "addr", "add", f"{self.in_ip}/30", "dev", "in0")
        nx(self.ns, "ip", "link", "set", "in0", "up")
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

    def peer(self) -> str:
        """Откуда к серверу пришёл последний пакет выхода панели: «адрес:порт» или «»."""
        out = nx(self.ns, "awg" if self.masked else "wg", "show", self.dev, "endpoints").stdout.split()
        return out[1] if len(out) > 1 and out[1] != "(none)" else ""

    def forget(self) -> None:
        """Сервер забыл выход панели (перезапуск): прежний сеанс мёртв, нужно новое рукопожатие."""
        tool = "awg" if self.masked else "wg"
        nx(self.ns, tool, "set", self.dev, "peer", self.cpub, "remove")
        nx(self.ns, tool, "set", self.dev, "peer", self.cpub, "allowed-ips", f"{self.inner}.2/32")

    def conf(self, port: int | None = None, host: str | None = None) -> str:
        """Конфиг выхода, как его дал бы хозяин сервера."""
        return (f"[Interface]\nPrivateKey = {self.cpriv}\nAddress = {self.inner}.2/32\nMTU = 1380\n{MASK if self.masked else ''}\n"
                f"[Peer]\nPublicKey = {self.spub}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {host or self.ip}:{port or self.port}\n"
                f"PersistentKeepalive = 5\n")

    def down(self) -> None:
        for p in self.procs:
            p.kill()
        sh("ip", "netns", "del", self.ns, check=False)
        sh("ip", "link", "del", f"awgrxh{self.n}", check=False)
        sh("ip", "link", "del", f"awgrxi{self.n}", check=False)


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


class Talk:
    """Открытые соединения клиента (CALL): что отвечали «звонку» (U) и долгому TCP (T) с отметки mark."""

    def __init__(self, ns: str):
        self.log = os.path.join(tempfile.mkdtemp(), "talk")
        self.f = open(self.log, "w")
        self.p = subprocess.Popen(["nsenter", f"--net=/var/run/netns/{ns}", "--", sys.executable, "-c", CALL, X_SITE], stdout=self.f)
        self.t0 = 0.0

    def mark(self) -> None:
        self.t0 = time.time()

    def got(self, kind: str) -> list[str]:
        out = []
        with open(self.log) as f:
            for ln in f:
                t, k, v = (ln.split(None, 2) + ["", ""])[:3]
                if ln.endswith("\n") and k == kind and float(t) >= self.t0:
                    out.append(v.strip())
        return out

    def wait(self, want: str, secs=20, tail=3) -> bool:
        """И «звонок», и TCP отвечают именем want — последние tail раз подряд."""
        end = time.time() + secs
        while time.time() < end:
            if all(self.got(k)[-tail:] == [want] * tail for k in "UT"):
                return True
            time.sleep(0.3)
        return False

    def stop(self) -> None:
        self.p.kill()
        self.p.wait()
        self.f.close()


def road_changes(check, eng, passes, site_ns: str, site_gw: str, clients: dict[str, tuple[str, str]], second: str, on: str = "") -> None:
    """second — второй адрес хоста, on — интерфейс, на котором он стоит (режим контейнера: адрес подставляет сеть Docker). Режим хоста —
    без on: «дорога в интернет» у адреса — к самому серверу выхода, настоящую машины стенд не трогает."""
    was, said = eng.store.snapshot(), list(eng.events)
    procs, exits, talks = [], [], []
    patched = {k: getattr(eng, k) for k in ("_addr_probe", "_wan")}
    every, back_every, stop = roads.PORT_EVERY, spare.BACK, threading.Event()
    heard = lambda t0: [m["msg"].key for m in eng.events if m["t"] >= t0]  # noqa: E731

    def limit(uid, rekey):
        """Сколько рукопожатию можно быть старым — выход «лёг» через секунды, а не через три минуты."""
        u = next(u for u in eng.store.snapshot()["upstreams"] if u["id"] == uid)
        eng.parsed(u).rekey_after = rekey

    def state_of(uid, want, secs=40) -> str:
        end = time.time() + secs
        while time.time() < end:
            passes(1)
            if (eng.health.get(uid) or {}).get("state") == want:
                return "ok"
        return str(eng.health.get(uid))

    def route(awg, wg):
        def fn(s):
            s["routing"].update(default=awg, rules=[])
            protos.set_route(s, "wg", wg)
        eng.store.mutate(fn)
        passes(2)
    try:
        nx(site_ns, "ip", "addr", "add", f"{X_SITE}/32", "dev", "lo", check=False)
        sh("ip", "route", "replace", f"{X_SITE}/32", "via", site_gw)
        for ns, dev in clients.values():
            nx(ns, "ip", "route", "replace", f"{X_SITE}/32", "dev", dev)
        w, a = Exit(4, "WGR", False), Exit(5, "AWGR", True)
        exits += [w.up(), a.up()]
        for ns, name in ((site_ns, "PAST"), (w.ns, w.name), (a.ns, a.name)):
            procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{ns}", "--", sys.executable, "-c", ECHO, name, X_SITE]))

        def add(s):
            for uid, name, conf in (("ux4", "X road WireGuard", w.conf()), ("ux5", "X road AmneziaWG", a.conf())):
                s["upstreams"].append({"id": uid, "name": name, "num": Store.free_num(s), "config": conf, "enabled": True,
                                       "fallback": "direct", "created": time.time(), "bind": "system" if uid == "ux5" else ""})
        eng.store.mutate(add)
        route("up:ux5", "up:ux4")

        # ---- выход упал, резерв — «Напрямую»: звонок и долгое соединение переезжают, а не молчат; у соседа — ни одного обрыва
        for who, uid, own, other, far in (("wg", "ux4", "WGR", "awg", "AWGR"), ("awg", "ux5", "AWGR", "wg", "WGR")):
            kind = {"wg": "WireGuard", "awg": "AmneziaWG"}[who]
            mine, his = Talk(clients[who][0]), Talk(clients[other][0])
            talks += [mine, his]
            ups = state_of("ux4", "up"), state_of("ux5", "up")
            ok = mine.wait(own) and his.wait(far)
            check(f"дорога: выход {kind} — звонок и долгое TCP через него", ok, (ups, mine.got("U")[-3:], mine.got("T")[-3:], his.got("U")[-3:]))
            his.mark()
            mine.mark()
            limit(uid, -69)
            fell = state_of(uid, "stale")
            ok = mine.wait("PAST")
            check(f"дорога: выход {kind} упал — звонок тем же сокетом идёт по резерву, TCP оборвалось и открыто заново",
                  fell == "ok" and ok and any(x.startswith("END") for x in mine.got("T")), (fell, mine.got("U")[-3:], mine.got("T")[-8:]))
            silent = [len(x) for x in "".join("-" if v == "-" else "+" for v in mine.got("U")).split("+") if x]
            check("дорога: …молчал не дольше трёх секунд", max(silent or [0]) <= 5, silent)
            mine.mark()
            limit(uid, 120)
            back = state_of(uid, "up")
            ok = mine.wait(own)
            check(f"дорога: выход {kind} вернулся — снова через него, TCP с резерва оборвалось", back == "ok" and ok
                  and any(x.startswith("END") for x in mine.got("T")), (back, mine.got("U")[-3:], mine.got("T")[-8:]))
            h = his.got("T"), his.got("U")
            check("дорога: …а у клиента другого выхода — ни одного обрыва", not any(x.startswith("END") for x in h[0])
                  and set(h[0]) == set(h[1]) == {far}, (sorted(set(h[0])), sorted(set(h[1]))))
            mine.stop()
            his.stop()

        # ---- резерв «Блокировать»: соединения ждут, выход вернулся — продолжаются
        eng.store.mutate(lambda s: [u.update(fallback="block") for u in s["upstreams"] if u["id"] == "ux4"])
        passes(1)
        mine = Talk(clients["wg"][0])
        talks.append(mine)
        ok = mine.wait("WGR")
        mine.mark()
        limit("ux4", -69)
        fell = state_of("ux4", "stale")
        time.sleep(3)
        quiet = mine.got("U")[-3:]
        limit("ux4", 120)
        back = state_of("ux4", "up")
        ok = ok and mine.wait("WGR")
        check("дорога: резерв «Блокировать» — мимо ничего, выход вернулся — те же соединения продолжились", ok and (fell, back) == ("ok", "ok")
              and quiet == ["-"] * 3 and not any(x.startswith("END") for x in mine.got("T")) and "PAST" not in mine.got("U"),
              (fell, back, quiet, mine.got("T")[-6:]))

        # ---- режут поток: адрес сервера открыт, а пакеты с прежнего порта пропадают — новый порт проходит (#75, #76)
        roads.PORT_EVERY = 10 ** 6
        port = w.peer().rpartition(":")[2]
        nx(w.ns, "nft", "-f", "-", input="table ip e2e_cut {\n chain c {\n  type filter hook prerouting priority -300;\n"
           f"  iifname eth0 udp sport {port} counter drop\n }}\n}}\n")
        w.forget()
        mine.mark()
        time.sleep(22)                  # 15 с без ответа — новое рукопожатие, дальше попытка каждые 5 с
        check("дорога: поток режут — с прежнего порта рукопожатие не проходит", w.peer() == "" and set(mine.got("U")[-10:]) == {"-"},
              (port, w.peer(), mine.got("U")[-3:]))
        t0, r = time.time(), eng.rt["ux4"]
        limit("ux4", -60)
        fell = state_of("ux4", "stale", 30)
        port2 = t_port(eng.target, r)
        check("дорога: …выход лёг — панель сразу взяла новый порт отправителя и сказала об этом", fell == "ok" and port2 not in ("", port)
              and heard(t0).count("ev.exit_port") == 1, (fell, port, port2, heard(t0)))
        back = state_of("ux4", "up", 30)
        limit("ux4", 120)
        ok = mine.wait("WGR", 30)
        check("дорога: …и с него выход вернулся сам, туннель тот же", back == "ok" and ok and eng.rt["ux4"] is r
              and w.peer().rpartition(":")[2] == port2, (back, port2, w.peer(), mine.got("U")[-3:]))
        nx(w.ns, "nft", "delete", "table", "ip", "e2e_cut")
        mine.stop()

        # ---- #70: сервер выхода во внутренней сети провайдера
        addr = second
        if not on:
            on = f"awgrxh{w.n}"
            eng._wan = lambda: {"dev": on, "gw": w.ip}
        sh("ip", "addr", "add", f"{addr}/32", "dev", on, "label", f"{on}:aw")
        eng._addr_probe = lambda ip, k=None: {"ok": True, "ip": ip, "cc": "ZZ", "latency_ms": 1}

        def settings(out_main, state="ok"):
            eng.store.mutate(lambda s: s["settings"].update(out_hosts=[addr] if state else [], out_main=out_main))
            eng.addr_rt().clear()
            if state:
                eng.addr_rt()[addr] = {"state": state, "seen": addr, "cc": "ZZ", "at": time.time(), **({"fails": 3} if state == "failed" else {})}

        def spoof(on):
            nx(w.ns, "nft", "delete", "table", "ip", "e2e_spoof", check=False)
            if on:
                nx(w.ns, "nft", "-f", "-", input=f"table ip e2e_spoof {{\n chain c {{\n  type filter hook prerouting priority -300;\n  iifname \"in0\" ip saddr != {w.in_host} drop\n }}\n}}\n")

        def exit_to(host, **kw):
            """Выход заново (новое рукопожатие), с сервером по адресу host."""
            eng.store.mutate(lambda s: [u.update(config=w.conf(host=host), enabled=False, **kw) for u in s["upstreams"] if u["id"] == "ux4"])
            passes(1)
            eng.store.mutate(lambda s: [u.update(enabled=True) for u in s["upstreams"] if u["id"] == "ux4"])
            return state_of("ux4", "up", 25)
        for what, main, bind, state, filt in (("без дополнительных адресов", "", "", "", False),
                                              ("с основным исходящим адресом", addr, "", "ok", False),
                                              ("«Подключаться с адреса» — дополнительный, чужие адреса во внутреннюю сеть не пускают", "", addr, "ok", True),
                                              ("адрес, с которого подключаться, перестал работать", "", addr, "failed", False)):
            settings(main, state)
            spoof(filt)
            got = exit_to(w.in_ip, bind=bind)
            peer, said_by = w.peer().rpartition(":")[0], nx(clients["wg"][0], sys.executable, "-c", GET, X_SITE, check=False, timeout=20).stdout.strip()
            check(f"#70, сервер во внутренней сети, {what}: подключён через неё, клиент через выход", got == "ok" and peer == w.in_host
                  and said_by.startswith("WGR "), (got, peer, said_by, eng.rt["ux4"].mark if "ux4" in eng.rt else None))
        settings(addr, "ok")
        spoof(False)
        passes(2)
        got = exit_to(w.ip, bind="")
        check("#70: к внешнему адресу — по-прежнему с исходящего адреса", got == "ok" and eng.rt["ux4"].mark > 0 and w.peer().startswith(addr + ":"),
              (got, w.peer(), eng.addr_rt(), getattr(eng, "_addr_live", None)))

        # ---- «Запасной адрес сервера» (#70): основной — внутренний, запасной — внешний, к нему — с исходящего адреса
        spare.BACK = 6
        procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{w.ns}", "--", sys.executable, "-c", DNS, "1.1.1.1"]))

        def watch():
            while not stop.wait(spare.TICK):
                try:
                    eng._spare_tick(common.clock())
                except Exception as e:  # noqa: BLE001 — проход как раз перезапускает туннель
                    print("  spare:", type(e).__name__, e)
        threading.Thread(target=watch, daemon=True).start()

        def seen(x, src, secs) -> float:
            """Через сколько секунд сервер выхода x стал получать пакеты с адреса src (−1 — не дождались)."""
            t0 = time.time()
            while time.time() - t0 < secs:
                if x.peer().startswith(src + ":"):
                    return round(time.time() - t0, 1)
                time.sleep(0.1)
            return -1

        def gap(talk) -> int:
            """Самое долгое молчание звонка — сколько пакетов подряд (каждый — 0,7 с)."""
            return max([len(x) for x in "".join("-" if v == "-" else "+" for v in talk.got("U")).split("+")] or [0])
        got = exit_to(w.in_ip, spare=w.ip)
        mine, his = Talk(clients["wg"][0]), Talk(clients["awg"][0])
        talks += [mine, his]
        ok = mine.wait("WGR") and his.wait("AWGR")
        time.sleep(8)                   # за это время панель узнаёт, что за выходом на её вопросы отвечают
        check("запасной адрес: сначала — основной, по внутренней сети", got == "ok" and ok and w.peer().startswith(w.in_host + ":"), (got, w.peer()))
        mine.mark()
        his.mark()
        t0 = time.time()
        nx(w.ns, "ip", "link", "set", "in0", "down")
        at = seen(w, addr, 20)
        time.sleep(3)
        check("запасной адрес: внутренняя сеть пропала — туннель на запасном, с исходящего адреса; пауза у клиента — до 5 с", 0 < at <= 5
              and gap(mine) <= 7 and mine.wait("WGR"), (at, gap(mine), w.peer(), mine.got("U")[-4:], eng.events[-3:]))
        check("запасной адрес: …сказано один раз", heard(t0) == ["ev.exit_spare"], heard(t0))
        # сеть ожила и отвечает на ping, а порт сервера на ней закрыт: проба — и сразу обратно
        nx(w.ns, "nft", "-f", "-", input="table ip e2e_shut {\n chain c {\n  type filter hook prerouting priority -300;\n"
           "  iifname in0 meta l4proto udp counter drop\n }\n}\n")
        nx(w.ns, "ip", "link", "set", "in0", "up")
        time.sleep(14)
        tab = nx(w.ns, "nft", "list", "table", "ip", "e2e_shut").stdout
        tried = int((re.findall(r"packets (\d+)", tab) or ["0"])[0])
        check("запасной адрес: ping есть, порт закрыт — попробовала и вернулась на запасной", tried > 0 and w.peer().startswith(addr + ":")
              and mine.wait("WGR") and gap(mine) <= 7, (tried, w.peer(), gap(mine), mine.got("U")[-4:]))
        nx(w.ns, "nft", "delete", "table", "ip", "e2e_shut")
        at = seen(w, w.in_host, 60)
        time.sleep(3)
        check("запасной адрес: внутренняя сеть работает — туннель снова на основном, и сказано", at >= 0 and w.peer().startswith(w.in_host + ":")
              and heard(t0) == ["ev.exit_spare", "ev.exit_main"], (at, w.peer(), heard(t0)))
        ok = mine.wait("WGR")
        check("запасной адрес: за всё время у клиента ни одного обрыва и ничего мимо выхода", ok and "PAST" not in mine.got("U")
              and not any(x.startswith("END") for x in mine.got("T")), (sorted(set(mine.got("U"))), mine.got("T")[-6:]))
        check("запасной адрес: …а у клиента другого выхода — ни паузы", set(his.got("U")) == set(his.got("T")) == {"AWGR"}, sorted(set(his.got("U"))))
        # выход AmneziaWG на amneziawg-go: программа другая, и счётчик интерфейса у него — без служебных ответов
        procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{a.ns}", "--", sys.executable, "-c", DNS, "1.1.1.1"]))
        eng.store.mutate(lambda s: [u.update(config=a.conf(host=a.in_ip), spare=f"{a.ip}:{a.port}") for u in s["upstreams"] if u["id"] == "ux5"])
        passes(1)
        got, ok = state_of("ux5", "up"), his.wait("AWGR", 30)
        time.sleep(8)
        first = a.peer()
        his.mark()
        nx(a.ns, "ip", "link", "set", "in0", "down")
        at = seen(a, a.host, 20)
        time.sleep(2)
        check("запасной адрес: так же у выхода AmneziaWG на amneziawg-go", got == "ok" and ok and first.startswith(a.in_host + ":") and 0 < at <= 5
              and his.wait("AWGR") and gap(his) <= 7 and "PAST" not in his.got("U") and not any(x.startswith("END") for x in his.got("T")),
              (got, first, at, a.peer(), gap(his), his.got("T")[-4:], tunnels.tool_of(eng.rt["ux5"]), eng.rt["ux5"].engine))
    finally:
        stop.set()
        roads.PORT_EVERY, spare.BACK = every, back_every
        for k, v in patched.items():
            setattr(eng, k, v)
        for x in talks:
            if x.p.poll() is None:
                x.stop()
        eng.store.mutate(lambda s: s.update(routing=was["routing"], upstreams=was["upstreams"], settings=was["settings"]))
        eng.addr_rt().clear()
        passes(3)
        eng.events[:] = said
        for p in procs:
            p.kill()
        for x in exits:
            x.down()
        sh("ip", "addr", "del", f"{second}/32", "dev", on or "lo", check=False)
        sh("ip", "route", "del", f"{X_SITE}/32", check=False)
        nx(site_ns, "ip", "addr", "del", f"{X_SITE}/32", "dev", "lo", check=False)
        for ns, dev in clients.values():
            nx(ns, "ip", "route", "del", f"{X_SITE}/32", "dev", dev, check=False)


def t_port(t, r) -> str:
    """С какого порта подключается туннель выхода."""
    p = t.ns([tunnels.tool_of(r), "show", r.iface, "listen-port"], check=False)
    return (p.stdout or "").strip()


# ======================================================================= обратные выходы (PR #71; этап 3.1, часть 6а — сторона A)
JUNK = r"""
import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(2); s.sendto(bytes(148),(sys.argv[1],int(sys.argv[2])))
try: print("ANSWER", len(s.recvfrom(2000)[0]))
except OSError: print("SILENT")
"""


def reverse_exits(check, eng, passes, site_ns: str, site_gw: str, clients: dict[str, tuple[str, str]]) -> None:
    """Выход ждёт звонка своего сервера: в конфиге выхода ListenPort и нет Endpoint, сервер B звонит сам (у его клиента Endpoint — адрес
    хоста и этот порт). Обычный WireGuard (WireGuard ядра) и AmneziaWG с маскировкой (amneziawg-go), оба режима. В режиме контейнера
    туннель создаётся в сети хоста и переезжает в маршрутизатор: сокет слушает на хосте. Перед портом — «отказ всем» в INPUT, как у ufw:
    звонок проходит только через правило панели."""
    was, said = eng.store.snapshot(), list(eng.events)
    procs, exits, t0 = [], [], time.time()
    P = {"ur6": 51936, "ur7": 51937}
    get = lambda who: nx(clients[who][0], sys.executable, "-c", GET, X_SITE, check=False, timeout=20).stdout.strip()  # noqa: E731
    heard = lambda key: [m for m in eng.events if m["t"] >= t0 and getattr(m["msg"], "key", "") == key]  # noqa: E731

    def past() -> int:
        p = sh("nft", "-j", "list", "table", "inet", "e2e_x", check=False)
        return sum(e["counter"]["packets"] for x in json.loads(p.stdout or "{}").get("nftables", [])
                   for e in (x.get("rule", {}).get("expr") or []) if "counter" in e)

    def see(who, want, secs=45) -> str:
        end = time.time() + secs
        while True:
            got = get(who)
            if (got.startswith(want + " ") if want else got.startswith("FAIL")):
                return "ok"
            if time.time() > end:
                return got or "?"
            passes(1)

    def calls(x: Exit, port: int | None) -> None:
        """Сервер выхода звонит на хост (port) или замолкает (None)."""
        tool = "awg" if x.masked else "wg"
        if port is None:
            nx(x.ns, "ip", "link", "set", x.dev, "down")
            return
        nx(x.ns, "ip", "link", "set", x.dev, "up")
        nx(x.ns, tool, "set", x.dev, "peer", x.cpub, "endpoint", f"{x.host}:{port}", "persistent-keepalive", "5",
           "allowed-ips", f"{x.inner}.2/32")

    def rev_conf(x: Exit, port: int) -> str:
        return (f"[Interface]\nPrivateKey = {x.cpriv}\nAddress = {x.inner}.2/32\nListenPort = {port}\nMTU = 1380\n"
                f"{MASK if x.masked else ''}\n[Peer]\nPublicKey = {x.spub}\nAllowedIPs = 0.0.0.0/0, ::/0\n")

    def host_listens(port: int) -> bool:
        return bool(sh("ss", "-Huan", f"sport = :{port}", check=False).stdout.strip())
    try:
        nx(site_ns, "ip", "addr", "add", f"{X_SITE}/32", "dev", "lo", check=False)
        sh("ip", "route", "replace", f"{X_SITE}/32", "via", site_gw)
        procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{site_ns}", "--", sys.executable,
                                       os.path.join(HERE, "e2e_servers.py"), "http", "PAST", X_SITE]))
        tunnels_of = ", ".join(f'"{config.IFACE_PREFIX}{n}"' for n in range(1, 10))
        sh("nft", "-f", "-", input=("table inet e2e_x {\n chain f {\n  type filter hook postrouting priority -10; policy accept;\n"
                                    f"  oifname != {{ {tunnels_of} }} ip daddr {{ {X_SITE}, {X_PUSH} }} counter\n }}\n}}\n"))
        for ns, dev in clients.values():
            nx(ns, "ip", "route", "replace", f"{X_SITE}/32", "dev", dev)
        w, a = Exit(6, "RWG", False), Exit(7, "RAWG", True)
        exits += [w.up(), a.up()]
        # «отказ всем» на порты, как у ufw: без правила панели звонок до туннеля не дойдёт
        for p in P.values():
            sh("iptables", "-A", "INPUT", "-p", "udp", "--dport", str(p), "-j", "DROP")

        def add(s):
            for uid, x in (("ur6", w), ("ur7", a)):
                s["upstreams"].append({"id": uid, "name": f"X reverse {x.name}", "num": Store.free_num(s), "config": rev_conf(x, P[uid]),
                                       "enabled": True, "fallback": "block", "created": time.time()})
            s["routing"].update(default="up:ur7", rules=[])
            protos.set_route(s, "wg", "up:ur6")
        eng.store.mutate(add)
        passes(2)
        z = past()

        # ---- сервер ещё не звонил: «подключается» — блок, а не мимо
        got = get("awg"), get("wg")
        check("обратный выход: сервер ещё не звонил — клиенты в блоке, мимо — 0", all(x.startswith("FAIL") for x in got) and past() == z,
              (got, past() - z, eng.health.get("ur6"), eng.health.get("ur7")))
        rule = [ln for ln in sh("iptables", "-S", "INPUT").stdout.splitlines() if "awgr-rexit-udp" in ln]
        check("обратный выход: правило INPUT панели — на оба порта, раньше «отказа всем»", len(rule) == 1
              and all(str(p) in rule[0] for p in P.values()), sh("iptables", "-S", "INPUT").stdout[-800:])
        t = eng.target
        where = {uid: (host_listens(p), bool(t.ns(["ss", "-Huan", f"sport = :{p}"], check=False).stdout.strip()) if t.kind == "router"
                       else None) for uid, p in P.items()}
        check("обратный выход: порт слушает хост (в режиме контейнера — не маршрутизатор)", all(h and not r for h, r in where.values()), where)

        # ---- сервер позвонил: через выход, своим путём
        calls(w, P["ur6"])
        calls(a, P["ur7"])
        got = see("wg", "RWG"), see("awg", "RAWG")
        check("обратный выход: сервер позвонил — клиент WireGuard через обычный, клиент AmneziaWG — через маскированный", got == ("ok", "ok")
              and past() == z, (got, past() - z, eng.health.get("ur6"), eng.health.get("ur7"), eng.events[-6:]))
        r6, r7 = eng.rt.get("ur6"), eng.rt.get("ur7")
        kinds = kind_of(t, r6.iface) if r6 else "", kind_of(t, r7.iface) if r7 else ""
        loose = [i for i in (r6, r7) if i and t.kind == "router" and sh("ip", "link", "show", i.iface, check=False).returncode == 0]
        check("обратный выход: туннели — в сети цели (WireGuard ядра и движок AmneziaWG), в сети хоста их нет",
              kinds[0] == "wireguard" and kinds[1] in ("tun", "amneziawg") and not loose, (kinds, loose))
        h = {u: eng.health.get(u) or {} for u in P}
        check("обратный выход: панель видит звонок — работает, адрес сервера — откуда он звонит",
              all(x.get("state") == "up" for x in h.values()) and (h["ur6"].get("endpoint") or "").startswith(w.ip + ":")
              and (h["ur7"].get("endpoint") or "").startswith(a.ip + ":"), h)
        junk = nx(w.ns, sys.executable, "-c", JUNK, w.host, str(P["ur7"]), check=False).stdout.strip()     # не его сервер, без ключа
        check("обратный выход: чужому порт не отвечает", junk == "SILENT", junk)

        # ---- сервер замолчал: резерв выхода («Блокировать»), событие один раз; позвонил снова — работает
        for uid in P:
            eng.parsed(next(u for u in eng.store.snapshot()["upstreams"] if u["id"] == uid)).rekey_after = -60
        calls(w, None)
        calls(a, None)
        end = time.time() + 60
        while time.time() < end and not all((eng.health.get(u) or {}).get("state") == "stale" for u in P):
            passes(1)
            time.sleep(1)
        passes(2)
        got = get("wg"), get("awg")
        said_now = {u: len([m for m in heard("ev.exit_no_call") if m["msg"].p.get("uid") == u]) for u in P}
        check("обратный выход: сервер замолчал — его резерв «Блокировать», мимо — 0, «выходной сервер не подключается» — один раз",
              all(x.startswith("FAIL") for x in got) and past() == z and said_now == {"ur6": 1, "ur7": 1},
              (got, past() - z, said_now, {u: eng.health.get(u) for u in P}))
        for uid in P:
            eng.parsed(next(u for u in eng.store.snapshot()["upstreams"] if u["id"] == uid)).rekey_after = 120
        calls(w, P["ur6"])
        calls(a, P["ur7"])
        got = see("wg", "RWG"), see("awg", "RAWG")
        check("обратный выход: позвонил снова — снова через него", got == ("ok", "ok") and past() == z, got)

        # ---- туннель выхода перезапущен (обновление, перезапуск панели): у B сеанс ещё «свежий», и сам он позвонит заново только через
        # 2–3 минуты (новое рукопожатие — когда его ключу 120 с) — туннель стучится к нему сам, туда, откуда тот звонил (revexit.dial_back).
        # Сеанс B — новый прямо перед перезапуском: со старым (к 120 с) B позвонил бы и сам, и проверка ничего бы не проверяла
        for x, uid in ((w, "ur6"), (a, "ur7")):
            x.forget()
            calls(x, P[uid])
        end = time.time() + 30
        while time.time() < end and not all(((eng.health.get(u) or {}).get("handshake_age") or 99) < 8 for u in P):
            passes(1)
            time.sleep(1)
        fresh = {u: (eng.health.get(u) or {}).get("handshake_age") for u in P}
        for uid in P:
            eng._stop_up(uid)
        t1 = time.time()
        passes(1)
        end = t1 + 40
        while time.time() < end and not all((eng.health.get(u) or {}).get("state") == "up" for u in P):
            passes(1)
            time.sleep(1)
        secs = round(time.time() - t1)
        got = see("wg", "RWG", 10), see("awg", "RAWG", 10)
        check("обратный выход: туннель перезапущен — снова на связи за секунды (стучится к своему серверу сам), мимо — 0",
              all(f is not None and f < 8 for f in fresh.values()) and got == ("ok", "ok") and secs < 40 and past() == z,
              (fresh, secs, got, past() - z, {u: eng.health.get(u) for u in P}))

        # ---- выход убран: порт закрыт, правила INPUT панели нет
        eng.store.mutate(lambda s: (s.update(upstreams=[u for u in s["upstreams"] if u["id"] not in P]),
                                    s["routing"].update(default="block"), protos.set_route(s, "wg", "block")))
        passes(3)
        left = [p for p in P.values() if host_listens(p)], [ln for ln in sh("iptables", "-S", "INPUT").stdout.splitlines()
                                                             if "awgr-rexit" in ln]
        check("обратный выход: убран — порт никто не слушает, правила INPUT панели нет", left == ([], []), left)
    finally:
        eng.store.mutate(lambda s: s.update(routing=was["routing"], upstreams=was["upstreams"], settings=was["settings"]))
        passes(3)
        eng.events[:] = said
        for p in procs:
            p.kill()
        for x in exits:
            x.down()
        for p in P.values():
            sh("iptables", "-D", "INPUT", "-p", "udp", "--dport", str(p), "-j", "DROP", check=False)
        sh("nft", "delete", "table", "inet", "e2e_x", check=False)
        sh("ip", "route", "del", f"{X_SITE}/32", check=False)
        nx(site_ns, "ip", "addr", "del", f"{X_SITE}/32", "dev", "lo", check=False)
        for ns, dev in clients.values():
            nx(ns, "ip", "route", "del", f"{X_SITE}/32", "dev", dev, check=False)


# ======================================================================= сторона B: сервер панели звонит сам (этап 3.1, часть 6б)
DIAL_NAME = "awgr-dial.test"


class Shares:
    """Раз в секунду — новые доли пределов клиентов на разных протоколах (share._watch_share): проходы стенд делает сам, присмотра в нём
    нет."""

    def __init__(self, eng, t=None):
        self.stop = threading.Event()

        def run():
            while not self.stop.wait(1):
                eng._split_tick(t or eng.target)
        self.th = threading.Thread(target=run, daemon=True)

    def __enter__(self):
        self.th.start()
        return self

    def __exit__(self, *a):
        self.stop.set()
        self.th.join(10)


def devices(check, eng, passes, site_ns: str, site_gw: str, clients: dict[str, tuple[str, str]], second: str, on: str = "") -> None:
    """Клиент из двух устройств (#88; этап 3.2, часть 3б): телефон на AmneziaWG и роутер на WireGuard. Выход, правила и балансировка —
    клиента: оба устройства идут вместе, смена обрывает соединения обоих, мимо — ничего; своя балансировка клиента (#93). second, on —
    как у road_changes."""
    was, said, wan, probe = eng.store.snapshot(), list(eng.events), eng._wan, eng._addr_probe
    procs, exits, talks = [], [], []
    ip_of = {p: nx(ns, "ip", "-o", "-4", "addr", "show", "dev", dev).stdout.split("inet ")[1].split("/")[0] for p, (ns, dev) in clients.items()}
    pk = {p: next(c["public_key"] for c in eng.clients if c.get("ip") == ip) for p, ip in ip_of.items()}

    def save(fn, n=2):
        """Как «Сохранить» в панели (api.routing.mutate_paths): открытые соединения, чей путь сменился, обрываются."""
        old = eng.store.snapshot()
        got = eng.store.mutate(fn)
        eng.note_change(old, eng.store.snapshot())
        passes(n)
        return got

    def rekey(uid, v):
        eng.parsed(next(u for u in eng.store.snapshot()["upstreams"] if u["id"] == uid)).rekey_after = v

    def state_of(uid, want, secs=40):
        end = time.time() + secs
        while time.time() < end and (eng.health.get(uid) or {}).get("state") != want:
            passes(1)
        return (eng.health.get(uid) or {}).get("state")

    def own(**kw):
        return lambda s: s["clients"].__setitem__(cid, {"rules_mode": "inherit", "rules": [], "note": "", "name": "Ivan", **kw})

    def both(want, secs=20):
        """Обоим устройствам отвечает один и тот же из want. → имя | """""
        end = time.time() + secs
        while time.time() < end:
            for x in want:
                if all(t.got(k)[-3:] == [x] * 3 for t in talks for k in "UT"):
                    return x
            time.sleep(0.3)
        return ""

    def tail():
        return [(t.got("U")[-3:], t.got("T")[-3:]) for t in talks]

    def cut():
        return [any(x.startswith("END") for x in t.got("T")) for t in talks]

    def mark():
        for t in talks:
            t.mark()

    def past():
        return [t.got(k).count("PAST") for t in talks for k in "UT"]
    try:
        nx(site_ns, "ip", "addr", "add", f"{X_SITE}/32", "dev", "lo", check=False)
        sh("ip", "route", "replace", f"{X_SITE}/32", "via", site_gw)
        for ns, dev in clients.values():
            nx(ns, "ip", "route", "replace", f"{X_SITE}/32", "dev", dev)
        w, a = Exit(9, "DWG", False), Exit(10, "DAWG", True)
        exits += [w.up(), a.up()]
        for ns, name in ((site_ns, "PAST"), (w.ns, w.name), (a.ns, a.name)):
            procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{ns}", "--", sys.executable, "-c", ECHO, name, X_SITE]))
        procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{site_ns}", "--", sys.executable, os.path.join(HERE, "e2e_servers.py"),
                                       "http", "PAST", X_SITE]))

        def join(s):
            for uid, x in (("ux9", w), ("ux10", a)):
                s["upstreams"].append({"id": uid, "name": x.name, "num": Store.free_num(s), "config": x.conf(), "enabled": True,
                                       "fallback": "direct", "created": time.time(), "bind": ""})
            s["routing"].update(default="direct", rules=[])
            s["routing"].pop("balance", None)
            protos.set_route(s, "wg", "direct")
            c = groups.make(s, pk["awg"], "Ivan", "Phone")
            groups.add(s, c, pk["wg"], "Router")
            return c
        cid = save(join)
        save(own(outbound="up:ux9"))
        ups = state_of("ux9", "up"), state_of("ux10", "up")
        talks += [Talk(ns) for ns, _ in clients.values()]
        got = both(["DWG"])
        check("устройства: у клиента свой выход — через него и телефон (AmneziaWG), и роутер (WireGuard)", got == "DWG" and ups == ("up", "up"), (ups, tail()))
        mark()
        save(own(outbound="up:ux10"))
        got = both(["DAWG"])
        check("устройства: выход клиента сменили — соединения обоих оборвались и открыты через новый, мимо — 0", got == "DAWG" and all(cut())
              and not any(past()), (cut(), past(), tail()))
        mark()
        save(own(outbound="block"))
        time.sleep(3)
        mark()
        time.sleep(5)
        # прежнее TCP не обрывается, а ждёт без ответа: пакеты молча отбрасываются — ответить отказом некому
        quiet = [set(t.got("U")) for t in talks], [{x for x in t.got("T") if not x.startswith("END")} - {"-"} for t in talks]
        check("устройства: клиенту «Блокировать» — ни одно устройство не проходит, мимо — 0", quiet == ([{"-"}, {"-"}], [set(), set()]) and not any(past()),
              (quiet, past()))

        # ---- своя балансировка клиента (#93): один выход на оба устройства, упал — вместе на другой, упали оба — её резерв
        mark()
        save(own(outbound="up:ux9", balance=["ux9", "ux10"], balance_fb="block"))
        one = both(["DWG", "DAWG"])
        check("своя балансировка: оба устройства — через один и тот же выход", bool(one) and len(set(eng.own_bal.values())) == 1, (eng.own_bal, tail()))
        uid, other = ("ux9", "DAWG") if one == "DWG" else ("ux10", "DWG")
        mark()
        rekey(uid, -69)
        fell = state_of(uid, "stale")
        got = both([other])
        check("своя балансировка: выход упал — оба вместе на другом, соединения открыты заново, мимо — 0", fell == "stale" and got == other and all(cut())
              and not any(past()), (fell, cut(), past(), tail()))
        rest = "ux10" if uid == "ux9" else "ux9"
        rekey(rest, -69)
        fell = state_of(rest, "stale")
        time.sleep(2)
        mark()
        time.sleep(4)
        check("своя балансировка: лежат оба, «Если все выходы недоступны» — «Блокировать»: не «Напрямую», хоть резерв самих выходов — он",
              fell == "stale" and [set(t.got("U")) for t in talks] == [{"-"}, {"-"}] and not any(past()), (fell, past(), tail()))
        rekey(uid, 120)
        back = state_of(uid, "up")
        # молчавшее TCP повторяет данные всё реже (12,8 с, потом 25,6): сразу после выхода оно не услышит — двадцати секунд бывало мало
        got = both([one], 45)
        rekey(rest, 120)
        state_of(rest, "up")
        check("своя балансировка: первый вернулся — оба снова через него", back == "up" and got == one and not any(past()), (back, past(), tail()))

        # ---- общая балансировка у каждого протокола своя: у клиента выход всё равно один; сервер панели перезапустили — прежний
        def general(s):
            skip = [u["id"] for u in s["upstreams"] if u["id"] not in ("ux9", "ux10")]
            s["clients"].pop(cid)
            s["routing"].update(default="block", balance={"on": True, "skip": skip})
            protos.set_route(s, "wg", "block", {"on": True, "skip": skip})
        mark()
        save(general)
        got = both(["DWG", "DAWG"])
        check("балансировка «По умолчанию», у WireGuard своя: телефон и роутер одного клиента — через один выход", bool(got) and not any(past())
              and len({eng.bal[k] for k in pk.values()}) == 1, (eng.bal, past(), tail()))

        # ---- «Напрямую — адрес» у клиента: с него уходят оба; адрес не работает — ни одно, а не с другого адреса
        addr, dev = second, on or f"awgrxh{w.n}"
        if not on:
            eng._wan = lambda: {"dev": dev, "gw": w.ip}
        sh("ip", "addr", "add", f"{addr}/32", "dev", dev, "label", f"{dev}:aw")
        eng._addr_probe = lambda ip, k=None: {"ok": True, "ip": ip, "cc": "ZZ", "latency_ms": 1}
        eng.store.mutate(lambda s: s["settings"].update(out_hosts=[addr], out_main=""))
        eng.addr_rt()[addr] = {"state": "ok", "seen": addr, "cc": "ZZ", "at": time.time()}
        passes(2)
        mark()
        save(own(outbound="direct@" + addr))
        say = [nx(ns, sys.executable, "-c", GET, X_SITE, check=False, timeout=20).stdout.strip() for ns, _ in clients.values()]
        time.sleep(3)
        check("«Напрямую — адрес» у клиента: оба устройства выходят с этого адреса, прежние соединения оборвались", [x.split(" from ")[-1] for x in say] == [addr] * 2
              and all(cut()), (say, cut(), eng.addr_rt(), tail()))
        eng.addr_rt()[addr].update(state="failed", fails=3)
        passes(2)
        say = [nx(ns, sys.executable, "-c", GET, X_SITE, check=False, timeout=20).stdout.strip() for ns, _ in clients.values()]
        check("…адрес не работает — не проходит ни одно, а не с другого адреса", all(x.startswith("FAIL") for x in say), say)
    finally:
        eng._wan, eng._addr_probe = wan, probe
        for x in talks:
            if x.p.poll() is None:
                x.stop()
        eng.store.mutate(lambda s: (s.clear(), s.update(was)))
        eng.addr_rt().clear()
        passes(3)
        eng.events[:] = said
        for p in procs:
            p.kill()
        for x in exits:
            x.down()
        sh("ip", "addr", "del", f"{second}/32", "dev", on or "lo", check=False)
        sh("ip", "route", "del", f"{X_SITE}/32", check=False)
        nx(site_ns, "ip", "addr", "del", f"{X_SITE}/32", "dev", "lo", check=False)
        for ns, dev in clients.values():
            nx(ns, "ip", "route", "del", f"{X_SITE}/32", "dev", dev, check=False)



def loop6e(check, eng, passes, site_ns: str, site_gw: str, clients: dict[str, tuple[str, str]], second: str, on: str = "") -> None:
    """Клиент из двух устройств (#88; этап 3.2, часть 3б): телефон на AmneziaWG и роутер на WireGuard. Выход, правила и балансировка —
    клиента: оба устройства идут вместе, смена обрывает соединения обоих, мимо — ничего; своя балансировка клиента (#93). second, on —
    как у road_changes."""
    was, said, wan, probe = eng.store.snapshot(), list(eng.events), eng._wan, eng._addr_probe
    procs, exits, talks = [], [], []
    ip_of = {p: nx(ns, "ip", "-o", "-4", "addr", "show", "dev", dev).stdout.split("inet ")[1].split("/")[0] for p, (ns, dev) in clients.items()}
    pk = {p: next(c["public_key"] for c in eng.clients if c.get("ip") == ip) for p, ip in ip_of.items()}

    def save(fn, n=2):
        """Как «Сохранить» в панели (api.routing.mutate_paths): открытые соединения, чей путь сменился, обрываются."""
        old = eng.store.snapshot()
        got = eng.store.mutate(fn)
        eng.note_change(old, eng.store.snapshot())
        passes(n)
        return got

    def rekey(uid, v):
        eng.parsed(next(u for u in eng.store.snapshot()["upstreams"] if u["id"] == uid)).rekey_after = v

    def state_of(uid, want, secs=40):
        end = time.time() + secs
        while time.time() < end and (eng.health.get(uid) or {}).get("state") != want:
            passes(1)
        return (eng.health.get(uid) or {}).get("state")

    def own(**kw):
        return lambda s: s["clients"].__setitem__(cid, {"rules_mode": "inherit", "rules": [], "note": "", "name": "Ivan", **kw})

    def both(want, secs=20):
        """Обоим устройствам отвечает один и тот же из want. → имя | """""
        end = time.time() + secs
        while time.time() < end:
            for x in want:
                if all(t.got(k)[-3:] == [x] * 3 for t in talks for k in "UT"):
                    return x
            time.sleep(0.3)
        return ""

    def tail():
        return [(t.got("U")[-3:], t.got("T")[-3:]) for t in talks]

    def cut():
        return [any(x.startswith("END") for x in t.got("T")) for t in talks]

    def mark():
        for t in talks:
            t.mark()

    def past():
        return [t.got(k).count("PAST") for t in talks for k in "UT"]
    try:
        nx(site_ns, "ip", "addr", "add", f"{X_SITE}/32", "dev", "lo", check=False)
        sh("ip", "route", "replace", f"{X_SITE}/32", "via", site_gw)
        for ns, dev in clients.values():
            nx(ns, "ip", "route", "replace", f"{X_SITE}/32", "dev", dev)
        w, a = Exit(9, "DWG", False), Exit(10, "DAWG", True)
        exits += [w.up(), a.up()]
        for ns, name in ((site_ns, "PAST"), (w.ns, w.name), (a.ns, a.name)):
            procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{ns}", "--", sys.executable, "-c", ECHO, name, X_SITE]))
        procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{site_ns}", "--", sys.executable, os.path.join(HERE, "e2e_servers.py"),
                                       "http", "PAST", X_SITE]))

        def join(s):
            for uid, x in (("ux9", w), ("ux10", a)):
                s["upstreams"].append({"id": uid, "name": x.name, "num": Store.free_num(s), "config": x.conf(), "enabled": True,
                                       "fallback": "direct", "created": time.time(), "bind": ""})
            s["routing"].update(default="direct", rules=[])
            s["routing"].pop("balance", None)
            protos.set_route(s, "wg", "direct")
            c = groups.make(s, pk["awg"], "Ivan", "Phone")
            groups.add(s, c, pk["wg"], "Router")
            return c
        cid = save(join)
        save(own(outbound="up:ux9"))
        ups = state_of("ux9", "up"), state_of("ux10", "up")
        talks += [Talk(ns) for ns, _ in clients.values()]
        got = both(["DWG"])
        check("устройства: у клиента свой выход — через него и телефон (AmneziaWG), и роутер (WireGuard)", got == "DWG" and ups == ("up", "up"), (ups, tail()))
        import json as _j
        real, seen = both, []

        def show(t1, t2):
            def at(ln):
                try:
                    return float(ln.split()[0].strip("[]"))
                except (ValueError, IndexError):
                    return 0
            for t_, n_ in zip(talks, clients):
                print("TALK", n_, [ln.strip() for ln in open(t_.log) if t1 - 3 < at(ln) < t2 and ln.split()[1] == "T"][:80], flush=True)
            for nm in [n_ for n_, _ in clients.values()] + [w.ns, a.ns, "host", "events"]:
                L_ = [ln.rstrip() for ln in open(f"/tmp/cap-{nm}.txt") if t1 - 3 < at(ln) < t2]
                print("CAP", nm, len(L_))
                print("\n".join("  | " + x for x in L_[:160]), flush=True)
            print(sh("conntrack", "-L", "-d", X_SITE, check=False).stdout, flush=True)

        def both(want, secs=20):  # noqa: F811
            t1 = time.time()
            got = real(want, secs)
            if not got or time.time() - t1 > 12:
                seen.append(len(res))
                print("SLOW", len(res), want, repr(got), "since", round(t1, 2), "took", round(time.time() - t1, 1), flush=True)
                if len(seen) <= 3:
                    show(t1, time.time())
            return got
        res = []
        t_end = time.time() + float(os.environ["LOOP"])
        while time.time() < t_end:
            k = len(res)
            dumps = []
            for ns, dev, nm in [(n_, d_, n_) for n_, d_ in clients.values()] + [(w.ns, "any", w.ns), (a.ns, "any", a.ns), ("", "any", "host")]:
                cmd = (["nsenter", f"--net=/var/run/netns/{ns}", "--"] if ns else []) + ["tcpdump", "-tt", "-n", "-l", "-i", dev, "tcp port 5354"]
                f_ = open(f"/tmp/cap-{nm}.txt", "w")
                dumps.append(subprocess.Popen(cmd, stdout=f_, stderr=subprocess.DEVNULL))
            mark()
            f_ = open("/tmp/cap-events.txt", "w")
            dumps.append(subprocess.Popen(["conntrack", "-E", "-o", "timestamp", "-p", "tcp", "-d", X_SITE], stdout=f_, stderr=subprocess.DEVNULL))
            time.sleep(0.5)
            save(own(outbound="up:ux10"))
            got = both(["DAWG"])
            check("устройства: выход клиента сменили — соединения обоих оборвались и открыты через новый, мимо — 0", got == "DAWG" and all(cut())
                  and not any(past()), (cut(), past(), tail()))
            mark()
            save(own(outbound="block"))
            time.sleep(3)
            mark()
            time.sleep(5)
            # прежнее TCP не обрывается, а ждёт без ответа: пакеты молча отбрасываются — ответить отказом некому
            quiet = [set(t.got("U")) for t in talks], [{x for x in t.got("T") if not x.startswith("END")} - {"-"} for t in talks]
            check("устройства: клиенту «Блокировать» — ни одно устройство не проходит, мимо — 0", quiet == ([{"-"}, {"-"}], [set(), set()]) and not any(past()),
                  (quiet, past()))

            # ---- своя балансировка клиента (#93): один выход на оба устройства, упал — вместе на другой, упали оба — её резерв
            mark()
            save(own(outbound="up:ux9", balance=["ux9", "ux10"], balance_fb="block"))
            one = both(["DWG", "DAWG"])
            check("своя балансировка: оба устройства — через один и тот же выход", bool(one) and len(set(eng.own_bal.values())) == 1, (eng.own_bal, tail()))
            uid, other = ("ux9", "DAWG") if one == "DWG" else ("ux10", "DWG")
            mark()
            rekey(uid, -69)
            fell = state_of(uid, "stale")
            got = both([other])
            check("своя балансировка: выход упал — оба вместе на другом, соединения открыты заново, мимо — 0", fell == "stale" and got == other and all(cut())
                  and not any(past()), (fell, cut(), past(), tail()))
            rest = "ux10" if uid == "ux9" else "ux9"
            rekey(rest, -69)
            fell = state_of(rest, "stale")
            time.sleep(2)
            mark()
            time.sleep(4)
            check("своя балансировка: лежат оба, «Если все выходы недоступны» — «Блокировать»: не «Напрямую», хоть резерв самих выходов — он",
                  fell == "stale" and [set(t.got("U")) for t in talks] == [{"-"}, {"-"}] and not any(past()), (fell, past(), tail()))
            rekey(uid, 120)
            back = state_of(uid, "up")
            # молчавшее TCP повторяет данные всё реже (12,8 с, потом 25,6): сразу после выхода оно не услышит — двадцати секунд бывало мало
            t1 = time.time(); got = both([one], 90); took = time.time() - t1
            rekey(rest, 120)
            state_of(rest, "up")
            check("своя балансировка: первый вернулся — оба снова через него", back == "up" and got == one and not any(past()), (back, past(), tail()))


            for x_ in dumps:
                x_.terminate()
                x_.wait()
            res.append(round(took, 1))
            print("LOOP", k, round(t1, 2), round(took, 1), got, flush=True)
            mark()
        print("RESULT", _j.dumps(res), "slow in", seen, "of", len(res), flush=True)
    finally:
        eng._wan, eng._addr_probe = wan, probe
        for x in talks:
            if x.p.poll() is None:
                x.stop()
        eng.store.mutate(lambda s: (s.clear(), s.update(was)))
        eng.addr_rt().clear()
        passes(3)
        eng.events[:] = said
        for p in procs:
            p.kill()
        for x in exits:
            x.down()
        sh("ip", "addr", "del", f"{second}/32", "dev", on or "lo", check=False)
        sh("ip", "route", "del", f"{X_SITE}/32", check=False)
        nx(site_ns, "ip", "addr", "del", f"{X_SITE}/32", "dev", "lo", check=False)
        for ns, dev in clients.values():
            nx(ns, "ip", "route", "del", f"{X_SITE}/32", "dev", dev, check=False)


class Device:
    """Устройство с белым адресом (роутер, другой сервер — и панель A), которому сервер панели звонит сам: конфиг — тот, что выдала панель
    (без Endpoint, с ListenPort), разобран тем же разбором, каким его берёт панель A обратным выходом (awgconf.parse_upstream → setconf).
    n — номер: сеть 192.0.8.<4n>/30; «переехал» — 192.0.9.<4n>/30 на той же связи, прежнего адреса нет."""

    def __init__(self, n: int, conf: str):
        self.n, self.pc, self.procs = n, awgconf.parse_upstream(conf), []
        self.ns, self.dev, self.veth = f"awgrxd{n}", f"awgrdev{n}", f"awgrxdh{n}"
        self.host, self.ip = f"192.0.8.{4 * n + 1}", f"192.0.8.{4 * n + 2}"
        self.host2, self.ip2 = f"192.0.9.{4 * n + 1}", f"192.0.9.{4 * n + 2}"
        self.tool = "wg" if self.pc.plain else "awg"

    def up(self) -> "Device":
        sh("ip", "netns", "add", self.ns)
        sh("ip", "link", "add", self.veth, "type", "veth", "peer", "name", "eth0", "netns", self.ns)
        sh("ip", "addr", "add", f"{self.host}/30", "dev", self.veth)
        sh("ip", "link", "set", self.veth, "up")
        for c in (["addr", "add", f"{self.ip}/30", "dev", "eth0"], ["link", "set", "eth0", "up"], ["link", "set", "lo", "up"],
                  ["route", "add", "default", "via", self.host]):
            nx(self.ns, "ip", *c)
        if self.pc.plain:
            nx(self.ns, "ip", "link", "add", self.dev, "type", "wireguard")
        else:
            log = open(f"/tmp/{self.dev}.log", "w")
            sock = f"/var/run/amneziawg/{self.dev}.sock"        # от прежнего устройства с тем же номером (убито силой): «готов» раньше времени
            if os.path.exists(sock):
                os.unlink(sock)
            self.procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{self.ns}", "--", "amneziawg-go", "-f", self.dev],
                                               stdout=log, stderr=log))
            for _ in range(50):
                if os.path.exists(sock):
                    break
                time.sleep(0.1)
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
            f.write(self.pc.setconf)
        nx(self.ns, self.tool, "setconf", self.dev, f.name)
        os.unlink(f.name)
        nx(self.ns, "ip", "addr", "add", f"{self.pc.address}/32", "dev", self.dev)
        nx(self.ns, "ip", "link", "set", self.dev, "mtu", str(self.pc.mtu or 1376), "up")
        nx(self.ns, "ip", "route", "add", f"{X_SITE}/32", "dev", self.dev)
        return self

    def move(self) -> None:
        """Сменил адрес (DDNS): новый есть, прежнего нет."""
        sh("ip", "addr", "add", f"{self.host2}/30", "dev", self.veth)
        nx(self.ns, "ip", "addr", "add", f"{self.ip2}/30", "dev", "eth0")
        nx(self.ns, "ip", "route", "replace", "default", "via", self.host2)
        nx(self.ns, "ip", "addr", "del", f"{self.ip}/30", "dev", "eth0")

    def both(self) -> None:
        """Прежний адрес снова есть рядом с новым (переезд с перекрытием: имя уже на одном, а другой ещё отвечает). Адрес хоста на связи
        с устройством — с первого раза (move его не убирает)."""
        nx(self.ns, "ip", "addr", "add", f"{self.ip}/30", "dev", "eth0")

    def only_first(self) -> None:
        """Второго адреса (192.0.9.*) не стало ни у устройства, ни у хоста."""
        nx(self.ns, "ip", "route", "replace", "default", "via", self.host)
        nx(self.ns, "ip", "addr", "del", f"{self.ip2}/30", "dev", "eth0")
        sh("ip", "addr", "del", f"{self.host2}/30", "dev", self.veth)

    def keepalive(self, secs: int) -> None:
        """keepalive самого устройства; 0 — молчит, пока ему нечего слать."""
        pk = re.search(r"(?m)^PublicKey\s*=\s*(\S+)", self.pc.setconf)[1]
        nx(self.ns, self.tool, "set", self.dev, "peer", pk, "persistent-keepalive", str(secs))

    def handshake(self) -> int:
        out = nx(self.ns, self.tool, "show", self.dev, "latest-handshakes", check=False).stdout.split()
        return int(out[1]) if len(out) > 1 and out[1].isdigit() else 0

    def rx(self) -> int:
        out = nx(self.ns, self.tool, "show", self.dev, "transfer", check=False).stdout.split()
        return int(out[1]) if len(out) > 1 and out[1].isdigit() else 0

    def down(self) -> None:
        for p in self.procs:
            p.kill()
        sh("ip", "netns", "del", self.ns, check=False)
        sh("ip", "link", "del", self.veth, check=False)


def dial_clients(check, eng, passes, site_ns: str, site_gw: str) -> None:
    """Сервер панели сам звонит клиенту (сторона B обратного выхода, PR #71; этап 3.1, часть 6б): у клиента AmneziaWG — адрес, у клиента
    WireGuard — имя (DDNS, /etc/hosts). Устройство поднято конфигом, который выдала панель, — так же его берёт панель A. В режиме
    контейнера звонок идёт из входа через NAT Docker, в режиме хоста — с хоста; к устройству от хоста — «отказ всем, кроме ответов», как
    у ufw. Клиент с галочкой — обычный клиент: правило ведёт его в выход (сайт видит выход) или в блок, мимо выходов — 0. Устройство сменило
    адрес — панель звонит на новый (имя разобрано заново); галочку сняли — строки прочь, keepalive сервера — off."""
    was, said = eng.store.snapshot(), list(eng.events)
    devs, exits, made, drops = {}, [], {}, []
    with open("/etc/hosts") as f:
        hosts0 = f.read()
    rr, lost0 = roads.RERESOLVE_EVERY, users.DIAL_LOST_AFTER
    P, N = {"awg": 51940, "wg": 51941}, {"awg": 9, "wg": 10}
    get = lambda who: nx(devs[who].ns, sys.executable, "-c", ASK, X_SITE, check=False, timeout=20).stdout.strip()  # noqa: E731

    def past() -> int:
        p = sh("nft", "-j", "list", "table", "inet", "e2e_x", check=False)
        return sum(e["counter"]["packets"] for x in json.loads(p.stdout or "{}").get("nftables", [])
                   for e in (x.get("rule", {}).get("expr") or []) if "counter" in e)

    def peer(proto: str) -> dict:
        """Строки клиента в конфиге его сервера на диске."""
        srv = users.server_of(eng.target, proto)
        sc = eng.srv.load(srv, names=False)[0]
        return dict(sc.peer(made[proto]).extra)

    def endpoint(proto: str) -> str:
        """Куда звонит сервер сейчас (ядро, а не файл)."""
        srv = users.server_of(eng.target, proto)
        out = srv.native([srv.awg_bin, "show", srv.iface, "endpoints"], check=False).stdout
        return next((ln.split()[1] for ln in out.splitlines() if ln.startswith(made[proto])), "?")

    def keepalive(proto: str) -> str:
        srv = users.server_of(eng.target, proto)
        out = srv.native([srv.awg_bin, "show", srv.iface, "persistent-keepalive"], check=False).stdout
        return next((ln.split()[1] for ln in out.splitlines() if ln.startswith(made[proto])), "?")

    def wait(cond, secs: float) -> bool:
        end = time.time() + secs
        while time.time() < end:
            if cond():
                return True
            passes(1)
            time.sleep(1)
        return cond()
    try:
        nx(site_ns, "ip", "addr", "add", f"{X_SITE}/32", "dev", "lo", check=False)
        sh("ip", "route", "replace", f"{X_SITE}/32", "via", site_gw)
        tunnels_of = ", ".join(f'"{config.IFACE_PREFIX}{n}"' for n in range(1, 10))
        sh("nft", "-f", "-", input=("table inet e2e_x {\n chain f {\n  type filter hook postrouting priority -10; policy accept;\n"
                                    f"  oifname != {{ {tunnels_of} }} ip daddr {X_SITE} counter\n }}\n}}\n"))
        dx = Exit(8, "DX", False)
        exits.append(dx.up())
        with open("/etc/hosts", "a") as f:
            f.write(f"\n192.0.8.{4 * N['wg'] + 2} {DIAL_NAME}\n")
        roads.RERESOLVE_EVERY = 3
        for p in P:
            made[p] = eng.srv.add_client(f"dial {p}", p)
        dial = {"awg": f"192.0.8.{4 * N['awg'] + 2}:{P['awg']}", "wg": f"{DIAL_NAME}:{P['wg']}"}

        def setup(s):
            s.setdefault("dial", {}).update({made[p]: dial[p] for p in P})
            s["upstreams"].append({"id": "ux8", "name": "X dial", "num": Store.free_num(s), "config": dx.conf(), "enabled": True,
                                   "fallback": "block", "created": time.time()})
            s["clients"].update({made["awg"]: {"outbound": "up:ux8"}, made["wg"]: {"outbound": "block"}})
        eng.store.mutate(setup)
        confs = {p: eng.srv.client_config(made[p]) for p in P}
        check("сторона B: конфиг клиента — без Endpoint, с ListenPort, без vpn://; панель A берёт его обратным выходом",
              all(f"ListenPort = {P[p]}" in c["conf"] and "Endpoint" not in c["conf"] and c["link"] is None for p, c in confs.items())
              and all(awgconf.parse_upstream(c["conf"]).listen_port == P[p] for p, c in confs.items()), confs)
        for p in P:
            devs[p] = Device(N[p], confs[p]["conf"]).up()
        # к устройствам с хоста — как у ufw: от них только ответы (звонок начинает сервер)
        for d in devs.values():
            for src in (d.ip, d.ip2):
                for r in (["-s", src, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"], ["-s", src, "-j", "DROP"]):
                    sh("iptables", "-A", "INPUT", *r)
                    drops.append(r)
        passes(2)
        z = past()

        # ---- сервер звонит сам: устройство на связи, Endpoint — адрес (имя разобрано), keepalive — 25
        good = wait(lambda: all(d.handshake() for d in devs.values()), 60)
        passes(1)                                       # живые данные клиентов — с прохода, что был после рукопожатия
        lines = {p: peer(p) for p in P}
        live = {c["public_key"]: (c.get("live") or {}).get("handshake") for c in eng.clients if c["public_key"] in made.values()}
        check("сторона B: сервер панели сам дозвонился до устройства (AmneziaWG — по адресу, WireGuard — по имени), без перезапуска",
              good and lines == {p: {"Endpoint": f"192.0.8.{4 * N[p] + 2}:{P[p]}", "PersistentKeepalive": "25"} for p in P}
              and all(live.values()) and {p: keepalive(p) for p in P} == {"awg": "25", "wg": "25"},
              (good, lines, live, {p: keepalive(p) for p in P}, {p: d.handshake() for p, d in devs.items()}))

        # ---- клиент с галочкой — как все: правило ведёт его в выход или в блок, мимо выходов — 0
        got = {}
        for p, want in (("awg", "DX "), ("wg", "FAIL")):
            end = time.time() + 30
            while True:
                got[p] = get(p)
                if got[p].startswith(want) or time.time() > end:
                    break
                passes(1)
        check("сторона B: трафик клиента — по его правилам (выход — сайт видит выход; «Блокировать» — ничего), мимо выходов — 0",
              got["awg"].startswith("DX ") and got["wg"].startswith("FAIL") and past() == z, (got, past() - z))

        # ---- устройство сменило адрес (DDNS): панель звонит на новый, прежнего нет. Устройство при этом молчит: таймер keepalive у
        # WireGuard сдвигает любой пакет, и пока оно само шлёт свои (25 с, как в конфиге панели), сервер свой может не послать сколько
        # угодно — проверка была красной через раз (Щ1.01). Куда звонит сервер — спрашиваем ядро, а не ждём пакета
        d = devs["wg"]
        d.keepalive(0)
        d.move()
        with open("/etc/hosts", "w") as f:
            f.write(hosts0 + f"\n{d.ip2} {DIAL_NAME}\n")
        moved = wait(lambda: peer("wg").get("Endpoint") == f"{d.ip2}:{P['wg']}", 30)
        at = wait(lambda: endpoint("wg") == f"{d.ip2}:{P['wg']}", 10)
        check("сторона B: устройство сменило адрес — панель разобрала имя заново и звонит на новый, сервер не перезапускался",
              moved and at, (moved, at, endpoint("wg"), peer("wg")))
        rx0, t0 = d.rx(), time.time()
        heard = wait(lambda: d.rx() > rx0, 40)
        check("сторона B: …и дозвонился — первый пакет устройство получило от него, само оно молчало", heard,
              (round(time.time() - t0), endpoint("wg"), d.rx(), rx0))
        # следующему сценарию нужно, чтобы устройство запомнило новый адрес своим (по принятому на него пакету) — и когда здесь не дождались
        wait(lambda: d.rx() > rx0, 30)
        d.keepalive(25)

        # ---- ядро сервера увело адрес к прежнему адресу устройства (оттуда ещё шли его пакеты), а прежнего потом не стало (стенд двух
        # панелей, часть 6в): в файле уже нужный адрес — syncconf молчит; панель видит, что сервер звонит не туда и не дозванивается, и
        # даёт адрес снова. Устройство — как за блокировкой: само начать не может, только ответить
        d.both()
        nx(d.ns, "nft", "-f", "-", input=("table inet e2e_dev {\n chain pre {\n  type filter hook prerouting priority -300; policy accept;\n"
                                          f"  ip daddr {d.ip} meta l4proto udp drop\n }}\n}}\n"))
        with open("/etc/hosts", "w") as f:
            f.write(hosts0 + f"\n{d.ip} {DIAL_NAME}\n")
        named = wait(lambda: peer("wg").get("Endpoint") == f"{d.ip}:{P['wg']}", 30)
        get("wg")                                       # устройство шлёт с прежнего адреса: ядро сервера уводит адрес к нему
        back = wait(lambda: endpoint("wg") == f"{d.ip2}:{P['wg']}", 20)
        d.only_first()
        nx(d.ns, "nft", "-f", "-", input=("table inet e2e_dev\ndelete table inet e2e_dev\ntable inet e2e_dev {\n chain out {\n"
                                          "  type filter hook output priority 0; policy accept;\n"
                                          f"  ip saddr {d.ip} meta l4proto udp ct state new drop\n }}\n}}\n"))
        users.DIAL_LOST_AFTER = -90                     # «не дозванивается» — через 30 с без рукопожатия, а не через 190
        rx0, t0 = d.rx(), time.time()
        again = wait(lambda: d.rx() > rx0 and endpoint("wg") == f"{d.ip}:{P['wg']}", 120)
        check("сторона B: ядро сервера увело адрес к прежнему адресу устройства, а того не стало — панель снова звонит по адресу из конфига",
              named and back and again, (named, back, again, round(time.time() - t0), endpoint("wg"), peer("wg"), d.rx(), rx0))
        users.DIAL_LOST_AFTER = lost0

        # ---- галочку сняли: строки панели прочь, keepalive сервера — off, запись — прочь
        eng.store.mutate(lambda s: s["dial"].__setitem__(made["wg"], ""))
        passes(2)
        check("сторона B: сняли — Endpoint и PersistentKeepalive из конфига сервера прочь, keepalive — off, записи нет",
              peer("wg") == {} and keepalive("wg") in ("off", "0") and made["wg"] not in (eng.store.snapshot().get("dial") or {}),
              (peer("wg"), keepalive("wg"), eng.store.snapshot().get("dial")))
    finally:
        roads.RERESOLVE_EVERY, users.DIAL_LOST_AFTER = rr, lost0
        with open("/etc/hosts", "w") as f:
            f.write(hosts0)
        for pk in made.values():
            try:
                eng.srv.delete_client(pk)
            except Exception:  # noqa: BLE001
                pass
        eng.store.mutate(lambda s: s.update(routing=was["routing"], upstreams=was["upstreams"], settings=was["settings"],
                                            clients=was["clients"], dial=was.get("dial") or {}))
        passes(3)
        eng.events[:] = said
        for r in drops:
            sh("iptables", "-D", "INPUT", *r, check=False)
        for d in devs.values():
            d.down()
        for x in exits:
            x.down()
        sh("nft", "delete", "table", "inet", "e2e_x", check=False)
        sh("ip", "route", "del", f"{X_SITE}/32", check=False)
        nx(site_ns, "ip", "addr", "del", f"{X_SITE}/32", "dev", "lo", check=False)


def new_devices(check, eng, passes, site_ns: str, site_gw: str, again=None) -> None:
    """Новое устройство клиента со своим выходом (#88; этап 3.2, часть 3г) стучится с мига, когда у него есть конфиг: сервер узнаёт его
    раньше, чем встают правила с его адресом, и до прохода оно не проходит вовсе (wait), после — выходом клиента; у заблокированного —
    никогда. Другой протокол устройства — то же с новым ключом, а прежний больше не работает.
    Восстановление копии: в маршрутизаторе — сервер AmneziaWG (его контейнер перезапускается сразу; вход WireGuard делает заново проход),
    на хосте — служба WireGuard. again — переподключить клиента стенда, чей сервер перезапускался."""
    was, said = eng.store.snapshot(), list(eng.events)
    for x in was["lists"]:                      # тексты списков — в файлах, а они уходят вместе со списками (lay)
        if x["kind"] in TEXT_KINDS:
            x["source"] = eng.store.list_text(x["id"])
            x.pop("text", None)
    exits, devs, procs, keys = [], [], [], []

    def past() -> int:
        p = sh("nft", "-j", "list", "table", "inet", "e2e_x", check=False)
        return sum(e["counter"]["packets"] for x in json.loads(p.stdout or "{}").get("nftables", [])
                   for e in (x.get("rule", {}).get("expr") or []) if "counter" in e)

    def device(n: int, pk: str, proto: str) -> Device:
        """Устройство с конфигом панели; сервер — на адресе хоста в его сети. Стучится: рукопожатие заново раз в 0,3 с, пакеты — без остановки."""
        port = eng.srv.load(users.server_of(eng.target, proto), names=False)[0].port
        conf = re.sub(r"(?m)^Endpoint *=.*$", f"Endpoint = 192.0.8.{4 * n + 1}:{port}\nPersistentKeepalive = 1",
                      re.sub(r"(?m)^PersistentKeepalive *=.*\n?", "", eng.srv.client_config(pk)["conf"]))
        d = Device(n, conf).up()
        devs.append(d)
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
            f.write(d.pc.setconf)
        procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{d.ns}", "--", "sh", "-c",
                                       f"while :; do {d.tool} show {d.dev} latest-handshakes | grep -qE '[1-9][0-9]+$' || {d.tool} setconf {d.dev} {f.name}; sleep 0.3; done"]))
        procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{d.ns}", "--", sys.executable, "-c", KNOCK, X_SITE]))
        return d

    def drop(d: Device) -> None:
        for p in [p for p in procs if d.ns in " ".join(p.args)]:
            p.kill()
            p.wait()
        d.down()
        devs.remove(d)
    get = lambda d: nx(d.ns, sys.executable, "-c", GET, X_SITE, check=False, timeout=20).stdout.strip()  # noqa: E731
    try:
        nx(site_ns, "ip", "addr", "add", f"{X_SITE}/32", "dev", "lo", check=False)
        sh("ip", "route", "replace", f"{X_SITE}/32", "via", site_gw)
        tunnels_of = ", ".join(f'"{config.IFACE_PREFIX}{n}"' for n in range(1, 10))
        sh("nft", "-f", "-", input=("table inet e2e_x {\n chain f {\n  type filter hook postrouting priority -10; policy accept;\n"
                                    f"  oifname != {{ {tunnels_of} }} ip daddr {X_SITE} counter\n }}\n}}\n"))
        nx_ = Exit(11, "NX", False)
        exits.append(nx_.up())

        def lay(s):
            s["upstreams"].append({"id": "ux11", "name": "NX", "num": Store.free_num(s), "config": nx_.conf(), "enabled": True, "fallback": "block",
                                   "created": time.time(), "bind": ""})
            s["lists"], s["clients"] = [], {}           # списки других сценариев копия не примет, а нужны они только им
            s["routing"].update(default="direct", rules=[])
            s["routing"].pop("balance", None)
            protos.set_route(s, "wg", "direct")
        eng.store.mutate(lay)
        passes(1)
        who = {}
        for kind, out in (("exit", "up:ux11"), ("block", "block")):
            keys.append(eng.srv.add_client(f"New {kind}", "awg"))
            who[kind] = keys[-1]
            eng.store.mutate(lambda s, pk=keys[-1], o=out: s["clients"].__setitem__(pk, {"outbound": o, "rules_mode": "inherit", "rules": [], "note": ""}))
        passes(2)
        end = time.time() + 40
        while time.time() < end and (eng.health.get("ux11") or {}).get("state") != "up":
            passes(1)
        for kind in who:
            for n, proto in ((12, "awg"), (13, "wg")):
                z = past()
                pk = eng.srv.add_devices([{"name": f"Dev {proto}", "proto": proto}], to=who[kind])[0]
                keys.append(pk)
                d = device(n, pk, proto)
                time.sleep(4)
                early = d.handshake(), past() - z, get(d)
                passes(1)
                end = time.time() + 20
                while time.time() < end and not d.handshake():
                    time.sleep(0.3)
                time.sleep(2)
                got = get(d)
                check(f"новое устройство ({proto}), клиент {'со своим выходом' if kind == 'exit' else '«Блокировать»'}: до правил с его адресом — ни рукопожатия, ни "
                      "пакета, после — по правилам клиента", not early[0] and not early[1] and early[2].startswith("FAIL") and d.handshake() > 0
                      and got.startswith("NX" if kind == "exit" else "FAIL") and past() == z, (early, d.handshake(), got, past() - z))
                # другой протокол: новый ключ — так же ждёт правил, прежний — мёртв сразу
                other = "wg" if proto == "awg" else "awg"
                pk2 = eng.srv.change_proto(pk, other)
                keys[-1] = pk2
                x = device(n + 2, pk2, other)
                nx(d.ns, d.tool, "setconf", d.dev, "/dev/stdin", input=d.pc.setconf)       # прежнее приложение переподключается
                time.sleep(4)
                early = x.handshake(), d.handshake(), past() - z, get(x), get(d)
                passes(1)
                end = time.time() + 20
                while time.time() < end and not x.handshake():
                    time.sleep(0.3)
                time.sleep(2)
                got = get(x), get(d)
                check(f"другой протокол устройства ({proto} → {other}), клиент {'со своим выходом' if kind == 'exit' else '«Блокировать»'}: новый ключ ждёт правил и идёт по "
                      "правилам клиента, прежний не работает", not any(early[:3]) and early[3].startswith("FAIL") and x.handshake() > 0
                      and got[0].startswith("NX" if kind == "exit" else "FAIL") and got[1].startswith("FAIL") and not d.handshake() and past() == z,
                      (early, x.handshake(), d.handshake(), got, past() - z))
                drop(d)
                drop(x)
                eng.srv.delete_client(pk2)
                keys.pop()

        # ---- копия вернула устройство, которого на сервере уже не было: сервер знает его раньше правил с его адресом. Устройство стучится
        # заново всё это время
        from unittest import mock

        from app.api import backup
        R = lambda body: type("R", (), {"json": lambda self, *a: body})()  # noqa: E731
        p = "awg" if eng.target.kind == "router" else "wg"
        for kind in who:
            z = past()
            pk = eng.srv.add_devices([{"name": "Copy", "proto": p}], to=who[kind])[0]
            passes(1)
            d = device(12, pk, p)
            with mock.patch.multiple(backup, engine=eng, store=eng.store), mock.patch.multiple(backup.routing, engine=eng, store=eng.store), \
                    mock.patch.object(eng, "refresh_lists"):
                b = backup.make_backup()
                eng.srv.delete_client(pk)
                passes(2)
                gone = get(d)
                with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
                    f.write(d.pc.setconf)
                procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{d.ns}", "--", "sh", "-c",
                                               f"while :; do {d.tool} setconf {d.dev} {f.name}; sleep 1.5; done"]))
                backup.restore_backup(R({"backup": b, "server": p == "awg", "server_wg": p == "wg"}))
                keys.append(pk)
                time.sleep(4)
                early = past() - z, get(d)
                passes(3)
            end = time.time() + 30
            while time.time() < end:
                got = get(d)
                if got.startswith("NX") or kind == "block" and d.handshake():
                    break
                time.sleep(0.5)
            check(f"восстановление копии, клиент {'со своим выходом' if kind == 'exit' else '«Блокировать»'}: вернувшееся устройство до правил с его адресом закрыто, "
                  "после — по правилам клиента", gone.startswith("FAIL") and not early[0] and early[1].startswith("FAIL") and d.handshake() > 0
                  and got.startswith("NX" if kind == "exit" else "FAIL") and past() == z, (gone, early, d.handshake(), got, past() - z))
            drop(d)
            eng.srv.delete_client(pk)
            keys.pop()
    finally:
        for p in procs:
            p.kill()
        for d in list(devs):
            d.down()
        for pk in reversed(keys):
            try:
                eng.srv.delete_client(pk)
            except Exception:  # noqa: BLE001
                pass
        eng.store.mutate(lambda s: (s.clear(), s.update(was)))
        passes(3)
        if again:
            again()
        eng.events[:] = said
        for x in exits:
            x.down()
        sh("nft", "delete", "table", "inet", "e2e_x", check=False)
        sh("ip", "route", "del", f"{X_SITE}/32", check=False)
        nx(site_ns, "ip", "addr", "del", f"{X_SITE}/32", "dev", "lo", check=False)

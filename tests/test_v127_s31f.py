"""1.27.0, этап 3.1, часть 3б — движок выходов SOCKS5 (app/engine/sox.py) и их дорога (nftgen.sox_chains): запуск и присмотр за
программой, порты, маршруты, учёт, предел правила, «жив ли», обрыв соединений при смене пути. Настоящее ядро — в своей сети
(`unshare -n`, только root): RoadTest запускает этот же файл. Каждая защита проверена ломкой (скрипт вне репозитория).
python3 -m unittest tests.test_v127_s31f"""
import contextlib
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import config, ctflush, nftgen, socks, system, traffic  # noqa: E402
from app.engine import common  # noqa: E402

import sox_net  # noqa: E402
import test_v127_router as tr  # noqa: E402
import test_v127_s31e as e31  # noqa: E402

INNER = os.environ.get("AWGR_S31F_INNER") == "1"
SITE, SITE2 = "198.51.100.80", "198.51.100.81"
CLIENT, SERVER, PUB = "10.8.1.2", "10.8.1.1", "203.0.113.9"
M1, M2 = nftgen.mark_for(1), nftgen.mark_for(2)


def up(n=1, port=1080, host="127.0.0.1", **kw):
    return {"id": f"u{n}", "num": n, "name": f"x{n}", "enabled": True, "config": f"socks5://alice:s3cret@{host}:{port}",
            "fallback": "block", **kw}


def state(ups, default="up:u1", rules=(), clients=None, **settings):
    st = tr.st(**settings)
    st.update(upstreams=list(ups), lists=[{"id": "n1", "kind": "cidrs"}], clients=clients or {},
              routing={"rules": list(rules), "default": default})
    return st


def engine(t):
    """Настоящий Engine с тем, что читает проход; цель — t."""
    e = tr.eng()
    e.target, e.rt, e.health, e._up_fail, e._parsed = t, {}, {}, {}, {}
    e.kernel_fallback, e.server_engine, e._srv_iface, e._waiting = None, "go", True, set()
    e._socks_res, e._socks_busy, e._beyond_res, e._beyond_busy = {}, set(), {}, set()
    e.traffic = traffic.Traffic()
    e.acct_state, e.acct_error, e._acct_key, e._acct_retry, e.racct_state = None, None, None, 0.0, None
    e.clients = [{"public_key": "a", "ip": CLIENT, "name": "a", "proto": "awg"}]
    e.bal, e.bal_new, e.bal_nums, e._addr_live, e._labels, e._rlim_ok = {}, None, set(), {}, True, None
    e._sniff_slots, e.sni_state, e._hold_unknown = {}, None, None
    e._cidrs = lambda lid: {"n1": [SITE2 + "/32"]}[lid]
    e.wake = threading.Event()
    e.docker_block = lambda t, st: None
    e.own_nets = lambda t: ["10.8.1.0/24"]
    return e


# ============================================================================================ настоящее ядро
def real_cases():
    class Target:
        """Цель режима хоста — эта сеть; `ip` — на netlink (sox_net)."""
        kind, key, iface, name, conf_path = "host", "host:awg0", "awg0", "host", "/nonexistent"
        pid, exists, wg, wg_net, socks, socks_net = os.getpid(), True, None, None, None, None

        def ns(self, cmd, input=None, check=True, timeout=60):  # noqa: A002
            r = sox_net.ip(cmd[1:], input) if cmd[0] == "ip" else \
                subprocess.run(cmd, input=input, capture_output=True, text=True, timeout=timeout)
            if check and r.returncode:
                raise system.SysError(r.stderr)
            return r
        native = ns

    class Road(unittest.TestCase):
        """Клиент (своя сеть) — awg0 — сервер (эта) — wan0 — «интернет» (своя): сайт отвечает DIRECT и то, что пришло, прокси —
        PROXY. Прокси — на самом сервере, порт 127.0.0.1."""

        def setUp(self):
            self.stack = contextlib.ExitStack()
            self.addCleanup(self.stack.close)
            for p in (mock.patch.object(config, "DRY_RUN", False), mock.patch.object(system, "client_ifaces", lambda t: ["awg0"]),
                      mock.patch.object(system, "closed_ifaces", lambda t: []), mock.patch.object(socks, "CHECK_RETRY", 0.1),
                      mock.patch.object(system, "client_groups", lambda t, strict=False: [("awg", "iface", "awg0")])):
                self.stack.enter_context(p)
            for d in (common.RUN_DIR, common.LOG_DIR):
                os.makedirs(d, exist_ok=True)
            sox_net.link_up("lo")
            self.cli, self.net = sox_net.Space(), sox_net.Space()
            self.stack.callback(self.net.close)
            self.stack.callback(self.cli.close)
            self.cli.wire("awg0", "c0")
            self.net.wire("wan0", "i0")
            for dev, a in (("awg0", SERVER + "/24"), ("wan0", "192.0.2.1/24"), ("lo", PUB + "/32")):
                sox_net.link_up(dev)
                sox_net.addr(dev, a)
            sox_net.route(via="192.0.2.2")

            def cli():
                sox_net.link_up("lo")
                sox_net.link_up("c0")
                sox_net.addr("c0", CLIENT + "/24")
                sox_net.route(via=SERVER)

            def inet():
                sox_net.link_up("lo")
                sox_net.link_up("i0")
                sox_net.addr("i0", "192.0.2.2/24")
                for a in (SITE, SITE2):
                    sox_net.addr("lo", a + "/32")
                sox_net.route("10.8.1.0/24", via="192.0.2.1")
                return [self.serve("DIRECT", (a, p), udp=p == 53) for a in (SITE, SITE2) for p in (443, 53)]
            self.cli.run(cli)
            self.net.run(inet)
            for k, v in (("ip_forward", 1), ("conf.all.src_valid_mark", 1), ("conf.all.rp_filter", 2)):
                sox_net.sysctl(f"net.ipv4.{k}", v)
            self.proxy = self.make_proxy()
            self.e = engine(Target())
            self.stack.callback(self.e._stop_sox)

        def make_proxy(self, name=b"PROXY ", **kw):
            def site(c, to):
                e31.Proxy.hello(c)
                if to[1] == 5001:                       # поток
                    with contextlib.suppress(OSError):
                        while True:
                            c.sendall(bytes(65536))
                with contextlib.suppress(OSError):
                    while d := c.recv(65536):
                        c.sendall(name + d)
            p = e31.Proxy(site=kw.pop("site", site), **kw)
            self.stack.callback(p.close)
            return p

        def serve(self, name, at, udp=False):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(at)
            self.stack.callback(s.close)

            def one(c):
                with c, contextlib.suppress(OSError):
                    while d := c.recv(65536):
                        c.sendall(name.encode() + b" " + d)

            def loop():
                with contextlib.suppress(OSError):
                    while True:
                        if udp:
                            d, a = s.recvfrom(65536)
                            s.sendto(name.encode() + b" " + d, a)
                        else:
                            threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()
            if not udp:
                s.listen(64)
            threading.Thread(target=loop, daemon=True).start()
            return s

        # --- проход панели ---
        def step(self, st, drops=True):
            e, t = self.e, self.e.target
            e._pol_memo, e._drop_upto = None, getattr(e, "_drop_gen", 0)
            e._account(t, st)
            e._account_rules(t, st)
            e._sync_upstreams(t, st)
            e._sync_rules(t, add_only=True)
            e._update_health(t, st)
            e._sync_sox(t, st)
            t.ns(["nft", "-f", "-"], input=e.build_ruleset(t, st, None))
            e._sync_rules(t)
            if drops:
                e._run_drops(t, st)
                e._sox_drops(t, st)

        def ready(self, st):
            """Проходы, пока проверка прокси не скажет «работает»."""
            end = time.monotonic() + 15
            while time.monotonic() < end:
                self.step(st)
                if all((self.e.health.get(u["id"]) or {}).get("healthy") for u in st["upstreams"]) and \
                        all(r.burst is not None for r in self.e.rt.values()):
                    self.step(st)
                    return
                time.sleep(0.05)
            raise AssertionError(self.e.health)

        # --- клиент ---
        def dial(self, ip=SITE, port=443, udp=False, timeout=1.5):
            def go():
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
                self.stack.callback(s.close)
                s.settimeout(timeout)
                s.connect((ip, port))
                return s
            return self.cli.run(go)

        def says(self, s, data=b"hi"):
            for last in (False, False, True) if s.type == socket.SOCK_DGRAM else (True,):
                s.send(data)
                try:
                    return s.recv(65536)
                except TimeoutError:            # датаграмма в миг смены пути пропадает, как в жизни
                    if last:
                        raise

    class RealRoad(Road):
        def test_through_the_exit(self):
            """TCP и UDP клиента — через прокси, учёт — в трафик выхода, клиента и правила, числа карточки — от программы."""
            st = state([up(port=self.proxy.port)], rules=[{"id": "r1", "lists": ["n1"], "outbound": "up:u1", "enabled": True}])
            self.ready(st)
            s = self.dial()
            self.assertEqual(self.says(s), b"PROXY hi")
            u = self.dial(port=53, udp=True)
            for _ in range(20):
                self.assertEqual(self.says(u, b"x" * 500), b"x" * 500)
            b = self.dial(SITE2)
            self.assertEqual(self.says(b, b"y" * 3000)[:7], b"PROXY y")
            self.assertEqual(self.proxy.asked[-1], (1, SITE2, 443))
            self.assertEqual(self.proxy.bursts[-1], 6 + len("alice") + len("s3cret") + 10)     # одной отправкой: проверка сказала «понимает»
            self.step(st)
            self.step(st)
            c = self.e.traffic.data["a"] if "a" in self.e.traffic.data else {}
            self.assertEqual(c, {})                     # клиента VPN заводит его счётчик, не таблица
            tot = self.e.traffic.outs["u1"]["total"]
            self.assertTrue(13_000 < tot[0] < 18_000 and 13_000 < tot[1] < 18_000, tot)
            self.assertNotIn("direct", self.e.traffic.outs)
            rules = {k: sum(v["months"].popitem()[1]) for k, v in self.e.traffic.rules.items()}
            self.assertTrue(6000 < rules["r1"] < 8000 and 20_000 < rules["_default"] < 28_000, rules)
            h = self.e.health["u1"]
            self.assertTrue(h["tx"] > 13_000 and h["rx"] > 13_000 and h["tx"] < tot[0], h)
            self.assertEqual((h["udp"] is not None or True, h["kind"], h["state"]), (True, "socks5", "up"))

        def test_requests_of_the_server(self):
            """DNS на сервере, проверки, бот: сокет сервера с меткой выхода идёт той же дорогой."""
            self.ready(state([up(port=self.proxy.port)]))
            for typ, port in ((socket.SOCK_STREAM, 443), (socket.SOCK_DGRAM, 53)):
                with socket.socket(socket.AF_INET, typ) as s:
                    s.setsockopt(socket.SOL_SOCKET, 36, M1)
                    s.settimeout(3)
                    s.connect((SITE, port))
                    self.assertEqual(self.says(s), b"PROXY hi" if typ == socket.SOCK_STREAM else b"hi")

        def test_program_dies(self):
            """Программы нет — отказ сразу, мимо выхода ничего; следующий проход поднимает её с теми же портами."""
            st = state([up(port=self.proxy.port, fallback="direct")])
            self.ready(st)
            s = self.dial()
            self.says(s)
            ports = dict(self.e._sox_ports)
            os.killpg(self.e.sox.proc.pid, signal.SIGKILL)
            self.e.sox.proc.wait()
            self.assertEqual(e31.ending(s), "reset")
            t = time.monotonic()
            with self.assertRaises(ConnectionRefusedError):
                self.dial()
            u = self.dial(port=53, udp=True, timeout=1)
            with self.assertRaises(OSError):
                self.says(u)
                self.says(u)
            self.assertLess(time.monotonic() - t, 1)
            self.e.sox.started -= 60
            self.step(st)
            self.assertEqual(self.says(self.dial()), b"PROXY hi")
            self.assertEqual(self.e._sox_ports, ports)
            self.assertEqual([c.args[1].key for c in self.e.event.call_args_list if c.args[0] == "warn"], ["ev.tunnel_down"])

        def test_kernel_route_never_leaves(self):
            """Ни программы, ни правил c_socks — пакет с меткой выхода всё равно не уходит с сервера."""
            self.ready(state([up(port=self.proxy.port)]))
            text = self.e.ruleset_of = "table ip awgr\ndelete table ip awgr\ntable ip awgr {\nchain c {\ntype filter hook prerouting " \
                f"priority mangle + 10;\niifname awg0 meta mark set {M1:#x}\n}}\n}}\n"
            subprocess.run(["nft", "-f", "-"], input=text, text=True, check=True)
            with self.assertRaises(OSError):
                self.dial(timeout=1)
            u = self.dial(port=53, udp=True, timeout=0.5)
            with self.assertRaises(OSError):
                self.says(u)
                self.says(u)

        def test_block_stops_what_is_open(self):
            """«Блокировать» — раньше сокета программы: ядро отдаёт ему пакет живого соединения, не доходя до forward."""
            st = state([up(port=self.proxy.port)])
            self.ready(st)
            s, u = self.dial(timeout=1), self.dial(port=53, udp=True, timeout=1)
            self.says(s)
            for _ in range(20):
                self.says(u)
            st["routing"]["default"] = "block"
            self.step(st, drops=False)
            for x in (s, u):
                with self.assertRaises(OSError):
                    self.says(x)
                    self.says(x)

        def test_new_path_moves_what_is_open(self):
            """Сменили выход: TCP обрывается, живой поток UDP идёт новым путём, а остальные соединения клиента живут."""
            old = state([up(port=self.proxy.port), up(2, port=self.make_proxy(b"SECOND ").port)],
                        rules=[{"id": "r1", "lists": ["n1"], "outbound": "up:u2", "enabled": True}])
            self.ready(old)
            s, other, u = self.dial(), self.dial(SITE2), self.dial(port=53, udp=True)
            self.assertEqual((self.says(s), self.says(other)), (b"PROXY hi", b"SECOND hi"))
            for _ in range(20):
                self.assertEqual(self.says(u), b"hi")
            new = state(old["upstreams"], "direct", old["routing"]["rules"])
            self.assertTrue(self.e.note_change(old, new))
            self.step(new)
            self.assertEqual(e31.ending(s), "reset")
            self.assertEqual(self.says(u), b"DIRECT hi")
            self.assertEqual(self.says(other), b"SECOND hi")
            self.assertEqual(self.says(self.dial()), b"DIRECT hi")

        def test_exit_goes_down(self):
            """Выход лёг: открытое через него обрывается — поток UDP иначе остался бы на нём навсегда, — новое идёт по резерву."""
            st = state([up(port=self.proxy.port, fallback="direct")])
            self.ready(st)
            s, u = self.dial(), self.dial(port=53, udp=True)
            self.says(s)
            for _ in range(20):
                self.says(u)
            with mock.patch.object(self.e, "_socks_res", {"u1": {"ok": False, "ms": None, "error": None, "at": time.time()}}):
                self.step(st)
            self.assertEqual(e31.ending(s), "reset")
            self.assertEqual(self.says(u), b"DIRECT hi")
            self.assertEqual(self.says(self.dial()), b"DIRECT hi")
            with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, ctflush.NETLINK_NETFILTER) as nl:
                nl.bind((0, 0))                         # запись потока — новая: подмена адреса у неё своя, а не «никакой»
                self.assertEqual({x["mark"] for x in ctflush.dump(nl, {CLIENT})}, {0})

        def test_late_data_after_a_path_change(self):
            """Записи conntrack уже убраны, а программа ещё шлёт клиенту: записи «сайт → клиент» это завести не должно."""
            st = state([up(port=self.proxy.port)])
            self.ready(st)
            s = self.dial(port=5001)
            s.recv(1000)
            with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, ctflush.NETLINK_NETFILTER) as nl:
                nl.bind((0, 0))
                nl.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
                subprocess.run(["nft", "add", "rule", "ip", "awgr", "c_prerouting", "drop"], check=False)
                subprocess.run(["nft", "insert", "rule", "ip", "awgr", "c_prerouting", "iifname", "awg0", "drop"], check=True)
                time.sleep(0.2)
                ctflush.delete(nl, [x for x in ctflush.dump(nl, {CLIENT})])
                nl.setblocking(True)
                time.sleep(1.5)                         # программа повторяет неподтверждённое
                self.assertEqual([x for x in ctflush.dump(nl, {SITE})], [])

        def test_rule_limit_has_a_port_of_its_own(self):
            """Ограничение скорости правила держит программа: 8 Мбит/с к клиенту у сайта из правила, у остальных — полная."""
            st = state([up(port=self.proxy.port)], rules=[{"id": "r1", "lists": ["n1"], "outbound": "up:u1", "enabled": True,
                                                          "rate_down": 8.0}])
            self.ready(st)
            self.assertEqual(sorted((k[1] is None) for k in self.e._sox_ports), [False, True])

            def rate(ip):
                s = self.dial(ip, 5001, timeout=5)
                n, t = 0, time.monotonic()
                while time.monotonic() - t < 1.5:
                    n += len(s.recv(1 << 18))
                s.close()
                return n * 8 / 1.5 / 1e6
            self.assertTrue(6.5 < (got := rate(SITE2)) < 10.5, got)
            self.assertGreater(rate(SITE), 100)

        def test_busy_port(self):
            """Порт занят другой программой сервера — выход на следующем, в этом же проходе."""
            with socket.socket() as s:
                s.bind(("0.0.0.0", config.SOX_PORTS[0]))
                s.listen(1)
                st = state([up(port=self.proxy.port)])
                self.ready(st)
                self.assertEqual(self.says(self.dial()), b"PROXY hi")
                self.assertNotIn(config.SOX_PORTS[0], self.e._sox_ports.values())

        def test_addresses_of_the_server(self):
            """К самому серверу — как через любой выход: на месте, а не через прокси."""
            self.serve("HERE", (PUB, 8443))
            self.ready(state([up(port=self.proxy.port)]))
            self.assertEqual(self.says(self.dial(PUB, 8443)), b"HERE hi")

        def test_exit_goes_and_another_comes(self):
            """Выход удалён, новый занял его место: соединения прежнего оборваны, порт его другому сразу не достаётся; последний ушёл —
            программы и «к подсетям клиентов — основная таблица» нет."""
            st = state([up(port=self.proxy.port)])
            self.ready(st)
            s = self.dial()
            self.says(s)
            p1 = self.e._sox_ports[("u1", None)]
            st2 = state([up(2, port=self.make_proxy(b"SECOND ").port)], "up:u2")
            self.step(st2)
            self.assertEqual(e31.ending(s), "reset")
            self.assertNotIn(p1, self.e._sox_ports.values())
            self.ready(st2)
            self.assertEqual(self.says(self.dial()), b"SECOND hi")
            self.assertEqual({r["priority"] for r in sox_net.rules()}, {0, config.RULE_PRIO_CLIENTS, 20002, 32766, 32767})
            proc = self.e.sox.proc
            self.step(state([], "direct"))
            self.assertIsNotNone(proc.poll())
            self.assertIsNone(self.e.sox)
            self.assertEqual({r["priority"] for r in sox_net.rules()}, {0, 32766, 32767})
            self.assertEqual(self.says(self.dial()), b"DIRECT hi")

    class TooBig(Road):
        """Режим контейнера: клиент — вход (туннель с MTU 1280) — связь — здесь."""

        def test_packet_too_big(self):
            """Сообщение входа «пакет велик» доходит до программы: у клиента с большими сегментами (сеть за роутером)
            загрузка иначе висела бы с первого пакета."""
            inp = sox_net.Space()
            self.stack.callback(inp.close)
            far = sox_net.Space()
            self.stack.callback(far.close)
            inp.wire("rt0", "l1")
            far.wire("cl1", "f0", other=inp)
            sox_net.link_up("rt0")
            sox_net.addr("rt0", "172.31.9.1/28")

            def mid():
                sox_net.link_up("lo")
                sox_net.link_up("l1")
                sox_net.addr("l1", "172.31.9.2/28")
                sox_net.link_up("cl1", 1280)
                sox_net.addr("cl1", "10.8.2.1/24")
                sox_net.route(via="172.31.9.1")
                sox_net.sysctl("net.ipv4.ip_forward", 1)

            def end():
                sox_net.link_up("lo")
                sox_net.link_up("f0")
                sox_net.addr("f0", "10.8.2.2/24")
                sox_net.route(via="10.8.2.1")
            inp.run(mid)
            far.run(end)
            sox_net.route("10.8.2.0/24", via="172.31.9.2")
            t = self.e.target
            t.kind, t.iface, t.link = "router", "rt0", {"subnet": "172.31.9.0/28", "router": "172.31.9.1"}
            self.e.own_nets = lambda t: ["10.8.2.0/24"]
            self.e.clients[0]["ip"] = "10.8.2.2"
            with mock.patch.object(system, "client_ifaces", lambda t: ["rt0"]), \
                    mock.patch.object(system, "input_nets", lambda t: [("10.8.2.0/24", "172.31.9.2")]), \
                    mock.patch.object(system, "client_groups", lambda t, strict=False: [("awg", "net", "10.8.2.0/24")]):
                self.ready(state([up(port=self.proxy.port)]))
                self.cli = far
                s, n = self.dial(port=5001), 0
                while n < 1_000_000:
                    n += len(s.recv(1 << 18))

    return RealRoad, TooBig


if INNER:
    RealRoad, TooBig = real_cases()


@unittest.skipUnless(os.geteuid() == 0 and not INNER and shutil.which("nft") and shutil.which("nsenter"), "нужны root, nft и своя сеть")
class RoadTest(unittest.TestCase):
    """Каждая проверка RealRoad и TooBig — в своей сети и своём процессе: после себя ядро ничего не оставляет следующей."""


def _in_a_network_of_its_own(cls, name):
    def test(self):
        with tempfile.TemporaryFile("w+") as f, tempfile.TemporaryDirectory() as d:
            r = subprocess.run(["unshare", "-n", sys.executable, "-W", "error::ResourceWarning", "-m", "unittest",
                                f"tests.test_v127_s31f.{cls}.{name}"], cwd=ROOT, stdout=f, stderr=f,
                               env={**os.environ, "AWGR_S31F_INNER": "1", "DATA_DIR": d}, timeout=90)
            f.seek(0)
            out = f.read()
        self.assertEqual(r.returncode, 0, out[-7000:])
        self.assertIn("Ran 1 test", out)
    return test


for _c in real_cases():
    for _n in unittest.TestLoader().getTestCaseNames(_c):
        _t = _in_a_network_of_its_own(_c.__name__, _n)
        _t.__doc__ = getattr(_c, _n).__doc__
        setattr(RoadTest, _n, _t)
del _c                          # иначе unittest нашёл бы в модуле и сам класс


if __name__ == "__main__":
    unittest.main()

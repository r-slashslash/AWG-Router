"""1.27.0, этап 3.1, часть 6а — обратный выход (PR #71, сторона A): выход, к которому сам звонит его сервер — в конфиге ListenPort и нет
Endpoint. Здесь: разбор (и обычного WireGuard), где рождается туннель (в режиме контейнера — в сети хоста, потом в маршрутизатор: сокет
ждёт на хосте), одна проверка портов в обе стороны, правило INPUT порта, «выходной сервер не подключается» один раз, нет дороги, адреса
подключения и нового порта отправителя, прежний выпуск (state.json и копия: резерв — «Блокировать»), пути ухода (откат, удаление,
`exits_down`, `has_1270`). Каждая защита проверена ломкой (скрипт вне репозитория).
python3 -m unittest tests.test_v127_s31l"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import awgconf, config, notify, revexit, socksbox, srcaddr, store as store_mod, system, wginput  # noqa: E402
from app import engine  # noqa: E402
from app.engine import common, roads, tunnels  # noqa: E402
from app.i18n import Msg  # noqa: E402

K1, K2 = "a" * 42 + "A=", "b" * 42 + "E="
MASK = "Jc = 4\nJmin = 40\nJmax = 70\nS1 = 50\nS2 = 60\nH1 = 11\nH2 = 22\nH3 = 33\nH4 = 44\n"


def rev(port=51936, masked=True, endpoint=""):
    return (f"[Interface]\nPrivateKey = {K1}\nAddress = 10.98.6.2/32\nListenPort = {port}\n{MASK if masked else ''}\n[Peer]\nPublicKey = {K2}\n"
            f"AllowedIPs = 0.0.0.0/0\n" + (f"Endpoint = {endpoint}\n" if endpoint else ""))


def up(uid, num, conf, **kw):
    return {"id": uid, "num": num, "name": uid, "config": conf, "enabled": True, "fallback": "direct", **kw}


def ok(stdout=""):
    return subprocess.CompletedProcess([], 0, stdout, "")


# ======================================================================= разбор
class ParseTest(unittest.TestCase):
    def test_plain_reverse_goes_to_the_kernel(self):
        """Обычный WireGuard с ListenPort — по-прежнему «обычный» (WireGuard ядра); порт — в тексте для `wg setconf`."""
        pc = awgconf.parse_upstream(rev(masked=False))
        self.assertTrue(pc.plain)
        self.assertEqual((pc.listen_port, pc.endpoint), (51936, ""))
        self.assertIn("ListenPort = 51936\n", pc.setconf)
        self.assertEqual(revexit.listen_port({"config": rev(masked=False)}), 51936)

    def test_with_endpoint_it_is_an_ordinary_exit(self):
        self.assertEqual(revexit.listen_port({"config": rev(endpoint="203.0.113.5:51820")}), 0)
        self.assertEqual(revexit.listen_port({"config": "socks5://203.0.113.5:1080"}), 0)
        self.assertEqual(revexit.listen_port({"config": "nonsense"}), 0)

    def test_ports(self):
        st = {"upstreams": [up("u1", 1, rev(51936)), up("u2", 2, rev(51937), enabled=False), up("u3", 3, rev(endpoint="198.51.100.1:1"))]}
        self.assertEqual(revexit.ports(st), {51936: "u1", 51937: "u2"})       # выключенный — тоже: включат, и порт нужен
        self.assertEqual(revexit.ports(st, skip="u1"), {51937: "u2"})


# ======================================================================= одна проверка портов
class PortTest(unittest.TestCase):
    def setUp(self):
        self.addCleanup(setattr, wginput, "EXIT_PORTS", wginput.EXIT_PORTS)

    def test_every_pass_knows_them_first(self):
        """Порты обратных выходов (и выключенных) панель знает с первого прохода — до запуска туннелей: после перезапуска панели
        сервер протокола не получит такой порт."""
        class Stop(Exception):
            pass
        e = engine.Engine.__new__(engine.Engine)
        e._parsed, e.PARSED_MAX, e.rt, e._up_fail = {}, 100, {}, {}
        e._links = mock.Mock(side_effect=Stop)
        wginput.EXIT_PORTS = frozenset()
        with self.assertRaises(Stop):
            e._sync_upstreams(mock.Mock(), {"upstreams": [up("u1", 1, rev()), up("u2", 2, rev(51937), enabled=False),
                                                          up("u3", 3, rev(endpoint="198.51.100.1:5"))]})
        self.assertEqual(wginput.EXIT_PORTS, {51936, 51937})

    def test_server_port_is_not_an_exits_port(self):
        wginput.EXIT_PORTS = frozenset({51936})
        m = wginput.port_problem(51936, used=set())
        self.assertEqual((m.key, m.p), ("srv.port_busy", {"port": 51936}))
        self.assertIsNone(wginput.port_problem(51937, used=set()))
        self.assertIsNone(wginput.port_problem(51936, current=51936, used=set()))      # свой нынешний — не вопрос

    def test_pickers_avoid_them(self):
        wginput.EXIT_PORTS = frozenset(range(1000, 9999))
        self.assertEqual(wginput.pick_port(used=set()), 9999)
        self.assertNotIn(1235, socksbox.reserve(1234))
        wginput.EXIT_PORTS = frozenset(range(1000, 10000))
        with self.assertRaises(system.SysError):
            wginput.pick_port(used=set())

    def test_engine_keeps_them(self):
        e = engine.Engine.__new__(engine.Engine)
        e._parsed, e.PARSED_MAX = {}, 100
        e.exit_ports_known({"upstreams": [up("u1", 1, rev(51936)), up("u2", 2, rev(endpoint="198.51.100.1:51937"))]})
        self.assertEqual(wginput.EXIT_PORTS, frozenset({51936}))


class ApiTest(unittest.TestCase):
    """Окно выхода: порт обратного выхода — той же проверкой, что порты серверов, ошибка у поля конфига."""

    def setUp(self):
        from app import panel
        from app.api import exits
        self.panel, self.exits = panel, exits
        was = panel.store.snapshot()["upstreams"]
        self.addCleanup(lambda: panel.store.mutate(lambda st: st.update(upstreams=was)))
        self.addCleanup(setattr, wginput, "EXIT_PORTS", wginput.EXIT_PORTS)
        for p in (mock.patch.object(wginput, "udp_ports_in_use", return_value=set()),
                  mock.patch("app.users.ServerManager.proto_ports", return_value=[47000]),
                  mock.patch.object(exits.engine, "trigger")):
            p.start()
            self.addCleanup(p.stop)

    def call(self, fn, body, *a):
        """Через таблицу маршрутов панели: обработчик — тот, что стоит на этом адресе (новая функция над ним однажды забрала его)."""
        from app.web import HTTPError
        method, path = {"add_upstream": ("POST", "/api/upstreams"), "edit_upstream": ("PUT", "/api/upstreams/x")}[fn.__name__]
        got = [f for m, rx, f in self.panel.app.routes if m == method and rx.match(path)]
        self.assertEqual([g.__name__ for g in got[:1]], [fn.__name__])
        try:
            return got[0](type("R", (), {"json": lambda s, *x: body})(), *a)
        except HTTPError as e:
            return e

    def test_server_port(self):
        e = self.call(self.exits.add_upstream, {"name": "r", "config": rev(47000)})
        self.assertEqual((e.code, e.detail.key, e.field), (400, "srv.port_busy", "config"))

    def test_other_exit_and_own_port(self):
        got = self.call(self.exits.add_upstream, {"name": "r1", "config": rev(51936)})
        self.assertIn("id", got)
        self.assertEqual(wginput.EXIT_PORTS, frozenset({51936}))          # сразу, не через проход
        e = self.call(self.exits.add_upstream, {"name": "r2", "config": rev(51936, masked=False)})
        self.assertEqual((e.detail.key, e.field), ("srv.port_busy", "config"))
        self.assertEqual(self.call(self.exits.edit_upstream, {"config": rev(51936, masked=False)}, got["id"]).get("ok"), True)
        e = self.call(self.exits.add_upstream, {"name": "r3", "config": rev(53)})
        self.assertEqual(e.detail.key, "srv.port_dns")


# ======================================================================= где рождается туннель
class BornTest(unittest.TestCase):
    """В режиме контейнера туннель обратного выхода создаётся в сети хоста и переезжает в маршрутизатор: сокет остаётся на хосте."""

    def setUp(self):
        self.log = []
        rec = lambda where: (lambda cmd, **kw: (self.log.append((where, list(cmd))), ok())[1])  # noqa: E731
        self.t = mock.Mock(pid=4321, key="k", kind="router")
        self.t.ns.side_effect = rec("router")
        host = mock.Mock()
        host.return_value.ns.side_effect = rec("host")
        p = mock.patch.object(tunnels.system, "HostTarget", host)
        p.start()
        self.addCleanup(p.stop)
        self.eng = engine.Engine.__new__(engine.Engine)
        self.eng.rt, self.eng.event = {}, mock.Mock()
        self.eng.exit_engine = lambda st=None: "kernel"
        self.eng._wg_kernel = ("k", True)
        self.u = {"num": 2, "name": "exit", "id": "u1"}

    def start(self, conf, engine_="kernel"):
        d = self.d = tempfile.mkdtemp()
        real_open = os.open
        with mock.patch.object(config, "DRY_RUN", False), \
                mock.patch("os.open", side_effect=lambda p, f, m=0o777: real_open(os.path.join(d, os.path.basename(p)), f, m)), \
                mock.patch("os.remove", side_effect=lambda p: None):
            pc = awgconf.parse_upstream(conf)
            self.eng._start_up(self.t, "u1", self.u, pc, "h", 0, engine_)
        return [(w, c) for w, c in self.log if c[:2] != ["sysctl", "-qw"]]

    def test_kernel_wireguard(self):
        log = self.start(rev(masked=False), "wg")
        i_add = log.index(("host", ["ip", "link", "add", "awgr2", "type", "wireguard"]))
        i_move = log.index(("host", ["ip", "link", "set", "awgr2", "netns", "4321"]))
        i_conf = next(i for i, (w, c) in enumerate(log) if c[:2] == ["wg", "setconf"])
        self.assertLess(i_add, i_move)
        self.assertLess(i_move, i_conf)                         # порт задаётся уже в маршрутизаторе: сокет — в сети, где родился
        self.assertEqual(log[i_conf][0], "router")
        self.assertIn(("host", ["ss", "-Huan", "sport = :51936"]), log)       # занят ли порт — на хосте, а не в маршрутизаторе
        self.assertTrue(self.eng.rt["u1"].rev)

    def test_kernel_amneziawg(self):
        log = self.start(rev())
        self.assertLess(log.index(("host", ["ip", "link", "add", "awgr2", "type", "amneziawg"])),
                        log.index(("host", ["ip", "link", "set", "awgr2", "netns", "4321"])))
        self.assertFalse([c for w, c in log if w == "router" and c[:3] == ["ip", "link", "add"]])

    def test_move_failed_leaves_nothing_on_the_host(self):
        def host_ns(cmd, **kw):
            self.log.append(("host", list(cmd)))
            if cmd[:3] == ["ip", "link", "set"] and "netns" in cmd:
                raise system.SysError(Msg("sys.awg_start_failed", iface="awgr2"))
            return ok()
        tunnels.system.HostTarget.return_value.ns.side_effect = host_ns
        with self.assertRaises(system.SysError):
            self.start(rev(masked=False), "wg")
        self.assertEqual(self.log[-1], ("host", ["ip", "link", "del", "awgr2"]))

    def test_amneziawg_go(self):
        popen = mock.Mock()
        popen.return_value.poll.return_value = None
        with mock.patch.object(tunnels.subprocess, "Popen", popen), mock.patch.object(tunnels.os.path, "exists", return_value=True), \
                mock.patch.object(tunnels.os, "makedirs"), mock.patch("builtins.open", mock.mock_open()):
            log = self.start(rev(), "go")
        self.assertEqual(popen.call_args[0][0][:5], ["nsenter", "-t", "1", "-n", "--"])         # amneziawg-go — в сети хоста
        i_mtu = log.index(("host", ["ip", "link", "set", "awgr2", "mtu", "1280"]))            # MTU — ещё там: события он видит только своей сети
        i_move = log.index(("host", ["ip", "link", "set", "awgr2", "netns", "4321"]))
        self.assertLess(i_mtu, i_move)

    def test_host_mode_and_ordinary_exits_stay_where_they_were(self):
        self.t.kind = "host"
        log = self.start(rev(masked=False), "wg")
        self.assertFalse([c for w, c in log if w == "host"])
        self.assertIn(("router", ["ip", "link", "add", "awgr2", "type", "wireguard"]), log)
        self.log.clear()
        self.t.kind = "router"
        with mock.patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("203.0.113.7", 0))]):
            log = self.start(rev(masked=False, endpoint="relay.example.com:51820").replace("ListenPort = 51936\n", ""), "wg")
        self.assertFalse([c for w, c in log if w == "host"])

    def test_busy_port_on_the_host(self):
        tunnels.system.HostTarget.return_value.ns.side_effect = lambda cmd, **kw: ok("UNCONN 0 0 0.0.0.0:51936 0.0.0.0:*") \
            if cmd[0] == "ss" else ok()
        with self.assertRaises(system.SysError) as cm:
            self.start(rev())
        self.assertEqual(cm.exception.msg.key, "sys.exit_port_busy")

    def test_stop_takes_it_off_the_host_too(self):
        self.start(rev(masked=False), "wg")
        self.eng.target = self.t
        self.log.clear()
        self.eng._stop_up("u1")
        self.assertIn(("router", ["ip", "link", "del", "awgr2"]), self.log)
        self.assertIn(("host", ["ip", "link", "del", "awgr2"]), self.log)


# ======================================================================= дорога, адрес подключения, порт отправителя
class RoadTest(unittest.TestCase):
    def setUp(self):
        self.e = engine.Engine.__new__(engine.Engine)
        self.e._parsed, self.e.PARSED_MAX = {}, 100
        self.e.event = mock.Mock()

    def test_no_road_no_mark(self):
        u = up("u1", 1, rev(), bind="198.51.100.7", spare="203.0.113.9")
        st = {"upstreams": [u], "settings": {}}
        with mock.patch.object(srcaddr, "bind_of", return_value="198.51.100.7"):
            self.assertEqual(self.e.road_mark(st, u, False), 0)
            self.assertTrue(self.e.road_ok(st, u, False))
        self.assertEqual(self.e.road_host(u), ("", ""))
        self.assertEqual(self.e.road_host(u, spare=True), ("", ""))         # и запасного адреса нет
        self.assertTrue(self.e.reverse(u))
        self.assertFalse(self.e.reverse(up("u2", 2, rev(endpoint="198.51.100.1:1"))))

    def test_no_new_source_port(self):
        t = mock.Mock()
        r = common.UpRT(1, "h", "k")
        r.rev = True
        with mock.patch.object(roads, "clock", return_value=10_000.0):
            self.e._fresh_port(t, {"name": "x"}, r, False, True)
        t.ns.assert_not_called()                     # listen-port 0 сменил бы порт, на который звонит его сервер

    def test_spare_is_not_kept(self):
        from app import checks
        self.assertEqual(checks.spare("203.0.113.9", awgconf.parse_upstream(rev())), "")


# ======================================================================= «выходной сервер не подключается»
class NoCallTest(unittest.TestCase):
    def setUp(self):
        self.e = engine.Engine.__new__(engine.Engine)
        self.e.event = mock.Mock()
        self.e._down_ids = set()
        self.u = {"id": "u1", "name": "B"}
        self.r = common.UpRT(1, "h", "k")
        self.r.rev = True

    def said(self):
        return [c[0][1].key for c in self.e.event.call_args_list]

    def test_never_called_once_after_the_limit(self):
        now = self.r.started
        self.e._no_call({}, self.u, self.r, False, None, now + 100, 190)
        self.assertEqual(self.said(), [])
        for dt in (191, 250, 900):
            self.e._no_call({}, self.u, self.r, False, None, now + dt, 190)
        self.assertEqual(self.said(), ["ev.exit_no_call"])           # не «выход лёг» второй раз

    def test_fell_then_back(self):
        self.e._no_call({}, self.u, self.r, True, 5, 0, 190)
        self.assertEqual(self.said(), [])                                   # первый звонок — не «снова работает»
        self.e._no_call({}, self.u, self.r, False, 200, 0, 190)
        self.e._no_call({}, self.u, self.r, False, 400, 0, 190)
        self.assertEqual(self.said(), ["ev.exit_no_call"])
        self.e._no_call({}, self.u, self.r, True, 3, 0, 190)
        self.e._no_call({}, self.u, self.r, True, 4, 0, 190)
        self.assertEqual(self.said(), ["ev.exit_no_call", "ev.upstream_ok"])
        self.e._no_call({}, self.u, self.r, False, 300, 0, 190)
        self.assertEqual(self.said()[2:], ["ev.exit_no_call"])              # новый простой — снова

    def test_telegram(self):
        self.assertEqual(notify.ENGINE_EVENTS["ev.exit_no_call"], ("exit", "exit_no_call"))
        for lang in ("ru", "en", "zh", "fa"):
            self.assertIn("{name}", notify.TEXTS[lang]["exit_no_call"])
        self.assertIn("exit_no_call", notify.STATE_PAIRS["exit_down"])


# ======================================================================= звонок в ответ после перезапуска
class DialBackTest(unittest.TestCase):
    """Перезапущенный туннель стучится туда, откуда его сервер звонил в последний раз: B со старым сеансом сам позвонит заново только
    через 2–3 минуты (его ключ ещё «свежий»), и всё это время выход не на связи."""

    start = BornTest.start

    def setUp(self):
        BornTest.setUp(self)
        self.addCleanup(lambda: shutil.rmtree(self.dd, ignore_errors=True))
        self.dd = tempfile.mkdtemp()
        p = mock.patch.object(tunnels, "REV_SEEN", os.path.join(self.dd, "rexit-seen.json"))
        p.start()
        self.addCleanup(p.stop)

    def conf(self):
        with open(os.path.join(self.d, "awgr2.conf")) as f:
            return f.read()

    def test_text(self):
        c = "[Interface]\nPrivateKey = x\nListenPort = 1\n\n[Peer]\nPublicKey = y\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n"
        self.assertEqual(revexit.dial_back(c, "198.51.100.9:40000"), c.replace("[Peer]\n", "[Peer]\nEndpoint = 198.51.100.9:40000\n"))
        self.assertEqual(revexit.dial_back(c, "[2001:db8::9]:40000"), c.replace("[Peer]\n", "[Peer]\nEndpoint = [2001:db8::9]:40000\n"))
        for junk in (None, "", "(none)", "198.51.100.9", "host.example:1", "198.51.100.9:0", "198.51.100.9:70000",
                     "198.51.100.9:1\nPrivateKey = z", "[2001:db8::9]"):
            self.assertEqual(revexit.dial_back(c, junk), c, junk)

    def test_start_knocks_where_it_was_called_from(self):
        self.eng.__dict__["_rev_ok"] = {"u1": "198.51.100.9:40000"}
        self.start(rev(masked=False), "wg")
        c = self.conf()
        self.assertIn("[Peer]\nEndpoint = 198.51.100.9:40000\n", c)
        self.assertEqual(c.count("PersistentKeepalive"), 1)                  # туннели выходов и так с keepalive (awgconf)
        self.assertIn("ListenPort = 51936", c)

    def test_never_called_nothing_to_knock(self):
        self.eng.__dict__["_rev_ok"] = {"u9": "198.51.100.9:40000"}
        self.start(rev(masked=False), "wg")
        self.assertNotIn("Endpoint", self.conf())

    def test_learnt_from_a_live_handshake_and_kept_on_disk(self):
        st = {"upstreams": [up("u1", 1, rev()), up("u2", 2, rev(51937))]}
        with mock.patch.object(tunnels.os, "replace", wraps=os.replace) as rep:
            self.eng._rev_learn(st, "u1", "198.51.100.9:40000")
            self.eng._rev_learn(st, "u1", "198.51.100.9:40000")            # тот же — на диск не пишем
            self.eng._rev_learn(st, "u1", "(none)")
            self.assertEqual(rep.call_count, 1)
        path = tunnels.REV_SEEN
        self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o600")       # адреса чужих серверов
        self.eng.__dict__.pop("_rev_ok")
        self.assertEqual(self.eng._rev_seen(), {"u1": "198.51.100.9:40000"})  # и после перезапуска панели
        self.eng._rev_learn({"upstreams": [up("u2", 2, rev(51937))]}, "u2", "198.51.100.10:1")
        self.assertEqual(self.eng._rev_seen(), {"u2": "198.51.100.10:1"})    # удалённый выход — прочь


class HealthPassTest(unittest.TestCase):
    """Проход живости с обратным выходом: молчит дольше срока — «выходной сервер не подключается» (а не «выход лёг»), один раз; на
    связи — запоминает, откуда звонил его сервер; без рукопожатия — нет."""

    def setUp(self):
        self.dd = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(self.dd, ignore_errors=True))
        p = mock.patch.object(tunnels, "REV_SEEN", os.path.join(self.dd, "rexit-seen.json"))
        p.start()
        self.addCleanup(p.stop)
        e = self.e = engine.Engine.__new__(engine.Engine)
        e._parsed, e.PARSED_MAX, e.health, e.rt, e._rr_busy, e._fake = {}, 100, {}, {}, set(), None
        e.event, e._exit_said = mock.Mock(), mock.Mock()
        e._beyond, e._fresh_port, e.on_spare = mock.Mock(return_value=0), mock.Mock(), mock.Mock(return_value=False)
        r = self.r = common.UpRT(1, "h", "k")
        r.rev, r.engine = True, "wg"
        e.rt["u1"] = r
        self.st = {"upstreams": [up("u1", 1, rev())]}

    def go(self, dt, hs_ago=None, ep=None):
        now = self.r.started + dt
        peer = {"handshake": now - hs_ago if hs_ago is not None else 0, "endpoint": ep, "rx": 0, "tx": 0}
        with mock.patch.object(self.e, "_pass_dumps", return_value=({self.r.iface: {"pk": peer}}, {})), \
                mock.patch.object(config, "DRY_RUN", False), mock.patch.object(tunnels.time, "time", return_value=now):
            self.e._update_health(mock.Mock(), self.st)
        return self.e.health["u1"]

    def test_never_called(self):
        self.assertEqual(self.go(10)["state"], "connecting")
        self.assertEqual(self.go(100)["state"], "stale")
        self.go(200)
        self.go(260)
        self.assertEqual([c[0][1].key for c in self.e.event.call_args_list], ["ev.exit_no_call"])
        self.e._exit_said.assert_not_called()                              # не «выход лёг»: он и не начинал
        self.assertEqual(self.e._rev_seen(), {})

    def test_called_learns_where_from(self):
        self.go(5, None, "(none)")
        self.assertEqual(self.go(10, 2, "198.51.100.9:40000")["state"], "up")
        self.assertEqual(self.e._rev_seen(), {"u1": "198.51.100.9:40000"})
        self.go(300, 280, "198.51.100.10:1")                               # молчит: адрес, на который стучимся, — не его звонок
        self.assertEqual(self.e._rev_seen(), {"u1": "198.51.100.9:40000"})


# ======================================================================= правило INPUT
class FirewallTest(unittest.TestCase):
    def test_rules(self):
        self.assertEqual(revexit.fw_rules([51937, 51936, 52000]), {
            "iptables": ["-p udp --dport 51936:51937 -m comment --comment awgr-rexit-udp -j ACCEPT",
                         "-p udp --dport 52000 -m comment --comment awgr-rexit-udp -j ACCEPT"],
            "ip6tables": ["-p udp --dport 51936:51937 -m comment --comment awgr-rexit-udp -j ACCEPT",
                          "-p udp --dport 52000 -m comment --comment awgr-rexit-udp -j ACCEPT"]})

    def test_before_a_refusal_and_never_touching_socks(self):
        have = ["-P INPUT ACCEPT", "-A INPUT -s 203.0.113.9/32 -j DROP",
                "-A INPUT -p tcp -m tcp --dport 4777 -m comment --comment awgr-socks-4777-all -j ACCEPT",
                "-A INPUT -p tcp -m tcp --dport 51936 -j DROP",
                "-A INPUT -p udp -m udp --dport 51936 -j DROP"]
        text = socksbox._fw_restore(have, revexit.fw_rules([51936])["iptables"], 51936, tag=revexit.FW_TAG, tcp=False)
        self.assertNotIn("awgr-socks", text)                               # чужая пометка — не наша
        # после запрета по адресу, раньше отказа UDP; отказ TCP того же номера порта звонка не касается
        self.assertIn("-I INPUT 2 -p udp --dport 51936", text)
        # отказ TCP раньше запрета по адресу — звонка не касается: правило всё равно после запрета (запрет действует и на звонок)
        text = socksbox._fw_restore(["-P INPUT ACCEPT", "-A INPUT -p tcp -j DROP", "-A INPUT -s 203.0.113.9/32 -j DROP",
                                     "-A INPUT -p udp -m udp --dport 51936 -j DROP"],
                                    revexit.fw_rules([51936])["iptables"], 51936, tag=revexit.FW_TAG, tcp=False)
        self.assertIn("-I INPUT 3 -p udp --dport 51936", text)
        self.assertIsNone(socksbox._fw_restore(
            ["-A INPUT -s 203.0.113.9/32 -j DROP", "-A INPUT -p udp -m udp --dport 51936 -m comment --comment awgr-rexit-udp -j ACCEPT",
             "-A INPUT -p udp -m udp --dport 51936 -j DROP"], revexit.fw_rules([51936])["iptables"], 51936, tag=revexit.FW_TAG, tcp=False))

    def test_drop_script_by_its_own_tag(self):
        self.assertIn("--comment awgr-rexit-", socksbox._fw_drop_script(revexit.FW_TAG))
        self.assertIn("--comment awgr-socks-", socksbox._fw_drop_script())

    def test_pass_keeps_it(self):
        e = engine.Engine.__new__(engine.Engine)
        e._parsed, e.PARSED_MAX, e.rt, e._up_fail = {}, 100, {}, {}
        st = {"upstreams": [up("u1", 1, rev(51936)), up("u2", 2, rev(51937), enabled=False), up("u3", 3, rev(endpoint="198.51.100.1:5"))]}
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(revexit, "fw_sync", return_value=[]) as fw:
            e._sync_rexit_fw(st)
            e._sync_rexit_fw(st)                                   # стоит и проверено недавно — ничего
            fw.assert_called_once_with((51936,))                   # выключенный порт не держит
            e._rexit_fw_at = 0
            e._sync_rexit_fw(st)
            self.assertEqual(fw.call_count, 2)                     # раз в минуту — по факту
            e._sync_rexit_fw({"upstreams": []})
            fw.assert_called_with(())                              # выходов нет — прочь
            n = fw.call_count
            e._rexit_fw_at = 0
            e._sync_rexit_fw({"upstreams": []})
            self.assertEqual(fw.call_count, n)                     # убрано — больше не спрашивать

    def test_no_reverse_exits_no_firewall(self):
        """Обратных выходов нет — проход файрвол хоста не трогает, и с самого запуска (ни одной команды)."""
        e = engine.Engine.__new__(engine.Engine)
        e._parsed, e.PARSED_MAX, e.rt, e._up_fail = {}, 100, {}, {}
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(revexit, "fw_sync", return_value=[]) as fw:
            e._sync_rexit_fw({"upstreams": [up("u3", 3, rev(endpoint="198.51.100.1:5"))]})
            fw.assert_not_called()


# ======================================================================= прежний выпуск
class DiskTest(unittest.TestCase):
    def st(self):
        return {"upstreams": [up("ur", 1, rev(), fallback="direct@198.51.100.7"), up("uo", 2, rev(endpoint="198.51.100.1:5")),
                              up("ur2", 3, rev(51937), fallback="up:uo")],
                "routing": {"default": "direct", "balance": {"on": True, "skip": ["uo"]},
                            "rules": [{"id": "r1", "balance": ["ur", "ur2"], "balance_fb": "direct"},
                                      {"id": "r2", "balance": ["ur", "uo"], "balance_fb": "direct"}]},
                "clients": {"pk1": {"rules": [{"id": "c1", "balance": ["ur2"]}]}}, "settings": {}}

    def test_to_disk(self):
        d = revexit.to_disk(self.st())
        f = {u["id"]: u["fallback"] for u in d["upstreams"]}
        self.assertEqual(f, {"ur": "block", "uo": "direct", "ur2": "block"})
        self.assertEqual(d["routing"]["default"], "block")                  # балансировка из одних обратных
        # и правило, где рядом с обратным — обычный: ляжет он там, и клиенты, которых здесь ведёт обратный, шли бы мимо (Щ2.09)
        self.assertEqual([r["balance_fb"] for r in d["routing"]["rules"]], ["block", "block"])
        self.assertEqual(d["clients"]["pk1"]["rules"][0]["balance_fb"], "block")
        # конфиг, который прежний выпуск разберёт (иначе копию с ним он не восстановил бы целиком): Endpoint — сама машина
        pc = awgconf.parse_upstream(d["upstreams"][0]["config"])
        self.assertEqual((pc.endpoint, pc.listen_port), ("127.0.0.1:51936", 0))
        self.assertEqual(d["upstreams"][1]["config"], self.st()["upstreams"][1]["config"])
        back = revexit.from_disk(json.loads(json.dumps(d)))
        self.assertEqual(back, self.st())

    def test_previous_release_changed_it(self):
        d = revexit.to_disk(self.st())
        d["upstreams"][0]["fallback"] = "up:uo"                           # человек выбрал там другой резерв — его выбор
        d["upstreams"][2]["config"] = d["upstreams"][2]["config"].replace("127.0.0.1", "203.0.113.4")       # и другой сервер
        d["routing"]["default"] = "up:uo"
        back = revexit.from_disk(d)
        self.assertEqual(back["upstreams"][0]["fallback"], "up:uo")
        self.assertEqual(back["routing"]["default"], "up:uo")
        self.assertEqual(back["upstreams"][2]["fallback"], "up:uo")
        self.assertIn("Endpoint = 203.0.113.4:51937", back["upstreams"][2]["config"])
        self.assertEqual(back["upstreams"][0]["config"], self.st()["upstreams"][0]["config"])

    def test_nothing_reverse_same_object(self):
        st = {"upstreams": [up("uo", 2, rev(endpoint="198.51.100.1:5"))], "routing": {"default": "direct"}, "settings": {}}
        self.assertIs(revexit.to_disk(st), st)

    def test_store_and_backup_use_it(self):
        d = tempfile.mkdtemp()
        s = store_mod.Store(os.path.join(d, "state.json"))
        s.mutate(lambda st: st["upstreams"].append(up("ur", 1, rev())))
        with open(os.path.join(d, "state.json")) as f:
            disk = json.load(f)
        self.assertEqual(disk["upstreams"][0]["fallback"], "block")
        self.assertEqual(disk["settings"][revexit.KEEP]["up"], {"ur": "direct"})
        self.assertEqual(store_mod.Store(os.path.join(d, "state.json")).snapshot()["upstreams"][0]["fallback"], "direct")
        self.assertEqual(s.snapshot(texts=True)["upstreams"][0]["fallback"], "block")       # копия — как на диске
        from app.api import backup
        with mock.patch.object(backup, "_clean_backup_state", side_effect=lambda x: x):
            self.assertEqual(backup.clean_backup_state(s.snapshot(texts=True))["upstreams"][0]["fallback"], "direct")


# ======================================================================= пути ухода
class LeaveTest(unittest.TestCase):
    def test_leave_host(self):
        t = mock.Mock()
        st = {"upstreams": [up("ur", 4, rev()), up("uo", 5, rev(endpoint="198.51.100.1:5"))]}
        with mock.patch.object(revexit, "fw_drop", return_value=["the INPUT rules of reverse exits are removed"]) as fw:
            done = revexit.leave_host(t, st)
        t.ns.assert_called_once_with(["ip", "link", "del", "awgr4"], check=False)            # только обратный
        fw.assert_called_once()
        self.assertEqual(len(done), 2)

    def test_rollback_calls_it(self):
        import contextlib
        import io
        from app import leave, routernet
        keep = mock.patch.object(leave.signal, "signal")
        keep.start()
        self.addCleanup(keep.stop)
        for argv, n in (([], 1), (["--free"], 0)):              # --free — переход в режим хоста: туннели ведёт панель режима хоста
            with mock.patch.object(leave, "rev_drop") as rd, mock.patch.object(leave, "dns_moved"), \
                    mock.patch.object(wginput, "host_present", return_value=False), \
                    mock.patch.object(system, "awg_off_load", return_value={}), \
                    mock.patch.object(routernet, "present", return_value=False), contextlib.redirect_stdout(io.StringIO()):
                leave.main(argv)
            self.assertEqual(rd.call_count, n, argv)

    def test_uninstall_calls_it(self):
        """И с сервером AmneziaWG, и в режиме хоста без него (панель вела WireGuard или SOCKS5)."""
        import contextlib
        import io
        from app import routernet, uninstall
        class Done(Exception):
            pass
        for exists, mode in ((False, "host"), (True, "host")):
            eng = mock.Mock()
            t = mock.Mock(exists=exists, spec=system.HostTarget)
            P = mock.patch.object
            with P(uninstall.webfront, "remove"), P(uninstall, "Engine", return_value=eng), P(uninstall, "Store"), \
                    P(config, "AWG_MODE", mode), P(routernet, "present", return_value=False), P(socksbox, "remove", return_value=[]), \
                    P(wginput, "remove_host", return_value=[]), P(system, "discover", return_value=t), P(routernet, "clean_input"), \
                    P(routernet, "drop_tunnels"), P(uninstall, "dropping", return_value=False), P(uninstall.signal, "signal"), \
                    P(uninstall, "rev_drop", side_effect=Done) as rd, contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(Done):
                    uninstall.main()
            rd.assert_called_once_with(eng)

    SH = r"""
set -u
iptables() { if [ "$1" = -S ]; then printf '%s\n' "-P INPUT ACCEPT" "-A INPUT -p udp -m udp --dport 51936:51937 -m comment --comment awgr-rexit-udp -j ACCEPT" \
  "-A INPUT -p udp -m udp --dport 52000 -m comment --comment awgr-rexit-udp -j ACCEPT" "-A INPUT -p tcp --dport 22 -j ACCEPT"; \
  elif [ "$1" = -D ]; then echo "iptables $*" >>"$LOG"; else return 1; fi; }
ip6tables() { return 1; }
awg() { printf 'awgr2\t51937\nawgr3\t60000\neth9\t52000\n'; }
wg() { printf 'awgr7\t52000\n'; }
ip() { if [ "$1" = link ]; then echo "ip $*" >>"$LOG"; elif [ "$1" = rule ]; then :; fi; return 0; }
export -f iptables ip6tables awg wg ip
"""

    def run_fn(self, fn, body):
        with open(os.path.join(ROOT, "install.sh")) as f:
            sh = f.read()
        part = sh[sh.index(f"{fn}() {{"):]
        part = part[:part.index("\n}\n") + 3]
        log = os.path.join(tempfile.mkdtemp(), "log")
        p = subprocess.run(["bash", "--norc", "-c", self.SH + part + body], capture_output=True, text=True, timeout=30,
                           env={"PATH": "/usr/bin:/bin", "LOG": log, "WG_BIN": "/nonexistent", "SHLVL": "2"}, stdin=subprocess.DEVNULL)
        if not os.path.exists(log):
            return p, ""
        with open(log) as f:
            return p, f.read()

    def test_exits_down(self):
        p, log = self.run_fn("exits_down", "exits_down\n")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("iptables -D INPUT -p udp -m udp --dport 51936:51937 -m comment --comment awgr-rexit-udp -j ACCEPT", log)
        self.assertIn("iptables -D INPUT -p udp -m udp --dport 52000 -m comment --comment awgr-rexit-udp -j ACCEPT", log)
        self.assertIn("ip link del awgr2", log)                       # слушает порт из диапазона
        self.assertIn("ip link del awgr7", log)                       # туннель WireGuard ядра — `wg`
        self.assertNotIn("awgr3", log)                                # чужой порт — не наш
        self.assertNotIn("eth9", log)

    def test_has_1270(self):
        p, _ = self.run_fn("has_1270", "docker() { return 1; }; link_mine() { return 1; }; has_1270 /nonexistent && echo HAS || echo NO\n")
        self.assertEqual(p.stdout.strip(), "HAS")
        p, _ = self.run_fn("has_1270", "docker() { return 1; }; link_mine() { return 1; }; has_1270 /nonexistent router && echo HAS || echo NO\n")
        self.assertEqual(p.stdout.strip(), "NO")


if __name__ == "__main__":
    unittest.main()

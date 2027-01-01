"""1.27.0, исправления по проверке Ц (этап 2.2): клиенты WireGuard в списке прохода — из файлов его сервера на диске при
любом состоянии контейнера или службы (Ц1-02, Ц2-01); сервер WireGuard не создаётся, пока подсеть AmneziaWG не
прочиталась, пересечение подсетей — сервер WireGuard остановлен, копия не кладёт AmneziaWG на подсеть WireGuard (Ц1-01).
Каждая защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне репозитория). Подделки умеют
«умереть» (урок «подделка, которая никогда не падает»)."""
import copy
import os
import shutil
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

from app import awgserver, config, system, users, wginput  # noqa: E402
from app import store as stmod  # noqa: E402
from app.engine import common as engine_common  # noqa: E402
from app.engine import server as eserver  # noqa: E402

import test_v127_router as tr  # noqa: E402
import test_v127_wg as tw  # noqa: E402

PK = "d2dwdWJsaWNrZXl3Z3B1YmxpY2tleXdncHVibGljazA="
WIP = "10.8.2.2"
CONF_WITH_CLIENT = tw.WG_CONF + f"\n[Peer]\nPublicKey = {PK}\nAllowedIPs = {WIP}/32\n"
TABLE = '[{"clientId": "%s", "userData": {"clientName": "router-at-home"}}]' % PK


class DyingWg(tw.FakeWgFiles):
    """Вход WireGuard: файлы — настоящие во временной папке (её же видит панель на диске хоста), пока процесс жив; restart —
    новый процесс, а этот объект (как у прохода) остаётся со старым pid: его файлы не читаются, nsenter в его сеть — ошибка
    (так system.run с мёртвым pid)."""

    def __init__(self, root, up=False):
        super().__init__(root)
        self.alive, self.up, self.restarts = True, up, 0
        self.write_file(self.conf_path, CONF_WITH_CLIENT)
        self.write_file(self.clients_table_path, TABLE)

    def read_file(self, p):
        return super().read_file(p) if self.alive else None

    def ns(self, cmd, **kw):
        if not self.alive:
            if kw.get("check", True):
                raise system.SysError(f"nsenter: can't open '/proc/{self.pid}/ns/net': No such file or directory")
            return tr.cp(rc=1)
        if cmd[:3] == ["ip", "link", "show"]:
            return tr.cp(rc=0 if self.up else 1)
        if cmd[:3] == ["ip", "-j", "-4"]:
            return tr.cp(tr.addr_json("eth2", tr.LAY["wg"]))
        return tr.cp()

    native = ns

    def gone(self):
        return not self.alive

    def dump(self):
        if not self.alive:
            raise system.SysError("awg show: no such process")
        return {PK: {"rx": 10, "tx": 20}}

    def restart(self):
        self.restarts += 1
        self.alive = False              # docker restart: прежнего процесса больше нет


def engine():
    e = tr.eng()
    e.srv = users.ServerManager(e)
    e.lock = threading.RLock()
    e.trigger = mock.Mock()
    e.wake = mock.Mock()
    e.store = mock.Mock()
    e.store.peek = lambda fn: fn({})
    return e


def state():
    """Клиент WireGuard с личным «Блокировать» при общем «Напрямую» — как на стенде проверки Ц (Ц1-02, S2)."""
    st = copy.deepcopy(stmod.DEFAULT_STATE)
    st["settings"]["panel_dns"] = False
    st["routing"].update({"rules": [], "default": "direct"})
    st["clients"] = {PK: {"outbound": "block"}}
    return st


class Base(unittest.TestCase):
    def setUp(self):
        for p in (mock.patch.object(config, "DRY_RUN", False), mock.patch.object(config, "HOST_ROOT", "")):
            p.start()
            self.addCleanup(p.stop)
        os.makedirs(engine_common.RUN_DIR, exist_ok=True)
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        self.hd = self.root + config.WG_DIR        # папка сервера WireGuard на «хосте» — та же, что у его контейнера
        p = mock.patch.object(wginput, "host_dir", return_value=self.hd)
        p.start()
        self.addCleanup(p.stop)
        self.e = engine()

    def in_rules(self, t, st):
        """Клиент WireGuard в списке прохода и его личная политика в правилах этого прохода."""
        self.e.clients = self.e.srv.list_clients(t)
        self.e._pol_memo = None
        _, cps = self.e._policies(st)
        listed = [c for c in self.e.clients if c["public_key"] == PK]
        return bool(listed) and all(c["proto"] == "wg" for c in listed), (cps.get(WIP) or {}).get("default")


# ------------------------------------------------------------------------------------- Ц1-02: режим контейнера
class ContainerRestartTest(Base):
    """Проход, в котором панель перезапускает вход WireGuard («интерфейс пропал»): клиенты WireGuard остаются в списке, их
    личные политики — в правилах; прежний процесс в этом проходе не трогается — ни ложного «VPN закрыт», ни «работает»."""

    def setUp(self):
        super().setUp()
        self.w = DyingWg(self.root)
        self.t = tr.FakeRouter(tr.FakeSrv(own=True))
        self.e.target = self.t
        self.st = state()

    def pass_with_restart(self):
        self.e._wg_down, self.e._wg_tries, self.e._wg_next = time.monotonic() - eserver.SERVER_GRACE - 1, 0, 0.0
        with mock.patch.object(wginput, "ensure", return_value=(self.w, tw.WG_NET, [])):
            self.e._sync_wg_input(self.t, self.st)

    def test_ordinary_pass(self):
        self.w.up = True
        with mock.patch.object(wginput, "ensure", return_value=(self.w, tw.WG_NET, [])):
            self.e._sync_wg_input(self.t, self.st)
        self.assertIs(self.t.wg, self.w)
        self.assertEqual(self.in_rules(self.t, self.st), (True, "block"))
        live = [c["live"] for c in self.e.clients if c["public_key"] == PK]
        self.assertEqual(live, [{"rx": 10, "tx": 20}])          # живые данные — у работающего

    def test_restart_keeps_clients_and_their_policies(self):
        self.pass_with_restart()
        self.assertEqual(self.w.restarts, 1)
        self.assertFalse(self.w.alive)
        self.assertEqual(self.t.wg_net, tw.WG_NET)
        self.assertIsNone(self.t.wg)                            # прежний процесс — уже не тот
        self.assertEqual(self.in_rules(self.t, self.st), (True, "block"))
        self.assertEqual([c["live"] for c in self.e.clients if c["public_key"] == PK], [None])

    def test_no_false_closed_guard(self):
        self.pass_with_restart()
        self.e.event.reset_mock()
        self.e._guard_key_wg = (self.w.key, "x", "eth2", 7)
        with mock.patch.object(self.e, "_guard_input", wraps=self.e._guard_input) as gi:
            self.e._sync_guard(self.t, self.st)
        self.assertNotIn("wg", [c.args[3] for c in gi.call_args_list])
        self.assertNotIn("ev.guard_closed_wg", [c.args[1].key for c in self.e.event.call_args_list])

    def test_docker_failed_while_it_runs(self):
        """Путь 2: wginput.ensure упал (Docker не ответил), а контейнер работает — клиенты всё равно в списке."""
        self.w.up = True
        with mock.patch.object(wginput, "ensure", side_effect=system.SysError("docker: timeout")):
            self.e._sync_wg_input(self.t, self.st)
        self.assertIsNone(self.t.wg)
        self.assertEqual(self.t.wg_net, tw.WG_NET)
        self.assertEqual(self.in_rules(self.t, self.st), (True, "block"))

    def test_off_lists_none(self):
        """Выключенный сервер: клиентов WireGuard правила не ведут (подсети в правилах тоже нет); с этапа 3.2, часть 4 они есть в списке."""
        with mock.patch.object(wginput, "stop", return_value=False):
            self.e._sync_wg_input(self.t, tw.st(wg={"on": False}))
        self.assertIsNone(self.t.wg_files)
        self.assertEqual(self.in_rules(self.t, self.st), (True, None))
        self.assertEqual([c["public_key"] for c in self.e.led if c["public_key"] == PK], [])


# ------------------------------------------------------------------------------------- Ц2-01: режим хоста
class HostSrv(tw.FakeWgFiles):
    """Служба WireGuard на хосте: файлы — в папке сервера; не запущена — dump не отвечает."""

    def __init__(self, root):
        super().__init__(root)
        self.write_file(self.conf_path, CONF_WITH_CLIENT)
        self.write_file(self.clients_table_path, TABLE)
        self.active = False

    def dump(self):
        if not self.active:
            raise system.SysError("wg show: Unable to access interface: No such device")
        return {PK: {"rx": 1, "tx": 2}}


class FakeHost(system.HostTarget):
    """Сервер AmneziaWG на хосте: конфиг — в память, команд нет."""

    def read_file(self, p):
        return tr.CONF if p == self.conf_path else None

    def dump(self):
        return {}


class HostStartTest(Base):
    """Проход, который запускает службу WireGuard (выключатель, падение, остановка руками): список и правила этого прохода —
    с личными политиками её клиентов, а не по общей политике."""

    def setUp(self):
        super().setUp()
        self.srv = HostSrv(self.root)
        self.t = FakeHost("awg0")
        self.e.target = self.t
        self.st = state()
        for p in (mock.patch.object(system, "_client_net", return_value="10.8.1.0/24"),
                  mock.patch.object(wginput, "ensure_host", return_value=(self.srv, tw.WG_NET, []))):
            p.start()
            self.addCleanup(p.stop)

    def test_start_pass(self):
        with mock.patch.object(wginput, "host_active", return_value=False), \
                mock.patch.object(wginput, "host_enabled", return_value=True):
            self.e._sync_wg_host(self.t, self.st)
        self.assertIsNone(self.t.wg)                             # запустит _wg_host_up — после правил
        self.assertIsNotNone(self.e._wg_pending)
        self.assertEqual(self.in_rules(self.t, self.st), (True, "block"))

    def test_systemd_hung(self):
        """host_active() бросил (systemctl завис дольше срока): проход идёт дальше — клиенты всё равно в списке."""
        with mock.patch.object(wginput, "host_active", side_effect=system.SysError("timeout")):
            with self.assertRaises(system.SysError):
                self.e._sync_wg_host(self.t, self.st)
        self.assertEqual(self.in_rules(self.t, self.st), (True, "block"))

    def test_running(self):
        self.srv.active = True
        with mock.patch.object(wginput, "host_active", return_value=True), \
                mock.patch.object(type(self.e), "_watch_wg", return_value=False):
            self.e._sync_wg_host(self.t, self.st)
        self.assertIs(self.t.wg, self.srv)
        self.assertEqual(self.in_rules(self.t, self.st), (True, "block"))
        self.assertEqual([c["live"] for c in self.e.clients if c["public_key"] == PK], [{"rx": 1, "tx": 2}])


# ------------------------------------------------------------------------------------- Ц1-01: подсети двух серверов
class CreateWaitsTest(Base):
    """Сервер WireGuard не создаётся, пока подсеть AmneziaWG этого прохода не прочиталась: выбор начал бы с её 10.8.1.0/24."""

    def test_ensure_waits_then_creates_next_to_it(self):
        lay = dict(tr.LAY, driver="macvlan")
        with mock.patch.object(system, "docker_get", return_value={}), \
                mock.patch.object(system, "docker_api") as api:
            got = wginput.ensure(lay, None, lambda n: "G")
            self.assertEqual(got, (None, None, ["waiting"]))
            api.assert_not_called()
            self.assertIsNone(wginput.read_conf(self.hd))       # ничего не записано
        with mock.patch.object(wginput, "pick_port", return_value=4242), \
                mock.patch.object(system, "genkey", return_value=("cHJpdmF0ZXByaXZhdGVwcml2YXRlcHJpdmF0ZXByaXY=", "x")):
            sc = wginput.new_server(self.hd, "10.8.1.0/24")
        self.assertEqual(str(sc.network.network), "10.8.2.0/24")

    def test_ensure_host_waits(self):
        got = wginput.ensure_host(system.HostTarget("awg0"), None)
        self.assertEqual(got, (None, None, ["waiting"]))
        self.assertIsNone(wginput.read_conf(self.hd))

    def test_pass_waits(self):
        t = tr.FakeRouter(tr.FakeSrv(own=True))
        t._server.files = {}                                     # конфиг AmneziaWG в этот проход не прочитался
        with mock.patch.object(system, "docker_get", return_value={}), mock.patch.object(system, "docker_api"):
            self.e._sync_wg_input(t, tr.st())
        self.assertEqual((t.wg, t.wg_net, t.wg_files), (None, None, None))
        self.assertNotIn("ev.wg_created", [c.args[1].key for c in self.e.event.call_args_list])
        self.assertIsNone(wginput.read_conf(self.hd))

    def test_existing_server_works_without_amneziawg_subnet(self):
        """Сервер уже есть — непрочитанная подсеть AmneziaWG ему не мешает: только создание ждёт."""
        os.makedirs(self.hd)
        with open(os.path.join(self.hd, "awgw0.conf"), "w") as f:
            f.write(tw.WG_CONF)
        w = tw.FakeWg()
        t = tr.FakeRouter(tr.FakeSrv(own=True))
        t._server.files = {}
        with mock.patch.object(wginput, "ensure", return_value=(w, tw.WG_NET, [])) as en, \
                mock.patch.object(type(self.e), "_watch_wg", return_value=False):
            self.e._sync_wg_input(t, tr.st())
        en.assert_called_once()
        self.assertEqual(t.wg_net, tw.WG_NET)


class ClashTest(Base):
    """Подсети двух серверов пересеклись (ручная правка, новая установка поверх ключей WireGuard): сервер WireGuard
    остановлен, его подсети нет в правилах и его клиентов — в списке; AmneziaWG работает; ошибка — один раз."""

    def write_wg(self, net="10.8.1.0/24"):
        os.makedirs(self.hd, exist_ok=True)
        with open(os.path.join(self.hd, "awgw0.conf"), "w") as f:
            f.write(tw.WG_CONF.replace("10.8.2.1/24", net.replace("0/24", "1/24")))

    def keys(self):
        return [(c.args[1].key, getattr(c.args[1].p.get("error"), "key", None)) for c in self.e.event.call_args_list]

    def test_container_mode(self):
        self.write_wg()
        t = tr.FakeRouter(tr.FakeSrv(own=True))
        with mock.patch.object(wginput, "stop", return_value=True) as stop, mock.patch.object(wginput, "ensure") as en:
            self.e._sync_wg_input(t, tr.st())
            self.e._sync_wg_input(t, tr.st())
        en.assert_not_called()
        self.assertEqual(stop.call_count, 2)
        self.assertEqual((t.wg, t.wg_net, t.wg_files), (None, None, None))
        self.assertNotIn("10.8.1.0/24", [n for n, _ in system.input_nets(t)][1:])
        self.assertEqual(self.keys(), [("ev.wg_input_failed", "sys.wg_subnet_clash")])
        # подсеть сменили — снова работает, без «включён» (его не выключали)
        self.write_wg("10.8.5.0/24")
        self.e.event.reset_mock()
        with mock.patch.object(wginput, "ensure", return_value=(tw.FakeWg(), "10.8.5.0/24", ["autostart"])) as en, \
                mock.patch.object(type(self.e), "_watch_wg", return_value=False):
            self.e._sync_wg_input(t, tr.st())
        en.assert_called_once()
        self.assertEqual(t.wg_net, "10.8.5.0/24")
        self.assertNotIn("ev.wg_on", [c.args[1].key for c in self.e.event.call_args_list])

    def test_host_mode(self):
        self.write_wg()
        t = system.HostTarget("awg0")
        with mock.patch.object(system, "_client_net", return_value="10.8.1.0/24"), \
                mock.patch.object(wginput, "stop_host", return_value=True) as stop, \
                mock.patch.object(wginput, "ensure_host") as en:
            self.e._sync_wg_host(t, tr.st())
        en.assert_not_called()
        stop.assert_called_once()
        self.assertIsNone(t.wg_net)
        self.assertNotIn("awgw0", system.client_ifaces(t))
        self.assertEqual(self.keys(), [("ev.wg_input_failed", "sys.wg_subnet_clash")])

    def test_unknown_amneziawg_subnet_is_not_a_clash(self):
        self.write_wg()
        t = tr.FakeRouter(tr.FakeSrv(own=True))
        t._server.files = {}
        with mock.patch.object(wginput, "stop") as stop, \
                mock.patch.object(wginput, "ensure", return_value=(None, "10.8.1.0/24", [])):
            self.e._sync_wg_input(t, tr.st())
        stop.assert_not_called()


# ------------------------------------------------------------------------------------- Ц1-05: страж по факту — каждая часть
class GuardByFactTest(unittest.TestCase):
    """Пропала одна часть стража у работающего входа — дорога таблицы 7000 (правило на месте) или правило «клиенты видят
    друг друга»: следующий проход ставит стража заново. Сетью (проверка Ц, S5): без этого клиенты входа были без VPN до его
    перезапуска, панель «зелёная»."""

    def setUp(self):
        os.makedirs(engine_common.RUN_DIR, exist_ok=True)
        for p in (mock.patch.object(config, "DRY_RUN", False), mock.patch.object(system, "gate_open")):
            p.start()
            self.addCleanup(p.stop)
        self.srv = tr.FakeSrv(own=True)
        self.t = tr.FakeRouter(self.srv)
        self.e = tr.eng()

    def batches(self, n=0):
        return [c for c in self.srv.calls[n:] if c[:3] == ["ip", "-force", "-batch"]]

    def test_route_gone_rule_left(self):
        self.e._sync_guard(self.t, tr.st())
        self.assertEqual(self.srv.routes, [f"default via {tr.LAY['ready']} dev eth1 onlink"])
        n = len(self.srv.calls)
        self.e._sync_guard(self.t, tr.st())
        self.assertEqual(self.batches(n), [])                    # всё на месте — заново не ставится
        self.srv.routes = []                                     # ip route flush table 7000 — правило 7000 осталось
        self.assertIn(7000, self.srv.rules)
        n = len(self.srv.calls)
        self.e._sync_guard(self.t, tr.st())
        self.assertTrue(self.batches(n))
        self.assertEqual(self.srv.routes, [f"default via {tr.LAY['ready']} dev eth1 onlink"])

    def test_clients_rule_gone(self):
        self.e._sync_guard(self.t, tr.st(client_to_client=True))
        self.assertIn(routernet_c2c(), self.srv.rules)
        del self.srv.rules[routernet_c2c()]
        n = len(self.srv.calls)
        self.e._sync_guard(self.t, tr.st(client_to_client=True))
        self.assertTrue(self.batches(n))
        self.assertIn(routernet_c2c(), self.srv.rules)

    def test_clients_rule_not_expected_when_off(self):
        self.e._sync_guard(self.t, tr.st(client_to_client=False))
        self.assertNotIn(routernet_c2c(), self.srv.rules)
        n = len(self.srv.calls)
        self.e._sync_guard(self.t, tr.st(client_to_client=False))
        self.assertEqual(self.batches(n), [])


def routernet_c2c():
    from app import routernet
    return routernet.GUARD_C2C


# ------------------------------------------------------------------------------------- Ц1-03: связь мимо подсети WireGuard
class LinkAvoidsWireGuardTest(unittest.TestCase):
    """Связь, созданная заново (сеть убрали, переход между видами связи, установщик), обходит подсети клиентов обоих входов:
    иначе на необычной подсети AmneziaWG (192.168.254.0/24 → WireGuard 192.168.255.0/24) и сетях Docker на первых местах
    связь ложилась на 192.168.255.240/28 — внутрь подсети клиентов WireGuard."""
    DOCKER = ["10.255.255.0/24", "10.255.254.0/24", "10.255.253.0/24", "172.31.0.0/16"]

    def setUp(self):
        from app import routernet
        self.rn = routernet
        keep = routernet.link_mark()

        def back():
            if keep:
                routernet._save_mark(keep["kind"], keep["subnet"])
            else:
                try:
                    os.unlink(routernet.LINK_MARK)
                except FileNotFoundError:
                    pass
        self.addCleanup(back)
        try:
            os.unlink(routernet.LINK_MARK)
        except FileNotFoundError:
            pass

    def test_new_link_not_on_wireguard(self):
        api = mock.Mock(return_value={})
        with mock.patch.object(self.rn, "macvlan_ok", return_value=True), \
                mock.patch.object(system, "docker_get", return_value=None), \
                mock.patch.object(system, "docker_api", api), \
                mock.patch.object(system, "docker_nets", return_value=(self.DOCKER, [])):
            lay = self.rn.ensure_link(busy=lambda: ["192.168.254.0/24", "192.168.255.0/24"])
        import ipaddress
        self.assertFalse(ipaddress.ip_network(lay["subnet"]).overlaps(ipaddress.ip_network("192.168.255.0/24")),
                         lay["subnet"])
        self.assertEqual(api.call_args.kwargs["body"]["IPAM"]["Config"][0]["Subnet"], lay["subnet"])

    def test_router_target_asks_for_wireguard(self):
        class Stop(Exception):
            pass
        got = {}

        def link(busy=()):
            got["busy"] = busy() if callable(busy) else busy
            raise Stop
        with mock.patch.object(wginput, "subnet", return_value="192.168.255.0/24"), \
                mock.patch.object(self.rn, "ensure_link", side_effect=link):
            with self.assertRaises(Stop):
                system.router_target(tr.FakeSrv())
            self.assertEqual(got["busy"], ["10.8.1.0/24", "192.168.255.0/24"])
            with self.assertRaises(Stop):
                system._router_up()
            self.assertEqual(got["busy"], ["192.168.255.0/24"])

    def test_installer_asks_for_wireguard(self):
        from app import linkup

        class Stop(Exception):
            pass
        got = {}

        def link(busy=()):
            got["busy"] = list(busy)
            raise Stop
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with open(os.path.join(d, "awg0.conf"), "w") as f:
            f.write(tr.CONF)
        with mock.patch.object(wginput, "subnet", return_value="192.168.255.0/24"), \
                mock.patch.object(self.rn, "ensure_link", side_effect=link):
            with self.assertRaises(Stop):
                linkup.main(["--guard-dir", d])
        self.assertEqual(got["busy"], ["10.8.1.0/24", "192.168.255.0/24"])


# ------------------------------------------------------------------------------------- Ц2-02: к адресам клиентов — не наружу
def gen(names, **kw):
    from app import nftgen
    return nftgen.generate(names, {}, [], {"rules": [], "default": "direct", "domain": []}, {}, kw.pop("sniff_port", None),
                           **kw)


def chain(text, name):
    a = text.index(f"\tchain {name} {{")
    return text[a:text.index("\n\t}", a)]


class ClientNetsNeverOutTest(unittest.TestCase):
    """Пакет клиента к адресам клиентов любого сервера уходит только в интерфейс клиентов: сервер AmneziaWG на хосте
    перезапускается (awg0 нет) — запросы DNS клиентов WireGuard к DNS на сервере и их соединения в посредника иначе шли по
    маршруту по умолчанию наружу, имена сайтов открытым текстом (сетью: журнал ядра IN=awgw0 OUT=eth0 DPT=53)."""
    TWO = ["awg0", config.WG_IFACE]
    SET = '{ "awg0", "awgw0" }'

    def test_line(self):
        t = gen(self.TWO, own_nets=["10.8.1.0/24", tw.WG_NET], dns_to="10.8.1.1", sniff_port=10443, c2c=False)
        want = (f"iifname {self.SET} ip daddr {{ 10.8.1.0/24, 10.8.2.0/24 }} oifname != {self.SET} "
                "reject with icmp type admin-prohibited")
        self.assertIn(want, chain(t, "c_forward"))
        # к своим и к клиентам другого сервера — строки c2c, не эта: она — только «не в интерфейс клиентов»
        self.assertIn('iifname "awgw0" oifname "awg0" reject', chain(t, "c_forward"))

    def test_container_mode_link(self):
        link = {"subnets": ["10.8.1.0/24", tw.WG_NET], "net": tr.LAY["subnet"]}
        t = gen("eth1", own_nets=link["subnets"], link=link)
        self.assertIn('iifname "eth1" ip daddr { 10.8.1.0/24, 10.8.2.0/24 } oifname != "eth1" reject',
                      chain(t, "c_forward"))

    def test_engine_passes_nets_from_disk(self):
        """Подсеть AmneziaWG — из её конфига (а не с живого awg0, которого как раз нет), подсеть WireGuard — из прохода."""
        from app import nftgen
        e = tr.eng()
        e._policies = mock.Mock(return_value=({"rules": [], "default": "direct", "domain": []}, {}))
        for n in ("_cidrs", "labels_on", "_up_list", "sticky_nums", "strict", "limit_rates", "dns_redirect",
                  "docker_block"):
            setattr(e, n, mock.Mock(return_value=None if n != "_up_list" else []))
        e.labels_on.return_value = False
        e._sniff_slots, e.sni_state = {}, None
        t = FakeHost("awg0")
        t.wg_net = tw.WG_NET
        with mock.patch.object(nftgen, "generate", return_value="x") as g:
            e.build_ruleset(t, tw.st())
        self.assertEqual(g.call_args.kwargs["own_nets"], ["10.8.1.0/24", tw.WG_NET])
        self.assertEqual(e.own_nets(tw.router()), ["10.8.1.0/24", tw.WG_NET])

    @unittest.skipUnless(os.geteuid() == 0 and shutil.which("nft") and shutil.which("unshare"), "nft -c as root")
    def test_kernel_accepts(self):
        import subprocess
        for text in (gen(self.TWO, own_nets=["10.8.1.0/24", tw.WG_NET], c2c=False),
                     gen("eth1", own_nets=["10.8.1.0/24"], link={"subnets": ["10.8.1.0/24"], "net": tr.LAY["subnet"]})):
            with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
                f.write(text)
            self.addCleanup(os.unlink, f.name)
            p = subprocess.run(["unshare", "-rn", "nft", "-c", "-f", f.name], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)


# ------------------------------------------------------------------------------------- тесты к защитам без теста
class WgStartWakesTest(unittest.TestCase):
    """Ц1-06: Docker сам поднял вход WireGuard (падение, перезапуск Docker) — проход сразу, а не через RECONCILE_INTERVAL:
    пара к мосту, страж и список клиентов — раньше (на мосту клиенты WireGuard иначе ждали бы до 10 с дольше)."""

    def run_events(self, name):
        e = tr.eng()
        e.target = tw.router()
        e.wake, e.stop_ev, e.docker_started = threading.Event(), threading.Event(), mock.Mock()

        def events(cb):
            cb(name)
            e.stop_ev.set()
        with mock.patch.object(system, "docker_events", side_effect=events):
            e._docker_events()
        return e.wake.is_set()

    def test_wg_input_wakes(self):
        self.assertTrue(self.run_events(config.WG_NAME))

    def test_other_container_does_not(self):
        self.assertFalse(self.run_events("some-app"))


class OutguardFollowsWgTest(unittest.TestCase):
    """Ц1-07: защита хоста «адрес клиента наружу — никогда» (inet awgr_out) переписывается, когда подсеть WireGuard
    появляется позже (включили, конфиг прочитался со второго прохода): таблица уже стоит — а в ней одна подсеть AmneziaWG,
    и в окно Ф1-02 пакеты клиентов WireGuard уходили бы со своим адресом."""

    def test_rewritten_with_wireguard(self):
        from app import routernet
        t = tw.router(wg=False)
        e = tr.eng()
        applied = []
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(system, "docker_get", return_value={}), \
                mock.patch.object(routernet, "bridges_of", return_value=["docker0"]), \
                mock.patch.object(routernet, "outguard_present", return_value=True), \
                mock.patch.object(routernet, "outguard_apply", side_effect=lambda n, b: applied.append(list(n))):
            e._sync_outguard(t)
            e._sync_outguard(t)                                  # то же — не переписывается
            t.wg_net = tw.WG_NET
            e._sync_outguard(t)
        self.assertEqual(applied, [["10.8.1.0/24"], ["10.8.1.0/24", tw.WG_NET]])


class RuleAccountingHostTest(unittest.TestCase):
    """Ц2-04: учёт трафика по правилам в режиме хоста видит и клиентов WireGuard (awgw0): без него месячный лимит правила
    («Блокировать», когда кончился) их трафик не видел бы."""

    def test_both_interfaces(self):
        os.makedirs(engine_common.RUN_DIR, exist_ok=True)
        e = tr.eng()
        e.labels_on = mock.Mock(return_value=True)
        e.rule_slots = mock.Mock(return_value=[1])
        e.rule_keys = mock.Mock(return_value={})
        e.racct_state, e.clients, e.traffic = None, [], mock.Mock()
        t = FakeHost("awg0")
        t.wg_net = tw.WG_NET
        written = []

        def ns(cmd, **kw):
            if cmd[:2] == ["nft", "-f"]:
                with open(cmd[2]) as f:
                    written.append(f.read())
            return tr.cp(rc=1 if cmd[:2] == ["nft", "-j"] else 0)
        t.ns = ns
        e._account_rules(t, tw.st())
        self.assertEqual(len(written), 1)
        self.assertIn('{ "awg0", "awgw0" }', written[0])


class RestoreClashTest(unittest.TestCase):
    """Копия с другого сервера: подсеть AmneziaWG из неё ложится на подсеть WireGuard этого — отказ до записи (как смена
    подсети на «Сервере»; одна проверка wginput.clash)."""

    def setUp(self):
        import json
        from app import lists, panel
        if panel.engine.target is None:
            with mock.patch.object(lists, "_fetch", side_effect=OSError("offline")):
                panel.engine.reconcile()
        self.panel, self.t = panel, panel.engine.target
        self.conf0 = self.t.read_file(self.t.conf_path)
        self.st0 = panel.store.snapshot()
        with open(os.path.join(ROOT, "tests", "fixtures", "old", "1.24.0", "backup.json"), encoding="utf-8") as f:
            self.b = copy.deepcopy(json.load(f))
        p = mock.patch.object(panel.engine, "refresh_lists")
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(lambda: setattr(self.t, "wg_net", None))

    def restore(self):
        from app.api import backup
        self.b["server"]["kind"] = self.t.kind
        body = {"backup": self.b, "server": True}
        return backup.restore_backup(type("R", (), {"json": lambda s, *a: body})())

    def test_refused(self):
        from app.web import HTTPError
        net = str(awgserver.parse(self.b["server"]["files"]["awg0.conf"]).network.network)
        self.t.wg_net = net
        with self.assertRaises(HTTPError) as cm:
            self.restore()
        self.assertEqual(cm.exception.detail.key, "err.backup_subnet_wg")
        self.assertEqual(cm.exception.detail.p, {"backup": net, "net": net})
        self.assertEqual(self.t.read_file(self.t.conf_path), self.conf0)        # ничего не записано
        self.assertEqual(self.panel.store.snapshot()["upstreams"], self.st0["upstreams"])


if __name__ == "__main__":
    unittest.main()

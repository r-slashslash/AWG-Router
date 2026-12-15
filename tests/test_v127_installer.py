"""1.27.0, этап 2.1 (часть 2а): установщик в устройстве с маршрутизатором — новая установка (свой вход к связи и со стражем
до первого запуска), обновление (маршрутизатор на новом образе, переезд — первым проходом панели), откат ниже 1.27.0 (всё
обратно в контейнер AmneziaWG, без пакетов мимо), удаление и переход в режим хоста. Каждая защита — тестом, который
краснеет при её поломке (проверено ломкой: скрипт поломок вне репозитория)."""
import contextlib
import io
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import config, routernet, system, wginput  # noqa: E402
from tests import test_v127_router as R  # noqa: E402

LAY = R.LAY


def read(*parts):
    with open(os.path.join(ROOT, *parts)) as f:
        return f.read()


def sh_fn(text, name):
    """Функция оболочки из install.sh целиком (от `name() {` до первой строки `}`)."""
    a = text.index(name + "() {")
    return text[a:text.index("\n}\n", a) + 3]


class Journal:
    """Общий порядок: команды во входе и запросы к Docker — одним списком (что раньше чего)."""

    def __init__(self, router=True, network=True, image="sha256:new", router_image="sha256:old"):
        self.log = []
        self.router = router
        self.network = network
        self.image = image
        self.router_image = router_image
        self.fail = {}

    def api(self, method, path, timeout=10, body=None):
        self.log.append(("docker", method, path.split("?")[0], path))
        for k, exc in self.fail.items():
            if k in path:
                raise exc
        if method == "DELETE" and path.startswith(f"/containers/{config.ROUTER_NAME}"):
            self.router = False
        if method == "DELETE" and path == f"/networks/{config.LINK_NAME}":
            self.network = False
        return {}

    def get(self, path):
        if path == f"/containers/{config.ROUTER_NAME}/json":
            return {"Image": self.router_image, "State": {"Running": True, "Pid": 21}} if self.router else None
        if path == f"/networks/{config.LINK_NAME}":
            return {"Containers": {"abc": {}}, "IPAM": {"Config": [{"Subnet": LAY["subnet"]}]}} if self.network else None
        if path.startswith("/images/"):
            return {"Id": self.image}
        return {}

    def patches(self):
        return [mock.patch.object(system, "docker_api", side_effect=self.api),
                mock.patch.object(system, "docker_get", side_effect=self.get),
                mock.patch.object(system, "gate_open", side_effect=lambda always=False: self.log.append(("gate",)))]


class Srv(R.FakeSrv):
    """Вход, чьи команды пишутся в общий журнал."""

    def __init__(self, journal, own=True, **kw):
        super().__init__(own=own, **kw)
        self.j = journal
        self.files["/opt/amnezia/start.sh"] = read("awg-server", "start.sh") if own else "#!/bin/bash\n# app\n"
        self._guard_cap = None

    def ns(self, cmd, **kw):
        self.j.log.append(("ns", " ".join(cmd)))
        return super().ns(cmd, **kw)

    native = ns


class DismantleTest(unittest.TestCase):
    """Снять устройство 1.27.0 (откат, удаление, режим хоста): правила во вход раньше, чем снят страж; маршрутизатор —
    последним; свой вход — перезапуск (со стражем он сам NAT не делает), чужой — нет."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        for n in ("awgr-guard-awg0.nft", "awgr-guard6-awg0.nft", "awgr-hold-awg0.nft", "awgr-hold6-awg0.nft"):
            with open(os.path.join(self.dir, n), "w") as f:
                f.write("old\n")
        self.mark = os.path.join(self.dir, "link.json")
        with open(self.mark, "w") as f:
            json.dump({"kind": "macvlan", "subnet": LAY["subnet"]}, f)

    def run_it(self, own=True, hold=("table ip awgr {}\n", "table ip6 awgr6 {}\n"), srv=True, restart=True):
        j = Journal()
        s = Srv(j, own=own) if srv else None
        with contextlib.ExitStack() as es:
            for p in j.patches():
                es.enter_context(p)
            es.enter_context(mock.patch.object(routernet, "input_dir", return_value=self.dir if own else None))
            es.enter_context(mock.patch.object(routernet, "LINK_MARK", self.mark))
            done = routernet.dismantle("amnezia-awg2", s, hold, restart=restart)
        return j, s, done

    @staticmethod
    def idx(log, pred):
        for i, x in enumerate(log):
            if pred(x):
                return i
        raise AssertionError(f"not in the journal: {log}")

    def test_rollback_order_without_a_way_past(self):
        j, s, done = self.run_it()
        log = j.log
        hold = self.idx(log, lambda x: x[0] == "ns" and x[1].startswith("nft -f") and "leave-hold.nft" in x[1])
        guard = self.idx(log, lambda x: x == ("ns", f"nft delete table ip {routernet.GUARD_TABLE}"))
        rule = self.idx(log, lambda x: x[0] == "ns" and x[1].startswith("ip rule del pref 7000"))
        router = self.idx(log, lambda x: x[:3] == ("docker", "DELETE", f"/containers/{config.ROUTER_NAME}"))
        net = self.idx(log, lambda x: x[:3] == ("docker", "DELETE", f"/networks/{config.LINK_NAME}"))
        restart = self.idx(log, lambda x: x[:3] == ("docker", "POST", "/containers/amnezia-awg2/restart"))
        # правила «до панели» — раньше, чем страж прочь: иначе клиенты на миг шли бы NAT входа мимо выходов
        self.assertLess(hold, guard)
        self.assertLess(hold, rule)
        self.assertLess(guard, router)
        self.assertLess(router, net)
        self.assertLess(net, restart)                     # свой вход поднимается уже без связи и маршрутизатора
        self.assertIn(("gate",), log)

    def test_rollback_own_input_gets_the_old_hold_file_and_loses_the_guard(self):
        j, s, done = self.run_it()
        self.assertFalse(os.path.exists(os.path.join(self.dir, "awgr-guard-awg0.nft")))
        self.assertFalse(os.path.exists(os.path.join(self.dir, "awgr-guard6-awg0.nft")))
        # файл правил «до панели» — новый (его поставит start.sh старой версии до сервера)
        self.assertEqual(s.files[os.path.join(s.dir, "awgr-hold-awg0.nft")], "table ip awgr {}\n")
        self.assertEqual(s.files[os.path.join(s.dir, "awgr-hold6-awg0.nft")], "table ip6 awgr6 {}\n")
        self.assertFalse(os.path.exists(self.mark))
        self.assertTrue(any(x[:3] == ("docker", "DELETE", f"/volumes/{routernet.ROUTER_VOLUME}") for x in j.log))
        self.assertTrue(any(x[:3] == ("docker", "POST", f"/networks/{config.LINK_NAME}/disconnect") for x in j.log))

    def test_the_rules_go_in_live(self):
        j, s, done = self.run_it()
        live = [c for c in s.calls if c[:2] == ["nft", "-f"]]
        self.assertEqual(live[0][-1], "table ip awgr {}\n")
        self.assertEqual(live[1][-1], "table ip6 awgr6 {}\n")

    def test_hold_before_the_old_tables_go(self):
        """Правила «до панели» — раньше уборки прежних таблиц, и таблицу панели уборка уже не трогает: правила заменяют её
        одной транзакцией. Уборка первой оставляла вход без всяких правил на миллисекунды — у входа без стража (новая
        панель не запустилась после обновления с 1.26.0) клиенты шли своим NAT мимо выходов (стенд исправлений Ф: 27
        пакетов к сайту за «Блокировать»)."""
        from app import nftgen
        j, s, done = self.run_it()
        hold = self.idx(j.log, lambda x: x[0] == "ns" and x[1].startswith("nft -f") and "leave-hold.nft" in x[1])
        hold6 = self.idx(j.log, lambda x: x[0] == "ns" and x[1].startswith("nft -f") and "leave-hold6.nft" in x[1])
        dom = self.idx(j.log, lambda x: x == ("ns", f"nft delete table ip {nftgen.OLD_DOM_TABLE}"))
        self.assertLess(hold, dom)
        self.assertLess(hold6, dom)
        self.assertNotIn(("ns", f"nft delete table ip {config.NFT_TABLE}"), j.log)
        self.assertNotIn(("ns", "nft delete table ip6 awgr6"), j.log)
        # и правда одной транзакцией: таблица панели в тексте правил сначала удаляется, потом ставится заново
        from app import nftgen as ng
        src = read("app", "nftgen.py")
        gen = src[src.index("def generate("):]
        self.assertIn('out = [f"table ip {T}", f"delete table ip {T}", f"table ip {T} {{"]', gen)
        self.assertTrue(callable(ng.generate))
        # удаление и режим хоста (без правил) — прежние таблицы прочь все
        j, s, done = self.run_it(hold=None)
        self.assertIn(("ns", f"nft delete table ip {config.NFT_TABLE}"), j.log)
        self.assertIn(("ns", "nft delete table ip6 awgr6"), j.log)

    def test_app_input_not_restarted(self):
        j, s, done = self.run_it(own=False)
        self.assertFalse(any("/restart" in x[2] for x in j.log if x[0] == "docker"))
        self.assertTrue(any(x == ("ns", f"nft delete table ip {routernet.GUARD_TABLE}") for x in j.log))

    def test_uninstall_leaves_no_rules_files(self):
        """Удаление: без панели вход ничего не блокирует — ни стража, ни правил «до панели»."""
        j, s, done = self.run_it(hold=None)
        for n in ("awgr-guard-awg0.nft", "awgr-guard6-awg0.nft", "awgr-hold-awg0.nft", "awgr-hold6-awg0.nft"):
            self.assertFalse(os.path.exists(os.path.join(self.dir, n)), n)
        self.assertFalse(any(c[:2] == ["nft", "-f"] for c in s.calls))
        self.assertTrue(any(x[:3] == ("docker", "POST", "/containers/amnezia-awg2/restart") for x in j.log))

    def test_stopped_own_input_loses_its_guard_file(self):
        """Вход не работает: его файл стража — прочь всё равно (запущенный потом, он поставил бы стража без маршрутизатора)."""
        j, s, done = self.run_it(srv=False)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "awgr-guard-awg0.nft")))
        self.assertFalse(any("/restart" in x[2] for x in j.log if x[0] == "docker"))
        self.assertTrue(any(x[:3] == ("docker", "DELETE", f"/containers/{config.ROUTER_NAME}") for x in j.log))

    def test_veth_end_removed(self):
        j, s, done = self.run_it()
        self.assertIn(["ip", "link", "del", routernet.VETH_NAME], s.calls)

    def test_input_dir_is_the_bind_mount(self):
        with mock.patch.object(system, "docker_get", return_value={"Mounts": [
                {"Type": "bind", "Source": "/opt/awg-router/awg-server/data", "Destination": config.AWG_DIR}]}):
            self.assertEqual(routernet.input_dir("x"), "/proc/1/root/opt/awg-router/awg-server/data")
        with mock.patch.object(system, "docker_get", return_value={"Mounts": [
                {"Type": "volume", "Source": "/var/lib/docker/v", "Destination": config.AWG_DIR}]}):
            self.assertIsNone(routernet.input_dir("x"))


class RouterRefreshTest(unittest.TestCase):
    """Обновление: маршрутизатор на прежнем образе пересоздаётся (router.sh нового образа), на том же — не трогается."""

    def run_it(self, **kw):
        j = Journal(**kw)
        with contextlib.ExitStack() as es:
            for p in j.patches():
                es.enter_context(p)
            got = routernet.router_refresh()
        return j, got

    def test_old_image_removed(self):
        j, got = self.run_it()
        self.assertTrue(got)
        self.assertIn(("docker", "DELETE", f"/containers/{config.ROUTER_NAME}"), [x[:3] for x in j.log])

    def test_same_image_left(self):
        j, got = self.run_it(router_image="sha256:new")
        self.assertFalse(got)
        self.assertEqual(j.log, [])

    def test_no_router_nothing(self):
        j, got = self.run_it(router=False)
        self.assertFalse(got)

    def test_volume_kept(self):
        j, got = self.run_it()
        self.assertFalse(any("/volumes/" in x[2] for x in j.log))       # правила «до панели» нового — сразу

    def test_create_race_is_the_same_router(self):
        """Установщик и проход прежней панели создают маршрутизатор в ту же секунду: «занято» — это он же."""
        j = Journal(router=False)
        j.fail = {"/containers/create": system.SysError("Docker API POST /containers/create: HTTP 409 Conflict")}
        with contextlib.ExitStack() as es:
            for p in j.patches():
                es.enter_context(p)
            routernet.ensure_router(dict(LAY, driver="macvlan"), image="awg-router-net")
        j.fail = {"/containers/create": system.SysError("Docker API POST /containers/create: HTTP 500 boom")}
        with contextlib.ExitStack() as es:
            for p in j.patches():
                es.enter_context(p)
            with self.assertRaises(system.SysError):
                routernet.ensure_router(dict(LAY, driver="macvlan"), image="awg-router-net")

    def test_image_name_is_not_the_apps(self):
        """Приложение AmneziaVPN называет свой образ amnezia-awg2 и пересоздаёт по нему свой контейнер."""
        self.assertEqual(config.ROUTER_IMAGE, "awg-router-net")
        sh = read("install.sh")
        self.assertIn("ROUTER=awg-router-net", sh)
        # один образ на всё (этап 2.5): образ панели — под именем маршрутизатора, не под именем своего контейнера
        self.assertIn('docker tag "$IMAGE" "$ROUTER"', sh_fn(sh, "server_image"))
        self.assertNotIn('"$SRV_NAME"', sh_fn(sh, "server_image"))


class LeaveTest(unittest.TestCase):
    """app.leave (откат ниже 1.27.0): правила «до панели» прежнего вида для входа строит та же панель (Engine.hold_ruleset
    для контейнера AmneziaWG, как файл «до панели» 1.26.0), без discover() — он создал бы маршрутизатор заново."""

    def setUp(self):
        h = signal.getsignal(signal.SIGHUP)                 # main() ставит SIGHUP в «пропускать» (Ф2-04)
        self.addCleanup(signal.signal, signal.SIGHUP, h)

    def run_main(self, argv=(), on_stop=None, present=True, srv_ok=True):
        from app import leave
        srv = mock.Mock(iface="awg0")
        store = mock.Mock()
        store.snapshot.return_value = {"settings": {"on_stop": on_stop} if on_stop else {}}
        eng = mock.Mock()
        eng.hold_ruleset.return_value = "HOLD"
        out = io.StringIO()
        with mock.patch.object(routernet, "present", return_value=present), \
                mock.patch.object(routernet, "dismantle", return_value=["done"]) as dis, \
                mock.patch.object(wginput, "remove", return_value=[]), \
                mock.patch("app.socksbox.remove", return_value=[]), \
                mock.patch.object(system, "find_amnezia_container", return_value="amnezia-awg2"), \
                mock.patch.object(routernet, "input_dir", return_value=None), \
                mock.patch.object(system, "_container_target",
                                  side_effect=(lambda n: srv) if srv_ok else system.SysError("stopped")), \
                mock.patch.object(system, "discover", side_effect=AssertionError("discover")), \
                mock.patch("app.store.Store", return_value=store), \
                mock.patch("app.engine.Engine", return_value=eng), \
                contextlib.redirect_stdout(out):
            rc = leave.main(list(argv))
        return rc, dis, eng, srv, out.getvalue()

    def test_hold_rules_of_the_input(self):
        rc, dis, eng, srv, out = self.run_main()
        self.assertEqual(rc, 0)
        eng.hold_ruleset.assert_called_once()
        self.assertIs(eng.hold_ruleset.call_args.args[0], srv)          # для контейнера AmneziaWG, не маршрутизатора
        name, s, hold = dis.call_args.args
        self.assertEqual((name, s), ("amnezia-awg2", srv))
        self.assertEqual(hold[0], "HOLD")
        self.assertIn("table ip6 awgr6", hold[1])

    def test_restore_mode_no_rules(self):
        rc, dis, eng, srv, out = self.run_main(on_stop="restore")
        self.assertIsNone(dis.call_args.args[2])

    def test_free_no_rules(self):
        rc, dis, eng, srv, out = self.run_main(["--free"])
        self.assertIsNone(dis.call_args.args[2])

    def test_nothing_there_nothing_done(self):
        rc, dis, eng, srv, out = self.run_main(present=False)
        self.assertEqual(rc, 0)
        dis.assert_not_called()

    def test_stopped_input(self):
        """Остановленный вход — с настоящим поиском (проверка Ф, Ф2-02: подделка находила его, настоящий поиск смотрел
        только работающие): режим хоста — найден и не запущен; откат — запущен под воротами, правила «до панели» — его."""
        from app import leave
        from test_v127_f2 import FakeDocker
        for free in (True, False):
            d = FakeDocker()
            d.add("amnezia-awg2", running=False)
            eng = mock.Mock()
            eng.hold_ruleset.return_value = "HOLD"
            store = mock.Mock()
            store.snapshot.return_value = {"settings": {}}
            with contextlib.ExitStack() as es:
                for p in d.patches():
                    es.enter_context(p)
                es.enter_context(mock.patch.object(routernet, "present", return_value=True))
                dis = es.enter_context(mock.patch.object(routernet, "dismantle", return_value=[]))
                es.enter_context(mock.patch("app.store.Store", return_value=store))
                es.enter_context(mock.patch("app.engine.Engine", return_value=eng))
                es.enter_context(contextlib.redirect_stdout(io.StringIO()))
                self.assertEqual(leave.main(["--free"] if free else []), 0)
            name, s, hold = dis.call_args.args
            self.assertEqual(name, "amnezia-awg2")
            if free:
                self.assertEqual((s, hold), (None, None))
                self.assertNotIn(("gate", [4711]), d.log)
            else:
                self.assertIsNotNone(s)
                self.assertEqual(hold[0], "HOLD")
                self.assertLess(d.log.index(("gate", [4711])),
                                [x[:2] for x in d.log].index(("POST", "/containers/amnezia-awg2/start")))

    def test_hold_ruleset_is_the_one_of_the_hold_file(self):
        """Тот же текст, что файл «до панели» (_save_hold) для своего контейнера: туннелей нет — выходы в блок."""
        from app.engine import server
        src = read("app", "engine", "server.py")
        save = src[src.index("    def _save_hold("):src.index("    def _app_autostart(")]
        self.assertIn("text = self.hold_ruleset(t, st)", save)
        hr = src[src.index("    def hold_ruleset("):src.index("    def _hold_path(")]
        self.assertIn("self._holding = threading.get_ident()", hr)
        self.assertIn("hold=True", hr)
        self.assertTrue(callable(server.v6_ruleset))


class LinkupTest(unittest.TestCase):
    """app.linkup (установщик): связь и маршрутизатор, свой новый вход — к связи до первого запуска, файл стража рядом с
    конфигом (без него до первого прохода панели контейнер шёл бы своим NAT мимо маршрутизатора)."""

    def setUp(self):
        h = signal.getsignal(signal.SIGHUP)
        self.addCleanup(signal.signal, signal.SIGHUP, h)
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        with open(os.path.join(self.dir, "awg0.conf"), "w") as f:
            f.write(R.CONF)
        self.data = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.data)

    def run_main(self, argv, driver="macvlan", refreshed=False, dns=False):
        from app import linkup
        if dns:
            with open(os.path.join(self.data, "state.json"), "w") as f:
                json.dump({"settings": {"panel_dns": True}}, f)
        lay = dict(LAY, driver=driver)
        out = io.StringIO()
        with mock.patch.object(routernet, "ensure_link", return_value=lay) as link, \
                mock.patch.object(routernet, "router_refresh", return_value=refreshed) as ref, \
                mock.patch.object(routernet, "ensure_router") as er, \
                mock.patch.object(routernet, "connect") as con, \
                mock.patch.object(config, "DATA_DIR", self.data), \
                contextlib.redirect_stdout(out):
            rc = linkup.main(argv)
        return rc, link, ref, er, con

    def test_new_own_input(self):
        rc, link, ref, er, con = self.run_main(["--input", "amnezia-awg2", "--guard-dir", self.dir])
        self.assertEqual(rc, 0)
        self.assertEqual(link.call_args.kwargs["busy"], ["10.8.1.0/24"])     # подсеть связи — не подсеть клиентов
        er.assert_called_once()
        con.assert_called_once_with("amnezia-awg2", LAY["awg"])
        with open(os.path.join(self.dir, "awgr-guard-awg0.nft")) as f:
            text = f.read()
        self.assertEqual(text, routernet.guard_ruleset("awg0", dict(LAY, driver="macvlan"), "10.8.1.0/24", None))
        self.assertEqual(oct(os.stat(os.path.join(self.dir, "awgr-guard-awg0.nft")).st_mode & 0o777), "0o600")
        with open(os.path.join(self.dir, "awgr-guard6-awg0.nft")) as f:
            self.assertEqual(f.read(), routernet.guard6_ruleset("awg0"))
        ref.assert_not_called()

    def test_dns_on_the_server_goes_into_the_guard(self):
        self.run_main(["--input", "amnezia-awg2", "--guard-dir", self.dir], dns=True)
        with open(os.path.join(self.dir, "awgr-guard-awg0.nft")) as f:
            self.assertIn(f"dnat to {LAY['router']}:53", f.read())

    def test_veth_no_connect_but_guard(self):
        rc, link, ref, er, con = self.run_main(["--input", "amnezia-awg2", "--guard-dir", self.dir], driver="veth")
        con.assert_not_called()
        self.assertTrue(os.path.exists(os.path.join(self.dir, "awgr-guard-awg0.nft")))

    def test_update_refreshes_the_router_and_writes_no_guard(self):
        with mock.patch.object(system, "_container_target", side_effect=system.SysError("stopped")):
            rc, link, ref, er, con = self.run_main(["--refresh", "--input", "amnezia-awg2"])
        ref.assert_called_once()
        er.assert_called_once()
        self.assertFalse(os.path.exists(os.path.join(self.dir, "awgr-guard-awg0.nft")))

    def test_refresh_before_ensure(self):
        calls = []
        from app import linkup
        with mock.patch.object(routernet, "ensure_link", return_value=dict(LAY, driver="macvlan")), \
                mock.patch.object(routernet, "router_refresh", side_effect=lambda: calls.append("refresh")), \
                mock.patch.object(routernet, "ensure_router", side_effect=lambda lay: calls.append("ensure")), \
                mock.patch.object(routernet, "connect"), \
                mock.patch.object(system, "_container_target", side_effect=system.SysError("x")), \
                contextlib.redirect_stdout(io.StringIO()):
            linkup.main(["--refresh", "--input", "x"])
        self.assertEqual(calls, ["refresh", "ensure"])


class UninstallRouterTest(unittest.TestCase):
    """Удаление в режиме контейнера 1.27.0: устройство снимается целиком, без discover() (он создал бы маршрутизатор и
    связь заново, если их уже нет), правил «до панели» не остаётся (hold=None)."""

    def test_dismantle_without_discover(self):
        from app import uninstall
        h = signal.getsignal(signal.SIGHUP)
        self.addCleanup(signal.signal, signal.SIGHUP, h)
        eng = mock.Mock()
        eng.remove_own_addrs.return_value = []
        srv = mock.Mock(conf_path="/opt/amnezia/awg/awg0.conf")
        srv.read_file.return_value = ""
        out = io.StringIO()
        with mock.patch.object(uninstall.webfront, "remove"), \
                mock.patch.object(uninstall, "Engine", return_value=eng), \
                mock.patch.object(uninstall, "Store"), \
                mock.patch.object(config, "AWG_MODE", "container"), \
                mock.patch.object(routernet, "present", return_value=True), \
                mock.patch.object(routernet, "dismantle", return_value=["the router container awg-router-net is removed"]) as dis, \
                mock.patch.object(system, "find_amnezia_any", return_value="amnezia-awg2"), \
                mock.patch.object(system, "_container_target", return_value=srv), \
                mock.patch.object(system, "discover", side_effect=AssertionError("discover")), \
                contextlib.redirect_stdout(out):
            self.assertEqual(uninstall.main(), 0)
        # away — DNS клиентов оставленного сервера (этап 2.4, часть 2д): чужой контейнер (нет папки на хосте) — без него
        dis.assert_called_once_with("amnezia-awg2", srv, away=None, restart=True, stop=False)
        eng.remove_own_addrs.assert_called_once_with()           # сети адресов — до того, как маршрутизатор уйдёт
        eng.teardown.assert_not_called()
        self.assertIn("The router container awg-router-net is removed", out.getvalue())

    def test_present_survives_no_docker(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with mock.patch.object(routernet, "LINK_MARK", os.path.join(d, "link.json")), \
                mock.patch.object(system, "docker_get", side_effect=OSError("no socket")):
            self.assertFalse(routernet.present())
        with open(os.path.join(d, "link.json"), "w") as f:
            f.write("{}")
        with mock.patch.object(routernet, "LINK_MARK", os.path.join(d, "link.json")), \
                mock.patch.object(system, "docker_get", side_effect=OSError("no socket")):
            self.assertTrue(routernet.present())


# --------------------------------------------------------------------------------------------- установщик (оболочка)
FAKE_DOCKER = r"""#!/usr/bin/env bash
echo "docker $*" >> "$DOCKER_LOG"
case "$1" in
  container) [ "$2" = inspect ] && [ "$3" = awg-router-net ] && { [ "${ROUTER_THERE:-1}" = 1 ]; exit $?; }
             [ "$2" = inspect ] && [ "$3" = awg-router-wg ] && { [ "${WG_THERE:-0}" = 1 ]; exit $?; }
             [ "$2" = inspect ] && [ "$3" = awg-router-socks ] && { [ "${SOCKS_THERE:-0}" = 1 ]; exit $?; }; exit 0 ;;
  inspect) [ "$2" = awg-router-net ] && exit 0      # образ с тем же именем есть всегда: «docker inspect» его найдёт
           case "$*" in *Mounts*) echo "${MOUNT:-}" ;; esac; exit 0 ;;
  network) [ "$2" = inspect ] && { [ "${NET_THERE:-0}" = 1 ] && exit 0; exit 1; }; exit 0 ;;
  compose) case "$*" in
             *app.leave*) if flock -n "$LOCK" true 2>/dev/null; then echo "leave: lock free" >> "$DOCKER_LOG";
                          else echo "leave: under the lock" >> "$DOCKER_LOG"; fi
                          echo "left the router"
                          exit "${LEAVE_RC:-0}" ;;
             *app.linkup*) exit "${LINKUP_RC:-0}" ;;
           esac; exit 0 ;;
  create) exit "${CREATE_RC:-0}" ;;
  stop) [ "${HUP_ON_STOP:-0}" = 1 ] && kill -HUP "$PPID"; exit 0 ;;       # «обрыв SSH» посреди снятия устройства
esac
exit 0
"""


@unittest.skipUnless(shutil.which("bash") and shutil.which("flock"), "needs bash and flock")
class InstallerShellTest(unittest.TestCase):
    """Функции install.sh вырезаны, docker поддельный: порядок шагов нового устройства."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        bindir = os.path.join(self.tmp, "bin")
        os.makedirs(bindir)
        with open(os.path.join(bindir, "docker"), "w") as f:
            f.write(FAKE_DOCKER)
        os.chmod(os.path.join(bindir, "docker"), 0o755)
        os.makedirs(os.path.join(self.tmp, "data"))
        os.makedirs(os.path.join(self.tmp, "awg-server", "data"))
        self.log = os.path.join(self.tmp, "docker.log")
        self.env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "DOCKER_LOG": self.log,
                    "LOCK": os.path.join(self.tmp, "data", "autostart.lock")}
        self.sh = read("install.sh")

    def run_sh(self, body, **env):
        open(self.log, "w").close()
        # модули панели установщик запускает в своей сессии (own_session, проверка Х, Х1-03) — в каждом теле
        r = subprocess.run(["bash", "-uo", "pipefail", "-c", sh_fn(self.sh, "own_session") + body], env={**self.env, **env},
                           capture_output=True, text=True, timeout=30)
        with open(self.log) as f:
            return r, f.read()

    # ---------------------------------------------------------------- откат ниже 1.27.0
    def leave(self, **env):
        fns = "".join(sh_fn(self.sh, n) for n in ("image_ref", "docker_arch", "pull_image", "old_images", "has_1270",
                                                  "leave_router"))
        return self.run_sh(fns + f'leave_router "{self.tmp}"\necho "rc=$?"\n', **env)

    def test_leave_stops_the_panel_first_under_the_lock(self):
        r, log = self.leave()
        self.assertIn("rc=0", r.stdout)
        self.assertLess(log.index("docker stop -t 20 awg-router"), log.index("python3 -m app.leave"))
        self.assertIn("leave: under the lock", log)                    # замок автозапуска (У1) — весь шаг
        self.assertNotIn("docker start awg-router", log)

    def test_leave_failure_starts_the_panel_again(self):
        r, log = self.leave(LEAVE_RC="1")
        self.assertIn("rc=1", r.stdout)
        self.assertIn("docker start awg-router", log)
        self.assertIn("nothing was rolled back", r.stderr)

    def test_leave_survives_a_dropped_ssh_session(self):
        """Обрыв SSH (SIGHUP) посреди снятия устройства: установщик не умирает — иначе панель остановлена, а устройство
        снято наполовину (стенд части 2б). Подделка docker шлёт SIGHUP оболочке установщика на остановке панели."""
        r, log = self.leave(HUP_ON_STOP="1")
        self.assertIn("rc=0", r.stdout)
        self.assertIn("python3 -m app.leave", log)

    def test_leave_output_is_not_a_pipe(self):
        """Вывод снятия — в файл, а не через «| sed»: конвейер в закрытый терминал оборвал бы само снятие."""
        fn = sh_fn(self.sh, "leave_router")
        line = next(ln for ln in fn.splitlines() if "python3 -m app.leave" in ln)
        self.assertNotIn("|", line)
        self.assertIn(">", line)
        r, log = self.leave()
        self.assertIn("left the router", r.stdout)                     # и всё же показан человеку
        with open(os.path.join(self.tmp, "data", "router.log")) as f:
            kept = f.read()
        self.assertIn("app.leave", kept)
        self.assertIn("left the router", kept)                         # и в журнале маршрутизатора — на потом
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "data", "leave.out")))

    def test_no_hangup_trap_when_there_is_nothing_to_leave(self):
        r, _ = self.run_sh(sh_fn(self.sh, "has_1270") + sh_fn(self.sh, "leave_router")
                           + f'leave_router "{self.tmp}"; trap -p HUP; echo end\n',
                           ROUTER_THERE="0")
        self.assertNotIn("HUP", r.stdout)

    def test_no_router_nothing_stopped(self):
        r, log = self.leave(ROUTER_THERE="0")
        self.assertIn("rc=0", r.stdout)
        self.assertNotIn("docker stop", log)
        self.assertNotIn("compose", log)

    def test_router_found_as_a_container_not_as_its_image(self):
        """Образ маршрутизатора называется так же, как контейнер: «docker inspect awg-router-net» находит образ и тогда,
        когда контейнера нет (стенд части 2а: «маршрутизатор остался» после удаления). Есть ли контейнер — только
        «docker container inspect»."""
        for x in ("docker inspect awg-router-net", 'docker inspect "$ROUTER"'):
            self.assertNotIn(x, self.sh)
        self.assertIn("docker container inspect awg-router-net", sh_fn(self.sh, "has_1270"))
        self.assertIn("has_1270", sh_fn(self.sh, "leave_router"))

    def test_link_network_alone_is_enough(self):
        r, log = self.leave(ROUTER_THERE="0", NET_THERE="1")
        self.assertIn("python3 -m app.leave", log)

    def test_rollback_block(self):
        """В блоке до exec: после скачивания, только ниже 1.27.0, и неудача возвращает этот установщик (повтор должен
        снова снять устройство, а не пустить старый установщик на маршрутизатор) и выходит."""
        a = self.sh.index("# Started from a pipe (curl | bash)")
        block = self.sh[a:self.sh.index('exec bash "$_target/install.sh"', a)]
        self.assertLess(block.index('fetch_code "$_target"'), block.index('leave_router "$_target"'))
        self.assertLess(block.index('cp -p "$_target/install.sh" "$_keep"'), block.index('fetch_code "$_target"'))
        cond = block[block.index("a release before 1.27.0 has no router"):block.index('leave_router "$_target"')]
        self.assertIn("1.27.0", cond)
        self.assertIn('[ "$_v" != 1.27.0 ]', cond)
        # этот установщик на месте раньше, чем начнётся снятие устройства; скачанный — только после удачи
        self.assertLess(block.index('cp -p "$_keep" "$_target/install.sh"'), block.index('leave_router "$_target"'))
        self.assertLess(block.index('leave_router "$_target"'), block.index('cp -p "$_old" "$_target/install.sh"'))
        fail = block[block.index('leave_router "$_target"'):]
        fail = fail[:fail.index("fi\n")]
        self.assertNotIn('"$_target/install.sh"', fail)
        self.assertIn("exit 1", fail)
        # раньше, чем «ниже 1.26.0» (возврат политики автозапуска): контейнер должен уже уйти из-под маршрутизатора
        self.assertLess(block.index('leave_router "$_target"'), block.index('app_autostart_back "$_target"'))

    def test_rollback_block_real(self):
        """Блок до exec целиком, с поддельными fetch_code и leave_router: версия 1.26.0 — снять устройство, 1.27.0 — нет;
        неудача — прежний install.sh на месте и выход 1."""
        a = self.sh.index("# Started from a pipe (curl | bash)")
        b = self.sh.index("\n}\n", a) + 3
        block = self.sh[a:b]
        target = os.path.join(self.tmp, "panel")
        os.makedirs(os.path.join(target, "app"))
        with open(os.path.join(target, "docker-compose.yml"), "w") as f:
            f.write("services: {}\n")

        def go(version, leave_rc, leave_cmd=""):
            with open(os.path.join(target, "install.sh"), "w") as f:
                f.write("# THIS INSTALLER\n")
            fakes = textwrap.dedent(f"""\
                install_lock() {{ :; }}; rollback_note() {{ :; }}; app_autostart_back() {{ echo AUTOSTART; }}
                fetch_code() {{ echo 'VERSION = "{version}"' > "$1/app/version.py"; echo "# OLD INSTALLER" > "$1/install.sh"; }}
                leave_router() {{ echo "LEAVE with $(cat "$1/install.sh")"; {leave_cmd} return {leave_rc}; }}
                id() {{ echo 0; }}
                exec() {{ echo "EXEC $*"; exit 0; }}
                """)
            run = os.path.join(target, "run.sh")                       # BASH_SOURCE — этот файл в папке панели
            with open(run, "w") as f:
                f.write("set -uo pipefail\n" + fakes + f'INSTALL_DIR="{target}"; REPO=r-slashslash/AWG-Router\n' + block)
            r = subprocess.run(["bash", run, "--update"], env=self.env, capture_output=True, text=True, timeout=30)
            with open(os.path.join(target, "install.sh")) as f:
                return r, f.read()

        r, inst = go("1.26.0", 0)
        self.assertIn("LEAVE with # THIS INSTALLER", r.stdout)         # пока устройство снимается — этот установщик
        self.assertIn("EXEC", r.stdout)
        self.assertEqual(inst, "# OLD INSTALLER\n")                    # снято — дальше скачанный
        # установщик убит посреди снятия (сервер выключился): повтор команды запустит этот установщик, а не старый,
        # который о маршрутизаторе не знает (стенд части 2б: старая панель и клиенты у маршрутизатора без выходов)
        r, inst = go("1.26.0", 0, "kill -9 $$;")
        self.assertNotIn("EXEC", r.stdout)
        self.assertEqual(inst, "# THIS INSTALLER\n")
        r, inst = go("1.26.0", 1)
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("EXEC", r.stdout)
        self.assertEqual(inst, "# THIS INSTALLER\n")                   # повтор снова запустит этот установщик
        r, inst = go("1.27.0", 1)
        self.assertNotIn("LEAVE", r.stdout)
        self.assertIn("EXEC", r.stdout)
        r, inst = go("1.25.0", 0)
        self.assertLess(r.stdout.index("LEAVE"), r.stdout.index("AUTOSTART"))

    # ---------------------------------------------------------------- свой новый вход
    def test_new_own_container_created_joined_then_started(self):
        """Связь, маршрутизатор и файл стража — до создания контейнера; к связи — одной командой Docker между созданием и
        запуском (проверка Ф, Ф2-09; подробно — test_v127_f2)."""
        body = ('SRV_NAME=amnezia-awg2 AWG_PORT=4782 SRV_DATA=/x DIR="' + self.tmp + '" LINK_NET=awgr-link\n'
                'router_up() { echo "docker ROUTER_UP $*" >> "$DOCKER_LOG"; }\n'
                'link_input_ip() { echo 10.255.255.243; }\n'
                + sh_fn(self.sh, "last_line") + sh_fn(self.sh, "run_server_container") + "run_server_container --guard\n")
        r, log = self.run_sh(body)
        lines = [ln for ln in log.splitlines() if ln.startswith("docker ")]
        self.assertEqual(lines[0], "docker ROUTER_UP --guard")
        self.assertTrue(lines[1].startswith("docker create --name amnezia-awg2"), lines)
        self.assertEqual(lines[2], "docker network connect --ip 10.255.255.243 awgr-link amnezia-awg2")
        self.assertEqual(lines[3], "docker start amnezia-awg2")

    def test_link_failure_still_starts(self):
        """Связь не встала — контейнер всё равно запускается: страж закрыт (заглушка установщика), клиенты ждут панель."""
        body = ('SRV_NAME=amnezia-awg2 AWG_PORT=4782 SRV_DATA=/x DIR="' + self.tmp + '"\n'
                'router_up() { return 1; }\n'
                + sh_fn(self.sh, "last_line") + sh_fn(self.sh, "run_server_container") + "run_server_container --guard\n")
        r, log = self.run_sh(body)
        self.assertIn("docker start amnezia-awg2", log)

    def test_closed_guard_before_the_first_start(self):
        a = self.sh.index('if [ "$INSTALL_AWG" = container ]; then')
        part = self.sh[a:self.sh.index("\nfi\n", a)]
        self.assertLess(part.index("printf '# awgr-guard iface=awg0\\n'"), part.index("run_server_container --guard"))

    def test_router_up_mounts_only_for_the_guard(self):
        body = (f'DIR="{self.tmp}" SRV_DATA="{self.tmp}/awg-server/data"\n' + sh_fn(self.sh, "router_up")
                + "router_up --refresh --input amnezia-awg2\nrouter_up --input amnezia-awg2 --guard\n")
        r, log = self.run_sh(body)
        first, second = [ln for ln in log.splitlines() if "compose" in ln]
        self.assertNotIn(" -v ", first)
        self.assertIn("python3 -m app.linkup --refresh --input amnezia-awg2", first)
        self.assertIn(f"-v {self.tmp}/awg-server/data:/awgsrv", second)
        self.assertIn("--guard-dir /awgsrv", second)

    def test_update_steps_in_order(self):
        """Обновление: образ → маршрутизатор на новом образе и вход к связи → замена своего контейнера → панель."""
        s = self.sh
        rt = '_in=(--input "$AMN")'          # этап 2.3, часть 5а: выключенный в панели — без --input
        self.assertLess(s.index("server_image; fi"), s.index(rt))
        self.assertLess(s.index(rt), s.index("\nrefresh_own_server\n"))
        self.assertLess(s.index("\nrefresh_own_server\n"), s.index('step "Starting"'))
        # переезд существующего входа — проходом панели (С20): без файла стража от установщика
        upd = s[s.index(rt) - 400:s.index(rt) + 200]
        self.assertNotIn("--guard", upd)
        refresh = sh_fn(s, "refresh_own_server")
        self.assertIn("run_server_container >", refresh)
        self.assertNotIn("--guard", refresh)

    # ---------------------------------------------------------------- удаление и режим хоста
    def test_router_down(self):
        body = f'DIR="{self.tmp}"\ntouch "$DIR/data/link.json"\n' + sh_fn(self.sh, "socks_down") + sh_fn(self.sh, "wg_host_down") + sh_fn(self.sh, "router_down") + "router_down\n"
        nft = 'nft() { echo "nft $*" >>"$DIR/nft.log"; }\n'
        r, log = self.run_sh(nft + body, NET_THERE="1")
        for x in ("docker rm -f awg-router-net", "docker volume rm awgr-router", "docker network rm awgr-link"):
            self.assertIn(x, log)
        with open(os.path.join(self.tmp, "nft.log")) as f:
            got = f.read()
        self.assertIn("nft delete table inet awgr_out", got)
        self.assertIn("nft delete table inet awgr_gate", got)      # ворота без срока (Ч2а3.03): закрытыми не остаются
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "data", "link.json")))

    def test_host_mode_takes_the_router_away(self):
        s = self.sh
        a = s.index("# Host mode (a move to the host, --reconfigure)")
        part = s[a:s.index("\nfi\n", a)]
        self.assertLess(part.index("docker compose stop awg-router"), part.index("python3 -m app.leave --free"))
        self.assertLess(part.index("python3 -m app.leave --free"), part.index("router_down"))
        self.assertLess(a, s.index('step "Starting"'))
        self.assertIn('rm -f "$SRV_DATA"/awgr-guard-*.nft', part)

    def test_uninstall_restarts_a_guarded_own_container_without_the_panel_image(self):
        from tests import test_movehost
        t = test_movehost.InstallerMoveTest("test_uninstall_without_the_panel_image_builds_nothing")
        t.setUp()
        self.addCleanup(t.doCleanups)
        t.container("amnezia-awg2", ours=True)
        guard = os.path.join(t.tmp, "awg-server", "data", "awgr-guard-awg0.nft")
        os.makedirs(os.path.dirname(guard), exist_ok=True)
        with open(guard, "w") as f:
            f.write("# awgr-guard\n")
        out, log = t.run_sh(t.uninstall_block(), answers="yes,1", NO_IMAGE="1")
        self.assertFalse(os.path.exists(guard))
        self.assertIn("docker restart -t 3 amnezia-awg2", log)
        # панель сама сняла стража (файла нет) — второго перезапуска нет
        out, log = t.run_sh(t.uninstall_block(), answers="yes,1", NO_IMAGE="1")
        self.assertNotIn("docker restart", log)


class PlaceholderGuardTest(R.ScriptsTest):
    """Заглушка стража от установщика (связь ещё не встала): start.sh ставит закрытого стража до сервера и без NAT —
    клиенты сохранённого конфига ждут маршрутизатор, а не идут своим путём."""

    def test_placeholder_closed(self):
        a = os.path.join(self.d, "awg")
        os.makedirs(a, exist_ok=True)
        with open(os.path.join(a, "awg0.conf"), "w") as f:
            f.write(R.CONF)
        sh = read("install.sh")
        m = re.search(r"printf '(# awgr-guard iface=awg0)\\n'", sh)
        with open(os.path.join(a, "awgr-guard-awg0.nft"), "w") as f:
            f.write(m.group(1) + "\n")
        log = self.run_sh("start.sh", AWGR_AWG_DIR=a,
                          FAKE_ADDRS="9: eth1    inet 10.255.255.243/28 brd 10.255.255.255 scope global eth1")
        self.assertIn('iifname "awg0" reject with icmp type admin-prohibited', log)
        self.assertLess(log.index("reject"), log.index("awg-quick up"))
        self.assertNotIn("iptables", log)
        self.assertNotIn("nexthop", log)


if __name__ == "__main__":
    unittest.main()

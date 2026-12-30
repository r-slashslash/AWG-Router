"""1.27.0, этап 2.2 (часть 2а): сервер WireGuard — выключатель (С7), смена порта (С9, Р6), «интерфейс пропал» и его уход
при откате ниже 1.27.0, удалении панели и переходе в режим хоста (С17, С21). Каждая защита — тестом, который краснеет при
её поломке (проверено ломкой: скрипт вне репозитория)."""
import contextlib
import io
import json
import os
import shutil
import signal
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

from app import awgserver, config, routernet, system, users, wginput  # noqa: E402
from app.engine import server as engine_server  # noqa: E402
from app.i18n import Msg  # noqa: E402
from app.web import HTTPError  # noqa: E402

import test_v127_router as tr  # noqa: E402
import test_v127_wg as tw  # noqa: E402

WG_GUARD = f"awgr-guard-{config.WG_IFACE}.nft"
WG_GUARD6 = f"awgr-guard6-{config.WG_IFACE}.nft"


class FakeDockerWg:
    """Docker с одним контейнером входа WireGuard (и, по желанию, без него): inspect по имени находит его и остановленным
    (как настоящий Docker), update, stop, start и DELETE меняют состояние. Журнал вызовов — по порядку."""

    def __init__(self, running=True, policy="always", mount=None, port=4242):
        self.c = {"running": running, "policy": policy, "mount": mount, "port": port, "pid": 77} \
            if running is not None else None
        self.log = []
        self.fail = None                 # (метод, конец пути) → SysError

    def get(self, path):
        if path.startswith("/images/"):
            return {"Id": "sha256:new"}
        if path.startswith(f"/containers/{config.WG_NAME}/json") and self.c:
            c = self.c
            return {"Id": "wg0" * 8, "Image": "sha256:new", "Name": "/" + config.WG_NAME,
                    "State": {"Running": c["running"], "Pid": c["pid"] if c["running"] else 0,
                              "Status": "running" if c["running"] else "exited", "StartedAt": f"t{c['pid']}"},
                    "HostConfig": {"RestartPolicy": {"Name": c["policy"]},
                                   "PortBindings": {f"{c['port']}/udp": [{"HostPort": str(c["port"])}]}},
                    "Mounts": [{"Type": "bind", "Source": c["mount"], "Destination": config.WG_DIR}] if c["mount"] else [],
                    "NetworkSettings": {"Networks": {config.LINK_NAME: {"IPAMConfig": {"IPv4Address": tr.LAY["wg"]}}}}}
        return None

    def api(self, method, path, timeout=10, body=None):
        base = path.split("?")[0]
        self.log.append((method, base, body))
        if self.fail and method == self.fail[0] and base.endswith(self.fail[1]):
            raise system.SysError("docker: boom")
        if base.startswith(f"/containers/{config.WG_NAME}") and self.c is not None:
            if method == "DELETE":
                self.c = None
            elif base.endswith("/update"):
                self.c["policy"] = body["RestartPolicy"]["Name"]
            elif base.endswith("/stop"):
                self.c["running"] = False
            elif base.endswith("/start"):
                self.c["running"] = True
                self.c["pid"] += 1
        return {}

    def patches(self):
        return [mock.patch.object(system, "docker_get", side_effect=self.get),
                mock.patch.object(system, "docker_api", side_effect=self.api)]

    def steps(self):
        return [(m, p.rsplit("/", 1)[-1]) for m, p, _ in self.log]


def patched(test, d, *extra):
    es = contextlib.ExitStack()
    for p in [*d.patches(), *extra]:
        es.enter_context(p)
    test.addCleanup(es.close)
    return es


def wg_folder(test):
    """Папка сервера WireGuard на «хосте»: конфиг, клиенты, файлы стража."""
    d = tempfile.mkdtemp()
    test.addCleanup(shutil.rmtree, d)
    for n, text in ((f"{config.WG_IFACE}.conf", tw.WG_CONF), ("clientsTable", "[]"), (WG_GUARD, "# awgr-guard\n"),
                    (WG_GUARD6, "# guard6\n")):
        with open(os.path.join(d, n), "w") as f:
            f.write(text)
    return d


# =============================================================================================== уход входа WireGuard
class RemoveTest(unittest.TestCase):
    """Откат, удаление и режим хоста убирают вход WireGuard целиком — и остановленный; ключ и клиенты остаются в папке
    (снова вперёд — тот же сервер), файлы стража — прочь."""

    def setUp(self):
        self.dir = wg_folder(self)
        p = mock.patch.object(config, "HOST_ROOT", "")
        p.start()
        self.addCleanup(p.stop)

    def remove(self, d):
        patched(self, d)
        return wginput.remove()

    def test_running_removed_keys_kept(self):
        d = FakeDockerWg(mount=self.dir)
        done = self.remove(d)
        self.assertEqual(d.steps(), [("DELETE", config.WG_NAME)])
        self.assertIsNone(d.c)
        self.assertIn(self.dir, done[0])
        self.assertEqual(sorted(os.listdir(self.dir)), [f"{config.WG_IFACE}.conf", "clientsTable"])

    def test_stopped_removed_too(self):
        d = FakeDockerWg(running=False, policy="no", mount=self.dir)
        self.remove(d)
        self.assertIsNone(d.c)
        self.assertFalse(os.path.exists(os.path.join(self.dir, WG_GUARD)))

    def test_nothing_there(self):
        d = FakeDockerWg(running=None)
        self.assertEqual(self.remove(d), [])
        self.assertEqual(d.log, [])

    def test_folder_without_a_mount(self):
        d = FakeDockerWg(mount=None)
        with mock.patch.object(config, "WG_HOST_DIR", self.dir):
            self.remove(d)
        self.assertFalse(os.path.exists(os.path.join(self.dir, WG_GUARD)))

    def test_docker_error_goes_up(self):
        d = FakeDockerWg(mount=self.dir)
        d.fail = ("DELETE", config.WG_NAME)
        with self.assertRaises(system.SysError):
            self.remove(d)
        self.assertTrue(os.path.exists(os.path.join(self.dir, WG_GUARD)))      # ничего не тронуто


class PresentTest(unittest.TestCase):
    def test_wg_input_alone_is_enough(self):
        d = FakeDockerWg(running=False)
        patched(self, d, mock.patch.object(routernet, "LINK_MARK", "/nonexistent/link.json"))
        self.assertTrue(routernet.present())
        d.c = None
        self.assertFalse(routernet.present())


class DismantleWgTest(unittest.TestCase):
    """dismantle: вход WireGuard — первым; не убрался — откат не идёт дальше (strict), удаление и режим хоста — идут."""

    def setUp(self):
        self.dir = wg_folder(self)
        self.d = FakeDockerWg(mount=self.dir)
        mark = os.path.join(self.dir, "link.json")
        patched(self, self.d, mock.patch.object(config, "HOST_ROOT", ""),
                mock.patch.object(routernet, "LINK_MARK", mark), mock.patch.object(routernet, "outguard_drop"),
                mock.patch.object(system, "gate_open"))

    def test_first(self):
        s = tr.FakeSrv(own=True)
        routernet.dismantle("amnezia-awg2", s, ("HOLD\n", "V6\n"), restart=False, strict=True)
        self.assertEqual(self.d.log[0][:2], ("DELETE", f"/containers/{config.WG_NAME}"))
        self.assertIsNone(self.d.c)

    def test_strict_stops_before_anything(self):
        self.d.fail = ("DELETE", config.WG_NAME)
        s = tr.FakeSrv(own=True)
        with self.assertRaises(system.SysError):
            routernet.dismantle("amnezia-awg2", s, ("HOLD\n", "V6\n"), strict=True)
        self.assertEqual(len(self.d.log), 1)
        self.assertEqual(s.calls, [])                       # вход AmneziaWG не тронут: откат не начинался

    def test_uninstall_goes_on(self):
        self.d.fail = ("DELETE", config.WG_NAME)
        s = tr.FakeSrv(own=True)
        done = routernet.dismantle("amnezia-awg2", s, None, restart=False)
        self.assertTrue(any("could not be removed" in x for x in done))
        self.assertTrue(any(c[:3] == ["nft", "delete", "table"] for c in s.calls))   # стража AmneziaWG всё равно сняли


class LeaveWgTest(unittest.TestCase):
    """app.leave: вход WireGuard уходит раньше всего (до запуска остановленного входа AmneziaWG и до правил); не убрался —
    отката нет (rc 1), режим хоста идёт дальше."""

    def setUp(self):
        h = signal.getsignal(signal.SIGHUP)
        self.addCleanup(signal.signal, signal.SIGHUP, h)

    def run_main(self, argv=(), fail=False):
        from app import leave
        order = []
        srv = mock.Mock(iface="awg0")
        eng = mock.Mock()
        eng.hold_ruleset.return_value = "HOLD"
        store = mock.Mock()
        store.snapshot.return_value = {"settings": {}}

        def rm():
            order.append("wg")
            if fail:
                raise system.SysError("boom")
            return ["the WireGuard input awg-router-wg is removed"]
        out = io.StringIO()
        with mock.patch.object(routernet, "present", return_value=True), \
                mock.patch("app.socksbox.remove", side_effect=lambda: order.append("socks") or []), \
                mock.patch.object(wginput, "remove", side_effect=rm), \
                mock.patch.object(routernet, "dismantle", side_effect=lambda *a, **k: order.append(("dis", k)) or []), \
                mock.patch.object(system, "find_amnezia_any", side_effect=lambda: order.append("find") or "amnezia-awg2"), \
                mock.patch.object(routernet, "input_dir", return_value=None), \
                mock.patch.object(system, "_container_target", return_value=srv), \
                mock.patch("app.store.Store", return_value=store), mock.patch("app.engine.Engine", return_value=eng), \
                contextlib.redirect_stdout(out):
            rc = leave.main(list(argv))
        return rc, order, out.getvalue()

    def test_first(self):
        rc, order, out = self.run_main()
        self.assertEqual(rc, 0)
        self.assertEqual(order[:3], ["socks", "wg", "find"])      # вход SOCKS5 — ещё раньше (этап 2.4, часть 3в)
        self.assertEqual(order[-1], ("dis", {"strict": True}))
        self.assertIn("awg-router-wg is removed", out)

    def test_failure_no_rollback(self):
        rc, order, out = self.run_main(fail=True)
        self.assertEqual(rc, 1)
        self.assertEqual(order, ["socks", "wg"])
        self.assertIn("Nothing was rolled back", out)

    def test_host_mode_goes_on(self):
        rc, order, out = self.run_main(["--free"], fail=True)
        self.assertEqual(rc, 0)
        self.assertEqual(order[-1], ("dis", {"strict": False}))


# ------------------------------------------------------------------------------------------------ установщик (оболочка)
@unittest.skipUnless(shutil.which("bash") and shutil.which("flock"), "needs bash and flock")
class ShellWgTest(unittest.TestCase):
    def setUp(self):
        import test_v127_installer as ti
        self.t = ti.InstallerShellTest("test_router_down")
        self.t.setUp()
        self.addCleanup(self.t.doCleanups)
        self.wgd = os.path.join(self.t.tmp, "awg-server", "wg")
        os.makedirs(self.wgd)
        for n in (f"{config.WG_IFACE}.conf", WG_GUARD, WG_GUARD6):
            open(os.path.join(self.wgd, n), "w").close()

    def test_router_down_removes_the_wg_input_first(self):
        import test_v127_installer as ti
        body = f'DIR="{self.t.tmp}"\n' + ti.sh_fn(self.t.sh, "socks_down") + ti.sh_fn(self.t.sh, "host_unit_off") + ti.sh_fn(self.t.sh, "wg_host_down") + ti.sh_fn(self.t.sh, "link_mine") + ti.sh_fn(self.t.sh, "router_down") + "router_down\n"
        r, log = self.t.run_sh(body)
        self.assertLess(log.index("docker rm -f awg-router-wg"), log.index("docker rm -f awg-router-net"))
        self.assertEqual(os.listdir(self.wgd), [f"{config.WG_IFACE}.conf"])     # ключ и клиенты — на месте

    def test_rollback_with_only_the_wg_input(self):
        import test_v127_installer as ti
        fns = "".join(ti.sh_fn(self.t.sh, n) for n in ("ver_ge", "image_ref", "docker_arch", "pull_image", "old_images", "docker_up", "start_daemon", "link_mine", "has_1270",
                                                         "leave_router"))
        r, log = self.t.run_sh(fns + f'leave_router "{self.t.tmp}"\necho "rc=$?"\n', ROUTER_THERE="0", WG_THERE="1")
        self.assertIn("python3 -m app.leave", log)
        r, log = self.t.run_sh(fns + f'leave_router "{self.t.tmp}"\necho "rc=$?"\n', ROUTER_THERE="0", WG_THERE="0")
        self.assertNotIn("python3 -m app.leave", log)


@unittest.skipUnless(shutil.which("bash"), "needs bash")
class UninstallWgTest(unittest.TestCase):
    """Удаление панели: контейнер WireGuard уходит всегда (без панели его клиентам некуда идти); его ключ и клиенты — вместе
    с сервером AmneziaWG, если его убирают, иначе — с папкой панели (вопрос «оставить сервер?» — и про WireGuard, С21)."""

    def setUp(self):
        import test_movehost as tm
        self.m = tm.InstallerMoveTest("test_uninstall_removes_own_server")
        self.m.setUp()
        self.addCleanup(self.m.doCleanups)
        self.wgd = os.path.join(self.m.tmp, "awg-server", "wg")
        os.makedirs(self.wgd)
        with open(os.path.join(self.wgd, f"{config.WG_IFACE}.conf"), "w") as f:
            f.write(tw.WG_CONF)
        open(os.path.join(self.m.tmp, "docker-compose.yml"), "w").close()

    def go(self, answers):
        return self.m.run_sh(self.m.uninstall_block(), answers=answers)

    def test_keep_keeps_keys(self):
        self.m.container("amnezia-awg2", ours=True)
        out, log = self.go("yes,1")
        self.assertIn("and the WireGuard server — what should happen to them?", out)
        self.assertIn("docker rm -f awg-router-wg", log)
        self.assertTrue(os.path.exists(os.path.join(self.wgd, f"{config.WG_IFACE}.conf")))
        self.assertIn("its keys and clients are kept in", out)

    def test_remove_removes_keys(self):
        self.m.container("amnezia-awg2", ours=True)
        out, log = self.go("yes,2,1")
        self.assertIn("docker rm -f awg-router-wg", log)
        self.assertFalse(os.path.exists(self.wgd))
        self.assertTrue(os.path.exists(os.path.join(self.m.tmp, "docker-compose.yml")))   # настройки панели оставлены

    def test_app_container_keys_follow_the_panel_folder(self):
        self.m.container("amnezia-awg2")                     # не панелью: вопроса о сервере нет
        out, log = self.go("yes,1")
        self.assertIn("the WireGuard server's keys and clients", out)
        self.assertTrue(os.path.exists(self.wgd))

    def test_without_wg_as_before(self):
        shutil.rmtree(self.wgd)
        self.m.container("amnezia-awg2", ours=True)
        out, log = self.go("yes,1")
        self.assertIn("The AmneziaWG server in container amnezia-awg2 — what should happen to it?", out)
        self.assertNotIn("WireGuard", out)


# =============================================================================================== выключатель (С7)
class StopTest(unittest.TestCase):
    """«Выключен» — контейнер входа остановлен и без автозапуска: сначала автозапуск «no», потом остановка (перезагрузка
    между ними не поднимет его снова); включили — автозапуск «always» до запуска."""

    def test_policy_then_stop(self):
        d = FakeDockerWg()
        patched(self, d)
        self.assertTrue(wginput.stop())
        self.assertEqual(d.steps(), [("POST", "update"), ("POST", "stop")])
        self.assertEqual(d.log[0][2], {"RestartPolicy": {"Name": "no"}})
        self.assertEqual((d.c["running"], d.c["policy"]), (False, "no"))
        d.log.clear()
        self.assertFalse(wginput.stop())                    # уже выключен — ничего
        self.assertEqual(d.log, [])

    def test_absent(self):
        d = FakeDockerWg(running=None)
        patched(self, d)
        self.assertFalse(wginput.stop())

    def test_started_by_hand_stopped_again(self):
        d = FakeDockerWg(policy="no")
        patched(self, d)
        self.assertTrue(wginput.stop())
        self.assertEqual(d.steps(), [("POST", "stop")])

    def test_on_again_autostart_before_start(self):
        d = FakeDockerWg(running=False, policy="no")
        dd = wg_folder(self)
        patched(self, d, mock.patch.object(config, "WG_HOST_DIR", dd), mock.patch.object(config, "HOST_ROOT", ""))
        srv, net, done = wginput.ensure(tr.LAY, "10.8.1.0/24", lambda n: "G")
        self.assertEqual(d.steps(), [("POST", "update"), ("POST", "start")])
        self.assertEqual(d.log[0][2], {"RestartPolicy": {"Name": "always"}})
        self.assertIn("autostart", done)
        self.assertIsNotNone(srv)


class SwitchPassTest(unittest.TestCase):
    """Проход: выключен — вход остановлен (и запущенный руками — снова), его подсети нет в правилах, присмотр
    «интерфейс пропал» его не трогает; включили — тот же вход и событие."""

    def setUp(self):
        p = mock.patch.object(config, "DRY_RUN", False)
        p.start()
        self.addCleanup(p.stop)
        self.t, self.e = tw.router(), tr.eng()

    def test_off(self):
        with mock.patch.object(wginput, "stop", return_value=True) as stop, \
                mock.patch.object(wginput, "ensure") as en, mock.patch.object(type(self.e), "_watch_wg") as watch:
            self.e._sync_wg_input(self.t, tw.st(wg={"on": False}))
            self.e._sync_wg_input(self.t, tw.st(wg={"on": False}))
        self.assertEqual(stop.call_count, 2)
        en.assert_not_called()
        watch.assert_not_called()
        self.assertEqual((self.t.wg, self.t.wg_net), (None, None))
        self.assertEqual([c.args[1].key for c in self.e.event.call_args_list], ["ev.wg_off", "ev.wg_off"])

    def test_off_said_only_on_change(self):
        with mock.patch.object(wginput, "stop", return_value=False):
            self.e._sync_wg_input(self.t, tw.st(wg={"on": False}))
        self.e.event.assert_not_called()

    def test_stop_failure_said_once(self):
        with mock.patch.object(wginput, "stop", side_effect=system.SysError("boom")):
            self.e._sync_wg_input(self.t, tw.st(wg={"on": False}))
            self.e._sync_wg_input(self.t, tw.st(wg={"on": False}))
        self.assertEqual([c.args[1].key for c in self.e.event.call_args_list], ["ev.wg_off_failed"])
        self.assertIsNone(self.t.wg_net)

    def test_on_again(self):
        w = tw.FakeWg()
        with mock.patch.object(wginput, "ensure", return_value=(w, tw.WG_NET, ["autostart", "started"])), \
                mock.patch.object(type(self.e), "_watch_wg", return_value=False) as watch:
            self.e._sync_wg_input(self.t, tw.st(wg={"on": True}))
        self.assertIs(self.t.wg, w)
        watch.assert_called_once_with(w)
        self.assertEqual([c.args[1].key for c in self.e.event.call_args_list], ["ev.wg_on"])

    def test_default_on(self):
        for v in (None, {}, {"on": "garbage"}):
            s = tw.st() if v is None else tw.st(wg=v)
            self.assertTrue(self.e.wg_on(s), v)
        self.assertFalse(self.e.wg_on(tw.st(wg={"on": False})))


# =============================================================================================== «интерфейс пропал»
class WatchWgTest(unittest.TestCase):
    """Вход WireGuard работает, а awgw0 нет: перезапуск после SERVER_GRACE, дальше — с паузами; отметки свои, не сервера
    AmneziaWG."""

    def setUp(self):
        self.e = tr.eng()
        self.e.wake = mock.Mock()
        self.w = tw.FakeWg()
        self.w.up = False
        self.w.is_up = lambda: self.w.up
        self.w.restart = mock.Mock()
        self.now = 1000.0
        p = mock.patch.object(engine_server, "clock", side_effect=lambda: self.now)
        p.start()
        self.addCleanup(p.stop)

    def test_restart_after_grace_then_pauses(self):
        self.e._watch_wg(self.w)
        self.now += engine_server.SERVER_GRACE - 1
        self.e._watch_wg(self.w)
        self.w.restart.assert_not_called()
        self.now += 2
        self.e._watch_wg(self.w)
        self.assertEqual(self.w.restart.call_count, 1)
        self.assertEqual(self.e.event.call_args.args[1].key, "ev.wg_iface_gone")
        self.e.wake.set.assert_called()
        self.now += engine_server.SERVER_PAUSES[0] - 1
        self.e._watch_wg(self.w)
        self.assertEqual(self.w.restart.call_count, 1)                  # пауза
        self.now += 2
        self.e._watch_wg(self.w)
        self.assertEqual(self.w.restart.call_count, 2)

    def test_up_resets(self):
        self.e._watch_wg(self.w)
        self.now += engine_server.SERVER_GRACE + 1
        self.w.up = True
        self.e._watch_wg(self.w)
        self.w.up = False
        self.now += 1
        self.e._watch_wg(self.w)
        self.w.restart.assert_not_called()

    def test_apart_from_amneziawg(self):
        self.e._srv_down, self.e._srv_tries, self.e._srv_next = None, 0, 0.0
        self.e._watch_wg(self.w)
        self.now += engine_server.SERVER_GRACE + 1
        self.e._watch_wg(self.w)
        self.assertIsNone(self.e._srv_down)

    def test_restart_failure_said(self):
        self.w.restart.side_effect = system.SysError("boom")
        self.e._watch_wg(self.w)
        self.now += engine_server.SERVER_GRACE + 1
        self.e._watch_wg(self.w)
        self.assertEqual([c.args[1].key for c in self.e.event.call_args_list], ["ev.wg_iface_gone", "ev.wg_input_failed"])

    def test_pass_watches_a_running_input(self):
        t = tw.router(wg=False)
        with mock.patch.object(config, "DRY_RUN", False), \
                mock.patch.object(wginput, "ensure", return_value=(self.w, tw.WG_NET, [])), \
                mock.patch.object(type(self.e), "_watch_wg") as watch:
            self.e._sync_wg_input(t, tw.st())
        watch.assert_called_once_with(self.w)


# =============================================================================================== порт (С9, Р6)
class PortProblemTest(unittest.TestCase):
    def test_cases(self):
        used = {5000, 6000}
        self.assertIsNone(wginput.port_problem(4242, 4242, used))
        self.assertIsNone(wginput.port_problem("7000", 4242, used))
        self.assertIsNone(wginput.port_problem(6000, 6000, used))          # свой нынешний — не «занят»
        for bad, key in ((0, "srv.bad_port"), (70000, "srv.bad_port"), ("1.5", "srv.bad_port"), (True, "srv.bad_port"),
                         ("²", "srv.bad_port"), (53, "srv.port_dns"), (5000, "srv.port_busy")):
            self.assertEqual(wginput.port_problem(bad, 4242, used).key, key, bad)
        self.assertEqual(wginput.port_problem(51820, 4242, set(), others=[51820]).key, "srv.port_busy")


class FakeWgFolderTarget(system.WgTarget):
    def __init__(self, up=True):
        super().__init__(config.WG_NAME, 90, config.WG_IFACE, wginput.CONF, "w")
        self._up = up

    def stays_up(self, secs=None, hold=None):
        return self._up


class PortChangeTest(unittest.TestCase):
    """Смена порта WireGuard через API: занят — ошибка у поля; пересоздаётся только вход WireGuard (вход AmneziaWG не
    трогается); не поднялся — прежний порт обратно; выключенному — только конфиг."""

    def setUp(self):
        self.dir = wg_folder(self)
        for p in (mock.patch.object(config, "WG_HOST_DIR", self.dir), mock.patch.object(config, "HOST_ROOT", ""),
                  mock.patch.object(wginput, "udp_ports_in_use", return_value={5000})):
            p.start()
            self.addCleanup(p.stop)
        self.t = tw.router()
        self.t.server.restart = mock.Mock(side_effect=AssertionError("AmneziaWG restarted"))
        self.t.server.change_port = mock.Mock(side_effect=AssertionError("AmneziaWG port"))
        self.e = mock.Mock()
        self.e.target = self.t
        self.e.lock = contextlib.nullcontext()
        self.e.wg_on = lambda st: (st.get("settings") or {}).get("wg", {}).get("on", True)
        self.state = {"settings": {}}
        self.e.store.snapshot.side_effect = lambda: json.loads(json.dumps(self.state))
        self.e.store.mutate.side_effect = lambda fn: fn(self.state)
        self.syncs = []
        self.up = [True]

        def sync(t, st):
            port = wginput.read_conf(self.dir).port
            self.syncs.append(port)
            t.wg = FakeWgFolderTarget(up=self.up.pop(0) if self.up else True)
        self.e._sync_wg_input.side_effect = sync
        self.sm = users.ServerManager(self.e)
        self.recreate = mock.patch.object(wginput, "recreate").start()
        self.addCleanup(mock.patch.stopall)

    def port(self):
        return wginput.read_conf(self.dir).port

    def test_busy(self):
        with self.assertRaises(users.UserError) as c:
            self.sm.update_wg({"port": 5000})
        self.assertEqual(c.exception.msg.key, "srv.port_busy")
        self.assertEqual(self.port(), 4242)
        self.recreate.assert_not_called()

    def test_amneziawg_port_is_busy_for_wireguard(self):
        with self.assertRaises(users.UserError) as c:
            self.sm.update_wg({"port": 51820})              # порт AmneziaWG из его конфига (tr.CONF)
        self.assertEqual(c.exception.msg.key, "srv.port_busy")

    def test_only_wireguard_made_again(self):
        res = self.sm.update_wg({"port": 7000})
        self.assertEqual(self.port(), 7000)
        self.recreate.assert_called_once_with()
        self.assertEqual(self.syncs, [7000])
        self.assertTrue(res["configs"])
        self.assertEqual(self.e.event.call_args.args[1].key, "ev.wg_port")

    def test_not_up_previous_back(self):
        self.up[:] = [False, True]
        with self.assertRaises(users.UserError) as c:
            self.sm.update_wg({"port": 7000})
        self.assertEqual(c.exception.msg.key, "srv.port_failed")
        self.assertEqual(self.port(), 4242)
        self.assertEqual(self.recreate.call_count, 2)
        self.assertEqual(self.syncs, [7000, 4242])

    def test_off_only_the_config(self):
        self.state["settings"]["wg"] = {"on": False}
        self.sm.update_wg({"port": 7000})
        self.assertEqual(self.port(), 7000)
        self.recreate.assert_not_called()
        self.assertEqual(self.syncs, [])

    def test_switch(self):
        res = self.sm.update_wg({"on": False})
        self.assertIs(self.state["settings"]["wg"]["on"], False)
        self.assertEqual(len(self.syncs), 1)                # сразу: выключили — вход остановлен до ответа
        self.assertFalse(res["wg"]["on"])
        with self.assertRaises(users.UserError):
            self.sm.update_wg({"on": "maybe"})

    def test_demo_has_no_wireguard(self):
        # режим хоста — с сервером WireGuard с этапа 2.2, части 3 (test_v127_wg3); демо его не показывает (этапы 3.2, 5.1):
        # порт — ошибка; поля протокола (этап 2.3) пишутся и в демо — вкладка «Сервер» в браузере
        self.e.target = mock.Mock(kind="demo", exists=True)
        with self.assertRaises(users.UserError) as c:
            self.sm.update_wg({"port": 7000})
        self.assertEqual(c.exception.msg.key, "srv.no_wg")
        self.assertEqual(self.syncs, [])


class AwgPortTest(unittest.TestCase):
    """Порт AmneziaWG не может стать портом WireGuard: одна проверка в обе стороны (Р6)."""

    def test_refused(self):
        d = wg_folder(self)
        t = tw.router()
        e = mock.Mock()
        e.target = t
        e.lock = contextlib.nullcontext()
        e.store.snapshot.return_value = {"settings": {}, "keys": {}}
        sm = users.ServerManager(e)
        with mock.patch.object(config, "WG_HOST_DIR", d), mock.patch.object(config, "HOST_ROOT", ""), \
                mock.patch.object(sm, "load", return_value=(awgserver.parse(tr.CONF), [])), \
                mock.patch.object(sm, "_write", side_effect=AssertionError("written")):
            with self.assertRaises(users.UserError) as c:
                sm.update_server({"port": 4242})
        self.assertEqual(c.exception.msg.key, "srv.port_busy")


class BackupSwitchTest(unittest.TestCase):
    """Копия переносит выключатель WireGuard: выключенный не включается восстановлением; нет поля — включён."""

    def test_carried(self):
        from app.api import backup
        self.assertEqual(backup.clean_backup_state({"settings": {"wg": {"on": False}}})["settings"]["wg"], {"on": False})
        self.assertNotIn("wg", backup.clean_backup_state({"settings": {}})["settings"])
        with self.assertRaises(HTTPError) as cm:                    # неверное — отказ, а не «включён» (Ч2а4.01)
            backup.clean_backup_state({"settings": {"wg": {"on": "garbage"}}})
        self.assertEqual(cm.exception.detail.p, {"field": "settings.wg.on"})
        self.assertNotIn("wg", backup.clean_backup_state({"settings": {"wg": "x"}})["settings"])


class ApiTest(unittest.TestCase):
    """PUT /api/server с одним `wg` — только WireGuard (настройки AmneziaWG не трогаются); ошибка — у поля wg.port."""

    def call(self, body, wg_res=None, wg_err=None):
        from app.api import server as api
        req = mock.Mock()
        req.json.return_value = body
        with mock.patch.object(api.engine.srv, "update_wg",
                               side_effect=wg_err or (lambda b: wg_res or {"wg": {"on": False}, "configs": False})) as uw, \
                mock.patch.object(api.engine.srv, "update_server", return_value={"restarted": False}) as us, \
                mock.patch.object(api.engine, "trigger"):
            try:
                return api.put_server(req), uw, us, None
            except Exception as e:  # noqa: BLE001
                return None, uw, us, e

    def test_only_wg(self):
        res, uw, us, err = self.call({"wg": {"on": False}, "confirm": True})
        self.assertIsNone(err)
        uw.assert_called_once_with({"on": False, "confirm": True})     # вопрос до сохранения — и о полях WireGuard
        us.assert_not_called()
        self.assertEqual(res["wg"], {"on": False})

    def test_field(self):
        res, uw, us, err = self.call({"wg": {"port": 5000}}, wg_err=users.UserError(Msg("srv.port_busy", port=5000)))
        self.assertEqual((err.code, err.field), (400, "wg.port"))
        us.assert_not_called()
        res, uw, us, err = self.call({"wg": {"on": "x"}}, wg_err=users.UserError(Msg("err.bad_value")))
        self.assertEqual(err.field, "wg")

    def test_both(self):
        res, uw, us, err = self.call({"wg": {"on": True}, "client_mtu": 1280})
        us.assert_called_once_with({"client_mtu": 1280})
        self.assertIn("wg", res)


if __name__ == "__main__":
    unittest.main()

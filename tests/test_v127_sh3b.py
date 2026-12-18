"""1.27.0, решения проверки Ш, часть 3 — контейнер AmneziaWG включён, но не запускается (Ш3.10: порт заняла другая программа, падает по
кругу), и вкладка «Сервер»: уйти, пока сохраняется (Ш3.06), сервер, который выключили с другого устройства (Ш3.07); ворота порта, когда
Docker не ответил на запуск (Ш3.11). Каждая защита — тестом, который краснеет при её поломке (проверено ломкой)."""
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from app import config, notify, protos, selfupdate, system, tgbot  # noqa: E402
<<<<<<< HEAD
from app.i18n import Msg  # noqa: E402
=======
from app.i18n import Msg, to_json  # noqa: E402
>>>>>>> v1.27.0
import test_v121f  # noqa: E402
import test_v127_awgoff as ta  # noqa: E402
import test_v127_awgoff2 as ta2  # noqa: E402
import test_v127_ch2 as ch2  # noqa: E402
import test_v127_ch7b as ch7b  # noqa: E402
import test_v127_p4 as p4  # noqa: E402
import test_v127_router as tr  # noqa: E402

NAME, patch = ta.NAME, ch2.patch
BUSY = "Docker API POST /containers/amnezia-awg2/start: HTTP 500 driver failed programming external connectivity on endpoint " \
       "amnezia-awg2 (…): failed to bind host port 0.0.0.0:37810/tcp: address already in use"


class Down(ch2.GateFixture):
    """Docker с контейнером AmneziaWG, который есть, включён и не работает; ворота порта — как в ядре; часы — свои."""

    def setUp(self):
        super().setUp()
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        ta.off_files(self.tmp)
        self.st = {"Running": False, "Status": "exited", "Pid": 0, "ExitCode": 128, "Error": "", "FinishedAt": "f1", "StartedAt": "s1"}
        self.policy, self.own, self.now, self.starts, self.error = "always", True, 100.0, [], system.SysError(BUSY)
        self.silent, self.order = False, []

        def get(path):
            if self.silent:
                raise TimeoutError("timed out")
            if path.startswith("/containers/json"):
                return [{"Names": ["/" + NAME], "State": self.st["Status"]}] if "all=1" in path or self.st["Running"] else []
            if path == f"/containers/{NAME}/json":
                return {"Id": "a" * 64, "State": dict(self.st), "Mounts": [{"Type": "bind", "Source": os.path.join(self.tmp, "srv"),
                                                                           "Destination": config.AWG_DIR}],
                        "HostConfig": {"RestartPolicy": {"Name": self.policy}, "PortBindings": {"37810/udp": [{"HostPort": "37810"}]}}}
            return None

        def api(method, path, timeout=10, body=None):
            self.order.append(path.rsplit("/", 1)[-1])
            if path.endswith("/start"):
                self.starts.append((self.now, self.kernel))
                if self.error:
                    raise self.error
                self.st.update(Running=True, Pid=77, Status="running", Error="")
            return {}
        patch(self, mock.patch.object(config, "AWG_MODE", "container"), mock.patch.object(config, "AWG_CONTAINER", ""),
              mock.patch.object(config, "HOST_ROOT", ""), mock.patch.object(system, "AWG_OFF", os.path.join(self.tmp, "awg-off.json")),
              mock.patch.object(selfupdate, "installer_running", side_effect=lambda: self.installing),
              mock.patch.object(system, "_mode_move_marked", return_value=False), mock.patch.object(system, "_app_saved", side_effect=lambda: self.app),
              mock.patch.object(system, "_port_mark_get", return_value={}), mock.patch.object(system, "_port_mark_done"),
              mock.patch.object(system, "recover_renamed", return_value=None), mock.patch.object(system, "awg_hand_stopped", side_effect=lambda: self.hand),
              mock.patch.object(system, "_own_mount", side_effect=lambda info: self.own), mock.patch.object(system, "_router_up", side_effect=self.router_up),
              mock.patch.object(system, "docker_get", side_effect=get), mock.patch.object(system, "docker_api", side_effect=api),
              mock.patch.object(system, "docker_containers", side_effect=lambda: [NAME] if self.st["Running"] else []),
              mock.patch.object(system, "start_app_container", return_value=None),
              mock.patch.object(system, "_container_target", side_effect=self.target),
              mock.patch.object(system, "router_target", side_effect=lambda s: tr.FakeRouter(s)),
              mock.patch.object(system.time, "monotonic", side_effect=lambda: self.now),
              mock.patch.dict(system._fallen, {"name": None, "since": 0.0, "tried": None, "error": ""}))
        self.installing, self.app, self.hand = False, {}, None

    def router_up(self):
        self.order.append("router")

    def target(self, name):
        if not self.st["Running"] or not self.st["Pid"]:
            raise system.SysError(Msg("sys.container_stopped", name=name))
        return tr.FakeSrv()

    def look(self, after=0.0, live=True):
        self.now += after
        return system.discover(awg_on=True, missing_ok=True, live=live).server

    def fall(self):
        """Первые секунды — ждать Docker."""
        with self.assertRaises(system.AwgFalling):
            self.look()
        with self.assertRaises(system.AwgFalling):
            self.look(14)
        self.assertEqual(self.starts, [])


class DiscoverTest(Down):
    def test_port_is_taken(self):
        self.fall()
        s = self.look(1)
        self.assertIsInstance(s, system.AwgOff)
        self.assertFalse(s.hand or s.missing)
        self.assertEqual((s.off_msg().key, s.off_msg().p["error"].key, s.off_msg().p["error"].p),
                         ("ev.awg_down", "srv.port_busy", {"port": 37810}))                         # не слова Docker, а «порт занят»
        self.assertEqual(s.read_file(s.conf_path), ta.CONF)                                        # клиенты и поля — из файлов
        self.assertEqual(self.order, ["router", "start"])                                           # маршрутизатор — раньше
        for _ in range(5):
            self.look(10)
        self.assertEqual(len(self.starts), 1)
        self.look(10)
        self.assertEqual([t for t, _ in self.starts], [115.0, 175.0])                               # раз в минуту
        self.assertIsNone(self.kernel)                                                              # своему ворота не нужны: страж — у него
        self.error = None                                                                           # порт освободился
        self.look(59)
        s = self.look(1)
        self.assertIsInstance(s, system.ContainerTarget)                                            # этим же проходом, а не следующим
        self.assertNotIsInstance(s, system.AwgOff)

    def test_falls_again_later(self):
        """Поднялся — и через день упал снова: отсчёт сначала, а не «лежит сутки»."""
        self.fall()
        self.error = None
        self.look(1)
        self.st.update(Running=False, Pid=0, Status="exited")
        self.now += 86400
        n = len(self.starts)
        with self.assertRaises(system.AwgFalling):
            self.look()
        self.assertEqual(len(self.starts), n)

    def test_nothing_to_keep(self):
        """Панель или Docker только что запустились, прежней цели нет: не ждать 15 с — выходы и так стоят. Docker успел раньше — вышло."""
        self.assertEqual(self.look(live=False).off_msg().key, "ev.awg_down")
        self.assertEqual(len(self.starts), 1)
        system._fallen.update(name=None)

        def started(*a, **kw):
            self.st.update(Running=True, Pid=77)
            raise system.SysError("Docker API POST /containers/amnezia-awg2/start: HTTP 304 ")
        with mock.patch.object(system, "docker_api", side_effect=started):
            self.assertNotIsInstance(self.look(live=False), system.AwgOff)

    def test_not_made_by_the_panel(self):
        self.own = False
        self.fall()
        self.look(1)
        self.assertEqual(self.starts, [(115.0, {37810})])           # запуск — при закрытых воротах
        self.assertIsNone(self.kernel)                              # Docker отказал: порт держит чужая программа — открыть
        self.error = TimeoutError("timed out")                      # не ответил: может запуститься и позже — закрыто
        self.look(60)
        self.assertEqual(self.kernel, {37810})

    def test_who_is_not_started(self):
        self.own = False
        for what in ({"policy": "no"}, {"app": {NAME: "always"}}):
            with self.subTest(what=what):
                self.policy, self.app = "always", {}
                self.__dict__.update(what)
                system._fallen.update(name=None)
                self.fall()
                s = self.look(1)                                    # автозапуск выключил человек; или его поднимает start_app_container
                self.assertEqual((s.off_msg().p["error"], self.starts), ("exit code 128", []))
        self.own, self.policy, self.app = True, "no", {}            # своему «no» ставит только панель
        system._fallen.update(name=None)
        self.fall()
        self.look(1)
        self.assertEqual(len(self.starts), 1)

    def test_docker_restarts_it_in_a_loop(self):
        self.st.update(Running=True, Status="restarting", Restarting=True, ExitCode=1)      # Docker так и пишет: Running, а процесса нет
        self.fall()
        s = self.look(1)
        self.assertEqual((s.off_msg().p["error"], self.starts), ("exit code 1", []))        # перезапускает он сам
        self.st["Error"] = "OCI runtime create failed"
        self.assertEqual(self.look(1).down, "OCI runtime create failed")

    def test_name_in_the_settings(self):
        with mock.patch.object(config, "AWG_CONTAINER", NAME):
            self.fall()
            self.assertEqual(self.look(1).off_msg().key, "ev.awg_down")

    def test_other_reasons_come_first(self):
        self.hand = NAME                                            # остановлен командой Docker — запускает человек
        self.assertTrue(self.look().hand)
        self.hand, self.installing = None, True                     # его сейчас меняет установщик
        with self.assertRaises(system.SysError) as cm:
            self.look(100)
        self.assertEqual(cm.exception.msg.key, "sys.no_container")
        self.assertEqual(self.starts, [])
        self.installing = False
        with self.assertRaises(system.SysError) as cm:              # удаление и перенос: ошибка, как раньше
            system.discover(awg_on=True)
        self.assertEqual((cm.exception.msg.key, self.starts), ("sys.no_container", []))

    def test_key_is_the_same_trouble(self):
        self.fall()
        a = self.look(1).key
        self.st["FinishedAt"] = "f2"
        self.assertEqual(self.look(60).key, a)


# ------------------------------------------------------------------------------------------------ проход движка
class PassTest(unittest.TestCase):
    def down(self, error=BUSY):
        return tr.FakeRouter(system.AwgOff(NAME, "awg0", "/opt/amnezia/awg/awg0.conf", "container", None,
                                           down=Msg("srv.port_busy", port=37810) if error is BUSY else error))

    def test_short_fall_touches_nothing(self):
        """Первые секунды падения: выходы клиентов WireGuard и SOCKS5 не останавливаются."""
        o = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
        o.setUp()
        self.addCleanup(o.doCleanups)
        e, t = o.e, tr.FakeRouter(tr.FakeSrv())
        e.event, e._helpers_back = mock.Mock(), mock.Mock()
        for gone, target, live in ((False, t, True), (True, t, False), (False, None, False), (False, o.t, False)):
            def discover(awg_on, missing_ok, live):
                seen.append(live)
                raise (system.AwgFalling if live else system.SysError)(Msg("sys.container_stopped", name=NAME))
            seen = []
            with self.subTest(gone=gone, target=target), mock.patch.object(config, "DRY_RUN", False), \
                    mock.patch.object(t, "gone", return_value=gone), mock.patch.object(system, "discover", side_effect=discover), \
                    mock.patch.object(e, "_stop_all") as stop:
                e.target, e.applied_hash = target, "h"
                e._helpers_back.reset_mock()
                e.reconcile()
                self.assertEqual((seen, stop.called, e.target is t, e._helpers_back.called), ([live], not live, live, live))

    def test_error_of_the_target(self):
        """gone-error: контейнера нет или он не запускается — шапка красная, хотя цель есть."""
        o = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
        o.setUp()
        self.addCleanup(o.doCleanups)
        e = o.e
        missing = tr.FakeRouter(system.AwgOff(NAME, "awg0", "/opt/amnezia/awg/awg0.conf", "container", None, hand=True, missing=True))
        hand = tr.FakeRouter(system.AwgOff(NAME, "awg0", "/opt/amnezia/awg/awg0.conf", "container", None, hand=True))
        hand.exists = True                                          # его файлы есть — в контейнере
        self.assertTrue(self.down().exists)                         # а у лежащего цель есть и тогда, когда их не прочитать
        for t, on, want in ((missing, True, "srv.awg_gone"), (self.down(), True, "ev.awg_down"), (missing, False, None), (hand, True, None)):
            e.store.mutate(lambda st, on=on: st["settings"].update(awg_on=on))
            seen = []
            with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(system, "discover", return_value=t), \
                    mock.patch.object(e, "_sync_awg_switch"), mock.patch.object(e, "_sync_wg_input"), mock.patch.object(e, "_sync_socks_input"), \
                    mock.patch.object(e, "_watch_server", return_value=False), mock.patch.object(e, "_watch_engine"), mock.patch.object(e, "_watch_module"), \
                    mock.patch.object(e, "_stop_all", side_effect=lambda e=e: seen.append(e.target_error) or (_ for _ in ()).throw(InterruptedError)):
                e.target, e.target_error = None, None
                with self.assertRaises(InterruptedError):           # дальше проход не нужен
                    e.reconcile()
            self.assertEqual(getattr(seen[0], "key", None), want)

    def test_said_once(self):
        e, now = tr.eng(), [100.0]
        e._gate_left = mock.Mock()
        with mock.patch.object(config, "DRY_RUN", False), mock.patch("app.engine.server.clock", side_effect=lambda: now[0]):
            for _ in range(3):
                e._sync_awg_switch(self.down(), tr.st())
            self.assertEqual([c.args[1].key for c in e.event.call_args_list], ["ev.awg_down"])
            for dt, n in ((300, 1), (300, 2)):                      # падает по кругу: поднялся и снова лёг — не поток сообщений
                e._sync_awg_switch(tr.FakeRouter(tr.FakeSrv()), tr.st())
                now[0] += dt
                e._sync_awg_switch(self.down(), tr.st())
                self.assertEqual(e.event.call_count, n)

    def test_says_the_port_is_taken_in_telegram(self):
        self.assertEqual(notify.ENGINE_EVENTS["ev.awg_down"], ("server", "server_start_failed"))
        self.assertIn("server_start_failed", tgbot.STATUS_KEYS)
        for lang, tx in notify.TEXTS.items():
            self.assertIn(tx["port_busy"], notify.render(lang, "server_start_failed", error=Msg("srv.port_busy", port=1)))
            self.assertIn(tx["port_busy"], notify.render(lang, "server_start_failed", error=BUSY))
            self.assertIn("exit code 1", notify.render(lang, "server_start_failed", error="exit code 1"))

    def test_the_server_is_down_not_off(self):
        self.assertEqual(tr.eng().servers_now(self.down(), tr.st(awg_on=True))["awg"], "down")


# ------------------------------------------------------------------------------------------------ «Сервер» и копии
class ApiTest(ta2.ApiBase):
    def setUp(self):
        super().setUp()
        self.off = ta.off_files(self.tmp)
        self.off.down = Msg("srv.port_busy", port=51820)
        self.e.target = tr.FakeRouter(self.off)
        self.e.public_v4 = None
        self.calls = []

        def switch_off(name):
            self.calls.append(name)
            system.awg_off_save({"mode": "container", "name": name, "policy": "always", "own": True})
        patch(self, mock.patch.object(system, "awg_switch_off_container", side_effect=switch_off),
              mock.patch("app.wginput.port_problem", return_value=None))

    def test_tab_says_why(self):
        v = self.m.server_view()
        self.assertEqual((v["running"], v["hand"], v["gone"], v["down"].key), (False, False, False, "ev.awg_down"))
        self.off.down = None
        self.assertIsNone(self.m.server_view()["down"])

    def test_new_port_is_the_cure(self):
        """Порт занят — его и меняют: как у выключенного, но применит следующий проход — включением с новым портом."""
        r = self.m.update_server({"port": 51999})
        self.assertEqual((r["restarted"], "pending" in r, r["awg_on"]), (True, False, True))
        self.assertEqual(self.calls, [NAME])
        rec = system.awg_off_load()
        self.assertEqual((rec["mode"], ta2.awgserver.parse(rec["last"]).port), ("container", 51820))       # не выйдет — вернётся прежний
        self.assertEqual(self.m.load(self.off)[0].port, 51999)
        self.e.trigger.assert_called()
        self.assertNotIn("ev.awg_off_saved", [c.args[1].key for c in self.e.event.call_args_list])

    def test_other_fields_do_not_restart(self):
        self.m.update_server({"client_mtu": 1300})
        ta.off_files(self.tmp, conf=ta.CONF.replace(" = ", "="))    # и когда текст файла другой без правок (пишет его приложение)
        self.assertNotEqual(self.m.load(self.off)[0].render(), self.off.read_file(self.off.conf_path))
        self.m.update_server({"client_mtu": 1310})
        self.assertEqual(self.calls, [])

    def test_switched_off(self):
        with mock.patch.object(config, "DRY_RUN", False):
            self.m.update_server({"awg_on": False})
        self.assertEqual(self.calls, [NAME])                        # запись и политика «no» — сразу: иначе поднял бы Docker
        self.assertFalse(protos.is_on(self.e.store.snapshot(), "awg"))

    def test_backup_keeps_its_port(self):
        from app.api import backup
        with mock.patch("app.routernet.input_dir", return_value="/x"):
            self.assertFalse(backup._port_moves(self.off))          # с портом из копии он, запустившись, был бы глух
            self.off.down = None
            self.assertTrue(backup._port_moves(self.off))


# ------------------------------------------------------------------------------------------------ Ш3.11: ворота
class GateSilentStartTest(ch2.GateFixture):
    """Docker не ответил на запуск контейнера, поставленного не панелью (а он может запуститься и позже): порт закрыт до правил панели.
    Отказал — открыть: контейнер не запустится, а порт — у чужой программы."""

    INFO = {"Id": "a" * 64, "State": {"Running": False, "Status": "exited"},
            "HostConfig": {"RestartPolicy": {"Name": "no"}, "PortBindings": {"37810/udp": [{"HostPort": "37810"}]}}}

    def setUp(self):
        super().setUp()
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

        def api(method, path, timeout=10, body=None):
            if path.endswith("/start"):
                self.assertEqual(self.kernel, {37810})              # раньше запуска — закрыто
                raise self.error
            return {}
        patch(self, mock.patch.object(system, "docker_get", return_value=self.INFO), mock.patch.object(system, "docker_api", side_effect=api),
              mock.patch.object(system, "AWG_OFF", os.path.join(self.tmp, "off.json")), mock.patch.object(system, "_stopped_by_hand", return_value=False),
              mock.patch.object(system, "_app_saved", return_value={NAME: "always"}), mock.patch.dict(system._app_kicked, clear=True))

    CASES = ((TimeoutError("timed out"), {37810}), (system.SysError("port is already allocated"), None))

    def test_started_by_the_panel_after_a_reboot(self):
        for error, left in self.CASES:
            self.error = error
            with self.subTest(error=error):
                system._app_kicked.clear()
                self.assertIsNone(system.start_app_container())
                self.assertEqual(self.kernel, left)
                self.kernel = None

    def test_switched_on(self):
        for error, left in self.CASES:
            self.error = error
            with self.subTest(error=error):
                system.awg_off_save({"mode": "container", "name": NAME, "policy": "no", "own": False})
                with mock.patch.object(system, "_off_confs", return_value=(None, None, None)), self.assertRaises(type(error)):
                    system.awg_switch_on_container()
                self.assertEqual(self.kernel, left)
                self.assertEqual(system.awg_off_load()["mode"], "container")        # следующий проход попробует снова
                self.kernel = None


# ------------------------------------------------------------------------------------------------ вкладка «Сервер»
class TabTest(unittest.TestCase):
    def saving(self, then, after=""):
        return ch7b.page(f"""Q.server = [{{ ...SRV }}]; DOM["#s-kv"] = el(); DOM["#s-form"] = el(); DOM["#s-bar"] = el();
            srvLock(true); const held = srvHold("clients"); {then}
            return [held, CALLS.filter((c) => c[0] === "goTab"), srvSaving, srvNext, gets()];""", ch7b.view())

    def test_leaves_when_it_is_saved(self):
        """Ш3.06: «Сохраните или отмените», а обе кнопки закрыты, — вместо этого переход, когда сохранится."""
        self.assertEqual(self.saving("const p = srvReload(); await pass(50); await p;"), [True, [["goTab", "clients"]], False, "", 0])
        # нажали уже после ответа, пока вкладка перечитывается
        got = self.saving('srvNext = ""; const p = srvReload(); srvHold("exits"); await pass(50); await p;')
        self.assertEqual((got[1], got[2]), ([["goTab", "exits"]], False))

    def test_not_saved_stays(self):
        self.assertEqual(self.saving("srvLock(false);")[1:4], [[], False, ""])
        self.assertEqual(self.saving('srvHold("server"); const p = srvReload(); await pass(50); await p;')[1], [])      # передумал

    def test_not_saving_asks_as_before(self):
        self.assertEqual(ch7b.page('return [srvHold("clients"), srvNext];', ch7b.view()), [False, ""])
        for f, name in (("clients.js", "name"), ("core.js", "b.dataset.tab")):
            js = p4.read(os.path.join(os.path.dirname(HERE), "app", "static", "js", f))
            self.assertEqual(js.count(f"if (srvHold({name}) || !leaveOk()) return;"), 1, f)
            self.assertEqual(len(re.findall(r"leaveOk\(\)\) return", js)), 1, f)        # другого пути с вкладки нет

    def typed(self, answer, proto="wg"):
        """Ш3.07: в поле набирают, а с другого устройства поменяли выключатель."""
        return ch7b.page(f"""Q.server = [{json.dumps(answer)}]; DOM["#s-kv"] = el(); DOM["#s-notes"] = el();
            DOM["#s-mtu"] = el({{ value: "1300", dataset: {{ orig: "1376" }} }});
            S.servers = {{ awg: "on", wg: "off" }}; srvFollow(); await flush();
            const one = gets(); clock += 20000; srvFollow(); await flush();
            return [srvState("awg"), srvState("wg"), srvOn("awg"), srvOn("wg"), LOG.render, one, gets(), srvForm(SRV) === srvForm({{ ...SRV }})];""",
                         ch7b.view(protos=["awg", "wg"]), proto=proto)

    def test_switched_off_elsewhere(self):
        v = ch7b.view(protos=["awg", "wg"], wg={"on": False, "running": False})
        self.assertEqual(self.typed(v), ["on", "off", True, True, 0, 1, 1, True])     # «выключен»; галочка — до «Отменить»; больше не спрашивает
        v = ch7b.view(protos=["awg", "wg"], awg_on=False, running=False, wg={"on": False, "running": False})
        self.assertEqual(self.typed(v, "awg")[:2], ["off", "off"])

    def test_live_switch_is_not_a_field(self):
        """Состояние выключателя на сервере — не поле: вкладка не считает, что настройки поменялись."""
        self.assertTrue(ch7b.page("const a = srvForm(SRV); SRV.live_on = false; SRV.down = {}; return a === srvForm(SRV);", ch7b.view()))

    def test_why_it_does_not_start(self):
<<<<<<< HEAD
        why = {"$t": "ev.awg_down", "error": "exit code 1"}
=======
        why = to_json(Msg("ev.awg_down", error="exit code 1"))
>>>>>>> v1.27.0
        html = ch7b.page("return srvNotes();", ch7b.view(running=False, down=why))
        self.assertIn('id="w-down"', html)
        self.assertNotIn("w-down", ch7b.page("return srvNotes();", ch7b.view(down=None)))
        self.assertNotIn("w-down", ch7b.page("return srvNotes();", ch7b.view(down=why), proto="wg"))

    def test_words(self):
        with open(os.path.join(os.path.dirname(HERE), "app", "static", "i18n.js"), encoding="utf-8") as f:
            self.assertEqual(len(re.findall(r'^    "ev\.awg_down": "[^"]*\{error\}",$', f.read(), re.M)), 4)


if __name__ == "__main__":
    unittest.main()

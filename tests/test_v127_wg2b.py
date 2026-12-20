"""1.27.0, этап 2.2, часть 2б — что нашли стенды установщика с входом WireGuard (уроки проверок Ф и Х).

Контейнер AmneziaWG, поставленный не панелью, после удаления панели и перехода в режим хоста: панель держит его политику
перезапуска выключенной и запускает его сама после своих правил (1.26.0, Л10.01). Если при последнем запуске Docker
(перезагрузка) панели не было — она остановлена, сломана, или удаление оборвалось отключением питания, — Docker его не
запустил. Удаление возвращало ему прежнюю политику со словами «starts on its own again», а он так и стоял: клиенты без
VPN до следующей перезагрузки (стенд части 2б: обрыв удаления, «перезагрузка», то же удаление снова — S2 не отвечал
120 с; панель остановлена и «перезагрузка» — так же). Теперь удаление и режим хоста (не откат) после снятия устройства
запускают его, если его не останавливали командой Docker, — по тому же правилу, по которому его запускает сама панель
(system.start_app_left, _stopped_by_hand)."""
import contextlib
import io
import os
import signal
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_v127_f2 import FakeDocker, keep_hup  # noqa: E402  (ставит окружение панели до её импорта)

from app import config, routernet, system  # noqa: E402

APP = "amnezia-awg2"


def started(d, name=APP):
    return [i for i, x in enumerate(d.log) if x[0] == "POST" and x[1] == f"/containers/{name}/start"]


class StartAppLeftTest(unittest.TestCase):
    """Сама проверка: кого запускать после снятия устройства."""

    def run_left(self, d, saved=(APP,), by_hand=False):
        with contextlib.ExitStack() as es:
            for p in d.patches():
                es.enter_context(p)
            es.enter_context(mock.patch.object(system, "_app_saved", return_value={n: "always" for n in saved}))
            hand = es.enter_context(mock.patch.object(system, "_stopped_by_hand", return_value=by_hand))
            return system.start_app_left(), hand

    def test_down_after_a_reboot_without_the_panel_is_started(self):
        d = FakeDocker()
        d.add(APP, running=False)
        out, hand = self.run_left(d)
        self.assertEqual(len(started(d)), 1)
        self.assertTrue(d.c[APP]["running"])
        hand.assert_called_once()                         # то же правило, что у панели: «руками» — не запускать
        self.assertIn("started", out[0])

    def test_stopped_by_hand_stays(self):
        d = FakeDocker()
        d.add(APP, running=False)
        out, _ = self.run_left(d, by_hand=True)
        self.assertEqual(started(d), [])
        self.assertEqual(out, [])

    def test_running_one_is_left(self):
        d = FakeDocker()
        d.add(APP, running=True)
        out, hand = self.run_left(d)
        self.assertEqual(started(d), [])
        hand.assert_not_called()

    def test_only_containers_the_panel_kept_down(self):
        """Свой контейнер (записи панели о нём нет) — не трогать: удаление и режим хоста остановленный не запускают (Ф2-02)."""
        d = FakeDocker()
        d.add(APP, running=False)
        out, _ = self.run_left(d, saved=())
        self.assertEqual(started(d), [])

    def test_docker_error_is_said_not_raised(self):
        d = FakeDocker()
        d.add(APP, running=False)
        with contextlib.ExitStack() as es:
            for p in d.patches():
                es.enter_context(p)
            es.enter_context(mock.patch.object(system, "_app_saved", return_value={APP: "always"}))
            es.enter_context(mock.patch.object(system, "_stopped_by_hand", return_value=False))
            es.enter_context(mock.patch.object(system, "docker_api", side_effect=system.SysError("no such container")))
            out = system.start_app_left()
        self.assertIn("could not be started", out[0])


class UninstallStartsAppTest(unittest.TestCase):
    """app.uninstall: после dismantle (контейнер уже без связи и файлов стража) — запуск, если Docker запустил бы его."""

    def test_after_dismantle(self):
        from app import uninstall
        keep_hup(self)
        signal.signal(signal.SIGHUP, signal.SIG_DFL)
        d = FakeDocker()
        d.add(APP, running=False)
        eng = mock.Mock()
        eng.remove_own_addrs.return_value = []
        out = io.StringIO()
        with contextlib.ExitStack() as es:
            for p in d.patches():
                es.enter_context(p)
            es.enter_context(mock.patch.object(uninstall.webfront, "remove"))
            es.enter_context(mock.patch.object(uninstall, "Engine", return_value=eng))
            es.enter_context(mock.patch.object(uninstall, "Store"))
            es.enter_context(mock.patch.object(config, "AWG_MODE", "container"))
            es.enter_context(mock.patch.object(routernet, "present", return_value=True))
            es.enter_context(mock.patch.object(routernet, "dismantle",
                                               side_effect=lambda *a, **k: d.log.append(("dismantle",)) or []))
            es.enter_context(mock.patch.object(system, "_app_saved", return_value={APP: "always"}))
            es.enter_context(mock.patch.object(system, "_stopped_by_hand", return_value=False))
            es.enter_context(contextlib.redirect_stdout(out))
            self.assertEqual(uninstall.main(), 0)
        dis = d.log.index(("dismantle",))
        self.assertEqual(len(started(d)), 1)
        self.assertLess(dis, started(d)[0])               # снятие — до запуска: связь и стража уже нет
        self.assertIn("started", out.getvalue())


class LeaveStartsAppTest(unittest.TestCase):
    """app.leave --free (режим хоста) — запускает; откат (без --free) — никогда: правила потом ставит прежняя панель."""

    def run_main(self, argv):
        from app import leave
        keep_hup(self)
        d = FakeDocker()
        d.add(APP, running=False)
        out = io.StringIO()
        with contextlib.ExitStack() as es:
            for p in d.patches():
                es.enter_context(p)
            es.enter_context(mock.patch.object(routernet, "present", return_value=True))
            es.enter_context(mock.patch.object(routernet, "dismantle",
                                               side_effect=lambda *a, **k: d.log.append(("dismantle",)) or []))
            es.enter_context(mock.patch("app.wginput.remove", return_value=[]))
            es.enter_context(mock.patch.object(leave, "start_input", return_value=None))
            es.enter_context(mock.patch.object(routernet, "input_dir", return_value="/srv/awg"))  # свой: откат идёт дальше
            es.enter_context(mock.patch("app.store.Store"))
            es.enter_context(mock.patch.object(system, "_app_saved", return_value={APP: "always"}))
            es.enter_context(mock.patch.object(system, "_stopped_by_hand", return_value=False))
            es.enter_context(contextlib.redirect_stdout(out))
            rc = leave.main(list(argv))
        return rc, d

    def test_host_mode_starts_it_after_dismantle(self):
        rc, d = self.run_main(["--free"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(started(d)), 1)
        self.assertLess(d.log.index(("dismantle",)), started(d)[0])

    def test_rollback_never_starts_it(self):
        rc, d = self.run_main([])
        self.assertEqual(started(d), [])


if __name__ == "__main__":
    unittest.main()

"""Этап 2.1, часть 2б (1.27.0): найденное стендами среды. Каждый тест красный на коде до исправления — проверено ломкой.

Свой контейнер AmneziaWG терял автозапуск Docker (так было с 1.26.0): контейнер падал, пока проход панели на него
смотрел, — start.sh не читался, панель принимала контейнер за поставленный не панелью и выключала ему автозапуск
(запускать таких должна она сама, после своих правил); следующим проходом она узнавала в нём свой и запись об этом
убирала — а политика «no» оставалась. После перезагрузки сервера или перезапуска Docker контейнер не запускал никто.
Стенд: быстрая череда падений входа, потом перезапуск Docker — клиент без связи больше 10 минут."""
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from app import config, selfupdate, system  # noqa: E402
from app.engine import Engine  # noqa: E402
from tests.test_v126_l import FakeDocker  # noqa: E402

NAME = "amnezia-awg2"
OUR_START = "#!/bin/bash\nHOLD=$D/awgr-hold-awg0.nft\nGUARD=$D/awgr-guard-awg0.nft\nawg-quick up\n"
APP_START = "#!/bin/bash\nawg-quick up /opt/amnezia/awg/awg0.conf\niptables -t nat -A POSTROUTING -j MASQUERADE\n"


class Box(system.ContainerTarget):
    """Контейнер сервера: файлы — в памяти; dead — процесса уже нет (ничего не читается, gone() — да)."""

    def __init__(self, pid=11, started="s1", files=None, dead=False):
        super().__init__(NAME, pid, "awg0", "/opt/amnezia/awg/awg0.conf", started)
        self.files, self.dead = dict(files or {}), dead

    def read_file(self, p):
        return None if self.dead else self.files.get(p)

    def gone(self):
        return self.dead


class Fixture(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        self.d = FakeDocker(**{NAME: {"policy": "always", "running": True, "status": "running"}})
        for p in (mock.patch.object(system, "APP_AUTOSTART", os.path.join(d, "app-autostart.json")),
                  mock.patch.object(system, "AUTOSTART_LOCK", os.path.join(d, "autostart.lock")),
                  mock.patch.object(system, "docker_get", self.d.get),
                  mock.patch.object(system, "docker_api", self.d.api),
                  mock.patch.object(selfupdate, "installer_running", return_value=False),
                  mock.patch.object(config, "DRY_RUN", False)):
            p.start()
            self.addCleanup(p.stop)
        self.e = Engine.__new__(Engine)
        self.e.event = mock.Mock()
        self.e._hold_ok = {}

    def look(self, t):
        self.e._app_autostart(t, {"settings": {"on_stop": "keep"}})

    def policy(self):
        return self.d.cs[NAME]["policy"]


class CrashedUnderThePassTest(Fixture):
    def test_own_container_that_died_under_the_pass_keeps_its_autostart(self):
        self.look(Box(dead=True))                                       # упал, пока проход на него смотрел
        self.assertEqual(self.policy(), "always")
        self.assertEqual(system._app_saved(), {})
        self.e.event.assert_not_called()
        self.look(Box(pid=12, started="s2", files={"/opt/amnezia/start.sh": OUR_START}))   # запустился снова — свой
        self.assertEqual(self.policy(), "always")
        self.assertEqual(system._app_saved(), {})

    def test_not_knowing_is_not_remembered(self):
        t = Box(dead=True)
        self.assertIsNone(self.e._hold_path(t))
        self.assertEqual(self.e._hold_ok, {})                           # «не узнать» — не «не наш»
        t.dead, t.files = False, {"/opt/amnezia/start.sh": OUR_START}   # тот же контейнер читается снова
        self.assertEqual(self.e._hold_path(t), "/opt/amnezia/awg/awgr-hold-awg0.nft")
        self.look(t)
        self.assertEqual(self.policy(), "always")

    def test_a_container_not_made_by_the_panel_still_loses_docker_autostart(self):
        """Живой контейнер без нашего start.sh — поставленный не панелью: автозапуск выключается, как и раньше (Л10.01)."""
        for files in ({"/opt/amnezia/start.sh": APP_START}, {}):         # и вовсе без start.sh
            self.d.cs[NAME]["policy"] = "always"
            system._app_save({})
            self.e._hold_ok = {}
            self.look(Box(files=files))
            self.assertEqual(self.policy(), "no", files)
            self.assertEqual(system._app_saved(), {NAME: "always"})

    def test_unknown_once_then_foreign(self):
        """Контейнер не панелью упал под проходом, запустился — тогда и решается: автозапуск выключен."""
        self.look(Box(dead=True))
        self.assertEqual(self.policy(), "always")
        self.look(Box(pid=12, started="s2", files={"/opt/amnezia/start.sh": APP_START}))
        self.assertEqual(self.policy(), "no")

    def test_through_the_router_target(self):
        """Режим контейнера 1.27.0: цель прохода — маршрутизатор, смотрят на его вход."""
        rt = system.RouterTarget("awg-router-net", 21, "eth1", "r1", Box(dead=True), {})
        self.look(rt)
        self.assertEqual(self.policy(), "always")
        self.assertEqual(system._app_saved(), {})

    def test_gone_is_about_the_process(self):
        import subprocess
        alive = system.ContainerTarget(NAME, os.getpid(), "awg0", "/opt/amnezia/awg/awg0.conf", "s")
        self.assertFalse(alive.gone())
        p = subprocess.Popen(["true"])
        p.wait()
        dead = system.ContainerTarget(NAME, p.pid, "awg0", "/opt/amnezia/awg/awg0.conf", "s")
        self.assertTrue(dead.gone())
        self.assertIsNone(dead.read_file("/opt/amnezia/start.sh"))

    def test_sets_own_rules_does_not_remember_a_dead_look(self):
        t = Box(dead=True)
        self.assertFalse(t.sets_own_rules())                            # не узнать — запуск панелью пойдёт через ворота
        self.assertIsNone(t._own)
        t.dead = False
        t.files = {"/opt/amnezia/start.sh": OUR_START, "/opt/amnezia/awg/awgr-guard-awg0.nft": "# awgr-guard iface=awg0\n"}
        self.assertTrue(t.sets_own_rules())


class ForgetPutsThePolicyBackTest(Fixture):
    """Запись «это контейнер не панелью» у своего контейнера: политику «no» ему ставила панель — вернуть прежнюю и
    только потом забыть. Так чинится и то, что уже сломано (политика «no» и запись — после прохода до исправления)."""

    def broken(self, saved="always"):
        self.d.cs[NAME]["policy"] = "no"
        system._app_save({NAME: saved})

    def test_policy_back_then_forgotten(self):
        self.broken()
        self.look(Box(files={"/opt/amnezia/start.sh": OUR_START}))
        self.assertEqual(self.policy(), "always")
        self.assertEqual(system._app_saved(), {})

    def test_retry_count_kept(self):
        self.broken("on-failure:3")
        system.app_autostart_forget(NAME)
        _, _, body = self.d.calls[-1]
        self.assertEqual(body, {"RestartPolicy": {"Name": "on-failure", "MaximumRetryCount": 3}})

    def test_a_policy_someone_set_is_left(self):
        """Т14: свой контейнер под именем бывшего контейнера не панелью — у него своя политика, её не трогать."""
        system._app_save({NAME: "unless-stopped"})
        system.app_autostart_forget(NAME)
        self.assertEqual(self.policy(), "always")
        self.assertFalse([c for c in self.d.calls if c[1].endswith("/update")])
        self.assertEqual(system._app_saved(), {})

    def test_docker_error_keeps_the_record(self):
        self.broken()
        with mock.patch.object(system, "docker_api", side_effect=system.SysError("docker is busy")):
            system.app_autostart_forget(NAME)
        self.assertEqual(system._app_saved(), {NAME: "always"})          # следующий проход вернёт
        system.app_autostart_forget(NAME)
        self.assertEqual(self.policy(), "always")
        self.assertEqual(system._app_saved(), {})

    def test_no_record_nothing_asked(self):
        system.app_autostart_forget(NAME)
        self.assertEqual(self.d.calls, [])


if __name__ == "__main__":
    unittest.main()

"""1.27.0, исправления проверки Я, чат 6г — переносы сервера между хостом и контейнером: Я8б.05, 06, 09, 11, 12, 21, Я13а.14, 15, 16, Я14.08, 24,
Я13б.01, 02, 17 (перенос и обратный выход), Я8а.20 и сторожа «ворота и страж» из Я13б.09.

Панель — на общей подделке Docker (fakecmd.Docker), установщик — его куски с поддельным Docker из fake_docker_p5: оба отказывают там же, где
настоящие. Каждая защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне репозитория)."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import test_client_host  # noqa: E402,F401  (ставит окружение панели до её импорта)
import test_v127_p5 as p5  # noqa: E402
import test_v127_p6 as p6  # noqa: E402
import test_v127_rm as rm  # noqa: E402
import test_v127_ya1 as ya1  # noqa: E402
import test_v127_ya6b as ya6b  # noqa: E402
from test_v127_ch4 import write  # noqa: E402
from test_v127_p5 import BACK, DNS, block, sh_fn  # noqa: E402

from app import config, hostnet, kernelmod, leave, movehost, selfupdate, system, updates  # noqa: E402
from app.engine import Engine, tunnels  # noqa: E402
from app.i18n import Msg  # noqa: E402

NAME, OLD, CONF = ya1.NAME, "amnezia-awg", ya1.CONF
APP, APP1 = f"{NAME}-app-20261209-023746", f"{OLD}-app-20261209-023746"


def patch(case, *ps):
    for p in ps:
        p.start()
        case.addCleanup(p.stop)


# ============================================================================ панель: что возвращать после обрыва (Я13а.14)
class RecoverTest(ya1.DockerFixture):
    """Оборван ли перенос или обновление, говорит отметка, а не имя отложенного контейнера."""

    def setUp(self):
        super().setUp()
        patch(self, mock.patch.object(selfupdate, "installer_running", return_value=False), mock.patch.object(selfupdate, "host_dir", lambda: "/opt/awg-router"),
              mock.patch.object(system, "AWG_OFF", os.path.join(self.data, "awg-off.json")))
        for d in (system.recovered, system.undone):
            d.clear()
            self.addCleanup(d.clear)

    def box(self, name, fresh=False, **kw):
        """Контейнер сервера; fresh — создан и ни разу не запущен."""
        kw = {"running": False, "policy": "no", "ports": [4242], "files": {CONF: "[Interface]\nListenPort = 4242\n"}, **kw}
        c = self.d.add(name, **kw)
        if not kw["running"] and not fresh:
            self.d.stop(c)
        return c

    def own(self, **kw):
        return self.box(NAME, mounts=[{"Destination": "/opt/amnezia/awg", "Source": "/opt/awg-router/awg-server/data"}], **kw)

    def mark(self, old, **kw):
        write(os.path.join(self.data, "port-change.json"), json.dumps({"old": old, **kw}))

    def marked(self):
        return os.path.exists(os.path.join(self.data, "port-change.json"))

    def posts(self):
        return [x[1].split("?")[0].split("/")[-1] for x in self.d.log if x[0] == "POST"]

    def test_the_one_of_a_move_long_done_stays(self):
        """Перенос давно удался, копия осталась. Свой контейнер упал, остановлен, удалён — прежний, со списком клиентов того дня, не поднимается."""
        for left in (APP, APP1):
            for own in ("stopped", "gone"):
                with self.subTest(left=left, own=own):
                    self.d.cs.clear()
                    self.d.log.clear()
                    c = self.box(left)
                    if own == "stopped":
                        self.own(policy="always")
                    self.assertIsNone(system.recover_renamed())
                    self.assertEqual((c["name"], c["pid"], self.posts()), (left, 0, []))
        self.assertIsNotNone(system.awg_gone())                              # своего нет: WireGuard и SOCKS5 работают без него, а не «контейнера нет»

    def test_a_cut_move_comes_back(self):
        """Оборван между переименованием и своим контейнером: назад — и всегда за закрытым портом, хотя записи об автозапуске у него нет."""
        for left, name in ((APP, NAME), (APP1, OLD)):
            with self.subTest(left):
                self.d.cs.clear()
                self.d.log.clear()
                self.gate.update(on=False, ports=set())
                self.d.machine.nets[1].tables.clear()
                c = self.box(left)
                self.mark(left)
                self.assertIsNone(system.awg_gone())
                self.assertEqual(system.recover_renamed(), name)
                self.assertEqual((c["name"], bool(c["pid"]), c["policy"], self.closed(), self.marked()), (name, True, "always", {4242}, False))
                self.assertEqual(self.posts(), ["rename", "start", "update"])

    def test_cut_before_the_rename(self):
        c = self.box(NAME)
        self.mark(APP)
        self.assertEqual(system.recover_renamed(), NAME)
        self.assertEqual((bool(c["pid"]), c["policy"], self.closed(), self.marked()), (True, "always", {4242}, False))

    def test_ours_made_already(self):
        """Оборван после создания своего: работать — ему, а не прежнему, как бы тот ни назывался."""
        for left in (APP, APP1):
            with self.subTest(left):
                self.d.cs.clear()
                old, c = self.box(left), self.own(fresh=True, policy="always")
                self.mark(left)
                with mock.patch.object(system, "_just", return_value=False):
                    self.assertEqual(system.recover_renamed(), NAME)
                self.assertEqual((bool(c["pid"]), old["pid"], old["name"]), (True, 0, left))
                system._port_mark_done(NAME)                                  # свой работает — перенос кончился
                self.assertFalse(self.marked())

    def test_the_mark_of_another_one_stays(self):
        self.mark(APP)
        self.box(OLD, running=True)
        system._port_mark_done(OLD)
        self.assertTrue(self.marked())
        self.mark("amnezia-awg-old-20261209-023746")
        system._port_mark_done(NAME)
        self.assertTrue(self.marked())

    def test_the_record_of_the_old_name_goes(self):
        write(system.APP_AUTOSTART, json.dumps({OLD: "always", "other": "no"}))
        self.mark(APP1)
        self.own(running=True, policy="always")
        system._port_mark_done(NAME)
        self.assertEqual(system._app_saved(), {"other": "no"})

    def test_the_record_of_its_own_name_stays(self):
        """Смена порта контейнера не панелью доведена: его автозапуск ведёт панель, без строки его не запустил бы никто."""
        write(system.APP_AUTOSTART, json.dumps({OLD: "always"}))
        self.mark(f"{OLD}-old-20261230-101010")
        self.box(OLD, running=True)
        with mock.patch.object(system, "_cut_before_stop", return_value=False):
            system._port_mark_done(OLD)
        self.assertEqual((system._app_saved(), self.marked()), ({OLD: "always"}, False))

    def test_not_undone_the_mark_stays(self):
        """Прежний конфиг вернуть не вышло — отметка ждёт следующего прохода."""
        self.mark(f"{NAME}-old-20261230-101010")
        c, real = self.own(running=True), system.docker_api

        def busy(method, path, **kw):
            if method == "POST":
                raise system.SysError("busy")
            return real(method, path, **kw)
        with mock.patch.object(system, "_cut_before_stop", return_value=True):
            with mock.patch.object(system, "docker_api", busy):
                system._port_mark_done(NAME)
            self.assertEqual((c["policy"], self.marked()), ("no", True))
            system._port_mark_done(NAME)
        self.assertEqual((c["policy"], self.marked()), ("always", False))

    def test_refused_it_tries_again(self):
        """Порт занят: чужой программе он открыт, имя и отметка — так, что следующий проход пробует снова."""
        c, site = self.box(APP), self.box("site", running=True)
        self.mark(APP)
        for _ in range(2):
            self.assertIsNone(system.recover_renamed())
            self.assertEqual((c["name"], c["policy"], self.closed(), self.marked()), (NAME, "no", set(), True))
        self.d.stop(site)
        self.assertEqual(system.recover_renamed(), NAME)
        self.assertEqual((bool(c["pid"]), c["policy"], self.closed()), (True, "always", {4242}))

    def test_refused_without_a_mark(self):
        """Отметки нет — следующий проход его уже не узнает: автозапуск — сразу, хотя бы Docker попробует после перезагрузки."""
        c = self.box(f"{NAME}-prev-20261230-101010")
        self.box("site", running=True)
        self.assertIsNone(system.recover_renamed())
        self.assertEqual((c["name"], c["policy"], c["pid"]), (NAME, "always", 0))

    def test_a_cut_move_to_the_host(self):
        """Перенос на хост оборван, порт занят: пробуем каждый проход, пока не выйдет."""
        c, site = self.box(f"{NAME}-moved-20261230-101010"), self.box("site", running=True)
        write(os.path.join(self.data, "mode-from"), f"container\n{NAME} always\n")
        with mock.patch.object(system, "_served_by_host", return_value=False), mock.patch.object(system, "_host_move_undo"):
            for _ in range(2):
                self.assertIsNone(system.recover_renamed())
                self.assertEqual((c["name"], c["policy"]), (NAME, "no"))
            self.d.stop(site)
            self.assertEqual(system.recover_renamed(), NAME)
        self.assertEqual((bool(c["pid"]), c["policy"]), (True, "always"))

    def test_docker_silent_keeps_it_closed(self):
        self.box(APP)
        self.mark(APP)
        real = system.docker_api

        def api(method, path, **kw):
            if path.endswith("/start"):
                raise TimeoutError("timed out")
            return real(method, path, **kw)
        with mock.patch.object(system, "docker_api", api):
            self.assertIsNone(system.recover_renamed())
        self.assertEqual(self.closed(), {4242})                               # запуститься может и позже

    def test_a_port_change_next_to_what_is_left(self):
        """Рядом лежит остаток давнего обновления или переноса — смена порта, оборванная до переименования, всё равно доводится."""
        for left in (APP, APP1, f"{NAME}-prev-20261101-101010"):
            with self.subTest(left):
                self.d.cs.clear()
                rest, c = self.box(left), self.own(files={CONF: "NEW"})
                self.mark(f"{NAME}-old-20261230-101010", dir="/opt/amnezia/awg", iface="awg0", conf="OLD")
                self.assertEqual(system.recover_renamed(), NAME)
                self.assertEqual((bool(c["pid"]), c["policy"], c["files"][CONF], rest["pid"]), (True, "always", "OLD", 0))
                self.assertEqual(self.closed(), set())                        # свой контейнер ставит правила сам: ворота ему не нужны

    def test_an_update_cut_off(self):
        """«-prev-» — и без отметки; из двух — последний; чужие имена с «-app-» рядом не мешают; на хосте при этом ничего не трогается."""
        old, new = self.box(f"{NAME}-prev-20261101-101010"), self.box(f"{NAME}-prev-20261230-101010")
        self.box("nextcloud-app-1")
        self.box("shop-prev-20261231-101010")
        with mock.patch.object(system, "_host_move_undo") as undo:
            self.assertEqual(system.recover_renamed(), NAME)
        undo.assert_not_called()
        self.assertEqual((new["name"], new["policy"], bool(new["pid"]), old["pid"], self.closed()), (NAME, "always", True, 0, set()))

    def test_made_and_not_started_next_to_a_copy(self):
        """Обновление оборвано между созданием и запуском: запускается новый, и не только свой — у контейнера не панелью так меняют порт."""
        c = self.box(NAME, fresh=True)
        self.box(f"{NAME}-prev-20261230-101010")
        with mock.patch.object(system, "_just", return_value=False):
            self.assertEqual(system.recover_renamed(), NAME)
        self.assertTrue(c["pid"])

    def test_the_latest_of_two_names(self):
        """Отложены двое, с разными именами: возвращается тот, что отложен последним."""
        late, old = self.box(f"{OLD}-prev-20261230-101010"), self.box(f"{NAME}-prev-20261101-101010")
        self.assertEqual(system.recover_renamed(), OLD)
        self.assertEqual((late["name"], bool(late["pid"]), old["pid"]), (OLD, True, 0))

    def test_no_mark_no_question(self):
        """Отметки нет, то есть почти всегда: ни ошибки, ни запроса к Docker."""
        self.own(running=True)
        self.d.log.clear()
        system._port_mark_done(NAME)
        self.assertEqual(self.d.log, [])

    def test_a_move_going_on_is_left_alone(self):
        """Установщик посреди переноса на хост: упавший контейнер панель не поднимает — два сервера с одним ключом."""
        c = self.own(policy="always")
        write(os.path.join(self.data, "mode-from"), f"container\n{NAME} always\n")
        self.assertIsNone(system.awg_down())
        self.assertEqual((c["pid"], self.posts()), (0, []))

    def test_is_the_server_on_the_host_in_service(self):
        """Имя интерфейса не задано — awg0; служба включена — да, нет — нет; не узнать — да: хуже поднять второй рядом."""
        asked = []

        def native(s, cmd, **kw):
            asked.append(cmd[-1])
            if code is None:
                raise OSError("no answer")
            if kw.get("check", True) and code:
                raise system.SysError("failed")
            return subprocess.CompletedProcess(cmd, code, "", "")
        with mock.patch.object(config, "AWG_IFACE", ""), mock.patch.object(config, "HOST_AWG_DIR", self.data), mock.patch.object(config, "HOST_ROOT", "", create=True), \
                mock.patch.object(system.HostTarget, "native", native), mock.patch.object(system.HostTarget, "exists", True, create=True):
            for code, want in ((0, True), (1, False), (None, True)):
                with mock.patch.object(system.HostTarget, "__init__", lambda s, iface: setattr(s, "iface", iface)), \
                        mock.patch.object(system.HostTarget, "unit", property(lambda s: f"awg-quick@{s.iface}")):
                    self.assertEqual(system._served_by_host(), want, code)
        self.assertEqual(set(asked), {"awg-quick@awg0"})

    def test_made_a_moment_ago(self):
        """Создан только что: его, может быть, запускает тот, кто создал."""
        c, real, at = self.own(fresh=True, policy="always"), self.d.info, [0]
        with mock.patch.object(self.d, "info", lambda c: {**real(c), "Created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - at[0]))}):
            self.assertIsNone(system.recover_renamed())
            self.assertFalse(c["pid"])
            at[0] = 90
            self.assertEqual(system.recover_renamed(), NAME)
        self.assertTrue(c["pid"])


# ============================================================================ часы ушли назад (Я8б.12)
class ClockTest(ya1.DockerFixture):
    """Часы перевели назад после обрыва: отложенный сервер возвращается, «идёт» кончается — а не когда часы догонят."""

    def setUp(self):
        super().setUp()
        self.at = lambda n: os.path.join(self.data, n)
        self.alive, self.up, self.boot = None, 5000, "b1"
        patch(self, mock.patch.object(selfupdate, "INSTALLING", self.at("installing")), mock.patch.object(selfupdate, "STATE", self.at("update.json")),
              mock.patch.object(selfupdate, "LOG", self.at("update.log")), mock.patch.object(kernelmod, "LOG", self.at("kernel.log")),
              mock.patch.object(kernelmod, "STATE", self.at("engine.json")), mock.patch.object(selfupdate, "_installer_alive", lambda: self.alive),
              mock.patch.object(hostnet, "uptime", lambda: self.up), mock.patch.object(hostnet, "boot_id", lambda: self.boot))
        system.recovered.clear()
        self.addCleanup(system.recovered.clear)

    def put_mark(self, ago):
        write(selfupdate.INSTALLING, "1")
        os.utime(selfupdate.INSTALLING, (time.time() - ago,) * 2)

    def test_the_mark_of_the_installer(self):
        for ago, alive, want in ((100, None, True), (100, True, True), (100, False, False), (-86400, None, False), (-86400, True, True), (-86400, False, False),
                                 (4999, None, False), (selfupdate.STALE - 9, None, True), (selfupdate.STALE + 9, True, False)):
            self.put_mark(ago)
            self.alive = alive
            self.assertEqual(selfupdate.installer_running(), want, (ago, alive))
        self.up = 50                                                           # отметка старше загрузки
        self.put_mark(100)
        self.alive = None
        self.assertFalse(selfupdate.installer_running())

    def test_the_server_comes_back(self):
        """Настоящий обрыв: отметка установщика осталась на диске, контейнер отложен — а на часах вчера."""
        for made in (False, True):
            for shift, want in ((-86400 * 400, NAME), (0, NAME)):
                with self.subTest(made=made, shift=shift):
                    self.d.cs.clear()
                    c = self.d.add(NAME if made else f"{NAME}-prev-20261230-101010", running=False, policy="no", mounts=[
                        {"Destination": "/opt/amnezia/awg", "Source": "/opt/awg-router/awg-server/data"}])
                    if not made:
                        self.d.stop(c)
                    real = self.d.info
                    now = time.time() + shift
                    self.put_mark(-shift + 100 if shift else 100)
                    with mock.patch.object(self.d, "info", lambda c: {**real(c), "Created": "2026-12-30T01:00:00.5Z"}), \
                            mock.patch.object(selfupdate, "host_dir", lambda: "/opt/awg-router"), mock.patch.object(system, "AWG_OFF", self.at("awg-off.json")), \
                            mock.patch.object(system.time, "time", lambda: now):
                        os.utime(selfupdate.INSTALLING, (time.time() + 86400,) * 2)
                        self.assertEqual(system.recover_renamed(), want)
                    self.assertTrue(c["pid"])

    def test_just_stopped_waits(self):
        for ago, want in ((0, True), (59, True), (61, False), (-5, False), (-86400, False)):
            s = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(1_800_000_000 - ago)) + ".123456789Z"
            with mock.patch.object(system.time, "time", lambda: 1_800_000_000.0):
                self.assertEqual(system._just(s), want, ago)

    def test_age_by_the_uptime(self):
        now = time.time()
        j = selfupdate.job_now()
        self.assertEqual((j["boot"], j["up"]), ("b1", 5000))
        self.up = 5100
        for shift in (0, -86400, 86400):
            with mock.patch.object(selfupdate.time, "time", lambda: now + shift):
                self.assertEqual(selfupdate.job_age(j), 100)
        old = {"started": now - 30}                                           # запись прежней версии: по часам
        self.assertAlmostEqual(selfupdate.job_age(old), 30, delta=2)
        self.assertEqual(selfupdate.job_age({"started": now + 86400}), 60)
        self.boot = "b2"                                                      # загрузка другая — время работы ничего не говорит
        self.assertLess(selfupdate.job_age(j), 50)
        self.boot, self.up = "b1", None
        self.assertLess(selfupdate.job_age(j), 50)

    def test_the_buttons_write_it_down(self):
        """Обе кнопки пишут и номер загрузки, и время работы — по ним и считается возраст."""
        run = mock.patch.object(selfupdate, "_host", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", ""))
        patch(self, run, mock.patch.object(config, "DRY_RUN", True), mock.patch.object(selfupdate, "_demo_run"), mock.patch.object(kernelmod, "_demo_run"),
              mock.patch.object(kernelmod, "fit", return_value={"ok": True, "why": None}))
        selfupdate._start("1.0.0", "1.1.0")
        kernelmod._start()
        for n, job in (("update.json", lambda d: d), ("engine.json", lambda d: d["job"])):
            with open(self.at(n)) as f:
                j = job(json.load(f))
            self.assertEqual((j["boot"], j["up"]), ("b1", 5000), n)
            self.assertAlmostEqual(j["started"], time.time(), delta=5)

    def test_running_ends(self):
        """Обновление убито, часы ушли назад: «не удалось» через минуту, а не завтра; живой установщик — «идёт», как ни переводи часы."""
        for make, log in ((lambda j: write(selfupdate.STATE, json.dumps({**j, "to": "9.9.9"})), selfupdate.LOG), (lambda j: kernelmod.update(job=j), kernelmod.LOG)):
            status = selfupdate._status if log == selfupdate.LOG else kernelmod.status
            self.up = 5000
            make(selfupdate.job_now())
            for shift in (-86400, 0, 86400):
                write(log, "…\n")
                os.utime(log, (time.time() - shift - (90 if not shift else 0),) * 2)        # журнал писали по прежним часам
                with self.subTest(log=os.path.basename(log), shift=shift):
                    for up, alive, want in ((5100, True, "running"), (5100, False, "failed"), (5100, None, "running"), (5030, False, "running"),
                                            (5000 + 46 * 60, True, "failed")):
                        self.up, self.alive = up, alive
                        self.assertEqual(status()["state"], want, (up, alive))

    def test_done_while_it_tidies_up(self):
        """Новая панель работает, а установщик прибирает за собой: это не второе обновление — и после перевода часов."""
        write(selfupdate.STATE, json.dumps({**selfupdate.job_now(), "to": "1.0.0", "from": "0.9.0"}))
        self.put_mark(5)
        self.alive, self.up = True, 5060
        now = time.time()
        with mock.patch.object(selfupdate.time, "time", lambda: now + 86400):
            os.utime(selfupdate.INSTALLING, (now + 86395,) * 2)
            self.assertEqual(selfupdate.status()["state"], "done")
            self.up = 5000 + selfupdate.STALE
            self.assertEqual(selfupdate.status(), {"state": "running", "cli": True})

    def test_the_apps_container_is_started_again(self):
        """Второй запуск упавшего контейнера — через полминуты по часам, которые назад не ходят."""
        write(system.APP_AUTOSTART, json.dumps({NAME: "always"}))
        c = self.d.add(NAME, ports=[4242], policy="no")
        patch(self, mock.patch.dict(system._app_kicked, clear=True), mock.patch.object(system, "_stopped_by_hand", return_value=False))
        real = time.time
        for shift in (0, -86400):
            self.d.stop(c)
            with mock.patch.object(system.time, "time", lambda: real() + shift):
                self.assertEqual(system.start_app_container(), NAME)
                self.d.stop(c)
                self.assertIsNone(system.start_app_container())
            self.now[0] += system.APP_KICK_EVERY + 1
        self.now[0] = 3.0                                                     # сервер только загрузился: «не запускали» — не «только что»
        system._app_kicked.clear()
        self.assertEqual(system.start_app_container(), NAME)


# ============================================================================ записки — на диске раньше дела (Я8б.05, Я8б.21)
class OnTheDiskTest(ya1.DockerFixture):
    def order(self, path, act):
        """Что с файлом path по порядку: содержимое на диск, на место, папка на диск — и запросы к Docker."""
        seen, tmp = [], path + ".tmp"
        sync, rep, want = os.fsync, os.replace, os.stat(self.data).st_ino

        def fsync(fd):
            st = os.fstat(fd)
            if st.st_ino == want:
                seen.append("folder")
            elif os.path.exists(tmp) and st.st_ino == os.stat(tmp).st_ino and st.st_size:
                seen.append("file")
            sync(fd)

        def replace(a, b):
            if b == path:
                seen.append("name")
            rep(a, b)
        ask = self.d.ask
        with mock.patch.object(os, "fsync", fsync), mock.patch.object(os, "replace", replace), \
                mock.patch.object(self.d, "ask", lambda m, u, b=b"": (seen.append("docker") if m == "POST" else None, ask(m, u, b))[1]):
            act()
        return seen

    def test_the_restart_policy_of_before(self):
        """Питание пропало в первые секунды: файл был пуст, а «no» у Docker уже на диске — контейнер не запускал больше никто."""
        for pol, kept in (("always", "always"), ("unless-stopped", "unless-stopped")):
            c = self.d.add(NAME, policy=pol)
            self.assertEqual(self.order(system.APP_AUTOSTART, lambda: system.app_autostart_off(NAME)), ["file", "name", "folder", "docker"])
            self.assertEqual((c["policy"], system._app_saved()), ("no", {NAME: kept}))
            self.d.cs.clear()

    def test_the_switch_and_the_port_change(self):
        off, mark = os.path.join(self.data, "awg-off.json"), os.path.join(self.data, "port-change.json")
        with mock.patch.object(system, "AWG_OFF", off):
            self.assertEqual(self.order(off, lambda: system.awg_off_save({"mode": "host"})), ["file", "name", "folder"])
        self.assertEqual(self.order(mark, lambda: system._port_mark({"old": "x"})), ["file", "name", "folder"])

    def test_the_shell_writes_it_so_too(self):
        """Перенос убирает из записки строку прежнего контейнера — и тоже не оставляет её пустой."""
        fn = sh_fn("move_app")
        self.assertLess(fn.index("os.fsync(f.fileno())"), fn.index("os.replace(tmp, p)"))


# ============================================================================ система не отвечает (Я8б.06)
class FitTest(unittest.TestCase):
    def setUp(self):
        self.now, self.asked, self.out = [100.0], [], subprocess.TimeoutExpired(["nsenter", "-t", "1", "--", "systemd-detect-virt", "-c"], 5)
        patch(self, mock.patch.object(config, "DRY_RUN", False), mock.patch.object(kernelmod, "_fit", None), mock.patch.object(kernelmod, "_fit_late", None),
              mock.patch.object(kernelmod.time, "monotonic", lambda: self.now[0]), mock.patch.object(selfupdate, "_host", self.host),
              mock.patch.object(kernelmod, "_os_release", lambda: {"ID": "ubuntu", "VERSION_ID": "24.04"}),
              mock.patch.object(kernelmod.os, "uname", lambda: SimpleNamespace(machine="x86_64")))

    def host(self, cmd, timeout=30):
        self.asked.append((cmd, timeout))
        if isinstance(self.out, Exception):
            raise self.out
        return subprocess.CompletedProcess(cmd, 1, self.out, "")

    def test_silent(self):
        """Не ответила — страница открывается, и следующие запросы её не спрашивают; ответит потом — узнаем."""
        for e in (self.out, OSError("no nsenter")):
            self.out, self.asked[:] = e, []
            self.now[0] += kernelmod.FIT_AGAIN + 1
            f = kernelmod.fit()
            self.assertEqual((f["ok"], f), (False, kernelmod.fit()))
            self.assertEqual(len(self.asked), 1)
            self.assertLessEqual(self.asked[0][1], 5)
        self.assertEqual(f["why"], "no nsenter")
        self.out = "none\n"
        self.assertFalse(kernelmod.fit()["ok"])
        self.now[0] += kernelmod.FIT_AGAIN
        self.assertEqual(kernelmod.fit(), {"ok": True, "why": None})
        self.now[0] += 9 * kernelmod.FIT_AGAIN
        self.assertTrue(kernelmod.fit()["ok"])
        self.assertEqual(len(self.asked), 2)

    def test_why_is_said_in_words(self):
        self.assertEqual(kernelmod.fit()["why"], "systemd-detect-virt -c: no answer in 5 s")
        with mock.patch.object(kernelmod, "load", return_value={}), self.assertRaises(kernelmod.KernelError) as x:
            kernelmod.start()
        self.assertEqual((x.exception.msg.key, x.exception.msg.p), ("err.update_start", {"error": "systemd-detect-virt -c: no answer in 5 s"}))
        self.out = "lxc\n"
        self.now[0] += kernelmod.FIT_AGAIN
        with mock.patch.object(kernelmod, "load", return_value={}), self.assertRaises(kernelmod.KernelError) as x:
            kernelmod.start()
        self.assertEqual(x.exception.msg.key, "eng.fit_container")


# ============================================================================ чем работает сервер на хосте (Я8б.11, es-finally)
class HostEngineTest(unittest.TestCase):
    """На хосте у перезапущенного сервера прежний key: панель до минуты писала «перейдёт на модуль после перезапуска»."""

    def setUp(self):
        self.kind, self.asked = "tun", 0
        patch(self, mock.patch.object(config, "DRY_RUN", False), mock.patch.dict(system.HostTarget.starts, clear=True))
        self.t = t = system.HostTarget("awg0")
        t.exists = True
        t.native = lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", "")
        t.ns = self.link
        t.read_file = lambda p: ""
        e = self.e = Engine.__new__(Engine)
        import threading
        e.lock, e.target, e.trigger, e._settle = threading.RLock(), t, lambda: None, None
        e.server_engine, e._srv_engine_at, e.module_warn, e._module_warned = None, ("", 0.0), None, None
        e.kernel_fallback, e._srv_iface = None, True
        e.module_info = lambda: {"loaded": True, "ok": True, "version": "3.1"}

    def link(self, cmd, **kw):
        self.asked += 1
        return subprocess.CompletedProcess(cmd, 0 if self.kind else 1, f"7: awg0: <UP>\n    {self.kind} addrgenmode none\n", "")

    def look(self):
        self.e._watch_engine(self.t)
        return self.e.server_engine

    def test_restarted(self):
        self.assertEqual((self.look(), self.look(), self.asked), ("go", "go", 1))
        for act in (self.e.restart_server, self.t.restart, self.t.start):         # кнопка; сохранение настроек, копия, присмотр
            with self.subTest(act):
                self.kind, self.e.kernel_fallback = "amneziawg", {"error": "x"}
                act()
                self.assertEqual((self.look(), self.e.kernel_fallback), ("kernel", None))      # сразу, и модуль для выходов пробуется снова
                n = self.asked
                self.look()
                self.assertEqual(self.asked, n)
                self.kind = "tun"
                self.t.restart()
                self.assertEqual(self.look(), "go")

    def test_started_and_not_read(self):
        """Перезапущен, а интерфейс ещё не виден — «неизвестно», а не прежний движок; просто не прочиталось — прежний."""
        self.assertEqual(self.look(), "go")
        self.kind, self.e._srv_engine_at = "", (self.t.key, 0.0)
        self.assertEqual(self.look(), "go")
        self.t.restart()
        self.assertIsNone(self.look())

    def test_the_page_does_not_ask_again(self):
        self.look()
        self.e.kernel_fallback = {"error": "x"}
        self.e.restart_server()
        self.assertIsNone(self.e.kernel_fallback)
        self.assertIsNone(self.e.server_engine)                                # «перезапустите» не стоит и до следующего прохода

    def test_wireguard_of_the_host_is_another_one(self):
        self.look()
        w = system.HostTarget("awgw0")
        w.native = self.t.native
        w.restart()
        self.look()
        self.assertEqual(self.asked, 1)

    def test_the_switch_starts_the_server_whatever_happens(self):
        """Смена движка не вышла посередине — сервер уже остановлен: запустить."""
        ran = []
        self.t.stop, self.t.start = lambda: ran.append("stop"), lambda: ran.append("start")
        self.e._stop_awg = lambda: None
        with mock.patch.object(kernelmod, "block", side_effect=RuntimeError("boom")), self.assertRaises(RuntimeError):
            self.e.switch_engine("go")
        self.assertEqual(ran, ["stop", "start"])


# ============================================================================ откат и перенос: модули (Я8б.21, Я13б.17)
class ModulesTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)

    def test_a_container_that_fell_is_not_waited_for(self):
        """Вход упал сразу — откат называет причину, а не молчит двадцать секунд; ещё поднимается — ждёт."""
        for sts, naps in ((["exited"], 0), (["dead"], 0), (["restarting", "created", "exited"], 2)):
            slept, left = [], list(sts)

            def get(p):
                return {"State": {"Status": left.pop(0) if len(left) > 1 else left[0]}} if slept or started else {}
            started = []
            with mock.patch.object(system, "docker_get", lambda p: get(p) if started else {"State": {}}), \
                    mock.patch.object(system, "docker_api", lambda m, p, **kw: started.append(p)), mock.patch.object(system, "gate_close", return_value=True), \
                    mock.patch.object(system, "gate_open"), mock.patch.object(leave.time, "sleep", slept.append), mock.patch("builtins.print") as said, \
                    mock.patch.object(system, "_container_target", side_effect=system.SysError(Msg("sys.container_stopped", name="x"))):
                self.assertIsNone(leave.start_input("x"))
            self.assertEqual(len(slept), naps, sts)
            self.assertIn(f"(status: {sts[-1]})", said.call_args_list[0].args[0])

    def test_the_server_takes_a_second(self):
        """Отложенный запуск: сервер в контейнере виден со второго раза — откат идёт дальше; не виден никогда — кончается, а не висит."""
        clock = [0.0]
        for answers, got, naps in (([system.SysError("not yet"), "target"], "target", 1), ([system.SysError("not yet")] * 999, None, 20)):
            slept = []

            def nap(s):
                slept.append(s)
                clock[0] += s
            with mock.patch.object(system, "docker_get", return_value={"State": {"Status": "running"}}), mock.patch.object(system, "docker_api"), \
                    mock.patch.object(system, "gate_close", return_value=True), mock.patch.object(system, "gate_open"), mock.patch("builtins.print"), \
                    mock.patch.object(leave.time, "sleep", nap), mock.patch.object(leave.time, "monotonic", lambda: clock[0]), \
                    mock.patch.object(system, "_container_target", side_effect=answers):
                self.assertEqual(leave.start_input("x"), got)
            self.assertLessEqual(len(slept), 200)
            self.assertGreaterEqual(len(slept), naps)

    def test_the_rules_before_the_panel_know_the_clients(self):
        """Правила «до панели» нового места — с личными правилами клиентов; имена не прочлись — по конфигу сервера."""
        import app.engine
        from app import store
        for torn in (False, True):
            asked, wrote = [], {}

            class Srv:
                def list_clients(self, t, **kw):
                    asked.append(kw)
                    if torn and kw.get("names", True):
                        raise ValueError("clientsTable is torn")
                    return ["by the config" if torn else "with names"]
            eng = SimpleNamespace(srv=Srv(), clients=None, target=None)
            eng.hold_ruleset = lambda t, st, e=eng: f"rules for {e.clients}"
            t = SimpleNamespace(iface="awg0", write_file=lambda p, text, mode: wrote.update({p: text}))
            with mock.patch.object(app.engine, "Engine", lambda st, e=eng: e), mock.patch.object(store, "Store", lambda: SimpleNamespace(snapshot=lambda: {"settings": {}})), \
                    mock.patch.object(config, "HOST_AWG_DIR", self.d):
                self.assertEqual(movehost.write_hold(t), "rules")
            self.assertEqual(asked, [{"live": False}, {"names": False, "live": False}][:1 + torn])
            self.assertIn(f"rules for {['by the config' if torn else 'with names']}", wrote.values())

    def test_called_as_the_installer_does(self):
        """`python3 -m app.movehost undo` и `check` — доводы из командной строки; «undo» — в самом деле отмена."""
        with mock.patch.object(movehost, "undo") as undo, mock.patch.object(sys, "argv", ["movehost", "undo"]):
            self.assertEqual(movehost.main(), 0)
        undo.assert_called_once_with()
        with mock.patch.object(movehost, "check", return_value="port=1") as check, mock.patch.object(sys, "argv", ["movehost", "check", "/move", "own"]), \
                mock.patch("builtins.print"):
            self.assertEqual(movehost.main(), 0)
        check.assert_called_once_with("/move", own=True)

    def source(self, **files):
        src = tempfile.mkdtemp(dir=self.d)
        for n, text in files.items():
            write(os.path.join(src, n + ".conf"), text)
        return src

    def test_what_can_be_moved(self):
        good = p5.CONF
        sc, _ = movehost.read_source(self.source(a=good.replace("51820", "1111"), awg0=good, zz=good.replace("51820", "2222")))
        self.assertEqual(sc.get("ListenPort"), "51820")                       # из двух — awg0.conf
        for bad, why in ((good.replace(f"PrivateKey = {p5.KEY}\n", ""), "no private key"), (good.replace(p5.KEY, "short"), "no private key"),
                         (good.replace("Address = 10.8.1.0/24\n", ""), "no private key or address"), (good.replace("51820", "0"), "no listen port"),
                         (good.replace("51820", "70000"), "no listen port"), (good.replace("51820", "65536"), "no listen port")):
            with self.assertRaisesRegex(movehost.MoveError, why):
                movehost.read_source(self.source(awg0=bad))
        movehost.read_source(self.source(awg0=good.replace("51820", "65535")))

    def test_a_rollback_without_the_names(self):
        """Откат ставит правила с личными правилами клиентов; имена не читаются — по конфигу сервера."""
        for torn in (False, True):
            with self.subTest(torn=torn):
                self.rollback(torn)

    def rollback(self, torn):
        asked = []

        class Srv:
            def list_clients(self, srv, **kw):
                asked.append(kw)
                if torn and kw.get("names", True):
                    raise ValueError("clientsTable is torn")
                return ["by the config" if torn else "with names"]
        eng = SimpleNamespace(srv=Srv(), hold_ruleset=lambda srv, st: f"rules for {eng.clients}", target=None)
        srv = SimpleNamespace(iface="awg0", name=NAME)
        from app import routernet, socksbox, store, wginput
        from app.engine import server as eng_server
        import app.engine
        put = mock.Mock(return_value=[])
        with mock.patch.object(app.engine, "Engine", lambda st: eng), mock.patch.object(store, "Store", lambda: SimpleNamespace(snapshot=lambda: {"settings": {}})), \
                mock.patch.object(routernet, "present", return_value=True), mock.patch.object(wginput, "host_present", return_value=False), \
                mock.patch.object(socksbox, "remove", return_value=[]), mock.patch.object(wginput, "remove", return_value=[]), \
                mock.patch.object(system, "find_amnezia_any", return_value=NAME), mock.patch.object(system, "_container_target", return_value=srv), \
                mock.patch.object(system, "awg_off_load", return_value={}), mock.patch.object(routernet, "input_dir", return_value=None), \
                mock.patch.object(leave, "dns_moved"), mock.patch.object(leave, "rev_drop"), mock.patch.object(leave.inaddr, "drop", return_value=[]), \
                mock.patch.object(config, "AWG_MODE", "container"), mock.patch.object(eng_server, "v6_ruleset", return_value="v6"), \
                mock.patch.object(routernet, "dismantle", put), mock.patch.object(leave.signal, "signal"), mock.patch("builtins.print"):
            self.assertEqual(leave.main([]), 0)
        self.assertEqual(asked, [{}, {"names": False}][:1 + torn])
        self.assertIn((f"rules for {['by the config' if torn else 'with names']}", "v6"), [*put.call_args.args, *put.call_args.kwargs.values()])


# ============================================================================ «Обновить» и модуль ядра (Я8б.21)
class ButtonsTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.active, self.rc, self.ran = 1, 0, []
        at_ = lambda n: os.path.join(self.d, n)  # noqa: E731
        patch(self, mock.patch.object(config, "DRY_RUN", False), mock.patch.object(selfupdate, "host_dir", lambda: "/opt/awg-router"),
              mock.patch.object(selfupdate, "_host", self.host), mock.patch.object(selfupdate, "STATE", at_("update.json")),
              mock.patch.object(selfupdate, "LOG", at_("update.log")), mock.patch.object(selfupdate, "INSTALLING", at_("installing")),
              mock.patch.object(kernelmod, "STATE", at_("engine.json")), mock.patch.object(kernelmod, "LOG", at_("kernel.log")),
              mock.patch.object(kernelmod, "fit", lambda: {"ok": True, "why": None}), mock.patch.object(selfupdate, "_installer_alive", lambda: None))

    def host(self, cmd, timeout=30):
        self.ran.append(cmd[0])
        rc = self.active if cmd[:2] == ["systemctl", "is-active"] else self.rc if cmd[0] == "systemd-run" else 0
        return subprocess.CompletedProcess(cmd, rc, "", "refused")

    def test_the_unit_runs_already(self):
        """Задача systemd идёт, а записи о ней нет (папку панели переносили): вторую не запускать."""
        self.active = 0
        for start, state, key in ((lambda: selfupdate.start("1.0.0", "9.9.9"), selfupdate.STATE, "err.update_running"), (kernelmod.start, kernelmod.STATE, "eng.inst_running")):
            with self.assertRaises(Exception) as x:
                start()
            self.assertEqual(x.exception.msg.key, key)
            self.assertFalse(os.path.exists(state))
        self.assertNotIn("systemd-run", self.ran)

    def test_it_did_not_start(self):
        """systemd отказал — записи «идёт» нет: кнопка нажимается снова."""
        self.rc = 1
        for start, status in ((lambda: selfupdate.start("1.0.0", "9.9.9"), selfupdate._status), (kernelmod.start, kernelmod.status)):
            with self.assertRaises(Exception) as x:
                start()
            self.assertEqual(x.exception.msg.key, "err.update_start")
            self.assertEqual(status(), {"state": "idle"})

    def test_an_older_version_is_not_news(self):
        u = updates.UpdateChecker()
        for latest, want in (("1.0.0", False), (updates.VERSION, False), ("99.0.0", True)):
            u.latest = latest
            self.assertEqual(bool(u.status()["available"]), want, latest)


class ReverseExitTest(unittest.TestCase):
    """Я13б.17: имя теста обещало, а настоящего вызова не было."""

    def test_the_rule_of_the_proxy_stays(self):
        """Правило порта прокси SOCKS5 в том же INPUT — не наше: раз в минуту его снимало бы."""
        from app import revexit, socksbox
        rules = ["-P INPUT ACCEPT", "-A INPUT -p tcp -m tcp --dport 4777 -m comment --comment awgr-socks-4777-all -j ACCEPT",
                 "-A INPUT -p udp -m udp --dport 51936 -j DROP"]
        sent = []

        def native(cmd, **kw):
            if cmd[-1] == socksbox._FW_READ:
                have = list(rules)
                return subprocess.CompletedProcess(cmd, 0, "AWGR_FW iptables\n" + "\n".join(have) + "\n", "")
            sent.append(cmd[-1])
            rules.insert(1, "-A INPUT -p udp -m udp --dport 51936 -m comment --comment awgr-rexit-udp -j ACCEPT")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        self.assertEqual(len(revexit.fw_sync([51936], native)), 1)
        self.assertEqual(len(sent), 1)
        self.assertIn("awgr-rexit-udp", sent[0])
        self.assertNotIn("awgr-socks", sent[0])
        self.assertEqual(revexit.fw_sync([51936], native), [])                # на месте — ничего

    def test_no_internet_behind_it_is_said(self):
        """Сервер звонит, а интернета за ним нет: клиенты ушли на резерв или в блок — «Журнал» и Telegram об этом говорят."""
        import test_v127_s31l as s31l
        t = ya6b.only(s31l.HealthPassTest, "_H")("go")
        t.setUp()
        self.addCleanup(t.doCleanups)
        t.go(10, 2, "198.51.100.9:40000")
        t.e._exit_said.reset_mock()
        t.e._beyond.return_value = tunnels.BEYOND_FAILS
        h = t.go(20, 2, "198.51.100.9:40000")
        self.assertEqual((h["state"], h["error"].key), ("stale", "ex.no_traffic"))
        (_, u, healthy, key), _ = t.e._exit_said.call_args
        self.assertEqual((u["id"], healthy, key), ("u1", False, "ev.upstream_no_traffic"))


# ============================================================================ установщик: контейнер — назад в работу (Я13б.02, Я13б.09)
class BackTest(p5.Shell):
    """Перенос не удался: «снова работает» — только спросив, а чужой контейнер, который ведёт панель, — только за закрытым портом."""

    def go(self, c, call=f'srv_back {NAME} unless-stopped', pre="", files=None, **env):
        self.set_state({"awg-router-net": {"status": "running"}, **c} if env.pop("ROUTER", 1) else c, files)
        r, ls = self.run_sh(BACK + pre + call + '; echo "rc=$?"\n', **env)
        self.assertNotRegex(r.stderr, "command not found|unbound variable")
        return r.stdout, ls, self.get_state().get(NAME)

    def marked(self):
        try:
            with open(os.path.join(self.data, "port-change.json")) as f:
                return json.load(f)["old"]
        except FileNotFoundError:
            return None

    def app(self, **kw):
        return {NAME: {"status": "exited", "policy": "no", "mounts": ["/elsewhere"], **kw}}

    def own(self, **kw):
        return {NAME: {"status": "exited", "policy": "no", "mounts": ["/lib/modules", self.srv], **kw}}

    LEAVE = f"docker compose run --rm --no-deps -T awg-router python3 -m app.leave --start {NAME}"

    def test_led_by_the_panel_behind_the_closed_port(self):
        for router, call in ((1, f"srv_back {NAME} unless-stopped"), (0, f"srv_back {NAME} unless-stopped led")):
            out, ls, c = self.go(self.app(), call, ROUTER=router)
            self.assertIn("rc=0", out)
            self.assertEqual((c["status"], c["policy"]), ("running", "unless-stopped"))
            self.assertIn(self.LEAVE, ls)
            self.assertNotIn(f"docker start {NAME}", ls)
            self.assertIsNone(self.marked())

    def test_ours_and_one_the_panel_never_led(self):
        """Вход SOCKS5 режима хоста — не маршрутизатор: ворот, которые закрыла бы панель, там снимать некому."""
        socks = {"awg-router-socks": {"status": "running", "labels": {"awg-router.socks-mode": "host"}}}
        for c, want in ((self.own(), "always"), (self.app(), "unless-stopped"), ({**self.app(), **socks}, "unless-stopped")):
            out, ls, got = self.go(c, ROUTER=0)
            self.assertIn("rc=0", out)
            self.assertEqual((got["status"], got["policy"]), ("running", want))
            self.assertIn(f"docker start {NAME}", ls)
            self.assertNotIn(self.LEAVE, ls)
        self.assertEqual(self.go(self.app(), f'srv_back {NAME} ""', ROUTER=0)[2]["policy"], "always")      # прежнюю не узнать — чтобы после перезагрузки был
        out, ls, _ = self.go(self.own())
        self.assertNotIn(self.LEAVE, ls)                                      # свой ставит стража сам

    def test_does_not_start(self):
        """Не запустился — записка, по которой панель пробует снова: остановленный командой Docker она приняла бы за остановленный человеком."""
        for c, router, want in ((self.own(), 1, "prev"), (self.app(), 1, "app"), (self.app(), 0, None)):
            out, _, got = self.go(c, START_FAILS=NAME, ROUTER=router)
            self.assertIn("rc=1", out)
            self.assertEqual(got["status"], "exited")
            self.assertEqual(got["policy"], "no" if want else "unless-stopped")
            if want:
                self.assertRegex(self.marked(), rf"^{NAME}-{want}-\d{{8}}-\d{{6}}$")
                self.assertTrue(system._RENAMED.fullmatch(self.marked()))
                os.remove(os.path.join(self.data, "port-change.json"))
            self.assertIsNone(self.marked())
        out, _, _ = self.go({})                                               # контейнера нет вовсе
        self.assertIn("rc=1", out)
        self.assertIsNone(self.marked())

    def test_runs_and_the_server_is_not_up(self):
        out, _, got = self.go(self.own(), AWG_UP="0")
        self.assertIn("rc=1", out)
        self.assertEqual((got["status"], got["policy"], self.marked()), ("running", "always", None))

    def test_stopped_stays_stopped(self):
        """Выключен в панели или остановлен человеком: только прежняя политика."""
        write(os.path.join(self.data, "awg-off.json"), json.dumps({"mode": "container", "name": NAME}))
        out, ls, got = self.go(self.own(), f"srv_back {NAME} no")
        self.assertEqual((got["status"], got["policy"]), ("exited", "no"))
        self.assertIn("rc=0", out)
        write(os.path.join(self.data, "awg-off.json"), json.dumps({"mode": "container", "name": OLD}))
        self.assertEqual(self.go(self.own())[2]["status"], "running")          # выключен другой
        os.remove(os.path.join(self.data, "awg-off.json"))
        self.assertEqual(self.go(self.app(), pre="AMN_STOPPED=hand\n")[2], {"status": "exited", "policy": "unless-stopped", "mounts": ["/elsewhere"]})

    def test_no_image_of_the_panel(self):
        """Образа панели нет — ворота закрыть нечем: не запускать мимо них, а сказать."""
        out, ls, got = self.go(self.app(), pre='docker() { [ "$1 ${2:-}" != "image inspect" ] || return 1; command docker "$@"; }\n')
        self.assertIn("rc=1", out)
        self.assertEqual(got["status"], "exited")

    def test_up_is_asked_twice(self):
        """Конфиг, который AmneziaWG не берёт, показывает интерфейс на миг; у старого чужого контейнера он wg0."""
        n = os.path.join(self.tmp, "n")
        for answers, want, asked in (("1 1 0 0", 0, 4), ("0 1 1 1 1 1", 1, 4), ("1 1 1 1 1", 1, 3), ("0 0", 0, 2)):
            write(n, answers)
            fake = (f'docker() {{ local a; a="$(cut -d" " -f1 "{n}")"; sed -i "s/^[01] *//" "{n}"; echo "$*" >>"$DOCKER_LOG"; return "${{a:-1}}"; }}\n')
            r, ls = self.run_sh(BACK + fake + f"awg_up {NAME} 3; echo rc=$?\n")
            self.assertEqual((r.stdout.strip(), len(ls)), (f"rc={want}", asked), answers)
        self.assertIn("ip link show awg0 || ip link show wg0", ls[0])


# ============================================================================ перенос чужого контейнера в свой
class MoveAppTest(p5._MoveBase):
    def go(self, c=NAME, pre="", **env):
        r, ls = self.run_sh(self.BODY + pre + f'move_app {c}; echo "rc=$? AMN=${{AMN:-}}"\n', **env)
        self.assertNotRegex(r.stderr, "command not found|unbound variable")
        return r.stdout, ls

    def mark(self):
        p = os.path.join(self.data, "port-change.json")
        return p if os.path.exists(p) else None

    def test_marked_while_it_goes(self):
        """Записка — раньше первого изменения и на диске; удался или вернулся — её нет: по ней одной панель поднимает прежний контейнер."""
        pre = ('docker() { if [ "$1" = update ] || [ "$1" = stop ] || [ "$1" = create ]; then echo "$1 $(cat "$DIR/data/port-change.json" 2>/dev/null)" >>"$DIR/seen"; fi; '
               'command docker "$@"; }\nsync() { [ ! -s "$1" ] || echo "SYNC $(basename "$1")" >>"$DIR/seen"; }\n')
        for env, rc in (({}, 0), ({"AWG_UP": "0"}, 1)):
            self.setUp()
            out, _ = self.go(pre=pre, **env)
            self.assertIn(f"rc={rc}", out)
            with open(os.path.join(self.tmp, "seen")) as f:
                seen = f.read().splitlines()
            self.assertEqual([x.split()[0] for x in seen[:5]], ["update", "SYNC", "update", "stop", "create"], seen)      # первый — автозапуск панели
            self.assertNotIn("{", seen[0])
            self.assertRegex(seen[2], rf'^update {{"old": "{NAME}-app-\d{{8}}-\d{{6}}", "policy": {{"Name": "always"}}}}$')
            self.assertIn('"old"', seen[4])
            self.assertIsNone(self.mark())
            old = json.loads(seen[2].split(" ", 1)[1])["old"]
            self.assertTrue(rc or old in self.get_state())

    def test_killed_after_the_rename_the_panel_knows(self):
        self.go(pre='docker() { command docker "$@"; local r=$?; [ "$1" != rename ] || kill -9 $$; return $r; }\n')
        with open(self.mark()) as f:
            self.assertIn(json.load(f)["old"], self.get_state())

    def test_the_guard_is_closed_before_the_container(self):
        """Маршрутизатор не настроился: без закрытого стража клиенты шли бы своим NAT мимо выходов, пока не встанет панель."""
        g = os.path.join(self.srv, "awgr-guard-awg0.nft")
        pre = f'router_up() {{ return 1; }}\ndocker() {{ [ "$1" != create ] || cp "{g}" "$DIR/at-create"; command docker "$@"; }}\n'
        out, _ = self.go(pre=pre)
        self.assertIn("rc=0", out)
        with open(os.path.join(self.tmp, "at-create")) as f:
            self.assertEqual(f.read(), "# awgr-guard iface=awg0\n")

    def test_back_and_said_as_it_is(self):
        """Прежний контейнер не запустился — «runs again as before» не пишется, а панель узнаёт, что его надо поднять."""
        for env, where in (({"AWG_DOWN": "sha256:new"}, "The server did not come up in the panel's container:"), ({"RENAME_FAILS": NAME}, "Could not rename container")):
            with self.subTest(where):
                self.setUp()
                out, ls = self.go(**env)
                self.assertIn(where, out)
                self.assertIn(f"container {NAME} runs again as before", out)
                self.assertEqual(self.get_state()[NAME]["status"], "running")
                self.assertTrue([x for x in ls if "app.leave --start" in x], ls)
                self.assertNotIn(f"docker start {NAME}", ls[-3:])
                self.assertIsNone(self.mark())
                self.setUp()
                out, _ = self.go(**env, START_FAILS=NAME)
                self.assertNotIn("runs again", out)
                self.assertIn(f"container {NAME} is back, but the AmneziaWG server in it does not come up, and its clients have no VPN", out)
                c = self.get_state()[NAME]
                self.assertEqual((c["status"], c["policy"]), ("exited", "no"))
                self.assertIsNotNone(self.mark())

    def test_its_name_does_not_come_back(self):
        out, _ = self.go(pre=f'docker() {{ [ "$1 ${{3:-}}" != "rename {NAME}" ] || return 1; command docker "$@"; }}\n', AWG_UP="0")
        (old,) = [n for n in self.get_state() if "-app-" in n]
        self.assertIn(f"Now container {NAME} is stopped and is named {old}, its clients have no VPN: the panel tries to bring it back", out)
        with open(self.mark()) as f:
            self.assertEqual(json.load(f)["old"], old)

    def test_the_reason_is_said(self):
        """Что сказала последняя команда awg-quick, которая что-то сказала, — без уборки, заметок и рамки amneziawg-go."""
        bad = "[#] awg setconf awg0 /dev/fd/63\nLine unrecognized: `Jx=4'\nConfiguration parsing error\n"
        go = ("[#] ip link add awg0 type amneziawg\nError: Unknown device type.\n[!] Missing WireGuard kernel module. Falling back to slow userspace implementation.\n"
              "[#] amneziawg-go awg0\n┌──────┐\n│  Running amneziawg-go is not required  │\n|  https://github.com/…  │\n└──────┘\n")
        end = "[#] ip link delete dev awg0\nCannot find device\n"
        both = "Line unrecognized: `Jx=4' Configuration parsing error"
        for log, want in (("[#] ip link add awg0 type amneziawg\n" + bad + end, both), (go + bad + end, both), (bad, both),
                          (go + "[#] awg setconf awg0 /dev/fd/63\nUnable to modify interface: Invalid argument\n\n[#] ip -4 address add 10.8.1.0/24 dev awg0\n[#] ip link set up dev awg0\n" + end,
                           "Unable to modify interface: Invalid argument"),
                          (go + end, "running exit=0"), (go, "running exit=0"),
                          ("[#] x\n" + "y" * 300 + "\n", "y" * 200), ("[#] ip link add awg0\n", "running exit=0"), ("", "running exit=0")):
            with self.subTest(log[-60:]):
                write(os.path.join(self.data, "awg-new.log"), "running exit=0 \n" + log)
                self.assertEqual(self.run_sh(sh_fn("own_why") + "own_why\n")[0].stdout.strip(), want)
        out, _ = self.go(AWG_DOWN="sha256:new", QUICK_LOG=go + bad + end)
        self.assertIn(f"in the panel's container: {both} (see ", out)
        self.setUp()
        self.assertIn("in the panel's container: running exit=0 (see ", self.go(AWG_DOWN="sha256:new")[0])

    def test_why_the_container_did_not_start(self):
        """Порт занят: причина — в конце длинной фразы Docker, а не первые двести знаков её."""
        long = "created exit=128 failed to set up container networking: driver failed programming external connectivity on endpoint amnezia-awg2 (" + "08" * 32 + "): "
        for said, want in ((long + "failed to bind host port for 0.0.0.0:4711:172.17.0.2:4711/udp: address already in use\n",
                            "failed to bind host port for 0.0.0.0:4711:172.17.0.2:4711/udp: address already in use"),
                           ("exited exit=1 \n\n", "exited exit=1"), ("dead exit=1 " + "x" * 400, "dead exit=1 " + "x" * 188)):
            write(os.path.join(self.data, "awg-new.log"), said)
            self.assertEqual(self.run_sh(sh_fn("own_why") + "own_why\n")[0].stdout.strip(), want)

    def test_another_container_has_the_name_of_ours(self):
        """Рядом со старым amnezia-awg стоит остановленный amnezia-awg2 — с ключами внутри: неудавшийся перенос его удалял."""
        st = self.get_state()
        self.set_state({OLD: {**st[NAME]}, NAME: {"status": "exited", "policy": "no", "image": "sha256:his"}, "amnezia-dns": st["amnezia-dns"]}, {OLD: {"awg0.conf": p5.CONF}})
        was = self.get_state()
        out, ls = self.go(OLD)
        self.assertIn(f"WARN A container named {NAME} is there already: container {OLD} stays as it is\nrc=1", out)
        self.assertEqual(self.get_state(), was)
        self.assertFalse([x for x in ls if "compose" in x])

    def test_of_the_old_name(self):
        st = self.get_state()
        self.set_state({OLD: st[NAME], "amnezia-dns": st["amnezia-dns"]}, {OLD: {"awg0.conf": p5.CONF}})
        out, _ = self.go(OLD)
        self.assertIn(f"rc=0 AMN={NAME}", out)
        c = self.get_state()
        self.assertIn("amnezia-dns-net", c[NAME]["nets"])
        self.assertEqual(len([n for n in c if n.startswith(f"{OLD}-app-")]), 1)

    def test_no_keys_are_left_in_tmp(self):
        for env, rc in (({}, 0), ({"AWG_UP": "0"}, 1)):
            self.setUp()
            tmp = os.path.join(self.tmp, "t")
            os.makedirs(tmp)
            self.assertIn(f"rc={rc}", self.go(TMPDIR=tmp, **env)[0])
            self.assertEqual(os.listdir(tmp), [])

    def test_docker_does_not_join_it(self):
        """Отказ подключить к связи — не отказ: сервер запускается, подключит панель."""
        out, _ = self.go(CONNECT_FAILS="awgr-link")
        self.assertIn("rc=0", out)
        self.assertEqual(self.get_state()[NAME]["status"], "running")


# ============================================================================ перенос на хост и обратно
class MoveServerTest(p6._HostBase):
    """Контейнер → хост не удался: контейнер — назад той же дорогой, что и везде (до 6г — простой `docker start`)."""
    FNS = p5.UFW + BACK + DNS + sh_fn("host_server_back") + sh_fn("hooks_note") + sh_fn("move_server")

    def go(self, c=None, pre="", **env):
        shutil.rmtree(self.etc, True)
        write(self.mode_from, "container\n")
        self.set_state({"awg-router-net": {"status": "running"}, NAME: {"status": "running", "policy": "no", "mounts": ["/elsewhere"], "nets": ["bridge", "amnezia-dns-net"], **(c or {})},
                        "amnezia-dns": {"status": "exited", "nets": ["amnezia-dns-net"]}}, {NAME: {"awg0.conf": p5.CONF}})
        r, ls = self.run_sh(self.vars() + self.FNS + 'AMN_STOPPED=""\n' + pre + f'move_server {NAME}; echo "rc=$?"\n', **env)
        self.assertNotRegex(r.stderr, "command not found|unbound variable")
        return r.stdout, ls, self.get_state()

    def test_back_behind_the_closed_port(self):
        for env in ({"INSTALL_RC": "1"}, {"RENAME_FAILS": NAME}):
            with self.subTest(env):
                out, ls, c = self.go(**env)
                self.assertIn("rc=1", out)
                self.assertEqual((c[NAME]["status"], c[NAME]["policy"]), ("running", "no"))
                self.assertIn(BackTest.LEAVE, ls)
                self.assertNotIn(f"docker start {NAME}", ls)
                self.assertNotIn("no VPN", out)

    def test_did_not_start_is_said(self):
        for env in ({"INSTALL_RC": "1"}, {"RENAME_FAILS": NAME}):
            out, _, c = self.go(**env, START_FAILS=NAME)
            self.assertIn(f"WARN Container {NAME} is back, but the AmneziaWG server in it does not come up, and its clients have no VPN", out)
            self.assertEqual((c[NAME]["status"], c[NAME]["policy"]), ("exited", "no"))

    def test_its_name_does_not_come_back(self):
        out, ls, c = self.go(pre=f'docker() {{ [ "$1 ${{3:-}}" != "rename {NAME}" ] || return 1; command docker "$@"; }}\n', INSTALL_RC="1")
        (old,) = [n for n in c if "-moved-" in n]
        self.assertIn(f"To run it: docker rename {old} {NAME} && docker start {NAME}", out)
        self.assertNotIn(BackTest.LEAVE, ls)

    def test_switched_off_is_not_started(self):
        """Выключенный в панели: перенос не удался — он так и выключен, а не «снова работает» с открытым портом."""
        write(os.path.join(self.data, "awg-off.json"), json.dumps({"mode": "container", "name": NAME, "own": True}))
        out, ls, c = self.go({"status": "exited", "mounts": ["/lib/modules", self.srv]}, pre="AMN_STOPPED=off\n", INSTALL_RC="1")
        self.assertIn("rc=1", out)
        self.assertEqual((c[NAME]["status"], c[NAME]["policy"]), ("exited", "no"))

    def test_the_networks_are_written_down(self):
        """Человек удалит отложенный контейнер, как советует установщик, — сеть AmneziaDNS всё равно известна."""
        self.go()
        with open(os.path.join(self.data, "dns-nets")) as f:
            self.assertEqual(f.read(), "amnezia-dns-net\n")


class CutMoveTest(p6._HostBase):
    """Оборванный перенос на хост: следующий запуск возвращает контейнер — и говорит, если его сервер не поднялся."""

    def go(self, c, **env):
        shutil.rmtree(self.etc, True)
        write(self.env_file, "AWG_MODE=host\n")
        write(self.mode_from, f"container\n{NAME} always\n")
        self.set_state({"awg-router-net": {"status": "running"}, f"{NAME}-moved-20261230-101010": {"status": "exited", "policy": "no", "mounts": ["/elsewhere"], **c}})
        r, _ = self.run_sh(self.vars() + p5.UFW + sh_fn("conf_port") + sh_fn("recover_move") + p6.RECOVER + 'echo "MODE=$AWG_MODE"\n', **env)
        self.assertIn("MODE=container", r.stdout, r.stdout + r.stderr)
        return r.stdout, self.get_state().get(NAME)

    def test_said_as_it_is(self):
        out, c = self.go({})
        self.assertIn(f"OK A move of the AmneziaWG server from container {NAME} to the host was cut off: the server is in {NAME} again", out)
        self.assertEqual(c["status"], "running")
        out, c = self.go({}, START_FAILS=NAME)
        self.assertIn(f"it is in {NAME} again, but the AmneziaWG server in it does not come up, and its clients have no VPN", out)
        self.assertNotIn("the server is in", out)

    def test_switched_off(self):
        write(os.path.join(self.data, "awg-off.json"), json.dumps({"mode": "container", "name": NAME, "own": True}))
        out, c = self.go({"mounts": ["/lib/modules", self.srv]})
        self.assertIn("switched off as in the panel", out)
        self.assertEqual(c["status"], "exited")

    def test_into_the_container_and_it_does_not_come_up(self):
        """И обратный перенос, оборванный после точки невозврата."""
        for env, down in (({}, False), ({"AWG_UP": "0"}, True)):
            shutil.rmtree(self.etc, True)
            write(os.path.join(self.tmp, "etc.moved-20261230-101010", "awg0.conf"), p6.HOST_CONF)
            write(self.mark, f"1\n{self.tmp}/etc.moved-20261230-101010\n")
            self.set_state({NAME: {"status": "exited", "policy": "no", "mounts": ["/lib/modules", self.srv]}})
            r, _ = self.run_sh(self.vars() + p6.RECOVER, **env)
            self.assertEqual("is in container amnezia-awg2 now, but the AmneziaWG server in it does not come up" in r.stdout, down, r.stdout + r.stderr)
            self.assertEqual(self.get_state()[NAME]["policy"], "always")


class MoveHostTest(p6._HostBase):
    SOCKS = {"status": "running", "labels": {"awg-router.socks-mode": "host"}}

    def go(self, c=None, pre="", **env):
        self.set_state(c or {})
        r, ls = self.run_sh(self.vars() + 'AMN=""; AMN_STOPPED=""; AWG_MODE=container\n' + p6.MOVE + pre + 'move_host; echo "rc=$? MODE=$AWG_MODE"\n', **env)
        self.assertNotRegex(r.stderr, "command not found|unbound variable")
        return r.stdout, ls, self.get_state()

    def test_failed_next_to_the_proxy(self):
        """Я13а.15: с прокси SOCKS5 режима хоста свой маршрутизатор перенос принимал за прежний и оставлял — следом уборка уносила службу WireGuard."""
        for label, gone in (("host", True), ("container", False)):
            out, ls, c = self.go({"awg-router-socks": {"status": "running", "labels": {"awg-router.socks-mode": label}}}, AWG_UP="0")
            self.assertIn("rc=1 MODE=host", out)
            self.assertEqual("docker rm -f awg-router-net" in ls, gone, label)
            self.assertIn("awg-router-socks", c)

    def test_then_nothing_else_goes(self):
        """И сама уборка режима хоста после этого ничего не находит."""
        blk = block('if [ "$AWG_MODE" = host ] && has_1270 "$DIR" container; then')
        pre = ('router_down() { echo ROUTER_DOWN; }; app_autostart_back() { :; }\n'
               'own_session() { case "$*" in *app.linkup*) docker create --name awg-router-net img >/dev/null; echo "{}" >"$DIR/data/link.json" ;; esac; "$@"; }\n')
        self.set_state({"awg-router-socks": self.SOCKS})
        r, ls = self.run_sh(self.vars() + 'AMN=""; AMN_STOPPED=""; AWG_MODE=container\n' + p6.MOVE + pre + "move_host || true\n" + blk, AWG_UP="0")
        self.assertIn("docker create --name awg-router-net img", ls)
        self.assertNotIn("ROUTER_DOWN", r.stdout, r.stdout + r.stderr)
        self.assertFalse([x for x in ls if "app.leave --free" in x])

    def test_the_guard_is_closed_before_the_container(self):
        g = os.path.join(self.srv, "awgr-guard-awg0.nft")
        out, _, _ = self.go(pre=f'router_up() {{ return 1; }}\ndocker() {{ [ "$1" != create ] || cp "{g}" "$DIR/at-create"; command docker "$@"; }}\n')
        self.assertIn("rc=0", out)
        with open(os.path.join(self.tmp, "at-create")) as f:
            self.assertEqual(f.read(), "# awgr-guard iface=awg0\n")

    def test_the_folder_was_not_copied(self):
        """Копия папки хоста не вышла (нет места в /tmp) — сервер хоста не останавливается."""
        out, ls, _ = self.go(pre="cp() { return 1; }\n")
        self.assertIn("the AmneziaWG server stays on the host\nrc=1 MODE=host", out)
        self.assertFalse([x for x in ls if x.startswith("systemctl") or "compose" in x], ls)
        self.assertEqual(self.env_mode(), "host")

    def test_why_it_did_not_come_up(self):
        out, _, _ = self.go(AWG_UP="0", QUICK_LOG="[#] ip link add awg0\nUnable to modify interface: Invalid argument\n[#] ip link delete dev awg0\n")
        self.assertIn("in the panel's container: Unable to modify interface: Invalid argument (see ", out)

    def test_with_the_dns_of_its_clients(self):
        """Я8б.09: контейнер приложения → хост → свой: сеть AmneziaDNS — от отложенного контейнера или из записки, до первого запуска."""
        dns = {"amnezia-dns": {"status": "running", "nets": ["amnezia-dns-net"]}}
        kept = {"status": "exited", "nets": ["bridge", "amnezia-dns-net"]}
        for c, note, want in (({**dns, f"{NAME}-moved-20261230-101010": kept}, "", True), ({**dns, f"{OLD}-moved-20261230-101010": kept}, "", True),
                              ({**dns, f"{OLD}-app-20261230-101010": kept}, "", True), (dns, "amnezia-dns-net\n", True), (dns, "", False), ({}, "amnezia-dns-net\n", False),
                              ({**dns, f"{NAME}-old-20261230-101010": kept}, "", False), (dns, "other-net\n", False)):
            with self.subTest(c=list(c), note=note):
                self.setUp()
                write(os.path.join(self.data, "dns-nets"), note)
                out, ls, st = self.go(c, pre='trap \'echo "then: ${#EXTRA_NETS[@]} $SRV_POLICY"\' EXIT\n')
                self.assertIn("rc=0", out)
                self.assertIn("then: 0 always", out)                          # следующему контейнеру (вход, новый сервер) — ничего от этого
                self.assertEqual("amnezia-dns-net" in st[NAME]["nets"], want, ls)
                if want:
                    self.assertLess(ls.index(f"docker network connect amnezia-dns-net {NAME}"), ls.index(f"docker start {NAME}"))


class DnsNetsTest(p5._DnsBase):
    """Я8б.09, Я14.08: сеть AmneziaDNS, в которой должен быть свой контейнер, — и старое имя, и «-moved-», и когда отложенного уже нет."""
    HEAL = 'AWG_MODE=container; AMN=amnezia-awg2\nheal_dns_nets\n'

    def heal(self, left=None, nets=("bridge", "awgr-link"), dns=True, own=True):
        st = {NAME: {"status": "running", "mounts": ["/lib/modules", self.srv if own else "/x"], "nets": list(nets)}}
        if dns:
            st["amnezia-dns"] = {"status": "running", "nets": ["amnezia-dns-net"]}
        if left:
            st[left] = {"status": "exited", "nets": ["bridge", "amnezia-dns-net"]}
        self.set_state(st)
        r, _ = self.run_sh(self.FUNCS + sh_fn("heal_dns_nets") + self.HEAL)
        self.assertNotRegex(r.stderr, "command not found|unbound variable")
        return "amnezia-dns-net" in self.get_state()[NAME]["nets"]

    def note(self):
        try:
            with open(os.path.join(self.data, "dns-nets")) as f:
                return f.read()
        except FileNotFoundError:
            return None

    def test_left_behind_by_any_move(self):
        for left in (APP, APP1, f"{NAME}-moved-20261209-023746", f"{OLD}-moved-20261209-023746"):
            self.assertTrue(self.heal(left), left)
        for left in (f"{NAME}-old-20261209-023746", f"{NAME}-empty-20261209-023746", "amnezia-awg3-app-20261209-023746", None):
            if self.note():
                os.remove(os.path.join(self.data, "dns-nets"))
            self.assertFalse(self.heal(left), left)
            self.assertIsNone(self.note())

    def test_remembered(self):
        """Копию удалили, как советует установщик («when everything works: docker rm …»), — следующий контейнер всё равно в этой сети."""
        self.assertTrue(self.heal(APP))
        self.assertEqual(self.note(), "amnezia-dns-net\n")
        self.assertTrue(self.heal(None))
        self.assertFalse(self.heal(None, dns=False))                          # AmneziaDNS удалили — подключать не к чему
        self.assertEqual(self.note(), "amnezia-dns-net\n")                    # а записка цела
        self.assertFalse(self.heal(APP, own=False))                           # контейнер не панелью — его сети не трогаются
        write(os.path.join(self.data, "dns-nets"), "shop\n")                  # сеть с этим именем теперь чужая
        self.set_state({NAME: {"status": "running", "mounts": [self.srv], "nets": ["bridge"]}, "shop-db": {"status": "running", "nets": ["shop"]}})
        r, _ = self.run_sh(self.FUNCS + sh_fn("heal_dns_nets") + self.HEAL)
        self.assertEqual(self.get_state()[NAME]["nets"], ["bridge"])

    def test_a_switched_off_one_made_again(self):
        """Выключенный сервер обновление тоже делает заново: сеть — его самого, записки ещё нет."""
        self.set_state({NAME: {"status": "exited", "policy": "no", "mounts": [self.srv], "nets": ["bridge", "amnezia-dns-net"], "image": "sha256:old", "ports": {"51820/udp": "51820"}},
                        "amnezia-dns": {"status": "running", "nets": ["amnezia-dns-net"]}})
        write(os.path.join(self.srv, "awg0.conf"), p5.CONF)
        r, ls = self.run_sh(self.FUNCS + "saved_port() { echo 51820; }\n" + sh_fn("refresh_off_server") + f'refresh_off_server {NAME} sha256:old; echo "nets=[${{EXTRA_NETS[*]}}]"\n')
        self.assertNotRegex(r.stderr, "command not found|unbound variable")
        new = [x for x in ls if x.startswith("docker network connect amnezia-dns-net")]
        self.assertEqual(len(new), 1, r.stdout + r.stderr + "\n".join(ls))

    def test_what_it_is_in_already_is_written_down(self):
        self.assertTrue(self.heal(None, nets=("bridge", "awgr-link", "amnezia-dns-net")))
        self.assertEqual(self.note(), "amnezia-dns-net\n")

    def test_every_way_our_container_is_made(self):
        for fn in ("refresh_own_server", "refresh_off_server", "move_host"):
            self.assertIn("mapfile -t EXTRA_NETS < <(dns_nets_all", sh_fn(fn), fn)
        self.assertIn("mapfile -t EXTRA_NETS < <(dns_nets_all", block('if [ "$INSTALL_AWG" = container ]; then'))
        self.assertNotRegex(p5.SH.replace(sh_fn("dns_nets_all"), ""), r"\$\(app_left\)")


# ============================================================================ «работает» — спросив (Я8а.20, Я13а.16)
class RefreshTest(p5._DnsBase):
    def go(self, **env):
        self.set_state({NAME: {"status": "running", "policy": "always", "mounts": ["/lib/modules", self.srv], "image": "sha256:old", "ports": {"51820/udp": "51820"}}})
        r, ls = self.run_sh(self.FUNCS + sh_fn("refresh_own_server") + 'AWG_MODE=container; INSTALL_AWG=""; AMN=amnezia-awg2; KEEP_SRV_IMAGE=0\nrefresh_own_server\n', **env)
        self.assertNotRegex(r.stderr, "command not found|unbound variable")
        return r.stdout, self.get_state()

    def test_it_lay_before_the_update(self):
        log = "[#] ip link add awg0\nUnable to modify interface: Invalid argument\n[#] ip link delete dev awg0\n"
        out, c = self.go(AWG_DOWN="sha256:old sha256:new", QUICK_LOG=log)
        self.assertIn("WARN The AmneziaWG server did not work before this update either, and its clients have no VPN: Unable to modify interface: Invalid argument (see ", out)
        self.assertNotIn("running again", out)
        self.assertEqual((c[NAME]["image"], c[NAME]["status"], c[NAME]["policy"]), ("sha256:old", "running", "always"))

    def test_only_the_new_one_lies(self):
        out, c = self.go(AWG_DOWN="sha256:new")
        self.assertIn("the old one is running again", out)
        self.assertEqual(c[NAME]["image"], "sha256:old")

    def test_neither_comes_back(self):
        """Прежний работал, а вернувшись — нет: не «running again»."""
        n = os.path.join(self.tmp, "stopped")
        pre = f'docker() {{ [ "$1" != stop ] || touch "{n}"; if [ "$1" = exec ] && [ -e "{n}" ]; then return 1; fi; command docker "$@"; }}\n'
        self.FUNCS = type(self).FUNCS + pre
        out, _ = self.go()
        self.assertIn("did not come up, and neither does the old one — no VPN for its clients", out)

    def test_the_new_one_heals_it(self):
        out, c = self.go(AWG_DOWN="sha256:old")
        self.assertIn("OK AmneziaWG runs on the new image", out)
        self.assertEqual(c[NAME]["image"], "sha256:new")

    def test_could_not_rename(self):
        out, c = self.go(RENAME_FAILS=NAME)
        self.assertIn("it keeps the old image", out)
        self.assertEqual((c[NAME]["status"], c[NAME]["policy"]), ("running", "always"))
        self.assertFalse(os.path.exists(os.path.join(self.data, "port-change.json")))

    def test_a_kept_server_made_again(self):
        """Установка с сохранёнными ключами: «is running» — только когда сервер поднялся."""
        body = self.FUNCS + "taken_nets() { :; }\nINSTALL_AWG=container; AWG_OFF_NEW=0; AWG_PORT=51820\n" + block('if [ "$INSTALL_AWG" = container ]; then')
        for env, want, no in (({}, "OK AmneziaWG is running", "did not come up"),
                              ({"AWG_UP": "0", "QUICK_LOG": "[#] x\nbad\n"}, "runs, but the AmneziaWG server in it did not come up: bad", "AmneziaWG is running")):
            self.set_state({})
            r, _ = self.run_sh(body, **env)
            self.assertIn(want, r.stdout, r.stderr)
            self.assertNotIn(no, r.stdout)
            self.assertNotRegex(r.stderr, "command not found|unbound variable")


# ============================================================================ откат и удаление
class RollbackWordsTest(p5.Shell):
    """Я14.24: в режиме хоста контейнера AmneziaWG нет — и слова не о нём."""

    def go(self, rc, **c):
        write(os.path.join(self.data, "link.json"), "{}") if c.pop("link", 0) else None
        self.set_state({k: v for k, v in c.items()})
        fns = "docker_up() { :; }; start_daemon() { :; }; old_images() { :; }; keep_output() { :; }; ip() { return 1; }; iptables() { return 1; }; nft() { return 1; }\n" + sh_fn("link_mine") + sh_fn("has_1270") + sh_fn("leave_router")
        run = f'docker() {{ case "$*" in *"app.leave") return {rc} ;; esac; command docker "$@"; }}\nsetsid() {{ shift; "$@"; }}\n'
        r, _ = self.run_sh(f'cd "{self.tmp}"\n' + fns + run + f'leave_router "{self.tmp}" 1.26.0 "{self.tmp}"; echo "rc=$?"\n')
        return r.stdout + r.stderr

    def test_by_the_place(self):
        socks = lambda m: {"awg-router-socks": {"status": "running", "labels": {"awg-router.socks-mode": m}}}  # noqa: E731
        host, cont = "Taking what version 1.26.0 doesn't know off the host", "Moving the clients' routing back into the AmneziaWG container"
        for c, want, no in ((socks("host"), host, cont), (socks("container"), cont, host), ({"awg-router-net": {"status": "running"}}, cont, host)):
            self.assertIn(want, self.go(0, **c))
            out = self.go(3, **c)
            self.assertIn("rc=1", out)
            self.assertNotIn(no.split(" (")[0], out)
            self.assertIn("Could not take what version 1.26.0 doesn't know off the host: nothing was rolled back" if want == host else
                          "Could not move the routing back into the AmneziaWG container: nothing was rolled back", out)


class KeepTest(ya6b.only(rm.UninstallFlowTest, "_U")):
    # «enable --now» отвечает 0 и про службу, которая не поднялась (systemd 255, стенд)
    DOWN = 'systemctl() { [ "$1" != is-active ]; }\n'
    SAID = ("but it does not run, and its clients have no VPN.%s\n    To start it: systemctl enable --now awg-quick@awg0 (why it does not: "
            "journalctl -u awg-quick@awg0)\nDone.")

    def test_the_server_did_not_start(self):
        """Я13б.01: «убрать» оборвалось, теперь «оставить», а сервер не запускается: «keeps running» не пишется, отметка — для следующей команды."""
        mark = self.touch("etc", "amnezia", "amneziawg", "awgr-uninstall-stop", text="")
        r, _ = self.flow("yes,1,1", host=True, extra=self.DOWN)
        self.assertIn("rc=0", r.stdout, r.stdout + r.stderr)
        self.assertTrue(os.path.exists(mark))
        self.assertNotIn("keeps running", r.stdout)
        self.assertNotIn("runs again", r.stdout)
        self.assertIn(self.SAID % " An uninstall cut off earlier had stopped it.", r.stdout)

    def test_it_does_not_run_anyway(self):
        """Отметки нет, а служба лежит (остановлена руками, не поднялась): сказать и это; интерфейс, поднятый без службы, — работает."""
        r, _ = self.flow("yes,1,1", host=True, extra=self.DOWN)
        self.assertIn(self.SAID % "", r.stdout)
        self.assertNotIn("keeps running", r.stdout)
        r, _ = self.flow("yes,1,1", host=True, extra=self.DOWN + "ip() { :; }\n")
        self.assertIn("Done. The AmneziaWG server keeps running on the host", r.stdout)
        self.assertNotIn("no VPN", r.stdout)

    def test_started(self):
        mark = self.touch("etc", "amnezia", "amneziawg", "awgr-uninstall-stop", text="")
        r, log = self.flow("yes,1,1", host=True)
        self.assertFalse(os.path.exists(mark))
        self.assertTrue([x for x in log if "systemctl enable --now awg-quick@awg0" in x], log)
        self.assertIn("runs again", r.stdout)
        self.assertIn("Done. The AmneziaWG server keeps running on the host", r.stdout)
        self.assertNotIn("no VPN", r.stdout)

    def test_switched_off_and_does_not_start(self):
        """Выключенный в панели удаление включает; не поднялся — так и сказать, а запись оставить."""
        with tempfile.TemporaryDirectory() as d, mock.patch.object(system, "AWG_OFF", os.path.join(d, "awg-off.json")), mock.patch.object(config, "DATA_DIR", d):
            for rc in (0, 3):
                system.awg_off_save({"mode": "host", "unit": "awg-quick@awg0"})
                with mock.patch.object(system.HostTarget, "native", lambda s, cmd, **kw: subprocess.CompletedProcess(cmd, rc if "is-active" in cmd else 0, "", "")):
                    (line,) = system.awg_on_left()
                self.assertEqual((") started:" in line, "could not be started" in line, bool(system.awg_off_load())), (not rc, bool(rc), bool(rc)), line)

    def test_stopped_by_hand(self):
        """Остановленный человеком удаление не запускает — и не говорит, что он работает."""
        for st, want in (("exited", "stays stopped (to start it: docker start amnezia-awg2)"), ("running", "keeps running")):
            r, _ = self.flow("yes,1", extra=f'docker() {{ case "$*" in *"State.Status"*) echo {st} ;; *) command docker "$@" ;; esac; }}\n')
            self.assertIn(f"Done. The AmneziaWG server {want}; its keys and clients are in", r.stdout, r.stderr)


if __name__ == "__main__":
    unittest.main()

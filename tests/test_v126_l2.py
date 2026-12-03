"""1.26.0, исправления по проверке Л (этап 2 — «не работает» и «работает хуже») и тесты установщика, обновления,
сервера AWG и копий: по классу на находку, каждый тест падает без своего исправления.
python3 -m unittest tests.test_v126_l2"""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)


def read(*path):
    with open(os.path.join(ROOT, *path), encoding="utf-8") as f:
        return f.read()


def sh_fn(text, name):
    """Функция оболочки из install.sh целиком (от `name() {` до первой строки `}`)."""
    a = text.index(name + "() {")
    return text[a:text.index("\n}\n", a) + 3]


@unittest.skipUnless(shutil.which("flock") and shutil.which("bash"), "needs flock and bash")
class InstallerLockTest(unittest.TestCase):
    """Л5.04: два установщика сразу (две консоли, консоль во время обновления из панели) пересоздавали одни и те же
    контейнеры, и оба могли кончиться «Failed to start» без панели. Второй останавливается сразу, до скачивания."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.lock = os.path.join(self.d, "install.lock")
        self.sh = read("install.sh")
        self.fn = sh_fn(self.sh, "install_lock")
        self.env = {**os.environ, "AWGR_LOCK": self.lock}
        self.env.pop("AWGR_LOCKED", None)

    def bash(self, body, **kw):
        return subprocess.Popen(["bash", "-uo", "pipefail", "-c", f'INSTALL_LOCK="{self.lock}"\n' + self.fn + body],
                                env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **kw)

    def wait_lock(self):
        for _ in range(100):
            if os.path.exists(self.lock) and open(self.lock).read().strip():
                return
            time.sleep(0.05)
        self.fail("the first installer did not take the lock")

    def test_second_installer_stops(self):
        first = self.bash('install_lock; echo first; sleep 5; true')
        self.addCleanup(first.kill)
        self.wait_lock()
        second = self.bash('install_lock; echo SECOND-RAN')
        out, err = second.communicate(timeout=30)
        self.assertEqual(second.returncode, 1)
        self.assertNotIn("SECOND-RAN", out)
        self.assertIn("Another AWG Router installer is running", err)
        first.kill()
        first.wait()
        third = self.bash('install_lock; echo THIRD-RAN')           # первый кончился — можно снова
        out, _ = third.communicate(timeout=30)
        self.assertIn("THIRD-RAN", out)

    def test_lock_goes_over_exec(self):
        """Скачавший код установщик делает exec скачанного: тот же процесс держит замок, второй — нет."""
        child = 'INSTALL_LOCK="' + self.lock + '"\n' + self.fn + 'install_lock; echo AFTER-EXEC; sleep 5; true'
        with open(os.path.join(self.d, "child.sh"), "w") as f:
            f.write(child)
        first = self.bash(f'install_lock; exec bash "{self.d}/child.sh"')
        self.addCleanup(first.kill)
        line = first.stdout.readline()
        self.assertEqual(line.strip(), "AFTER-EXEC")
        second = self.bash('install_lock; echo SECOND-RAN')
        out, err = second.communicate(timeout=30)
        self.assertNotIn("SECOND-RAN", out)
        self.assertIn("Another AWG Router installer is running", err)

    def test_descriptor_left_in_a_daemon_does_not_block(self):
        """Без systemd служба, запущенная прошлым установщиком (dockerd), держит унаследованный замок: это не
        установщик — обновление идёт."""
        holder = subprocess.Popen(["flock", self.lock, "sleep", "5"])
        self.addCleanup(holder.kill)
        time.sleep(0.3)
        with open(self.lock, "w") as f:
            f.write("999999\n")                                     # номер давно завершившегося установщика
        r = self.bash('install_lock; echo RAN')
        out, _ = r.communicate(timeout=30)
        self.assertIn("RAN", out)

    def test_taken_before_download(self):
        """Замок — до fetch_code в блоке скачивания и до любых изменений при запуске из папки."""
        a = self.sh.index("# Started from a pipe (curl | bash)")
        block = self.sh[a:self.sh.index("\n}\n", a)]
        self.assertLess(block.index("install_lock"), block.index('fetch_code "$_target"'))
        main = self.sh.index('[ "$(id -u)" = 0 ] || die "Run as root')
        self.assertLess(main, self.sh.index("install_lock\n", main))
        self.assertLess(self.sh.index("install_lock\n", main), self.sh.index('if [ "$KERNEL_ONLY" = 1 ]'))
        self.assertLess(self.sh.index("install_lock\n", main), self.sh.index('if [ "$UNINSTALL" = 1 ]'))


class PanelRollbackTest(unittest.TestCase):
    """Л5.06: новая панель за 5 минут не запустилась — установщик возвращает прежний образ и запускает его; без этого
    сервер оставался без панели, бота и выходов."""

    def run_start(self, old_id, status=False):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        os.makedirs(os.path.join(d, "data"))
        sh = read("install.sh")
        a = sh.index('step "Starting"')
        part = sh[a:sh.index("# The previous panel image is not used any more", a)]
        log = os.path.join(d, "docker.log")
        stubs = (f'DIR="{d}"; IMAGE=awg-router:latest; NAME=awg-router; OLD_IMAGE_ID="{old_id}"; LOG="{log}"\n'
                 'step() { echo "STEP $1"; }; warn() { echo "WARN $1"; }; die() { echo "DIE $1"; exit 1; }\n'
                 'seq() { echo 1; }; sleep() { :; }\n'
                 'docker() { echo "docker $*" >> "$LOG"; [ "$1 $2" = "image inspect" ] && echo sha256:new; return 0; }\n')
        if status:
            stubs += f'docker() {{ echo "docker $*" >> "$LOG"; touch "{d}/data/status.json"; }}\n'
        r = subprocess.run(["bash", "-uo", "pipefail", "-c", stubs + part], capture_output=True, text=True, timeout=30)
        with open(log) as f:
            return r.stdout, f.read()

    def test_previous_panel_is_started_again(self):
        out, log = self.run_start("sha256:old")
        self.assertIn("docker tag sha256:old awg-router:latest", log)
        self.assertEqual(log.count("docker compose up -d --no-build --force-recreate"), 2)
        self.assertIn("WARN The new panel did not start: the previous one is started again", out)
        self.assertIn("DIE The panel did not start", out)

    def test_nothing_to_go_back_to(self):
        for old in ("", "sha256:new"):                  # новая установка; образ не менялся
            out, log = self.run_start(old)
            self.assertNotIn("docker tag", log)
            self.assertEqual(log.count("compose up"), 1)
            self.assertIn("DIE The panel did not start", out)

    def test_started_panel_is_kept(self):
        out, log = self.run_start("sha256:old", status=True)
        self.assertNotIn("docker tag", log)
        self.assertNotIn("DIE", out)


class EnsureNftTest(unittest.TestCase):
    """Л5.09: служба nftables, включённая вместе с пакетом, выключается (не останавливается): её `flush ruleset` при
    загрузке и при обновлении пакета стирал бы все правила, NAT клиентов тоже."""

    def run_nft(self, have_nft=False, enabled=True):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        b = os.path.join(d, "bin")
        os.makedirs(b)
        log = os.path.join(d, "log")
        with open(os.path.join(b, "systemctl"), "w") as f:
            f.write(f'#!/bin/sh\necho "systemctl $*" >> "{log}"\n'
                    f'[ "$1" = is-enabled ] && exit {0 if enabled else 1}\nexit 0\n')
        os.chmod(os.path.join(b, "systemctl"), 0o755)
        if have_nft:
            with open(os.path.join(b, "nft"), "w") as f:
                f.write("#!/bin/sh\nexit 0\n")
            os.chmod(os.path.join(b, "nft"), 0o755)
        stubs = (f'apt_install() {{ echo "apt_install $*" >> "{log}"; printf "#!/bin/sh\\nexit 0\\n" > "{b}/nft"; '
                 f'chmod +x "{b}/nft"; }}\n')
        script = stubs + sh_fn(read("install.sh"), "ensure_nft") + 'ensure_nft; echo "rc=$?"\n'
        env = {**os.environ, "PATH": f"{b}:/usr/bin:/bin"}
        r = subprocess.run(["bash", "-uo", "pipefail", "-c", script], env=env, capture_output=True, text=True,
                           timeout=30)
        try:
            with open(log) as f:
                calls = f.read()
        except OSError:
            calls = ""
        return r.stdout, calls

    def test_enabled_service_is_disabled_not_stopped(self):
        out, calls = self.run_nft()
        self.assertIn("rc=0", out)
        self.assertIn("apt_install nftables", calls)
        self.assertIn("systemctl disable nftables", calls)
        self.assertNotIn("stop", calls)

    def test_disabled_service_is_left(self):
        out, calls = self.run_nft(enabled=False)
        self.assertNotIn("systemctl disable", calls)
        self.assertIn("rc=0", out)

    def test_nft_present_touches_nothing(self):
        out, calls = self.run_nft(have_nft=True)
        self.assertEqual(calls, "")
        self.assertIn("rc=0", out)


class UninstallMainTest(unittest.TestCase):
    """Л5.10: удаление панели снимает её правила с сервера AWG, её адреса и файл проверки Let's Encrypt в веб-сервере
    (без этого у оставленного сервера трафик клиентов в бывшие выходы не шёл и скорость оставалась ограниченной)."""

    def run_main(self, discover):
        import contextlib
        import io
        from unittest import mock
        from app import uninstall
        eng = mock.Mock()
        eng.remove_own_addrs.return_value = ["198.51.100.7"]
        out = io.StringIO()
        with mock.patch.object(uninstall.webfront, "remove") as web, \
                mock.patch.object(uninstall, "Engine", return_value=eng), \
                mock.patch.object(uninstall, "Store"), \
                mock.patch.object(uninstall.system, "discover", side_effect=discover), \
                contextlib.redirect_stdout(out):
            rc = uninstall.main()
        return rc, out.getvalue(), web, eng

    def test_everything_is_removed(self):
        from unittest import mock
        t = mock.Mock(exists=True, conf_path="/x/awg0.conf")
        t.name = "amnezia-awg2"
        t.read_file.return_value = ""
        rc, out, web, eng = self.run_main(lambda: t)
        self.assertEqual(rc, 0)
        web.assert_called_once_with()
        eng.remove_own_addrs.assert_called_once_with()
        eng.teardown.assert_called_once_with()
        self.assertIn("Routing rules removed from amnezia-awg2", out)
        self.assertIn("Removed the panel's server addresses: 198.51.100.7", out)

    def test_no_server_still_removes_addresses_and_file(self):
        def gone():
            raise RuntimeError("no server")
        rc, out, web, eng = self.run_main(gone)
        self.assertEqual(rc, 0)
        web.assert_called_once_with()
        eng.remove_own_addrs.assert_called_once_with()
        eng.teardown.assert_not_called()


class PortMarkTest(unittest.TestCase):
    """Л0.01: отметку смены порта (data/port-change.json) записать нельзя — смены нет: без отметки обрыв посреди смены
    оставлял сервер выключенным навсегда (панель не знала, какой контейнер вернуть)."""

    def run_change(self, mark_fails):
        from unittest import mock
        from app import system
        from tests import test_v122
        info = test_v122.ContainerPortTest.INFO
        calls = []

        def api(method, path, timeout=10, body=None):
            calls.append((method, path.split("?")[0]))
            if path.startswith("/containers/create"):
                return {"Id": "new1"}
            return {}
        real_open = os.open

        def bad_open(path, *a, **kw):
            if str(path).endswith("port-change.json.tmp"):
                raise OSError(28, "No space left on device")
            return real_open(path, *a, **kw)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with mock.patch.object(system, "docker_api", api), mock.patch.object(system, "docker_get", lambda p: info), \
                mock.patch.object(system, "_wait_iface", lambda n, i: True), \
                mock.patch.object(system.config, "DATA_DIR", d), \
                mock.patch.object(system.os, "open", bad_open if mark_fails else real_open):
            try:
                system.recreate_with_port("amnezia-awg2", "/opt/amnezia/awg", "awg0", 2098, 40000, "OLD CONF")
                return None, calls
            except system.SysError as e:
                return e, calls

    def test_no_mark_no_change(self):
        err, calls = self.run_change(True)
        self.assertEqual(err.msg.key, "srv.port_mark")
        self.assertIn("No space left", err.msg.p["error"])
        paths = [p for _, p in calls]
        for step in ("/containers/amnezia-awg2/update", "/containers/amnezia-awg2/stop",
                     "/containers/amnezia-awg2/rename", "/containers/create"):
            self.assertNotIn(step, paths)                       # контейнер не трогали
        self.assertIn(("PUT", "/containers/amnezia-awg2/archive"), calls)      # прежний конфиг обратно

    def test_with_mark_the_change_goes_on(self):
        err, calls = self.run_change(False)
        self.assertIsNone(err)
        self.assertIn(("POST", "/containers/amnezia-awg2/stop"), calls)

    def test_error_at_the_port_field(self):
        from unittest import mock
        from app import system, users
        from app.api import server as api_server

        class T:
            kind, conf_path, clients_table_path = "container", "/c/awg0.conf", "/c/clientsTable"
            files = {"/c/awg0.conf": "OLD"}

            def read_file(self, p):
                return self.files.get(p)

            def write_file(self, p, text, mode=0o600):
                self.files[p] = text

            def change_port(self, a, b, old):
                raise system.SysError(system.Msg("srv.port_mark", error="[Errno 28] No space left on device"))
        sm = users.ServerManager.__new__(users.ServerManager)
        sm.e = mock.Mock()
        sc = mock.Mock()
        sc.render.return_value = "NEW"
        with self.assertRaises(users.UserError) as cm:
            sm._write(T(), sc, None, restart=True, port=(2098, 40000))
        self.assertEqual(cm.exception.msg.key, "srv.port_mark")
        self.assertEqual(api_server.server_field(cm.exception.msg), "port")


class PortCutBeforeStopTest(unittest.TestCase):
    """Л4.07: смену порта оборвали сразу после «без автозапуска», до остановки (панель упала) — прежний контейнер так и
    работает, но в нём уже конфиг с новым портом. Панель после перезапуска стирала отметку: выдавала конфиги с портом,
    которого Docker не открывает, а после перезагрузки сервер не поднимался. Теперь — прежний конфиг и автозапуск."""

    def setUp(self):
        from app import system
        system._port_mark(None)
        system.undone.clear()
        self.addCleanup(system._port_mark, None)
        self.addCleanup(system.undone.clear)

    def discover(self, info, mark, installing=False, app_saved=None, get_fails=False):
        from unittest import mock
        from app import config, selfupdate, system
        system._port_mark(mark)
        calls = []

        def api(method, path, timeout=10, body=None):
            calls.append((method, path.split("?")[0], body))
            return {}

        def get(path):
            if get_fails:
                raise system.SysError("docker is not answering")
            return info
        with mock.patch.object(config, "AWG_MODE", "container"), mock.patch.object(config, "AWG_CONTAINER", ""), \
                mock.patch.object(system, "docker_containers", lambda: ["amnezia-awg2"]), \
                mock.patch.object(system, "docker_get", get), mock.patch.object(system, "docker_api", api), \
                mock.patch.object(system, "_app_saved", lambda: app_saved or {}), \
                mock.patch.object(system, "start_app_container", lambda: None), \
                mock.patch.object(selfupdate, "installer_running", lambda: installing), \
                mock.patch.object(system, "_container_target", lambda n: n):
            self.assertEqual(system.discover(), "amnezia-awg2")
        return calls, system._port_mark_get()

    MARK = {"old": "amnezia-awg2-old-20261203-101010", "dir": "/opt/amnezia/awg", "iface": "awg0", "conf": "OLD CONF",
            "id": "old-id", "policy": {"Name": "always"}}

    def test_same_container_gets_its_config_and_autostart_back(self):
        import io
        import tarfile
        from app import system
        calls, mark = self.discover({"Id": "old-id", "HostConfig": {"RestartPolicy": {"Name": "no"}}}, self.MARK)
        self.assertEqual([(m, p) for m, p, _ in calls],
                         [("PUT", "/containers/amnezia-awg2/archive"), ("POST", "/containers/amnezia-awg2/update")])
        with tarfile.open(fileobj=io.BytesIO(calls[0][2])) as tf:
            self.assertEqual(tf.extractfile("awg0.conf").read(), b"OLD CONF")
        self.assertEqual(calls[1][2], {"RestartPolicy": {"Name": "always"}})
        self.assertEqual(mark, {})
        self.assertEqual(system.undone, ["amnezia-awg2"])          # движок пишет событие

    def test_app_container_by_its_id(self):
        """Контейнеру приложения автозапуск выключает сама панель (Л10.01): прерванную смену видно только по Id, и
        возвращается его прежняя политика — та, что была до смены («no»)."""
        mk = {**self.MARK, "policy": {"Name": "no"}}
        calls, mark = self.discover({"Id": "old-id", "HostConfig": {"RestartPolicy": {"Name": "no"}}}, mk,
                                    app_saved={"amnezia-awg2": "always"})
        self.assertEqual([(m, p) for m, p, _ in calls],
                         [("PUT", "/containers/amnezia-awg2/archive"), ("POST", "/containers/amnezia-awg2/update")])
        self.assertEqual(calls[1][2], {"RestartPolicy": {"Name": "no"}})
        self.assertEqual(mark, {})

    def test_new_container_means_the_change_ended(self):
        calls, mark = self.discover({"Id": "new-id", "HostConfig": {"RestartPolicy": {"Name": "always"}}}, self.MARK)
        self.assertEqual(calls, [])
        self.assertEqual(mark, {})

    def test_installer_mark_without_id(self):
        """Обновление своего контейнера установщиком убили между «без автозапуска» и остановкой (Л4.07 доп. 1)."""
        mk = {"old": "amnezia-awg2-prev-20261203-101010"}
        calls, mark = self.discover({"Id": "x", "HostConfig": {"RestartPolicy": {"Name": "no"}}}, mk)
        self.assertEqual([(m, p, b) for m, p, b in calls],
                         [("POST", "/containers/amnezia-awg2/update", {"RestartPolicy": {"Name": "always"}})])
        self.assertEqual(mark, {})
        calls, mark = self.discover({"Id": "x", "HostConfig": {"RestartPolicy": {"Name": "always"}}}, mk)
        self.assertEqual(calls, [])                                   # автозапуск на месте — смена дошла
        self.assertEqual(mark, {})

    def test_left_alone(self):
        cases = {
            # установщик ещё меняет контейнер: отметка — его, автозапуск «no» — его шаг
            "работает установщик": dict(info={"Id": "old-id", "HostConfig": {"RestartPolicy": {"Name": "no"}}},
                                        installing=True),
            # контейнеру приложения автозапуск выключает сама панель (Л10.01)
            "контейнер приложения": dict(info={"Id": "x", "HostConfig": {"RestartPolicy": {"Name": "no"}}},
                                         mark={"old": "amnezia-awg2-old-20261203-101010"},
                                         app_saved={"amnezia-awg2": "always"}),
            "Docker не ответил": dict(info={}, get_fails=True),
        }
        for what, kw in cases.items():
            with self.subTest(what):
                mark_in = kw.pop("mark", self.MARK)
                calls, mark = self.discover(mark=mark_in, **kw)
                self.assertEqual([c for c in calls if c[1].endswith(("/update", "/archive"))], [])
                if what != "контейнер приложения":
                    self.assertEqual(mark, mark_in)                    # отметка остаётся

    def test_engine_tells(self):
        self.assertIn('Msg("ev.port_change_undone", name=system.undone.pop(0))', read("app", "engine", "__init__.py"))


class MaskingLimitsTest(unittest.TestCase):
    """Л4.05, Л4.08, Л4.16: значения маскировки, с которыми AmneziaWG не работает, — ошибка у поля, а не «сохранено»."""

    def err(self, params):
        from app import awgserver
        with self.assertRaises(awgserver.ServerConfError) as cm:
            awgserver.validate_params(params)
        return cm.exception.msg

    def test_jc_and_s_limits(self):
        from app import awgserver
        from app.api import server as api_server
        self.assertEqual(awgserver.validate_params({"Jc": "126", "S1": "65000", "S4": "65000"})["Jc"], "126")
        m = self.err({"Jc": "127"})                  # amneziawg-go: «Protocol error», новые конфиги не подключаются
        self.assertEqual((m.key, m.p), ("srv.int_max", {"key": "Jc", "max": 126}))
        self.assertEqual(api_server.server_field(m), "params.Jc")
        for k in ("S1", "S2", "S3", "S4"):           # пакет не помещается в UDP; S4 = 65535 роняет сервер
            m = self.err({k: "65001"})
            self.assertEqual((m.key, m.p), ("srv.int_max", {"key": k, "max": 65000}))
        self.assertEqual(self.err({"Jmin": "65536"}).key, "srv.bad_int")       # прочие — как раньше, до 65535
        self.assertEqual(awgserver.validate_params({"Jmin": "65"})["Jmin"], "65")

    def test_superscript_digit(self):
        """Л4.16: «²» — isdigit(), но int() его не берёт: ошибка у поля, а не 500."""
        for v in ("²", "1²", "٣", "１"):
            self.assertEqual(self.err({"S1": v}).key, "srv.bad_int", v)

    def test_tags_as_typed(self):
        from app import cps, checks
        for bad in ("<R 10>", "<B 0xaabb>", "<b 0xaabb><R 5>"):
            with self.assertRaises(cps.CPSError) as cm:
                cps.size(bad)
            self.assertEqual(cm.exception.msg.key, "srv.cps_tag", bad)
        for ok in ("<r 10>", "< b 0xaabb>", "<b 0xaabb><t><rc 4>"):
            cps.size(ok)
        from app.web import HTTPError
        with self.assertRaises(HTTPError) as cm:                      # своя маскировка клиента — та же проверка
            checks.cps_entry("custom", {"I1": "<R 10>"})
        self.assertEqual(cm.exception.detail.key, "srv.cps_tag")


class RestartRollbackTest(unittest.TestCase):
    """Л4.08: сервер не поднялся с новыми настройками — прежний конфиг обратно и ошибка (как у смены порта); раньше VPN не
    работал ни у кого, а панель перезапускала сервер по кругу."""

    def write(self, up):
        from unittest import mock
        from app import users

        class T:
            kind, conf_path, clients_table_path = "host", "/c/awg0.conf", "/c/clientsTable"

            def __init__(self):
                self.files = {"/c/awg0.conf": "OLD"}
                self.restarts = []

            def read_file(self, p):
                return self.files.get(p)

            def write_file(self, p, text, mode=0o600):
                self.files[p] = text

            def restart(self):
                self.restarts.append(self.files["/c/awg0.conf"])

            def stays_up(self):
                return up
        t = T()
        sm = users.ServerManager.__new__(users.ServerManager)
        sm.e = mock.Mock()
        sc = mock.Mock()
        sc.render.return_value = "NEW"
        try:
            sm._write(t, sc, None, restart=True)
            return None, t
        except users.UserError as e:
            return e.msg.key, t

    def test_bad_settings_put_back(self):
        err, t = self.write(up=False)
        self.assertEqual(err, "srv.restart_failed")
        self.assertEqual(t.files["/c/awg0.conf"], "OLD")
        self.assertEqual(t.restarts, ["NEW", "OLD"])                # и снова запущен с прежним

    def test_good_settings_stay(self):
        err, t = self.write(up=True)
        self.assertIsNone(err)
        self.assertEqual(t.files["/c/awg0.conf"], "NEW")
        self.assertEqual(t.restarts, ["NEW"])

    def test_stays_up_waits_for_the_interface_and_holds(self):
        from unittest import mock
        from app import system
        t = system.HostTarget.__new__(system.HostTarget)
        seq = iter([False, False, True, True])
        with mock.patch.object(system.HostTarget, "is_up", lambda self: next(seq)), \
                mock.patch.object(system.time, "sleep", lambda s: None):
            self.assertTrue(t.stays_up(secs=5, hold=0))
        seq = iter([True, False])                                   # поднялся и упал (S4 = 65535)
        with mock.patch.object(system.HostTarget, "is_up", lambda self: next(seq)), \
                mock.patch.object(system.time, "sleep", lambda s: None):
            self.assertFalse(t.stays_up(secs=5, hold=0))

    def test_container_asks_its_new_pid(self):
        from unittest import mock
        from app import system
        t = system.ContainerTarget("amnezia-awg2", 111, "awg0", "/opt/amnezia/awg/awg0.conf", "x")
        seen = []

        def run(cmd, **kw):
            seen.append(cmd)
            return mock.Mock(returncode=0)
        with mock.patch.object(system, "docker_get", lambda p: {"State": {"Pid": 222}}), \
                mock.patch.object(system, "run", run):
            self.assertTrue(t._iface_now())
        self.assertEqual(seen[0][:3], ["nsenter", "-t", "222"])


class SaveConfigTest(unittest.TestCase):
    """Л4.01: сервер на хосте с «SaveConfig = true» при каждой остановке переписывал конфиг тем, что работает, —
    пропадали выключенные клиенты, I1 и смена порта. Панель убирает строку, когда пишет конфиг, и говорит об этом."""
    CONF = ("[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.8.1.1/24\n"
            "ListenPort = 51820\nSaveConfig = true\n")

    def write(self, kind):
        from unittest import mock
        from app import awgserver, users

        class T:
            conf_path, clients_table_path = "/c/awg0.conf", "/c/clientsTable"

            def __init__(self):
                self.kind = kind
                self.files = {"/c/awg0.conf": SaveConfigTest.CONF}

            def read_file(self, p):
                return self.files.get(p)

            def write_file(self, p, text, mode=0o600):
                self.files[p] = text

            def restart(self):
                pass

            def stays_up(self):
                return True
        t = T()
        sm = users.ServerManager.__new__(users.ServerManager)
        sm.e = mock.Mock()
        sm._write(t, awgserver.parse(self.CONF), None, restart=True)
        return t.files["/c/awg0.conf"], [c.args[1].key for c in sm.e.event.call_args_list]

    def test_host_drops_it(self):
        conf, events = self.write("host")
        self.assertNotIn("SaveConfig", conf)
        self.assertIn("ListenPort = 51820", conf)
        self.assertEqual(events, ["ev.saveconfig_off"])

    def test_container_left_as_is(self):
        conf, events = self.write("container")
        self.assertIn("SaveConfig = true", conf)
        self.assertEqual(events, [])

    def test_false_kept_and_restore_drops_it(self):
        from app import awgserver
        sc = awgserver.parse(self.CONF.replace("true", "false"))
        self.assertFalse(awgserver.drop_save_config(sc))
        src = read("app", "api", "backup.py")
        self.assertIn('if t.kind == "host" and awgserver.drop_save_config(sc):', src)
        self.assertLess(src.index("awgserver.drop_save_config(sc)"), src.index("t.write_file(t.conf_path, sc.render())"))


class HostNatAfterFlushTest(unittest.TestCase):
    """Л1.05: после сброса всех правил на хосте (служба nftables, `nft flush ruleset`) панель возвращала свою таблицу, а
    NAT сервера AWG из его PostUp — нет: «Напрямую» не работало у всех клиентов, пока сервер не перезапустят."""

    def test_rules_from_post_up(self):
        from app import awgserver
        up, _ = awgserver.nat_hooks("10.8.1.0/24")
        rules = awgserver.hook_rules(awgserver.parse(f"[Interface]\nPostUp = {up}\n"), "awg0")
        self.assertEqual([c for _, c in rules], [
            "iptables -C FORWARD -i awg0 -j ACCEPT",
            "iptables -C FORWARD -o awg0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
            "iptables -t nat -C POSTROUTING -s 10.8.1.0/24 -o $(ip -4 route show default | awk '{print $5; exit}') "
            "-j MASQUERADE"])                       # «;» внутри awk в подстановке — не граница команды
        foreign = ("iptables -I FORWARD 1 -i %i -j ACCEPT && /usr/sbin/iptables -t nat -A POSTROUTING -o eth0 -j "
                   "MASQUERADE; sysctl -w net.ipv4.ip_forward=1; echo 'a;b'")
        rules = awgserver.hook_rules(awgserver.parse(f"[Interface]\nPostUp = {foreign}\n"), "awg0")
        self.assertEqual(rules, [("iptables -I FORWARD 1 -i awg0 -j ACCEPT", "iptables -C FORWARD -i awg0 -j ACCEPT"),
                                 ("/usr/sbin/iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE",
                                  "/usr/sbin/iptables -t nat -C POSTROUTING -o eth0 -j MASQUERADE")])

    def test_missing_rules_are_put_back_once(self):
        from unittest import mock
        from app import awgserver
        from app.engine import Engine
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        b = os.path.join(d, "bin")
        os.makedirs(b)
        # iptables: правила — строками в файле; -C есть ли, -A/-I добавить; ip — для подстановки адреса WAN
        with open(os.path.join(b, "iptables"), "w") as f:
            f.write('#!/usr/bin/env bash\nr=$(echo " $* " | sed -E "s/ -(A|I|C) / X /; s/ X ([A-Z]+) [0-9]+ / X \\1 /")\n'
                    f'case " $* " in *" -C "*) grep -qxF "$r" "{d}/rules"; exit $? ;; esac\n'
                    f'echo "$r" >> "{d}/rules"\n')
        with open(os.path.join(b, "ip"), "w") as f:
            f.write("#!/bin/sh\necho 'default via 192.0.2.1 dev eth0 proto static'\n")
        for n in ("iptables", "ip"):
            os.chmod(os.path.join(b, n), 0o755)
        up, _ = awgserver.nat_hooks("10.8.1.0/24")

        class T:
            kind, iface, conf_path = "host", "awg0", "/etc/amnezia/amneziawg/awg0.conf"

            def read_file(self, p):
                return f"[Interface]\nAddress = 10.8.1.1/24\nPostUp = {up}\n"

            def native(self, cmd, **kw):
                return subprocess.run(cmd, capture_output=True, text=True,
                                      env={**os.environ, "PATH": f"{b}:{os.environ['PATH']}"})
        e = Engine.__new__(Engine)
        e.event = mock.Mock()
        e._host_nat_back(T())
        with open(os.path.join(d, "rules")) as f:
            rules = f.read()
        self.assertIn(" -t nat X POSTROUTING -s 10.8.1.0/24 -o eth0 -j MASQUERADE ", rules)
        self.assertEqual(rules.count("\n"), 3)
        self.assertEqual(e.event.call_args.args[1].key, "ev.host_nat_back")
        self.assertEqual(e.event.call_args.args[1].p, {"n": 3})
        e.event.reset_mock()
        e._host_nat_back(T())                                         # всё на месте — ничего не добавляет
        with open(os.path.join(d, "rules")) as f:
            self.assertEqual(f.read(), rules)
        e.event.assert_not_called()

    def test_only_after_a_flush_on_the_host(self):
        src = read("app", "engine", "__init__.py")
        a = src.index("flushed = not present and bool(self.applied_hash)")
        call = src.index('if flushed and t.kind == "host":\n                    self._host_nat_back(t)')
        self.assertLess(src.index('t.ns(["nft", "-f", path], timeout=60)', a), call)      # после удачного применения
        self.assertLess(call, src.index("self._save_hold(t, st)", call))


class RestoreServerTest(unittest.TestCase):
    """Восстановление копии с сервером AWG: подсеть контейнера приложения (Л4.12), порт контейнера (Л4.13), свои адреса
    сервера (Л4.14)."""

    def setUp(self):
        import copy
        import json
        from unittest import mock
        from app import lists, panel
        if panel.engine.target is None:
            with mock.patch.object(lists, "_fetch", side_effect=OSError("offline")):
                panel.engine.reconcile()
        self.panel = panel
        self.t = panel.engine.target
        self.st0 = panel.store.snapshot()
        self.tr0 = panel.engine.traffic.export()
        names = (os.path.basename(self.t.conf_path), "clientsTable", "wireguard_psk.key")
        self.files0 = {n: self.t.read_file(f"{self.t.dir}/{n}") for n in names}
        self.kind0 = self.t.kind
        with open(os.path.join(ROOT, "tests", "fixtures", "old", "1.24.0", "backup.json"), encoding="utf-8") as f:
            self.b = copy.deepcopy(json.load(f))
        p = mock.patch.object(panel.engine, "refresh_lists")
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(self.restore_all)

    def restore_all(self):
        self.panel.store.mutate(lambda st: (st.clear(), st.update(self.st0)))
        self.panel.engine.traffic.replace(self.tr0)
        self.t.kind = self.kind0
        for n, text in self.files0.items():
            if text is not None:
                self.t.write_file(f"{self.t.dir}/{n}", text)

    def conf(self):
        from app import awgserver
        return awgserver.parse(self.t.read_file(self.t.conf_path))

    def run_restore(self, mutate_conf=None):
        from app.api import backup
        if mutate_conf:
            f = self.b["server"]["files"]
            f["awg0.conf"] = mutate_conf(f["awg0.conf"])
        self.b["server"]["kind"] = self.t.kind
        body = {"backup": self.b, "server": True}
        return backup.restore_backup(type("R", (), {"json": lambda s, *a: body})())

    def test_container_keeps_its_port(self):
        """Л4.13: порт контейнера задан Docker'ом — из копии не берётся (иначе сервер слушал бы порт, которого Docker не
        открывает); на хосте — из копии."""
        port0 = self.conf().port
        self.run_restore(lambda c: c.replace("ListenPort = 47823", f"ListenPort = {port0 + 7}"))
        self.assertEqual(self.conf().port, port0)
        self.restore_all()
        self.t.kind = "host"
        self.run_restore(lambda c: c.replace("ListenPort = 47823", f"ListenPort = {port0 + 7}"))
        self.assertEqual(self.conf().port, port0 + 7)

    def test_app_container_subnet_refused(self):
        """Л4.12: копия с другой подсетью в контейнер приложения AmneziaVPN — отказ до записи: его NAT на прежней подсети,
        и у клиентов «Напрямую» не было бы интернета."""
        from unittest import mock
        from app import users
        from app.web import HTTPError
        conf0 = self.t.read_file(self.t.conf_path)
        net0 = str(self.conf().network.network)
        other = lambda c: c.replace("Address = 10.8.1.0/24", "Address = 10.66.0.0/24").replace("10.8.1.", "10.66.0.")
        orig = self.b["server"]["files"]["awg0.conf"]
        with mock.patch.object(users.ServerManager, "subnet_follows_conf", staticmethod(lambda t: False)):
            with self.assertRaises(HTTPError) as cm:
                self.run_restore(other)
            self.assertEqual(cm.exception.detail.key, "err.backup_subnet")
            self.assertEqual(cm.exception.detail.p, {"backup": "10.66.0.0/24", "now": net0})
            self.assertEqual(self.t.read_file(self.t.conf_path), conf0)          # ничего не записано
            self.assertEqual(self.panel.store.snapshot()["upstreams"], self.st0["upstreams"])
            self.b["server"]["files"]["awg0.conf"] = orig                    # та же подсеть — можно
            self.assertTrue(self.run_restore()["ok"])
        self.restore_all()
        self.b["server"]["files"]["awg0.conf"] = orig
        self.assertTrue(self.run_restore(other)["ok"])        # свой контейнер берёт подсеть из конфига — можно

    def test_own_addresses_stay(self):
        """Л4.14: «Адрес в конфигах» и название панели — этого сервера: восстановление их не сбрасывает (без client_host
        клиенты получали бы адрес панели)."""
        self.panel.store.mutate(lambda st: st["settings"].update(client_host="198.51.100.20", panel_name="Мой"))
        self.b["state"]["settings"].update(public_host="203.0.113.9", client_host="192.0.2.77", panel_name="Чужой")
        self.run_restore()
        s = self.panel.store.snapshot()["settings"]
        self.assertEqual((s.get("client_host"), s.get("panel_name")), ("198.51.100.20", "Мой"))


class BackupServerConfChecksTest(unittest.TestCase):
    """Л4.11: каждая проверка конфига сервера из копии — по отдельности (раньше «плохие» случаи ловили две сразу, и любую
    одну можно было убрать)."""
    BASE = ("[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.8.1.0/24\n"
            "ListenPort = 47823\n")
    PEER = "\n[Peer]\nPublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAllowedIPs = 10.8.1.2/32\n"

    def refused(self, conf, field):
        from app.api import backup
        from app.web import HTTPError
        srv = {"conf": "awg0.conf", "files": {"awg0.conf": conf}}
        with self.assertRaises(HTTPError) as cm:
            backup.clean_server_files(srv, "container")
        self.assertEqual(cm.exception.detail.p.get("field"), field, conf)

    def test_control_char_in_a_value(self):
        self.refused(self.BASE + "I1 = <b 0x00>\x1b<r 2>\n" + self.PEER, "server.conf")
        self.refused(self.BASE + self.PEER + "Endpoint = 198.51.100.1:51820\x00\n", "server.conf")

    def test_strange_name_without_control_chars(self):
        self.refused(self.BASE + "[Peer] = x\n" + self.PEER, "server.conf")
        self.refused(self.BASE + "Post Up = id\n" + self.PEER, "server.conf")

    def test_bad_peer_keys(self):
        self.refused(self.BASE + self.PEER.replace("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "not-a-key"),
                     "server.peers")
        self.refused(self.BASE + self.PEER + "PresharedKey = short\n", "server.peers")

    def test_good_one_passes(self):
        from app.api import backup
        sc, _ = backup.clean_server_files({"conf": "awg0.conf", "files": {"awg0.conf": self.BASE + self.PEER}},
                                          "container")
        self.assertEqual(len(sc.peers), 1)


class ServerSettingsGuardsTest(unittest.TestCase):
    """Л4.15: неудачная смена порта на хосте возвращает прежний порт в файл и перезапускает сервер; Л4.17: смена подсети
    при клиентах — отказ, конфиг не тронут."""
    CONF = ("[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.8.1.1/24\n"
            "ListenPort = 2098\n")
    PEER = "\n[Peer]\nPublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAllowedIPs = 10.8.1.2/32\n"

    def target(self, kind, text):
        from app import panel, system
        t = system.DemoTarget()
        t.kind = kind
        t.conf_path = "/etc/test-l2/awg0.conf"
        t.write_file(t.conf_path, text)
        old = panel.engine.target
        panel.engine.target = t
        self.addCleanup(setattr, panel.engine, "target", old)
        return panel, t

    def test_host_port_failure_puts_the_old_port_back(self):
        from unittest import mock
        from app import awgserver, system, users
        panel, t = self.target("host", self.CONF)
        t.log.clear()
        with mock.patch.object(system.DemoTarget, "change_port", side_effect=system.SysError("busy")):
            with self.assertRaises(users.UserError) as cm:
                panel.engine.srv.update_server({"port": 40000})
        self.assertEqual(cm.exception.msg.key, "srv.port_failed")
        self.assertEqual(awgserver.parse(t.read_file(t.conf_path)).port, 2098)
        self.assertIn("docker restart amnezia-awg2", t.log)

    def test_subnet_locked_with_clients(self):
        from app import users
        panel, t = self.target("host", self.CONF + self.PEER)
        before = t.read_file(t.conf_path)
        with self.assertRaises(users.UserError) as cm:
            panel.engine.srv.update_server({"address": "10.9.0.1/24"})
        self.assertEqual(cm.exception.msg.key, "srv.subnet_locked")
        self.assertEqual(t.read_file(t.conf_path), before)


if __name__ == "__main__":
    unittest.main()

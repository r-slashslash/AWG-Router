"""1.26.0, исправления по проверке Л (этап 2 — «не работает» и «работает хуже») и тесты установщика, обновления,
сервера AWG и копий: по классу на находку, каждый тест падает без своего исправления.
python3 -m unittest tests.test_v126_l2"""
import json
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

from app import hostnet  # noqa: E402

hostnet.FORWARD = os.devnull           # проход не меняет net.ipv4.ip_forward машины, на которой идут тесты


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
        p = subprocess.Popen(["bash", "-uo", "pipefail", "-c", f'INSTALL_LOCK="{self.lock}"\n' + self.fn + body],
                             env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **kw)
        self.addCleanup(self.reap, p)
        return p

    @staticmethod
    def reap(p):
        """Процесс теста — дождаться и закрыть его трубы (запуск с -W always::ResourceWarning чистый)."""
        if p.poll() is None:
            p.kill()
        p.communicate(timeout=10)

    def wait_lock(self):
        for _ in range(100):
            if os.path.exists(self.lock):
                with open(self.lock) as f:
                    if f.read().strip():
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
        self.addCleanup(self.reap, holder)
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
        self.assertLess(block.index("install_lock"), block.index('fetch_code "$_new"'))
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
        import signal
        from unittest import mock
        from app import uninstall
        h = signal.getsignal(signal.SIGHUP)                 # main() ставит SIGHUP в «пропускать» (1.27.0, Ф2-04)
        self.addCleanup(signal.signal, signal.SIGHUP, h)
        eng = mock.Mock()
        eng.remove_own_addrs.return_value = ["198.51.100.7"]
        out = io.StringIO()
        with mock.patch.object(uninstall.webfront, "remove") as web, \
                mock.patch.object(uninstall, "Engine", return_value=eng), \
                mock.patch.object(uninstall, "Store"), \
                mock.patch.object(uninstall.system, "discover", side_effect=discover), \
                mock.patch.object(uninstall.routernet, "present", return_value=False), \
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

            def write_files(self, files):
                for x in files:
                    self.write_file(*x)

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
                mock.patch.object(system, "start_app_container", lambda **kw: None), \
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

            def write_files(self, files):
                for x in files:
                    self.write_file(*x)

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

            def write_files(self, files):
                for x in files:
                    self.write_file(*x)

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
        self.assertIn('if kind == "host" and awgserver.drop_save_config(sc):', src)   # kind — и выключенного (1.27.0)
        self.assertLess(src.index("awgserver.drop_save_config(sc)"), src.index("t.write_files([(t.conf_path, sc.render(), 0o600)"))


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
                   "MASQUERADE; ip6tables -t nat -A POSTROUTING -o eth0 -j MASQUERADE; sysctl -w net.ipv4.ip_forward=1; "
                   "echo 'a;b'")
        rules = awgserver.hook_rules(awgserver.parse(f"[Interface]\nPostUp = {foreign}\n"), "awg0")
        # и ip6tables: NAT IPv6 клиентов из чужого PostUp сбрасывается вместе с остальным
        self.assertEqual(rules, [("iptables -I FORWARD 1 -i awg0 -j ACCEPT", "iptables -C FORWARD -i awg0 -j ACCEPT"),
                                 ("/usr/sbin/iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE",
                                  "/usr/sbin/iptables -t nat -C POSTROUTING -o eth0 -j MASQUERADE"),
                                 ("ip6tables -t nat -A POSTROUTING -o eth0 -j MASQUERADE",
                                  "ip6tables -t nat -C POSTROUTING -o eth0 -j MASQUERADE")])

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
        # с этапа 2.3 (часть 1б) — и только у включённого AmneziaWG
        call = src.index('if t.kind == "host" and not system.awg_is_off(t) and \\\n                        (flushed or '
                         '(fresh and t.is_up() and not getattr(t, "starting", bool)())):\n                    '
                         'self._host_nat_back(t)')
        self.assertLess(src.index('self._put_rules(t, st, path, text)', a), call)      # после удачного применения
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


class _NowThread:
    """Фоновая проверка выполняется сразу, в том же вызове."""

    def __init__(self, target=None, name=None, daemon=None, args=()):
        self.target, self.args = target, args

    def start(self):
        self.target(*self.args)


class BeyondTunnelTest(unittest.TestCase):
    """Л3.11: выход AWG «на связи» (рукопожатия идут), а трафик за ним не проходит — резерв не включался никогда. Теперь раз
    в минуту — проверка за туннелем (с меткой выхода), три неудачи подряд — выход лежит, событие; одна удача — снова.
    Считается это только у выхода, за которым интернет хоть раз отвечал (решение владельца 2026-12-03): здесь выход уже
    такой, выходы без интернета — BeyondNeverSeenTest."""
    seen = True

    def setUp(self):
        import json as _json
        from unittest import mock
        from app import config
        from app.engine import Engine, tunnels
        from app.engine.common import UpRT
        e = Engine.__new__(Engine)
        e.health, e.rt, e._parsed, e._fake = {}, {}, {}, None
        e.events, e.triggers = [], []
        e.trigger = lambda: e.triggers.append(1)
        e.event = lambda level, msg: e.events.append(msg.key)
        e.parsed = lambda u: mock.Mock(kind="awg", rekey_after=120)
        e._pass_dumps = lambda t, st: (None, None)
        self.e, self.tunnels, self.config = e, tunnels, config
        self.r = UpRT(4, "h", "k")
        self.r.started, self.r.ruled = 100, True
        e.rt["u1"] = self.r
        self.st = {"upstreams": [{"id": "u1", "name": "NL", "enabled": True, "config": "CONF-1"}]}
        self.seen_file = os.path.join(tempfile.mkdtemp(prefix="beyond-"), "beyond-seen.json")
        self.addCleanup(shutil.rmtree, os.path.dirname(self.seen_file), True)
        if self.seen:
            with open(self.seen_file, "w") as f:
                _json.dump({"u1": tunnels._sha("CONF-1")}, f)
        self.answers, self.probes = [], []
        self.now = 1000.0
        hs = lambda: int(self.now - 20)

        def ns(cmd, **kw):
            if cmd[0] == "awg":
                return mock.Mock(returncode=0, stdout="PRIV\tPUB\t0\toff\nPEER\t(none)\t198.51.100.1:51820\t"
                                                      f"0.0.0.0/0\t{hs()}\t1\t1\toff\n")
            raise AssertionError(f"лишняя программа: {cmd}")
        self.t = mock.Mock(ns=ns, pid=77)
        for p in (mock.patch.object(config, "DRY_RUN", False),
                  mock.patch.object(tunnels.netns, "inside", lambda pid, fn, timeout: (self.assertEqual(pid, 77), fn())[1]),
                  mock.patch.object(tunnels.probe, "beyond", lambda mark: (self.probes.append(mark), {"ok": self.answers.pop(0)})[1]),
                  mock.patch.object(tunnels, "UP_SEEN", self.seen_file + ".up"),
                  mock.patch.object(tunnels.threading, "Thread", _NowThread),
                  mock.patch.object(tunnels.time, "time", lambda: self.now),
                  mock.patch.object(tunnels, "BEYOND_SEEN", self.seen_file)):
            p.start()
            self.addCleanup(p.stop)

    def step(self, at, *answers):
        self.now = at
        self.answers = list(answers)
        self.e._update_health(self.t, self.st)
        self.assertEqual(self.answers, [], "проверок меньше, чем ждали")
        return self.e.health["u1"]

    def test_three_failures_in_a_row_mean_down(self):
        self.assertTrue(self.step(1000, False)["healthy"])          # неудача 1
        self.assertTrue(self.step(1030)["healthy"])                 # между проверками — не спрашивает
        self.assertTrue(self.step(1060, False)["healthy"])          # неудача 2
        self.assertEqual(self.e.events, [])
        self.step(1120, False)                                      # неудача 3 — порог
        self.assertTrue(self.e.triggers)                            # проход сразу
        h = self.step(1121)
        self.assertFalse(h["healthy"])
        self.assertEqual((h["state"], h["error"].key), ("stale", "ex.no_traffic"))
        self.assertEqual(self.e.events, ["ev.upstream_no_traffic"])
        self.step(1181, True)                                       # ответ есть — снова работает
        self.assertTrue(self.step(1182)["healthy"])
        self.assertEqual(self.e.events, ["ev.upstream_no_traffic", "ev.upstream_ok"])
        self.assertNotIn("error", self.e.health["u1"])

    def test_down_is_asked_more_often(self):
        """Я4а.10: лежит — спрашивать каждые 15 с, а не раз в минуту: интернет за выходом вернулся — клиенты на нём сразу. Работает — по-прежнему."""
        for at in (1000, 1060, 1120):
            self.step(at, False)
        self.step(1134)
        self.step(1135, False)
        self.step(1149)
        n = len(self.e.triggers)
        self.step(1150, True)
        self.assertEqual(len(self.e.triggers), n + 1)
        self.assertTrue(self.step(1151)["healthy"])
        self.step(1209)
        self.step(1210, False)
        self.step(1269)
        self.step(1270, False)                                      # две неудачи — ещё не лежит: раз в минуту
        self.step(1329)

    def test_success_resets_the_count(self):
        self.step(1000, False)
        self.step(1060, False)
        self.step(1120, True)
        self.step(1180, False)
        self.step(1240, False)
        self.assertTrue(self.step(1241)["healthy"])                 # две подряд — ещё не порог
        self.assertEqual(self.e.events, [])

    def test_probe_goes_through_the_exit(self):
        from app import config
        self.step(1000, True)
        self.assertEqual(self.probes, [config.MARK_BASE + 4])

    def test_restarted_tunnel_starts_afresh(self):
        self.step(1000, False)
        self.step(1060, False)
        self.step(1120, False)
        self.assertFalse(self.step(1121)["healthy"])
        self.r.started = 1150                                       # туннель запущен заново
        self.assertTrue(self.step(1151, True)["healthy"])

    def test_no_check_without_a_handshake(self):
        from unittest import mock
        self.t.ns = lambda cmd, **kw: mock.Mock(returncode=0, stdout="PRIV\tPUB\t0\toff\n")
        self.step(1000)
        self.assertEqual(self.probes, [])


    def test_telegram_says_it_with_the_check_button(self):
        from app import notify, tgbot
        self.assertEqual(notify.ENGINE_EVENTS["ev.upstream_no_traffic"], ("exit", "exit_no_traffic"))
        for lang in ("ru", "en", "zh", "fa"):
            self.assertIn("{name}", notify.TEXTS[lang]["exit_no_traffic"], lang)
        # «лёг» / «на связи, но без трафика» / «снова работает» — одна пара состояний: последнее всегда уходит
        self.assertEqual(notify.STATE_PAIRS["exit_no_traffic"], notify.STATE_PAIRS["exit_up"])
        kb = tgbot.notify_buttons("exit_no_traffic", {"uid": "u1", "name": "NL"}, "ru")
        self.assertEqual(kb["inline_keyboard"][0][0]["callback_data"], "pr:u1")


class BeyondNeverSeenTest(BeyondTunnelTest):
    """Л3.11, решение владельца 2026-12-03 (вариант 2): выход, за которым интернет ещё ни разу не отвечал (выход в сеть
    офиса или дома, где интернета нет по замыслу), неудачами проверки не кладётся — работает по рукопожатию, как до 1.26.0.
    Первая удача — панель запоминает выход (data/beyond-seen.json, переживает перезапуск); новый конфиг — заново."""
    seen = False

    def _fails(self, start, n):
        for i in range(n):
            self.assertTrue(self.step(start + 60 * i, False)["healthy"], i)
            self.assertTrue(self.step(start + 60 * i + 30)["healthy"], i)       # и между проверками: панель смотрит каждый проход (Я4а.22)

    def test_three_failures_in_a_row_mean_down(self):
        self._fails(1000, 6)                                        # без интернета по замыслу — не лежит
        self.assertEqual(self.e.events, [])
        self.assertEqual(len(self.probes), 6)                       # а проверка идёт: интернет может появиться
        self.assertEqual(self.e.triggers, [])                       # и лишних проходов нет
        self.assertFalse(os.path.exists(self.seen_file))

    def test_success_resets_the_count(self):
        self.step(1000, False)
        self.step(1060, False)
        self.step(1120, True)                                       # интернет ответил — запомнен
        with open(self.seen_file) as f:
            self.assertEqual(json.load(f), {"u1": self.tunnels._sha("CONF-1")})
        self.step(1180, False)
        self.step(1240, False)
        self.assertTrue(self.step(1241)["healthy"])
        self.step(1300, False)                                      # третья подряд после удачи — лежит
        self.assertFalse(self.step(1301)["healthy"])
        self.assertEqual(self.e.events, ["ev.upstream_no_traffic"])

    def test_down_is_asked_more_often(self):
        """Выход в сеть без интернета не лежит, сколько бы проверок ни прошло: раз в минуту, как раньше."""
        self._fails(1000, 5)
        for at in range(1241, 1300, 7):
            self.step(at)
        self.step(1300, False)

    def test_restarted_tunnel_starts_afresh(self):
        self.step(1000, True)
        self._fails(1060, 2)
        self.step(1180, False)
        self.assertFalse(self.step(1181)["healthy"])
        self.r.started = 1200
        self.assertTrue(self.step(1201, True)["healthy"])

    def test_remembered_across_panel_restart(self):
        self.step(1000, True)
        self.e.__dict__.pop("_beyond_ok")                           # новый процесс панели — читает файл
        self.e._beyond_res = {}
        self._fails(1060, 2)
        self.step(1180, False)
        self.assertFalse(self.step(1181)["healthy"])

    def test_new_config_learns_again(self):
        self.step(1000, True)
        self.st["upstreams"][0]["config"] = "CONF-2"                # выход переделали (другой сервер)
        self._fails(1060, 5)
        self.assertEqual(self.e.events, [])
        self.step(1360, True)
        with open(self.seen_file) as f:
            self.assertEqual(json.load(f), {"u1": self.tunnels._sha("CONF-2")})

    def test_deleted_exits_are_forgotten(self):
        from unittest import mock
        with open(self.seen_file, "w") as f:
            json.dump({"gone": "x", "other": "y"}, f)
        self.e.store = mock.Mock(snapshot=lambda: {"upstreams": [{"id": "u1"}, {"id": "other"}]})
        self.step(1000, True)
        with open(self.seen_file) as f:
            self.assertEqual(set(json.load(f)), {"u1", "other"})

    def test_demo_never_counts(self):
        from unittest import mock
        with mock.patch.object(self.config, "DRY_RUN", True):
            self.assertEqual(self.e._beyond(self.t, "u1", self.r, 1000, "h"), 0)


class BeyondProbeTest(unittest.TestCase):
    """Л3.11, сторона probe.py: ответ любой из целей разных стран — трафик идёт."""

    def test_probe_answers_from_any_target(self):
        from unittest import mock
        from app import probe

        def answer(host, timeout=6, mark=None):
            if host != "223.5.5.5":
                raise OSError("reset")
            return 12.0
        with mock.patch.object(probe, "answer_ms", answer):
            self.assertEqual(probe.beyond(timeout=1), {"ok": True, "ms": 12, "host": "223.5.5.5"})
        with mock.patch.object(probe, "answer_ms", side_effect=OSError("closed")):
            self.assertEqual(probe.beyond(timeout=1), {"ok": False})
        self.assertEqual(set(probe.BEYOND), {"1.1.1.1", "8.8.8.8", "77.88.8.8", "223.5.5.5"})


class SocksUdpTest(unittest.TestCase):
    """Л3.14: прокси без UDP — выход рабочий (TCP идёт), но панель это видит (сразу и раз в 5 минут) и говорит на карточке,
    что без «DNS на сервере» у клиентов не найдутся имена сайтов."""

    def setUp(self):
        from unittest import mock
        from app import config, socks
        from app.engine import Engine, tunnels
        from app.engine.common import UpRT
        e = Engine.__new__(Engine)
        e.health, e._socks_res, e._socks_busy, e._parsed = {}, {}, set(), {}
        e.events, e.trigger = [], lambda: None
        e.event = lambda level, msg: e.events.append(msg.key)
        self.e, self.tunnels = e, tunnels
        self.u = {"id": "u1", "name": "P", "config": "socks5://198.51.100.9:1080"}
        e.store = mock.Mock(snapshot=lambda: {"upstreams": [self.u]})
        self.r = UpRT(5, "h", "k", "socks5")
        e._sox_ports = {("u1", None): 10500}
        self.r.socks_ip, self.r.started = "198.51.100.9", 0
        self.udp, self.probes = [], []
        self.now = 1000.0

        self.t = mock.Mock(pid=77)
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        for p in (mock.patch.object(config, "DRY_RUN", False), mock.patch.object(tunnels, "UP_SEEN", d.name + "/exits-up.json"),
                  mock.patch.object(tunnels, "DOWN_TOLD", d.name + "/exits-down.json"), mock.patch.object(tunnels, "BEYOND_SEEN", d.name + "/beyond-seen.json"),
                  mock.patch.object(tunnels.netns, "inside", lambda pid, fn, timeout: (self.assertEqual(pid, 77), fn())[1]),
                  mock.patch.object(tunnels.probe, "udp_only", lambda mark: (self.probes.append(mark), {"udp": self.udp.pop(0)})[1]),
                  mock.patch.object(tunnels.threading, "Thread", _NowThread),
                  mock.patch.object(tunnels.time, "time", lambda: self.now),
                  mock.patch.object(socks, "check_in", lambda t, conf, ip: {"ok": True, "ms": 5, "at": self.now,
                                                                             "error": None})):
            p.start()
            self.addCleanup(p.stop)

    def step(self, at, *udp):
        self.now = at
        self.udp = list(udp)
        self.e._socks_health(self.t, self.u, self.r, at, {"exits": {"u1": {}}, "ports": [10500]})
        self.assertEqual(self.udp, [], "проверок UDP меньше, чем ждали")
        return self.e.health["u1"]

    def test_no_udp_is_seen_and_the_exit_stays(self):
        from app import config
        self.step(1000)                            # проверка прокси (TCP)
        self.step(1001, False)                     # прокси работает — сразу и UDP
        h = self.step(1002)
        self.assertTrue(h["healthy"])
        self.assertIs(h["udp"], False)
        self.assertNotIn("ev.upstream_failed", self.e.events)
        self.assertEqual(self.probes[0], config.MARK_BASE + 5)                             # путём клиентов
        for at in range(1060, 1001 + self.tunnels.UDP_EVERY, 60):                          # не чаще раза в 5 минут
            self.assertIs(self.step(at)["udp"], False, at)
        self.assertEqual(len(self.probes), 1)
        self.step(1001 + self.tunnels.UDP_EVERY, True)
        self.assertIs(self.step(1002 + self.tunnels.UDP_EVERY)["udp"], True)

    def test_restarted_exit_is_checked_again(self):
        self.step(1000)
        self.step(1001, False)
        self.r.started = 1500
        self.step(1501)                            # новая проверка прокси после запуска
        self.step(1502, True)
        self.assertIs(self.step(1503)["udp"], True)

    def test_card_line(self):
        js = read("app", "static", "js", "exits.js")
        # «DNS на сервере» выключен (один на все протоколы, этап 2.4, часть 2б) — подсказка о нём
        self.assertIn('h.udp === false) st += `<div class="small warn-text">${esc(t(S.settings.panel_dns ? "ex.no_udp" '
                      ': "ex.no_udp_dns"))}</div>`', js)



class SocksUdpProbeTest(unittest.TestCase):
    """Л3.14, сторона probe.py: DNS по UDP к нескольким серверам, не ответил ни один — QUIC."""

    def test_probe_dns_then_quic(self):
        from unittest import mock
        from app import probe
        with mock.patch.object(probe, "dns_ok", lambda h, timeout=3, mark=None: h == "77.88.8.8"), \
                mock.patch.object(probe, "udp_ok", side_effect=AssertionError("DNS ответил — QUIC не нужен")):
            self.assertEqual(probe.udp_only(timeout=1), {"udp": True})
        with mock.patch.object(probe, "dns_ok", side_effect=OSError("closed")), \
                mock.patch.object(probe, "udp_ok", lambda timeout=3, mark=None: False):
            self.assertEqual(probe.udp_only(timeout=1), {"udp": False})


class _DnsSock:
    """socket.socket: по UDP молчит (прокси SOCKS5 без UDP ASSOCIATE), по TCP отвечает записью A — с длиной впереди."""
    log: list = []
    udp_answers = False

    def __init__(self, fam, typ, *a):
        import socket
        self.tcp = typ == socket.SOCK_STREAM
        self.sent, self.out = b"", b""

    def setsockopt(self, *a):
        _DnsSock.log.append(("opt", a[-1], "tcp" if self.tcp else "udp"))

    def settimeout(self, t):
        pass

    def connect(self, addr):
        _DnsSock.log.append(("connect", addr, "tcp" if self.tcp else "udp"))

    def _answer(self, q):
        import struct
        return q[:2] + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0) + q[12:] + b"\xc0\x0c" + \
            struct.pack(">HHIH", 1, 1, 60, 4) + bytes([149, 154, 167, 220])

    def send(self, b):
        self.sent = b
        return len(b)

    def sendall(self, b):
        import struct
        n = struct.unpack(">H", b[:2])[0]
        a = self._answer(b[2:2 + n])
        self.out = struct.pack(">H", len(a)) + a

    def recv(self, n):
        import socket
        if not self.tcp:
            if _DnsSock.udp_answers:
                return self._answer(self.sent)
            raise socket.timeout("timed out")
        chunk, self.out = self.out[:n], self.out[n:]
        return chunk

    def close(self):
        pass


class NameOverTcpTest(unittest.TestCase):
    """Л3.15: бот, списки и «Проверка маршрута» через выход SOCKS5 без UDP не работали совсем — имя искалось только по
    UDP. Теперь по UDP молчат — тот же вопрос по TCP, тем же путём (с меткой выхода)."""

    def setUp(self):
        from unittest import mock
        from app import tgreq
        _DnsSock.log, _DnsSock.udp_answers = [], False
        p = mock.patch.object(tgreq.socket, "socket", _DnsSock)
        p.start()
        self.addCleanup(p.stop)
        self.tgreq = tgreq

    def test_tcp_after_silent_udp(self):
        self.assertEqual(self.tgreq.resolve("api.telegram.org", 0x2005), ["149.154.167.220"])
        self.assertEqual([x for x in _DnsSock.log if x[0] == "connect"],
                         [("connect", ("1.1.1.1", 53), "udp"), ("connect", ("1.1.1.1", 53), "tcp")])
        self.assertEqual({x[1:] for x in _DnsSock.log if x[0] == "opt"}, {(0x2005, "udp"), (0x2005, "tcp")})

    def test_udp_answer_is_enough(self):
        _DnsSock.udp_answers = True
        self.assertEqual(self.tgreq.resolve("api.telegram.org", 0x2005), ["149.154.167.220"])
        self.assertNotIn("tcp", [x[2] for x in _DnsSock.log if x[0] == "connect"])


def said(mode: str, enc: bool, plain: bool, cert: bool = False) -> dict:
    """Что dns_probe говорит об одном сервере."""
    return {"mode": mode, "enc": enc, "plain": plain, "cert": cert}


class DnsEncProbeTest(unittest.TestCase):
    """Л2.05: «DNS на сервере» с DoH (по умолчанию), а в «Серверах DNS» — DNS страны или провайдера без шифрования (DNSPod
    119.29.29.29, Shecan): ни одного ответа, у клиентов не открывался ни один сайт по имени, а панель сохраняла без слова.
    Теперь при сохранении — проверка обоими способами и вопрос, если без шифрования отвечает, а шифрованием — нет."""

    def test_probe_with_the_real_code(self):
        """dnsproxy.probe — теми же _enc и _udp, что у настоящих запросов: UDP отвечает, TLS на этом адресе нет."""
        import asyncio
        import socket
        import threading
        from app import dnsproxy
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind(("127.0.0.1", 0))
        port = u.getsockname()[1]
        self.addCleanup(u.close)

        def answer():
            u.settimeout(5)
            try:
                data, addr = u.recvfrom(512)
                u.sendto(data[:2] + b"\x81\x80" + data[4:], addr)
            except OSError:
                pass
        threading.Thread(target=answer, daemon=True).start()
        got = asyncio.run(dnsproxy.probe(["127.0.0.1"], "dot", port=port))
        self.assertEqual(got, {"127.0.0.1": {"mode": "dot", "enc": False, "cert": False, "plain": True}})

    def manager(self, probe):
        from unittest import mock
        from app import users
        sm = users.ServerManager.__new__(users.ServerManager)
        sm.e = mock.Mock()
        sm.e.dns_probe = mock.Mock(side_effect=probe)
        return sm

    def test_question_only_for_an_address_that_answers_plain(self):
        sm = self.manager(lambda servers, mode: {"119.29.29.29": said(mode, False, True), "1.1.1.1": said(mode, True, True),
                                                 "192.0.2.1": said(mode, False, False)})
        st = {"settings": {"panel_dns": False, "client_dns": ["1.1.1.1"]}}
        ask = sm._dns_enc_ask(st, {"panel_dns": True, "client_dns": ["119.29.29.29", "1.1.1.1", "192.0.2.1"]})
        self.assertEqual(ask, {"dns_enc": [{"server": "119.29.29.29", "mode": "doh", "cert": False}],
                               "dns_rest": True})                                     # молчащий совсем — не о шифровании
        sm.e.dns_probe.assert_called_once_with(["119.29.29.29", "1.1.1.1", "192.0.2.1"], "doh")

    def test_no_question_when_nothing_changes_or_plain(self):
        sm = self.manager(lambda servers, mode: {"119.29.29.29": said(mode, False, True, cert=True)})
        on = {"settings": {"panel_dns": True, "client_dns": ["119.29.29.29"], "panel_dns_enc": "doh"}}
        self.assertIsNone(sm._dns_enc_ask(on, {"client_mtu": 1300}))                  # ничего из этого не менялось
        self.assertIsNone(sm._dns_enc_ask(on, {"panel_dns_enc": "plain"}))             # без шифрования — спрашивать нечего
        self.assertIsNone(sm._dns_enc_ask({"settings": {}}, {"client_dns": ["119.29.29.29"]}))   # DNS на сервере выключен
        sm.e.dns_probe.assert_not_called()
        self.assertEqual(sm._dns_enc_ask(on, {"panel_dns_enc": "dot"}),
                         {"dns_enc": [{"server": "119.29.29.29", "mode": "dot", "cert": True}], "dns_rest": False})

    def test_save_asks_then_saves(self):
        from unittest import mock
        from app import lists, panel
        if panel.engine.target is None:
            with mock.patch.object(lists, "_fetch", side_effect=OSError("offline")):
                panel.engine.reconcile()
        st0 = panel.store.snapshot()["settings"]
        keep = {k: st0.get(k) for k in ("panel_dns", "client_dns", "panel_dns_enc")}

        def back(s):
            for k, v in keep.items():
                if v is None:
                    s["settings"].pop(k, None)
                else:
                    s["settings"][k] = v
        self.addCleanup(lambda: panel.store.mutate(back))
        body = {"panel_dns": True, "client_dns": "119.29.29.29, 1.1.1.1", "panel_dns_enc": "doh"}
        r = panel.engine.srv.update_server({**body, "confirm": False})
        self.assertEqual(r, {"confirm": {"dns_enc": [{"server": "119.29.29.29", "mode": "doh", "cert": False}],
                                         "dns_rest": True}})                                        # демо: DEMO_ENC
        self.assertFalse(panel.store.snapshot()["settings"].get("panel_dns") and
                         panel.store.snapshot()["settings"].get("client_dns") == ["119.29.29.29", "1.1.1.1"])
        r = panel.engine.srv.update_server({**body, "confirm": True})                              # «Сохранить» ещё раз
        self.assertNotIn("confirm", r)
        self.assertEqual(panel.store.snapshot()["settings"]["client_dns"], ["119.29.29.29", "1.1.1.1"])

    def test_browser_side(self):
        js = read("app", "static", "js", "addrs.js") + read("app", "static", "js", "server.js")
        self.assertIn('"srv.confirm_dns_enc"', js)
        self.assertIn('/certificate/i.test(d.upstream_error)', js)


class HungIpTest(unittest.TestCase):
    """Л3.06: зависший `ip` (что-то зависло в ядре) обрывал каждый проход: здоровье выходов не обновлялось, и умерший
    выход не уходил на резерв. Теперь это ошибка чтения — здоровье пишется, проход идёт дальше."""

    def test_health_is_written(self):
        import subprocess
        from unittest import mock
        from app import config, socks
        from app.engine import Engine
        from app.engine.common import UpRT
        e = Engine.__new__(Engine)
        e.health, e.rt, e._parsed, e._fake = {}, {}, {}, None
        e._socks_res, e._socks_busy = {}, set()
        e.events, e.trigger = [], lambda: None
        e.event = lambda level, msg: e.events.append(msg.key)
        awg, sk = UpRT(1, "h", "k"), UpRT(2, "h", "k")
        awg.started = sk.started = 0
        sk.socks_ip, sk.proc = "198.51.100.9", None
        e.rt = {"a": awg, "s": sk}
        kinds = {"a": "awg", "s": "socks5"}
        e.parsed = lambda u: mock.Mock(kind=kinds[u["id"]], rekey_after=120, socks={"host": "198.51.100.9"})
        e._beyond = lambda t, uid, r, now, *a: 0
        e._socks_udp = lambda t, uid, r, now: None
        now = time.time()
        e._socks_res["s"] = {"ok": True, "ms": 5, "at": now, "error": None}

        def ns(cmd, **kw):
            if cmd[0] == "ip":
                raise subprocess.TimeoutExpired(cmd, 10)
            return mock.Mock(returncode=0, stdout=f"{awg.iface}\tPRIV\tPUB\t0\toff\n{awg.iface}\tPEER\t(none)\t"
                                                  f"198.51.100.1:51820\t0.0.0.0/0\t{int(now) - 10}\t1\t1\toff\n")
        t = mock.Mock(ns=ns)
        st = {"upstreams": [{"id": "a", "name": "A", "enabled": True}, {"id": "s", "name": "S", "enabled": True}]}
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(socks, "CHECK_EVERY", 10 ** 6):
            e._update_health(t, st)
            self.assertIsNone(e._links(t))
        self.assertEqual(e.health["a"]["state"], "up")
        self.assertEqual(e.health["s"]["state"], "up")


class BigDomainListTest(unittest.TestCase):
    """Л10.08: список доменов по ссылке в десятки мегабайт разбирался целиком (+600 МБ на 60 МБ текста), и только потом
    — «больше 300 000 доменов»; на сервере с 1–2 ГБ панель убивалась, и после перезапуска — снова. Теперь больше 16 МБ —
    отказ сразу, скачивание обрывается на пределе."""

    def resp(self, data, headers):
        import io
        from unittest import mock
        r = mock.MagicMock()
        r.status = 200
        body = io.BytesIO(data)
        self.read = 0

        def read1(n):
            chunk = body.read1(n)
            self.read += len(chunk)
            return chunk
        r.read1, r.headers = read1, headers
        r.__enter__ = lambda s: r
        r.__exit__ = lambda s, *a: False
        return r

    def fetch(self, data, headers=None):
        from unittest import mock
        from app import lists
        parsed = []
        real = lists.domains.parse
        with mock.patch("urllib.request.urlopen", return_value=self.resp(data, headers or {})), \
                mock.patch.object(lists.domains, "parse", lambda t, *a: parsed.append(len(t)) or real(t, *a)):
            try:
                return lists.fetch_domains({"source": "https://lists.example/big.txt"}), parsed
            except lists.ListError as e:
                return e, parsed

    def test_over_16_mb_refused_before_parsing(self):
        from app import lists
        big = b"a.example.com\n" * (lists.DOMAINS_FETCH_MAX // 14 + 10)
        err, parsed = self.fetch(big)
        self.assertEqual(err.msg.key, "list.too_many_domains")
        self.assertEqual([n for n in parsed if n], [])                        # текст ссылки не разбирался
        self.assertLessEqual(self.read, lists.DOMAINS_FETCH_MAX + 65536)      # и не скачивался дальше предела
        err, _ = self.fetch(b"x" * 10, {"Content-Length": str(lists.DOMAINS_FETCH_MAX + 1)})
        self.assertEqual(err.msg.key, "list.too_many_domains")               # по длине из заголовка — сразу
        self.assertEqual(self.read, 0)

    def test_normal_list_as_before(self):
        (names, errors), _ = self.fetch(b"a.example.com\nb.example.org\n")
        self.assertEqual((sorted(names), errors), (["a.example.com", "b.example.org"], []))

    def test_networks_keep_64_mb(self):
        from app import lists
        self.assertEqual(lists.FETCH_MAX, 64 * 1024 * 1024)
        self.assertEqual(lists.DOMAINS_FETCH_MAX, 16 * 1024 * 1024)


def _records(body: bytes, n: int) -> bytes:
    """Тело ClientHello, разрезанное на n записей TLS (по куску на запись, остаток — в последней)."""
    size = max(1, len(body) // n)
    parts = [body[i * size:(i + 1) * size] for i in range(n - 1)] + [body[(n - 1) * size:]]
    return b"".join(b"\x16\x03\x01" + len(p).to_bytes(2, "big") + p for p in parts if p)


class FragmentedHelloTest(unittest.TestCase):
    """Л2.03: ClientHello на тысячах крошечных записей посредник разбирал заново после каждой — десятки таких соединений
    тормозили HTTPS всем клиентам с правилами по доменам. Больше 64 записей без целого ClientHello — закрыть как
    недочитанное (не «имени нет»: сайт из списка ушёл бы по правилам по адресам)."""

    def test_few_records_as_before(self):
        from app import sniproxy
        from tests.test_v112 import client_hello
        body = client_hello("www.example.com")[5:]
        for n in (1, 2, 3, sniproxy.TLS_RECORDS_MAX - 1):
            self.assertEqual(sniproxy.tls_sni(_records(body, n)), "www.example.com", n)

    def test_too_many_records(self):
        from app import sniproxy
        from tests.test_v112 import client_hello
        body = client_hello("www.example.com")[5:]
        data = _records(body, len(body))                          # по байту на запись
        with self.assertRaises(sniproxy.Fragmented):
            sniproxy.tls_sni(data)
        with self.assertRaises(sniproxy.Fragmented):
            sniproxy.tls_sni(data[:6 * 70])                       # и пока ClientHello не дошёл целиком (запись — 6 байт)

    def test_peek_closes_it_as_incomplete(self):
        import asyncio
        import socket
        from app import sniproxy
        from tests.test_v112 import client_hello
        body = client_hello("www.example.com")[5:]
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.setblocking(False)
        b.sendall(_records(body, len(body))[:6 * 100])
        data, name = asyncio.run(sniproxy.peek_name(a, 443))
        self.assertIs(name, False)                                # недочитанное — закрыть, а не «имени нет»


def _js(name: str) -> str:
    with open(os.path.join(ROOT, "app", "static", "js", name), encoding="utf-8") as f:
        return f.read()


class ServerFormDiffTest(unittest.TestCase):
    """Л4.06: «Сохранить» на вкладке «Сервер» отправляло все поля — сохранение из давно открытой вкладки молча
    возвращало то, что поменяли на другом устройстве (DNS на сервере, адреса, порт с перезапуском).
    Теперь — только изменённое здесь, связанные поля вместе. Кусок обработчика выполняется в node на поддельной форме.
    1.27.0, этап 2.3, часть 4: у каждого протокола свои поля — у AmneziaWG вверху тела, как были, у WireGuard в своём блоке
    ({"wg": {…}}), выключатель — awg_on / on. Этап 2.4, часть 2б: DNS — общий (блок над выбором протокола, Р30) — вверху
    тела при любом протоколе."""

    START = "    const dns = {};"
    END = "      : { confirm: !!srvAddrAsk, ...dns, ...(Object.keys(f).length || !Object.keys(dns).length ? { [P]: f } : {}) };"

    def _body(self, edits: dict, checks: dict | None = None, port: int = 51820, addr: str = "10.8.0.1/24",
              changed: dict | None = None, proto: str = "awg") -> dict:
        import json
        from tests.test_v125_fix import _node
        js = _js("server.js")
        i, j = js.index(self.START), js.index(self.END) + len(self.END)
        orig = {"#s-in": "vpn.example.com", "#s-extra": "", "#s-out-main": "", "#s-out": "", "#s-dns": "1.1.1.1",
                "#s-pdns-enc": "", "#s-mtu": "1376", "#s-ka": "25", "#s-port": "51820",
                "#s-addr": "10.8.0.1/24", "#sh-down": "", "#sh-up": "20"}
        view = {"panel_dns": True, "docker_visible": False, "client_to_client": False, "port": 51820,
                "subnet_locked": False}
        boxes = {"#s-pdns": True, "#s-dock": False, "#s-c2c": False, "#s-on": True, **(checks or {})}
        code = f"""
          const ORIG = {json.dumps(orig)}, VAL = Object.assign({{}}, ORIG, {json.dumps(edits)}), BOX = {json.dumps(boxes)};
          const $ = (sel) => sel in BOX ? {{ checked: BOX[sel] }}
            : sel in VAL ? {{ value: VAL[sel], dataset: {{ orig: ORIG[sel] }} }} : null;
          const P = {json.dumps(proto)}, awg = P === "awg", V = {json.dumps(view)}, SRV = V, srvOn = () => true;
          const srvAddrAsk = false, port = {port}, addr = {json.dumps(addr)};
          const changed = {json.dumps(changed or {})};
          {js[i:j]}
          process.stdout.write(JSON.stringify(body));"""
        return json.loads(_node(code))

    def test_nothing_changed_sends_nothing(self):
        self.assertEqual(self._body({}), {"confirm": False})
        self.assertEqual(self._body({}, proto="wg"), {"confirm": False, "wg": {}})

    def test_only_what_changed_here(self):
        self.assertEqual(self._body({"#s-mtu": "1280"}), {"confirm": False, "client_mtu": 1280})
        self.assertEqual(self._body({}, checks={"#s-dock": True}), {"confirm": False, "docker_visible": True})
        b = self._body({}, port=51821)
        self.assertEqual(b, {"confirm": False, "port": 51821})                # порт — только если меняли здесь
        b = self._body({"#s-addr": "10.9.0.1/24"}, addr="10.9.0.1/24")
        self.assertEqual(b, {"confirm": False, "address": "10.9.0.1/24"})
        self.assertEqual(self._body({}, changed={"Jc": 5}), {"confirm": False, "params": {"Jc": 5}})
        # «Клиенты видят друг друга» и выключатель (этап 2.3, часть 4): у AmneziaWG — awg_on, у других — on в их блоке
        self.assertEqual(self._body({}, checks={"#s-c2c": True}), {"confirm": False, "client_to_client": True})
        self.assertEqual(self._body({}, checks={"#s-on": False}), {"confirm": False, "awg_on": False})
        self.assertEqual(self._body({}, checks={"#s-on": False}, proto="wg"), {"confirm": False, "wg": {"on": False}})

    def test_other_protocol_in_its_block(self):
        # поля WireGuard — в его блоке: у AmneziaWG вверху тела они записали бы его настройки (С10)
        self.assertEqual(self._body({"#s-mtu": "1280", "#s-ka": "30"}, proto="wg"),
                         {"confirm": False, "wg": {"client_mtu": 1280, "client_keepalive": "30"}})
        self.assertEqual(self._body({}, port=6185, proto="wg"), {"confirm": False, "wg": {"port": 6185}})
        # DNS — общий (этап 2.4, часть 2б): вверху тела и при выбранном WireGuard — в его блоке он записался бы мимо
        b = self._body({}, checks={"#s-pdns": False}, proto="wg")
        self.assertEqual(b, {"confirm": False, "panel_dns": False})
        b = self._body({"#s-mtu": "1280"}, checks={"#s-pdns": False}, proto="wg")
        self.assertEqual(b, {"confirm": False, "panel_dns": False, "wg": {"client_mtu": 1280}})

    def test_dns_fields_one_by_one(self):
        # решения Ч, Ч2б2.03: все три вместе возвращали серверы DNS, которые поменяли с другого устройства, — у всех клиентов
        for edit, checks, want in (({"#s-pdns-enc": "dot"}, {}, {"panel_dns_enc": "dot"}), ({"#s-dns": "9.9.9.9"}, {}, {"client_dns": "9.9.9.9"}),
                                   ({}, {"#s-pdns": False}, {"panel_dns": False})):
            self.assertEqual(self._body(edit, checks=checks), {"confirm": False, **want})

    def test_speed_goes_with_the_rest(self):
        # решения Ч, Ч2б2.01: «Настройки сохранены», а предела скорости нет — он ждал своей кнопки; обе стороны — вместе: без
        # одной сервер снял бы её
        sh = {"shaping": {"down": "50", "up": "20"}}
        self.assertEqual(self._body({"#sh-down": "50", "#s-mtu": "1300"}), {"confirm": False, "client_mtu": 1300, **sh})
        self.assertEqual(self._body({"#sh-down": "50", "#s-mtu": "1300"}, proto="wg"), {"confirm": False, "wg": {"client_mtu": 1300, **sh}})
        self.assertEqual(self._body({"#sh-up": ""}), {"confirm": False, "shaping": {"down": None, "up": None}})

    def test_related_fields_go_together(self):
        b = self._body({"#s-extra": "b.example.com"})
        self.assertEqual(b, {"confirm": False, "client_host": "vpn.example.com", "extra_hosts": "b.example.com"})

    def test_locked_subnet_never_sent(self):
        import re
        js = _js("server.js")
        self.assertTrue(re.search(r"!V\.subnet_locked && typed\(\"#s-addr\"\)", js))


class QrWithoutLibraryTest(unittest.TestCase):
    """Л9.12: библиотека QR-кодов не загрузилась — окна клиента, «Установить на телефон» и 2FA открываются без QR,
    со «Скачать» и «Скопировать» (раньше вместо окна — «qrcode is not defined»)."""

    def test_qr_image_without_library(self):
        from tests.test_v125_fix import _fn, _node
        js = _js("clients.js")
        fn = _fn(js, "function qrImage(")
        out = _node(f"const esc = (x) => x, t = (x) => x; let qrSeq = 0; {fn}; process.stdout.write(JSON.stringify(qrImage('x')));")
        self.assertEqual(out, '""')


# Л2.02 (кэш различал «можно к запасному» и «нельзя») — запасной DNS для «Напрямую» убран в 1.27.0 (этап 2.3, часть 2),
# тест ушёл вместе с ним: имя правила без пути и то же имя у обычного клиента теперь спрашиваются одинаково


class RouteCheckMemoryTest(unittest.TestCase):
    """Л8.08: «Проверка маршрута» держала сети списков списками int Python (~36 байт на число) до перезапуска панели —
    и удалённых тоже. Теперь array по 4 байта, удалённый список забывается при следующей проверке."""

    def test_compact_and_forgets_deleted(self):
        import array
        from app import lists
        lists.save_cidrs("l808a", lists.parse_cidrs("1.2.3.0/24\n8.8.8.0/24\n10.0.0.0/8"))
        lists.save_cidrs("l808b", lists.parse_cidrs("9.9.9.0/24"))
        self.addCleanup(lists.delete_cidrs, "l808a")
        self.addCleanup(lists.delete_cidrs, "l808b")
        m = lists.Matcher()
        self.assertEqual(m.contains("l808a", "8.8.8.8"), "8.8.8.0/24")
        self.assertEqual(m.contains("l808a", "10.255.255.255"), "10.0.0.0/8")
        self.assertIsNone(m.contains("l808a", "8.8.9.1"))
        self.assertEqual(m.contains("l808b", "9.9.9.9"), "9.9.9.0/24")
        _, starts, ends = m._cache["l808a"]
        self.assertIsInstance(starts, array.array)
        self.assertIsInstance(ends, array.array)
        self.assertEqual(starts.itemsize, 4)
        lists.delete_cidrs("l808b")
        self.assertIsNone(m.contains("l808a", "8.8.9.1"))
        self.assertNotIn("l808b", m._cache)                  # удалённый список не держится
        self.assertIsNone(m.contains("l808b", "9.9.9.9"))


if __name__ == "__main__":
    unittest.main()

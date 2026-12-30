"""1.27.0, исправления по проверке Ц, часть 2 — установщик (решения владельца 2026-12-07).

1. Ц3-01: служба WireGuard на хосте не остаётся работать рядом с панелью, которая о ней не знает. «Новая панель не
   запустилась», перенос назад (`app.leave`) не удался — служба уходит всё равно, оболочкой; systemd её не остановил —
   файл службы остаётся (остановить потом), но её интерфейс прочь и запуска при загрузке нет, человеку — строка, код 1
   (стенд g2: клиент WireGuard 76 раз дошёл до сайта за мёртвым выходом рядом с 1.26.0 и после перезагрузки).
2. Ц3-02, Ц3-05: «здесь есть что-то от 1.27.0» — одна функция `has_1270` для отката, перехода в режим хоста и «новая панель
   не запустилась»; переход в режим хоста видит и один контейнер WireGuard (стенд g1: служба WireGuard не вставала — порт
   занят).
3. Ц2-03: wg и wg-quick панели — в своей папке (`system.WG_BIN_DIR`), служба зовёт их по полному пути и с этой папкой первой
   в PATH; откат и удаление убирают папку; чужой wg в /usr/local/bin не трогается.
4. Ц3-03: три защиты удаления, поломку которых не ловил ни один тест (M22, M24, M35 проверки).
Каждая защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне репозитория)."""
import contextlib
import io
import os
import re
import shutil
import signal
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_v127_wg3c import SH, W, Base, block, sh_fn  # noqa: E402
from test_v127_f2 import FakeDocker  # noqa: E402  (ставит окружение панели до её импорта)

from app import config, system, wginput  # noqa: E402

REFUSE = {"SYSTEMCTL_REFUSE": "disable --now awg-router-wg"}       # systemd не останавливает службу (как обёртка стенда g2)
HEAD = ('NAME=awg-router IMAGE=awg-router:latest OLD_IMAGE_ID=sha256:old ROUTER=awg-router-net LINK_NET=awgr-link\n'
        'warn() { echo "WARN $1"; }; die() { echo "DIE $1"; exit 1; }; step() { echo "STEP $1"; }; ok() { echo "OK $1"; }\n')


# ==================================================================================== 1. Ц3-01: служба WireGuard уходит
class HostServiceStopFailsTest(Base):
    """`wg_host_down`, когда systemd не останавливает службу: файл службы — на месте (иначе её нечем остановить потом, её
    PostDown — в нём), интерфейс awgw0 прочь (никто не пройдёт её NAT), ссылка автозапуска прочь (после перезагрузки не
    встанет), строка человеку, код 1. Раньше файл уходил молча, а служба работала дальше и поднималась после перезагрузки."""

    def body(self, tail):
        return f'DIR="{self.tmp}" WG_DATA="{self.wgd}"\n' + HEAD + sh_fn("socks_down") + sh_fn("host_unit_off") + sh_fn("wg_host_down") + sh_fn("exits_down") + sh_fn("link_mine") + sh_fn("router_down") + tail

    def test_refused(self):
        open(self.unit, "w").close()
        r, ls = self.run_sh(self.body('wg_host_down; echo "rc=$?"\n'), **REFUSE)
        self.assertIn("rc=1", r.stdout)
        self.assertIn("ip link del awgw0", ls)
        self.assertTrue(os.path.exists(self.unit))                       # остановить потом — им
        self.assertFalse(os.path.lexists(self.wants))                    # после перезагрузки не встанет
        self.assertIn("could not be stopped", r.stdout)
        self.assertIn("systemctl disable --now awg-router-wg", r.stdout) # что сделать руками
        self.assertTrue(os.path.isdir(self.progs))                       # её ExecStop зовёт их
        self.assertEqual(self.kept(), [f"{W}.conf", "clientsTable"])     # ключ и клиенты — на месте

    def test_stopped_goes_with_its_programs(self):
        open(self.unit, "w").close()
        r, ls = self.run_sh(self.body('wg_host_down; echo "rc=$?"\n'))
        self.assertIn("rc=0", r.stdout)
        self.assertNotIn("ip link del awgw0", ls)
        self.assertFalse(os.path.exists(self.unit))
        self.assertFalse(os.path.exists(self.progs))                      # wg, wg-quick панели — с ней (Ц2-03)
        self.assertNotIn("WARN", r.stdout)

    def test_no_service_nothing(self):
        r, ls = self.run_sh(self.body('wg_host_down; echo "rc=$?"\n'), **REFUSE)
        self.assertIn("rc=0", r.stdout)
        self.assertEqual(ls, [])

    def test_uninstall_goes_on(self):
        """Удаление без образа панели (router_down): служба не остановилась — маршрутизатор и остальное всё равно уходят."""
        open(self.unit, "w").close()
        r, ls = self.run_sh(self.body('router_down; echo "rc=$?"\n'), **REFUSE)
        self.assertIn("ip link del awgw0", ls)
        self.assertIn("docker rm -f awg-router-net", ls)
        self.assertLess(ls.index("ip link del awgw0"), ls.index("docker rm -f awg-router-net"))
        self.assertIn("rc=0", r.stdout)

    def badpanel(self, **env):
        body = (f'DIR="{self.tmp}" WG_DATA="{self.wgd}"\n' + HEAD + sh_fn("last_line") + sh_fn("old_panel_router")
                + sh_fn("link_mine") + sh_fn("has_1270") + sh_fn("socks_down") + sh_fn("host_unit_off") + sh_fn("wg_host_down") + sh_fn("exits_down") + sh_fn("router_down")
                + sh_fn("guard_down") + block('if [ ! -f "$DIR/data/status.json" ]; then'))
        return self.run_sh(body, **env)

    def test_bad_panel_leave_failed_and_systemd_refused(self):
        """Стенд g2 целиком в оболочке: поздняя панель сделала службу и упала, `app.leave` отказал (его remove_host — тем же
        systemctl), и оболочка не остановила службу — интерфейс прочь и без автозапуска раньше прежней панели."""
        open(self.unit, "w").close()
        r, ls = self.badpanel(RUN_RC="3", LEAVE_RC="1", **REFUSE)
        tag = ls.index("docker tag sha256:old awg-router:latest")
        self.assertLess(ls.index("ip link del awgw0"), tag)
        self.assertFalse(os.path.lexists(self.wants))
        self.assertIn("could not be stopped", r.stdout)
        self.assertIn("the previous one is started again", r.stdout)

    def test_to_container_refused(self):
        """Обратный переход «хост → контейнер»: служба не остановилась — её порт свободен (интерфейса нет), строка, без «Done»."""
        open(self.unit, "w").close()
        body = (f'DIR="{self.tmp}" WG_DATA="{self.wgd}" AWG_MODE=container\n' + HEAD + sh_fn("host_unit_off") + sh_fn("wg_host_down")
                + block("# Container mode after host mode (--reconfigure"))
        r, ls = self.run_sh(body, **REFUSE)
        self.assertIn("ip link del awgw0", ls)
        self.assertIn("could not be stopped", r.stdout)
        self.assertNotIn("OK Done", r.stdout)
        r, ls = self.run_sh(body)
        self.assertIn("OK Done", r.stdout)


# ======================================================================== 2. Ц3-02, Ц3-05: одна проверка «что-то от 1.27.0»
class Has1270Test(Base):
    """Каждый признак 1.27.0 по отдельности — «есть»; служба хоста — только без «router» (в режиме хоста она своя)."""

    def has(self, *args, **env):
        r, _ = self.run_sh(sh_fn("link_mine") + sh_fn("has_1270") + f'has_1270 "{self.tmp}" {" ".join(args)}; echo "rc=$?"\n', **env)
        return "rc=0" in r.stdout

    def test_each_sign(self):
        self.assertFalse(self.has())
        self.assertFalse(self.has("router"))
        for env in ({"ROUTER_THERE": "1"}, {"NET_THERE": "1"}, {"WG_THERE": "1"}):
            self.assertTrue(self.has(**env), env)
            self.assertTrue(self.has("router", **env), env)
        link = os.path.join(self.tmp, "data", "link.json")
        open(link, "w").close()
        self.assertTrue(self.has("router"))
        os.unlink(link)
        open(self.unit, "w").close()
        self.assertTrue(self.has())
        self.assertFalse(self.has("router"))

    def host_block(self, **env):
        body = (f'DIR="{self.tmp}" WG_DATA="{self.wgd}" SRV_DATA="{self.tmp}/srv" AWG_MODE=host\n' + HEAD
                + 'router_down() { echo "docker ROUTER_DOWN" >> "$DOCKER_LOG"; }\napp_autostart_back() { :; }\n'
                + sh_fn("last_line") + sh_fn("link_mine") + sh_fn("has_1270") + block("# Host mode (a move to the host, --reconfigure)"))
        return self.run_sh(body, **env)

    def test_host_mode_sees_the_wg_container_alone(self):
        """Стенд g1: маршрутизатора и связи нет, остался один контейнер WireGuard — переход в режим хоста убирает его
        (app.leave --free, router_down), иначе служба WireGuard хоста не возьмёт его порт."""
        r, ls = self.host_block(WG_THERE="1")
        self.assertTrue(any("app.leave --free" in x for x in ls), ls)
        self.assertIn("docker ROUTER_DOWN", ls)

    def test_host_mode_sees_the_link_mark_alone(self):
        open(os.path.join(self.tmp, "data", "link.json"), "w").close()
        r, ls = self.host_block()
        self.assertIn("docker ROUTER_DOWN", ls)

    def test_host_mode_leaves_its_own_service(self):
        open(self.unit, "w").close()
        r, ls = self.host_block()
        self.assertEqual([x for x in ls if "inspect" not in x], [])        # только смотрел
        self.assertTrue(os.path.exists(self.unit))

    def test_one_function_for_the_three_places(self):
        """Признаки 1.27.0 перечислены в одном месте — новый вход (SOCKS5, этап 2.4) дописывается туда один раз; три места,
        которые убирают 1.27.0, зовут его."""
        for sign in ("docker container inspect awg-router-net", "docker container inspect awg-router-wg",
                     "|| link_mine ", '[ -f "$1/data/link.json" ]'):
            self.assertEqual(SH.count(sign), 1, sign)
            self.assertIn(sign, sh_fn("has_1270"))
        for x in ('docker container inspect "$ROUTER"', 'docker network inspect "$LINK_NET" >/dev/null'):
            self.assertNotIn(x, SH)
        self.assertIn('has_1270 "$1" || return 0', sh_fn("leave_router"))
        self.assertIn('if [ "$AWG_MODE" = host ] && has_1270 "$DIR" container; then', SH)
        self.assertIn('if [ "$(old_panel_router)" = no ] && has_1270 "$DIR"; then', SH)
        # до своего первого вызова: откат зовёт его ещё до exec нового установщика
        self.assertLess(SH.index("has_1270() {"), SH.index("leave_router() {"))


# =================================================================== 3. Ц2-03: wg и wg-quick панели — в своей папке
class OwnProgramsTest(unittest.TestCase):
    def test_service_calls_its_own(self):
        u = wginput.unit_text("/opt/awg-router/awg-server/wg")
        env = next(ln for ln in u.splitlines() if ln.startswith("Environment=PATH="))
        path = env.split("=", 2)[2].split(":")
        self.assertEqual(path[0], system.WG_BIN_DIR)                      # wg-quick зовёт wg по имени — панели
        self.assertIn("/usr/local/bin", path)                             # awg-quick и awg запасного пути
        start = next(ln for ln in u.splitlines() if ln.startswith("ExecStart="))
        self.assertIn(f"exec {system.WG_BIN_DIR}/wg-quick up", start)
        self.assertNotIn("/usr/local/bin/wg-quick", u)
        self.assertLess(u.index("Environment=PATH="), u.index("ExecStart="))

    def test_installer_knows_the_same_folder(self):
        m = re.search(r'^WG_BIN="([^"]+)"', SH, re.M)
        self.assertEqual(m.group(1), system.WG_BIN_ROOT)
        self.assertEqual(os.path.dirname(system.WG_BIN_DIR), system.WG_BIN_ROOT)

    def host(self):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root)
        src = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, src)
        for n in system.HOST_PROGRAMS + system.WG_PROGRAMS:
            with open(os.path.join(src, n), "w") as f:
                f.write(f"panel {n}\n")
        t = system.HostTarget("awg0")
        es = contextlib.ExitStack()
        self.addCleanup(es.close)
        for p in (mock.patch.object(config, "HOST_ROOT", root),
                  mock.patch.object(system.shutil, "which", side_effect=lambda n: os.path.join(src, n)),
                  mock.patch.object(t, "native")):
            es.enter_context(p)
        t.host_path = lambda p: root + p
        return root, t

    def test_install_puts_them_in_its_folder_and_leaves_a_foreign_wg(self):
        root, t = self.host()
        os.makedirs(root + "/usr/local/bin")
        with open(root + "/usr/local/bin/wg", "w") as f:
            f.write("the owner's own wg\n")
        system.install_host_runtime(t)
        for n in system.WG_PROGRAMS:
            with open(root + f"{system.WG_BIN_DIR}/{n}") as f:
                self.assertEqual(f.read(), f"panel {n}\n")
        with open(root + "/usr/local/bin/wg") as f:
            self.assertEqual(f.read(), "the owner's own wg\n")          # чужой не заменён
        self.assertFalse(os.path.exists(root + "/usr/local/bin/wg-quick"))
        self.assertTrue(os.path.exists(root + "/usr/local/bin/awg"))

    def test_remove_host_takes_its_folder(self):
        root, _ = self.host()
        os.makedirs(root + system.WG_BIN_DIR)
        open(root + f"{system.WG_BIN_DIR}/wg", "w").close()
        os.makedirs(root + "/usr/local/bin")
        open(root + "/usr/local/bin/wg", "w").close()
        os.makedirs(root + os.path.dirname(system.WG_UNIT_PATH))
        open(root + system.WG_UNIT_PATH, "w").close()
        with mock.patch.object(wginput, "_host"), mock.patch.object(wginput, "host_dir", return_value=None):
            out = wginput.remove_host()
        self.assertFalse(os.path.exists(root + system.WG_BIN_ROOT))
        self.assertTrue(os.path.exists(root + "/usr/local/bin/wg"))       # чужой — на месте
        self.assertTrue(out)
        # службы уже нет, а папка осталась (оборванное удаление) — тоже прочь
        os.makedirs(root + system.WG_BIN_DIR)
        out = wginput.remove_host()
        self.assertFalse(os.path.exists(root + system.WG_BIN_ROOT))
        self.assertEqual(len(out), 1)
        self.assertEqual(wginput.remove_host(), [])

    def test_systemd_refusal_keeps_the_programs(self):
        root, _ = self.host()
        os.makedirs(root + system.WG_BIN_DIR)
        os.makedirs(root + os.path.dirname(system.WG_UNIT_PATH))
        open(root + system.WG_UNIT_PATH, "w").close()
        with mock.patch.object(wginput, "_host", side_effect=system.SysError("timeout")):
            with self.assertRaises(system.SysError):
                wginput.remove_host()
        self.assertTrue(os.path.isdir(root + system.WG_BIN_DIR))           # её ExecStop зовёт их

    def test_folder_trouble_is_not_a_failed_rollback(self):
        root, _ = self.host()
        os.makedirs(root + system.WG_BIN_DIR)
        with mock.patch.object(wginput.shutil, "rmtree", side_effect=OSError("busy")):
            self.assertEqual(wginput.remove_host(), [])                  # не исключение: откат идёт дальше


# ========================================================================= 4. Ц3-03: три защиты удаления под тестом
class UninstallGoesOnTest(unittest.TestCase):
    """M22: отказ убрать службу WireGuard в `app.uninstall` (режим хоста) — строка, а правила панели всё равно снимаются
    (иначе они оставались на хосте до перезагрузки)."""

    def test_teardown_after_a_failed_service(self):
        from app import uninstall
        eng = mock.Mock()
        eng.remove_own_addrs.return_value = []
        t = mock.Mock(exists=True, conf_path="/x", read_file=lambda p: "")
        t.name = "host"
        h = signal.getsignal(signal.SIGHUP)
        self.addCleanup(signal.signal, signal.SIGHUP, h)
        out = io.StringIO()
        with mock.patch.object(config, "AWG_MODE", "host"), mock.patch.object(uninstall, "Engine", return_value=eng), \
                mock.patch.object(uninstall, "Store"), mock.patch.object(uninstall.webfront, "remove"), \
                mock.patch.object(wginput, "remove_host", side_effect=system.SysError("systemd did not answer")), \
                mock.patch.object(system, "discover", return_value=t), contextlib.redirect_stdout(out):
            uninstall.main()
        eng.teardown.assert_called_once()
        self.assertIn("Could not remove the WireGuard server on the host", out.getvalue())


class StartAppLeftStatusTest(unittest.TestCase):
    """M24: запускается только «exited» — как запустил бы Docker со своей политикой. «created» (контейнер прямо сейчас
    собирают) и «dead» (Docker не смог его убрать) — не трогать."""

    def run_left(self, status):
        d = FakeDocker()
        d.add("amnezia-awg2", running=False)
        d.c["amnezia-awg2"]["status"] = status
        with contextlib.ExitStack() as es:
            for p in d.patches():
                es.enter_context(p)
            es.enter_context(mock.patch.object(system, "_app_saved", return_value={"amnezia-awg2": "always"}))
            es.enter_context(mock.patch.object(system, "_stopped_by_hand", return_value=False))
            system.start_app_left()
        return [x for x in d.log if x[0] == "POST" and x[1].endswith("/start")]

    def test_only_exited(self):
        self.assertEqual(len(self.run_left("exited")), 1)
        for st in ("created", "dead", "removing", "paused"):
            self.assertEqual(self.run_left(st), [], st)


@unittest.skipUnless(shutil.which("bash"), "needs bash")
class WgKeysOnlyUnderThePanelTest(unittest.TestCase):
    """M35: «убрать сервер» удаляет ключи WireGuard только в папке панели (с её docker-compose.yml) — не чужую
    `awg-server/wg` по неверному `$DIR`."""

    def setUp(self):
        import test_movehost as tm
        self.m = tm.InstallerMoveTest("test_uninstall_removes_own_server")
        self.m.setUp()
        self.addCleanup(self.m.doCleanups)
        self.wgd = os.path.join(self.m.tmp, "awg-server", "wg")
        os.makedirs(self.wgd)
        with open(os.path.join(self.wgd, f"{config.WG_IFACE}.conf"), "w") as f:
            f.write("[Interface]\n")
        self.m.container("amnezia-awg2", ours=True)

    def test_not_a_panel_folder(self):
        out, log = self.m.run_sh(self.m.uninstall_block(), answers="yes,2,1")
        self.assertTrue(os.path.exists(os.path.join(self.wgd, f"{config.WG_IFACE}.conf")), out)

    def test_the_panel_folder(self):
        open(os.path.join(self.m.tmp, "docker-compose.yml"), "w").close()
        out, log = self.m.run_sh(self.m.uninstall_block(), answers="yes,2,1")
        self.assertFalse(os.path.exists(self.wgd))


if __name__ == "__main__":
    unittest.main()

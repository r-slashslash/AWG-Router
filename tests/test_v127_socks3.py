"""1.27.0, этап 2.4, часть 3в: вход SOCKS5 уходит первым на каждом пути ухода панели — откат ниже 1.27.0, удаление, переход
в режим хоста, «новая панель не запустилась» (урок «обратный переход»: кто убирает то, что сделал новый код).

Зачем: у входа SOCKS5 открытый порт. Пока его программа работает, она держит порт и принимает логины (сканеры находят его
сразу и подбирают пароли), а без маршрутизатора вошедшим идти некуда. Ни прежняя версия, ни жизнь без панели о нём не знают —
до этой части откат и удаление оставляли его работать. Пользователи, порт и подсеть остаются в его папке: снова вперёд или
новая установка делают тот же вход (те же логины и порт); удаление с «убрать серверы» убирает и их.

Каждая защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне репозитория)."""
import contextlib
import io
import os
import shutil
import signal
import subprocess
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

from app import config, routernet, socksbox, system, wginput  # noqa: E402

import test_v127_router as tr  # noqa: E402

SCONF = "[Interface]\nAddress = 10.8.3.1/24\nListenPort = 4777\n"
with open(os.path.join(ROOT, "install.sh")) as _f:
    SH = _f.read()


def sh_fn(name: str) -> str:
    a = SH.index(name + "() {")
    return SH[a:SH.index("\n}\n", a) + 3]


def socks_folder(test) -> str:
    """Папка входа SOCKS5 на «хосте»: файл панели (пользователи, порт), подпапка run с файлом стража и настройками программы."""
    d = tempfile.mkdtemp()
    test.addCleanup(shutil.rmtree, d)
    with open(os.path.join(d, socksbox.CONF_NAME), "w") as f:
        f.write(SCONF)
    os.makedirs(os.path.join(d, socksbox.RUN))
    for n in (socksbox.GUARD, socksbox.INPUT_CONF):
        with open(os.path.join(d, socksbox.RUN, n), "w") as f:
            f.write("x\n")
    return d


class FakeDocker:
    """Docker с входами SOCKS5 и WireGuard: inspect по имени находит и остановленный (как настоящий), DELETE убирает. Журнал
    вызовов — по порядку; fail — (метод, имя контейнера) → SysError."""

    def __init__(self, socks_dir=None, socks=True, socks_running=True, wg=False):
        self.c = {}
        if socks:
            self.c[config.SOCKS_NAME] = {"running": socks_running, "policy": "always", "pid": 77,
                                         "mount": f"{socks_dir}/{socksbox.RUN}" if socks_dir else None,
                                         "dest": config.SOCKS_DIR}
        if wg:
            self.c[config.WG_NAME] = {"running": True, "policy": "always", "pid": 88, "mount": None,
                                      "dest": config.WG_DIR}
        self.log = []
        self.fail = None

    def get(self, path):
        for name, c in self.c.items():
            if path.startswith(f"/containers/{name}/json"):
                return {"Id": name, "Name": "/" + name, "Image": "sha256:new",
                        "State": {"Running": c["running"], "Pid": c["pid"] if c["running"] else 0,
                                  "Status": "running" if c["running"] else "exited"},
                        "HostConfig": {"RestartPolicy": {"Name": c["policy"]}, "NetworkMode": config.LINK_NAME},
                        "Mounts": [{"Type": "bind", "Source": c["mount"], "Destination": c["dest"]}] if c["mount"] else []}
        return None

    def api(self, method, path, timeout=10, body=None):
        base = path.split("?")[0]
        self.log.append((method, base))
        for name in list(self.c):
            if base.startswith(f"/containers/{name}"):
                if self.fail == (method, name):
                    raise system.SysError("docker: boom")
                c = self.c[name]
                if method == "DELETE":
                    del self.c[name]
                elif base.endswith("/update"):
                    c["policy"] = body["RestartPolicy"]["Name"]
                elif base.endswith("/stop"):
                    c["running"] = False
        return {}

    def patches(self):
        return [mock.patch.object(system, "docker_get", side_effect=self.get),
                mock.patch.object(system, "docker_api", side_effect=self.api)]

    def deleted(self):
        return [p.split("/")[2] for m, p in self.log if m == "DELETE" and p.startswith("/containers/")]


def patched(test, *ps):
    es = contextlib.ExitStack()
    for p in ps:
        es.enter_context(p)
    test.addCleanup(es.close)


# ============================================================================================ «есть ли 1.27.0»
class PresentTest(unittest.TestCase):
    """Один вход SOCKS5 (маршрутизатора и связи уже нет: оборванный переход, уборка руками) — тоже «здесь есть 1.27.0»:
    откат и удаление идут его убирать, а не отвечают «нечего возвращать»."""

    def check(self, **kw):
        d = FakeDocker(**kw)
        with contextlib.ExitStack() as es:
            for p in [mock.patch.object(routernet, "LINK_MARK", "/nonexistent/link.json"), *d.patches()]:
                es.enter_context(p)
            return routernet.present()

    def test_socks_input_alone(self):
        self.assertTrue(self.check())
        self.assertTrue(self.check(socks_running=False))                  # и остановленный (урок «остановленный — тоже»)
        self.assertFalse(self.check(socks=False))


# ======================================================================================== снять устройство 1.27.0
class DismantleTest(unittest.TestCase):
    """routernet.dismantle (откат, удаление, режим хоста): вход SOCKS5 — самым первым, раньше входа WireGuard и раньше всего,
    что трогает вход AmneziaWG; работающий и остановленный; файл стража — прочь, пользователи — в папке. Не убрался — откат
    (strict) не идёт дальше, удаление и режим хоста идут."""

    def setUp(self):
        self.dir = socks_folder(self)
        mark = os.path.join(self.dir, "link.json")
        self.ps = [mock.patch.object(config, "HOST_ROOT", ""), mock.patch.object(routernet, "LINK_MARK", mark),
                   mock.patch.object(routernet, "outguard_drop"), mock.patch.object(system, "gate_open")]

    def go(self, d, s, hold=("HOLD\n", "V6\n"), **kw):
        patched(self, *d.patches(), *self.ps)
        order = []
        s.ns_orig = s.ns
        s.ns = lambda cmd, **k: order.append(("srv", d.deleted()[:])) or s.ns_orig(cmd, **k)
        done = routernet.dismantle("amnezia-awg2", s, hold, restart=False, **kw)
        return done, order

    def test_first_of_all(self):
        d = FakeDocker(self.dir, wg=True)
        s = tr.FakeSrv(own=True)
        done, order = self.go(d, s, strict=True)
        self.assertEqual(d.deleted()[:2], [config.SOCKS_NAME, config.WG_NAME])
        self.assertTrue(order)
        self.assertIn(config.SOCKS_NAME, order[0][1])          # первое касание входа AmneziaWG — уже без входа SOCKS5
        self.assertTrue(any("SOCKS5 input" in x and "users stay" in x for x in done), done)

    def test_users_kept_guard_gone(self):
        d = FakeDocker(self.dir)
        self.go(d, tr.FakeSrv(own=True), strict=True)
        self.assertNotIn(config.SOCKS_NAME, d.c)
        self.assertTrue(os.path.exists(os.path.join(self.dir, socksbox.CONF_NAME)))        # пользователи, порт, подсеть
        self.assertFalse(os.path.exists(os.path.join(self.dir, socksbox.RUN, socksbox.GUARD)))

    def test_stopped_too(self):
        d = FakeDocker(self.dir, socks_running=False)
        self.go(d, tr.FakeSrv(own=True), strict=True)
        self.assertNotIn(config.SOCKS_NAME, d.c)

    def test_strict_stops_before_anything(self):
        d = FakeDocker(self.dir, wg=True)
        d.fail = ("DELETE", config.SOCKS_NAME)
        s = tr.FakeSrv(own=True)
        patched(self, *d.patches(), *self.ps)
        with self.assertRaises(system.SysError):
            routernet.dismantle("amnezia-awg2", s, ("HOLD\n", "V6\n"), strict=True)
        self.assertEqual(s.calls, [])                       # вход AmneziaWG не тронут: откат не начинался
        self.assertIn(config.WG_NAME, d.c)                  # и вход WireGuard
        self.assertTrue(os.path.exists(os.path.join(self.dir, socksbox.RUN, socksbox.GUARD)))

    def test_uninstall_goes_on(self):
        d = FakeDocker(self.dir, wg=True)
        d.fail = ("DELETE", config.SOCKS_NAME)
        s = tr.FakeSrv(own=True)
        done, _ = self.go(d, s, hold=None)
        self.assertTrue(any("SOCKS5 input" in x and "could not be removed" in x for x in done), done)
        self.assertNotIn(config.WG_NAME, d.c)               # остальное снято (вход SOCKS5 уберёт установщик)
        self.assertTrue(any(c[:3] == ["nft", "delete", "table"] for c in s.calls))


# ======================================================================================= откат: app.leave
class LeaveTest(unittest.TestCase):
    """app.leave: вход SOCKS5 уходит раньше всего — до входа WireGuard, до поиска и запуска входа AmneziaWG и до правил; не
    убрался — отката нет (rc 1, ничего не тронуто), режим хоста (--free) идёт дальше."""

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
            order.append("socks")
            if fail:
                raise system.SysError("boom")
            return [f"the SOCKS5 input {config.SOCKS_NAME} is removed"]
        out = io.StringIO()
        with mock.patch.object(routernet, "present", return_value=True), \
                mock.patch.object(socksbox, "remove", side_effect=rm), \
                mock.patch.object(wginput, "remove", side_effect=lambda: order.append("wg") or []), \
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
        self.assertEqual(order[:3], ["socks", "wg", "find"])
        self.assertEqual(order[-1], ("dis", {"strict": True}))
        self.assertIn("awg-router-socks is removed", out)

    def test_failure_no_rollback(self):
        rc, order, out = self.run_main(fail=True)
        self.assertEqual(rc, 1)
        self.assertEqual(order, ["socks"])
        self.assertIn("The SOCKS5 input (awg-router-socks) can't be removed", out)
        self.assertIn("Nothing was rolled back", out)

    def test_host_mode_goes_on(self):
        rc, order, out = self.run_main(["--free"], fail=True)
        self.assertEqual(rc, 0)
        self.assertEqual(order[:2], ["socks", "wg"])
        self.assertEqual(order[-1], ("dis", {"strict": False}))


# =================================================================================== удаление в режиме хоста
class UninstallHostTest(unittest.TestCase):
    """app.uninstall в режиме хоста: контейнер входа SOCKS5 (оставшийся от режима контейнера; в части 3в2 — вход режима хоста)
    — прочь первым, раньше службы WireGuard и правил панели; не убрался — удаление идёт дальше (его уберёт установщик)."""

    def go(self, fail=False):
        from app import uninstall
        order = []
        eng = mock.Mock()
        eng.remove_own_addrs.return_value = []
        eng.teardown.side_effect = lambda: order.append("teardown")
        t = mock.Mock(exists=True, conf_path="/x", read_file=lambda p: "")
        t.name = "host"

        def rm(**kw):
            order.append("socks")
            self.kw = kw
            if fail:
                raise system.SysError("boom")
            return [f"the SOCKS5 input {config.SOCKS_NAME} is removed"]
        h = signal.getsignal(signal.SIGHUP)
        self.addCleanup(signal.signal, signal.SIGHUP, h)
        out = io.StringIO()
        with mock.patch.object(config, "AWG_MODE", "host"), mock.patch.object(uninstall, "Engine", return_value=eng), \
                mock.patch.object(uninstall, "Store"), mock.patch.object(uninstall.webfront, "remove"), \
                mock.patch.object(socksbox, "remove", side_effect=rm), \
                mock.patch.object(wginput, "remove_host", side_effect=lambda: order.append("wg-host") or ["x"]), \
                mock.patch.object(system, "discover", return_value=t), contextlib.redirect_stdout(out):
            uninstall.main()
        return order, out.getvalue()

    def test_first(self):
        order, out = self.go()
        self.assertEqual(order, ["socks", "wg-host", "teardown"])
        self.assertIn("The SOCKS5 input awg-router-socks is removed", out)
        self.assertTrue(self.kw.get("host"))            # и его кабель, пересылка и NAT на хосте (часть 3в2)

    def test_failure_goes_on(self):
        order, out = self.go(fail=True)
        self.assertEqual(order, ["socks", "wg-host", "teardown"])
        self.assertIn("Could not remove the SOCKS5 input", out)


# ============================================================================== проход панели в режиме хоста
class HostPassTest(unittest.TestCase):
    """Режим хоста, SOCKS5 выключен (с части 3в2 вход в режиме хоста работает — tests/test_v127_socks4.py): контейнер входа
    (и оставшийся от режима контейнера) проход останавливает — сначала политика «no», потом остановка, а ещё раньше —
    кабель, пересылка и NAT его подсети на хосте (host_down). Пользователи остаются."""

    def setUp(self):
        self.dir = socks_folder(self)
        self.d = FakeDocker(self.dir)
        patched(self, *self.d.patches(), mock.patch.object(config, "DRY_RUN", False),
                mock.patch.object(config, "SOCKS_HOST_DIR", self.dir), mock.patch.object(config, "HOST_ROOT", ""))
        self.e = tr.eng()

    def test_left_container_stopped(self):
        t = system.HostTarget("awg0")
        with mock.patch.object(socksbox, "host_down", side_effect=lambda *a: self.d.log.append(("host", "down")) or []):
            self.e._sync_socks_input(t, tr.st(socks={"on": False}))
        c = self.d.c[config.SOCKS_NAME]
        self.assertEqual((c["policy"], c["running"]), ("no", False))
        self.assertEqual([p.rsplit("/", 1)[-1] for _, p in self.d.log], ["down", "update", "stop"])
        self.assertIsNone(t.socks_net)
        self.assertTrue(os.path.exists(os.path.join(self.dir, socksbox.CONF_NAME)))
        self.d.log.clear()
        with mock.patch.object(socksbox, "host_down", return_value=[]):
            self.e._sync_socks_input(t, tr.st(socks={"on": False}))
        self.assertEqual(self.d.log, [])                     # стоит — больше ничего

    def test_failure_said_once(self):
        self.d.fail = ("POST", config.SOCKS_NAME)
        with mock.patch.object(socksbox, "host_down", return_value=[]):
            for _ in range(2):
                self.e._sync_socks_input(system.HostTarget("awg0"), tr.st(socks={"on": False}))
        self.assertEqual([c.args[1].key for c in self.e.event.call_args_list], ["ev.socks_input_failed"])


# ======================================================================================= установщик (оболочка)
FAKE_DOCKER = r"""#!/usr/bin/env bash
echo "docker $*" >> "$DOCKER_LOG"
case "$1" in
  container) [ "$2" = inspect ] || exit 0
             case "$3" in
               awg-router-net) [ "${ROUTER_THERE:-0}" = 1 ]; exit $? ;;
               awg-router-wg) [ "${WG_THERE:-0}" = 1 ]; exit $? ;;
               awg-router-socks) [ "${SOCKS_THERE:-0}" = 1 ]; exit $? ;;
             esac; exit 1 ;;
  network) [ "$2" = inspect ] && { [ "${NET_THERE:-0}" = 1 ] || exit 1; echo link; }; exit 0 ;;
  image) [ "$2" = inspect ] && { echo "sha256:new"; exit 0; }; exit 0 ;;
  run) exit "${RUN_RC:-0}" ;;
  compose) case "$*" in *app.leave*) echo "left the router"; exit "${LEAVE_RC:-0}" ;; esac; exit 0 ;;
esac
exit 0
"""


@unittest.skipUnless(shutil.which("bash") and shutil.which("flock"), "needs bash and flock")
class ShellTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        b = os.path.join(self.tmp, "bin")
        os.makedirs(b)
        for n, text in (("docker", FAKE_DOCKER), ("systemctl", '#!/bin/sh\necho "systemctl $*" >>"$DOCKER_LOG"\n'),
                        ("ip", '#!/bin/sh\necho "ip $*" >>"$DOCKER_LOG"\n'), ("nft", '#!/bin/sh\n[ "$1" != list ]\n')):      # таблиц на хосте нет
            with open(os.path.join(b, n), "w") as f:
                f.write(text)
            os.chmod(os.path.join(b, n), 0o755)
        os.makedirs(os.path.join(self.tmp, "data"))
        self.sd = os.path.join(self.tmp, "awg-server", "socks")
        os.makedirs(os.path.join(self.sd, "run"))
        for n in ("socks.conf", "clientsTable", "run/guard.nft", "run/input.json"):
            open(os.path.join(self.sd, n), "w").close()
        self.log = os.path.join(self.tmp, "docker.log")
        self.env = {**os.environ, "PATH": f"{b}:{os.environ['PATH']}", "DOCKER_LOG": self.log,
                    "WG_UNIT_FILE": os.path.join(self.tmp, "awg-router-wg.service")}

    def run_sh(self, body, **env):
        open(self.log, "w").close()
        head = (f'DIR="{self.tmp}" NAME=awg-router IMAGE=awg-router:latest OLD_IMAGE_ID=sha256:old\n'
                'warn() { echo "WARN $1"; }; die() { echo "DIE $1"; exit 1; }; step() { echo "STEP $1"; }\n'
                'ok() { echo "OK $1"; }\n')
        r = subprocess.run(["bash", "-uo", "pipefail", "-c", sh_fn("own_session") + head + body],
                           env={**self.env, **env}, capture_output=True, text=True, timeout=30)
        with open(self.log) as f:
            return r, f.read().splitlines()

    def has(self, *args, **env):
        r, _ = self.run_sh(sh_fn("link_mine") + sh_fn("has_1270") + f'has_1270 "{self.tmp}" {" ".join(args)}; echo "rc=$?"\n', **env)
        return "rc=0" in r.stdout

    def test_has_1270_sees_the_socks_input_alone(self):
        self.assertFalse(self.has())
        self.assertTrue(self.has(SOCKS_THERE="1"))
        self.assertTrue(self.has("router", SOCKS_THERE="1"))      # и переход в режим хоста его видит
        sign = "docker container inspect awg-router-socks"
        self.assertEqual(SH.count(sign), 1)                        # одна строка — в одной функции (Ц3-05)
        self.assertIn(sign, sh_fn("has_1270"))

    def test_router_down_removes_it_first(self):
        r, ls = self.run_sh(sh_fn("socks_down") + sh_fn("host_unit_off") + sh_fn("wg_host_down") + sh_fn("exits_down") + sh_fn("router_down") + "router_down\n")
        self.assertLess(ls.index("docker rm -f awg-router-socks"), ls.index("docker rm -f awg-router-wg"))
        self.assertLess(ls.index("docker rm -f awg-router-socks"), ls.index("docker rm -f awg-router-net"))
        self.assertEqual(sorted(os.listdir(os.path.join(self.sd, "run"))), ["input.json"])   # файл стража — прочь
        self.assertEqual(sorted(os.listdir(self.sd)), ["clientsTable", "run", "socks.conf"])   # пользователи — на месте

    def test_rollback_with_only_the_socks_input(self):
        fns = "".join(sh_fn(n) for n in ("ver_ge", "image_ref", "docker_arch", "pull_image", "old_images", "docker_up", "start_daemon", "link_mine", "has_1270",
                                          "leave_router"))
        r, ls = self.run_sh(fns + f'leave_router "{self.tmp}"\necho "rc=$?"\n', SOCKS_THERE="1")
        self.assertTrue(any("python3 -m app.leave" in x for x in ls), ls)
        r, ls = self.run_sh(fns + f'leave_router "{self.tmp}"\necho "rc=$?"\n')
        self.assertFalse(any("python3 -m app.leave" in x for x in ls), ls)

    def badpanel(self, **env):
        a = SH.index('if [ ! -f "$DIR/data/status.json" ]; then')
        blk = SH[a:SH.index("\n  die \"The panel did not start\"\nfi\n", a)] + '\n  die "The panel did not start"\nfi\n'
        body = (sh_fn("last_line") + sh_fn("old_panel_router") + sh_fn("link_mine") + sh_fn("has_1270") + sh_fn("socks_down")
                + sh_fn("host_unit_off") + sh_fn("wg_host_down") + sh_fn("exits_down") + sh_fn("router_down")
                + sh_fn("our_container") + sh_fn("closed_table") + sh_fn("closed_table6") + sh_fn("guard_down") + blk)
        return self.run_sh(body, **env)

    def test_bad_panel_leave_failed(self):
        """Новая панель не запустилась, прежняя — до 1.27.0, перенос назад (app.leave) не удался: вход SOCKS5 уходит всё равно
        — оболочкой, раньше прежней панели (она о нём не знает, а его порт открыт)."""
        r, ls = self.badpanel(RUN_RC="3", LEAVE_RC="1", SOCKS_THERE="1")
        self.assertIn("docker rm -f awg-router-socks", ls)
        self.assertLess(ls.index("docker rm -f awg-router-socks"), ls.index("docker tag sha256:old awg-router:latest"))
        self.assertIn("docker rm -f awg-router-net", ls)                  # и маршрутизатор: стража снимает оболочка (Щ3.05)

    def test_bad_panel_leave_done(self):
        r, ls = self.badpanel(RUN_RC="3", SOCKS_THERE="1")
        self.assertLess(ls.index("docker rm -f awg-router-socks"), ls.index("docker tag sha256:old awg-router:latest"))

    def test_host_mode_switch_with_the_socks_input_alone(self):
        a = SH.index("# Host mode (a move to the host, --reconfigure)")
        b = SH.index("if [ \"$AWG_MODE\" = host ] && has_1270", a)
        blk = SH[b:SH.index("\nfi\n", b) + 4]
        body = (f'AWG_MODE=host SRV_DATA="{self.tmp}/srv"\n' + 'router_down() { echo "docker ROUTER_DOWN" >> "$DOCKER_LOG"; }\n'
                + 'app_autostart_back() { :; }\n' + sh_fn("last_line") + sh_fn("link_mine") + sh_fn("has_1270") + blk)
        r, ls = self.run_sh(body, SOCKS_THERE="1")
        self.assertTrue(any("app.leave --free" in x for x in ls), ls)
        self.assertIn("docker ROUTER_DOWN", ls)


# ===================================================================== удаление: вопрос о серверах и папка входа
@unittest.skipUnless(shutil.which("bash"), "needs bash")
class UninstallTest(unittest.TestCase):
    """Удаление панели: контейнер входа SOCKS5 уходит всегда (без панели вошедшим идти некуда); его пользователи (логины,
    пароли, порт) — вместе с серверами, если их убирают, иначе — с папкой панели. Вопрос о серверах называет и их."""

    def setUp(self):
        import test_movehost as tm
        self.m = tm.InstallerMoveTest("test_uninstall_removes_own_server")
        self.m.setUp()
        self.addCleanup(self.m.doCleanups)
        self.sd = os.path.join(self.m.tmp, "awg-server", "socks")
        os.makedirs(os.path.join(self.sd, "run"))
        with open(os.path.join(self.sd, "socks.conf"), "w") as f:
            f.write(SCONF)
        open(os.path.join(self.sd, "run", "guard.nft"), "w").close()
        open(os.path.join(self.m.tmp, "docker-compose.yml"), "w").close()

    def go(self, answers):
        return self.m.run_sh(self.m.uninstall_block(), answers=answers)

    def test_keep_keeps_users(self):
        self.m.container("amnezia-awg2", ours=True)
        out, log = self.go("yes,1")
        self.assertIn("in container amnezia-awg2 and the SOCKS5 users — what should happen to them?", out)
        self.assertIn("SOCKS5 keeps its users and port for a new install", out)
        self.assertIn("docker rm -f awg-router-socks", log)
        self.assertTrue(os.path.exists(os.path.join(self.sd, "socks.conf")))
        self.assertFalse(os.path.exists(os.path.join(self.sd, "run", "guard.nft")))
        self.assertIn("its users and port are kept in", out)

    def test_remove_removes_users(self):
        self.m.container("amnezia-awg2", ours=True)
        out, log = self.go("yes,2,1")
        self.assertIn("docker rm -f awg-router-socks", log)
        self.assertFalse(os.path.exists(self.sd))
        self.assertIn("The SOCKS5 users removed", out)
        self.assertTrue(os.path.exists(os.path.join(self.m.tmp, "docker-compose.yml")))   # настройки панели оставлены

    def test_with_wireguard_too(self):
        wgd = os.path.join(self.m.tmp, "awg-server", "wg")
        os.makedirs(wgd)
        self.m.container("amnezia-awg2", ours=True)
        out, log = self.go("yes,1")
        self.assertIn("the WireGuard server and the SOCKS5 users — what should happen to them?", out)
        self.assertIn("WireGuard and SOCKS5 keep their keys, users and ports", out)

    def test_app_container_users_follow_the_panel_folder(self):
        self.m.container("amnezia-awg2")                     # не панелью: вопроса о сервере нет
        out, log = self.go("yes,1")
        self.assertIn("the SOCKS5 users) — what should happen to them?", out)
        self.assertTrue(os.path.exists(self.sd))

    def test_without_socks_as_before(self):
        shutil.rmtree(self.sd)
        self.m.container("amnezia-awg2", ours=True)
        out, log = self.go("yes,1")
        self.assertIn("The AmneziaWG server in container amnezia-awg2 — what should happen to it?", out)
        self.assertNotIn("SOCKS5", out)


@unittest.skipUnless(shutil.which("bash"), "needs bash")
class OldImageTest(unittest.TestCase):
    """Обновление: вход SOCKS5 работает на образе панели и держал прежний образ — выключенный (остановлен) навсегда, включённый —
    пока новая панель не сделает его заново: `docker image rm` прежнего образа отказывал, и на каждом обновлении на диске
    оставалось ~100–150 МБ. Контейнер на прежнем образе уходит раньше образа (панель делает его с нового; пользователи и порт —
    в папке); на новом образе — не трогается."""

    def go(self, image):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        b = os.path.join(tmp, "bin")
        os.makedirs(b)
        log = os.path.join(tmp, "docker.log")
        # вход SOCKS5 выключен (остановлен): его Id и образ; WireGuard — нет
        with open(os.path.join(b, "docker"), "w") as f:
            f.write('#!/bin/sh\necho "docker $*" >> "$DOCKER_LOG"\n'
                    'case "$*" in "container inspect -f {{.Id}} {{.Image}} {{.State.Running}} awg-router-socks")\n'
                    '    [ -n "$SOCKS_IMAGE" ] || exit 1; echo "5ocks $SOCKS_IMAGE false" ;;\n'
                    '  "container inspect "*) exit 1 ;;\n'
                    '  "image inspect -f {{.Id}} awg-router:latest") echo sha256:new ;; esac\nexit 0\n')
        os.chmod(os.path.join(b, "docker"), 0o755)
        # с этапа 2.5 — функция old_image_gone (и входы WireGuard, и SOCKS5 — по Id)
        a = SH.index("old_inputs() {")
        blk = SH[a:SH.index("\n}\n", SH.index("old_image_gone() {")) + 3]
        # прежний образ — в списке до первого изменения (old_images_mark, этап 2.5, часть 4), уходит listed_images_gone
        b2 = SH.index("listed_images_gone() {")
        blk += SH[b2:SH.index("\n}\n", b2) + 3]
        os.makedirs(os.path.join(tmp, "data"))
        with open(os.path.join(tmp, "data", "old-images"), "w") as f:
            f.write("sha256:old\n")
        open(log, "w").close()
        subprocess.run(["bash", "-uo", "pipefail", "-c", f"DIR={tmp} IMAGE=awg-router:latest OLD_IMAGE_ID=sha256:old SRV_NAME=amnezia-awg2 ROUTER=awg-router-net\n" + blk
                        + "old_image_gone\n"],
                       env={**os.environ, "PATH": f"{b}:{os.environ['PATH']}", "DOCKER_LOG": log, "SOCKS_IMAGE": image},
                       check=True, timeout=30)
        with open(log) as f:
            return f.read().splitlines()

    def test_on_the_old_image_goes_first(self):
        ls = self.go("sha256:old")
        self.assertIn("docker rm -f 5ocks", ls)
        self.assertLess(ls.index("docker rm -f 5ocks"), ls.index("docker image rm sha256:old"))

    def test_on_the_new_image_stays(self):
        ls = self.go("sha256:new")
        self.assertFalse([x for x in ls if x.startswith("docker rm")])
        self.assertIn("docker image rm sha256:old", ls)

    def test_none(self):
        self.assertFalse([x for x in self.go("") if x.startswith("docker rm")])


class CleanupScriptTest(unittest.TestCase):
    """Уборка сквозной проверки (tests/e2e/cleanup.sh) убирает и вход SOCKS5: иначе следующий прогон на том же сервере
    находил бы его порт занятым, а «здесь есть 1.27.0» — правдой."""

    def test_socks_container(self):
        with open(os.path.join(ROOT, "tests", "e2e", "cleanup.sh")) as f:
            text = f.read()
        self.assertIn("--filter name='^awg-router-socks$'", text)



_FW = {}


def setUpModule():
    """Файрвол порта SOCKS5 (этап 2.4, часть 4; socksbox.fw_*) — подделкой во всём модуле: socksbox.remove и проход зовут
    его, а настоящий nsenter в хост от root поменял бы файрвол самой машины тестов (от nobody — ошибка). Свои проверки
    файрвола — tests/test_v127_socks5.py. Заменой атрибута, а не mock.patch(...).start(): mock.patch.stopall в чьей-то
    очистке снял бы и её."""
    for name, val in (("fw_sync", []), ("fw_drop", []), ("fw_nft_ok", True)):
        _FW[name] = getattr(socksbox, name)
        setattr(socksbox, name, (lambda v: lambda *a, **k: v)(val))


def tearDownModule():
    for name, fn in _FW.items():
        setattr(socksbox, name, fn)
    _FW.clear()

if __name__ == "__main__":
    unittest.main()

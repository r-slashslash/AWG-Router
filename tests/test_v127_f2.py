"""1.27.0, исправления по проверке Ф, установщик (Ф2-02…Ф2-09): откат и удаление при остановленном входе, политика панели
на время переноса, перенос без сигнала обрыва связи, образы старой версии до отката, образ маршрутизатора, автозапуск
контейнера не панелью при переходе в режим хоста, новый свой вход к связи одной командой, живость установщика. Каждое —
тестом, который краснеет на прежнем коде (проверено ломкой: скрипт поломок вне репозитория)."""
import contextlib
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.parse
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import config, routernet, selfupdate, system  # noqa: E402
from test_v127_router import LAY, FakeSrv  # noqa: E402

with open(os.path.join(ROOT, "install.sh")) as _f:
    SH = _f.read()


def sh_fn(name):
    a = SH.index(name + "() {")
    return SH[a:SH.index("\n}\n", a) + 3]


def keep_hup(test):
    """Вызов main() ставит SIGHUP в «пропускать» на весь процесс тестов — вернуть прежний."""
    h = signal.getsignal(signal.SIGHUP)
    test.addCleanup(signal.signal, signal.SIGHUP, h)


# ------------------------------------------------------------------------------------------------ поддельный Docker
class FakeDocker:
    """Docker, как он отвечает на самом деле: `/containers/json` — только работающие, `?all=1` — и остановленные, фильтр
    по сети — и остановленные; в самой сети (`/networks/<имя>` → `Containers`) — только работающие. Запуск, остановка,
    отключение от сети меняют состояние; контейнер, который «не поднимается», после запуска сразу остановлен."""

    def __init__(self):
        self.c = {}
        self.log = []
        self.link = True

    def add(self, name, running=True, nets=(config.LINK_NAME,), port=4711, mount=None, starts=True):
        self.c[name] = {"Id": name.replace("-", "") + "0" * 20, "running": running, "nets": set(nets), "port": port,
                        "mount": mount, "starts": starts}

    def _list(self, query):
        q = urllib.parse.parse_qs(query)
        out = []
        for n, c in self.c.items():
            if "all" not in q and not c["running"]:
                continue
            if "filters" in q:
                f = json.loads(q["filters"][0])
                if not set(f.get("network", [])) & c["nets"]:
                    continue
            out.append({"Id": c["Id"], "Names": ["/" + n]})
        return out

    def get(self, path):
        base, _, query = path.partition("?")
        if base == "/containers/json":
            return self._list(query)
        if base == f"/networks/{config.LINK_NAME}":
            if not self.link:
                return None
            return {"Containers": {c["Id"]: {} for c in self.c.values() if c["running"] and config.LINK_NAME in c["nets"]},
                    "IPAM": {"Config": [{"Subnet": LAY["subnet"]}]}}
        if base == f"/containers/{config.ROUTER_NAME}/json":
            return None
        if base.startswith("/containers/") and base.endswith("/json"):
            n = urllib.parse.unquote(base.split("/")[2])
            c = self.c.get(n)
            if not c:
                return None
            return {"Id": c["Id"], "Name": "/" + n,
                    "State": {"Running": c["running"], "Pid": 11 if c["running"] else 0,
                              "Status": c.get("status") or ("running" if c["running"] else "exited")},
                    "HostConfig": {"PortBindings": {f"{c['port']}/udp": [{"HostPort": str(c["port"])}]}},
                    "Mounts": [{"Type": "bind", "Source": c["mount"], "Destination": config.AWG_DIR}] if c["mount"] else [],
                    "NetworkSettings": {"Networks": {k: {} for k in c["nets"]}}}
        return {}

    def api(self, method, path, timeout=10, body=None):
        if method == "GET":
            return self.get(path)
        self.log.append((method, path.split("?")[0], body))
        base = path.split("?")[0]
        parts = base.split("/")
        if method == "POST" and base.startswith("/containers/") and parts[-1] in ("start", "stop", "restart"):
            c = self.c[urllib.parse.unquote(parts[2])]
            c["running"] = parts[-1] != "stop" and c["starts"]
        if method == "POST" and base == f"/networks/{config.LINK_NAME}/disconnect":
            for n, c in self.c.items():
                if body["Container"] in (n, c["Id"]):
                    c["nets"].discard(config.LINK_NAME)
        if method == "DELETE" and base == f"/networks/{config.LINK_NAME}":
            self.link = False
        return {}

    def target(self, name):
        c = self.c.get(name)
        if not c or not c["running"]:
            raise system.SysError(f"container {name} is not running")
        return FakeSrv(name=name, own=bool(c["mount"]))

    def patches(self):
        return [mock.patch.object(system, "docker_get", side_effect=self.get),
                mock.patch.object(system, "docker_api", side_effect=self.api),
                mock.patch.object(system, "_container_target", side_effect=self.target),
                mock.patch.object(system, "gate_close", side_effect=lambda ports: self.log.append(("gate", ports))),
                mock.patch.object(system, "gate_open", side_effect=lambda always=False: self.log.append(("open",))),
                mock.patch.object(system, "discover", side_effect=AssertionError("discover"))]


# ------------------------------------------------------------------------------------------- Ф2-02: поиск и связь
class FindStoppedTest(unittest.TestCase):
    """Остановленный вход: откат, удаление и режим хоста его находят (`docker ps -a`), discover — нет (он ведёт только
    работающий)."""

    def setUp(self):
        self.d = FakeDocker()

    def find(self):
        with contextlib.ExitStack() as es:
            for p in self.d.patches():
                es.enter_context(p)
            return system.find_amnezia_container(), system.find_amnezia_any()

    def test_stopped_found_only_by_the_installer_search(self):
        self.d.add("amnezia-awg2", running=False)
        self.assertEqual(self.find(), (None, "amnezia-awg2"))

    def test_running_first(self):
        self.d.add("amnezia-awg2")
        self.assertEqual(self.find(), ("amnezia-awg2", "amnezia-awg2"))

    def test_set_aside_ones_are_not_the_input(self):
        """Отложенные установщиком (`-old-`, `-moved-`, `-prev-`) — не вход: их не запускать и не считать сервером."""
        for n in ("amnezia-awg2-old-20261205-101010", "amnezia-awg2-moved-20261205-101010",
                  "amnezia-awg2-prev-20261205-101010"):
            self.d.add(n, running=False)
        self.assertEqual(self.find(), (None, None))


class LinkMembersTest(unittest.TestCase):
    """Сеть связи снимается — от неё отключаются все контейнеры, и остановленные: Docker перечисляет в сети только
    работающие, а остановленный, оставшийся записанным в удалённой сети, больше не запускается."""

    def test_stopped_disconnected_too(self):
        d = FakeDocker()
        d.add("amnezia-awg2", running=False)
        d.add("amnezia-awg2-moved-20261205-101010", running=False)
        d.add("other", running=True)
        with contextlib.ExitStack() as es:
            for p in d.patches():
                es.enter_context(p)
            routernet.drop_docker_link(d.get(f"/networks/{config.LINK_NAME}"), "test")
        off = {b["Container"] for m, p, b in d.log if p == f"/networks/{config.LINK_NAME}/disconnect"}
        self.assertEqual(off, {c["Id"] for c in d.c.values()})
        self.assertEqual([x[:2] for x in d.log][-1], ("DELETE", f"/networks/{config.LINK_NAME}"))
        for c in d.c.values():
            self.assertNotIn(config.LINK_NAME, c["nets"])


class DismantleStoppedOwnTest(unittest.TestCase):
    """Свой вход, который откат не смог запустить: файл правил «до панели» (закрытый) — на диск хоста, файлы стража — прочь
    (start.sh прежней версии поставит его, когда установщик запустит или пересоздаст этот вход)."""

    def test_hold_file_written_without_a_target(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        for n in ("awgr-guard-awg0.nft", "awgr-guard6-awg0.nft", "awgr-hold-awg0.nft"):
            with open(os.path.join(tmp, n), "w") as f:
                f.write("old\n")
        d = FakeDocker()
        d.add("amnezia-awg2", running=False)
        with contextlib.ExitStack() as es:
            for p in d.patches():
                es.enter_context(p)
            es.enter_context(mock.patch.object(routernet, "input_dir", return_value=tmp))
            es.enter_context(mock.patch.object(routernet, "LINK_MARK", os.path.join(tmp, "link.json")))
            es.enter_context(mock.patch.object(routernet, "outguard_drop"))
            routernet.dismantle("amnezia-awg2", None, ("CLOSED\n", "V6\n"))
        self.assertFalse(os.path.exists(os.path.join(tmp, "awgr-guard-awg0.nft")))
        self.assertFalse(os.path.exists(os.path.join(tmp, "awgr-guard6-awg0.nft")))
        with open(os.path.join(tmp, "awgr-hold-awg0.nft")) as f:
            self.assertEqual(f.read(), "CLOSED\n")
        with open(os.path.join(tmp, "awgr-hold6-awg0.nft")) as f:
            self.assertEqual(f.read(), "V6\n")
        self.assertEqual(oct(os.stat(os.path.join(tmp, "awgr-hold-awg0.nft")).st_mode & 0o777), "0o600")
        self.assertFalse(any(x[1].endswith("/start") or x[1].endswith("/restart") for x in d.log if x[0] == "POST"))


# ------------------------------------------------------------------------------------- Ф2-02, Ф2-03: откат и удаление
class LeaveStoppedTest(unittest.TestCase):
    """app.leave (откат) с настоящим поиском входа: остановленный вход откат запускает сам — под воротами порта, до
    правил «до панели» прежнего вида; не поднялся — свой с закрытым файлом правил, не панелью — отката нет."""

    def setUp(self):
        keep_hup(self)
        self.d = FakeDocker()
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def run_main(self, argv=(), on_stop=None):
        from app import leave
        store = mock.Mock()
        store.snapshot.return_value = {"settings": {"on_stop": on_stop} if on_stop else {}}
        eng = mock.Mock()
        eng.hold_ruleset.return_value = "HOLD"
        out = io.StringIO()
        with contextlib.ExitStack() as es:
            for p in self.d.patches():
                es.enter_context(p)
            es.enter_context(mock.patch.object(routernet, "present", return_value=True))
            dis = es.enter_context(mock.patch.object(routernet, "dismantle",
                                                     side_effect=lambda *a, **k: self.d.log.append(("dismantle",) + a) or []))
            es.enter_context(mock.patch("app.store.Store", return_value=store))
            es.enter_context(mock.patch("app.engine.Engine", return_value=eng))
            es.enter_context(mock.patch.object(leave, "START_SECS", 0.5))
            es.enter_context(mock.patch.object(leave.time, "sleep"))
            es.enter_context(contextlib.redirect_stdout(out))
            rc = leave.main(list(argv))
        return rc, dis, eng, out.getvalue()

    def idx(self, pred):
        for i, x in enumerate(self.d.log):
            if pred(x):
                return i
        raise AssertionError(self.d.log)

    def test_app_input_started_behind_the_gate_before_the_rules(self):
        self.d.add("amnezia-awg2", running=False, port=4711)
        rc, dis, eng, out = self.run_main()
        self.assertEqual(rc, 0)
        gate = self.idx(lambda x: x == ("gate", [4711]))
        start = self.idx(lambda x: x[:2] == ("POST", "/containers/amnezia-awg2/start"))
        done = self.idx(lambda x: x[0] == "dismantle")
        self.assertLess(gate, start)                         # порт закрыт до запуска: своим NAT клиенты не пройдут
        self.assertLess(start, done)
        name, srv, hold = dis.call_args.args
        self.assertEqual(name, "amnezia-awg2")
        self.assertIsNotNone(srv)                            # вход работает: правила «до панели» — в его сеть
        self.assertEqual(hold[0], "HOLD")
        self.assertIs(eng.hold_ruleset.call_args.args[0], srv)

    def test_own_input_started(self):
        self.d.add("amnezia-awg2", running=False, mount="/opt/awg-router/awg-server/data")
        rc, dis, eng, out = self.run_main()
        self.assertEqual(rc, 0)
        self.assertTrue(self.d.c["amnezia-awg2"]["running"])
        self.assertEqual(dis.call_args.args[2][0], "HOLD")

    def test_app_input_that_does_not_start_stops_the_rollback(self):
        """Не панелью и не поднимается: старая версия не запустила бы его тоже, а панель уже стояла бы — отката нет,
        ничего не снято (установщик запустит панель снова)."""
        self.d.add("amnezia-awg2", running=False, starts=False)
        rc, dis, eng, out = self.run_main()
        self.assertEqual(rc, 1)
        dis.assert_not_called()
        self.assertIn(("open",), self.d.log)                 # ворота открыты: ничего не изменилось
        self.assertIn(("POST", "/containers/amnezia-awg2/stop", None), self.d.log)   # и он снова остановлен, как был
        self.assertIn("Nothing was rolled back", out)

    def test_own_input_that_does_not_start_gets_closed_hold_rules(self):
        from app.engine.server import closed_ruleset, v6_ruleset
        self.d.add("amnezia-awg2", running=False, starts=False, mount="/opt/awg-router/awg-server/data")
        rc, dis, eng, out = self.run_main()
        self.assertEqual(rc, 0)
        name, srv, hold = dis.call_args.args
        self.assertEqual((name, srv), ("amnezia-awg2", None))
        self.assertEqual(hold, (closed_ruleset("awg0"), v6_ruleset("awg0")))
        self.assertIn('iifname "awg0" reject', hold[0])

    def test_restore_mode_no_closed_rules(self):
        self.d.add("amnezia-awg2", running=False, starts=False, mount="/opt/awg-router/awg-server/data")
        rc, dis, eng, out = self.run_main(on_stop="restore")
        self.assertIsNone(dis.call_args.args[2])

    def test_host_mode_does_not_start_it(self):
        self.d.add("amnezia-awg2", running=False)
        rc, dis, eng, out = self.run_main(["--free"])
        self.assertEqual(dis.call_args.args, ("amnezia-awg2", None, None))   # найден — отключат от связи
        self.assertFalse(any(x[:2] == ("POST", "/containers/amnezia-awg2/start") for x in self.d.log))

    def test_running_input_as_before(self):
        self.d.add("amnezia-awg2")
        rc, dis, eng, out = self.run_main()
        self.assertFalse(any(x[0] == "gate" for x in self.d.log))
        self.assertFalse(any(x[:2] == ("POST", "/containers/amnezia-awg2/start") for x in self.d.log))
        self.assertEqual(dis.call_args.args[2][0], "HOLD")

    def test_hangup_ignored(self):
        """Ф2-04: Compose пересылает сигнал обрыва связи в контейнер переноса — перенос его пропускает."""
        self.d.add("amnezia-awg2")
        signal.signal(signal.SIGHUP, signal.SIG_DFL)
        self.run_main()
        self.assertIs(signal.getsignal(signal.SIGHUP), signal.SIG_IGN)


class UninstallStoppedTest(unittest.TestCase):
    """Удаление (app.uninstall) с остановленным входом: найден, отключён от связи и без файлов стража — но не запущен."""

    def test_found_not_started(self):
        from app import uninstall
        keep_hup(self)
        signal.signal(signal.SIGHUP, signal.SIG_DFL)
        d = FakeDocker()
        d.add("amnezia-awg2", running=False)
        eng = mock.Mock()
        eng.remove_own_addrs.return_value = []
        with contextlib.ExitStack() as es:
            for p in d.patches():
                es.enter_context(p)
            es.enter_context(mock.patch.object(uninstall.webfront, "remove"))
            es.enter_context(mock.patch.object(uninstall, "Engine", return_value=eng))
            es.enter_context(mock.patch.object(uninstall, "Store"))
            es.enter_context(mock.patch.object(config, "AWG_MODE", "container"))
            es.enter_context(mock.patch.object(routernet, "present", return_value=True))
            dis = es.enter_context(mock.patch.object(routernet, "dismantle", return_value=[]))
            es.enter_context(contextlib.redirect_stdout(io.StringIO()))
            self.assertEqual(uninstall.main(), 0)
        dis.assert_called_once_with("amnezia-awg2", None, restart=True, stop=False)
        self.assertFalse(any(x[1].endswith("/start") for x in d.log if x[0] == "POST"))
        self.assertIs(signal.getsignal(signal.SIGHUP), signal.SIG_IGN)           # Ф2-04


class LinkupHangupTest(unittest.TestCase):
    def test_hangup_ignored(self):
        from app import linkup
        keep_hup(self)
        signal.signal(signal.SIGHUP, signal.SIG_DFL)
        with mock.patch.object(routernet, "ensure_link", return_value=dict(LAY, driver="macvlan")), \
                mock.patch.object(routernet, "router_refresh", return_value=False), \
                mock.patch.object(routernet, "ensure_router"), mock.patch.object(routernet, "connect"), \
                mock.patch.object(system, "_container_target", side_effect=system.SysError("x")), \
                contextlib.redirect_stdout(io.StringIO()):
            linkup.main(["--refresh", "--input", "x"])
        self.assertIs(signal.getsignal(signal.SIGHUP), signal.SIG_IGN)


# ------------------------------------------------------------------------------------------- Ф2-09: живость установщика
class InstallerAliveTest(unittest.TestCase):
    """Отметка установщика свежая, а сам он убит: панель не ждёт 45 минут, чтобы вернуть вход, оставленный оборванным
    обновлением. Живой — только bash с номером из замка; замка нет — как раньше (по отметке)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.mark = os.path.join(self.tmp, "installing")
        self.lock = os.path.join(self.tmp, "awg-router-install.lock")
        with open(self.mark, "w") as f:
            f.write(str(int(time.time())))

    def running(self, pid=None):
        if pid is not None:
            with open(self.lock, "w") as f:
                f.write(f"{pid}\n")
        with mock.patch.object(selfupdate, "INSTALLING", self.mark), mock.patch.object(selfupdate, "INSTALL_LOCK", self.lock), \
                mock.patch.object(selfupdate.hostnet, "uptime", return_value=10 ** 6):
            return selfupdate.installer_running()

    def test_no_lock_as_before(self):
        self.assertTrue(self.running())

    def test_dead_installer(self):
        p = subprocess.Popen(["bash", "-c", "exit 0"])
        p.wait()
        self.assertFalse(self.running(p.pid))

    def test_live_bash(self):
        p = subprocess.Popen(["bash", "-c", "sleep 30; :"])     # одну команду bash заменяет собой (Ч5.05)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        self.assertTrue(self.running(p.pid))

    def test_number_taken_by_another_program(self):
        self.assertFalse(self.running(os.getpid()))          # процесс есть, но это не установщик (python)

    def test_stale_mark_still_stale(self):
        p = subprocess.Popen(["bash", "-c", "sleep 30; :"])     # одну команду bash заменяет собой (Ч5.05)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        old = time.time() - selfupdate.STALE - 60
        os.utime(self.mark, (old, old))
        self.assertFalse(self.running(p.pid))

    def test_lock_path_is_the_installers(self):
        self.assertEqual(selfupdate.INSTALL_LOCK, "/proc/1/root" + SH.split('INSTALL_LOCK="${AWGR_LOCK:-')[1].split("}")[0])


# ------------------------------------------------------------------------------------------- установщик (оболочка)
FAKE = r"""#!/usr/bin/env bash
echo "docker $*" >> "$DOCKER_LOG"
case "$1" in
  container) [ "$2" = inspect ] && [ "$3" = awg-router-net ] && { [ "${ROUTER_THERE:-1}" = 1 ]; exit $?; }; exit 0 ;;
  network) case "$2" in
             inspect) [ "${NET_THERE:-0}" = 1 ] || exit 1
                      case "$*" in *Subnet*) echo "${NET_LABEL-link} ${NET_SUBNET:-10.255.255.240/28} " ;; *Labels*) echo "${NET_LABEL-link}" ;; esac; exit 0 ;;
           esac; exit 0 ;;
  ps) [ "$2" = -aq ] && printf '%s\n' ${LINK_MEMBERS:-}; exit 0 ;;
  pull) [ -n "${PULL_OUT:-}" ] && echo "$PULL_OUT"; exit "${PULL_RC:-0}" ;;
  image) [ "$2" = inspect ] && { echo "${IMG_ARCH:-amd64}"; exit 0; }; exit 0 ;;
  info) echo "${HOST_ARCH:-amd64}"; exit 0 ;;
  inspect) case "$*" in *State.Status*) echo "${STATUS:-running}" ;; *RestartPolicy*) echo unless-stopped ;;
             *Mounts*) [ -z "${OWN_MOUNT:-}" ] || echo "$OWN_MOUNT" ;; esac; exit 0 ;;
  run) exit "${RUN_RC:-0}" ;;
  compose) case "$*" in
             *app.leave*) if [ -n "${LEAVE_SLOW:-}" ]; then exec python3 "$LEAVE_SLOW"; fi
                          echo "left the router"; exit "${LEAVE_RC:-0}" ;;
             *app.linkup*) exit "${LINKUP_RC:-0}" ;;
           esac; exit 0 ;;
  create) exit "${CREATE_RC:-0}" ;;
esac
exit 0
"""

# «docker compose run … app.leave», как настоящий Compose: сигнал обрыва связи он не пропускает (Go ставит свой
# обработчик, даже если сигнал был в «пропускать»), а пересылает в контейнер — там перенос и умирал
SLOW_LEAVE = r"""import os, signal, sys, time
signal.signal(signal.SIGHUP, signal.SIG_DFL)
open(os.environ["LEAVE_STARTED"], "w").close()
time.sleep(1.5)
print("left the router")
"""


@unittest.skipUnless(shutil.which("bash") and shutil.which("flock"), "needs bash and flock")
class ShellTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        bindir = os.path.join(self.tmp, "bin")
        os.makedirs(bindir)
        with open(os.path.join(bindir, "docker"), "w") as f:
            f.write(FAKE)
        os.chmod(os.path.join(bindir, "docker"), 0o755)
        os.makedirs(os.path.join(self.tmp, "data"))
        self.log = os.path.join(self.tmp, "docker.log")
        self.env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "DOCKER_LOG": self.log, "AWGR_PULL_PAUSE": "0"}

    def run_sh(self, body, timeout=30, **env):
        open(self.log, "w").close()
        # модули панели установщик запускает в своей сессии (own_session, проверка Х, Х1-03) — в каждом теле
        r = subprocess.run(["bash", "-uo", "pipefail", "-c", sh_fn("own_session") + body], env={**self.env, **env},
                           capture_output=True, text=True, timeout=timeout)
        with open(self.log) as f:
            return r, f.read()

    def leave_body(self):
        return "".join(sh_fn(n) for n in ("ver_ge", "image_ref", "docker_arch", "pull_image", "old_images", "docker_up", "start_daemon", "link_mine", "has_1270", "leave_router")) \
            + f'leave_router "{self.tmp}" 1.26.0 "{self.tmp}"\necho "rc=$?"\n'

    def lines(self, log, inspect=True):
        return [ln for ln in log.splitlines() if ln.startswith("docker ")
                and (inspect or not ln.startswith("docker network inspect"))]

    # ------------------------------------------------------------ Ф2-03: политика панели на время переноса
    def test_panel_comes_back_by_itself_while_the_move_runs(self):
        r, log = self.run_sh(self.leave_body())
        self.assertIn("rc=0", r.stdout)
        ls = self.lines(log)
        up = ls.index("docker update --restart always awg-router")
        stop = ls.index("docker stop -t 20 awg-router")
        leave = next(i for i, x in enumerate(ls) if "app.leave" in x)
        back = ls.index("docker update --restart unless-stopped awg-router")
        self.assertLess(up, stop)                            # обрыв питания посреди — после включения панель поднимется
        self.assertLess(stop, leave)
        self.assertLess(leave, back)                         # перенос удался — своя политика назад, до exec
        self.assertNotIn("docker start awg-router", ls)

    def test_failed_move_policy_back_and_panel_started(self):
        r, log = self.run_sh(self.leave_body(), LEAVE_RC="1")
        self.assertIn("rc=1", r.stdout)
        ls = self.lines(log)
        self.assertLess(ls.index("docker update --restart unless-stopped awg-router"), ls.index("docker start awg-router"))
        self.assertNotIn("docker image rm awg-router-net", ls)

    def test_rollback_block_policy_back_before_exec(self):
        """Политика возвращается внутри leave_router — до exec старого установщика."""
        a = SH.index("# Started from a pipe (curl | bash)")
        block = SH[a:SH.index('exec bash "$_target/install.sh" ${_args', a)]
        self.assertIn('leave_router "$_target" "$_v"', block)
        fn = sh_fn("leave_router")
        self.assertLess(fn.index("--restart unless-stopped"), fn.rindex("return 0"))

    # ------------------------------------------------------------ Ф2-07: образ маршрутизатора
    def test_router_image_tag_after_a_move(self):
        r, log = self.run_sh(self.leave_body())
        ls = self.lines(log)
        self.assertIn("docker image rm awg-router-net", ls)                  # без -f: образ своего входа остаётся
        self.assertLess(next(i for i, x in enumerate(ls) if "app.leave" in x), ls.index("docker image rm awg-router-net"))

    # ------------------------------------------------------------ Ф2-04: перенос в своей сессии
    def test_hangup_to_the_installers_group_does_not_end_the_move(self):
        """Настоящий SIGHUP всей группе процессов установщика посреди переноса (как при закрытии терминала SSH): перенос
        доходит до конца. Подделка Compose снимает «пропускать» с сигнала, как настоящий."""
        slow = os.path.join(self.tmp, "slow.py")
        with open(slow, "w") as f:
            f.write(SLOW_LEAVE)
        started = os.path.join(self.tmp, "started")
        open(self.log, "w").close()
        p = subprocess.Popen(["bash", "-uo", "pipefail", "-c", self.leave_body()], env={**self.env, "LEAVE_SLOW": slow,
                             "LEAVE_STARTED": started}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                             start_new_session=True)
        for _ in range(100):
            if os.path.exists(started):
                break
            time.sleep(0.05)
        self.assertTrue(os.path.exists(started))
        os.killpg(p.pid, signal.SIGHUP)
        out, err = p.communicate(timeout=30)
        self.assertIn("left the router", out)
        self.assertIn("rc=0", out)

    def test_setsid_is_used(self):
        line = next(ln for ln in sh_fn("leave_router").replace("\\\n", " ").splitlines() if "python3 -m app.leave" in ln)
        self.assertIn('${sid[@]+"${sid[@]}"} docker compose run', line)
        self.assertIn("sid=(setsid -w)", sh_fn("leave_router"))

    # ------------------------------------------------------------ Ф2-05: образы старой версии до отката
    def images(self, panel=True, server=True):
        with open(os.path.join(self.tmp, "IMAGES"), "w") as f:
            if panel:
                f.write("PANEL_IMAGE=ghcr.io/r-slashslash/awg-router@sha256:" + "a" * 64 + "\n")
            if server:
                f.write("SERVER_IMAGE=ghcr.io/r-slashslash/awg-router@sha256:" + "b" * 64 + "\n")

    def test_images_downloaded_before_anything_changes(self):
        """Оба образа 1.26.0 — когда есть свой контейнер AmneziaWG (прежний установщик сделает его заново на своём образе
        сервера); без него образ сервера не нужен (этап 2.5, часть 4) — один."""
        self.images()
        r, log = self.run_sh(self.leave_body(), OWN_MOUNT=os.path.join(self.tmp, "awg-server", "data"))
        ls = self.lines(log)
        pulls = [i for i, x in enumerate(ls) if x.startswith("docker pull ")]
        self.assertEqual(len(pulls), 2)
        r, log = self.run_sh(self.leave_body())
        self.assertEqual(len([x for x in self.lines(log) if x.startswith("docker pull ")]), 1)
        self.assertLess(max(pulls), ls.index("docker update --restart always awg-router"))
        self.assertFalse(any(x.startswith("docker tag") for x in ls))   # только скачать: метки ставит старый установщик

    def test_no_images_nothing_changed(self):
        self.images()
        r, log = self.run_sh(self.leave_body(), PULL_RC="1", PULL_OUT="dial tcp: connection refused")
        self.assertIn("rc=1", r.stdout)
        self.assertIn("Nothing was changed: the images of AWG Router 1.26.0 can't be downloaded now", r.stderr)
        self.assertIn("connection refused", r.stderr)
        ls = self.lines(log)
        for x in ("docker stop -t 20 awg-router", "docker update --restart always awg-router", "docker start awg-router"):
            self.assertNotIn(x, ls)
        self.assertFalse(any("app.leave" in x for x in ls))

    def test_no_image_for_this_cpu_built_there_as_before(self):
        self.images()
        r, log = self.run_sh(self.leave_body(), PULL_RC="1", PULL_OUT="no matching manifest for linux/arm64/v8")
        self.assertIn("rc=0", r.stdout)
        r, log = self.run_sh(self.leave_body(), IMG_ARCH="arm64")
        self.assertIn("rc=0", r.stdout)                      # образ под другой процессор — тоже собирается там

    def test_no_images_file_no_pull(self):
        r, log = self.run_sh(self.leave_body())
        self.assertFalse(any(x.startswith("docker pull") for x in self.lines(log)))
        self.images(panel=False)
        r, log = self.run_sh(self.leave_body(), AWGR_BUILD="1")
        self.assertFalse(any(x.startswith("docker pull") for x in self.lines(log)))

    def test_old_images_before_the_hangup_trap(self):
        fn = sh_fn("leave_router")
        self.assertLess(fn.index("old_images"), fn.index("trap '' HUP"))
        self.assertLess(SH.index("old_images() {"), SH.index("# Started from a pipe (curl | bash)"))
        for n in ("image_ref", "docker_arch", "pull_image"):
            self.assertLess(SH.index(n + "() {"), SH.index("# Started from a pipe (curl | bash)"), n)

    # ------------------------------------------------------------ Ф2-02, Ф2-06, Ф2-07: router_down
    def test_router_down_takes_stopped_containers_off_the_link(self):
        body = f'DIR="{self.tmp}"\n' + sh_fn("socks_down") + sh_fn("host_unit_off") + sh_fn("wg_host_down") + sh_fn("exits_down") + sh_fn("link_mine") + sh_fn("router_down") + "router_down\n"
        r, log = self.run_sh(body, LINK_MEMBERS="aaa111 bbb222", NET_THERE="1")
        ls = self.lines(log)
        self.assertIn("docker ps -aq --filter network=awgr-link", ls)
        for c in ("aaa111", "bbb222"):
            self.assertIn(f"docker network disconnect -f awgr-link {c}", ls)
            self.assertLess(ls.index(f"docker network disconnect -f awgr-link {c}"), ls.index("docker network rm awgr-link"))
        self.assertIn("docker image rm awg-router-net", ls)
        self.assertNotIn("docker image rm -f awg-router-net", ls)

    # ------------------------------------------------------------ Ф2-02: удаление не запускает остановленный
    def test_uninstall_does_not_start_a_stopped_own_input(self):
        from tests import test_movehost
        t = test_movehost.InstallerMoveTest("test_uninstall_without_the_panel_image_builds_nothing")
        t.setUp()
        self.addCleanup(t.doCleanups)
        t.container("amnezia-awg2", ours=True)
        os.remove(os.path.join(t.state, "run", "amnezia-awg2"))               # остановлен
        guard = os.path.join(t.tmp, "awg-server", "data", "awgr-guard-awg0.nft")
        os.makedirs(os.path.dirname(guard), exist_ok=True)
        with open(guard, "w") as f:
            f.write("# awgr-guard\n")
        out, log = t.run_sh(t.uninstall_block(), answers="yes,1", NO_IMAGE="1")
        self.assertFalse(os.path.exists(guard))
        self.assertNotIn("docker restart", log)
        self.assertNotIn("docker start", log)

    # ------------------------------------------------------------ Ф2-09: новый вход к связи одной командой
    def server_body(self, *args):
        return (f'SRV_NAME=amnezia-awg2 AWG_PORT=4782 SRV_DATA=/x DIR="{self.tmp}" LINK_NET=awgr-link\n'
                'router_up() { echo "docker ROUTER_UP $*" >> "$DOCKER_LOG"; return "${ROUTER_UP_RC:-0}"; }\n'
                + sh_fn("last_line") + sh_fn("link_input_ip") + sh_fn("run_server_container")
                + "run_server_container " + " ".join(args) + "\n")

    def test_update_joins_the_new_input_with_one_command(self):
        r, log = self.run_sh(self.server_body(), NET_THERE="1")
        ls = self.lines(log, inspect=False)
        create = next(i for i, x in enumerate(ls) if x.startswith("docker create --name amnezia-awg2"))
        self.assertEqual(ls[create + 1], "docker network connect --ip 10.255.255.243 awgr-link amnezia-awg2")
        self.assertEqual(ls[create + 2], "docker start amnezia-awg2")
        self.assertFalse(any("ROUTER_UP" in x or "compose" in x for x in ls))   # между созданием и запуском — ничего долгого

    def test_new_server_router_and_guard_before_the_container(self):
        r, log = self.run_sh(self.server_body("--guard"), NET_THERE="1")
        ls = self.lines(log, inspect=False)
        self.assertEqual(ls[0], "docker ROUTER_UP --guard")
        self.assertTrue(ls[1].startswith("docker create --name amnezia-awg2"))
        create = next(i for i, x in enumerate(ls) if x.startswith("docker create"))
        self.assertEqual(ls[create + 1:], ["docker network connect --ip 10.255.255.243 awgr-link amnezia-awg2",
                                           "docker start amnezia-awg2"])

    def test_veth_link_no_connect(self):
        r, log = self.run_sh(self.server_body(), NET_THERE="0")
        ls = self.lines(log)
        self.assertFalse(any(x.startswith("docker network connect") for x in ls))
        self.assertEqual(ls[-1], "docker start amnezia-awg2")

    def test_link_failure_still_starts(self):
        r, log = self.run_sh(self.server_body("--guard"), ROUTER_UP_RC="1", NET_THERE="0")
        self.assertEqual(self.lines(log)[-1], "docker start amnezia-awg2")
        self.assertIn("the panel sets it up", r.stdout)

    def test_input_address(self):
        for subnet, ip in (("10.255.255.240/28", "10.255.255.243"), ("172.31.255.240/28", "172.31.255.243")):
            r, log = self.run_sh(sh_fn("link_input_ip") + "LINK_NET=awgr-link; link_input_ip\n", NET_THERE="1",
                                 NET_SUBNET=subnet)
            self.assertEqual(r.stdout.strip(), ip)
            self.assertEqual(r.stdout.strip(), routernet.layout(subnet)["awg"])
        r, log = self.run_sh(sh_fn("link_input_ip") + "LINK_NET=awgr-link; link_input_ip || echo none\n", NET_THERE="1",
                             NET_LABEL="")
        self.assertEqual(r.stdout.strip(), "none")                              # чужая сеть с этим именем — не наша

    # ------------------------------------------------------------ Ф2-08: режим хоста
    def host_block(self):
        a = SH.index("# Host mode (a move to the host, --reconfigure)")
        return SH[a:SH.index("\nfi\n", a) + 4]

    def test_host_mode_gives_the_app_container_its_autostart_back(self):
        with open(os.path.join(self.tmp, "data", "app-autostart.json"), "w") as f:
            json.dump({"amnezia-awg2": "always"}, f)
        body = (f'DIR="{self.tmp}" SRV_DATA="{self.tmp}/awg-server/data" AWG_MODE=host ROUTER=awg-router-net '
                'LINK_NET=awgr-link\nstep() { :; }; ok() { :; }; warn() { echo "WARN $1"; }\n'
                'router_down() { echo "docker ROUTER_DOWN" >> "$DOCKER_LOG"; }\n'
                + "NAME=awg-router\n" + sh_fn("panel_pause")
                + sh_fn("last_line") + sh_fn("app_autostart_back") + sh_fn("link_mine") + sh_fn("has_1270") + self.host_block())
        r, log = self.run_sh(body)
        ls = self.lines(log)
        leave = next(i for i, x in enumerate(ls) if "app.leave --free" in x)
        back = ls.index("docker update --restart=always amnezia-awg2")
        self.assertLess(leave, back)                         # страж уже снят — потом его политика
        self.assertLess(back, ls.index("docker ROUTER_DOWN"))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "data", "app-autostart.json")))

    # ------------------------------------------------------------ Ф2-07: новая панель не запустилась
    def badpanel_block(self):
        a = SH.index('if [ ! -f "$DIR/data/status.json" ]; then')
        return SH[a:SH.index("\nfi\n", a) + 4]

    def badpanel(self, **env):
        body = (f'DIR="{self.tmp}" NAME=awg-router IMAGE=awg-router:latest OLD_IMAGE_ID=sha256:old ROUTER=awg-router-net '
                'LINK_NET=awgr-link\nwarn() { echo "WARN $1"; }; die() { echo "DIE $1"; exit 1; }\n'
                'router_down() { echo "docker ROUTER_DOWN" >> "$DOCKER_LOG"; }\n'
                'for f in socks_down exits_down wg_host_down; do eval "$f() { echo \\"docker ${f^^}\\" >>\\"\$DOCKER_LOG\\"; }"; done\n'
                'guard_down() { return 1; }\n'
                + sh_fn("panel_pause") + sh_fn("last_line") + sh_fn("old_panel_router") + sh_fn("link_mine") + sh_fn("has_1270") + self.badpanel_block())
        return self.run_sh(body, **env)

    def test_older_panel_back_without_the_router(self):
        r, log = self.badpanel(RUN_RC="3")                   # прежняя панель — до 1.27.0
        ls = self.lines(log)
        stop = ls.index("docker compose stop awg-router")
        leave = next(i for i, x in enumerate(ls) if "app.leave" in x)
        down = ls.index("docker ROUTER_DOWN")
        tag = ls.index("docker tag sha256:old awg-router:latest")
        self.assertLess(stop, leave)                          # проход новой панели мог уже перевести вход — вернуть
        self.assertLess(leave, down)
        self.assertLess(down, tag)                            # пока новый образ ещё с меткой: app.leave — из него
        self.assertIn("the previous one is started again", r.stdout)

    def test_panel_of_the_router_keeps_it(self):
        for rc in ("0", "125"):                               # прежняя — 1.27.0+, или не узнать: ничего не убирать
            r, log = self.badpanel(RUN_RC=rc)
            ls = self.lines(log)
            self.assertNotIn("docker ROUTER_DOWN", ls, rc)
            self.assertFalse(any("app.leave" in x for x in ls), rc)
            self.assertIn("docker tag sha256:old awg-router:latest", ls)

    def test_failed_move_the_guard_stays_and_so_does_the_router(self):
        """Стража не снял никто (guard_down → 1): маршрутизатор остаётся — без него страж вёл бы клиентов в никуда. Снят
        оболочкой — tests/test_v127_shch1.py (Щ3.05)."""
        r, log = self.badpanel(RUN_RC="3", LEAVE_RC="1")
        ls = self.lines(log)
        self.assertEqual(sum("python3 -m app.leave" in x for x in ls), 2)       # повторён: мог кончиться память
        self.assertNotIn("docker ROUTER_DOWN", ls)
        self.assertEqual([x for x in ls if x.endswith("_DOWN")], ["docker SOCKS_DOWN", "docker EXITS_DOWN", "docker WG_HOST_DOWN"])
        self.assertIn("run the update again", r.stdout)


if __name__ == "__main__":
    unittest.main()

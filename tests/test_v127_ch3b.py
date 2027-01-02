"""1.27.0, решения проверки Ч, часть 3б: переносы сервера, которые прервались. Сервер по порту новой установки панель делает один
раз, а установщик узнаёт перенос «хост → контейнер», который состоялся, и рядом с новым пустым сервером на хосте (Ч4б.01); на
время любого перехода панель возвращается сама после перезагрузки, отметки перехода лежат до её запуска, а контейнер, который
перенос на хост отложил, она узнаёт и поднимает (Ч4б.02); прежний сервер уходит в последний миг, а не сразу после ответа
(Ч4б.09); в сторону — только файлы сервера, чужой туннель рядом остаётся (Ч4б.08); о своих командах человека, которые не
переехали, сказано (Ч6.30); сервер с IPv6 переезжает и на старый Docker, а причина неудачи — в журнале (Ч4б.10). Каждая
защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне репозитория)."""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from app import awgserver, config, leave, movehost, selfupdate, system  # noqa: E402
import test_v121f  # noqa: E402
import test_v127_ch2 as c2  # noqa: E402
import test_v127_p5 as p5  # noqa: E402
import test_v127_p6 as p6  # noqa: E402
import test_v127_rm as rm  # noqa: E402
from test_v127_ch2 import cp, patch  # noqa: E402
from test_v127_p5 import SH, between, sh_fn  # noqa: E402

NAME = "amnezia-awg2"
MOVED = NAME + "-moved-20261216-101010"
OLD_APP = NAME + "-app-20261201-101010"
MAIN = SH[SH.index('AWG_MODE="$(envget AWG_MODE)"; ACCESS='):]           # от «вопросов» до конца


# ======================================================================= Ч4б.01: панель — сервер по порту установки один раз
class _InitBase(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.f = os.path.join(d, "init-server")
        patch(self, mock.patch.object(system, "INIT_SERVER", self.f), mock.patch.object(config, "AWG_INIT_PORT", 4712))

    def rec(self, text=None):
        if text is not None:
            with open(self.f, "w") as f:
                f.write(text)
        with open(self.f) as f:
            return f.read()


class InitPortTest(_InitBase):
    def test_once(self):
        self.assertEqual(system.init_port(False), 4712)                  # записи нет: .env руками или первая установка
        self.assertEqual(system.init_port(True), 0)                      # сервер есть — сделан
        self.assertEqual(self.rec(), "made 4712\n")
        self.assertEqual(system.init_port(False), 0)                     # сервер пропал: второго не делать
        self.assertEqual(self.rec(), "made 4712\n")

    def test_asked_by_the_installer(self):
        """Установка поверх сохранённых настроек просит сервер снова: «want» — и только у своей панели."""
        self.rec("want 4712\n")
        self.assertEqual(system.init_port(False), 4712)
        self.rec("want 5000\n")                                          # прежняя панель, у которой в окружении старый порт
        self.assertEqual(system.init_port(False), 0)

    def test_no_port_nothing(self):
        with mock.patch.object(config, "AWG_INIT_PORT", 0):
            self.assertEqual(system.init_port(True), 0)
        self.assertFalse(os.path.exists(self.f))

    def test_unreadable_is_not_no(self):
        os.makedirs(self.f)
        with self.assertLogs("awgr", "WARNING"):
            self.assertEqual(system.init_port(False), 0)

    def test_no_space_does_not_stop_the_pass(self):
        with mock.patch.object(system.os, "replace", side_effect=OSError(28, "No space left")), self.assertLogs("awgr", "WARNING"):
            self.assertEqual(system.init_port(True), 0)


class InitPassTest(_InitBase):
    """Проход панели режима хоста: по записи."""

    def run_pass(self, wanted=False):
        o = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
        o.setUp()
        self.addCleanup(o.doCleanups)
        t = system.HostTarget("awg0")
        self.assertFalse(t.exists)
        t.ns, t.native = o.ns, o.ns
        e, seen, made = o.e, [], []
        e.event = mock.Mock()
        e.srv.init_host = lambda port, subnet, auto=False: (made.append(port), setattr(t, "exists", True))
        patch(self, mock.patch.object(e, "_others_wanted", return_value=wanted), mock.patch.object(e, "_runtime_checked", True, create=True),
              mock.patch.object(e, "_sync_wg_input", side_effect=lambda t, st: seen.append(t)),
              mock.patch.object(e, "_sync_socks_input"), mock.patch.object(system, "awg_switch_off_host", return_value=False),
              mock.patch.object(system, "awg_off_load", return_value={}))
        with contextlib.suppress(Exception):
            o.reconcile(t)
        return made, seen

    def test_made_once(self):
        self.assertEqual(self.run_pass()[0], [4712])
        self.assertEqual(self.rec(), "made 4712\n")                      # тем же проходом: питание может пропасть сразу после
        self.assertEqual(self.run_pass()[0], [])

    def test_wireguard_goes_on_without_it(self):
        """Сервер AmneziaWG переехал, порт установки ещё в окружении: WireGuard и SOCKS5 работают (Ч2а2.01 — и у такой панели)."""
        self.rec("made 4712\n")
        made, seen = self.run_pass(wanted=True)
        self.assertEqual((made, len(seen)), ([], 1))
        made, seen = self.run_pass(wanted=False)
        self.assertEqual((made, seen), ([], []))


# ======================================================================= Ч4б.01: установщик — перенос состоялся
class MovedAndMadeAgainTest(p6._HostBase):
    """Перенос «хост → контейнер» состоялся, питание пропало, а прежняя панель сделала на хосте новый пустой сервер: повтор
    команды удалял свой контейнер со всеми клиентами и переносил пустой."""

    def setUp(self):
        super().setUp()
        self.away = os.path.join(self.tmp, "etc.moved-20261216-101010")

    def cut(self, aside=True, files=("awg0.conf",), line2=None, off=False):
        if os.path.exists(os.path.join(self.etc, "awg0.conf")) and aside and files:
            with open(os.path.join(self.etc, "awg0.conf"), "w") as f:      # его сделала прежняя панель: клиентов в нём нет
                f.write("[Interface]\nListenPort = 4711\n")
        if aside:
            os.makedirs(self.away)
            for n in files:
                with open(os.path.join(self.away, n), "w") as f:
                    f.write("[Interface]\nListenPort = 51820\n# the real one\n")
        with open(self.mark, "w") as f:
            f.write("1\n" + (line2 if line2 is not None else self.away) + "\n")
        self.set_state({NAME: {"status": "exited", "policy": "no", "mounts": ["/lib/modules", self.srv]},
                        "awg-router-net": {"status": "running"}})
        if off:
            self.off_record()

    def recover(self, **env):
        return self.run_sh(self.vars() + p6.RECOVER + 'echo "MOVED=$HOST_MOVED MODE=$AWG_MODE PREV=$PREV_AWG_MODE"\n', **env)

    def test_new_empty_server_goes_aside(self):
        self.cut()
        r, ls = self.recover()
        self.assertIn("MOVED=1 MODE=container PREV=host", r.stdout, r.stdout + r.stderr)
        c = self.get_state()[NAME]
        self.assertEqual((c["status"], c["policy"]), ("running", "always"))
        self.assertIn("awg-router-net", self.get_state())
        stop, off = ls.index("docker compose stop awg-router"), ls.index("systemctl disable --now awg-quick@awg0")
        self.assertLess(stop, off)                                       # прежняя панель сделала бы ещё один
        self.assertLess(off, ls.index(f"docker start {NAME}"))           # порт свободен раньше
        self.assertFalse(os.path.exists(self.etc))
        self.assertEqual(len(self.aside("removed")), 1)
        self.assertIn("a new, empty AmneziaWG server on the host meanwhile: it is set aside in", r.stdout)
        with open(os.path.join(self.away, "awg0.conf")) as f:
            self.assertIn("the real one", f.read())
        self.assertEqual(self.env_mode(), "container")
        self.assertNotIn("the server on the host is back", r.stdout)

    def test_service_refuses_to_stop(self):
        self.cut()
        _, ls = self.recover(SYSTEMCTL_REFUSE="disable --now")
        self.assertIn("ip link del awg0", ls)

    def test_switched_off_stays_off(self):
        self.cut(off=True)
        self.recover()
        self.assertEqual(self.get_state()[NAME]["status"], "exited")
        self.assertEqual(self.record()["mode"], "container")

    def test_written_but_not_moved_yet(self):
        """Обрыв между строкой отметки и самой папкой: сервер на хосте — настоящий, назад на хост."""
        for aside in (False, True):
            with self.subTest(aside=aside):
                self.cut(aside=aside, files=())
                r, ls = self.recover()
                self.assertIn("the server on the host is back", r.stdout)
                self.assertNotIn(NAME, self.get_state())
                self.assertTrue(os.path.exists(os.path.join(self.etc, "awg0.conf")))
                self.assertIn("systemctl enable --now awg-quick@awg0", ls)
                self.assertFalse([x for x in ls if "unless-stopped" in x], ls)      # панель — «always» до своего запуска

    def test_only_its_own_folder_counts(self):
        other = os.path.join(self.tmp, "elsewhere")
        os.makedirs(other)
        open(os.path.join(other, "awg0.conf"), "w").close()
        self.cut(aside=False, line2=other)
        self.assertIn("the server on the host is back", self.recover()[0].stdout)

    def test_cut_between_the_files(self):
        """Рядом чужой туннель: файлы сервера уходят по одному; обрыв после первого — остальные доезжают туда же."""
        with open(os.path.join(self.etc, "awg1.conf"), "w") as f:
            f.write("[Interface]\n")
        os.remove(os.path.join(self.etc, "awg0.conf"))
        self.cut()
        r, _ = self.recover()
        self.assertIn("MOVED=1", r.stdout)
        self.assertEqual(os.listdir(self.etc), ["awg1.conf"])
        self.assertEqual(sorted(os.listdir(self.away)), ["awg0.conf", "clientsTable"])
        self.assertEqual(self.aside("removed"), [])

    def test_mark_names_the_folder_first(self):
        fn = sh_fn("move_host")
        self.assertLess(fn.index('>>"$HOST_MOVE_MARK"; sync "$HOST_MOVE_MARK"'), fn.index('host_server_aside "$aside"'))

    def test_uninstall_takes_the_rules_of_host_mode_off(self):
        """Удаление после такого обрыва: правила и туннели панели режима хоста — с хоста; без обрыва — лишнего запуска нет."""
        u = sh_fn("uninstall")
        line = next(x for x in u.splitlines() if "HOST_MOVED" in x)
        self.assertLess(u.index(line), u.index("python3 -m app.uninstall"))
        part = u[u.index(line):u.index("for try in 1 2")]
        for moved in ("0", "1"):
            _, ls = self.run_sh(f"HOST_MOVED={moved}; PANEL_DIRS=()\n" + part)
            self.assertEqual(len([x for x in ls if "app.leave --host" in x]), int(moved), ls)


# ======================================================================= Ч4б.02: панель на время перехода
class PanelPauseTest(p5.Shell):
    def test_every_stop_goes_through_it(self):
        fn = sh_fn("panel_pause")
        self.assertEqual(len(re.findall(r"compose stop", SH)), 1)
        self.assertLess(fn.index("--restart always"), fn.index("compose stop"))
        # свою политику возвращает запуск новой панели; руками — только откат ниже 1.27.0 (дальше работает прежний установщик)
        self.assertEqual([x for x in SH.splitlines() if "--restart unless-stopped" in x and "$NAME" in x or
                          "--restart unless-stopped awg-router" in x],
                         ["  docker update --restart unless-stopped awg-router >/dev/null 2>&1",
                          # Compose отказал сразу, и прежняя панель осталась (Я8а.16): остановленной ради переезда серверов — не раньше его конца
                          '    [ "${PANEL_PAUSED:-0}" = 1 ] || docker update --restart unless-stopped "$NAME" >/dev/null 2>&1'])
        self.assertIn("--restart unless-stopped awg-router", sh_fn("leave_router"))
        self.assertGreaterEqual(len(re.findall(r"^\s*panel_pause\b(?!\()", SH, re.M)), 9)

    def test_always_then_stop(self):
        _, ls = self.run_sh("panel_pause\n")
        self.assertEqual(ls, ["docker update --restart always awg-router", "docker compose stop awg-router"])

    def test_server_moves_to_the_host_with_the_panel_coming_back(self):
        self.set_state({NAME: {"status": "running", "policy": "always"}}, {NAME: {"awg0.conf": p5.CONF}})
        _, ls = self.run_sh('MODE_FROM="$DIR/data/mode-from"; AMN_STOPPED=""\n' + sh_fn("hooks_note") + p5.BACK + p5.DNS + sh_fn("move_server")
                            + f"move_server {NAME}\n")
        self.assertLess(ls.index("docker update --restart always awg-router"), ls.index(f"docker stop {NAME}"))

    def test_a_stop_of_the_installer_starts_it_again(self):
        fn = "R=; N=\n" + next(x for x in SH.splitlines() if x.startswith("die()")) + "\n"
        for paused in ("0", "1"):
            r, ls = self.run_sh(fn + f"PANEL_PAUSED={paused}\ndie stopped\n")
            self.assertEqual((r.returncode, ls), (1, ["docker start awg-router"] if paused == "1" else []))
        r, ls = self.run_sh(fn + "die stopped\n")                        # панель никто не останавливал
        self.assertEqual((r.returncode, ls), (1, []))
        # новая панель не запустилась: её саму — не запускать снова
        bad = between('if [ ! -f "$DIR/data/status.json" ]; then', "The panel did not start")
        self.assertIn("panel_pause; PANEL_PAUSED=0", bad)

    def test_marks_stay_until_the_panel_has_started(self):
        start = between('step "Starting"', 'echo "  Waiting for start-up')
        marks = [os.path.join(self.data, n) for n in ("host-move", "mode-from")]
        body = ('HOST_MOVE_MARK="$DIR/data/host-move"; MODE_FROM="$DIR/data/mode-from"; INSTALL_AWG=""; PANEL_PAUSED=1\n'
                'docker() { for f in host-move mode-from; do [ -f "$DIR/data/$f" ] && echo "AT_UP $f"; done; return $UP_RC; }\n')
        for rc in ("0", "1"):
            for m in marks:
                open(m, "w").close()
            r, _ = self.run_sh(body + start + 'echo "PAUSED=$PANEL_PAUSED"\n', UP_RC=rc)
            self.assertIn("AT_UP host-move\nAT_UP mode-from", r.stdout + r.stderr + self.up_log())
            self.assertEqual([os.path.exists(m) for m in marks], [rc == "1"] * 2)
            self.assertEqual("PAUSED=0" in r.stdout, rc == "0")

    def up_log(self):
        with open(os.path.join(self.data, "up.log")) as f:
            return f.read()

    def test_finished_move_keeps_its_mark(self):
        """Сервер переехал на хост, питание пропало до запуска новой панели: вернётся прежняя, режима контейнера, — по отметке
        она знает, что сервер на хосте, и не возвращает никакой отложенный контейнер."""
        blk = between('if [ -n "$MOVE_FROM" ]; then\n  step "Moving', "# Host mode (a move to the host, --reconfigure)")
        mark = os.path.join(self.data, "mode-from")
        for rc in ("0", "1"):
            open(mark, "w").close()
            with open(os.path.join(self.tmp, ".env"), "w") as f:
                f.write("AWG_MODE=host\n")
            r, _ = self.run_sh(f'MODE_FROM="{mark}"; ENV_FILE="$DIR/.env"; MOVE_FROM={NAME}; AWG_MODE=host\n'
                               f"router_up() {{ :; }}; move_server() {{ return {rc}; }}\n" + blk)
            self.assertEqual(os.path.exists(mark), rc == "0", r.stdout + r.stderr)

    def test_uninstall_mark_goes_with_a_new_run(self):
        i = SH.index('rm -f "$DIR/data/uninstall-failed"      #')
        self.assertLess(SH.index('\nif [ "$UNINSTALL" = 1 ]; then '), i)
        self.assertLess(i, SH.index("\nrecover_cut\n"))


class RecoverMoveWithoutTheContainerTest(p6._HostBase):
    """Отметка теперь лежит до запуска новой панели: за это время отложенный контейнер могли удалить руками (установщик сам
    говорит как) — сервер всё равно на хосте, режим — хост."""

    def test_on_the_host(self):
        with open(self.env_file, "w") as f:
            f.write("AWG_MODE=host\n")
        with open(self.mode_from, "w") as f:
            f.write(f"container\n{NAME} always\n")
        self.set_state({})
        r, ls = self.run_sh(self.vars() + "IMAGE=awg-router:latest\n" + p5.UFW + sh_fn("conf_port") + sh_fn("link_mine") + sh_fn("has_1270")
                            + sh_fn("recover_move") + p6.RECOVER + 'echo "MODE=$AWG_MODE PREV=$PREV_AWG_MODE"\n')
        self.assertIn("MODE=host PREV=host", r.stdout, r.stdout + r.stderr)
        self.assertIn("it is finished now\n", r.stdout)
        self.assertIn("systemctl enable --now awg-quick@awg0", ls)


# ======================================================================= Ч4б.02: панель возвращает отложенный контейнер
class CutMoveToHostTest(unittest.TestCase):
    """Перенос «контейнер → хост» оборвало питание: прежняя панель вернулась сама («always») и поднимает сервер, если его ещё нет
    на хосте, — иначе VPN не было, пока команду не повторят с консоли."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.calls, self.cs, self.conf, self.rc = [], {}, False, 1
        self.off = os.path.join(self.d, "awg-off.json")
        self.saved = {}
        case = self

        class Host:
            unit = "awg-quick@awg0"

            def __init__(self, iface):
                self.iface, self.exists = iface, case.conf

            def native(self, cmd, **kw):
                case.calls.append(" ".join(cmd))
                if isinstance(case.rc, Exception):
                    raise case.rc
                return cp(rc=case.rc)

        def get(path):
            if path.startswith("/containers/json"):
                return [{"Names": ["/" + n]} for n in self.cs]
            n = path.split("/")[2]
            return self.cs.get(n)

        def api(method, path, timeout=10, body=None):
            self.calls.append(path + (" " + body["RestartPolicy"]["Name"] if body and "RestartPolicy" in body else ""))
            m = re.match(r"/containers/([^/]+)/rename\?name=(.+)", path)
            if m:
                self.cs[m.group(2)] = self.cs.pop(m.group(1))
            return {}
        patch(self, mock.patch.object(system, "docker_get", get), mock.patch.object(system, "docker_api", api),
              mock.patch.object(config, "AWG_MODE", "container"), mock.patch.object(config, "AWG_CONTAINER", ""),
              mock.patch.object(config, "DATA_DIR", self.d), mock.patch.object(system, "AWG_OFF", self.off),
              mock.patch.object(system, "_port_mark_get", lambda: {}), mock.patch.object(system, "HostTarget", Host),
              mock.patch.object(system, "_app_saved", lambda: self.saved),
              mock.patch.object(system, "gate_close", side_effect=lambda p: self.calls.append(f"GATE {p}")),
              mock.patch.object(movehost, "undo", side_effect=lambda: self.calls.append("UNDO")),
              mock.patch.object(selfupdate, "installer_running", return_value=False))
        system.recovered.clear()
        self.addCleanup(system.recovered.clear)
        self.mark()

    def mark(self, text=f"container\n{NAME} always\n"):
        with open(os.path.join(self.d, "mode-from"), "w") as f:
            f.write(text)

    def box(self, policy="no", ago=300, running=False):
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S.123456789Z", time.gmtime(time.time() - ago))
        return {"State": {"Status": "running" if running else "exited", "Running": running, "FinishedAt": stamp}, "Created": stamp,
                "HostConfig": {"RestartPolicy": {"Name": policy}, "PortBindings": {"4712/udp": [{"HostPort": "4712"}]}}, "Mounts": []}

    START = [f"/containers/{NAME}/start", f"/containers/{NAME}/update always"]           # автозапуск — после запуска: не вышло — пробует снова (Я13б.02)

    def test_set_aside_comes_back(self):
        self.cs = {MOVED: self.box(), "awg-router-net": self.box(running=True)}
        self.assertEqual(system.recover_renamed(), NAME)
        self.assertEqual(self.calls, [f"/containers/{MOVED}/rename?name={NAME}", *self.START])
        self.assertEqual(system.recovered, [NAME])

    def test_stopped_under_its_own_name(self):
        self.cs = {NAME: self.box()}
        self.assertEqual(system.recover_renamed(), NAME)
        self.assertEqual(self.calls, self.START)

    def test_stopped_before_the_move_stays(self):
        self.cs = {NAME: self.box(policy="always")}                      # остановлен человеком: автозапуск у него свой
        self.assertIsNone(system.recover_renamed())
        self.assertEqual(self.calls, [])

    def test_written_on_the_host_but_not_in_service(self):
        """Конфиг на хосте есть, служба не включена: написанное — в сторону, как при неудаче переноса, и контейнер назад."""
        self.cs, self.conf, self.rc = {MOVED: self.box()}, True, 1
        self.assertEqual(system.recover_renamed(), NAME)
        self.assertIn("systemctl is-enabled --quiet awg-quick@awg0", self.calls)
        self.assertLess(self.calls.index("UNDO"), self.calls.index(f"/containers/{MOVED}/rename?name={NAME}"))

    def test_already_on_the_host_nobody_comes_back(self):
        """Служба хоста включена — сервер там. И контейнер приложения, отложенный давним переносом, не возвращать: у него
        старые клиенты, а порт занят."""
        self.cs = {MOVED: self.box(), OLD_APP: self.box()}
        self.conf, self.rc = True, 0
        self.assertIsNone(system.recover_renamed())
        self.rc = system.SysError("nsenter failed")                      # не узнать — не «нет»
        with self.assertLogs("awgr", "WARNING"):
            self.assertIsNone(system.recover_renamed())
        self.conf = False
        with open(self.off, "w") as f:
            json.dump({"mode": "host"}, f)                               # выключенный в панели переехал: служба выключена
        self.assertIsNone(system.recover_renamed())
        self.assertFalse([c for c in self.calls if c.startswith("/containers")], self.calls)

    def test_the_right_one_of_several(self):
        older = NAME + "-moved-20261101-101010"                          # давний удачный перенос
        self.cs = {older: self.box(), MOVED: self.box(), OLD_APP: self.box(), "amnezia-awg-moved-20261217-101010": self.box()}
        self.assertEqual(system.recover_renamed(), NAME)
        self.assertEqual(self.calls[0], f"/containers/{MOVED}/rename?name={NAME}")

    def test_without_the_line_of_the_move(self):
        """Нет отметки, или переход другой: отложенный контейнер лежит — он от давнего, удачного переноса."""
        self.cs = {MOVED: self.box()}
        for text in ("container\n", "host\n", "", "container\nweb always\n", f"container\n{NAME} always; x\n"):
            self.mark(text)
            self.assertIsNone(system.recover_renamed(), text)
        os.remove(os.path.join(self.d, "mode-from"))
        self.assertIsNone(system.recover_renamed())
        self.assertEqual(self.calls, [])

    def test_not_made_by_the_panel_through_the_gate(self):
        self.cs, self.saved = {MOVED: self.box()}, {NAME: "always"}
        self.assertEqual(system.recover_renamed(), NAME)
        gate = next(i for i, c in enumerate(self.calls) if c.startswith("GATE"))
        self.assertLess(gate, self.calls.index(f"/containers/{NAME}/start"))

    def test_right_now_or_the_installer_at_work(self):
        self.cs = {MOVED: self.box(ago=5)}
        self.assertIsNone(system.recover_renamed())
        self.cs = {MOVED: self.box()}
        with mock.patch.object(selfupdate, "installer_running", return_value=True):
            self.assertIsNone(system.recover_renamed())
        self.assertEqual(self.calls, [])

    def test_switched_off_gets_its_name_only(self):
        """Выключенный в панели, отложенный переносом: без имени панель теряла цель, и выходы WireGuard вставали."""
        with open(self.off, "w") as f:
            json.dump({"mode": "container", "name": NAME, "own": True, "policy": "always"}, f)
        self.cs = {MOVED: self.box()}
        self.assertEqual(system.recover_renamed(start=False), NAME)
        self.assertEqual(self.calls, [f"/containers/{MOVED}/rename?name={NAME}"])
        self.assertEqual(system.recovered, [])
        self.calls.clear()
        self.assertIsNone(system.recover_renamed(start=False))           # имя уже есть
        self.mark("container\n")
        self.cs = {NAME + "-prev-20261216-101010": self.box()}           # и ничего, кроме переноса, выключенному не возвращать
        self.assertIsNone(system.recover_renamed(start=False))
        self.assertEqual(self.calls, [])


class GoneWhileMovingTest(c2.GoneFixture):
    """Переход оборван, а контейнера нет: ждать его или работать без него."""

    def setUp(self):
        super().setUp()
        self.files()
        self.names = [MOVED, OLD_APP]
        patch(self, mock.patch.object(system, "_mode_move_marked", return_value=True),
              mock.patch.object(system, "_cut_move_name", return_value=NAME))

    def test_server_on_the_host_the_rest_goes_on(self):
        with mock.patch.object(system, "_served_by_host", return_value=True):
            t = system.discover(awg_on=True, missing_ok=True)
            self.assertTrue(t.server.missing)                            # маршрутизатор, WireGuard и SOCKS5 работают
            self.names = [NAME]
            self.assertIsNone(system.awg_gone())

    def test_still_to_come_back(self):
        with mock.patch.object(system, "_served_by_host", return_value=False):
            self.assertIsNone(system.awg_gone())
        with mock.patch.object(system, "_served_by_host", return_value=True), \
                mock.patch.object(system, "_cut_move_name", return_value=None):
            self.assertIsNone(system.awg_gone())                         # другой переход: его доводит установщик

    def test_switched_off_is_looked_for_under_the_other_name(self):
        with mock.patch.object(system, "recover_renamed", return_value=NAME) as rr, \
                mock.patch.object(system, "awg_off_container", return_value=mock.Mock(exists=True)) as off:
            self.assertIs(system.discover(awg_on=False, missing_ok=True).server, off.return_value)
        off.assert_called_once_with(NAME)
        rr.assert_called_once_with(start=False)


class StartRunningInputTest(unittest.TestCase):
    """Стенд back-mh1-a-upd: контейнер не панелью уже подняла вернувшаяся панель, а следующая команда установщика запускала его
    снова (recover_move → app.leave --start) — Docker отвечает 304, и вход останавливали: VPN не было до перезагрузки."""

    def start(self, running, target=None):
        calls = []

        def api(method, path, timeout=10, body=None):
            calls.append(path)
            if path.endswith("/start") and running:
                raise system.SysError(f"Docker API {method} {path}: HTTP 304 b\'\'")
        with mock.patch.object(system, "docker_get", return_value={"State": {"Running": running, "Status": "running" if running else "exited"}}), \
                mock.patch.object(system, "docker_api", side_effect=api), \
                mock.patch.object(system, "_container_target", side_effect=target or (lambda n: "target " + n)), \
                mock.patch.object(system, "gate_close", side_effect=lambda p: calls.append("GATE")), \
                mock.patch.object(system, "gate_open", side_effect=lambda **kw: calls.append("OPEN")), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            return leave.start_input(NAME), calls, out.getvalue()

    def test_running_is_left_alone(self):
        self.assertEqual(self.start(True), ("target " + NAME, [], ""))
        t, calls, out = self.start(True, target=system.SysError("no config"))
        self.assertEqual((t, calls), (None, []))                         # не прочитался — тоже не останавливать
        self.assertIn("can't be read", out)

    def test_stopped_is_started_behind_the_gate(self):
        t, calls, _ = self.start(False)
        self.assertEqual((t, calls), ("target " + NAME, ["GATE", f"/containers/{NAME}/start"]))


# ======================================================================= Ч4б.09: прежний сервер — в последний миг
class ReplacedGoneTest(p6._HostBase):
    FNS = (sh_fn("conf_port") + sh_fn("module_version") + sh_fn("module_new_enough") + sh_fn("host_server_files")
           + sh_fn("host_server_aside") + sh_fn("host_unit_off") + sh_fn("retire_host_server") + sh_fn("retire_broken") + sh_fn("replaced_gone"))

    def test_after_the_image_and_the_module(self):
        gone = MAIN.index('[ "$INSTALL_AWG" = host ] || [ -n "$MOVE_FROM" ] || replaced_gone')
        for before in ("\npanel_image\n", "KERNEL_SOFT=1 install_kernel", "trap '' HUP", 'cat > "$ENV_NEW" <<EOF'):
            self.assertLess(MAIN.index(before), gone, before)
        self.assertLess(gone, MAIN.index('step "Installing AmneziaWG into container $SRV_NAME"'))
        for x in ("retire_host_server", "retire_broken"):               # нигде раньше
            self.assertEqual(re.findall(rf"^[^#\n]*\b{x}\b(?!\(\)).*$", MAIN, re.M),
                             [x2 for x2 in (sh_fn("replaced_gone") + sh_fn("move_server")).splitlines() if x in x2])   # перенос — Ч4б.11

    def test_replaced(self):
        r, ls = self.run_sh('BROKEN=""; REPLACE_HOST=1\n' + self.FNS + 'replaced_gone; echo "REPLACE=$REPLACE_HOST"\n')
        self.assertEqual([x for x in ls if not x.startswith("docker ps")],
                         ["docker update --restart always awg-router", "docker compose stop awg-router", "systemctl stop awg-quick@awg0",
                          "ip link show awg0", "ip link del awg0", "systemctl disable awg-quick@awg0"])      # интерфейс остался — прочь (Ш1.12)
        self.assertIn("REPLACE=0", r.stdout)
        self.assertEqual(len(self.aside("removed")), 1)
        self.assertFalse(os.path.exists(self.etc))

    def test_nothing_replaced_nothing_stops(self):
        _, ls = self.run_sh('BROKEN=""; REPLACE_HOST=0\n' + self.FNS + "replaced_gone\n")
        self.assertEqual(ls, [])

    def test_empty_container(self):
        self.set_state({NAME: {"status": "running", "policy": "always"}})
        _, ls = self.run_sh(f"BROKEN={NAME}\n" + self.FNS + "replaced_gone\n")
        self.assertEqual(ls[0], "docker update --restart always awg-router")
        self.assertTrue([n for n in self.get_state() if n.startswith(NAME + "-empty-")])

    def test_could_not_be_moved_runs_again(self):
        r, ls = self.run_sh('BROKEN=""; REPLACE_HOST=1\n' + self.FNS + "host_server_aside() { return 1; }\nreplaced_gone\n")
        self.assertEqual(r.returncode, 1)
        self.assertIn("the old AmneziaWG server runs again", r.stdout)
        self.assertEqual(ls[-1], "systemctl start awg-quick@awg0")
        self.assertNotIn("systemctl disable awg-quick@awg0", ls)         # и при загрузке встаёт

    def test_old_module_it_held(self):
        """Замена сервера на старом модуле ядра: новый модуль уже поставлен, но старый держал прежний сервер."""
        sys_ = os.path.join(self.tmp, "sys", "module", "amneziawg")
        os.makedirs(sys_)
        for ver, want, calls in (("1.0.20251009", 1, ["rmmod amneziawg", "modprobe amneziawg"]), ("3.0.1", 1, []), ("1.0.20251009", 0, [])):
            with open(os.path.join(sys_, "version"), "w") as f:
                f.write(ver + "\n")
            _, ls = self.run_sh(f'BROKEN=""; REPLACE_HOST=1; WANT_KERNEL={want}; KERNEL_MIN=3; AWG_SYS="$DIR/sys"\n' + self.FNS
                                + 'for x in rmmod modprobe; do eval "$x() { echo $x \\$* >>\\"$DOCKER_LOG\\"; }"; done\nreplaced_gone\n')
            self.assertEqual([x for x in ls if "mod" in x.split()[0]], calls)

    PORT = ("AWG_AVOID=''\n" + sh_fn("udp_busy") + sh_fn("awg_port_problem") + sh_fn("replaced_port") + sh_fn("conf_port"))

    def test_its_port_is_free_for_the_new_one(self):
        def ask(pre, port="51820", **env):
            return self.run_sh(pre + self.PORT + f"awg_port_problem {port}\n", SS_BUSY=port, **env)[0].stdout
        self.assertIn("in use", ask('REPLACE_HOST=0; BROKEN=""\n'))
        self.assertEqual(ask('REPLACE_HOST=1; BROKEN=""\n'), "")
        self.assertIn("in use", ask('REPLACE_HOST=1; BROKEN=""\n', port="4000"))        # чужой программой
        self.assertIn("in use", ask('REPLACE_HOST=1; BROKEN=""; ip() { return 1; }\n'))  # сервер стоит: порт держит не он
        self.set_state({NAME: {"status": "running", "ports": {"4000/udp": "4000"}}})
        self.assertEqual(ask(f"BROKEN={NAME}\n", port="4000"), "")
        self.assertIn("in use", ask(f"BROKEN={NAME}\n", port="4001"))

    def test_new_server_on_the_host(self):
        """Новый сервер на хосте делает панель: прежний уходит прямо перед её запуском, с ним — просьба сделать сервер на новом
        порту; панель стоит — иначе сделала бы на порту прошлой установки."""
        start = between('step "Starting"', 'rm -f "$DIR/data/status.json"')
        r, ls = self.run_sh('INSTALL_AWG=host; AWG_INIT_PORT=9271; BROKEN=""; REPLACE_HOST=1\n' + self.FNS + start)
        self.assertEqual(ls[0], "docker update --restart always awg-router")
        self.assertLess(ls.index("docker compose stop awg-router"), ls.index("systemctl stop awg-quick@awg0"))
        self.assertEqual(len(self.aside("removed")), 1)
        with open(os.path.join(self.data, "init-server")) as f, mock.patch.object(config, "AWG_INIT_PORT", 9271), \
                mock.patch.object(system, "INIT_SERVER", f.name):
            self.assertEqual(system.init_port(False), 9271)
            with mock.patch.object(config, "AWG_INIT_PORT", 4712):
                self.assertEqual(system.init_port(False), 0)
        os.remove(os.path.join(self.data, "init-server"))
        _, ls = self.run_sh('INSTALL_AWG=""; AWG_INIT_PORT=""; BROKEN=""; REPLACE_HOST=0\n' + self.FNS + start)
        self.assertEqual((ls, os.path.exists(os.path.join(self.data, "init-server"))), ([], False))
        # и без замены: просит новый сервер — прежняя панель стоит
        _, ls = self.run_sh('INSTALL_AWG=host; AWG_INIT_PORT=9271; BROKEN=""\n' + self.FNS + start)
        self.assertIn("docker compose stop awg-router", ls)


# ======================================================================= Ч4б.08: чужой туннель в той же папке
class OtherTunnelTest(p6._HostBase):
    OURS = ("awg0.conf", "clientsTable", "wireguard_server_private_key.key", "wireguard_server_public_key.key", "wireguard_psk.key",
            "awgr-hold-awg0.nft", "awgr-hold6-awg0.nft", "awgr-uninstall-stop", "awg0.conf.failed-20261201-101010",
            "clientsTable.failed-20261201-101010")

    def setUp(self):
        super().setUp()
        for n in self.OURS[2:]:
            open(os.path.join(self.etc, n), "w").close()

    def person(self):
        for n in ("awg1.conf", "up.sh"):
            with open(os.path.join(self.etc, n), "w") as f:
                f.write("the person's own\n")

    def check(self, kind):
        self.assertEqual(sorted(os.listdir(self.etc)), ["awg1.conf", "up.sh"])
        d = os.path.join(self.tmp, self.aside(kind)[0])
        self.assertEqual(sorted(os.listdir(d)), sorted(self.OURS))
        self.assertEqual(os.stat(d).st_mode & 0o077, 0)                  # в ней ключ сервера

    def move(self):
        return self.run_sh(self.vars() + 'AMN=""; AMN_STOPPED=""; AWG_MODE=container\n' + p6.MOVE
                           + 'move_host; echo "rc=$? MODE=$AWG_MODE"\n')

    def test_move(self):
        self.person()
        r, _ = self.move()
        self.assertIn("rc=0 MODE=container", r.stdout, r.stdout + r.stderr)
        self.check("moved")

    def test_replace(self):
        self.person()
        self.run_sh('BROKEN=""; REPLACE_HOST=1\n' + ReplacedGoneTest.FNS + "replaced_gone\n")
        self.check("removed")

    def test_alone_the_folder_goes_whole(self):
        """Других конфигов нет — папка целиком, одним шагом: и то, что установщик не знает (файлы чужого скрипта)."""
        with open(os.path.join(self.etc, "params"), "w") as f:
            f.write("SERVER_PORT=51820\n")
        self.move()
        self.assertFalse(os.path.exists(self.etc))
        self.assertIn("params", os.listdir(os.path.join(self.tmp, self.aside("moved")[0])))

    def test_config_first(self):
        """Обрыв между файлами: решает конфиг — он уходит первым."""
        self.person()
        r, _ = self.run_sh(sh_fn("host_server_files") + "host_server_files\n")
        got = [os.path.basename(x) for x in r.stdout.split()]
        self.assertEqual((got[0], sorted(got)), ("awg0.conf", sorted(self.OURS)))

    def test_one_list_for_both(self):
        self.assertIn("< <(host_server_files)", sh_fn("remove_host_server"))
        self.assertIn("< <(host_server_files)", sh_fn("host_server_aside"))


# ======================================================================= Ч6.30: свои команды человека
NAT = p6.HOST_CONF
SCRIPT = ("iptables -I INPUT -p udp --dport 51820 -j ACCEPT; iptables -I FORWARD -i awg0 -j ACCEPT; "
          "iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE; ip6tables -t nat -A POSTROUTING -o eth0 -j MASQUERADE")
DNAT = "iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 8080 -j DNAT --to 10.8.1.2:80"


class OwnHooksTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.src, self.out = os.path.join(self.d, "src"), os.path.join(self.d, "out")
        os.makedirs(self.src)
        os.makedirs(self.out)
        patch(self, mock.patch.object(system, "AWG_OFF", os.path.join(self.d, "awg-off.json")))

    def own(self, *hooks):
        sc = awgserver.parse(p5.CONF)
        sc.iface += list(hooks)
        with open(os.path.join(self.src, "awg0.conf"), "w") as f:
            f.write(sc.render())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(movehost.main(["own", self.src, self.out]), 0)
        return out.getvalue()

    def test_nat_of_the_server_is_not_the_persons(self):
        up, down = awgserver.nat_hooks("10.8.1.0/24")
        self.assertEqual(self.own(), "port=51820 clients=1\n")
        self.assertEqual(self.own(("PostUp", up), ("PostDown", down)), "port=51820 clients=1\n")
        self.assertEqual(self.own(("PostUp", "true-scale up")), "own hooks\nport=51820 clients=1\n")   # «true» — не начало чужой команды
        self.assertEqual(self.own(("PostUp", SCRIPT), ("PostDown", SCRIPT.replace("-I", "-D").replace("-A", "-D"))), "port=51820 clients=1\n")

    def test_the_persons_are_named(self):
        for h in (("PostUp", DNAT), ("PostUp", SCRIPT + "; " + DNAT), ("PreUp", "/root/up.sh"), ("PreDown", "ip route del 192.168.1.0/24"),
                  ("PostDown", "echo iptables -A FORWARD -j ACCEPT >>/tmp/x"), ("PostUp", "iptables -t nat -A POSTROUTING -j SNAT --to 1.2.3.4")):
            self.assertEqual(self.own(h), "own hooks\nport=51820 clients=1\n", h)      # ответ модуля — последней строкой

    def test_to_the_host_too(self):
        self.own(("PostUp", DNAT))
        out = io.StringIO()
        with mock.patch.object(movehost, "install", return_value="port=51820 clients=1") as inst, contextlib.redirect_stdout(out):
            self.assertEqual(movehost.main(["install", self.src]), 0)
            self.assertEqual(movehost.main(["install", self.src, "--off"]), 0)
        self.assertEqual(out.getvalue(), "own hooks\nport=51820 clients=1\n" * 2)
        self.assertEqual([c.kwargs["off"] for c in inst.call_args_list], [False, True])
        with contextlib.redirect_stderr(io.StringIO()):
            for a in (["own", self.src], ["install"], ["own", self.src, self.out, "--on"], ["install", self.src, "x"]):
                self.assertEqual(movehost.main(a), 2, a)


class HooksSaidTest(p6._HostBase):
    """Установщик говорит, где они остались, — у всех трёх переносов и только когда они были."""

    def module(self, on):
        """Ответ модуля со строкой о своих командах (её печатает app.movehost)."""
        return ('eval "$(declare -f own_session | sed "1s/own_session/own_session0/")"\n'
                'own_session() { case "$*" in *"movehost own"*|*"movehost install"*) echo "own hooks";; esac; own_session0 "$@"; }\n') if on else ""

    def test_host_to_container(self):
        for on in (False, True):
            self.setUp()
            r, _ = self.run_sh(self.vars() + self.module(on) + 'AMN=""; AMN_STOPPED=""; AWG_MODE=container\n' + p6.MOVE + "move_host\n")
            self.assertEqual("commands didn't move: they stay in " + os.path.join(self.tmp, (self.aside("moved") + [""])[0], "awg0.conf")
                             in r.stdout, on, r.stdout)

    def test_container_not_made_by_the_panel(self):
        t = p5.MovePanelPolicyTest("test_always_for_the_move_until_the_panel_starts")
        t.setUp()
        self.addCleanup(t.doCleanups)
        r, _ = t.run_sh(self.module(True) + t.BODY + f"move_app {NAME}\n")
        self.assertRegex(r.stdout, rf"commands didn't move: they stay in the config of container {NAME}-app-\d+")

    def test_container_to_host(self):
        self.set_state({NAME: {"status": "running", "policy": "always"}}, {NAME: {"awg0.conf": p5.CONF}})
        r, _ = self.run_sh(self.module(True) + 'AMN_STOPPED=""\n' + sh_fn("hooks_note") + p5.BACK + p5.DNS + sh_fn("move_server") + f"move_server {NAME}\n")
        self.assertRegex(r.stdout, rf"commands didn't move: they stay in the config of container {NAME}-moved-\d+")


# ======================================================================= Ч4б.10: IPv6 и причина неудачи
class Ipv6ServerTest(p6._HostBase):
    V4 = p5.CONF
    V6 = V4.replace("Address = 10.8.1.0/24", "Address = 10.8.1.1/24,fd42:42:42::1/64")
    OPT = "--sysctl net.ipv6.conf.all.disable_ipv6=0"

    def create(self, conf, kernel=True):
        with open(os.path.join(self.srv, "awg0.conf"), "w") as f:
            f.write(conf)
        sys6 = os.path.join(self.tmp, "sys-ipv6")
        os.makedirs(sys6, exist_ok=True)
        self.set_state({})
        r, ls = self.run_sh(sh_fn("run_server_container") + "link_input_ip() { return 1; }\nAWG_PORT=51820\nrun_server_container; echo rc=$?\n",
                            AWGR_SYS_IPV6=sys6 if kernel else sys6 + "-none")
        self.assertIn("rc=0", r.stdout, r.stdout + r.stderr)
        return next(x for x in ls if x.startswith("docker create"))

    def test_only_for_a_server_with_ipv6(self):
        self.assertNotIn(self.OPT, self.create(self.V4))
        self.assertNotIn(self.OPT, self.create(self.V4 + "\n#awgr:disabled\n#[Peer]\n#AllowedIPs = fd42::3/128\n"))
        line = self.create(self.V6)
        self.assertIn(self.OPT, line)
        self.assertLess(line.index(self.OPT), line.index("/opt/amnezia/start.sh"))
        self.assertIn("rp_filter=2", line)
        # адрес IPv6 только у клиентов: маршрут к ним awg-quick ставит так же
        self.assertIn(self.OPT, self.create(self.V4.replace("10.8.1.1/32", "10.8.1.1/32,fd42:42:42::2/128")))

    def test_kernel_without_ipv6(self):
        self.assertNotIn(self.OPT, self.create(self.V6, kernel=False))   # Docker отказал бы всему контейнеру

    def test_why_it_did_not_come_up(self):
        said = "[#] ip -6 address add fd42:42:42::1/64 dev awg0\nRTNETLINK answers: Permission denied"
        r, _ = self.run_sh(self.vars() + 'AMN=""; AMN_STOPPED=""; AWG_MODE=container\n' + p6.MOVE
                           + f'docker() {{ if [ "$1" = cp ]; then printf "%s\\n" "{said}" >"$3"; else command docker "$@"; fi; }}\nmove_host\n',
                           AWG_UP="0")
        self.assertIn("did not come up", r.stdout)
        with open(os.path.join(self.data, "awg-new.log")) as f:
            got = f.read()
        self.assertIn("running exit=0", got)
        self.assertIn(said, got)
        self.assertFalse(os.path.exists(os.path.join(self.data, "awg-quick.log")))
        for fn in ("move_app", "move_host", "refresh_own_server"):
            self.assertLess(sh_fn(fn).index("own_log"), sh_fn(fn).rindex("awg-new.log"), fn)


class StartLogTest(unittest.TestCase):
    """start.sh: слова awg-quick — в файл; файл не пишется — сервер всё равно поднимается."""

    def run_start(self, quicklog):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        b = os.path.join(d, "bin")
        os.makedirs(b)
        for n, body in {"awg-quick": 'echo "$*" >>"$LOG"; [ "$1" = up ] && echo "[#] said" && echo "refused" >&2; exit 1', "iptables": ":", "nft": ":",
                        "ip": ":", "tail": "exit 0"}.items():
            with open(os.path.join(b, n), "w") as f:
                f.write("#!/bin/bash\n" + body + "\n")
            os.chmod(os.path.join(b, n), 0o755)
        with open(os.path.join(d, "awg0.conf"), "w") as f:
            f.write(p5.CONF)
        log = os.path.join(d, "log")
        r = subprocess.run(["bash", os.path.join(ROOT, "awg-server", "start.sh")], capture_output=True, text=True, timeout=30,
                           env={"PATH": f"{b}:/usr/bin:/bin", "LOG": log, "AWGR_AWG_DIR": d, "AWGR_QUICK_LOG": quicklog or os.path.join(d, "q.log")})
        with open(log) as f:
            return r, f.read(), os.path.join(d, "q.log")

    def test_kept(self):
        r, calls, q = self.run_start("")
        with open(q) as f:
            self.assertEqual(f.read(), "[#] said\nrefused\n")
        self.assertIn("[#] said\nrefused\n", r.stdout)                  # и в журнал контейнера, где он есть

    def test_not_writable(self):
        _, calls, _ = self.run_start("/nonexistent/x/q.log")
        self.assertRegex(calls, r"(?m)^up .*awg0\.conf$")


# ======================================================================= удаление — с тем же списком файлов
class RemoveListTest(rm.Shell):
    def test_other_files_of_the_person_stay(self):
        for n in ("awg0.conf", "awgr-hold-awg0.nft", "clientsTable", "awg1.conf", "up.sh"):
            self.touch("etc", "amnezia", "amneziawg", n)
        self.run_sh(self.fns("was_before", "hostdir_gone", "host_server_files", "host_unit_off", "remove_host_server") + "remove_host_server\n")
        self.assertEqual(sorted(os.listdir(self.amn)), ["awg1.conf", "up.sh"])


if __name__ == "__main__":
    unittest.main()

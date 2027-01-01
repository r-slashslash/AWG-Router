"""1.27.0, этап 2.3, часть 5а: установщик.

1. Выключенный в панели AmneziaWG и контейнер, остановленный командой Docker, — обновление их не запускает (раньше
   установщик видел остановленный контейнер «упавшим» и запускал: выключатель не держал до прохода панели, а свой контейнер
   ещё и пересоздавался рядом); маршрутизатор — без входа выключенного; свой контейнер не пересоздаётся, пока стоит; переход
   в режим хоста с выключенным — служба на хосте поставлена, но не запущена, правки выключенного — прочь.
2. Режим хоста → режим контейнера (решение владельца 2026-12-09 «В: всегда останавливать»): сервер AmneziaWG на хосте
   останавливается (ключи остаются), правила панели и туннели выходов уходят с хоста — сервер первым; подсеть WireGuard на
   подсети контейнера — строкой.
3. Перенос сервера контейнера, поставленного не панелью, в свой контейнер панели с теми же ключами (решение владельца
   2026-12-05 «вариант а»): вопрос при установке и обновлении (по умолчанию — перенести; обновление без терминала ничего не
   переносит; «нет» помнится), порядок переноса, возврат при неудаче — за закрытым портом; DNS приложения (AmneziaDNS)
   перенесённым клиентам — прямо из своего контейнера, в её сети.
4. Р24: «Where should the tunnels run?», без вопроса о порте; порт WireGuard — в конце.
Каждая защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне репозитория)."""
import io
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from app import awgserver, config, leave, movehost, routernet, system  # noqa: E402
from app.engine import common as engine_common  # noqa: E402
import test_v127_router as tr  # noqa: E402

with open(os.path.join(ROOT, "install.sh")) as _f:
    SH = _f.read()


def sh_fn(name):
    """Функция оболочки из install.sh целиком: однострочная — её строка, иначе до первой строки `}`."""
    a = SH.index(name + "() {")
    line_end = SH.index("\n", a)
    if SH[a:line_end].rstrip().endswith("}"):
        return SH[a:line_end + 1]
    return SH[a:SH.index("\n}\n", a) + 3]


def block(start):
    """Кусок верхнего уровня: от строки start до её закрывающего `fi` в начале строки."""
    a = SH.index(start)
    return SH[a:SH.index("\nfi\n", a) + 4]


def between(start, end):
    a = SH.index(start)
    return SH[a:SH.index(end, a)]


KEY = "A" * 43 + "="
CONF = (f"[Interface]\nPrivateKey = {KEY}\nAddress = 10.8.1.0/24\nListenPort = 51820\nJc = 4\n\n"
        f"[Peer]\nPublicKey = {'A' * 43}=\nAllowedIPs = 10.8.1.1/32\n")


# правило ufw — с пометкой панели (этап 2.4, часть 6б): функция и её пометка из install.sh
UFW = "UFW_MARK=awg-router\n" + sh_fn("ufw_allow")
# контейнер сервера — назад в работу после переноса (srv_back), сети AmneziaDNS и «почему не поднялся»: их зовут все переносы
BACK = ("".join(sh_fn(n) for n in ("our_container", "link_mine", "has_1270", "awg_off_mode", "awg_up", "srv_back"))
        + re.search(r'^BACK_DOWN=.*\n', SH, re.M).group(0) + 'IMAGE="${IMAGE:-awg-router:latest}"\n')
DNS = "".join(sh_fn(n) for n in ("dns_nets_of", "app_left", "dns_nets_all", "dns_nets_note"))
WHY = sh_fn("own_log") + sh_fn("own_why")


@unittest.skipUnless(shutil.which("bash"), "needs bash")
class Shell(unittest.TestCase):
    """Куски install.sh с поддельным docker (tests/fake_docker_p5.py: помнит контейнеры), systemctl, ip и ufw."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin)
        fakes = {"docker": f'exec "{sys.executable}" "{os.path.join(HERE, "fake_docker_p5.py")}" "$@"',
                 "systemctl": 'echo "systemctl $*" >> "$DOCKER_LOG"; case "$*" in *"${SYSTEMCTL_REFUSE:-@@}"*) exit 1;; esac',
                 "ip": 'echo "ip $*" >> "$DOCKER_LOG"',
                 "ufw": 'case "$1" in status) echo "Status: ${UFW:-inactive}";; *) echo "ufw $*" >> "$DOCKER_LOG";; esac',
                 "sleep": "exit 0", "ss": "exit 0"}
        for n, body in fakes.items():
            with open(os.path.join(self.bin, n), "w") as f:
                f.write("#!/bin/bash\n" + body + "\n")
            os.chmod(os.path.join(self.bin, n), 0o755)
        self.data = os.path.join(self.tmp, "data")
        os.makedirs(self.data)
        self.srv = os.path.join(self.tmp, "awg-server", "data")
        self.wgd = os.path.join(self.tmp, "awg-server", "wg")
        self.state = os.path.join(self.tmp, "state.json")
        self.log = os.path.join(self.tmp, "docker.log")
        self.set_state({})
        self.env = {"PATH": f"{self.bin}:/usr/bin:/bin", "DOCKER_LOG": self.log, "FAKE_STATE": self.state,
                    "HOME": self.tmp}

    def set_state(self, containers, files=None):
        with open(self.state, "w") as f:
            json.dump({"containers": containers}, f)
        for name, fs in (files or {}).items():
            d = os.path.join(self.tmp, "files", name)
            os.makedirs(d, exist_ok=True)
            for n, text in fs.items():
                with open(os.path.join(d, n), "w") as f:
                    f.write(text)

    def get_state(self):
        with open(self.state) as f:
            return json.load(f)["containers"]

    def head(self):
        return (f'DIR="{self.tmp}"; SRV_DATA="{self.srv}"; WG_DATA="{self.wgd}"; SRV_NAME=amnezia-awg2; ROUTER=awg-router-net\n'
                f'LINK_NET=awgr-link; HOSTCONF="{self.tmp}/etc/awg0.conf"; HAVE_DOCKER=1; B=""; N=""; Y=""; G=""\n'
                'warn() { echo "WARN $1"; }; die() { echo "DIE $1"; exit 1; }; step() { echo "STEP $1"; }\n'
                'ok() { echo "OK $1"; }\nNAME=awg-router\n' + sh_fn("own_session") + sh_fn("last_line") + sh_fn("panel_pause"))

    def run_sh(self, body, **env):
        open(self.log, "w").close()
        r = subprocess.run(["bash", "-uo", "pipefail", "-c", self.head() + body], env={**self.env, **env},
                           capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
        with open(self.log) as f:
            return r, f.read().splitlines()


def at(lines, pred):
    return next(i for i, x in enumerate(lines) if pred(x))


# ============================================================ 1. выключенный и остановленный AmneziaWG при обновлении
STOPPED = (sh_fn("find_amnezia") + sh_fn("amn_status") + sh_fn("our_container") + sh_fn("foreign_yes")
           + sh_fn("awg_off_name") + sh_fn("link_mine") + sh_fn("has_1270") + 'choose() { CHOICE=1; }\n'
           + 'AMN_STOPPED=""; AWG_MODE="${AWG_MODE:-container}"; RECONF="${RECONF:-0}"\n' + between('AMN=""; _look=1', 'if [ "$_look" = 1 ]')
           + block('if [ "$_look" = 1 ] && [ -z "$AMN" ]') + 'echo "AMN=$AMN STOPPED=$AMN_STOPPED"\n')


class StoppedInputTest(Shell):
    def off_record(self, name="amnezia-awg2"):
        with open(os.path.join(self.data, "awg-off.json"), "w") as f:
            json.dump({"mode": "container", "name": name, "own": True, "policy": "always"}, f)

    def test_switched_off_is_not_started(self):
        self.set_state({"amnezia-awg2": {"status": "exited", "policy": "no"}})
        self.off_record()
        r, ls = self.run_sh(STOPPED)
        self.assertIn("AMN=amnezia-awg2 STOPPED=off", r.stdout)
        self.assertNotIn("docker start amnezia-awg2", ls)
        self.assertEqual(self.get_state()["amnezia-awg2"]["status"], "exited")

    def test_record_of_another_container_does_not_count(self):
        self.set_state({"amnezia-awg2": {"status": "exited", "policy": "no"}})
        self.off_record("amnezia-awg")
        r, ls = self.run_sh(STOPPED)
        self.assertIn("docker start amnezia-awg2", ls)          # без 1.27.0 — как раньше

    def test_stopped_by_hand_under_1270_is_left(self):
        self.set_state({"amnezia-awg2": {"status": "exited", "policy": "always"},
                        "awg-router-net": {"status": "running"}})
        r, ls = self.run_sh(STOPPED)
        self.assertIn("AMN=amnezia-awg2 STOPPED=hand", r.stdout)
        self.assertNotIn("docker start amnezia-awg2", ls)
        self.assertIn("docker start amnezia-awg2", r.stdout)     # человеку — команда

    def test_before_1270_started_as_before(self):
        self.set_state({"amnezia-awg2": {"status": "exited", "policy": "always"}})
        r, ls = self.run_sh(STOPPED)
        self.assertIn("docker start amnezia-awg2", ls)
        self.assertIn("AMN=amnezia-awg2 STOPPED=", r.stdout)

    def test_config_check_skipped_for_a_stopped_one(self):
        chk = block('if [ -n "$AMN" ] && [ -z "${AMN_STOPPED:-}" ]; then')
        self.set_state({"amnezia-awg2": {"status": "exited"}})
        r, ls = self.run_sh(sh_fn("amn_status") + sh_fn("our_container") + 'foreign_yes() { echo FOREIGN; }\n'
                            'AMN=amnezia-awg2; AMN_STOPPED=off; BROKEN=""\n' + chk + 'echo "AMN=$AMN"\n')
        self.assertIn("AMN=amnezia-awg2", r.stdout)
        self.assertFalse([x for x in ls if x.startswith("docker exec")], ls)
        self.assertNotIn("FOREIGN", r.stdout)

    def router_step(self, stopped):
        self.set_state({"amnezia-awg2": {"status": "exited"}})
        b = block('if [ "$AWG_MODE" = container ] && [ -z "$INSTALL_AWG" ] && [ -n "$AMN" ] && [ -z "$MOVE_FROM" ]; then')
        r, _ = self.run_sh('router_up() { echo "ROUTER_UP $*"; }\n'
                           f'AWG_MODE=container; INSTALL_AWG=""; AMN=amnezia-awg2; MOVE_FROM=""; AMN_STOPPED={stopped}\n' + b)
        return r.stdout

    def test_router_without_the_switched_off_input(self):
        self.assertIn("ROUTER_UP --refresh\n", self.router_step("off"))
        self.assertIn("ROUTER_UP --refresh --input amnezia-awg2", self.router_step("hand"))
        self.assertIn("ROUTER_UP --refresh --input amnezia-awg2", self.router_step('""'))

    def test_own_container_not_made_again_while_stopped(self):
        self.set_state({"amnezia-awg2": {"status": "exited", "mounts": [self.srv], "image": "sha256:old"}})
        os.makedirs(self.srv)
        with open(os.path.join(self.srv, "awg0.conf"), "w") as f:
            f.write(CONF)
        body = (BACK + DNS + WHY + sh_fn("saved_port") + 'run_server_container() { echo RUN; }\n'
                + sh_fn("refresh_own_server")
                + 'AWG_MODE=container; INSTALL_AWG=""; AMN=amnezia-awg2; KEEP_SRV_IMAGE=0\n')
        r, ls = self.run_sh(body + "AMN_STOPPED=off\nrefresh_own_server\n")
        self.assertFalse([x for x in ls if re.match(r"docker (stop|rename|create|update)", x)], ls)
        self.assertNotIn("RUN", r.stdout)
        r, ls = self.run_sh(body + 'AMN_STOPPED=""\nrefresh_own_server\n')
        self.assertTrue([x for x in ls if x.startswith("docker rename amnezia-awg2")], ls)   # работающий — как раньше

    def test_move_to_host_of_a_switched_off_one(self):
        self.set_state({"amnezia-awg2": {"status": "exited", "policy": "no"}}, {"amnezia-awg2": {"awg0.conf": CONF}})
        body = BACK + DNS + sh_fn("move_server") + "AMN_STOPPED=off\nmove_server amnezia-awg2; echo rc=$?\n"
        r, ls = self.run_sh(body)
        self.assertIn("rc=0", r.stdout)
        self.assertTrue([x for x in ls if "app.movehost install /move --off" in x], ls)
        self.assertIn("switched off as in the panel", r.stdout)
        self.set_state({"amnezia-awg2": {"status": "running", "policy": "always"}})
        r, ls = self.run_sh(BACK + DNS + sh_fn("move_server") + 'AMN_STOPPED=""\nmove_server amnezia-awg2\n')
        inst = [x for x in ls if "app.movehost install" in x]
        self.assertTrue(inst and not any("--off" in x for x in inst), ls)


class MoveToHostFirewallTest(Shell):
    """Стенд части 5б: перенос сервера контейнера на хост — Docker больше не стоит перед портом; с включённым ufw клиенты
    (выключенный контейнер приложения, перенесённый и включённый в панели) не подключались: установщик только просил открыть
    порт. Теперь открывает сам, как при новой установке и для сервера панели на хосте."""

    def run_move(self, off, **env):
        self.set_state({"amnezia-awg2": {"status": "exited" if off else "running", "policy": "no"}},
                       {"amnezia-awg2": {"awg0.conf": CONF}})
        return self.run_sh(UFW + BACK + DNS + sh_fn("move_server") + f'AMN_STOPPED={"off" if off else ""}\nmove_server amnezia-awg2\n', **env)

    def test_ufw_on_the_port_is_allowed(self):
        for off in (True, False):
            with self.subTest(off=off):
                r, ls = self.run_move(off, UFW="active")
                self.assertIn("ufw allow 51820/udp comment awg-router", ls, r.stdout)

    def test_ufw_off_nothing(self):
        r, ls = self.run_move(True)
        self.assertFalse([x for x in ls if x.startswith("ufw allow")], ls)


class MovehostOffTest(unittest.TestCase):
    """Перенос на хост выключенного: служба поставлена, но не включена и не запущена; запись выключателя — о хосте; порт,
    сменённый выключенному, ждёт включения и там (до решений Ч, части 7, он молча сбрасывался — Ч2а6.04)."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.src = os.path.join(self.d, "src")
        os.makedirs(self.src)
        with open(os.path.join(self.src, "awg0.conf"), "w") as f:
            f.write(CONF.replace("51820", "40000"))                     # правка, ждавшая включения
        self.off = os.path.join(self.d, "awg-off.json")
        with open(self.off, "w") as f:
            json.dump({"mode": "container", "name": "amnezia-awg2", "own": True, "last": CONF}, f)
        self.t = mock.Mock(exists=False, conf_path="/etc/amnezia/amneziawg/awg0.conf",
                           clients_table_path="/etc/amnezia/amneziawg/clientsTable")
        self.files = {}
        self.t.write_file.side_effect = lambda p, text, mode=0o600: self.files.__setitem__(p, text)
        self.t.native.return_value = subprocess.CompletedProcess([], 0, "", "")
        for p in (mock.patch.object(system, "AWG_OFF", self.off), mock.patch.object(movehost, "host_target", return_value=self.t),
                  mock.patch.object(system, "install_host_runtime")):
            p.start()
            self.addCleanup(p.stop)

    def native(self):
        return [" ".join(c.args[0]) for c in self.t.native.call_args_list]

    def test_off(self):
        out = movehost.install(self.src, off=True)
        self.assertIn("off", out)
        self.assertFalse([x for x in self.native() if "enable" in x and "disable" not in x], self.native())
        self.assertIn("systemctl disable awg-quick@awg0", self.native())
        sc = awgserver.parse(self.files[self.t.conf_path])
        self.assertEqual(sc.port, 40000)                              # правка — с сервером
        self.assertTrue(any(k == "PostUp" for k, _ in sc.iface))      # NAT хоста
        with open(self.off) as f:
            rec = json.load(f)
        self.assertEqual(rec["mode"], "host")
        last = awgserver.parse(rec["last"])                           # «последний рабочий» — тоже, и с NAT хоста
        self.assertEqual(last.port, 51820)
        self.assertTrue(any(k == "PostUp" for k, _ in last.iface))

    def test_on_as_before(self):
        self.t.is_up.return_value = True
        movehost.install(self.src)
        self.assertIn("systemctl enable --now awg-quick@awg0", self.native())
        self.assertEqual(awgserver.parse(self.files[self.t.conf_path]).port, 40000)
        with open(self.off) as f:
            self.assertEqual(json.load(f)["mode"], "container")       # запись не трогается


# ============================================================ 2. режим хоста → режим контейнера: сервер хоста стоп
class LeaveHostTest(unittest.TestCase):
    def setUp(self):
        # leave.main() ставит SIGHUP «пропускать» — в процессе тестов: его унаследовали бы оболочки следующих тестов
        self.addCleanup(signal.signal, signal.SIGHUP, signal.getsignal(signal.SIGHUP))
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.calls = []
        self.up = True
        self.off = os.path.join(self.d, "awg-off.json")
        with open(self.off, "w") as f:
            json.dump({"mode": "host", "unit": "awg-quick@awg0"}, f)
        hd = os.path.join(self.d, "etc")
        os.makedirs(hd)
        for n in ("awgr-hold-awg0.nft", "awgr-hold6-awg0.nft", "awg0.conf"):
            open(os.path.join(hd, n), "w").close()
        self.hd = hd
        test = self

        class T:
            def __init__(self, iface):
                self.iface, self.exists = iface, True

            def native(self, cmd, **kw):
                test.calls.append(" ".join(cmd))
                if getattr(test, "hang", False) and cmd[:2] == ["systemctl", "disable"]:
                    raise subprocess.TimeoutExpired(cmd, kw["timeout"])
                rc = 1 if getattr(test, "refuse", False) and cmd[:2] == ["systemctl", "disable"] else 0
                if cmd[:3] == ["ip", "link", "del"] or cmd[:2] == ["systemctl", "disable"] and not rc:
                    test.up = False
                if cmd[:3] == ["ip", "link", "show"]:
                    rc = 0 if test.up else 1
                return subprocess.CompletedProcess(cmd, rc, "", "refused" if rc else "")

            def host_path(self, p):
                return os.path.join(test.hd, os.path.basename(p))

        eng = mock.Mock()
        eng.teardown.side_effect = lambda: self.calls.append("TEARDOWN")
        for p in (mock.patch.object(system, "HostTarget", T), mock.patch.object(system, "AWG_OFF", self.off),
                  mock.patch("app.engine.Engine", return_value=eng), mock.patch("app.store.Store"),
                  mock.patch.object(routernet, "clean_input", side_effect=lambda t: self.calls.append("CLEAN")),
                  # вход SOCKS5 режима хоста (этап 2.4, часть 3в2) — свой тест (test_v127_socks4.LeaveHostTest)
                  mock.patch("app.socksbox.remove", return_value=[])):
            p.start()
            self.addCleanup(p.stop)

    def test_server_first_then_rules(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(leave.main(["--host"]), 0)
        self.assertEqual(self.calls[0], "systemctl disable --now awg-quick@awg0")
        self.assertLess(self.calls.index("systemctl disable --now awg-quick@awg0"), self.calls.index("TEARDOWN"))
        self.assertIn("CLEAN", self.calls)
        self.assertEqual(sorted(os.listdir(self.hd)), ["awg0.conf"])  # конфиг с ключами — на месте, «до панели» — прочь
        self.assertFalse(os.path.exists(self.off))

    def test_refused_takes_the_interface_down(self):
        self.refuse = True
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(leave.main(["--host"]), 1)
        self.assertIn("ip link del awg0", self.calls)
        self.assertTrue([c for c in self.calls if "multi-user.target.wants/awg-quick@awg0.service" in c])
        self.assertIn("TEARDOWN", self.calls)
        self.assertIn("could not be stopped", out.getvalue())

    def test_hung_stop_does_not_stop_the_move(self):
        """Остановка службы висит (Ч2а5.03): раньше переход падал с ошибкой, а сервер и правила панели оставались."""
        self.hang = True
        with redirect_stdout(io.StringIO()):
            self.assertEqual(leave.main(["--host"]), 1)
        self.assertIn("ip link del awg0", self.calls)
        self.assertIn("systemctl kill --signal=SIGKILL awg-quick@awg0", self.calls)
        self.assertIn("TEARDOWN", self.calls)


class LeaveStartTest(unittest.TestCase):
    def setUp(self):
        self.addCleanup(signal.signal, signal.SIGHUP, signal.getsignal(signal.SIGHUP))

    def test_start_behind_the_gate(self):
        with mock.patch.object(leave, "start_input", return_value=object()) as s:
            self.assertEqual(leave.main(["--start", "amnezia-awg2"]), 0)
        s.assert_called_once_with("amnezia-awg2")
        with mock.patch.object(leave, "start_input", return_value=None):
            self.assertEqual(leave.main(["--start", "amnezia-awg2"]), 3)


class ReverseBlockTest(Shell):
    BLK = block("# After a move of the host's server into our container (move_host)")

    def run_blk(self, prev, **env):
        os.makedirs(os.path.join(self.tmp, "etc"), exist_ok=True)
        open(os.path.join(self.tmp, "etc", "awg0.conf"), "w").close()
        return self.run_sh('wg_subnet_clash() { echo CLASH; }\n' + sh_fn("host_unit_off") + f"AWG_MODE=container; PREV_AWG_MODE={prev}\n" + self.BLK, **env)

    def test_after_host_mode(self):
        r, ls = self.run_blk("host")
        stop = ls.index("docker compose stop awg-router")
        leave_ = at(ls, lambda x: "app.leave --host" in x)
        self.assertLess(stop, leave_)
        self.assertTrue(ls[leave_].startswith("docker compose run"))
        self.assertIn("CLASH", r.stdout)
        self.assertNotIn("systemctl disable --now awg-quick@awg0", ls)

    def test_not_after_container_mode(self):
        r, ls = self.run_blk("container")
        self.assertEqual(ls, [])

    def test_module_failed_the_shell_stops_it(self):
        r, ls = self.run_blk("host", LEAVE_RC="1")
        self.assertIn("systemctl disable --now awg-quick@awg0", ls)


class WgSubnetClashTest(Shell):
    def run_clash(self, awg):
        os.makedirs(self.wgd)
        with open(os.path.join(self.wgd, "awgw0.conf"), "w") as f:
            f.write("[Interface]\nAddress = 10.8.2.1/24\n")
        self.set_state({"amnezia-awg2": {"status": "running", "conf": f"[Interface]\nAddress = {awg}\n"}})
        r, _ = self.run_sh(sh_fn("our_container") + sh_fn("wg_subnet_clash") + "AMN=amnezia-awg2\nwg_subnet_clash\n")
        return r.stdout

    def test_overlap_is_said(self):
        self.assertIn("WireGuard subnet 10.8.2.1/24 overlaps the AmneziaWG subnet 10.8.2.0/24", self.run_clash("10.8.2.0/24"))

    def test_no_overlap_nothing(self):
        self.assertNotIn("WARN", self.run_clash("10.8.1.0/24"))


# ============================================================ 3. перенос сервера в свой контейнер панели
class _MoveBase(Shell):
    """Контейнер, поставленный не панелью, в сети AmneziaDNS — общее для тестов переноса в свой контейнер."""
    BODY = (BACK + DNS + WHY + sh_fn("hooks_note") + sh_fn("move_app") + sh_fn("run_server_container") + sh_fn("router_up")
            + 'link_input_ip() { echo 10.255.255.243; }\n')

    def setUp(self):
        super().setUp()
        # политика — как у новой установки (панель её ещё не выключала): при неудаче она должна вернуться
        self.set_state({"amnezia-awg2": {"status": "running", "policy": "always", "nets": ["amnezia-dns-net", "awgr-link"],
                                         "ports": {"51820/udp": "51820"}},
                        "amnezia-dns": {"status": "running", "nets": ["amnezia-dns-net"]}},
                       {"amnezia-awg2": {"awg0.conf": CONF, "clientsTable": "[]"}})
        with open(os.path.join(self.data, "app-autostart.json"), "w") as f:
            json.dump({"amnezia-awg2": "always", "other": "no"}, f)

    def move(self, **env):
        return self.run_sh(self.BODY + "move_app amnezia-awg2; echo \"rc=$? AMN=${AMN:-}\"\n", **env)


class MoveAppTest(_MoveBase):

    def test_moved(self):
        r, ls = self.move()
        self.assertIn("rc=0 AMN=amnezia-awg2", r.stdout)
        c = self.get_state()
        old = [n for n in c if n.startswith("amnezia-awg2-app-")]
        self.assertEqual(len(old), 1, c)
        self.assertEqual(c[old[0]]["status"], "exited")
        self.assertEqual(c[old[0]]["policy"], "no")
        self.assertNotIn("awgr-link", c[old[0]]["nets"])                  # его адрес в связи — у нового входа
        new = c["amnezia-awg2"]
        self.assertEqual(new["status"], "running")
        self.assertEqual(new["mounts"][1], self.srv)                       # свой: папка сервера на диске
        self.assertIn("amnezia-dns-net", new["nets"])                      # сеть AmneziaDNS — тоже
        self.assertEqual(new["ports"], {"51820/udp": "51820"})
        self.assertTrue(os.path.exists(os.path.join(self.srv, "awg0.conf")))
        with open(os.path.join(self.data, "app-autostart.json")) as f:
            self.assertEqual(json.load(f), {"other": "no"})
        i = lambda p: at(ls, p)  # noqa: E731
        order = [i(lambda x: "compose stop awg-router" in x), i(lambda x: "app.movehost own" in x),
                 i(lambda x: x == "docker stop amnezia-awg2"), i(lambda x: x.startswith("docker rename amnezia-awg2 ")),
                 i(lambda x: "app.linkup" in x and "--guard-dir" in x), i(lambda x: x.startswith("docker create")),
                 i(lambda x: x == "docker network connect amnezia-dns-net amnezia-awg2"),
                 i(lambda x: x == "docker start amnezia-awg2")]
        self.assertEqual(order, sorted(order), ls)

    def test_not_up_everything_back_behind_the_gate(self):
        os.makedirs(self.srv)
        with open(os.path.join(self.srv, "keep.me"), "w") as f:
            f.write("old own server")
        r, ls = self.move(AWG_UP="0")
        self.assertIn("rc=1 AMN=", r.stdout)
        c = self.get_state()
        self.assertEqual(sorted(c), ["amnezia-awg2", "amnezia-dns"])
        self.assertEqual(c["amnezia-awg2"]["status"], "running")
        self.assertEqual(c["amnezia-awg2"]["policy"], "always")
        self.assertEqual(c["amnezia-awg2"].get("mounts"), None)            # прежний контейнер, не новый
        back = at(ls, lambda x: re.match(r"docker rename amnezia-awg2-app-\S+ amnezia-awg2", x))
        self.assertFalse([x for x in ls[back:] if x == "docker start amnezia-awg2"], ls)   # не простым запуском
        self.assertTrue([x for x in ls[back:] if "app.leave --start amnezia-awg2" in x], ls)
        self.assertEqual(os.listdir(self.srv), ["keep.me"])                # своё прежнее — на месте
        with open(os.path.join(self.data, "app-autostart.json")) as f:
            self.assertIn("amnezia-awg2", json.load(f))

    def test_other_published_port_nothing_changes(self):
        st = self.get_state()
        st["amnezia-awg2"]["ports"] = {"51820/udp": "40000"}
        with open(self.state, "w") as f:
            json.dump({"containers": st}, f)
        r, ls = self.move()
        self.assertIn("rc=1", r.stdout)
        self.assertNotIn("docker compose stop awg-router", ls)
        self.assertEqual(self.get_state()["amnezia-awg2"]["status"], "running")

    def test_own_files_failed_the_old_container_stays(self):
        # имя контейнера приложения то же, что у своего (amnezia-awg2): «убрать свой» до переименования убрал бы его
        r, ls = self.move(OWN_RC="1")
        self.assertIn("rc=1", r.stdout)
        self.assertNotIn("docker rm -f amnezia-awg2", ls)
        c = self.get_state()
        self.assertIn("amnezia-awg2", c)
        self.assertEqual(c["amnezia-awg2"]["status"], "running")
        self.assertFalse([x for x in ls if x.startswith("docker stop amnezia-awg2")], ls)

    def test_rename_failed_the_old_container_stays(self):
        r, ls = self.move(RENAME_FAILS="amnezia-awg2")
        self.assertIn("rc=1", r.stdout)
        self.assertNotIn("docker rm -f amnezia-awg2", ls)
        c = self.get_state()
        self.assertEqual(c["amnezia-awg2"]["status"], "running")      # запущен снова — воротами (app.leave --start)
        self.assertEqual(c["amnezia-awg2"]["policy"], "always")
        self.assertFalse([x for x in ls if x.startswith("docker create")], ls)

    def test_bad_config_nothing_changes(self):
        r, ls = self.move(CHECK_RC="1")
        self.assertIn("rc=1", r.stdout)
        self.assertNotIn("docker compose stop awg-router", ls)

    def test_runs_after_the_image_and_before_the_router(self):
        i = SH.index('move_app "$AMN" || true')
        self.assertLess(SH.index("server_image; fi"), i)
        self.assertLess(i, SH.index('_in=(--input "$AMN")'))
        self.assertIn("own_session docker compose run", sh_fn("move_app"))
        for x in re.findall(r"^.*docker compose run.*$", sh_fn("move_app"), re.M):
            self.assertIn("own_session", x)


QUESTIONS = (sh_fn("envget") + sh_fn("ask") + sh_fn("have_tty") + sh_fn("choose") + sh_fn("our_container")
             + 'ask_install() { echo ASK_INSTALL; INSTALL_AWG=container; AWG_MODE=container; }\n'
             + between('[ -n "${AWGR_MODE:-}" ] && AWG_MODE="$AWGR_MODE"', "# A server on the host puts the panel's rules in by itself")
             + 'echo "MODE=$AWG_MODE MOVE=$APP_MOVE KEEP=$AWG_APP FROM=${MOVE_FROM:-}"\n')


class AppQuestionTest(Shell):
    """Вопрос о переносе: новая установка — по умолчанию перенести; обновление без терминала (кнопка в панели) — ничего без
    спроса; «нет» помнится в .env."""

    def q(self, mode="", env_app="", **env):
        self.set_state({"amnezia-awg2": {"status": "running", "mounts": ["/elsewhere"]}})
        with open(os.path.join(self.tmp, ".env"), "w") as f:
            f.write(f"AWG_MODE={mode}\nAWG_APP={env_app}\n")
        body = (f'ENV_FILE="{self.tmp}/.env"; RECONF=0; AWG_MODE={mode or chr(34) * 2}; AMN=amnezia-awg2; AMN_STOPPED=""\n'
                'PREV_AWG_MODE=""; ACCESS=""; BROKEN=""; MOVE_FROM=""; INSTALL_AWG=""\n' + QUESTIONS)
        r, _ = self.run_sh(body, **env)
        return r.stdout

    def test_new_install_moves_by_default(self):
        out = self.q()
        self.assertIn("MODE=container MOVE=1", out)
        self.assertIn("Move its server into the panel's own container", out)

    def test_update_without_a_terminal_moves_nothing(self):
        self.assertIn("MODE=container MOVE=0 KEEP= ", self.q("container"))

    def test_update_told(self):
        self.assertIn("MOVE=1", self.q("container", AWGR_APP="move"))
        self.assertIn("MOVE=0 KEEP=keep", self.q("container", AWGR_APP="keep"))

    def test_keep_is_remembered(self):
        self.assertIn("MOVE=0 KEEP=keep", self.q("container", env_app="keep"))
        self.assertIn("""printf 'AWG_APP=%s\\n' "$AWG_APP" >>"$ENV_NEW\"""", SH)          # пишется в .env (test_v127_ya6b.EnvWriteTest)

    def test_own_container_not_offered(self):
        self.set_state({"amnezia-awg2": {"status": "running", "mounts": [self.srv]}})
        body = ('ENV_FILE=/nonexistent; RECONF=0; AWG_MODE=""; AMN=amnezia-awg2; AMN_STOPPED=""; PREV_AWG_MODE=""\n'
                'ACCESS=""; BROKEN=""; MOVE_FROM=""; INSTALL_AWG=""\n' + QUESTIONS)
        r, _ = self.run_sh(body)
        self.assertIn("MODE=container MOVE=0", r.stdout)
        self.assertNotIn("panel's own container", r.stdout)


class ToOwnTest(unittest.TestCase):
    def test_files(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        src, out = os.path.join(d, "src"), os.path.join(d, "out")
        os.makedirs(src)
        os.makedirs(out)
        files = {"wg0.conf": CONF.replace("Jc = 4\n", "Jc = 4\nPostUp = iptables -t nat -A POSTROUTING -j MASQUERADE\n"
                                                    "SaveConfig = true\n"),
                 "clientsTable": json.dumps([{"clientId": "A" * 43 + "=", "userData": {"clientName": "Phone"}}]),
                 "wireguard_psk.key": "psk\n", "wireguard_server_public_key.key": "pub\n",
                 "awgr-hold-awg0.nft": "table ip awgr {}\n", "start.sh": "#!/bin/sh\n"}
        for n, t in files.items():
            with open(os.path.join(src, n), "w") as f:
                f.write(t)
        self.assertEqual(movehost.to_own(src, out), "port=51820 clients=1")
        self.assertEqual(sorted(os.listdir(out)),
                         ["awg0.conf", "clientsTable", "wireguard_psk.key", "wireguard_server_public_key.key"])
        with open(os.path.join(out, "awg0.conf")) as f:
            sc = awgserver.parse(f.read())
        self.assertEqual(sc.get("PrivateKey"), KEY)
        self.assertEqual(sc.get("Jc"), "4")
        self.assertFalse([k for k, _ in sc.iface if k in ("PostUp", "SaveConfig")])
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(out, "awg0.conf")).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(out, "wireguard_psk.key")).st_mode), 0o600)
        with open(os.path.join(out, "clientsTable")) as f:
            self.assertIn("Phone", f.read())


class GuardDirectTest(unittest.TestCase):
    """Свой контейнер, куда перенесён сервер контейнера приложения, — в сети AmneziaDNS: DNS приложения его клиентам —
    прямо отсюда, со своей подменой адреса; вне этой сети — без исключения (как раньше)."""

    ADDRS = [{"ifname": "eth1", "ifindex": 7, "addr_info": [{"family": "inet", "local": tr.LAY["awg"], "prefixlen": 28}]},
             {"ifname": "eth2", "ifindex": 8, "addr_info": [{"family": "inet", "local": "172.29.172.5", "prefixlen": 24}]},
             {"ifname": "awg0", "ifindex": 9, "addr_info": [{"family": "inet", "local": "10.8.1.0", "prefixlen": 24}]}]

    def test_reachable(self):
        j = json.dumps(self.ADDRS)
        self.assertEqual(routernet.reachable(["172.29.172.254", "172.30.0.2"], j, skip=("awg0",)), ["172.29.172.254"])
        self.assertEqual(routernet.reachable(["10.8.1.7"], j, skip=("awg0",)), [])
        self.assertEqual(routernet.reachable(["172.29.172.254"], "garbage"), [])

    def test_ruleset(self):
        plain = routernet.guard_ruleset("awg0", tr.LAY, "10.8.1.0/24", None, ["172.29.172.254"])
        self.assertEqual(plain, routernet.guard_ruleset("awg0", tr.LAY, "10.8.1.0/24", None, ["172.29.172.254"],
                                                        nat_direct=False))
        self.assertNotIn("masquerade", plain)                              # контейнер приложения — его MASQUERADE
        nat = routernet.guard_ruleset("awg0", tr.LAY, "10.8.1.0/24", None, ["172.29.172.254"], nat_direct=True)
        self.assertIn('oifname != "@LINK@" ip saddr 10.8.1.0/24 ip daddr { 172.29.172.254 } meta l4proto { tcp, udp } '
                      'th dport 53 masquerade', nat)
        self.assertIn("direct=172.29.172.254", nat.splitlines()[0])
        # без DNS приложения текст прежний (ключ стража у людей не меняется)
        self.assertEqual(routernet.guard_ruleset("awg0", tr.LAY, "10.8.1.0/24"),
                         routernet.guard_ruleset("awg0", tr.LAY, "10.8.1.0/24", nat_direct=True))

    def run_guard(self, in_dns_net):
        os.makedirs(engine_common.RUN_DIR, exist_ok=True)
        test = self

        class Srv(tr.FakeSrv):
            def ns(self, cmd, **kw):
                if cmd[:3] == ["ip", "-j", "-4"]:
                    self.calls.append(list(cmd))
                    return tr.cp(json.dumps(test.ADDRS if in_dns_net else test.ADDRS[:1]))
                return super().ns(cmd, **kw)

        srv = Srv(own=True)
        srv.files["/opt/amnezia/start.sh"] = tr.read("awg-server", "start.sh")
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(system, "gate_open"):
            tr.eng()._sync_guard(tr.FakeRouter(srv), tr.st())
        f = srv.files.get("/opt/amnezia/awg/" + routernet.GUARD_NAME.format(iface="awg0")) or ""
        batch = [c for c in srv.calls if c[:3] == ["ip", "-force", "-batch"]]
        return f, (batch[0][-1] if batch else "")

    def test_own_container_in_the_dns_network(self):
        f, batch = self.run_guard(True)
        self.assertIn("masquerade", f)
        self.assertIn("th dport 53 accept", f)
        self.assertIn(f"pref {routernet.GUARD_RT - 1} to 172.29.172.254/32", batch)

    def test_own_container_elsewhere_as_before(self):
        f, batch = self.run_guard(False)
        self.assertTrue(f)
        self.assertNotIn("172.29.172.254", f)
        self.assertNotIn("172.29.172.254", batch)

    def test_start_sh_puts_the_rules(self):
        s = tr.ScriptsTest("test_router_without_rules_has_no_ready")
        s.setUp()
        self.addCleanup(s.doCleanups)
        a = os.path.join(s.d, "awg")
        os.makedirs(a)
        with open(os.path.join(a, "awg0.conf"), "w") as f:
            f.write(tr.CONF)
        with open(os.path.join(a, "awgr-guard-awg0.nft"), "w") as f:
            f.write(routernet.guard_ruleset("awg0", tr.LAY, "10.8.1.0/24", None, ["172.29.172.254"], nat_direct=True))
        log = s.run_sh("start.sh", AWGR_AWG_DIR=a,
                       FAKE_ADDRS="9: eth1    inet 10.255.255.243/28 brd 10.255.255.255 scope global eth1")
        self.assertIn(f"ip rule add pref {routernet.GUARD_RT - 1} to 172.29.172.254/32 iif awg0 lookup main", log)
        self.assertLess(log.index("to 172.29.172.254/32"), log.index("awg-quick up"))


# ============================================================ 4. Р24: вопрос и порты
class AskInstallTest(Shell):
    BODY = (sh_fn("ask") + sh_fn("choose") + sh_fn("port_busy") + sh_fn("awg_port_problem") + sh_fn("awg_random_problem")
            + sh_fn("random_port") + sh_fn("saved_port") + sh_fn("ask_port") + sh_fn("replaced_port") + sh_fn("conf_port")
            + 'AWG_AVOID=" 1194 "\n' + sh_fn("ask_install") + 'ask_install; echo "HOW=$INSTALL_AWG PORT=$AWG_PORT"\n')

    def test_question_and_no_port_question(self):
        r, _ = self.run_sh(self.BODY)
        self.assertIn("AmneziaWG was not found on this server. Where should the tunnels run?", r.stdout)
        self.assertIn("For AmneziaWG and WireGuard both.", r.stdout)
        self.assertIn("1) In Docker containers (recommended)", r.stdout)
        self.assertIn("2) Directly on the host — systemd services", r.stdout)
        self.assertNotIn("UDP port for AmneziaWG", r.stdout)
        m = re.search(r"HOW=container PORT=(\d+)", r.stdout)
        self.assertTrue(m and 1000 <= int(m.group(1)) <= 9999, r.stdout)

    def test_port_from_the_environment(self):
        r, _ = self.run_sh(self.BODY, AWGR_AWG_PORT="4321")
        self.assertIn("HOW=container PORT=4321", r.stdout)


class WgSummaryTest(Shell):
    BODY = UFW + sh_fn("wg_port") + sh_fn("wg_switched_off") + sh_fn("wg_runs") + sh_fn("wg_summary")

    def wg(self, port):
        os.makedirs(self.wgd, exist_ok=True)
        with open(os.path.join(self.wgd, "awgw0.conf"), "w") as f:
            f.write(f"[Interface]\nListenPort = {port}\n")

    def test_new_wireguard_with_its_port_and_firewall(self):
        self.wg(6184)
        self.set_state({"awg-router-wg": {"status": "running"}})
        r, ls = self.run_sh(self.BODY + 'WG_WHERE="its own container awg-router-wg"; INSTALL_AWG=container\nwg_summary 0\n',
                            UFW="active")
        self.assertIn("WireGuard (new): its own container awg-router-wg, UDP port 6184 — on", r.stdout)
        self.assertIn("ufw allow 6184/udp comment awg-router", ls)
        self.assertNotIn("Server →", r.stdout)                         # дороги по вкладкам в итоге нет

    def test_switched_off(self):
        with open(os.path.join(self.data, "state.json"), "w") as f:
            json.dump({"settings": {"wg": {"on": False}}}, f)
        r, _ = self.run_sh(self.BODY + 'WG_WHERE=x; INSTALL_AWG=""\nwg_summary 1\n')
        self.assertIn("WireGuard: switched off in the panel", r.stdout)



# ============================================================ 6. стенд части 5б (настоящий Docker) нашёл
class _DnsBase(Shell):
    """Свой контейнер с файлами сервера на диске — общее для тестов сети AmneziaDNS."""
    FUNCS = (BACK + DNS + WHY + sh_fn("run_server_container") + sh_fn("saved_port") + sh_fn("router_up") + 'link_input_ip() { echo 10.255.255.243; }\n')

    def setUp(self):
        super().setUp()
        os.makedirs(self.srv)
        with open(os.path.join(self.srv, "awg0.conf"), "w") as f:
            f.write(CONF)


class MovedKeepsAmneziaDnsTest(_DnsBase):
    """Стенд части 5б: свой контейнер, в который перенесён сервер контейнера приложения, — в сети его AmneziaDNS (её адрес —
    DNS в конфигах клиентов). Обновление пересоздавало его только со своими сетями (сети Docker хранит лишь при перезапуске)
    — у перенесённых клиентов переставали разбираться имена; повтор команды после переноса, оборванного после
    переименования, ставил свой из файлов переноса — тоже без неё."""
    def refresh(self, nets, extra=None):
        st = {"amnezia-awg2": {"status": "running", "policy": "always", "mounts": ["/lib/modules", self.srv],
                               "nets": nets, "image": "sha256:old", "ports": {"51820/udp": "51820"}},
              "amnezia-dns": {"status": "running", "nets": ["amnezia-dns-net"]},
              "neighbour": {"status": "running", "nets": ["zz-awgr-out-1", "my-net"]}}
        st.update(extra or {})
        self.set_state(st)
        r, ls = self.run_sh(self.FUNCS + sh_fn("refresh_own_server")
                            + 'AWG_MODE=container; INSTALL_AWG=""; AMN=amnezia-awg2; KEEP_SRV_IMAGE=0\nrefresh_own_server\n')
        new = self.get_state()["amnezia-awg2"]
        self.assertEqual(new["image"], "sha256:new", r.stdout + r.stderr)        # пересоздан на новом образе
        return new, ls

    def test_update_keeps_the_amnezia_dns_network(self):
        new, ls = self.refresh(["bridge", "awgr-link", "amnezia-dns-net", "zz-awgr-out-1"])
        self.assertIn("amnezia-dns-net", new["nets"], ls)
        self.assertNotIn("zz-awgr-out-1", new["nets"])          # сети исходящих адресов подключает панель, как раньше
        i = lambda p: at(ls, p)  # noqa: E731
        self.assertLess(i(lambda x: x == "docker network connect amnezia-dns-net amnezia-awg2"),
                        i(lambda x: x == "docker start amnezia-awg2"))     # до запуска: клиенты сразу со своим DNS

    def test_update_heals_from_the_app_container_left(self):
        """Перенос оборвали между созданием своего и его подключением к сети AmneziaDNS (панель потом запустила его сама):
        следующее обновление берёт сеть и у оставленного контейнера приложения."""
        new, ls = self.refresh(["bridge", "awgr-link"], {"amnezia-awg2-app-20261209-023746": {
            "status": "exited", "policy": "no", "nets": ["bridge", "amnezia-dns-net"]}})
        self.assertIn("amnezia-dns-net", new["nets"], ls)

    def test_other_networks_as_before(self):
        new, _ = self.refresh(["bridge", "awgr-link", "my-net"])
        self.assertEqual(sorted(new["nets"]), ["awgr-link", "bridge"])

    def test_cut_move_again_joins_the_app_containers_dns_network(self):
        """Перенос оборвали после переименования контейнера приложения: свой ставится из файлов переноса (тот же сервер,
        те же клиенты) — и в сеть AmneziaDNS, в которой был контейнер приложения."""
        self.set_state({"amnezia-awg2-app-20261209-023746": {"status": "exited", "policy": "no",
                                                             "nets": ["bridge", "amnezia-dns-net"]},
                        "amnezia-dns": {"status": "running", "nets": ["amnezia-dns-net"]}})
        body = (self.FUNCS + 'INSTALL_AWG=container; IMAGE=awg-router:latest; AWG_PORT=51820\n'
                + block('if [ "$INSTALL_AWG" = container ]; then') + 'echo "made"\n')
        r, ls = self.run_sh(body)
        self.assertIn("made", r.stdout, r.stdout + r.stderr)
        self.assertIn("amnezia-dns-net", self.get_state()["amnezia-awg2"]["nets"], ls)

    def test_new_server_without_an_app_container_as_before(self):
        self.set_state({"amnezia-dns": {"status": "running", "nets": ["amnezia-dns-net"]}})
        body = (self.FUNCS + 'INSTALL_AWG=container; IMAGE=awg-router:latest; AWG_PORT=51820\n'
                + block('if [ "$INSTALL_AWG" = container ]; then'))
        r, _ = self.run_sh(body)
        self.assertNotIn("amnezia-dns-net", self.get_state()["amnezia-awg2"]["nets"], r.stdout + r.stderr)


class HealDnsNetsTest(_DnsBase):
    """Стенд части 5б: перенос оборвали между созданием своего контейнера и его подключением к сети AmneziaDNS (после
    перезагрузки панель запускает созданный сама) — любой следующий запуск установщика подключает его, без перезапуска."""

    def heal(self, nets):
        self.set_state({"amnezia-awg2": {"status": "running", "policy": "always", "mounts": ["/lib/modules", self.srv],
                                         "nets": nets},
                        "amnezia-awg2-app-20261209-023746": {"status": "exited", "policy": "no",
                                                             "nets": ["bridge", "amnezia-dns-net"]},
                        "amnezia-dns": {"status": "running", "nets": ["amnezia-dns-net"]}})
        return self.run_sh(self.FUNCS + sh_fn("heal_dns_nets") + 'AWG_MODE=container; AMN=amnezia-awg2\nheal_dns_nets\n')

    def test_joined_without_a_restart(self):
        r, ls = self.heal(["bridge", "awgr-link"])
        c = self.get_state()["amnezia-awg2"]
        self.assertIn("amnezia-dns-net", c["nets"], ls)
        self.assertEqual(c["status"], "running")
        self.assertFalse([x for x in ls if x.startswith(("docker stop", "docker restart", "docker rm"))], ls)

    def test_already_there_nothing(self):
        r, ls = self.heal(["bridge", "awgr-link", "amnezia-dns-net"])
        self.assertFalse([x for x in ls if "network connect" in x], ls)


class MovePanelPolicyTest(_MoveBase):
    """Стенд части 5б: перенос останавливает панель (она ведёт контейнер). Обрыв между остановкой контейнера приложения и
    запуском своего (пропало питание) оставлял панель остановленной и после перезагрузки («unless-stopped»): ни VPN, ни
    панели, пока человек не запустит команду снова. Как при откате (Ф2-03): на время переноса — «always». Своя политика — с
    запуском новой панели (`compose up --force-recreate`), а не сразу после переноса (Ч4б.02): впереди маршрутизатор, домен и
    порт 80, и отключение там оставляло сервер без панели."""

    def test_always_for_the_move_until_the_panel_starts(self):
        r, ls = self.run_sh(self.BODY + 'APP_MOVE=1; AWG_MODE=container; INSTALL_AWG=""; AMN=amnezia-awg2\n'
                            + block('if [ "${APP_MOVE:-0}" = 1 ] && [ "$AWG_MODE" = container ]'))
        i = lambda p: at(ls, p)  # noqa: E731
        order = [i(lambda x: x == "docker update --restart always awg-router"),
                 i(lambda x: "compose stop awg-router" in x),
                 i(lambda x: x == "docker start amnezia-awg2")]
        self.assertEqual(order, sorted(order), ls)
        for up in ("1", "0"):                   # и после неудачного переноса
            r, ls = self.run_sh(self.BODY + 'APP_MOVE=1; AWG_MODE=container; INSTALL_AWG=""; AMN=amnezia-awg2\n'
                                + block('if [ "${APP_MOVE:-0}" = 1 ] && [ "$AWG_MODE" = container ]'), AWG_UP=up)
            self.assertFalse([x for x in ls if "unless-stopped" in x], ls)


class RollbackMovedDnsLineTest(Shell):
    """Стенд части 5б: откат ниже 1.27.0 после переноса — прежний установщик пересоздаёт свой контейнер на своём образе без
    сети AmneziaDNS (его код не поправить). Человеку — строка, как вернуть сеть, когда откат закончится."""
    SNIP = ("t() {\n" + between('  local srv="${SRV_NAME:-amnezia-awg2}" n\n', "  return 0\n}\n") + "}\n")

    def test_line_for_a_moved_server(self):
        self.set_state({"amnezia-awg2": {"status": "running", "mounts": ["/lib/modules", self.srv],
                                         "nets": ["bridge", "awgr-link", "amnezia-dns-net"]},
                        "amnezia-dns": {"status": "running", "nets": ["amnezia-dns-net"]}})
        r, _ = self.run_sh(self.SNIP + f't "{self.tmp}" 1.26.0\n')
        self.assertIn("docker network connect amnezia-dns-net amnezia-awg2", r.stdout, r.stderr)
        self.assertIn("1.26.0", r.stdout)

    def test_no_line_for_an_app_container(self):
        """Контейнер приложения (не свой) прежняя версия не пересоздаёт: его сеть остаётся — строки нет."""
        self.set_state({"amnezia-awg2": {"status": "running", "mounts": ["/lib/modules"],
                                         "nets": ["bridge", "amnezia-dns-net"]},
                        "amnezia-dns": {"status": "running", "nets": ["amnezia-dns-net"]}})
        r, _ = self.run_sh(self.SNIP + f't "{self.tmp}" 1.26.0\n')
        self.assertNotIn("network connect", r.stdout)


class RecoverCutMoveTest(unittest.TestCase):
    """Стенд части 5б: перенос оборвался между переименованием контейнера приложения (`<имя>-app-<время>`) и созданием
    своего — после перезагрузки панель (на время переноса «always») возвращает ему имя и запускает за воротами, как
    прерванную замену (`-prev-`). Удавшийся перенос тоже оставляет «-app-» — его не трогать; какой оборван, говорит отметка
    установщика (исправления Я, чат 6г, Я13а.14; остальное — test_v127_ya6d.RecoverTest)."""

    def run_recover(self, names, mark=None):
        from app import selfupdate
        calls = []
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S.123456789Z", time.gmtime(time.time() - 300))

        def get(path):
            if path.startswith("/containers/json"):
                return [{"Names": ["/" + n]} for n in names]
            return {"State": {"Running": False, "FinishedAt": stamp, "Status": "running"},
                    "HostConfig": {"RestartPolicy": {"Name": "no"}}, "Created": stamp}

        def api(method, path, timeout=10, body=None):
            calls.append((method, path.split("?")[0], path, body))
            return {}
        system._port_mark({"old": mark} if mark else None)
        self.addCleanup(system._port_mark, None)
        system.recovered.clear()
        with mock.patch.object(system, "docker_get", get), mock.patch.object(system, "docker_api", api), \
                mock.patch.object(config, "AWG_MODE", "container"), mock.patch.object(config, "AWG_CONTAINER", ""), \
                mock.patch.object(selfupdate, "installer_running", lambda: False), \
                mock.patch.object(system, "_gate_app", lambda name, info, app=False: calls.append(("GATE", name, "", None))):
            got = system.recover_renamed()
        system.recovered.clear()
        return got, calls

    def test_cut_after_the_rename_brought_back(self):
        got, calls = self.run_recover(["awg-router", "amnezia-dns", "amnezia-awg2-app-20261209-023746"], "amnezia-awg2-app-20261209-023746")
        self.assertEqual(got, "amnezia-awg2")
        self.assertEqual([c[:2] for c in calls],
                         [("GATE", "amnezia-awg2"),                       # порт не закрылся — имя и автозапуск не тронуты (Я1б.12)
                          ("POST", "/containers/amnezia-awg2-app-20261209-023746/rename"),
                          ("POST", "/containers/amnezia-awg2/start"), ("POST", "/containers/amnezia-awg2/update")])
        self.assertIn("name=amnezia-awg2", calls[1][2])

    def test_moved_one_left_alone(self):
        got, calls = self.run_recover(["awg-router", "amnezia-awg2", "amnezia-awg2-app-20261209-023746"])
        self.assertIsNone(got)
        self.assertEqual([c for c in calls if c[0] == "POST" and "rename" in c[1]], [])


if __name__ == "__main__":
    unittest.main()

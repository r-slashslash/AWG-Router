"""1.27.0, исправления по проверке Х (узкая проверка исправлений Ф): ворота отката без срока и снятие оставленных
ворот панелью (Х1-07), событие о закрытом страже (Х1-06), «подсеть не прочиталась — ничего не убирать» у маршрутизатора
(Х1-01), понятная причина в выводе отката и удаления (Х1-05), защита хоста для новой сети исходящего адреса (Х1-02).
Каждое — тестом, который краснеет на прежнем коде (проверено ломкой: скрипт поломок вне репозитория)."""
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
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import config, routernet, system  # noqa: E402
from app.engine import common as engine_common  # noqa: E402
from app.i18n import Msg  # noqa: E402
from test_v127_f2 import SH, FakeDocker, keep_hup, sh_fn  # noqa: E402
from test_v127_router import CONF, LAY, FakeRouter, FakeSrv, cp, eng, st  # noqa: E402


# ------------------------------------------------------------------------------- Х1-07, Ч2а3.03: ворота без срока
class GateForeverTest(unittest.TestCase):
    """Умри откат (или упади панель) между запуском входа и правилами — через 30 с срока ворот клиенты контейнера не панелью
    шли бы своим NAT мимо выходов (стенд Х: 75 и 474 пакета к сайту за «Блокировать»; проверка Ч: 4351)."""

    def close(self, want, kernel="", **gate):
        runs = []

        def run(cmd, **k):
            runs.append(k.get("input"))
            return subprocess.CompletedProcess(cmd, 0, kernel if "list" in cmd else "", "")
        with mock.patch.object(system, "run", run), mock.patch.dict(system._gate, {"on": False, "ports": set(), **gate}):
            system.gate_close(want)
            self.mine = set(system._gate["ports"])
        return next(x for x in runs if x)

    def test_gate_has_no_deadline(self):
        text = self.close([51820])
        self.assertNotIn("timeout 30s", text)
        self.assertIn("add element inet awgr_gate ports { 51820 }", text)
        # прежняя отметка с тем же портом и сроком: повторное добавление срок не снимает — таблица заново, одной транзакцией
        self.assertLess(text.index(f"delete table inet {system.GATE_TABLE}"), text.index("set ports"))

    def test_ports_closed_already_stay_closed(self):
        """Таблица — заново: порт другого входа, чей страж ещё не встал, — закрыт и после неё; и закрытый прежней панелью."""
        self.assertIn("ports { 5143, 51820 }", self.close([51820], on=True, ports={5143}))
        text = self.close([51820], kernel="set ports { type inet_service\n elements = { 5143 timeout 30s expires 9s } }")
        self.assertIn("ports { 5143, 51820 }", text)
        self.assertEqual(self.mine, {51820})                # чужой — не «свой»: откроет его страж того входа


class GuardFixture(unittest.TestCase):
    def setUp(self):
        os.makedirs(engine_common.RUN_DIR, exist_ok=True)
        p = mock.patch.object(config, "DRY_RUN", False)
        p.start()
        self.addCleanup(p.stop)
        self.srv = FakeSrv()
        self.t = FakeRouter(self.srv)
        self.e = eng()
        g = mock.patch.object(system, "gate_open")
        self.gate = g.start()
        self.addCleanup(g.stop)


class GuardOpensLeftoverGateTest(GuardFixture):
    """Перенос отката умер, установщик запустил панель 1.27.0 снова: вход уже работает (его запустил откат), панель его
    не запускает и своих ворот не закрывала — ворота без срока остались бы навсегда, VPN закрыт при работающей панели.
    Первый страж входа у этой панели снимает и их."""

    def test_first_guard_opens_any_gate(self):
        # и только порт этого входа (этап 2.2): ворота другого входа держат его клиентов до его стража
        self.e._sync_guard(self.t, st())
        self.gate.assert_called_once_with(always=True, ports=[51820])

    def test_same_input_new_guard_only_its_own(self):
        self.e._sync_guard(self.t, st())
        self.e._sync_guard(self.t, st(panel_dns=True))          # тот же вход, другой текст стража
        self.assertEqual(self.gate.call_args_list[-1], mock.call(always=False, ports=[51820]))

    def test_failed_guard_opens_nothing(self):
        self.srv.fail_nft = True
        self.e._sync_guard(self.t, st())
        self.gate.assert_not_called()


# ------------------------------------------------------------------------------- Х1-06: закрытый страж виден
class GuardClosedEventTest(GuardFixture):
    """Страж не встал — вход закрыт, VPN нет ни у кого: панель говорит об этом событием (и в Telegram), один раз, пока
    поломка держится. Раньше — только строка в журнале, страница «зелёная»."""

    def said(self):
        return [c.args[1] for c in self.e.event.call_args_list if getattr(c.args[1], "key", "") == "ev.guard_closed"]

    def test_failure_is_said_once(self):
        self.srv.fail_nft = True
        self.e._sync_guard(self.t, st())
        self.e._sync_guard(self.t, st())
        said = self.said()
        self.assertEqual(len(said), 1)
        self.assertEqual(said[0].p["name"], "amnezia-awg2")
        self.assertIn("refused", str(said[0].p["error"]))
        self.assertEqual(self.e.event.call_args_list[0].args[0], "error")

    def test_said_again_after_it_worked(self):
        self.srv.fail_nft = True
        self.e._sync_guard(self.t, st())
        self.srv.fail_nft = False
        self.e._sync_guard(self.t, st())
        self.srv.fail_nft = True
        self.e._sync_guard(self.t, st(panel_dns=True))
        self.assertEqual(len(self.said()), 2)

    def test_no_subnet_is_said(self):
        self.srv.files[self.srv.conf_path] = "[Interface]\nPrivateKey = x\nListenPort = 4711\n"
        self.e._sync_guard(self.t, st())
        said = self.said()
        self.assertEqual(len(said), 1)
        self.assertEqual(said[0].p["error"].key, "srv.no_address")
        self.assertTrue([c for c in self.srv.calls if c[:3] == ["nft", "-f", "-"]])     # и вход закрыт

    def test_texts_and_telegram(self):
        from app import notify, uitext
        for lang in ("ru", "en", "zh", "fa"):
            s = uitext.dicts()[lang]["ev.guard_closed"]
            self.assertIn("{name}", s)
            self.assertIn("{error}", s)
            self.assertIn("{name}", notify.TEXTS[lang]["guard_closed"])
        self.assertEqual(notify.ENGINE_EVENTS["ev.guard_closed"], ("server", "guard_closed"))


# ------------------------------------------------------------------------------- Х1-01: не прочиталось — не «нет»
CONF_NO_ADDR = "[Interface]\nPrivateKey = x\nListenPort = 4711\n"


class UnreadSubnetTest(unittest.TestCase):
    """Вход перезапускается посреди прохода, его конфиг не прочитался: маршрутизатор не теряет маршрут к нынешним
    клиентам (ответы им шли бы его маршрутом по умолчанию до следующего прохода), а новый маршрутизатор не отмечается
    «виденным» без сброса записей без подмены."""

    def setUp(self):
        os.makedirs(engine_common.RUN_DIR, exist_ok=True)
        p = mock.patch.object(config, "DRY_RUN", False)
        p.start()
        self.addCleanup(p.stop)
        self.t = FakeRouter(FakeSrv())
        routes = json.dumps([{"dst": "10.8.1.0/24", "gateway": LAY["awg"]}])
        plain = self.t.ns

        def ns(cmd, **kw):
            if cmd[:6] == ["ip", "-j", "-4", "route", "show", "via"]:
                self.t.calls.append(list(cmd))
                return cp(routes)
            return plain(cmd, **kw)
        self.t.ns = ns

    def batch(self):
        return [c for c in self.t.calls if c[:3] == ["ip", "-force", "-batch"]][0][-1]

    def test_route_kept_when_the_config_is_not_read(self):
        self.t.server.files[self.t.server.conf_path] = CONF_NO_ADDR
        eng()._router_ready(self.t)
        self.assertNotIn("route del", self.batch())

    def test_route_still_kept_when_read(self):
        eng()._router_ready(self.t)
        self.assertNotIn("route del 10.8.1.0/24", self.batch())
        self.assertIn(f"route replace 10.8.1.0/24 via {LAY['awg']}", self.batch())

    def test_new_router_not_marked_seen_without_a_subnet(self):
        data = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, data)
        self.t.server.files[self.t.server.conf_path] = CONF_NO_ADDR
        with mock.patch.object(config, "DATA_DIR", data), mock.patch.object(routernet, "flush_unnatted") as fl:
            eng()._router_new(self.t)
            fl.assert_not_called()
            self.assertFalse(os.path.exists(os.path.join(data, "router-seen")))
            self.t.server.files[self.t.server.conf_path] = CONF
            eng()._router_new(self.t)                      # следующий проход прочитал — сброс и отметка
            fl.assert_called_once_with(self.t, "10.8.1.0/24")
            self.assertTrue(os.path.exists(os.path.join(data, "router-seen")))


# ------------------------------------------------------------------------------- Х1-05: причина, а не ключ
def stopped(name):
    raise system.SysError(Msg("sys.container_stopped", name=name))


class ReadableReasonTest(unittest.TestCase):
    """Откат (и удаление) при остановленном входе печатали служебный ключ «sys.container_stopped name=…» — первое, что
    человек видит в самой неприятной ветке отката."""

    def setUp(self):
        keep_hup(self)

    def test_rollback_says_it_in_words(self):
        from app import leave
        d = FakeDocker()
        d.add("amnezia-awg2", running=False, starts=False)
        d.target = stopped
        out = io.StringIO()
        with contextlib.ExitStack() as es:
            for p in d.patches():
                es.enter_context(p)
            es.enter_context(mock.patch.object(routernet, "present", return_value=True))
            es.enter_context(mock.patch.object(routernet, "dismantle", return_value=[]))
            es.enter_context(mock.patch.object(leave, "START_SECS", 0.2))
            es.enter_context(mock.patch.object(leave.time, "sleep"))
            es.enter_context(contextlib.redirect_stdout(out))
            self.assertEqual(leave.main([]), 1)
        text = out.getvalue()
        self.assertNotIn("sys.", text)
        self.assertIn("Container amnezia-awg2 is not running", text)

    def test_uninstall_says_it_in_words(self):
        from app import uninstall
        out = io.StringIO()
        with mock.patch.object(uninstall.webfront, "remove"), \
                mock.patch.object(uninstall, "Engine", return_value=mock.Mock(**{"remove_own_addrs.return_value": []})), \
                mock.patch.object(uninstall, "Store"), \
                mock.patch.object(uninstall.config, "AWG_MODE", "container"), \
                mock.patch.object(routernet, "present", return_value=True), \
                mock.patch.object(system, "find_amnezia_any", return_value="amnezia-awg2"), \
                mock.patch.object(system, "_container_target", side_effect=stopped), \
                mock.patch.object(routernet, "dismantle", return_value=[]), \
                contextlib.redirect_stdout(out):
            uninstall.main()
        self.assertNotIn("sys.", out.getvalue())
        self.assertIn("Container amnezia-awg2 is not running", out.getvalue())


# ------------------------------------------------------------------------------- Х1-03: обрыв SSH — не на полпути
# docker, как настоящий в этих путях; «docker compose run … python3 -m app.X» — модуль, который, как настоящий Compose,
# снимает «пропускать» с сигнала обрыва (Go ставит свой обработчик и пересылает сигнал в контейнер)
FAKE = r"""#!/usr/bin/env bash
echo "docker $*" >> "$DOCKER_LOG"
case "$1" in
  compose) case "$*" in
             *"python3 -m app."*) m="$*"; m="${m##*python3 -m }"; m="${m%% *}"
                                  [ -n "${MOD_SLOW:-}" ] && exec python3 "$MOD_SLOW" "$m"
                                  echo "done $m"; exit 0 ;;
           esac; exit 0 ;;
  ps) exit 0 ;;
  image) [ "$2" = inspect ] && { echo "sha256:panel"; exit 0; }; exit 0 ;;
esac
exit 0
"""

SLOW = r"""import os, signal, sys, time
signal.signal(signal.SIGHUP, signal.SIG_DFL)
open(os.environ["MOD_STARTED"], "w").close()
time.sleep(1.5)
print("done " + sys.argv[1])
"""

STUBS = r"""
ask() { REPLY=yes; }
choose() { CHOICE=1; }
ok() { echo "ok: $*"; }
warn() { echo "warn: $*"; }
die() { echo "die: $*"; exit 1; }
step() { echo "step: $*"; }
envget() { :; }
our_container() { return 1; }
app_autostart_back() { echo "app_autostart_back"; }
router_down() { echo "router_down"; }
guard_down() { echo "guard_down"; return 1; }
leftovers() { :; }
last_line() { tail -n 1 "$1" 2>/dev/null; }
rm() { case "$*" in */usr/local/bin/*) echo "rm $*" ;; *) command rm "$@" ;; esac; }
"""


def own_session():
    return sh_fn("own_session")


@unittest.skipUnless(shutil.which("bash") and shutil.which("flock") and shutil.which("setsid"), "needs bash, flock, setsid")
class HangupTest(unittest.TestCase):
    """Настоящий SIGHUP всей группе процессов установщика (как при закрытии терминала SSH), пока работает модуль панели:
    шаг доходит до конца. Удаление обрывалось сразу после остановки панели — у контейнера не панелью оставался выключенный
    автозапуск, и после перезагрузки VPN не поднимался вовсе (стенд Х: hupun, hupbad)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        bindir = os.path.join(self.tmp, "bin")
        os.makedirs(bindir)
        with open(os.path.join(bindir, "docker"), "w") as f:
            f.write(FAKE)
        os.chmod(os.path.join(bindir, "docker"), 0o755)
        self.slow = os.path.join(self.tmp, "slow.py")
        with open(self.slow, "w") as f:
            f.write(SLOW)
        os.makedirs(os.path.join(self.tmp, "data"))
        self.started = os.path.join(self.tmp, "started")
        self.env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "DOCKER_LOG": os.path.join(self.tmp, "log"),
                    "MOD_SLOW": self.slow, "MOD_STARTED": self.started}
        self.head = (f'DIR="{self.tmp}"\nIMAGE=awg-router\nSRV_DATA="{self.tmp}/srv"\nHOSTCONF="{self.tmp}/awg0.conf"\n'
                     f'ROUTER=awg-router-net\nLINK_NET=awgr-link\nAWG_MODE=host\nOLD_IMAGE_ID=old\n' + STUBS + own_session()
                     + sh_fn("link_mine") + sh_fn("has_1270"))

    def hang_up(self, body):
        """Тело — в своей группе процессов; когда модуль запущен — SIGHUP всей группе. → вывод и router.log."""
        p = subprocess.Popen(["bash", "-uo", "pipefail", "-c", self.head + body], env=self.env, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, start_new_session=True, cwd=self.tmp)
        for _ in range(200):
            if os.path.exists(self.started):
                break
            time.sleep(0.05)
        self.assertTrue(os.path.exists(self.started))
        os.killpg(p.pid, signal.SIGHUP)
        out, err = p.communicate(timeout=30)
        try:
            with open(os.path.join(self.tmp, "data", "router.log")) as f:
                log = f.read()
        except FileNotFoundError:
            log = ""
        return out, log

    def test_uninstall(self):
        out, _ = self.hang_up(sh_fn("uninstall") + "uninstall\necho rc=$?\n")
        self.assertIn("done app.uninstall", out)               # модуль дошёл до конца
        self.assertIn("router_down", out)                      # и оболочка удаления — тоже
        self.assertIn("Done.", out)
        self.assertIn("rc=0", out)

    def host_block(self):
        a = SH.index('if [ "$AWG_MODE" = host ] && has_1270 "$DIR" container; then')
        return SH[a:SH.index("\nfi\n", a) + 4]

    def panel_back_block(self):
        a = SH.index("      left=0\n      for _ in 1 2; do")
        return SH[a:SH.index("\n      fi\n", a) + 10]

    def test_host_mode(self):
        out, log = self.hang_up("trap '' HUP\n" + self.host_block() + "echo rc=$?\n")
        self.assertIn("done app.leave", log)
        self.assertNotIn("warn:", out)
        self.assertIn("router_down", out)

    def test_previous_panel_back(self):
        out, log = self.hang_up("trap '' HUP\n" + self.panel_back_block() + "echo rc=$?\n")
        self.assertIn("done app.leave", log)
        self.assertNotIn("warn:", out)                          # «run the update again» — перенос не умер
        self.assertNotIn("guard_down", out)
        self.assertIn("router_down", out)
        self.assertEqual(log.count("done app.leave"), 1)        # с первого раза: второй — только после отказа

    def test_the_two_blocks_run_after_the_installers_trap(self):
        """Тесты выше ставят `trap '' HUP` сами — в установщике он стоит раньше этих мест (после последнего вопроса)."""
        trap = SH.index("\ntrap '' HUP\n")
        self.assertLess(trap, SH.index(self.host_block()))
        self.assertLess(trap, SH.index(self.panel_back_block()))

    def test_uninstall_ignores_it_after_the_questions(self):
        fn = sh_fn("uninstall")
        trap = fn.index("trap '' HUP")
        self.assertGreater(trap, fn.rindex("choose "))        # вопросы ещё можно прервать
        self.assertLess(trap, fn.index("docker compose down"))

    def test_every_module_in_its_own_session(self):
        """Каждый модуль панели, который запускает установщик, — в своей сессии (отката — sid= в leave_router)."""
        for ln in SH.splitlines():
            if "docker compose run" in ln and "python3 -m app." in ln and not ln.lstrip().startswith("#"):
                self.assertTrue("own_session docker compose run" in ln or '${sid[@]+"${sid[@]}"} docker compose run' in ln,
                                ln)


# ------------------------------------------------------------------------------- Х1-04: «Напрямую» без подмены адреса
import test_v127_installer as ti  # noqa: E402
import test_v127_router as tr  # noqa: E402


class TakeDownOrderTest(unittest.TestCase):
    """Снятие устройства: записи соединений, начатых под стражем, держат его «нулевую» подмену адреса — их сброс раньше,
    чем снята таблица стража (а маршруты стража — раньше сброса); защита хоста — после перезапуска своего входа (до него он
    своего NAT не делает, а мост у него с маршрутизатором общий). Стенд Х: 6–7 пакетов UDP с адресом клиента при удалении
    и режиме хоста, SYN нового соединения в конце отката своего входа."""

    def setUp(self):
        self.d = ti.DismantleTest("test_the_rules_go_in_live")
        self.d.setUp()
        self.addCleanup(self.d.doCleanups)

    def run_it(self, own, hold):
        j = ti.Journal()
        s = ti.Srv(j, own=own)
        with contextlib.ExitStack() as es:
            for p in j.patches():
                es.enter_context(p)
            es.enter_context(mock.patch.object(routernet, "input_dir", return_value=self.d.dir if own else None))
            es.enter_context(mock.patch.object(routernet, "LINK_MARK", self.d.mark))
            es.enter_context(mock.patch.object(routernet, "outguard_drop", side_effect=lambda: j.log.append(("outguard",))))
            routernet.dismantle("amnezia-awg2", s, hold)
        return j.log

    def test_records_go_while_the_guard_table_stands(self):
        for own, hold in ((False, None), (True, None), (True, ("table ip awgr {}\n", "table ip6 awgr6 {}\n"))):
            log = self.run_it(own, hold)
            idx = ti.DismantleTest.idx
            rule = idx(log, lambda x: x[0] == "ns" and x[1].startswith(f"ip rule del pref {routernet.GUARD_RT}"))
            flush = idx(log, lambda x: x[0] == "ns" and x[1].startswith(sys.executable) and "ctflush" in x[1])
            table = idx(log, lambda x: x == ("ns", f"nft delete table ip {routernet.GUARD_TABLE}"))
            self.assertLess(rule, flush)
            self.assertLess(flush, table)

    def test_host_table_after_the_own_input_restarts(self):
        log = self.run_it(True, ("table ip awgr {}\n", "table ip6 awgr6 {}\n"))
        restart = ti.DismantleTest.idx(log, lambda x: x[:3] == ("docker", "POST", "/containers/amnezia-awg2/restart"))
        self.assertLess(restart, log.index(("outguard",)))

    def test_host_table_goes_without_a_restart_too(self):
        self.assertIn(("outguard",), self.run_it(False, None))


class StartInvalidDropTest(unittest.TestCase):
    """Свой вход без файла стража (обновление с 1.26.0 до первого прохода новой панели — файл «до панели» прежней версии;
    панель удалена): пакеты клиентов, которые conntrack считает неверными, — прочь, до сервера. NAT их не подменяет — они
    уходили с адресом клиента (стенд Х: badpanel-own, 6 пакетов ACK FIN за минуту)."""

    def setUp(self):
        self.s = tr.ScriptsTest("test_input_without_guard_file_as_before")
        self.s.setUp()
        self.addCleanup(self.s.doCleanups)

    def test_without_the_guard(self):
        for hold in (True, False):
            a = self.s.input_dir(guard=False, hold=hold)
            if not hold:
                os.unlink(os.path.join(a, "awgr-hold-awg0.nft"))       # панель удалена: файла «до панели» нет
            if os.path.exists(self.s.log):
                os.unlink(self.s.log)
            log = self.s.run_sh("start.sh", AWGR_AWG_DIR=a,
                                FAKE_ADDRS="9: eth0    inet 172.18.0.2/16 scope global eth0")
            self.assertEqual("awgr-hold-awg0.nft" in log, hold)
            drop = log.index("iptables -A FORWARD -i awg0 -m state --state INVALID -j DROP")
            self.assertLess(drop, log.index("awg-quick up"))
            self.assertLess(drop, log.index("iptables -A FORWARD -i awg0 -j ACCEPT"))

    def test_guarded_input_has_no_iptables(self):
        log = self.s.run_sh("start.sh", AWGR_AWG_DIR=self.s.input_dir(),
                            FAKE_ADDRS="9: eth1    inet 10.255.255.243/28 brd 10.255.255.255 scope global eth1")
        self.assertNotIn("iptables", log)


# ------------------------------------------------------------------------------- Х1-02: защита хоста — новая сеть
import test_v127_f as tf  # noqa: E402


class OutGuardNewBridgeTest(unittest.TestCase):
    """Добавили исходящий адрес («Сервер» → «Адреса сервера»): у маршрутизатора новая сеть `zz-awgr-out-K` — защита хоста
    ставится заново и с ней, а не ждёт перезапуска панели (поломка KH-out-key проверки Х: ключ без мостов — тесты
    зелёные)."""

    def test_new_router_network_applies_again(self):
        os.makedirs(engine_common.RUN_DIR, exist_ok=True)
        e, t = eng(), FakeRouter(FakeSrv())
        info = json.loads(json.dumps(tf.ROUTER_INFO))
        nets = dict(tf.NETS)
        applied = []

        def get(path):
            if path.startswith("/networks/"):
                return nets.get(path.split("/")[2])
            return info if path == f"/containers/{config.ROUTER_NAME}/json" else None

        def host(args, text=None, check=False):
            if args[0] == "-f":
                applied.append(text)
            return cp()
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(system, "docker_get", side_effect=get), \
                mock.patch.object(routernet, "_host_nft", side_effect=host):
            e._sync_outguard(t)
            info["NetworkSettings"]["Networks"]["zz-awgr-out-2"] = {"NetworkID": "n-out2"}
            nets["n-out2"] = {"Id": "fedcba9876543210" * 4, "Driver": "bridge", "Options": {}}
            e._sync_outguard(t)
        self.assertEqual(len(applied), 2)
        self.assertNotIn("br-fedcba987654", applied[0])
        self.assertIn("br-fedcba987654", applied[1])


if __name__ == "__main__":
    unittest.main()

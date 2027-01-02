"""1.27.0, этап 3.2, часть 7: без панели запросов DNS клиентов нет (владелец 2026-12-23 12:13: «ничего мимо правил никогда не
уходит»; защита «В» 2026-12-10 — ядро отдавало их первому серверу DNS без шифрования — отменена).

С «DNS на сервере» в конфиге клиента — только адрес сервера в VPN, отвечает программа панели. Панель остановлена с «Вернуть всё
напрямую», обновляется, сервер или маршрутизатор запущен без неё, сервер оставлен удалением — на этом адресе не отвечает никто,
и никакая строка правил, служба, скрипт или файл не отдаёт запрос дальше. Трафик с «Вернуть всё напрямую» идёт напрямую, как шёл:
файл «до панели» маршрутизатора остаётся (без него после перезапуска клиенты ждали бы панель). Что имена не находятся — удаление
говорит словами. Пакетами — test_v127_ch2.KernelPathTest, host_e2e.py, container_e2e.py."""
import contextlib
import io
import json
import os
import re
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

from app import config, leave, routernet, system, uninstall, wginput  # noqa: E402
from app.engine import common as engine_common  # noqa: E402

import test_v127_p62 as p62  # noqa: E402
import test_v127_router as tr  # noqa: E402

S = "9.9.9.9"
AWG_CONF = "[Interface]\nPrivateKey = x\nAddress = 10.8.1.1/24\nListenPort = 51820\n"
# перенаправление куда угодно: в тексте правил без панели его не бывает
SENT_ON = re.compile(r"\b(?:dnat|redirect|tproxy)\b|" + re.escape(S))


def st(restore=True, dns=True, servers=(S, "1.1.1.1")):
    s = {"panel_dns": dns, "client_dns": list(servers)}
    if restore:
        s["on_stop"] = "restore"
    return {"settings": s, "routing": {}, "upstreams": []}


def cp(out="", rc=0):
    return subprocess.CompletedProcess([], rc, out, "")


def read(path):
    with open(path) as f:
        return f.read()


class NothingSentOn(unittest.TestCase):
    def silent(self, text, where=""):
        self.assertIsNone(SENT_ON.search(text or ""), (where, text))


# ------------------------------------------------------------------------- маршрутизатор
class RouterTextTest(NothingSentOn):
    def test_restore_is_only_the_address_change(self):
        """«Вернуть всё напрямую»: подмена адреса клиентов на выходе в интернет — и больше ничего. Порт 53 страж входа ведёт к
        адресу маршрутизатора, а там без панели не отвечает никто."""
        self.assertEqual(routernet.restore_ruleset("eth9"),
                         "table ip awgr\ndelete table ip awgr\ntable ip awgr {\n"
                         "\tchain c_postrouting {\n\t\ttype nat hook postrouting priority srcnat - 1; policy accept;\n"
                         '\t\toifname != { "eth9", "lo" } masquerade\n\t}\n}\n')


# ------------------------------------------------------------------------- файлы «при запуске без панели»
class HoldFilesTest(NothingSentOn):
    """Engine._save_hold: что поставят маршрутизатор и службы хоста, запущенные без панели."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        p = mock.patch.object(config, "DRY_RUN", False)
        p.start()
        self.addCleanup(p.stop)

    def test_host(self):
        e = tr.eng()
        e.build_ruleset = mock.Mock(return_value="table ip awgr\n")
        e._vpn_addr = lambda t, p: {"awg": "10.8.1.1", "wg": "10.8.2.1"}.get(p)
        wgd = "/opt/awg-router/awg-server/wg"
        e._wg_hold_paths = lambda t: (f"{wgd}/awgr-hold-awgw0.nft", f"{wgd}/awgr-hold6-awgw0.nft")
        t = mock.Mock(kind="host", iface="awg0", key="host:awg0", conf_path="/etc/amnezia/amneziawg/awg0.conf")
        t.host_path.side_effect = lambda p: self.d + p
        files = {}
        t.write_file.side_effect = lambda p, text, mode=0o600: files.__setitem__(p, text)
        e._save_hold(t, st())
        # служба WireGuard без файла не запускается — он один, из одного комментария; больше не пишется ничего
        self.assertEqual(files, {f"{wgd}/awgr-hold-awgw0.nft": wginput.HOLD_RESTORE})
        self.silent(wginput.HOLD_RESTORE)

    def test_router(self):
        t = tr.FakeRouter(tr.FakeSrv())
        t.write_file = lambda p, text, mode=0o600: t.files.__setitem__(p, text)
        e = tr.eng()
        e._router_routes = lambda t: []
        e._save_hold(t, st())
        self.assertEqual(t.files[routernet.ROUTER_HOLD], routernet.restore_ruleset())
        for p, text in t.files.items():
            self.silent(text, p)


# ------------------------------------------------------------------------- остановка панели и удаление
class StopTest(NothingSentOn):
    def setUp(self):
        os.makedirs(engine_common.RUN_DIR, exist_ok=True)
        for p in (mock.patch.object(config, "DRY_RUN", False), mock.patch.object(system, "gate_open"),
                  mock.patch.object(system, "app_autostart_back")):
            p.start()
            self.addCleanup(p.stop)

    def bare(self, t):
        e = tr.eng()
        e.target = t
        e.lock = mock.MagicMock()
        e.store = mock.Mock(snapshot=lambda: {"upstreams": []})
        for n in ("_stop_all", "_stop_sni", "_stop_dns", "_clear_shaping", "_input_rule"):
            setattr(e, n, mock.Mock())
        e._router_routes = lambda t: []
        return e

    def test_shutdown_passes_the_state(self):
        e = tr.eng()
        e.stop_ev, e.wake, e.traffic = mock.Mock(), mock.Mock(), mock.Mock()
        e.store = mock.Mock()
        e.store.snapshot.return_value = st()
        e.teardown = mock.Mock()
        e.shutdown()
        e.teardown.assert_called_once_with(stay=st())

    def router_teardown(self, **kw):
        srv = tr.FakeSrv()
        t = tr.FakeRouter(srv)
        t.write_file = lambda p, text, mode=0o600: t.files.__setitem__(p, text)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        t.host_path = lambda p: d + p
        for p in (routernet.ROUTER_HOLD, routernet.ROUTER_HOLD6):
            os.makedirs(os.path.dirname(d + p), exist_ok=True)
            with open(d + p, "w") as f:
                f.write("old")
        e = self.bare(t)
        e.teardown(**kw)
        applied = [c[-1] for c in t.calls if c[:2] == ["nft", "-f"]]
        return t, d, applied

    def test_router_stop_keeps_direct_after_a_restart(self):
        """Остановка с «Вернуть всё напрямую»: в маршрутизаторе — подмена адреса, и файл «до панели» тот же — после его
        перезапуска без панели router.sh ставит его и берёт адрес готовности (до этапа 2.4, части 2д файл стирался). Имён нет."""
        t, d, applied = self.router_teardown(stay=st())
        self.assertTrue([a for a in applied if "masquerade" in a], applied)
        self.assertIn("masquerade", t.files.get(routernet.ROUTER_HOLD, ""))
        for text in (*applied, *t.files.values()):
            self.silent(text)

    def test_stop_is_not_a_crash(self):
        """Остановили сами — не падение: снова запущенные посредник и программа DNS — сразу, без паузы 60 с."""
        srv = tr.FakeSrv()
        t = tr.FakeRouter(srv)
        e = self.bare(t)
        e._dns_retry = e._sni_retry = 1e12
        e.teardown(stay=st())
        self.assertEqual((e._dns_retry, e._sni_retry), (0.0, 0.0))

    def test_router_uninstall_drops_the_files(self):
        t, d, applied = self.router_teardown()
        self.assertFalse(os.path.exists(d + routernet.ROUTER_HOLD))
        self.assertNotIn(routernet.ROUTER_HOLD, t.files)

    def host_teardown(self, **kw):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        calls = []

        class T(system.HostTarget):
            def host_path(s, p):
                return d + p

            def ns(s, cmd, **k):
                calls.append(list(cmd) + ([read(cmd[2])] if cmd[:2] == ["nft", "-f"] and cmd[2] != "-" else []))
                return cp("[]")

            native = ns
        e = self.bare(T("awg0"))
        e._vpn_addr = lambda t, p: {"awg": "10.8.1.1"}.get(p)
        e._wg_hold_paths = lambda t: None
        e.teardown(**kw)
        return calls, d

    def test_host_stop_puts_nothing(self):
        for kw in ({"stay": st()}, {}):
            calls, d = self.host_teardown(**kw)
            self.assertEqual([c for c in calls if c[:2] == ["nft", "-f"]], [], kw)      # ни одной новой таблицы
            self.assertEqual([f for _, _, fs in os.walk(d) for f in fs], [], kw)            # и ни одного файла служб


# ------------------------------------------------------------------------- службы на хосте и start.sh
class StartWithoutThePanelTest(NothingSentOn):
    def test_units_only_load_the_rules_before_the_panel(self):
        """Службы обоих серверов перед запуском грузят только файлы «до панели» (правила и IPv6)."""
        for text in (system.UNIT_TEXT, wginput.unit_text("/opt/awg-router/awg-server/wg")):
            pre = [ln for ln in text.splitlines() if ln.startswith("ExecStartPre=")]
            self.assertEqual(len(pre), 2, pre)
            self.assertEqual([set(re.findall(r"awgr-[a-z0-9]+-", ln)) for ln in pre], [{"awgr-hold-"}, {"awgr-hold6-"}])
            self.silent(text)

    def test_own_container_kept_by_uninstall(self):
        """Свой контейнер без стража (панель удалена): какие бы файлы ни лежали рядом с конфигом, ставятся только «до панели»."""
        s = tr.ScriptsTest("test_router_without_rules_has_no_ready")
        s.setUp()
        self.addCleanup(s.doCleanups)
        a = s.input_dir(guard=False)
        with open(os.path.join(a, "awgr-away-awg0.nft"), "w") as f:
            f.write("table inet awgr_away {}  # AWAY\n")
        log = s.run_sh("start.sh", AWGR_AWG_DIR=a, FAKE_ADDRS="9: eth0    inet 172.18.0.2/16 scope global eth0")
        self.assertIn("awg-quick up", log)
        self.assertNotIn("# AWAY", log)


# ------------------------------------------------------------------------- снятие устройства (удаление, откат)
class DismantleTest(NothingSentOn):
    def test_leaves_nothing_next_to_the_config(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with mock.patch.object(routernet, "input_dir", return_value=d), mock.patch.object(system, "docker_get", return_value=None), \
                mock.patch.object(system, "docker_api"), mock.patch.object(system, "gate_open"), \
                mock.patch.object(routernet, "outguard_drop"), mock.patch.object(wginput, "remove", return_value=[]):
            done = routernet.dismantle("amnezia-awg2", None)
        self.assertEqual(os.listdir(d), [])
        self.assertFalse([x for x in done if "DNS" in x], done)


def keep_hup(test):
    """main() удаления и отката ставит SIGHUP в «пропускать» на весь процесс тестов — вернуть прежний (иначе его наследуют
    оболочки установщика в следующих тестах)."""
    h = signal.getsignal(signal.SIGHUP)
    test.addCleanup(signal.signal, signal.SIGHUP, h)


class UninstallTest(NothingSentOn):
    """app.uninstall с оставленным сервером: строка, что адрес DNS в конфигах клиентов больше не отвечает и нужен другой;
    сервер тоже уходит (AWGR_DROP) или «DNS на сервере» выключен — ни слова."""
    SAID = "DNS on the server is gone with the panel: 10.8.1.1 in the clients' configs answers no DNS queries any more"

    def setUp(self):
        keep_hup(self)

    def container(self, own=True, state=None, drop=False, conf=AWG_CONF):
        eng = mock.Mock()
        eng.remove_own_addrs.return_value = []
        eng.store.snapshot.return_value = state or st(restore=False)
        srv = mock.Mock(conf_path="/opt/amnezia/awg/awg0.conf", iface="awg0")
        srv.read_file.side_effect = [conf] if isinstance(conf, str) else conf
        out = io.StringIO()
        with mock.patch.object(uninstall.webfront, "remove"), \
                mock.patch.object(uninstall, "Engine", return_value=eng), \
                mock.patch.object(uninstall, "Store"), \
                mock.patch.object(config, "AWG_MODE", "container"), \
                mock.patch.object(routernet, "present", return_value=True), \
                mock.patch.object(routernet, "input_dir", return_value="/srv/awg" if own else None), \
                mock.patch.object(routernet, "dismantle", return_value=[]), \
                mock.patch.object(system, "find_amnezia_any", return_value="amnezia-awg2"), \
                mock.patch.object(system, "_container_target", return_value=srv), \
                mock.patch.object(system, "start_app_left", return_value=[]), \
                mock.patch.object(system, "awg_on_left", return_value=[]), \
                mock.patch.object(uninstall, "disabled_note"), \
                mock.patch.dict(os.environ, {"AWGR_DROP": "1" if drop else "0"}), \
                contextlib.redirect_stdout(out):
            self.assertEqual(uninstall.main(), 0)
        return out.getvalue()

    def test_container(self):
        for own in (True, False):
            out = self.container(own=own)
            self.assertEqual(out.count(self.SAID), 1, out)
            self.assertIn("Put another DNS server into their configs", out)
            self.silent(out)                                    # своих серверов вместо него удаление не ставит и не обещает

    def test_conf_not_read(self):
        """Конфиг не прочитался — удаление идёт дальше, строка без адреса."""
        self.assertIn("the server address in the clients' configs", self.container(conf=system.SysError("gone")))

    def test_nothing_when_the_server_goes_or_dns_is_off(self):
        for kw in ({"drop": True}, {"state": st(restore=False, dns=False)}):
            self.assertNotIn("DNS", self.container(**kw), kw)
            self.assertNotIn("DNS", self.host(**kw)[2], kw)

    def host(self, drop=False, state=None):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        calls = []

        class T(system.HostTarget):
            def host_path(s, p):
                return d + p

            def read_file(s, p):
                return AWG_CONF

            def ns(s, cmd, **k):
                calls.append(list(cmd))
                return cp()
        t = T("awg0")
        t.exists = True
        eng = mock.Mock()
        eng.remove_own_addrs.return_value = []
        eng.store.snapshot.return_value = state or st(restore=False)
        out = io.StringIO()
        with mock.patch.object(uninstall.webfront, "remove"), \
                mock.patch.object(uninstall, "Engine", return_value=eng), \
                mock.patch.object(uninstall, "Store"), \
                mock.patch.object(config, "AWG_MODE", "host"), \
                mock.patch.object(wginput, "remove_host", return_value=[]), \
                mock.patch.object(system, "discover", return_value=t), \
                mock.patch.object(system, "awg_on_left", return_value=[]), \
                mock.patch.object(uninstall, "stop_host_server"), \
                mock.patch.dict(os.environ, {"AWGR_DROP": "1" if drop else "0"}), \
                contextlib.redirect_stdout(out):
            self.assertEqual(uninstall.main(), 0)
        eng.teardown.assert_called_once_with()
        return calls, [f for _, _, fs in os.walk(d) for f in fs], out.getvalue()

    def test_host(self):
        calls, files, out = self.host()
        self.assertEqual(out.count(self.SAID), 1, out)
        self.silent(out)
        self.assertEqual([c for c in calls if c[:2] == ["nft", "-f"]], [])
        self.assertEqual(files, [])

    def test_installer_says_whether_the_server_goes(self):
        sh = tr.read("install.sh")
        line = next(ln for ln in sh.splitlines() if "python3 -m app.uninstall" in ln and "own_session" in ln)
        self.assertIn('-e AWGR_DROP="$drop"', line)
        self.assertLess(sh.index('[ "$CHOICE" = 2 ] && drop=1'), sh.index('-e AWGR_DROP="$drop"'))


# ------------------------------------------------------------------------- откат, перенос на хост
class LeaveTest(unittest.TestCase):
    def test_rollback_calls_it(self):
        """Откат: на DNS клиентов ответит программа прежней панели — начатые соединения DNS прочь; переход в режим хоста — их
        ведёт панель режима хоста."""
        keep_hup(self)
        with mock.patch.object(leave, "dns_moved") as dm, \
                mock.patch.object(wginput, "host_present", return_value=False), \
                mock.patch.object(system, "awg_off_load", return_value={}), \
                mock.patch.object(routernet, "present", return_value=False), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(leave.main([]), 0)
        dm.assert_called_once_with()
        with mock.patch.object(leave, "dns_moved") as dm, \
                mock.patch.object(routernet, "present", return_value=False), \
                contextlib.redirect_stdout(io.StringIO()):
            leave.main(["--free"])
        dm.assert_not_called()


class MoveHostTest(p62.HoldBeforeStartTest):
    """Перенос «контейнер → хост» с «Вернуть всё напрямую» и «DNS на сервере»: рядом с конфигом — ни одного файла правил."""

    def test_restore_writes_no_rules(self):
        from app.store import Store
        Store().mutate(lambda s: s["settings"].update({"on_stop": "restore", "panel_dns": True, "client_dns": [S]}))
        self.addCleanup(lambda: Store().mutate(lambda s: s["settings"].update({"panel_dns": False})))
        p62.movehost.install(self.src)
        d = self.root + config.HOST_AWG_DIR
        self.assertEqual([n for n in os.listdir(d) if n.endswith(".nft")], [])


# ------------------------------------------------------------------------- код
class UpdateQuestionTest(unittest.TestCase):
    """Вопрос перед обновлением (несколько секунд без панели): с «Вернуть всё напрямую» и «DNS на сервере» трафик идёт, а сайты по имени не
    открываются — сказать до, а не после."""

    def test_which_text(self):
        js = read(os.path.join(ROOT, "app", "static", "js", "system.js"))
        expr = re.search(r"const stop = (.+?);\n", js, re.S).group(1)
        node = shutil.which("node")
        if not node:
            self.skipTest("нет node")
        code = f"const f = (S) => ({expr}); console.log(JSON.stringify([f({{settings: {{}}}}), f({{settings: {{on_stop: 'restore'}}}}), " \
               "f({settings: {on_stop: 'restore', panel_dns: true}}), f({settings: {panel_dns: true}})]));"
        out = subprocess.run([node, "-e", code], capture_output=True, text=True, check=True, timeout=30).stdout
        self.assertEqual(json.loads(out), ["sy.update_confirm_keep", "sy.update_confirm_restore", "sy.update_confirm_restore_dns", "sy.update_confirm_keep"])
        self.assertEqual(read(os.path.join(ROOT, "app", "static", "i18n.js")).count('"sy.update_confirm_restore_dns":'), 4)


class NoSecondRoadTest(unittest.TestCase):
    """Порт 53 клиентов в правилах — только к программе DNS панели (nftgen `c_dns`, страж входа): новое место, которое его куда-то
    отдаёт, — сюда, и с ответом, кто там отвечает, когда панели нет."""

    def test_who_redirects_port_53(self):
        found = set()
        for base, _, names in os.walk(os.path.join(ROOT, "app")):
            for n in names:
                if n.endswith(".py"):
                    text = read(os.path.join(base, n))
                    if re.search(r"dport[^\n]{0,40}53[^\n]{0,40}dnat|dnat[^\n]{0,40}:53", text):
                        found.add(n)
        self.assertEqual(found, {"nftgen.py", "routernet.py"})
        for n in ("install.sh", os.path.join("awg-server", "start.sh"), os.path.join("awg-server", "router.sh")):
            self.assertIsNone(re.search(r"dport[^\n]{0,40}53\b", read(os.path.join(ROOT, n))), n)
        self.assertFalse(os.path.exists(os.path.join(ROOT, "app", "dnsaway.py")))


if __name__ == "__main__":
    unittest.main()

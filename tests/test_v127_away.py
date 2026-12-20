"""1.27.0, этап 2.4, часть 2д: DNS клиентов, когда панели нет (защита «В» владельца 2026-12-10 18:42; app/dnsaway.py).

С «DNS на сервере» в конфиге клиента — только адрес сервера в VPN (часть 2г, Chrome). Где панели нет, а клиенты работают
дальше, там отвечать некому: «Вернуть всё напрямую» (остановка, обновление, запуск сервера или маршрутизатора без панели — оба
режима) и сервер, оставленный удалением панели. Там запросы к адресу сервера уходят первому серверу из «Серверов DNS».
Попутно: остановка с «Вернуть всё напрямую» стирала файл «до панели» маршрутизатора — после его перезапуска без панели клиенты
ждали её, а не шли напрямую. Каждая защита проверена ломкой (скрипт вне репозитория)."""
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

from app import config, dnsaway, leave, routernet, system, uninstall, wginput  # noqa: E402
from app.engine import common as engine_common  # noqa: E402

import test_v127_p62 as p62  # noqa: E402
import test_v127_router as tr  # noqa: E402

ROOT_NFT = os.geteuid() == 0 and shutil.which("nft") and shutil.which("unshare")
S = "9.9.9.9"
AWG_CONF = "[Interface]\nPrivateKey = x\nAddress = 10.8.1.1/24\nListenPort = 51820\n"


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


# ------------------------------------------------------------------------- таблица и строка
class RulesetTest(unittest.TestCase):
    def test_server_only_with_dns_on_the_server(self):
        self.assertIsNone(dnsaway.server(st(dns=False)))
        self.assertEqual(dnsaway.server(st()), S)                           # первый из «Серверов DNS»
        self.assertEqual(dnsaway.server(st(servers=())), "1.1.1.1")         # пусто — те, что панель пишет по умолчанию

    def test_text(self):
        text = dnsaway.ruleset(["awg0", "awgw0"], ["10.8.2.1", "10.8.1.1"], S)
        self.assertTrue(text.startswith(f"table inet {dnsaway.TABLE}\ndelete table inet {dnsaway.TABLE}\n"))
        self.assertIn("type nat hook prerouting priority dstnat + 10;", text)   # после перехвата панели и стража
        self.assertIn('iifname { "awg0", "awgw0" } ip daddr { 10.8.1.1, 10.8.2.1 } tcp dport 53 '
                      f"dnat ip to {S}:53", text)
        one = dnsaway.ruleset(["awg0"], ["10.8.1.1"], S)
        for p in ("udp", "tcp"):                # по одной: подмену порта для обоих сразу nft 0.9.3 (Ubuntu 20.04) не понимает
            self.assertIn(f'\t\tiifname "awg0" ip daddr 10.8.1.1 {p} dport 53 dnat ip to {S}:53\n', one)
        self.assertNotIn("th dport", one)

    def test_nothing_to_redirect(self):
        self.assertIsNone(dnsaway.ruleset(["awg0"], [], S))
        self.assertIsNone(dnsaway.ruleset(["awg0"], [None, "bad"], S))
        self.assertIsNone(dnsaway.ruleset(["awg0"], ["10.8.1.1"], None))
        self.assertIsNone(dnsaway.ruleset(['a"b', "x y"], ["10.8.1.1"], S))         # имя не интерфейса — не в правило

    def test_ipv6_ready(self):
        """Правило «готово к IPv6»: адреса и сервер — любого вида, перенаправление — того же вида, что сервер."""
        text = dnsaway.ruleset(["awg0"], ["10.8.1.1", "fd00::1"], "2001:db8::53")
        self.assertIn("ip6 daddr fd00::1 tcp dport 53 dnat ip6 to [2001:db8::53]:53", text)
        self.assertNotIn("10.8.1.1", text)
        self.assertIsNone(dnsaway.ruleset(["awg0"], ["fd00::1"], S))

    def test_router_text_as_before_without_dns(self):
        """У маршрутизатора без «DNS на сервере» — тот же текст, что до части 2д."""
        self.assertEqual(routernet.restore_ruleset("eth9"),
                         "table ip awgr\ndelete table ip awgr\ntable ip awgr {\n"
                         "\tchain c_postrouting {\n\t\ttype nat hook postrouting priority srcnat - 1; policy accept;\n"
                         '\t\toifname != { "eth9", "lo" } masquerade\n\t}\n}\n')
        self.assertEqual(routernet.restore_ruleset("eth9", "10.255.255.242", None), routernet.restore_ruleset("eth9"))

    def test_router_text_with_dns(self):
        text = routernet.restore_ruleset("eth9", "10.255.255.242", S)
        self.assertIn("chain c_away {\n\t\ttype nat hook prerouting priority dstnat + 10; policy accept;\n"
                      f'\t\tiifname "eth9" ip daddr 10.255.255.242 udp dport 53 dnat to {S}:53\n'
                      f'\t\tiifname "eth9" ip daddr 10.255.255.242 tcp dport 53 dnat to {S}:53\n',
                      text)
        self.assertIn('oifname != { "eth9", "lo" } masquerade', text)       # «напрямую» — как было
        tok = routernet.restore_ruleset(routernet.LINK_TOKEN, "10.255.255.242", S)
        self.assertIn(f'iifname "{routernet.LINK_TOKEN}" ip daddr', tok)       # файл «до панели»: имя подставит router.sh

    @unittest.skipUnless(ROOT_NFT, "nft -c от root")
    def test_kernel_accepts(self):
        for text in (dnsaway.ruleset(["awg0", "awgw0"], ["10.8.1.1", "10.8.2.1"], S),
                     routernet.restore_ruleset("eth9", "10.255.255.242", S),
                     dnsaway.ruleset(["awg0"], ["fd00::1"], "2001:db8::53")):
            p = subprocess.run(["unshare", "-n", "nft", "-c", "-f", "-"], text=True, capture_output=True, input=text)
            self.assertEqual(p.returncode, 0, (p.stderr[-400:], text))


# ------------------------------------------------------------------------- файлы «при запуске без панели»
class HoldFilesTest(unittest.TestCase):
    """Engine._save_hold: маршрутизатор — в своём файле «до панели», хост — файлы служб рядом с конфигами."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        p = mock.patch.object(config, "DRY_RUN", False)
        p.start()
        self.addCleanup(p.stop)

    def host(self, wg=True):
        e = tr.eng()
        e.build_ruleset = mock.Mock(return_value="table ip awgr\n")
        e._vpn_addr = lambda t, p: {"awg": "10.8.1.1", "wg": "10.8.2.1"}.get(p)
        wgd = "/opt/awg-router/awg-server/wg"
        e._wg_hold_paths = lambda t: (f"{wgd}/awgr-hold-awgw0.nft", f"{wgd}/awgr-hold6-awgw0.nft") if wg else None
        t = mock.Mock(kind="host", iface="awg0", key="host:awg0", conf_path="/etc/amnezia/amneziawg/awg0.conf")
        t.host_path.side_effect = lambda p: self.d + p
        files = {}
        t.write_file.side_effect = lambda p, text, mode=0o600: files.__setitem__(p, text)
        return e, t, files

    def test_host_restore_writes_both_services(self):
        e, t, files = self.host()
        e._save_hold(t, st())
        a = files["/etc/amnezia/amneziawg/awgr-away-awg0.nft"]
        self.assertEqual(a, files["/opt/awg-router/awg-server/wg/awgr-away-awgw0.nft"])   # одинаковые у обеих служб
        self.assertIn('iifname { "awg0", "awgw0" } ip daddr { 10.8.1.1, 10.8.2.1 }', a)
        self.assertIn(f"dnat ip to {S}:53", a)

    def test_host_new_servers_rewrite(self):
        """Первый сервер DNS в правилах не виден — его смена меняет только этот файл (ключ записи с ним)."""
        e, t, files = self.host(wg=False)
        e._save_hold(t, st())
        e._save_hold(t, st(servers=("8.8.8.8",)))
        self.assertIn("dnat ip to 8.8.8.8:53", files["/etc/amnezia/amneziawg/awgr-away-awg0.nft"])

    def test_host_removed_otherwise(self):
        for state in (st(restore=False), st(dns=False)):
            e, t, files = self.host()
            for p in ("/etc/amnezia/amneziawg/awgr-away-awg0.nft", "/opt/awg-router/awg-server/wg/awgr-away-awgw0.nft"):
                os.makedirs(os.path.dirname(self.d + p), exist_ok=True)
                open(self.d + p, "w").close()
            e._save_hold(t, state)
            self.assertFalse(os.path.exists(self.d + "/etc/amnezia/amneziawg/awgr-away-awg0.nft"))
            self.assertFalse(os.path.exists(self.d + "/opt/awg-router/awg-server/wg/awgr-away-awgw0.nft"))
            self.assertFalse([p for p in files if "awgr-away" in p])

    def router(self):
        srv = tr.FakeSrv()
        t = tr.FakeRouter(srv)
        t.write_file = lambda p, text, mode=0o600: t.files.__setitem__(p, text)
        e = tr.eng()
        e._router_routes = lambda t: []
        return e, t

    def test_router_restore_hold(self):
        e, t = self.router()
        e._save_hold(t, st())
        hold = t.files[routernet.ROUTER_HOLD]
        self.assertIn("chain c_away", hold)
        self.assertIn(f'iifname "{routernet.LINK_TOKEN}" ip daddr {tr.LAY["router"]} '
                      f"tcp dport 53 dnat to {S}:53", hold)
        e._save_hold(t, st(servers=("8.8.8.8",)))
        self.assertIn("dnat to 8.8.8.8:53", t.files[routernet.ROUTER_HOLD])
        e._save_hold(t, st(dns=False))
        self.assertEqual(t.files[routernet.ROUTER_HOLD], routernet.restore_ruleset())     # без DNS — как до части 2д


# ------------------------------------------------------------------------- остановка панели и удаление
class StopTest(unittest.TestCase):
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
        e.teardown.assert_called_once_with(away=st())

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
        """Остановка с «Вернуть всё напрямую»: в маршрутизаторе — подмена адреса и DNS первому серверу, и файл «до панели»
        тот же — после его перезапуска без панели router.sh ставит его и берёт адрес готовности (раньше файл стирался)."""
        t, d, applied = self.router_teardown(away=st())
        self.assertTrue([a for a in applied if "masquerade" in a and f"dnat to {S}:53" in a], applied)
        self.assertIn(f"dnat to {S}:53", t.files.get(routernet.ROUTER_HOLD, ""))
        self.assertIn("masquerade", t.files.get(routernet.ROUTER_HOLD, ""))

    def test_stop_is_not_a_crash(self):
        """Остановили сами — не падение: снова запущенные посредник и программа DNS — сразу, без паузы 60 с."""
        srv = tr.FakeSrv()
        t = tr.FakeRouter(srv)
        e = self.bare(t)
        e._dns_retry = e._sni_retry = 1e12
        e.teardown(away=st())
        self.assertEqual((e._dns_retry, e._sni_retry), (0.0, 0.0))

    def test_router_uninstall_drops_the_files(self):
        t, d, applied = self.router_teardown()
        self.assertFalse(os.path.exists(d + routernet.ROUTER_HOLD))
        self.assertNotIn(routernet.ROUTER_HOLD, t.files)
        self.assertFalse([a for a in applied if "dnat" in a])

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
        t = T("awg0")
        e = self.bare(t)
        e._vpn_addr = lambda t, p: {"awg": "10.8.1.1"}.get(p)
        e._wg_hold_paths = lambda t: None
        away = d + "/etc/amnezia/amneziawg/awgr-away-awg0.nft"
        os.makedirs(os.path.dirname(away), exist_ok=True)
        with open(away, "w") as f:
            f.write("old")
        e.teardown(**kw)
        return calls, away

    def test_host_stop_applies_it(self):
        calls, away = self.host_teardown(away=st())
        got = [c[-1] for c in calls if c[:2] == ["nft", "-f"]]
        self.assertTrue([g for g in got if f"dnat ip to {S}:53" in g and 'iifname "awg0" ip daddr 10.8.1.1' in g], calls)
        with open(away) as f:
            self.assertIn(f"dnat ip to {S}:53", f.read())          # и файл: служба ставит его, если запустится без панели

    def test_host_uninstall_and_mode_switch_drop_it(self):
        calls, away = self.host_teardown()
        self.assertIn(["nft", "delete", "table", "inet", dnsaway.TABLE], calls)
        self.assertFalse(os.path.exists(away))


class DropAwayTest(unittest.TestCase):
    def test_after_the_panels_rules_host_only(self):
        e = tr.eng()
        with mock.patch.object(config, "DRY_RUN", False):
            t = mock.Mock(kind="host")
            e._drop_away(t)
            t.ns.assert_called_once_with(["nft", "delete", "table", "inet", dnsaway.TABLE], check=False, timeout=15)
            r = mock.Mock(kind="router")
            e._drop_away(r)
            r.ns.assert_not_called()

    def test_called_on_every_apply(self):
        """Каждое применение правил панели (не раз на цель): сброс правил и запуск службы без панели ставят таблицу снова.
        Таблица стоит после правил панели — по приоритету отвечает её программа, но таблица не должна оставаться."""
        src = tr.read("app", "engine", "__init__.py")
        a = src.index("self.applied_hash = h\n")
        b = src.index("self._drop_away(t)", a)
        self.assertLess(b - a, 2000)
        self.assertNotIn("_away_key", src[a:b])


# ------------------------------------------------------------------------- службы на хосте
class UnitTest(unittest.TestCase):
    """Строка ExecStartPre служб — настоящей оболочкой с поддельным nft: таблицы панели нет — файл встаёт; есть — нет;
    отказ nft и нет файла — сервер всё равно запускается."""

    def script(self, unit_text, needle):
        line = next(ln for ln in unit_text.splitlines() if ln.startswith("ExecStartPre=-") and needle in ln)
        body = line[len("ExecStartPre=-/bin/sh -c '"):]
        return body[:body.rindex("'")].replace("$$", "$"), line

    def run_it(self, script, arg, **env):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        b = os.path.join(d, "bin")
        os.makedirs(b)
        with open(os.path.join(b, "nft"), "w") as f:
            f.write('#!/bin/sh\necho "nft $*" >>"$LOG"\n[ "$1" = list ] && exit "${TABLE_RC:-1}"\n'
                    '[ "$1" = -f ] && exit "${APPLY_RC:-0}"\nexit 0\n')
        os.chmod(os.path.join(b, "nft"), 0o755)
        log = os.path.join(d, "log")
        open(log, "w").close()
        r = subprocess.run(["/bin/sh", "-c", script, *([arg] if arg else [])],
                           env={"PATH": b + ":/usr/bin:/bin", "LOG": log, **env}, capture_output=True, text=True)
        with open(log) as f:
            return r.returncode, f.read()

    @unittest.skipUnless(shutil.which("sh"), "needs sh")
    def test_awg_service(self):
        script, line = self.script(system.UNIT_TEXT, "awgr-away-")
        self.assertIn(f"{config.HOST_AWG_DIR}/awgr-away-%i.nft", line)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        path = os.path.join(d, "awgr-away-awg0.nft")
        open(path, "w").close()
        script = script.replace(f"{config.HOST_AWG_DIR}/awgr-away-%i.nft", path)
        rc, lg = self.run_it(script, None)
        self.assertEqual(rc, 0)
        self.assertIn(f"nft -f {path}", lg)
        rc, lg = self.run_it(script, None, TABLE_RC="0")                 # правила панели стоят — не нужна
        self.assertNotIn("nft -f", lg)
        self.assertEqual(self.run_it(script, None, APPLY_RC="1")[0], 0)  # не встала — сервер всё равно запускается
        os.unlink(path)
        rc, lg = self.run_it(script, None)
        self.assertEqual(rc, 0)
        self.assertNotIn("nft -f", lg)

    @unittest.skipUnless(shutil.which("sh"), "needs sh")
    def test_wg_service(self):
        hd = "/opt/awg-router/awg-server/wg"
        script, line = self.script(wginput.unit_text(hd), "awgr-away-")
        self.assertTrue(line.endswith(f'"{hd}/awgr-away-{config.WG_IFACE}.nft"'))
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        path = os.path.join(d, "away.nft")
        open(path, "w").close()
        rc, lg = self.run_it(script, path)
        self.assertEqual(rc, 0)
        self.assertIn(f"nft -f {path}", lg)
        self.assertNotIn("nft -f", self.run_it(script, path, TABLE_RC="0")[1])
        self.assertEqual(self.run_it(script, path, APPLY_RC="1")[0], 0)


# ------------------------------------------------------------------------- свой контейнер: start.sh
class StartShTest(unittest.TestCase):
    def setUp(self):
        self.s = tr.ScriptsTest("test_router_without_rules_has_no_ready")
        self.s.setUp()
        self.addCleanup(self.s.doCleanups)

    def test_kept_by_uninstall(self):
        """Без стража (панель удалена) — файл «DNS без панели» до сервера."""
        a = self.s.input_dir(guard=False)
        with open(os.path.join(a, "awgr-away-awg0.nft"), "w") as f:
            f.write("table inet awgr_away {}  # AWAY\n")
        log = self.s.run_sh("start.sh", AWGR_AWG_DIR=a, FAKE_ADDRS="9: eth0    inet 172.18.0.2/16 scope global eth0")
        self.assertIn("# AWAY", log)
        self.assertLess(log.index("# AWAY"), log.index("awg-quick up"))

    def test_not_with_the_guard(self):
        a = self.s.input_dir(guard=True)
        with open(os.path.join(a, "awgr-away-awg0.nft"), "w") as f:
            f.write("table inet awgr_away {}  # AWAY\n")
        log = self.s.run_sh("start.sh", AWGR_AWG_DIR=a,
                            FAKE_ADDRS="9: eth1    inet 10.255.255.243/28 brd 10.255.255.255 scope global eth1")
        self.assertNotIn("# AWAY", log)                                  # порт 53 клиентов ведёт страж


# ------------------------------------------------------------------------- снятие устройства (удаление, откат)
class DismantleTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        for p in (mock.patch.object(routernet, "input_dir", return_value=self.d),
                  mock.patch.object(system, "docker_get", return_value=None),
                  mock.patch.object(system, "docker_api"),
                  mock.patch.object(system, "gate_open"),
                  mock.patch.object(routernet, "outguard_drop"),
                  mock.patch.object(wginput, "remove", return_value=[])):
            p.start()
            self.addCleanup(p.stop)
        self.path = os.path.join(self.d, "awgr-away-awg0.nft")

    def test_uninstall_writes_it(self):
        done = routernet.dismantle("amnezia-awg2", None, away="TEXT")
        with open(self.path) as f:
            self.assertEqual(f.read(), "TEXT")
        self.assertTrue([x for x in done if "DNS queries" in x])

    def test_rollback_and_host_mode_drop_it(self):
        for kw in ({"hold": ("a", "b")}, {}):
            with open(self.path, "w") as f:
                f.write("old")
            routernet.dismantle("amnezia-awg2", None, away="TEXT" if kw else None, **kw)
            self.assertFalse(os.path.exists(self.path), kw)

    def test_clean_input_drops_the_table(self):
        srv = tr.FakeSrv()
        routernet.clean_input(srv)
        self.assertIn(["nft", "delete", "table", "inet", dnsaway.TABLE], srv.calls)
        srv = tr.FakeSrv()
        routernet.clean_input(srv, keep=(("ip", config.NFT_TABLE),))
        self.assertIn(["nft", "delete", "table", "inet", dnsaway.TABLE], srv.calls)


def keep_hup(test):
    """main() удаления и отката ставит SIGHUP в «пропускать» на весь процесс тестов — вернуть прежний (иначе его наследуют
    оболочки установщика в следующих тестах)."""
    h = signal.getsignal(signal.SIGHUP)
    test.addCleanup(signal.signal, signal.SIGHUP, h)


class UninstallTest(unittest.TestCase):
    """app.uninstall: свой вход — файлом (dismantle), контейнер не панелью — строка, что вписать в конфиги, хост — файл и
    таблица сейчас; сервер тоже уходит (AWGR_DROP) или «DNS на сервере» выключен — ничего."""

    def setUp(self):
        keep_hup(self)

    def container(self, own=True, state=None, drop=False):
        eng = mock.Mock()
        eng.remove_own_addrs.return_value = []
        eng.store.snapshot.return_value = state or st(restore=False)
        srv = mock.Mock(conf_path="/opt/amnezia/awg/awg0.conf", iface="awg0")
        srv.read_file.return_value = AWG_CONF
        out = io.StringIO()
        with mock.patch.object(uninstall.webfront, "remove"), \
                mock.patch.object(uninstall, "Engine", return_value=eng), \
                mock.patch.object(uninstall, "Store"), \
                mock.patch.object(config, "AWG_MODE", "container"), \
                mock.patch.object(routernet, "present", return_value=True), \
                mock.patch.object(routernet, "input_dir", return_value="/srv/awg" if own else None), \
                mock.patch.object(routernet, "dismantle", return_value=[]) as dis, \
                mock.patch.object(system, "find_amnezia_any", return_value="amnezia-awg2"), \
                mock.patch.object(system, "_container_target", return_value=srv), \
                mock.patch.object(system, "start_app_left", return_value=[]), \
                mock.patch.object(system, "awg_on_left", return_value=[]), \
                mock.patch.dict(os.environ, {"AWGR_DROP": "1" if drop else "0"}), \
                contextlib.redirect_stdout(out):
            self.assertEqual(uninstall.main(), 0)
        return dis.call_args.kwargs.get("away"), out.getvalue()

    def test_own_container(self):
        away, out = self.container()
        self.assertIn(f'iifname "awg0" ip daddr 10.8.1.1 tcp dport 53 dnat ip to {S}:53', away)

    def test_not_made_by_the_panel(self):
        away, out = self.container(own=False)
        self.assertIsNone(away)
        self.assertIn(f"name 10.8.1.1 as DNS get no names now. Give them configs with DNS = {S}", out)

    def test_nothing_when_the_server_goes_or_dns_is_off(self):
        for kw in ({"drop": True}, {"state": st(restore=False, dns=False)}):
            for own in (True, False):
                away, out = self.container(own=own, **kw)
                self.assertIsNone(away, kw)
                self.assertNotIn("Give them configs", out)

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
                calls.append((list(cmd), k.get("input")))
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
                mock.patch.dict(os.environ, {"AWGR_DROP": "1" if drop else "0"}), \
                contextlib.redirect_stdout(out):
            self.assertEqual(uninstall.main(), 0)
        eng.teardown.assert_called_once_with()
        path = d + "/etc/amnezia/amneziawg/awgr-away-awg0.nft"
        text = read(path) if os.path.exists(path) else None
        return text, [i for c, i in calls if c[:2] == ["nft", "-f"]], out.getvalue()

    def test_host_kept(self):
        text, applied, out = self.host()
        self.assertIn(f'iifname "awg0" ip daddr 10.8.1.1 tcp dport 53 dnat ip to {S}:53', text)
        self.assertEqual(applied, [text])                                # и сейчас, не только при следующем запуске
        self.assertIn(f"go to {S}", out)

    def test_host_nothing(self):
        for kw in ({"drop": True}, {"state": st(restore=False, dns=False)}):
            text, applied, out = self.host(**kw)
            self.assertIsNone(text, kw)
            self.assertEqual(applied, [], kw)

    def test_installer_says_whether_the_server_goes(self):
        sh = tr.read("install.sh")
        line = next(ln for ln in sh.splitlines() if "python3 -m app.uninstall" in ln and "own_session" in ln)
        self.assertIn('-e AWGR_DROP="$drop"', line)
        self.assertLess(sh.index('[ "$CHOICE" = 2 ] && drop=1'), sh.index('-e AWGR_DROP="$drop"'))


# ------------------------------------------------------------------------- откат, перенос на хост, служба WireGuard
class LeaveTest(unittest.TestCase):
    def test_rollback_drops_it_on_the_host(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        calls = []

        class T(system.HostTarget):
            def host_path(s, p):
                return d + p

            def ns(s, cmd, **k):
                calls.append(list(cmd))
                return cp()
        files = [d + config.HOST_AWG_DIR + "/awgr-away-awg0.nft", d + "/wg/awgr-away-awgw0.nft"]
        for f in files:
            os.makedirs(os.path.dirname(f), exist_ok=True)
            open(f, "w").close()
        with mock.patch.object(system, "HostTarget", T), mock.patch.object(wginput, "host_dir", return_value="/wg"):
            leave.away_drop()
        self.assertIn(["nft", "delete", "table", "inet", dnsaway.TABLE], calls)
        self.assertFalse([f for f in files if os.path.exists(f)])

    def test_rollback_calls_it(self):
        keep_hup(self)
        with mock.patch.object(leave, "away_drop") as ad, \
                mock.patch.object(wginput, "host_present", return_value=False), \
                mock.patch.object(system, "awg_off_load", return_value={}), \
                mock.patch.object(routernet, "present", return_value=False), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(leave.main([]), 0)
        ad.assert_called_once_with()
        with mock.patch.object(leave, "away_drop") as ad, \
                mock.patch.object(routernet, "present", return_value=False), \
                contextlib.redirect_stdout(io.StringIO()):
            leave.main(["--free"])
        ad.assert_not_called()                      # переход в режим хоста: её ведёт панель режима хоста


class MoveHostTest(p62.HoldBeforeStartTest):
    """Перенос «контейнер → хост» с «Вернуть всё напрямую»: файлов «до панели» нет, а «DNS без панели» — есть; возврат
    неудачного переноса убирает его и таблицу, которую служба успела поставить."""

    def test_restore_writes_the_dns_file(self):
        from app.store import Store
        Store().mutate(lambda s: s["settings"].update({"on_stop": "restore", "panel_dns": True, "client_dns": [S]}))
        self.addCleanup(lambda: Store().mutate(lambda s: s["settings"].update({"panel_dns": False})))
        p62.movehost.install(self.src)
        away = self.host(config.HOST_AWG_DIR + "/awgr-away-awg0.nft")
        self.assertIn(f'iifname "awg0" ip daddr 10.8.1.0 tcp dport 53 dnat ip to {S}:53', away)
        self.assertIsNone(self.host(p62.HOLD))
        self.cmds.clear()
        p62.movehost.undo()
        self.assertIsNone(self.host(config.HOST_AWG_DIR + "/awgr-away-awg0.nft"))
        self.assertIn(["nft", "delete", "table", "inet", dnsaway.TABLE], self.cmds)


class WgRemoveHostTest(unittest.TestCase):
    def test_its_file_goes(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        hd = "/wg"
        os.makedirs(d + hd)
        f = d + hd + f"/awgr-away-{config.WG_IFACE}.nft"
        open(f, "w").close()
        with mock.patch.object(config, "HOST_ROOT", d), mock.patch.object(wginput, "host_present", return_value=True), \
                mock.patch.object(wginput, "_host", side_effect=lambda cmd, **kw: cp(rc=int(cmd[:3] == ["ip", "link", "show"]))), \
                mock.patch.object(wginput, "host_dir", return_value=hd), \
                mock.patch.object(wginput, "_drop_programs", return_value=False):
            wginput.remove_host()
        self.assertFalse(os.path.exists(f))


# ------------------------------------------------------------------------- свой вход снова под панелью
class GuardTakesOverTest(unittest.TestCase):
    """Свой вход, оставленный удалением, снова под панелью (новая установка): со стражем файл «DNS без панели» — прочь."""

    def test_own_input(self):
        os.makedirs(engine_common.RUN_DIR, exist_ok=True)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        srv = tr.FakeSrv(own=True)
        srv.host_path = lambda p: d + p
        path = d + "/opt/amnezia/awg/awgr-away-awg0.nft"
        os.makedirs(os.path.dirname(path))
        open(path, "w").close()
        t = tr.FakeRouter(srv)
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(system, "gate_open"):
            tr.eng()._sync_guard(t, tr.st())
        self.assertIn("/opt/amnezia/awg/awgr-guard-awg0.nft", srv.files)
        self.assertFalse(os.path.exists(path))


if __name__ == "__main__":
    unittest.main()

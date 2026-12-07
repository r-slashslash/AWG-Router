"""1.27.0, этап 2.3, часть 2б: у каждого протокола свой DNS (Р2, С11). Серверы DNS, шифрование и «DNS на сервере» —
из настроек своего протокола; программа DNS на сервере — у каждого протокола, у которого он включён (режим хоста — на
адресе его сервера, режим контейнера — в маршрутизаторе, у каждой свой порт: AmneziaWG 53, WireGuard 10053); перехват
порта 53 и закрытый 853 — только у клиентов протоколов с «DNS на сервере»; страж входа ведёт порт 53 к программе своего
протокола; в конфигах режима контейнера — адрес сервера в VPN; «Проверка маршрута» и путь DNS «Блокировать» (#65) — по
серверам DNS протокола клиента; «Применить для …» включает «DNS на сервере» у всех. Каждая защита проверена ломкой
(скрипт вне репозитория)."""
import asyncio
import json
import os
import shutil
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

from app import awgserver, checks, config, dnsproxy, nftgen, routernet  # noqa: E402
from app.web import HTTPError  # noqa: E402
from app.engine import Engine  # noqa: E402
from app.engine import common as engine_common  # noqa: E402
from app.engine import dns as dns_mod  # noqa: E402

import test_v127_dns as td  # noqa: E402
import test_v127_dnsaddr as tda  # noqa: E402
import test_v127_p1 as tp1  # noqa: E402
import test_v127_router as tr  # noqa: E402
import test_v127_wg as tw  # noqa: E402

LAY = tr.LAY
R = LAY["router"]
AN, WN = "10.8.1.0/24", tw.WG_NET
W = config.WG_IFACE
GP = {"default": "direct", "rules": []}


def both(**awg):
    """«DNS на сервере» у обоих протоколов; awg — поля AmneziaWG, wg — поля WireGuard (в своём блоке)."""
    wg = awg.pop("wg", {})
    return tr.st(panel_dns=True, **awg, wg={"panel_dns": True, **wg})


def router(wg=True):
    t = tw.router(wg=wg)
    if wg:
        t.wg_files = t.wg               # файлы сервера WireGuard на диске (system.WgFiles у настоящей цели)
    return t


class Live(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(config, "DRY_RUN", False)
        p.start()
        self.addCleanup(p.stop)
        os.makedirs(engine_common.RUN_DIR, exist_ok=True)
        os.makedirs(engine_common.LOG_DIR, exist_ok=True)


# =========================================================================================== правила nftables
class RulesTest(unittest.TestCase):
    """Перехват DNS и 853 — только клиентам протоколов с «DNS на сервере»; в маршрутизаторе — по подсети, к программе
    протокола на её порту."""

    def router_rules(self, dns_to):
        return nftgen.generate("eth1", {}, [], GP, {}, None, dns_to=dns_to,
                               link={"subnets": [AN, WN], "net": LAY["subnet"]})

    def test_router_per_subnet_and_port(self):
        t = self.router_rules({AN: (R, 53), WN: (R, 10053)})
        self.assertIn(f'iifname "eth1" ip saddr {AN} ip daddr != {R} udp dport 53 dnat to {R}:53', t)
        self.assertIn(f'iifname "eth1" ip saddr {WN} udp dport 53 dnat to {R}:10053', t)
        self.assertIn(f'iifname "eth1" ip saddr {WN} tcp dport 53 dnat to {R}:10053', t)
        self.assertIn(f'iifname "eth1" ip saddr {{ {AN}, {WN} }} tcp dport 853 reject with tcp reset', t)
        self.assertNotIn(f'iifname "eth1" ip daddr != {R} udp dport 53', t)            # не «все клиенты к 53»

    def test_router_only_one_protocol(self):
        t = self.router_rules({WN: (R, 10053)})
        self.assertIn(f'iifname "eth1" ip saddr {WN} udp dport 53 dnat to {R}:10053', t)
        self.assertIn(f'iifname "eth1" ip saddr {WN} udp dport 853 reject', t)
        self.assertNotIn(AN, t.split("chain c_dns")[1].split("chain ")[0])
        self.assertNotIn(f"saddr {AN} tcp dport 853", t)
        self.assertNotRegex(t, r'iifname "eth1" (tcp|udp) dport 853')                # 853 клиентам AmneziaWG открыт

    def test_host_only_one_interface(self):
        t = nftgen.generate(["awg0", W], {}, [], GP, {}, None, dns_to={W: "10.8.2.1"})
        self.assertIn(f'iifname "{W}" ip daddr != 10.8.2.1 udp dport 53 dnat to 10.8.2.1:53', t)
        self.assertIn(f'iifname "{W}" tcp dport 853 reject', t)
        self.assertNotIn('iifname "awg0" ip daddr != 10.8.2.1', t)
        self.assertNotIn('iifname { "awg0", "awgw0" } tcp dport 853', t)

    def test_one_address_old_text(self):
        # строка — все клиенты к одному адресу на 53: текст как до 1.27.0 (хэш набора у людей не меняется)
        t = self.router_rules(R)
        self.assertIn(f'iifname "eth1" ip daddr != {R} udp dport 53 dnat to {R}:53', t)
        self.assertIn('iifname "eth1" tcp dport 853 reject with tcp reset', t)

    @unittest.skipUnless(os.geteuid() == 0 and shutil.which("nft"), "nft -c — от root")
    def test_kernel_accepts(self):
        for dns_to in ({AN: (R, 53), WN: (R, 10053)}, {WN: (R, 10053)}):
            text = self.router_rules(dns_to)
            p = subprocess.run(["nft", "-c", "-f", "-"], input=text, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)


class TargetsTest(Live):
    """Engine.dns_targets: кого перехватывать — по «DNS на сервере» каждого протокола."""

    def setUp(self):
        super().setUp()
        self.e = tr.eng()

    def test_router(self):
        t = router()
        self.assertEqual(self.e.dns_targets(t, both()), {AN: (R, 53), WN: (R, 10053)})
        self.assertEqual(self.e.dns_targets(t, tr.st(panel_dns=True)), {AN: (R, 53)})
        self.assertEqual(self.e.dns_targets(t, tr.st(wg={"panel_dns": True})), {WN: (R, 10053)})
        self.assertIsNone(self.e.dns_targets(t, tr.st()))
        # WireGuard выключен (его подсети нет): у всех оставшихся один адрес и 53 — прежний текст одной строкой
        self.assertEqual(self.e.dns_targets(router(wg=False), both()), R)

    def test_host(self):
        h = tda.host()
        e = tda.eng()
        self.assertEqual(e.dns_targets(h, both()), {"awg0": "10.8.1.1", W: "10.8.2.1"})
        self.assertEqual(e.dns_targets(h, tr.st(wg={"panel_dns": True})), {W: "10.8.2.1"})
        self.assertEqual(e.dns_targets(h, tr.st(panel_dns=True)), {"awg0": "10.8.1.1"})


class GuardTest(unittest.TestCase):
    """Страж входа ведёт порт 53 своих клиентов к программе своего протокола; у протокола без «DNS на сервере» — нет."""
    setUp = tw.WgGuardTest.setUp
    live = tw.WgGuardTest.live

    def awg_file(self):
        return self.t.server.files["/opt/amnezia/awg/awgr-guard-awg0.nft"]

    def test_each_input_to_its_program(self):
        self.e._sync_guard(self.t, both())
        self.assertIn(f"dnat to {R}:53", self.awg_file())
        self.assertIn(f"dnat to {R}:10053", self.wg.files[tw.GUARD_WG])
        self.assertIn(f"dnat to {R}:10053", self.live())

    def test_only_awg(self):
        self.e._sync_guard(self.t, tr.st(panel_dns=True))
        self.assertIn(f"dnat to {R}:53", self.awg_file())
        self.assertNotIn("dnat to", self.wg.files[tw.GUARD_WG])

    def test_only_wg(self):
        self.e._sync_guard(self.t, tr.st(wg={"panel_dns": True}))
        self.assertNotIn("dnat to", self.awg_file())
        self.assertIn(f"dnat to {R}:10053", self.wg.files[tw.GUARD_WG])

    def test_wg_file_before_its_first_start(self):
        f = self.e._wg_guard_file(self.t, tr.st(wg={"panel_dns": True}), WN)
        self.assertIn(f"dnat to {R}:10053", f)
        self.assertNotIn("dnat to", self.e._wg_guard_file(self.t, tr.st(panel_dns=True), WN))


# ========================================================================================= программы DNS
class ProgramsTest(Live):
    """Программа на протокол: свои серверы DNS и шифрование; выключили «DNS на сервере» у одного — его программа
    остановлена, программа другого — та же, без SIGHUP."""

    def setUp(self):
        super().setUp()
        self.e = tda.eng()
        self.procs = []
        for p in (mock.patch.object(dns_mod, "_trim_log"), mock.patch.object(dns_mod.time, "sleep"),
                  mock.patch("app.wginput.read_conf", return_value=awgserver.parse(tda.WG_CONF))):
            p.start()
            self.addCleanup(p.stop)

        def popen(cmd, **kw):
            p = mock.Mock(pid=2000 + len(self.procs))
            p.poll.return_value = None
            self.procs.append(p)
            return p
        po = mock.patch.object(dns_mod.subprocess, "Popen", side_effect=popen)
        po.start()
        self.addCleanup(po.stop)

    def cfg(self, name):
        with open(dns_mod.inst_path(dns_mod.DNS_CONF, name)) as f:
            return json.load(f)

    def st(self, awg=True, wg=True):
        return tr.st(panel_dns=awg, client_dns=["77.88.8.8"], panel_dns_enc="plain",
                     wg={"panel_dns": wg, "client_dns": ["9.9.9.9", "149.112.112.112"], "panel_dns_enc": "dot"})

    def test_own_servers_and_encryption_host(self):
        self.e._sync_dns(tda.host(), self.st())
        a, w = self.cfg("awg"), self.cfg("wg")
        self.assertEqual((a["upstreams"], a["encrypt"]), (["77.88.8.8"], "plain"))
        self.assertEqual((w["upstreams"], w["encrypt"]), (["9.9.9.9", "149.112.112.112"], "dot"))
        self.assertEqual((self.e.dns_view("awg")["encrypt"], self.e.dns_view("wg")["encrypt"]), ("plain", "dot"))

    def test_own_servers_router(self):
        t = router()
        self.e._sync_dns(t, self.st())
        a, w = self.cfg("awg"), self.cfg("wg")
        self.assertEqual((a["port"], a["upstreams"]), (53, ["77.88.8.8"]))
        self.assertEqual((w["port"], w["upstreams"], w["encrypt"]), (10053, ["9.9.9.9", "149.112.112.112"], "dot"))
        self.assertEqual((a["client_nets"], w["client_nets"]), ([AN], [WN]))
        # входящие к программе WireGuard — на её порт (ufw и т. п. в сети маршрутизатора)
        ports = [c.args[2] for c in self.e._input_rule.call_args_list if c.args[1] == "add"]
        self.assertIn([("udp", 10053), ("tcp", 10053)], ports)
        self.assertIn([("udp", 53), ("tcp", 53)], ports)
        # в конфигах — адрес сервера протокола в VPN, а не адрес маршрутизатора
        self.assertEqual((self.e.dns_addr("awg"), self.e.dns_addr("wg")), ("10.8.1.0", "10.8.2.1"))

    def test_off_for_one_keeps_the_other(self):
        for t in (tda.host(), router()):
            self.e.dns_procs.clear()
            self.e.dns_states.clear()
            self.e._dns_retry = {}
            self.e._sync_dns(t, self.st())
            awg, wg = self.e.dns_procs["awg"].proc, self.e.dns_procs["wg"].proc
            self.e._sync_dns(t, self.st(wg=False))
            self.assertEqual(list(self.e.dns_procs), ["awg"])
            wg.terminate.assert_called()
            awg.send_signal.assert_not_called()
            self.assertIsNone(self.e.dns_view("wg"))
            self.e._sync_dns(t, self.st(awg=False, wg=True))
            self.assertEqual(list(self.e.dns_procs), ["wg"])
            awg.terminate.assert_called()

    def test_wg_settings_do_not_touch_awg(self):
        t = router()
        self.e._sync_dns(t, self.st())
        awg = self.e.dns_procs["awg"].proc
        st = self.st()
        st["settings"]["wg"]["client_dns"] = ["8.8.8.8"]
        self.e._sync_dns(t, st)
        awg.send_signal.assert_not_called()
        self.e.dns_procs["wg"].proc.send_signal.assert_called()                 # перечитать: серверы сменились
        self.assertEqual(self.cfg("wg")["upstreams"], ["8.8.8.8"])

    def test_all_off_stops_and_closes_every_port(self):
        t = router()
        self.e._sync_dns(t, self.st())
        self.e._sync_dns(t, self.st(awg=False, wg=False))
        self.assertEqual(self.e.dns_procs, {})
        dele = [c.args[2] for c in self.e._input_rule.call_args_list if c.args[1] == "del"][-1]
        self.assertIn(("udp", 10053), dele)
        self.assertIn(("tcp", 53), dele)

    def test_only_off_protocol_has_it_no_error(self):
        """«DNS на сервере» только у выключенного WireGuard — отвечать некому, это не ошибка «нет адреса»."""
        self.e._sync_dns(tda.host(wg_net=None), tr.st(wg={"panel_dns": True, "on": False}))
        self.assertEqual(self.e.dns_procs, {})
        self.assertIsNone(self.e.dns_state)

    def test_wg_program_skips_router_address(self):
        """Программа WireGuard на 10053 не спрашивает адрес маршрутизатора: там на 53 — программа AmneziaWG."""
        self.e._sync_dns(router(), self.st())
        self.assertIn(R, self.cfg("wg")["self"])
        self.assertNotIn(R, self.cfg("awg").get("self", []))
        self.assertIn("10.8.2.1", self.cfg("awg")["self"])                     # и адреса серверов в VPN

    def test_routes_per_protocol_servers(self):
        """Путь DNS «Блокировать» (#65) — к серверам DNS протокола: у каждой программы свои."""
        e = td.engine()
        st = td.state(rules=[{"lists": ["cf"], "outbound": "up:de"}, {"lists": ["q"], "outbound": "up:nl"}],
                      servers=("1.1.1.1",), settings={"wg": {"client_dns": ["9.9.9.9"]}})
        with mock.patch.object(config, "DRY_RUN", False):
            self.assertEqual(e.dns_routes(st, "awg")[0], td.mark(1))
            self.assertEqual(e.dns_routes(st, "wg")[0], td.mark(2))


class DnsproxySelfTest(unittest.TestCase):
    """dnsproxy.py на своём порту: свой адрес на 53 — не он (там программа AmneziaWG), но self — всегда «не спрашивать»."""

    def test_self_on_other_port(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        p = tda.DnsproxyTest.proxy(None, d, {"listen": R, "port": 10053, "self": [R, "10.8.1.0"]})
        self.assertEqual(p.self_addrs, {R, "10.8.1.0"})
        self.assertIsNone(p.self_addr)
        sent = []

        async def udp(out, srv, mark):
            sent.append(srv)
            return None
        p._udp = udp
        from tests.test_v126_l import q_msg
        m = q_msg("ya.ru")
        self.assertIsNone(asyncio.run(p._ask(m, dnsproxy.parse_query(m), 0, False, (), R)))
        self.assertEqual(sent, [])


# ==================================================================================== конфиги и API
class ConfigTest(unittest.TestCase):
    """Конфиг клиента WireGuard — со своим DNS; новые конфиги нужны, когда его DNS сменился, а «DNS на сервере» выключен."""

    def profile(self, st, live=None):
        sm, e = tp1.manager({})
        e.dns_addr = lambda p: live
        with mock.patch.object(sm, "server_pub", return_value="PUB"):
            return sm.profile(st, awgserver.parse(tw.WG_CONF), None, "wg").dns

    def test_wg_dns_from_its_section(self):
        st = {"settings": {"client_dns": ["77.88.8.8"], "panel_dns": True,
                           "wg": {"client_dns": ["9.9.9.9", "149.112.112.112"]}}, "chost": {}}
        self.assertEqual(self.profile(st), ["9.9.9.9", "149.112.112.112"])       # у WireGuard «DNS на сервере» выключен
        st["settings"]["wg"]["panel_dns"] = True
        self.assertEqual(self.profile(st, "10.8.2.1"), ["10.8.2.1", "9.9.9.9"])
        st["settings"]["panel_dns"] = False
        self.assertEqual(self.profile(st, "10.8.2.1"), ["10.8.2.1", "9.9.9.9"])

    def manager(self, wg):
        state = {"settings": {"client_host": "203.0.113.5", "wg": wg}, "chost": {}, "routing": {}, "upstreams": []}
        sm, e = tp1.manager(state, mock.Mock(kind="demo", exists=True))
        e.dns_addr = lambda p: None
        return sm, state

    def test_new_configs_only_without_dns_on_the_server(self):
        sm, _ = self.manager({"client_dns": ["9.9.9.9"]})
        self.assertTrue(sm.update_wg({"client_dns": "1.1.1.1"})["configs"])
        sm, _ = self.manager({"client_dns": ["9.9.9.9"], "panel_dns": True})
        self.assertFalse(sm.update_wg({"client_dns": "1.1.1.1"})["configs"])      # перехват — и у прежних конфигов
        self.assertTrue(sm.update_wg({"panel_dns": False})["configs"])          # выключили — нужны
        sm, _ = self.manager({"client_dns": ["9.9.9.9"]})
        self.assertFalse(sm.update_wg({"panel_dns": True})["configs"])          # включили — не нужны


class ViewTest(unittest.TestCase):
    """«Сервер»: у каждого протокола своя программа DNS на сервере (состояние, «не отвечают напрямую»)."""

    def test_by_proto(self):
        e = Engine.__new__(Engine)
        e.dns_states.update({"awg": {"state": "on", "listen": R, "addr": "10.8.1.0", "protos": ["awg"]},
                             "wg": {"state": "on", "listen": R, "port": 10053, "addr": "10.8.2.1", "protos": ["wg"]}})
        with mock.patch.object(e, "_dns_view_of", side_effect=lambda n, s: {**s, "direct_down": n == "wg"}):
            self.assertFalse(e.dns_view("awg").get("direct_down"))
            self.assertTrue(e.dns_view("wg")["direct_down"])
            self.assertEqual(e.dns_view()["by_proto"]["wg"]["port"], 10053)
        self.assertIsNone(Engine.__new__(Engine).dns_view("wg"))
        self.assertEqual(sorted(e.dns_listen()), sorted([R, "10.8.1.0", "10.8.2.1"]))

    def test_server_tab_per_protocol(self):
        from app import users
        code = UiTest.read(self, "app", "users.py")
        self.assertIn('"panel_dns_state": self._dns_view("awg")', code)
        self.assertIn('"panel_dns_state": self._dns_view("wg")', code)
        sm, e = tp1.manager({})
        e.dns_view = lambda p=None: {"proto": p}
        self.assertEqual(sm._dns_view("wg"), {"proto": "wg"})
        self.assertIsInstance(sm, users.ServerManager)

    def test_state_map(self):
        e = Engine.__new__(Engine)
        e.target = router()
        self.assertEqual(e.pdns_view(tr.st(panel_dns=True)), {"awg": True, "wg": False})
        e.target = router(wg=False)
        self.assertEqual(e.pdns_view(tr.st(panel_dns=True)), {"awg": True})
        self.assertIn('"panel_dns": engine.pdns_view(st)', UiTest.read(self, "app", "api", "state.py"))

    def test_rule_dns_self_refused(self):
        """Свой DNS правила с адресом сервера в VPN (режим контейнера) — отказ: это адрес DNS на сервере."""
        rules = [{"lists": ["ru"], "outbound": "direct", "dns": ["10.8.2.1"], "enabled": True, "comment": ""}]
        st = {"lists": [{"id": "ru", "kind": "domains"}], "upstreams": [], "settings": {}, "routing": {"rules": []}}
        with self.assertRaises(HTTPError) as c:
            checks.rules(st, rules, [R, "10.8.1.0", "10.8.2.1"], lambda names, out: {})
        self.assertIn("err.rule_dns_self", str(c.exception.args) + str(getattr(c.exception, "body", "")))


class RouteCheckTest(td.Base):
    """«Проверка маршрута» — путём DNS клиента по серверам DNS его протокола."""

    def test_wg_client_wg_servers(self):
        e = td.engine(clients=[(td.PK, "10.8.2.5")])
        e.clients[0]["proto"] = "wg"
        st = td.state(rules=[{"lists": ["cf"], "outbound": "up:de"}, {"lists": ["q"], "outbound": "up:nl"}],
                      servers=("1.1.1.1",), settings={"wg": {"client_dns": ["9.9.9.9"]}})
        e.store = mock.Mock(snapshot=lambda: st)
        e.target = mock.Mock(exists=True, pid=7)
        with mock.patch.object(Engine, "dns_via_mark", return_value=["203.0.113.9"]) as via:
            self.assertEqual(e.resolve_name(td.PK, "example.com"), ("203.0.113.9", "up:nl"))
            self.assertEqual(via.call_args[0][1], nftgen.mark_for(2))
            e.clients[0]["proto"] = "awg"
            self.assertEqual(e.resolve_name(td.PK, "example.com"), ("203.0.113.9", "up:de"))


# ========================================================================================== интерфейс
class UiTest(unittest.TestCase):
    def read(self, *p):
        with open(os.path.join(ROOT, *p)) as f:
            return f.read()

    def test_rule_hint_names_protocols_without_it(self):
        js = self.read("app", "static", "js", "routing.js")
        self.assertIn('<span class="hint">${esc(dnsHint())}</span>', js)
        self.assertIn('t("re.dns_off_proto", { proto: off.map((p) => PROTO_TITLE[p] || p).join(sep("list")) })', js)
        core = self.read("app", "static", "js", "core.js")
        self.assertIn("function pdnsOff() { return Object.entries(pdnsMap()).filter(([, on]) => !on)", core)
        self.assertIn('"re.dns_off_proto"', self.read("app", "static", "i18n.js"))

    def test_apply_for_turns_it_on_everywhere(self):
        js = self.read("app", "static", "js", "routing.js")
        self.assertIn("for (const p of Object.keys(PROTO_TITLE)) {", js)
        self.assertIn('await api("PUT", "server", body);', js)


class TeardownTest(unittest.TestCase):
    """«Вернуть всё напрямую» в маршрутизаторе снимает входящие и к портам программ других протоколов (10053)."""

    def test_every_port(self):
        from tests import test_v121f
        o = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
        o.setUp()
        self.addCleanup(o.doCleanups)
        o.t.kind = "router"
        o.e.target = o.t
        with mock.patch.object(o.e, "_drop_hold"), mock.patch.object(o.e, "_clear_shaping"), \
                mock.patch.object(o.e, "_input_rule") as ir, mock.patch.object(routernet, "restore_ruleset",
                                                                              return_value=""):
            o.e.teardown()
        dele = [x for c in ir.call_args_list if c.args[1] == "del" and len(c.args) > 2 for x in c.args[2]]
        self.assertIn(("udp", 10053), dele)
        self.assertIn(("tcp", 53), dele)


class PortsTest(unittest.TestCase):
    def test_ports(self):
        self.assertEqual([dns_mod.dns_port(p, True) for p in ("awg", "wg")], [53, 10053])
        self.assertEqual([dns_mod.dns_port(p, False) for p in ("awg", "wg")], [53, 53])

    def test_guard_text(self):
        f = routernet.guard_ruleset(W, LAY, WN, R, dns_port=10053, input_ip=LAY["wg"])
        self.assertIn(f'iifname "{W}" meta l4proto {{ tcp, udp }} th dport 53 dnat to {R}:10053', f)


if __name__ == "__main__":
    unittest.main()

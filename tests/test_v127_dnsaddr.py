"""1.27.0, этап 2.3 (часть 1в): у каждого протокола свой адрес DNS на сервере и посредника правил по доменам в режиме хоста
(владелец 2026-12-07 08:46: «оба протокола не зависимы друг от друга должны быть»). С этапа 2.4, части 2б, DNS на сервере
— одна программа на все протоколы (владелец 2026-12-10 12:29): в режиме хоста она слушает адрес сервера каждого включённого
протокола (awg0 — AmneziaWG, awgw0 — WireGuard), посредник — один, слушает оба; перехват DNS и перенаправление в посредника
— с каждого интерфейса к своему адресу; в конфиге клиента WireGuard — адрес awgw0; выключатель одного протокола меняет у
программы только набор адресов — без перезапуска, клиенты другого ничего не замечают. Каждая защита — тестом, который
краснеет при её поломке (проверено ломкой: скрипт вне репозитория)."""
import asyncio
import json
import os
import shutil
import signal
import socket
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

from app import awgserver, checks, config, dnsproxy, nftgen, sniproxy, system, users  # noqa: E402
from app.engine import common as engine_common  # noqa: E402
from app.engine import dns as dns_mod  # noqa: E402
from app.engine import sni as sni_mod  # noqa: E402
from app.web import HTTPError  # noqa: E402

import test_v127_router as tr  # noqa: E402

W = config.WG_IFACE
AWG_CONF = "[Interface]\nAddress = 10.8.1.1/24\nListenPort = 51820\nPrivateKey = x\n"
WG_CONF = "[Interface]\nAddress = 10.8.2.1/24\nListenPort = 51821\nPrivateKey = y\n"
GP = {"rules": [], "default": "direct", "domain": []}


class Files:
    """Файлы сервера на диске (как system.WgFiles): конфиг читается при любом состоянии службы."""

    def __init__(self, text):
        self.conf_path, self.text = "/x/awgw0.conf", text

    def read_file(self, p):
        return self.text if p == self.conf_path else None


def host(awg_off=False, wg_net="10.8.2.0/24", live=("awg0", "awgw0"), awg_conf=AWG_CONF, wg_conf=WG_CONF):
    """Цель режима хоста: адреса живых интерфейсов — live; конфиги серверов — на диске."""
    h = system.HostTarget("awg0")
    h.exists = True
    h.pid = 1
    h.wg_net = wg_net
    h.wg_files = Files(wg_conf) if wg_net else None
    if awg_off:
        h.awg_off_srv = system.AwgOff("host", "awg0", h.conf_path, "host", lambda p: None)
    addrs = {"awg0": "10.8.1.1", W: "10.8.2.1"}

    def ns(cmd, **kw):
        h.calls.append(list(cmd))
        if cmd[:3] == ["ip", "-j", "-4"]:
            ip = addrs.get(cmd[-1]) if cmd[-1] in live else None
            return tr.cp(json.dumps([{"addr_info": [{"family": "inet", "local": ip, "prefixlen": 24}]}] if ip else []))
        return tr.cp()
    h.calls = []
    h.ns = h.native = ns
    h.read_file = lambda p: awg_conf if p == h.conf_path else None
    if awg_off:
        h.awg_off_srv.read_file = h.read_file
    return h


def eng():
    e = tr.eng()
    e._input_rule = mock.Mock()
    e.dns_routes = mock.Mock(return_value=({"mark": 0, "tcp": False},
                                           {"10.8.1.5": {"mark": 7, "tcp": False}, "10.8.2.5": {"mark": 9, "tcp": False}}))
    e.dns_domains = mock.Mock(return_value={"lists": {}, "policies": {},
                                            "clients": {"10.8.1.5": "p_c1", "10.8.2.5": "p_c2"}})
    return e


class LiveData(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(config, "DRY_RUN", False)
        p.start()
        self.addCleanup(p.stop)
        os.makedirs(engine_common.RUN_DIR, exist_ok=True)
        os.makedirs(engine_common.LOG_DIR, exist_ok=True)


# ==================================================================================== где слушать
class ListenAddrsTest(LiveData):
    """Режим хоста: адрес у каждого включённого протокола; нет живого интерфейса — из конфига сервера на диске
    (программы слушают его заранее, IP_FREEBIND); выключенного и закрытого — нет. Режим контейнера — один, как был."""

    def test_both(self):
        self.assertEqual(eng().listen_addrs(host()),
                         [("awg", "10.8.1.1", "10.8.1.0/24"), ("wg", "10.8.2.1", "10.8.2.0/24")])

    def test_from_conf_before_the_service(self):
        """Служба ещё не запущена (включили, перезапуск): адрес — из её конфига, а не «негде слушать»."""
        self.assertEqual(eng().listen_addrs(host(live=("awg0",))),
                         [("awg", "10.8.1.1", "10.8.1.0/24"), ("wg", "10.8.2.1", "10.8.2.0/24")])
        self.assertEqual(eng().listen_addrs(host(live=())),
                         [("awg", "10.8.1.1", "10.8.1.0/24"), ("wg", "10.8.2.1", "10.8.2.0/24")])

    def test_awg_off_wg_on(self):
        self.assertEqual(eng().listen_addrs(host(awg_off=True)), [("wg", "10.8.2.1", "10.8.2.0/24")])

    def test_wg_off(self):
        self.assertEqual(eng().listen_addrs(host(wg_net=None)), [("awg", "10.8.1.1", "10.8.1.0/24")])

    def test_both_off(self):
        self.assertEqual(eng().listen_addrs(host(awg_off=True, wg_net=None)), [])

    def test_container_mode_unchanged(self):
        e = eng()
        e.tunnel_addr = lambda tg: (tr.LAY["router"], "10.8.1.0/24")
        t = mock.Mock(kind="router")
        self.assertEqual(e.listen_addrs(t), [("awg", tr.LAY["router"], "10.8.1.0/24")])

    def test_plan_host_one_program(self):
        """Одна программа на все протоколы (этап 2.4, часть 2б): адреса всех включённых серверов и их подсети; адрес в
        конфигах протокола — адрес его сервера."""
        e = eng()
        self.assertEqual(e.dns_plan(host()), {"listen": ["10.8.1.1", "10.8.2.1"], "nets": ["10.8.1.0/24", "10.8.2.0/24"],
                                              "addrs": {"awg": "10.8.1.1", "wg": "10.8.2.1"}})
        self.assertEqual(e.dns_plan(host(awg_off=True)), {"listen": ["10.8.2.1"], "nets": ["10.8.2.0/24"],
                                                          "addrs": {"wg": "10.8.2.1"}})
        self.assertIsNone(e.dns_plan(host(awg_off=True, wg_net=None)))
        self.assertIsNone(e.dns_plan(host(), tr.st(panel_dns=False)))          # «DNS на сервере» выключен — у всех
        self.assertIsNotNone(e.dns_plan(host(), tr.st(panel_dns=True)))

    def test_plan_router_one_program(self):
        """Режим контейнера: одна программа в маршрутизаторе на его адресе в связи, порт 53, подсети всех входов; в конфигах
        — адрес сервера протокола в VPN."""
        e = eng()
        e._vpn_addr = lambda tg, p: {"awg": "10.8.1.0", "wg": "10.8.2.1"}[p]
        t = mock.Mock(kind="router", link=dict(tr.LAY))
        with mock.patch.object(system, "client_groups", return_value=[("awg", "net", "10.8.1.0/24"),
                                                                      ("wg", "net", "10.8.2.0/24")]):
            plan = e.dns_plan(t)
        self.assertEqual(plan, {"listen": [tr.LAY["router"]], "nets": ["10.8.1.0/24", "10.8.2.0/24"],
                                "addrs": {"awg": "10.8.1.0", "wg": "10.8.2.1"}})
        with mock.patch.object(system, "client_groups", return_value=[]):
            self.assertIsNone(e.dns_plan(t))                                    # входов нет — отвечать некому

    def test_selfs_every_protocol_even_off(self):
        """Адреса DNS на сервере всех протоколов — и выключенного (из конфига): выключатель одного не меняет настроек
        программы другого."""
        e = eng()
        with mock.patch("app.wginput.read_conf", return_value=awgserver.parse(WG_CONF)):
            h = host(wg_net=None)
            self.assertEqual(e.dns_selfs(h, e.dns_plan(h)), ["10.8.1.1", "10.8.2.1"])
            h = host(awg_off=True)
            self.assertEqual(e.dns_selfs(h, e.dns_plan(h)), ["10.8.1.1", "10.8.2.1"])


# =================================================================================== программа DNS
class DnsProgramsTest(LiveData):
    """DNS на сервере — одна программа на все протоколы (этап 2.4, часть 2б): режим хоста — на адресах всех включённых
    серверов; выключатель одного протокола — только набор адресов (SIGHUP, у dnsproxy — без сброса остального): ни
    перезапуска, ни нового ключа программы."""

    def setUp(self):
        super().setUp()
        self.e = eng()
        self.procs = []
        rc = mock.patch.object(dns_mod, "_trim_log")
        rc.start()
        self.addCleanup(rc.stop)
        sl = mock.patch.object(dns_mod.time, "sleep")
        sl.start()
        self.addCleanup(sl.stop)
        wg = mock.patch("app.wginput.read_conf", return_value=awgserver.parse(WG_CONF))
        wg.start()
        self.addCleanup(wg.stop)

        def popen(cmd, **kw):
            p = mock.Mock(pid=1000 + len(self.procs))
            p.poll.return_value = None
            p.conf = cmd[-1]
            self.procs.append(p)
            return p
        po = mock.patch.object(dns_mod.subprocess, "Popen", side_effect=popen)
        po.start()
        self.addCleanup(po.stop)

    def sync(self, t, **s):
        self.e._sync_dns(t, tr.st(panel_dns=True, **s))

    def cfg(self):
        with open(dns_mod.DNS_CONF) as f:
            return json.load(f)

    def test_one_program_on_every_address(self):
        self.sync(host())
        self.assertEqual(list(self.e.dns_procs), [dns_mod.NAME])
        self.assertEqual(len(self.procs), 1)
        c = self.cfg()
        self.assertEqual((c["listen"], c["port"], c["client_nets"]), (["10.8.1.1", "10.8.2.1"], 53,
                                                                     ["10.8.1.0/24", "10.8.2.0/24"]))
        self.assertEqual(c["self"], ["10.8.1.1", "10.8.2.1"])
        # пути и клиенты правил по доменам — у всех клиентов, одна программа
        self.assertEqual(sorted(c["routes"]), ["10.8.1.5", "10.8.2.5"])
        self.assertEqual(sorted(c["dom"]["clients"]), ["10.8.1.5", "10.8.2.5"])
        self.assertEqual(c["stats"], dns_mod.DNS_STATS)
        self.assertEqual((self.e.dns_addr("awg"), self.e.dns_addr("wg")), ("10.8.1.1", "10.8.2.1"))
        self.assertEqual(sorted(self.e.dns_listen()), ["10.8.1.1", "10.8.2.1"])
        self.e._input_rule.assert_called_with(mock.ANY, "add", [("udp", 53), ("tcp", 53)])

    def test_switch_changes_only_the_addresses(self):
        """Выключили AmneziaWG — та же программа, SIGHUP; новые настройки отличаются только тем, где и кому отвечать
        (dnsproxy.listen_only — без сброса путей, серверов и соединений). Включили — снова оба адреса, тот же процесс."""
        self.sync(host())
        proc = self.e.dns.proc
        before = self.cfg()
        self.sync(host(awg_off=True))
        self.assertIs(self.e.dns.proc, proc)
        proc.terminate.assert_not_called()
        proc.send_signal.assert_called_once_with(signal.SIGHUP)
        after = self.cfg()
        self.assertEqual((after["listen"], after["client_nets"]), (["10.8.2.1"], ["10.8.2.0/24"]))
        self.assertTrue(dnsproxy.listen_only(before, after))
        self.assertIsNone(self.e.dns_addr("awg"))
        self.assertEqual(self.e.dns_addr("wg"), "10.8.2.1")
        self.sync(host())
        self.assertIs(self.e.dns.proc, proc)
        self.assertEqual(self.cfg()["listen"], ["10.8.1.1", "10.8.2.1"])
        self.assertTrue(dnsproxy.listen_only(after, self.cfg()))
        self.sync(host(wg_net=None))                              # и WireGuard
        self.assertIs(self.e.dns.proc, proc)
        self.assertEqual(self.cfg()["listen"], ["10.8.1.1"])
        self.assertEqual(len(self.procs), 1)

    def test_crash_restarts_it(self):
        self.sync(host())
        proc = self.e.dns.proc
        proc.poll.return_value = 1
        self.e._dns_retry = 0.0
        self.sync(host())
        self.assertIsNot(self.e.dns.proc, proc)

    def test_off_stops_it(self):
        self.sync(host())
        proc = self.e.dns.proc
        self.e._sync_dns(host(), tr.st(panel_dns=False))
        self.assertEqual(self.e.dns_procs, {})
        proc.terminate.assert_called()
        self.assertIsNone(self.e.dns_state)
        self.assertEqual(self.e._input_rule.call_args.args[1:], ("del", [("udp", 53), ("tcp", 53)]))

    def test_off_and_on_starts_at_once(self):
        """Выключили и включили в ту же минуту — программа запускается сразу: пауза 60 с — только после падения (иначе перехват
        стоял бы без программы — имена у клиентов не разбирались до минуты; так было и в 1.26.0, сетевой тест части 2б)."""
        self.sync(host())
        self.e._sync_dns(host(), tr.st(panel_dns=False))
        self.sync(host())
        self.assertEqual(len(self.procs), 2)
        self.assertEqual(list(self.e.dns_procs), [dns_mod.NAME])
        self.assertIs(self.e.dns.proc, self.procs[-1])

    def test_all_servers_off_no_error(self):
        """«DNS на сервере» включён, а оба сервера выключены — отвечать некому, это не ошибка «нет адреса»."""
        self.e._sync_dns(host(awg_off=True, wg_net=None), tr.st(panel_dns=True, wg={"on": False}))
        self.assertEqual(self.e.dns_procs, {})
        self.assertIsNone(self.e.dns_state)

    def test_container_one_program(self):
        """Режим контейнера: одна программа в маршрутизаторе на его адресе, порт 53, клиенты всех входов; в конфигах —
        адрес сервера протокола в VPN; входящие — только к 53."""
        e = self.e
        e._vpn_addr = lambda tg, p: {"awg": "10.8.1.0", "wg": "10.8.2.1"}[p]
        t = mock.Mock(kind="router", key="r", pid=5, iface="eth1", link=dict(tr.LAY))
        with mock.patch.object(system, "client_groups", return_value=[("awg", "net", "10.8.1.0/24"),
                                                                      ("wg", "net", "10.8.2.0/24")]):
            self.sync(t)
        self.assertEqual(list(e.dns_procs), [dns_mod.NAME])
        c = self.cfg()
        self.assertEqual((c["listen"], c["port"], c["client_nets"]), ([tr.LAY["router"]], 53,
                                                                     ["10.8.1.0/24", "10.8.2.0/24"]))
        self.assertEqual(sorted(c["routes"]), ["10.8.1.5", "10.8.2.5"])
        self.assertIn("10.8.2.1", c["self"])                                  # адреса серверов в VPN — не спрашивать
        self.assertEqual((e.dns_addr("awg"), e.dns_addr("wg")), ("10.8.1.0", "10.8.2.1"))
        self.assertEqual(sorted(e.dns_listen()), sorted([tr.LAY["router"], "10.8.1.0", "10.8.2.1"]))
        ports = {x for c_ in e._input_rule.call_args_list if len(c_.args) > 2 for x in c_.args[2]}
        self.assertEqual(ports, {("udp", 53), ("tcp", 53)})
        # выключили WireGuard: та же программа, только подсети (SIGHUP)
        proc = e.dns.proc
        with mock.patch.object(system, "client_groups", return_value=[("awg", "net", "10.8.1.0/24")]):
            self.sync(t)
        self.assertIs(e.dns.proc, proc)
        self.assertEqual(self.cfg()["client_nets"], ["10.8.1.0/24"])

    def test_view(self):
        e = self.e
        e.dns_state = {"state": "on", "listen": "10.8.1.1", "listens": ["10.8.1.1", "10.8.2.1"],
                       "addrs": {"awg": "10.8.1.1", "wg": "10.8.2.1"}}
        with mock.patch.object(e, "_dns_view_of", side_effect=lambda s: {**s, "queries": 5, "direct_down": True}):
            v = e.dns_view()
        self.assertEqual((v["listen"], v["queries"], v["direct_down"]), ("10.8.1.1", 5, True))
        self.assertNotIn("by_proto", v)
        e.dns_state = None
        self.assertIsNone(e.dns_view())


# ============================================================================================ правила
class RulesTest(LiveData):
    """Перехват DNS и посредник — с каждого интерфейса к своему адресу, никогда к адресу другого протокола."""

    def gen(self, **kw):
        return nftgen.generate(["awg0", W], {}, [], GP, {}, kw.pop("sniff_port", None), **kw)

    def test_dns_to_own_address(self):
        t = self.gen(dns_to={"awg0": "10.8.1.1", W: "10.8.2.1"})
        self.assertIn('iifname "awg0" udp dport 53 dnat to 10.8.1.1:53', t)
        self.assertIn('iifname "awgw0" udp dport 53 dnat to 10.8.2.1:53', t)
        self.assertIn('iifname "awgw0" tcp dport 53 dnat to 10.8.2.1:53', t)
        self.assertNotRegex(t, r'iifname "awgw0" (udp|tcp) dport 53 dnat to 10\.8\.1\.1')
        # старый конфиг WireGuard с адресом awg0 — перехватом к адресу WireGuard; 853 — у обоих
        self.assertIn('iifname { "awg0", "awgw0" } tcp dport 853 reject', t)

    def test_interface_without_address_still_caught(self):
        # адреса программы WireGuard ещё нет (None) — его клиентов к известному, а не мимо перехвата; одной строкой на оба
        t = self.gen(dns_to={"awg0": "10.8.1.1", W: None})
        self.assertIn('udp dport 53 dnat to 10.8.1.1:53', t)
        self.assertNotIn('iifname "awg0" udp dport 53', t)
        self.assertIn('iifname { "awg0", "awgw0" } udp dport 53', t)
        # интерфейса нет в словаре — тоже к известному (один DNS на все протоколы, этап 2.4, часть 2б: «DNS на сервере»
        # включён — перехват у всех клиентов, мимо него запрос не уйдёт), 853 — у всех
        t = self.gen(dns_to={"awg0": "10.8.1.1"})
        self.assertIn(f'iifname {{ "awg0", "{W}" }} udp dport 53 dnat to 10.8.1.1:53', t)
        self.assertIn(f'iifname {{ "awg0", "{W}" }} tcp dport 853 reject', t)

    def test_same_address_old_text(self):
        self.assertEqual(self.gen(dns_to={"awg0": "10.8.1.1", W: "10.8.1.1"}), self.gen(dns_to="10.8.1.1"))
        one = nftgen.generate("awg0", {}, [], GP, {}, None, dns_to={"awg0": "10.8.1.1"})
        self.assertEqual(one, nftgen.generate("awg0", {}, [], GP, {}, None, dns_to="10.8.1.1"))

    def test_handler_redirect_on_each(self):
        gp = {"rules": [], "default": "direct", "domain": [[["d"], "direct"]]}
        t = nftgen.generate(["awg0", W], {}, [], gp, {}, 10443, slots={})
        self.assertIn('iifname "awg0" meta mark 0xd000 meta l4proto tcp redirect to :10443', t)
        self.assertIn('iifname "awgw0" meta mark 0xd000 meta l4proto tcp redirect to :10443', t)
        self.assertNotIn("dnat to 10.8.1.1:10443", t)

    @unittest.skipUnless(os.geteuid() == 0 and shutil.which("nft") and shutil.which("unshare"), "nft -c as root")
    def test_kernel_accepts(self):
        gp = {"rules": [], "default": "direct", "domain": [[["d"], "direct"]]}
        for text in (nftgen.generate(["awg0", W], {}, [], gp, {}, 10443, slots={},
                                     dns_to={"awg0": "10.8.1.1", W: "10.8.2.1"}),):
            with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
                f.write(text)
            self.addCleanup(os.unlink, f.name)
            p = subprocess.run(["unshare", "-rn", "nft", "-c", "-f", f.name], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)

    def test_engine_passes_per_interface(self):
        e = eng()
        e._policies = mock.Mock(return_value=(GP, {}))
        for n in ("_cidrs", "labels_on", "_up_list", "sticky_nums", "strict", "limit_rates", "docker_block"):
            setattr(e, n, mock.Mock(return_value=None if n != "_up_list" else []))
        e.labels_on.return_value = False
        e._sniff_slots, e.sni_state = {}, None
        both = tr.st(panel_dns=True)
        with mock.patch.object(nftgen, "generate", return_value="x") as g:
            e.build_ruleset(host(), both)
            self.assertEqual(g.call_args.kwargs["dns_to"], {"awg0": "10.8.1.1", W: "10.8.2.1"})
            e.build_ruleset(host(awg_off=True), both)
            self.assertEqual(g.call_args.kwargs["dns_to"], {W: "10.8.2.1"})
            e.build_ruleset(host(live=()), both)          # службы ещё не запущены — из конфигов
            self.assertEqual(g.call_args.kwargs["dns_to"], {"awg0": "10.8.1.1", W: "10.8.2.1"})
            # один «DNS на сервере» на все протоколы (этап 2.4, часть 2б): поле блока WireGuard ничего не значит
            e.build_ruleset(host(), tr.st(panel_dns=False, wg={"panel_dns": True}))
            self.assertIsNone(g.call_args.kwargs["dns_to"])
            e.build_ruleset(host(), tr.st(panel_dns=False))
            self.assertIsNone(g.call_args.kwargs["dns_to"])


# ============================================================================================ посредник
class HandlerTest(LiveData):
    """Посредник — один, слушает адрес каждого протокола; смена набора адресов (выключатель) — SIGHUP, а не перезапуск."""

    def setUp(self):
        super().setUp()
        self.e = eng()
        layout = ({"p_global": {"domain": [[["d"], "direct"]], "rules": [], "default": "direct", "mark": 1}}, {})
        mock.patch.object(nftgen, "layout", return_value=layout).start()
        mock.patch.object(nftgen, "sniff_marks", return_value={"p_global": 0xd000}).start()
        mock.patch.object(sni_mod, "_trim_log").start()
        mock.patch.object(sni_mod.time, "sleep").start()
        self.addCleanup(mock.patch.stopall)
        self.e._policies = mock.Mock(return_value=(GP, {}))
        self.e._up_list = mock.Mock(return_value=[])
        self.e.sticky_nums = mock.Mock(return_value=frozenset())
        self.e._sniff_slots, self.e.sni, self.e.sni_state = {}, None, None
        self.e._sni_retry, self.e._sni_shared_devs = 0.0, set()
        self.e.labels_on = mock.Mock(return_value=False)
        self.e._sni_target = mock.Mock(return_value={"mark": 0})
        self.e._quic_mark = mock.Mock(return_value=0)
        self.procs = []

        def popen(cmd, **kw):
            p = mock.Mock(pid=2000 + len(self.procs))
            p.poll.return_value = None
            self.procs.append(p)
            return p
        mock.patch.object(sni_mod.subprocess, "Popen", side_effect=popen).start()

    def cfg(self):
        with open(sni_mod.SNI_CONF) as f:
            return json.load(f)

    def test_listens_on_each_and_survives_the_switch(self):
        st = tr.st()
        self.assertEqual(self.e._sync_sni(host(), st), config.SNI_PROXY_PORT)
        c = self.cfg()
        self.assertEqual(c["listen"], ["10.8.1.1", "10.8.2.1"])
        self.assertEqual(c["client_nets"], ["10.8.1.0/24", "10.8.2.0/24"])
        proc = self.e.sni.proc
        self.e._sync_sni(host(awg_off=True), st)                  # AmneziaWG выключили
        self.assertIs(self.e.sni.proc, proc)                       # тот же процесс — только SIGHUP
        proc.send_signal.assert_called_with(signal.SIGHUP)
        proc.terminate.assert_not_called()
        c = self.cfg()
        self.assertEqual((c["listen"], c["client_nets"]), ("10.8.2.1", ["10.8.2.0/24"]))
        self.e._sync_sni(host(), st)                               # включили
        self.assertIs(self.e.sni.proc, proc)
        self.assertEqual(self.cfg()["listen"], ["10.8.1.1", "10.8.2.1"])
        self.assertEqual(self.e.sni_state["listens"], ["10.8.1.1", "10.8.2.1"])

    def test_not_started_said_once(self):
        """Посредник не запускается (порт занят часами): попытка — раз в минуту, событие — одно (решения Ч, часть 5б, Ч6.20:
        оно уходит и в Telegram); запустился и снова не запускается — ещё одно."""
        said = lambda: [c.args[1].key for c in self.e.event.call_args_list].count("ev.sni_failed")  # noqa: E731
        popen = sni_mod.subprocess.Popen
        for ok, n in ((False, 1), (False, 1), (True, 1), (False, 2)):
            popen.side_effect = lambda *a, ok=ok, **k: mock.Mock(pid=2000, **{"poll.return_value": None if ok else 1})
            self.e._sni_retry, self.e.sni = 0.0, None
            self.assertEqual(self.e._sync_sni(host(), tr.st()), config.SNI_PROXY_PORT if ok else None)
            self.assertEqual(said(), n)

    def test_nowhere_to_listen_blocks(self):
        self.assertIsNone(self.e._sync_sni(host(awg_off=True, wg_net=None), tr.st()))
        self.assertTrue(self.e._sni_wait)


class SniproxyListenersTest(unittest.TestCase):
    """sniproxy.py: несколько слушающих адресов, смена их на ходу (SIGHUP) без перезапуска — соединения на оставшемся
    адресе не рвутся; адрес, которого ещё нет на интерфейсе, слушается (IP_FREEBIND)."""

    def test_listeners_follow_the_config(self):
        from tests.test_v115 import free_port
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        port = free_port()
        p = os.path.join(d, "sni.json")

        def write(listen):
            with open(p, "w") as f:
                json.dump({"listen": listen, "port": port, "clients": "127.0.0.0/8"}, f)
        write(["127.0.0.1", "127.0.0.2"])
        s = sniproxy.Sniffer(p)

        async def run():
            with mock.patch.object(sniproxy, "log"):
                s.sync_listeners()
                self.assertEqual(sorted(s.listeners), ["127.0.0.1", "127.0.0.2"])
                c1 = socket.create_connection(("127.0.0.1", port), 1)
                c2 = socket.create_connection(("127.0.0.2", port), 1)
                await asyncio.sleep(0.1)
                write("127.0.0.2")
                s.reload()
                s.sync_listeners()
                self.assertEqual(sorted(s.listeners), ["127.0.0.2"])
                with self.assertRaises(OSError):
                    socket.create_connection(("127.0.0.1", port), 1).close()
                c3 = socket.create_connection(("127.0.0.2", port), 1)    # оставшийся адрес — не перезапускался
                write(["127.0.0.2", "10.255.254.77"])                    # адреса ещё нет на интерфейсе
                s.reload()
                s.sync_listeners()
                self.assertEqual(sorted(s.listeners), ["10.255.254.77", "127.0.0.2"])
                for c in (c1, c2, c3):
                    c.close()
                for sock, task in s.listeners.values():
                    task.cancel()
                    sock.close()
                await asyncio.sleep(0)
        asyncio.run(run())

    def test_listen_value(self):
        self.assertEqual(sniproxy.listen_addrs({"listen": "10.8.1.1"}), ["10.8.1.1"])
        self.assertEqual(sniproxy.listen_addrs({"listen": ["10.8.1.1", "10.8.2.1", "10.8.1.1"]}), ["10.8.1.1", "10.8.2.1"])
        self.assertEqual(sniproxy.listen_addrs({}), [])


class DnsproxyTest(unittest.TestCase):
    """dnsproxy.py: адреса DNS на сервере, где программа не слушает (выключенный протокол, серверы в VPN), не спрашиваются
    (общий сервер 10.8.1.1 гонял бы запрос по кругу); адрес, которого ещё нет, слушается (IP_FREEBIND)."""

    def proxy(self, d, cfg=None):
        base = {"listen": "10.8.2.1", "port": 53, "clients": "10.8.2.0/24", "upstreams": ["10.8.1.1", "1.1.1.1"],
                "default": {"mark": 0, "tcp": False}, "routes": {}, "stats": os.path.join(d, "s.json"),
                "dom": {"lists": {}, "policies": {}, "clients": {}}}
        p = os.path.join(d, "dns.json")
        with open(p, "w") as f:
            json.dump({**base, **(cfg or {})}, f)
        return dnsproxy.Proxy(p)

    def test_other_protocols_address_never_asked(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        p = self.proxy(d, {"self": ["10.8.1.1"]})
        self.assertEqual(p.self_addrs, {"10.8.2.1", "10.8.1.1"})
        sent = []

        async def udp(out, srv, mark):
            sent.append(srv)
            return None
        p._udp = udp
        from tests.test_v126_l import q_msg
        m = q_msg("ya.ru")
        self.assertIsNone(asyncio.run(p._ask(m, dnsproxy.parse_query(m), 0, False, (), "10.8.1.1")))
        self.assertEqual(sent, [])
        asyncio.run(p._ask(m, dnsproxy.parse_query(m), 0, False, (), "1.1.1.1"))
        self.assertEqual(sent, ["1.1.1.1"])

    def test_without_self_as_before(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        self.assertEqual(self.proxy(d).self_addrs, {"10.8.2.1"})

    def test_starts_on_an_address_not_yet_up(self):
        """Настоящий процесс на адресе, которого на интерфейсе нет (служба сервера ещё не подняла его): слушает, а не
        падает «Cannot assign requested address»."""
        from tests.test_v115 import free_port
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        port = free_port()
        conf = os.path.join(d, "dns.json")
        with open(conf, "w") as f:
            json.dump({"listen": "10.255.254.53", "port": port, "clients": "10.255.254.0/24", "upstreams": ["127.0.0.1"],
                       "upstream_port": 9, "default": {"mark": 0, "tcp": False}, "routes": {},
                       "stats": os.path.join(d, "s.json"),
                       "dom": {"lists": {}, "policies": {}, "clients": {}}}, f)
        proc = subprocess.Popen([sys.executable, "-I", os.path.join(ROOT, "app", "dnsproxy.py"), conf],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.addCleanup(lambda: proc.stdout.close())
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        out = b""
        for _ in range(40):
            time.sleep(0.1)
            if proc.poll() is not None:
                break
        self.assertIsNone(proc.poll(), proc.stdout.read().decode(errors="replace") if proc.poll() is not None else out)
        proc.send_signal(signal.SIGTERM)
        proc.wait(10)


# ============================================================================================ конфиги и проверки
class ConfigDnsTest(unittest.TestCase):
    """В конфиге клиента — адрес DNS на сервере своего протокола: WireGuard — awgw0 (а не awg0), AmneziaWG — awg0 и при
    выключенном (прежде — адрес WireGuard, пока AmneziaWG выключен)."""

    def mgr(self, addrs):
        e = mock.Mock()
        e.dns_addr = lambda proto: addrs.get(proto)
        e.dns_listen = lambda: list(addrs.values())
        return users.ServerManager(e)

    def test_live_per_protocol(self):
        m = self.mgr({"awg": "10.8.1.1", "wg": "10.8.2.1"})
        self.assertEqual(m._dns_live("wg"), "10.8.2.1")
        self.assertEqual(m._dns_live(), "10.8.1.1")
        self.assertEqual(m._dns_live("awg"), "10.8.1.1")

    def test_wg_profile(self):
        m = self.mgr({"awg": "10.8.1.1", "wg": "10.8.2.1"})
        m.client_host = lambda *a: "203.0.113.1"
        m.server_pub = lambda sc: "pub"
        st = {"settings": {"panel_dns": True, "client_dns": ["1.1.1.1"]}}
        prof = m.profile(st, awgserver.parse(WG_CONF), None, "wg")
        self.assertEqual(prof.dns[0], "10.8.2.1")
        m = self.mgr({"awg": "10.8.1.1"})                       # программа WireGuard ещё не запущена — из его конфига
        m.client_host, m.server_pub = (lambda *a: "203.0.113.1"), (lambda sc: "pub")
        self.assertEqual(m.profile(st, awgserver.parse(WG_CONF), None, "wg").dns[0], "10.8.2.1")

    def test_awg_profile_while_off(self):
        m = self.mgr({"wg": "10.8.2.1"})                         # AmneziaWG выключен: у него программы нет
        m.client_host, m.server_pub = (lambda *a: "203.0.113.1"), (lambda sc: "pub")
        st = {"settings": {"panel_dns": True, "client_dns": ["1.1.1.1"]}}
        self.assertEqual(m.profile(st, awgserver.parse(AWG_CONF), None).dns[0], "10.8.1.1")

    def test_rule_dns_refuses_every_address(self):
        st = {"lists": [{"id": "dz", "kind": "domains", "name": "d", "source": ""}], "upstreams": []}
        rule = {"lists": ["dz"], "outbound": "direct", "enabled": True, "dns": ["10.8.2.1"]}
        with self.assertRaises(HTTPError):
            checks.rules(st, [rule], ["10.8.1.1", "10.8.2.1"])
        checks.rules(st, [rule], ["10.8.1.1"])                  # чужой — правило со своим DNS 10.8.2.1 можно
        with self.assertRaises(HTTPError):
            checks.rules(st, [rule], "10.8.2.1")                # одна строка — как раньше


# ====================================================================== правила «до панели» вместо набора панели
class HoldRulesInPlaceTest(unittest.TestCase):
    """Таблицу панели убрали (чужой скрипт, служба nftables), и служба сервера, запущенная до следующего прохода, загрузила
    свой файл «до панели» (выходы в блок, без подмены адреса у выходов). Проход видит таблицу на месте и тот же свой текст — и
    раньше её не трогал: выходы и DNS через выход не работали до любой смены правил (стенд части 1в этапа 2.3: после
    `nft delete table` и перезапуска awg-quick@awg0 у c_postrouting не было ни одной строки). Правила «до панели» несут
    отметку, проход по ней ставит свой набор."""

    def test_marker(self):
        gp = {"rules": [], "default": "direct", "domain": []}
        hold = nftgen.generate(["awg0", W], {}, [], gp, {}, None, hold=True)
        self.assertIn(f'iifname != {{ "awg0", "awgw0" }} return comment "{nftgen.HOLD_MARK}"', hold)
        self.assertNotIn(nftgen.HOLD_MARK, nftgen.generate(["awg0", W], {}, [], gp, {}, None))
        e = eng()
        e._policies = mock.Mock(return_value=(gp, {}))
        for n in ("_cidrs", "labels_on", "_up_list", "sticky_nums", "strict", "limit_rates", "docker_block"):
            setattr(e, n, mock.Mock(return_value=None if n != "_up_list" else []))
        e.labels_on.return_value = False
        e._sniff_slots, e.sni_state = {}, None
        with mock.patch.object(nftgen, "generate", return_value="x") as g:
            e.hold_ruleset(host(), tr.st())
            self.assertIs(g.call_args.kwargs["hold"], True)
            e.build_ruleset(host(), tr.st())
            self.assertIs(g.call_args.kwargs["hold"], False)

    def test_pass_replaces_them(self):
        from tests import test_v121f
        o = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
        o.setUp()
        self.addCleanup(o.doCleanups)
        listing = {"text": "\t\tgoto p_global\n"}
        base = o.ns

        def ns(cmd, **kw):
            if cmd[:3] == ["nft", "list", "chain"] and o.table["present"]:
                return subprocess.CompletedProcess(cmd, 0, listing["text"], "")
            return base(cmd, **kw)
        o.t.ns.side_effect = ns
        o.reconcile(o.t)
        o.reconcile(o.t)
        n = len([x for x in o.log if x[0] == "nft"])
        o.reconcile(o.t)                                    # тот же текст, набор панели на месте — не ставится
        self.assertEqual(len([x for x in o.log if x[0] == "nft"]), n)
        listing["text"] = f'\t\tiifname != "awg0" return comment "{nftgen.HOLD_MARK}"\n\t\tgoto p_global\n'
        o.reconcile(o.t)                                    # в ядре — правила «до панели»: свой набор снова
        self.assertGreater(len([x for x in o.log if x[0] == "nft"]), n)


if __name__ == "__main__":
    unittest.main()

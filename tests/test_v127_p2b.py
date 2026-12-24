"""1.27.0, этап 2.4, часть 2б: один DNS на все протоколы (владелец 2026-12-10 12:29; заменяет «свой DNS у каждого
протокола» этапа 2.3, частей 1в и 2б). Одни настройки — серверы DNS, «DNS на сервере», шифрование — только в settings,
как в 1.26.0 (в блоке WireGuard их больше нет: однократная уборка store.DNS_SHARED, копия их оттуда не берёт, API
WireGuard их не пишет), и одна программа DNS на клиентов всех протоколов: режим контейнера — в маршрутизаторе на 53,
отвечает подсетям всех входов, страж каждого входа ведёт порт 53 к ней, перехват маршрутизатора — одной строкой; режим
хоста — слушает адреса всех включённых серверов. Выключатель одного протокола меняет у программы только набор адресов и
подсетей: тот же процесс, SIGHUP, а dnsproxy такие настройки берёт без сброса путей, серверов, кэша и соединений (запрос в
пути у клиента другого протокола получает ответ). Своё у протокола — адрес DNS в его конфигах и путь клиента. «Сервер» —
блок DNS над выбором протокола (Р30), «Применить для …» — одно поле, подсказки окна правила о протоколах без «DNS на
сервере» нет. Каждая защита проверена ломкой (скрипт вне репозитория)."""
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

from app import awgserver, config, dnsproxy, nftgen, protos, routernet, users  # noqa: E402
from app.engine import Engine  # noqa: E402
from app.engine import common as engine_common  # noqa: E402
from app.engine import dns as dns_mod  # noqa: E402
from app.store import DNS_SHARED, UPGRADES, Store  # noqa: E402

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
DNS_WG = {"client_dns": ["9.9.9.9"], "panel_dns": True, "panel_dns_enc": "dot"}     # поля ветки этапа 2.3 в блоке WireGuard


def read(*p):
    with open(os.path.join(ROOT, *p), encoding="utf-8") as f:
        return f.read()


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


# ============================================================================================ настройки
class SettingsTest(unittest.TestCase):
    """Серверы DNS, «DNS на сервере» и шифрование — только в settings: не поля протокола, не копия С10."""

    def test_not_a_protocol_field(self):
        for p in protos.PROTOS:
            for k in protos.DNS_FIELDS:
                self.assertNotIn(k, protos.FIELDS[p], (p, k))
        for k in protos.DNS_FIELDS:
            self.assertNotIn(k, protos.COPIED)
        st = {"settings": {"client_dns": ["77.88.8.8"], "panel_dns": True, "docker_visible": True}}
        protos.copy_from_awg(st, "wg")
        self.assertEqual(st["settings"]["wg"], {"docker_visible": True})

    def test_shared_once(self):
        st = {"settings": {"panel_dns": False, "wg": {**DNS_WG, "client_mtu": 1380}}, "upgraded": ["dns_gone"]}
        self.assertTrue(Store.dns_shared_once(st))
        self.assertEqual(st["settings"]["wg"], {"client_mtu": 1380})          # своё у WireGuard — на месте
        self.assertIs(st["settings"]["panel_dns"], False)                    # общее не трогается
        self.assertEqual(st["upgraded"], ["dns_gone", DNS_SHARED])
        st["settings"]["wg"].update(DNS_WG)
        self.assertFalse(Store.dns_shared_once(st))                          # отметка есть — не трогает (один раз)
        self.assertIn("client_dns", st["settings"]["wg"])
        self.assertEqual(UPGRADES[-1], DNS_SHARED)

    def test_on_start(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        p = os.path.join(d, "state.json")
        with open(p, "w") as f:
            json.dump({"version": 1, "settings": {"client_dns": ["1.1.1.1"], "wg": {**DNS_WG, "on": False}},
                       "upgraded": [x for x in UPGRADES if x != DNS_SHARED]}, f)
        st = Store(p).state
        self.assertEqual(st["settings"]["wg"], {"on": False})
        self.assertEqual(st["settings"]["client_dns"], ["1.1.1.1"])
        self.assertIn(DNS_SHARED, st["upgraded"])
        with open(p) as f:
            self.assertNotIn("panel_dns", json.load(f)["settings"]["wg"])     # и на диске
        d2 = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d2)
        self.assertIn(DNS_SHARED, Store(os.path.join(d2, "state.json")).state["upgraded"])   # новая установка — сразу

    def test_backup(self):
        from app.api import backup
        b = backup.clean_backup_state({"settings": {"client_dns": ["77.88.8.8"], "panel_dns": True,
                                                    "wg": {**DNS_WG, "client_mtu": 1380}},
                                       "upgraded": ["rule_names", "client_bot", "bot_switch", "wg_settings"]})
        self.assertEqual(b["settings"]["wg"], {"client_mtu": 1380})
        self.assertEqual((b["settings"]["client_dns"], b["settings"]["panel_dns"]), (["77.88.8.8"], True))
        self.assertIn(DNS_SHARED, b["upgraded"])
        # и неверное значение там больше не ошибка копии: поле не читается вовсе
        backup.clean_backup_state({"settings": {"wg": {"client_dns": "x y", "panel_dns_enc": 5}}})

    def test_wireguard_api_does_not_write_dns(self):
        state = {"settings": {"client_host": "203.0.113.5", "client_dns": ["1.1.1.1"]}, "chost": {}, "routing": {},
                 "upstreams": []}
        sm, _ = tp1.manager(state, mock.Mock(kind="demo", exists=True))
        res = sm.update_wg({"client_dns": "9.9.9.9", "panel_dns": True, "panel_dns_enc": "dot", "client_mtu": 1380})
        self.assertEqual(state["settings"]["client_dns"], ["1.1.1.1"])
        self.assertNotIn("panel_dns", state["settings"])
        for k in protos.DNS_FIELDS:
            self.assertNotIn(k, state["settings"]["wg"])
            self.assertNotIn(k, res["wg"])                                   # и в ответе блока WireGuard их нет
        self.assertEqual(state["settings"]["wg"]["client_mtu"], 1380)

    def test_one_check(self):
        """Общие поля DNS — одна проверка (_dns_patch): ошибка у поля без блока протокола."""
        for body, key in (({"client_dns": "2001:db8::1"}, "srv.dns_v6"), ({"panel_dns": "yes"}, "err.bad_value"),
                          ({"panel_dns_enc": "x"}, "srv.bad_dns_enc")):
            with self.subTest(body=body):
                with self.assertRaises(users.UserError) as c:
                    users.ServerManager._dns_patch(body)
                self.assertEqual(c.exception.msg.key, key)
        self.assertEqual(users.ServerManager._dns_patch({"client_dns": "9.9.9.9", "panel_dns": True}),
                         {"client_dns": ["9.9.9.9"], "panel_dns": True})
        self.assertEqual(users.ServerManager._dns_patch({"client_mtu": 1380}), {})


class ServerApiTest(unittest.TestCase):
    """PUT /api/server: DNS — вверху тела при любом протоколе, пишется в settings; включили без шифрования — записано то, с
    которым он работает (DoH)."""

    def setUp(self):
        from app import panel
        self.panel = panel
        panel.engine.reconcile()                                        # демо-сервер (DRY_RUN)
        st = panel.store.snapshot()
        was = {k: st["settings"].get(k) for k in protos.DNS_FIELDS}

        def back(s):
            for k, v in was.items():
                if v is None:
                    s["settings"].pop(k, None)
                else:
                    s["settings"][k] = v
        self.addCleanup(lambda: panel.store.mutate(back))

    def test_saved_in_settings(self):
        srv = self.panel.engine.srv
        srv.update_server({"client_dns": "9.9.9.9, 1.1.1.1", "panel_dns": False})
        srv.update_server({"panel_dns": True})
        s = self.panel.store.snapshot()["settings"]
        self.assertEqual((s["client_dns"], s["panel_dns"], s["panel_dns_enc"]), (["9.9.9.9", "1.1.1.1"], True, "doh"))
        self.assertNotIn("panel_dns", s.get("wg") or {})
        v = srv.server_view()
        self.assertEqual((v["client_dns"], v["panel_dns"]), (["9.9.9.9", "1.1.1.1"], True))
        for k in protos.DNS_FIELDS:
            self.assertNotIn(k, v["wg"])


class PutServerAskTest(unittest.TestCase):
    """Общий DNS и поля WireGuard одним «Сохранить»: все вопросы — до первой записи (вопрос о шифровании DNS задаёт
    update_server, а WireGuard сохранялся раньше него); спрашивать не о чем — оба сохраняются без второй проверки."""

    def run_put(self, body, ask_server=None, ask_wg=None):
        from app.api import server as api_server
        calls = []

        def us(b, ask_only=False):
            calls.append(("server", dict(b), ask_only))
            if b.get("confirm") is False and ask_server:
                return {"confirm": ask_server}
            return {} if ask_only else {"restarted": False}

        def uw(b, ask_only=False):
            calls.append(("wg", dict(b), ask_only))
            if b.get("confirm") is False and ask_wg:
                return {"confirm": ask_wg}
            return {} if ask_only else {"wg": {}, "configs": False}
        srv = mock.Mock(update_server=us, update_wg=uw)
        req = mock.Mock(json=lambda: body)
        with mock.patch.object(api_server.engine, "srv", srv), mock.patch.object(api_server.engine, "trigger"), \
                mock.patch.object(api_server.tls, "names", return_value=[]):
            return api_server.put_server(req), calls

    def test_dns_question_before_wireguard_saved(self):
        body = {"confirm": False, "panel_dns": True, "client_dns": "77.88.8.8", "wg": {"client_mtu": 1380}}
        res, calls = self.run_put(body, ask_server={"dns_enc": ["77.88.8.8"], "dns_mode": "doh"})
        self.assertEqual(res, {"confirm": {"dns_enc": ["77.88.8.8"], "dns_mode": "doh"}})
        self.assertTrue(all(c[2] for c in calls), calls)                    # только вопросы — ничего не записано
        self.assertEqual({c[0] for c in calls}, {"server", "wg"})

    def test_wireguard_question_too(self):
        body = {"confirm": False, "panel_dns": True, "wg": {"out_hosts": ""}}
        res, calls = self.run_put(body, ask_wg={"removed": ["x"]})
        self.assertEqual(res, {"confirm": {"removed": ["x"]}})
        self.assertTrue(all(c[2] for c in calls))

    def test_no_question_saves_both_once(self):
        body = {"confirm": False, "panel_dns": True, "wg": {"client_mtu": 1380}}
        res, calls = self.run_put(body)
        saves = [c for c in calls if not c[2]]
        self.assertEqual([c[0] for c in saves], ["wg", "server"])
        self.assertTrue(all("confirm" not in c[1] for c in saves))         # спросили уже — второй проверки DNS нет
        self.assertNotIn("confirm", res)

    def test_only_wireguard_as_before(self):
        res, calls = self.run_put({"confirm": False, "wg": {"client_mtu": 1380}})
        self.assertEqual([(c[0], c[2]) for c in calls], [("wg", False)])


# ============================================================================================ правила
class RulesTest(unittest.TestCase):
    """Маршрутизатор: перехват DNS всех клиентов — одной строкой к программе на 53 (текст как до 1.27.0); хост — с
    интерфейса к адресу его сервера."""

    def router_rules(self, dns_to):
        return nftgen.generate("eth1", {}, [], GP, {}, None, dns_to=dns_to,
                               link={"subnets": [AN, WN], "net": LAY["subnet"]})

    def test_router_one_line(self):
        t = self.router_rules(R)
        self.assertIn(f'iifname "eth1" udp dport 53 dnat to {R}:53', t)
        self.assertIn(f'iifname "eth1" tcp dport 53 dnat to {R}:53', t)
        self.assertIn('iifname "eth1" tcp dport 853 reject with tcp reset', t)
        self.assertNotIn("ip saddr 10.8.", t.split("chain c_dns")[1].split("chain ")[0])
        self.assertNotIn("10053", t)

    def test_host_each_interface_to_its_address(self):
        t = nftgen.generate(["awg0", W], {}, [], GP, {}, None, dns_to={"awg0": "10.8.1.1", W: "10.8.2.1"})
        self.assertIn(f'iifname "{W}" udp dport 53 dnat to 10.8.2.1:53', t)
        self.assertIn('iifname "awg0" udp dport 53 dnat to 10.8.1.1:53', t)
        self.assertIn(f'iifname {{ "awg0", "{W}" }} tcp dport 853 reject', t)

    @unittest.skipUnless(os.geteuid() == 0 and shutil.which("nft"), "nft -c — от root")
    def test_kernel_accepts(self):
        for text in (self.router_rules(R),
                     nftgen.generate(["awg0", W], {}, [], GP, {}, None, dns_to={"awg0": "10.8.1.1", W: "10.8.2.1"})):
            p = subprocess.run(["unshare", "-rn", "nft", "-c", "-f", "-"], input=text, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)


class TargetsTest(Live):
    """Engine.dns_targets: «DNS на сервере» включён — перехват у клиентов всех протоколов; поле блока протокола (ветка
    этапа 2.3) ничего не значит."""

    def test_router(self):
        e = tr.eng()
        self.assertEqual(e.dns_targets(router(), tr.st(panel_dns=True)), R)
        self.assertEqual(e.dns_targets(router(wg=False), tr.st(panel_dns=True)), R)
        self.assertIsNone(e.dns_targets(router(), tr.st(panel_dns=False, wg={"panel_dns": True})))

    def test_host(self):
        e = tda.eng()
        self.assertEqual(e.dns_targets(tda.host(), tr.st(panel_dns=True)), {"awg0": "10.8.1.1", W: "10.8.2.1"})
        self.assertEqual(e.dns_targets(tda.host(wg_net=None), tr.st(panel_dns=True)), {"awg0": "10.8.1.1"})
        self.assertIsNone(e.dns_targets(tda.host(), tr.st(panel_dns=False, wg={"panel_dns": True})))


class GuardTest(unittest.TestCase):
    """Страж каждого входа ведёт порт 53 своих клиентов к программе в маршрутизаторе на 53; выключен — перехвата нет."""
    setUp = tw.WgGuardTest.setUp
    live = tw.WgGuardTest.live

    def awg_file(self):
        return self.t.server.files["/opt/amnezia/awg/awgr-guard-awg0.nft"]

    def test_every_input_to_the_one_program(self):
        self.e._sync_guard(self.t, tr.st(panel_dns=True))
        self.assertIn(f"dnat to {R}:53", self.awg_file())
        self.assertIn(f"dnat to {R}:53", self.wg.files[tw.GUARD_WG])
        self.assertIn(f"dnat to {R}:53", self.live())

    def test_off_for_all(self):
        self.e._sync_guard(self.t, tr.st(panel_dns=False, wg={"panel_dns": True}))
        self.assertNotIn("dnat to", self.awg_file())
        self.assertNotIn("dnat to", self.wg.files[tw.GUARD_WG])

    def test_wg_file_before_its_first_start(self):
        self.assertIn(f"dnat to {R}:53", self.e._wg_guard_file(self.t, tr.st(panel_dns=True), WN))
        self.assertNotIn("dnat to", self.e._wg_guard_file(self.t, tr.st(wg={"panel_dns": True}), WN))

    def test_text(self):
        f = routernet.guard_ruleset(W, LAY, WN, R, input_ip=LAY["wg"])
        self.assertIn(f'iifname "{W}" meta l4proto {{ tcp, udp }} th dport 53 dnat to {R}:53', f)


# ========================================================================================= программа DNS
class ProgramTest(Live):
    """Режим контейнера: одна программа в маршрутизаторе — общие серверы DNS и шифрование, клиенты всех входов."""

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

    def cfg(self):
        with open(dns_mod.DNS_CONF) as f:
            return json.load(f)

    def st(self, **s):
        return tr.st(**{"panel_dns": True, "client_dns": ["77.88.8.8"], "panel_dns_enc": "plain", "wg": dict(DNS_WG),
                        **s})

    def test_shared_servers(self):
        t = router()
        self.e._sync_dns(t, self.st())
        c = self.cfg()
        self.assertEqual((c["port"], c["upstreams"], c["encrypt"]), (53, ["77.88.8.8"], "plain"))
        self.assertEqual((c["listen"], c["client_nets"]), ([R], [AN, WN]))
        self.assertEqual(self.e.dns_view()["encrypt"], "plain")
        self.assertEqual((self.e.dns_addr("awg"), self.e.dns_addr("wg")), ("10.8.1.0", "10.8.2.1"))
        self.assertEqual(len(self.procs), 1)

    def test_settings_change_is_a_sighup(self):
        t = router()
        self.e._sync_dns(t, self.st())
        proc = self.e.dns.proc
        before = self.cfg()
        self.e._sync_dns(t, self.st(client_dns=["8.8.8.8"]))
        self.assertIs(self.e.dns.proc, proc)
        proc.send_signal.assert_called_with(signal.SIGHUP)
        self.assertEqual(self.cfg()["upstreams"], ["8.8.8.8"])
        self.assertFalse(dnsproxy.listen_only(before, self.cfg()))          # другие серверы — перечитать всё

    def test_wireguard_switch_only_its_subnet(self):
        self.e._sync_dns(router(), self.st())
        proc = self.e.dns.proc
        before = self.cfg()
        self.e._sync_dns(router(wg=False), self.st())
        self.assertIs(self.e.dns.proc, proc)
        proc.terminate.assert_not_called()
        self.assertEqual(self.cfg()["client_nets"], [AN])
        self.assertTrue(dnsproxy.listen_only(before, self.cfg()))
        self.assertIsNone(self.e.dns_addr("wg"))

    def test_routes(self):
        """Путь DNS «Блокировать» (#65) — к общим серверам DNS: серверы блока WireGuard (ветка этапа 2.3) не значат ничего."""
        e = td.engine()
        st = td.state(rules=[{"lists": ["cf"], "outbound": "up:de"}, {"lists": ["q"], "outbound": "up:nl"}],
                      servers=("1.1.1.1",), settings={"wg": {"client_dns": ["9.9.9.9"]}})
        with mock.patch.object(config, "DRY_RUN", False):
            self.assertEqual(e.dns_routes(st)[0], td.mark(1))
            st["settings"]["client_dns"] = ["9.9.9.9"]
            self.assertEqual(e.dns_routes(st)[0], td.mark(2))


# ============================================================================== dnsproxy: адреса на ходу
class ListenOnlyTest(unittest.TestCase):
    """dnsproxy.listen_only: новые настройки отличаются только тем, где и кому отвечать (и путями клиентов ушедших и
    пришедших подсетей)."""

    BASE = {"listen": ["10.8.1.1", "10.8.2.1"], "port": 53, "clients": AN, "client_nets": [AN, WN],
            "upstreams": ["1.1.1.1"], "encrypt": "doh", "default": {"mark": 0, "tcp": False},
            "routes": {"10.8.1.5": {"mark": 7, "tcp": False}, "10.8.2.5": {"mark": 9, "tcp": False}},
            "dom": {"lists": {}, "policies": {}, "clients": {"10.8.1.5": "p_c1", "10.8.2.5": "p_c2"}}}

    def new(self, **kw):
        return json.loads(json.dumps({**self.BASE, **kw}))

    def with_self(self, v):
        return {**self.new(), "self": v}

    def test_switch(self):
        off = self.new(listen=["10.8.1.1"], client_nets=[AN], routes={"10.8.1.5": {"mark": 7, "tcp": False}},
                       dom={"lists": {}, "policies": {}, "clients": {"10.8.1.5": "p_c1"}})
        self.assertTrue(dnsproxy.listen_only(self.BASE, off))
        self.assertTrue(dnsproxy.listen_only(off, self.BASE))               # и обратно

    def test_anything_else_is_a_full_reload(self):
        for kw in ({"upstreams": ["9.9.9.9"]}, {"encrypt": "dot"}, {"default": {"mark": 3, "tcp": False}},
                   {"routes": {"10.8.1.5": {"mark": 8, "tcp": False}, "10.8.2.5": {"mark": 9, "tcp": False}}},
                   {"exits": {"8193": "other"}},
                   {"dom": {"lists": {"x": "/f"}, "policies": {"p_c1": [[["x"], None]]}, "clients": {"10.8.1.5": "p_c1"}}}):
            with self.subTest(kw=kw):
                self.assertFalse(dnsproxy.listen_only(self.BASE, self.new(**kw)))
        self.assertFalse(dnsproxy.listen_only(self.BASE, self.with_self(["10.8.3.1"])))
        # путь клиента оставшейся подсети сменился вместе с выключателем — тоже всё
        off = self.new(listen=["10.8.1.1"], client_nets=[AN], routes={"10.8.1.5": {"mark": 8, "tcp": False}})
        self.assertFalse(dnsproxy.listen_only(self.BASE, off))
        self.assertFalse(dnsproxy.listen_only({}, self.BASE))


class ProxyReloadTest(unittest.TestCase):
    """Proxy.load: только адреса и подсети — пути, серверы, кэш, соединения и запросы в пути не трогаются; те же настройки
    (сменился файл списка) и любое другое — как раньше."""

    def proxy(self, d, cfg):
        p = os.path.join(d, "dns.json")
        with open(p, "w") as f:
            json.dump(cfg, f)
        return dnsproxy.Proxy(p), p

    def write(self, p, cfg):
        with open(p, "w") as f:
            json.dump(cfg, f)

    def marks(self, px):
        px.asking = {"k": "task"}
        px.names = {(7, "n"): ("1.2.3.4", 1e12), (7, "no"): (None, 1e12)}
        pool = mock.Mock()
        px.pools[("srv",)] = pool
        return pool

    def test_light(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        base = ListenOnlyTest.BASE
        px, p = self.proxy(d, base)
        pool = self.marks(px)
        self.write(p, {**base, "listen": ["10.8.1.1"], "client_nets": [AN]})
        with mock.patch.object(px, "_load_lists", wraps=px._load_lists) as ll:
            px.load()
        ll.assert_called_once()                                             # списки доменов — перечитаны (файл мог смениться)
        self.assertEqual(px.asking, {"k": "task"})                          # запросы в пути — те же
        self.assertEqual(px.names, {(7, "n"): ("1.2.3.4", 1e12), (7, "no"): (None, 1e12)})
        pool.close.assert_not_called()
        self.assertEqual(px.nets, (dnsproxy.ipaddress.ip_network(AN),))
        self.assertFalse(px.allowed("10.8.2.5"))
        self.assertTrue(px.allowed("10.8.1.5"))
        self.assertEqual(px.self_addrs, {"10.8.1.1"})
        self.assertEqual(dnsproxy.listen_list(px.cfg), ["10.8.1.1"])

    def test_full(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        base = ListenOnlyTest.BASE
        px, p = self.proxy(d, base)
        pool = self.marks(px)
        px.load()                                                           # те же настройки — как раньше
        self.assertEqual(px.asking, {})
        pool.close.assert_called()
        pool = self.marks(px)
        self.write(p, {**base, "upstreams": ["9.9.9.9"]})
        px.load()
        self.assertEqual(px.asking, {})
        # адреса имён сервисов DNS — найти заново (срок вышел), прежние — пока не нашлись (Ч1а.04)
        self.assertEqual(list(px.names), [(7, "n")])
        self.assertEqual(px.names[(7, "n")][0], "1.2.3.4")
        self.assertLessEqual(px.names[(7, "n")][1], time.monotonic())
        pool.close.assert_called()

    def test_listen_value(self):
        self.assertEqual(dnsproxy.listen_list({"listen": "10.8.1.1"}), ["10.8.1.1"])
        self.assertEqual(dnsproxy.listen_list({"listen": ["10.8.1.1", "10.8.2.1", "10.8.1.1"]}), ["10.8.1.1", "10.8.2.1"])
        self.assertEqual(dnsproxy.listen_list({}), [])


class ProxyListenersTest(unittest.TestCase):
    """Настоящие сокеты: адреса на ходу (SIGHUP) — оставшийся не переоткрывается, убранный закрыт; запрос клиента на
    оставшемся адресе, начатый до смены, получает ответ (ни одного потерянного)."""

    def test_switch_under_a_query(self):
        from tests.test_v115 import free_port
        from tests.test_v126_l import q_msg
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        port = free_port()
        base = {**ListenOnlyTest.BASE, "listen": ["127.0.0.1", "127.0.0.2"], "port": port,
                "clients": "127.0.0.0/8", "client_nets": ["127.0.0.0/8"], "routes": {}}
        p = os.path.join(d, "dns.json")
        with open(p, "w") as f:
            json.dump(base, f)
        px = dnsproxy.Proxy(p)
        gate = asyncio.Event()

        async def resolve(query, q, ip):
            await gate.wait()
            return dnsproxy.error_reply(query, q, 0)

        async def run():
            px.resolve = resolve
            await px.sync_listeners()
            self.assertEqual(sorted(px.listeners), ["127.0.0.1", "127.0.0.2"])
            kept = px.listeners["127.0.0.2"]
            loop = asyncio.get_running_loop()
            c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            c.setblocking(False)
            c.connect(("127.0.0.2", port))
            m = q_msg("ya.ru")
            c.send(m)
            await asyncio.sleep(0.1)                                        # запрос — в пути
            with open(p, "w") as f:
                json.dump({**base, "listen": ["127.0.0.2"]}, f)
            await px.reload()
            self.assertEqual(sorted(px.listeners), ["127.0.0.2"])
            self.assertIs(px.listeners["127.0.0.2"], kept)                 # не переоткрывался
            with self.assertRaises(OSError):                               # убранный — закрыт
                socket.create_connection(("127.0.0.1", port), 1).close()
            gate.set()
            reply = await asyncio.wait_for(loop.sock_recv(c, 512), 3)
            self.assertEqual(reply[:2], m[:2])                              # ответ на тот самый запрос
            c.close()
            for udp, server, _ in px.listeners.values():
                udp.close()
                server.close()
            await asyncio.sleep(0)
        asyncio.run(run())

    def test_process_on_two_addresses(self):
        """Настоящий процесс: два адреса (один ещё не на интерфейсе — IP_FREEBIND); ни одного — не запускается."""
        from tests.test_v115 import free_port
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        port = free_port()
        conf = os.path.join(d, "dns.json")
        cfg = {"listen": ["127.0.0.1", "10.255.254.53"], "port": port, "clients": "127.0.0.0/8", "upstreams": ["127.0.0.1"],
               "upstream_port": 9, "default": {"mark": 0, "tcp": False}, "routes": {},
               "stats": os.path.join(d, "s.json"), "dom": {"lists": {}, "policies": {}, "clients": {}}}
        with open(conf, "w") as f:
            json.dump(cfg, f)
        proc = subprocess.Popen([sys.executable, "-I", os.path.join(ROOT, "app", "dnsproxy.py"), conf],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.addCleanup(lambda: proc.stdout.close())
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        for _ in range(40):
            time.sleep(0.1)
            if proc.poll() is not None:
                break
            try:
                socket.create_connection(("127.0.0.1", port), 0.5).close()
                break
            except OSError:
                pass
        self.assertIsNone(proc.poll(), proc.stdout.read().decode(errors="replace") if proc.poll() is not None else "")
        proc.send_signal(signal.SIGTERM)
        out = proc.communicate(timeout=10)[0].decode(errors="replace")
        self.assertIn(f"127.0.0.1:{port}", out)
        self.assertIn(f"10.255.254.53:{port}", out)
        with open(conf, "w") as f:
            json.dump({**cfg, "listen": []}, f)
        p2 = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "app", "dnsproxy.py"), conf],
                            capture_output=True, text=True, timeout=20)
        self.assertEqual(p2.returncode, 1)
        self.assertIn("nothing to listen on", p2.stdout)


# ==================================================================================== конфиги и вид
class ConfigTest(unittest.TestCase):
    """Конфиг клиента WireGuard — общие серверы DNS и «DNS на сервере», адрес — его сервера."""

    def profile(self, st, live=None):
        sm, e = tp1.manager({})
        e.dns_addr = lambda p: live
        with mock.patch.object(sm, "server_pub", return_value="PUB"):
            return sm.profile(st, awgserver.parse(tw.WG_CONF), None, "wg").dns

    def test_wg_dns_is_the_shared_one(self):
        st = {"settings": {"client_dns": ["77.88.8.8"], "panel_dns": False, "wg": dict(DNS_WG)}, "chost": {}}
        self.assertEqual(self.profile(st), ["77.88.8.8"])                   # поля блока WireGuard не действуют
        st["settings"]["panel_dns"] = True
        self.assertEqual(self.profile(st, "10.8.2.1"), ["10.8.2.1", "10.8.2.1"])   # только он (этап 2.4, часть 2г)
        self.assertEqual(self.profile(st)[0], "10.8.2.1")                  # программа ещё не запущена — из конфига


class ViewTest(unittest.TestCase):
    """«Сервер»: состояние программы — одно (общий блок); у WireGuard — только «DNS в конфигах» его клиентов."""

    def test_server_view(self):
        code = read("app", "users.py")
        self.assertIn('"panel_dns_state": self._dns_view(watch),', code)
        self.assertNotIn('self._dns_view("wg")', code)
        sm, e = tp1.manager({})
        e.dns_view = lambda watch=False: {"state": "on"}
        self.assertEqual(sm._dns_view(), {"state": "on"})

    def test_addresses_in_configs(self):
        sm, e = tp1.manager({})
        e.target = mock.Mock(kind="router")
        e.dns_addr = lambda p: {"awg": "10.8.1.0", "wg": "10.8.2.1"}[p]
        with mock.patch("app.wginput.read_conf", return_value=awgserver.parse(tw.WG_CONF)):
            self.assertEqual(sm._dns_addrs({"settings": {}}, awgserver.parse(tda.AWG_CONF)), ["10.8.1.0", "10.8.2.1"])
            # WireGuard выключен — его адреса нет
            self.assertEqual(sm._dns_addrs({"settings": {"wg": {"on": False}}}, awgserver.parse(tda.AWG_CONF)),
                             ["10.8.1.0"])
        self.assertNotIn('"panel_dns": engine.pdns_view(st)', read("app", "api", "state.py"))


class RouteCheckTest(td.Base):
    """«Проверка маршрута» — по общим серверам DNS и у клиента WireGuard."""

    def test_wg_client_shared_servers(self):
        e = td.engine(clients=[(td.PK, "10.8.2.5")])
        e.clients[0]["proto"] = "wg"
        st = td.state(rules=[{"lists": ["cf"], "outbound": "up:de"}, {"lists": ["q"], "outbound": "up:nl"}],
                      servers=("1.1.1.1",), settings={"wg": {"client_dns": ["9.9.9.9"]}})
        e.store = mock.Mock(snapshot=lambda: st)
        e.target = mock.Mock(exists=True, pid=7)
        with mock.patch.object(Engine, "dns_via_mark", return_value=["203.0.113.9"]) as via:
            self.assertEqual(e.resolve_name(td.PK, "example.com"), ("203.0.113.9", "up:de"))
            self.assertEqual(via.call_args[0][1], nftgen.mark_for(1))


# ========================================================================================== интерфейс
class UiTest(unittest.TestCase):
    def test_rule_hint_one_line(self):
        js = read("app", "static", "js", "routing.js")
        self.assertIn('<span class="hint">${esc(t(S.settings.panel_dns ? "re.dns_hint" : "re.dns_off"))}</span>', js)
        self.assertNotIn("dns_off_proto", js + read("app", "static", "i18n.js"))
        self.assertNotIn("pdnsOff", read("app", "static", "js", "core.js") + js + read("app", "static", "js", "exits.js"))

    def test_apply_for_one_field(self):
        # «Применить для …» включало одно поле, не по протоколам; кнопок с этапа 2.4, части 2е нет — «Маршрутизация»
        # «DNS на сервере» не включает вовсе (tests/test_v127_presets.py)
        js = read("app", "static", "js", "routing.js")
        self.assertNotIn("panel_dns: true", js)
        self.assertNotIn("for (const p of Object.keys(PROTO_TITLE))", js)


class TeardownTest(unittest.TestCase):
    """«Вернуть всё напрямую» снимает входящие к 53 (портов программ других протоколов больше нет)."""

    def test_port_53(self):
        from tests import test_v121f
        o = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
        o.setUp()
        self.addCleanup(o.doCleanups)
        o.t.kind = "router"
        o.e.target = o.t
        with mock.patch.object(o.e, "_drop_hold"), mock.patch.object(o.e, "_clear_shaping"), \
                mock.patch.object(o.e, "_nets_of_clients", return_value=[]), \
                mock.patch.object(o.e, "_input_rule") as ir, mock.patch.object(routernet, "restore_ruleset",
                                                                              return_value=""):
            o.e.teardown()
        dele = {x for c in ir.call_args_list if c.args[1] == "del" and len(c.args) > 2 for x in c.args[2]}
        self.assertEqual(dele, {("udp", 53), ("tcp", 53)})


class GoneTest(unittest.TestCase):
    """Порты 10053 и 10054 и программа на протокол — прочь."""

    def test_gone(self):
        for name in ("DNS_PORT_EXTRA", "dns_port", "inst_path", "_dns_msg", "pdns_any"):
            self.assertFalse(hasattr(dns_mod, name), name)
        self.assertNotIn("dns_port", routernet.guard_ruleset.__code__.co_varnames)
        self.assertNotIn("10053", read("app", "engine", "dns.py") + read("app", "engine", "routes.py"))


if __name__ == "__main__":
    unittest.main()

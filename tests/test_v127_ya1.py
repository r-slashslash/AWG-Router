"""Сторожа проверки Я, часть 1а — раньше любого её исправления (Я13б.13, .14, .29, .21, Я1а.17, Я1б.16, .17, .18): место, которое
можно было сломать при зелёных тестах. Каждый красный на своей поломке; подделки (fakecmd) отказывают там же, где настоящие команды."""
import contextlib
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import fakecmd  # noqa: E402
import test_v127_router as tr  # noqa: E402
from app import config, hostnet, limits, nftgen, routernet, store, system  # noqa: E402
from app.api import addrs, exits, routing  # noqa: E402
from app.engine import Engine, common  # noqa: E402
from app.i18n import Msg  # noqa: E402



class Req:
    def __init__(self, body):
        self.body = body

    def json(self, *a):
        return self.body


RULES = f"table ip {config.NFT_TABLE}\ndelete table ip {config.NFT_TABLE}\ntable ip {config.NFT_TABLE} {{\n\tchain c_prerouting {{\n\t\tgoto p_global\n\t}}\n}}\n"

# ------------------------------------------------------------------------------------------------------ Я13б.13: проход
# **Единственное место порядка прохода.** Верная правка порядка краснеет здесь — тогда меняется эта таблица, а с ней стоит
# перечитать «Порядок» в DEVELOPMENT.md. Второе слово — когда шаг есть: new — этой цели панель ещё не видела, fresh — цели только
# что не было (сеть без правил), put — набор ставится (цели не было или правила сбросили), host и router — только этот режим; через
# «+» — всё сразу.
STEPS = """
_watch_resources; _watch_forwarding; discover; install_host_runtime new+host
_sync_awg_switch; _sync_wg_input; _sync_socks_input; _watch_server; _watch_engine; _watch_module; target_ok
_stop_all fresh; _stop_sni fresh; _stop_dns fresh; _sysctl fresh; upgrade_masking new; list_clients
_hold_rules fresh; _router_ready fresh; _router_new fresh; _sync_v6 fresh; _sync_guard; _sync_outguard; _probe_labels new
traffic.update; _account; _account_rules; _sni_account; _exit_quotas; _rule_quotas; _monthly_report; enforce; first_seen; sync_dials
balancer.feed; _addr_pass; _sync_upstreams; _sync_rexit_fw; _sync_rules(add_only=True); _update_health; _spare_note; _balance
_sync_sox; _sync_sni; _sync_dns; _dns_gate; build_ruleset; _put_rules put; _rules_note put; _drop_old_dom put; _dns_moved put
_host_nat_back(awg) put+host; _host_nat_back(wg) put+host; _save_hold; _router_ready; _socks_host_up; _sync_socks_port
_wg_host_up; _awg_host_up; _sync_in; _input_rules_follow; _host_nat_watch host; _app_autostart; _sync_rules
_run_drops; _road_drops; _sox_drops; sync_devices; sync_live; _addr_pass(add_only=False); _sync_v6; _sync_shaping; _pass_done
"""


def expected(*now):
    out = []
    for part in STEPS.replace("\n", ";").split(";"):
        name, _, when = part.strip().partition(" ")
        if name and all(w in now for w in when.split("+") if w):
            out.append(name)
    return out


class FakeHost(system.HostTarget):
    """Режим хоста: сервер AmneziaWG на хосте работает, рядом — служба WireGuard. Сеть — общая подделка."""

    def __init__(self):
        super().__init__("awg0")
        self.exists, self.wg_net = True, "10.9.1.0/24"
        self.net = fakecmd.Net({"awg0": ["10.8.1.1/24"], config.WG_IFACE: ["10.9.1.1/24"]})
        self.wg = system.WgHostTarget("/opt/awg-router/awg-server/wg")
        self.starting = self.wg.starting = lambda: False

    def ns(self, cmd, **kw):
        return self.net(cmd, **kw)

    native = ns


class PassTest(unittest.TestCase):
    """Настоящий reconcile: что он зовёт и в каком порядке. Раньше это держали строки исходника («имя есть в тексте»), и
    семнадцать действий можно было убрать или поставить под ложное условие при зелёных тестах (Я13б.13)."""

    def setUp(self):
        logging.disable(logging.CRITICAL)       # ошибки здесь нарочно, и каждая — с трассировкой
        self.addCleanup(logging.disable, logging.NOTSET)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        s = store.Store(os.path.join(d, "state.json"))
        s.mutate(lambda st: (st.update(dial={"k": {}}), st["settings"].setdefault("wg", {}).update(on=True)))
        self.e = Engine(s)
        self.steps, self.boom, self.quic = [], {}, False
        self.t = None
        e = self.e
        e.notifier = mock.Mock()
        gives = {"_watch_server": False, "_hold_rules": True, "_probe_labels": True, "list_clients": [], "_sync_sni": None,
                 "build_ruleset": lambda *a, **k: self.text(*a, **k) if callable(self.text) else self.text,
                 "discover": lambda *a, **k: self.t}
        self.text = RULES
        self.patch(config, "DRY_RUN", False)
        self.patch(hostnet, "conntrack_room", lambda: True)
        self.patch(system, "init_port", lambda exists: None)
        for obj, names in (
                (system, "discover install_host_runtime awg_off_host"), (limits, "enforce first_seen"),
                (e.srv, "upgrade_masking list_clients sync_dials sync_devices sync_live"),
                (e, " ".join(x.split("(")[0] for x in dict.fromkeys(expected("new", "fresh", "put", "host", "router")) if x[0] == "_"))):
            for n in names.split():
                self.patch(obj, n, self.step(n, gives.get(n), getattr(obj, n) if n in ("_put_rules", "_pass_done") else None))
        self.patch(e.traffic, "update", self.step("traffic.update"))
        self.patch(e.balancer, "feed", self.step("balancer.feed"))
        self.patch(e, "build_ruleset", self.step("build_ruleset", gives["build_ruleset"]))
        self.patch(e, "quic_wanted", lambda sniff: self.quic)
        e.notifier.target_ok.side_effect = self.step("target_ok")

    def patch(self, obj, name, new):
        p = mock.patch.object(obj, name, new)
        p.start()
        self.addCleanup(p.stop)

    def step(self, name, gives=None, real=None):
        def run(*a, **kw):
            mark = {"_host_nat_back": lambda: f"({'awg' if a[0] is self.t else 'wg'})"}.get(
                name, lambda: "".join(f"({k}={v})" for k, v in kw.items() if k == "add_only"))()
            self.steps.append(name + mark)
            if name in self.boom:
                raise self.boom[name]
            if real:
                return real(*a, **kw)
            return gives(*a, **kw) if callable(gives) else gives
        return run

    def go(self, t=None):
        self.t = t or self.t
        self.steps.clear()
        self.e.reconcile()
        return list(self.steps)

    def said(self):
        return [x["msg"].key for x in self.e.events]

    def test_router(self):
        t = tr.FakeRouter(tr.FakeSrv())
        self.assertEqual(self.go(t), expected("new", "fresh", "put", "router"))
        e = self.e
        self.assertEqual((e.target, e.target_error, e.last_error, e._applied_ifaces), (t, None, None, ("eth1",)))
        self.assertTrue(e.last_reconcile and e.applied_hash and e.labels_on())
        self.assertEqual((e._rlim_key, e._qlab_key), (t.key, None))         # предел скорости правил — и в метках посредника
        self.assertEqual(self.go(), expected("router"))                     # всё стоит — ничего не ставится заново
        t.net.tables.clear()                                                # правила сбросили: `nft flush ruleset`
        self.assertEqual(self.go(), expected("put", "router"))
        self.assertIn("ip " + config.NFT_TABLE, t.net.tables)

    def test_host(self):
        t = FakeHost()
        self.assertEqual(self.go(t), expected("new", "fresh", "put", "host"))
        self.assertFalse(system.awg_is_off(t))                              # работающий сервер — не «выключенный»
        self.assertEqual(self.e._applied_ifaces, ("awg0", config.WG_IFACE))
        self.assertEqual(self.go(FakeHost()), expected("put", "host"))      # цель та же, таблицы нет: её сбросили
        self.assertIs(self.e.target, self.t)                                # цель — этого прохода (_follow_host): клиенты, конфиг, порт
        self.e._socks_hooks_key, self.e._input_ifs = "h", ("awg0",)
        self.go(FakeHost())
        self.assertIsNone(self.e._socks_hooks_key)                          # и пересылка прокси на хосте — заново
        self.assertIsNone(self.e._input_ifs)                                # и разрешения во входящих: тот же сброс стёр и их (Я1б.13)
        self.assertEqual(self.go(), expected("host"))

    def test_hold_rules_of_the_service_are_not_ours(self):
        """Служба сервера загрузила свой файл «до панели»: таблица есть, а выходы в ней — в блок."""
        self.go(tr.FakeRouter(tr.FakeSrv()))
        self.t.net.tables["ip " + config.NFT_TABLE] = "\tchain c_prerouting {\n\t\t" + nftgen.HOLD_MARK + "\n\t\tgoto p_global\n\t}\n"
        self.assertEqual(self.go(), expected("put", "router"))

    def test_lines_are_gone_the_chains_stay(self):
        """`nft flush table ip awgr`: цепочка есть, строк нет (Я1а.14) — все клиенты, и «Блокировать», шли прямо с сервера, пока кто-нибудь
        не нажмёт кнопку. Как и после сброса целиком — в следующем же проходе свой набор."""
        self.go(tr.FakeRouter(tr.FakeSrv()))
        self.t.net.tables["ip " + config.NFT_TABLE] = "\tchain c_prerouting {\n\t\ttype filter hook prerouting priority mangle + 10; policy accept;\n\t}\n"
        self.assertEqual(self.go(), expected("put", "router"))
        self.assertIn("goto p_global", self.t.net.tables["ip " + config.NFT_TABLE])
        self.assertEqual(self.go(), expected("router"))

    def test_exits_know_that_their_rules_are_in(self):
        """Проверка за туннелем ждёт этой отметки (Engine._beyond): стоят правила — стоит и подмена адреса туннеля."""
        self.text = "delete table ip nosuch\n"
        r = self.e.rt["u1"] = common.UpRT(1, "h", "k")
        with self.assertRaises(system.SysError):
            self.go(tr.FakeRouter(tr.FakeSrv()))
        self.assertFalse(r.ruled)
        self.text = RULES
        self.go()
        self.assertTrue(r.ruled)
        r2 = self.e.rt["u1"] = common.UpRT(1, "h2", "k")                    # туннель заново, набор тот же — ставить нечего, а правила его
        self.assertNotIn("_put_rules", self.go())
        self.assertTrue(r2.ruled)

    def test_quic_queue_is_remembered(self):
        self.quic = True
        self.go(tr.FakeRouter(tr.FakeSrv()))
        self.assertEqual((self.e._qlab_key, self.e._quic_nft), (self.t.key, True))

    def test_refused_rules(self):
        """Новая сеть, набор не принят — запасная «закрытая»; прежний стоит — его не трогать. Правила клиентов держит она."""
        self.text = "delete table ip nosuch\n"                              # ядро отказывает по-настоящему
        with self.assertRaises(system.SysError):
            self.go(tr.FakeRouter(tr.FakeSrv()))
        self.assertIn("reject", self.t.net.tables["ip " + config.NFT_TABLE])
        self.assertNotIn("_router_ready", self.steps[self.steps.index("_put_rules"):])      # адреса готовности без правил нет
        self.assertIsNone(self.e.applied_hash)
        self.text = RULES
        self.go()
        good = dict(self.t.net.tables)
        self.text = "delete table ip nosuch\n"
        with self.assertRaises(system.SysError):
            self.go()
        self.assertEqual(self.t.net.tables, good)

    def poor(self, *lacks, quic=False):
        """Ядро, которое чего-то не умеет; набор — со всем, что панель сейчас считает возможным."""
        e, self.quic = self.e, quic
        self.t = tr.FakeRouter(tr.FakeSrv())
        self.t.net.lacks = list(lacks)
        self.patch(e, "rule_limits", lambda st: True)
        self.text = lambda t, st, sniff, quic=False, **kw: RULES.replace("\t}\n", "".join("\t\t" + x + "\n" for x, on in (
            ("ip saddr 10.8.1.2 accept", True), ("ct label set 1", e._labels), ("limit rate over 1 mbytes/second drop", e._rlim_ok is not False),
            ("queue num 7", quic)) if on) + "\t}\n")

    def test_poor_kernel(self):
        """Ядро без одного умения — правила стоят без него, остальное действует; отказ в другом — ничего не выключается."""
        for word, attr, key in (("limit rate", "_rlim_ok", "ev.rlim_off"), ("ct label", "_labels", "ev.racct_off")):
            self.setUp()
            self.poor(word)
            with self.assertRaises(system.SysError):
                self.go()
            self.assertIs(getattr(self.e, attr), False)
            self.assertIn("_pass_done", self.go())
            self.assertEqual(self.said().count(key), 1)
            self.assertIn("ip saddr", self.t.net.tables["ip " + config.NFT_TABLE])
        self.setUp()
        self.poor("queue num", quic=True)                                   # без очереди — в том же проходе
        self.assertIn("_pass_done", self.go())
        self.assertIs(self.e._quic_nft, False)
        self.setUp()
        self.poor("ip saddr", "limit rate", "ct label", "queue num", quic=True)
        for _ in range(2):
            with self.assertRaises(system.SysError):
                self.go()
        self.assertEqual((self.e._rlim_ok, self.e._labels, self.e._quic_nft), (None, True, None))
        self.assertNotIn("ev.rules_applied", self.said())

    def test_domain_rules_closed_and_open_are_said(self):
        t, on = tr.FakeRouter(tr.FakeSrv()), []
        self.patch(self.e, "strict_blocked", lambda st, sniff: bool(on))
        for now in ([], [1], [1], []):
            on[:] = now
            self.go(t)
        self.assertEqual([k for k in self.said() if "strict" in k], ["ev.dom_strict_on", "ev.dom_strict_off"])

    def test_host_without_a_server(self):
        self.t = FakeHost()
        self.t.exists = False
        self.patch(self.e, "_others_wanted", lambda st: False)
        self.assertEqual(self.go(), ["_watch_resources", "_watch_forwarding", "discover"])
        self.assertEqual((self.e.target_error.key, self.e.clients), ("sys.host_no_server", []))
        self.patch(self.e, "_others_wanted", lambda st: True)               # WireGuard или прокси есть: проход идёт с ними
        self.assertIn("awg_off_host", self.go())

    def test_one_step_does_not_stop_the_rest(self):
        """Упал один шаг — остальные идут: правила, выходы и клиенты от него не зависят; упавшая программа — «ошибка» на вкладке."""
        t = tr.FakeRouter(tr.FakeSrv())
        self.go(t)
        for name, what in (("_sync_sni", "sni_state"), ("_sync_dns", "dns_state"), ("_sync_shaping", "shape_state")):
            self.boom = {name: system.SysError("boom")}
            self.assertEqual(self.go(), expected("router"), name)
            self.assertEqual(getattr(self.e, what)["state"], "error")
        for name in ("_sync_wg_input", "_sync_socks_input", "_sync_guard", "_sync_outguard", "_addr_pass", "_balance", "_sync_sox", "_dns_gate",
                     "_sync_in", "_run_drops", "_sync_v6", "sync_devices", "enforce"):
            self.boom = {name: system.SysError("boom")}
            got = self.go()
            self.assertEqual(got[got.index(name) + 1:].count("_pass_done"), 1, name)

    def test_target_lost_and_back(self):
        """Сервер пропал — сказать один раз и остановить выходы; нашёлся — бот знает (target_ok)."""
        self.go(tr.FakeRouter(tr.FakeSrv()))
        self.boom = {"discover": system.SysError("no container")}
        self.t = None
        self.assertEqual(self.go(), ["_watch_resources", "_watch_forwarding", "discover", "_stop_all"])
        self.assertEqual(self.go(), ["_watch_resources", "_watch_forwarding", "discover", "_stop_all"])
        self.assertEqual(self.said().count("ev.target_lost"), 1)
        self.assertIsNone(self.e.target)
        self.assertIn("no container", str(self.e.target_error))
        self.boom, self.e.last_error = {}, "x"
        self.assertEqual(self.go(tr.FakeRouter(tr.FakeSrv())), expected("fresh", "put", "router"))
        self.assertEqual((self.e.target_error, self.e.last_error), (None, None))

    def test_what_discover_undid_is_said(self):
        for name, key in (("recovered", "ev.container_recovered"), ("undone", "ev.port_change_undone")):
            self.patch(system, name, ["amnezia-awg2"])
            self.go(tr.FakeRouter(tr.FakeSrv()))
            self.assertEqual((self.said().count(key), getattr(system, name)), (1, []))


class LoopsTest(unittest.TestCase):
    """Потоки панели (Я13б.13): start и _loop не выполнял ни один юнит-тест — можно было убрать и сам проход."""

    def setUp(self):
        logging.disable(logging.CRITICAL)       # ошибки здесь нарочно, и каждая — с трассировкой
        self.addCleanup(logging.disable, logging.NOTSET)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        self.e = Engine(store.Store(os.path.join(d, "state.json")))

    def started(self, dry, sock):
        with mock.patch.object(threading, "Thread") as th, mock.patch.object(config, "DRY_RUN", dry), \
                mock.patch.object(config, "DOCKER_SOCK", ROOT if sock else "/nonexistent"):
            self.e.start()
        self.assertEqual(th.return_value.start.call_count, len(th.call_args_list))
        self.assertTrue(all(c.kwargs["daemon"] for c in th.call_args_list))
        return [c.kwargs["target"].__name__ for c in th.call_args_list]

    def test_start(self):
        self.assertEqual(self.e.phase(), "starting")
        demo = ["_loop", "_lists_loop", "_detect_host", "_watch_addrs", "_watch_sni", "_watch_share"]
        live = [*demo, "_watch_connecting", "_watch_spare"]
        self.assertEqual(self.started(True, True), demo)
        self.assertEqual(self.started(False, False), live)
        self.assertEqual(self.started(False, True), [*live, "_docker_events"])

    def test_loop(self):
        e, log = self.e, []

        def wait(secs):
            log.append(("wait", secs, e.wake.is_set()))
            e.wake.set()
            if len([x for x in log if x[0] == "wait"]) == 3:
                e.stop_ev.set()
        fails = iter([system.SysError("boom"), None, None])

        def one():
            log.append("pass")
            if log.count("pass") > 5:       # паузы нет — не крутиться здесь вечно
                e.stop_ev.set()
            x = next(fails, None)
            if x:
                raise x
        with mock.patch.object(e, "reconcile", one), mock.patch.object(e.wake, "wait", wait), \
                mock.patch.object(e, "note_servers", side_effect=[None, OSError("x"), None]) as note:
            e._loop()
        # круг — проход и пауза; разбудили — флаг снят, а не «без остановки»; ошибка прохода — в шапке; ошибка взгляда — не конец
        self.assertEqual(log, ["pass", ("wait", config.RECONCILE_INTERVAL, False)] * 3)
        self.assertIn("boom", str(e.last_error))
        self.assertEqual(note.call_count, 3)

    def test_lists_loop(self):
        e = self.e
        with mock.patch("time.sleep"), mock.patch.object(e, "_rebuild_empty_texts", side_effect=OSError("x")) as again, \
                mock.patch.object(e, "refresh_lists", side_effect=lambda **kw: ref.call_count > 1 and e.stop_ev.set() or 1 / 0) as ref, \
                mock.patch.object(e.stop_ev, "wait") as wait:
            wait.side_effect = lambda secs: wait.call_count > 5 and e.stop_ev.set()     # списков не спросили — не крутиться вечно
            e._lists_loop()
        again.assert_called_once_with()
        self.assertEqual(ref.call_args_list, [mock.call(only_due=True)] * 2)
        self.assertEqual(wait.call_args_list, [mock.call(300)] * 2)

    def test_events_reach_the_bot_and_trigger_wakes(self):
        e, m = self.e, Msg("ev.awg_on")
        e.notifier = mock.Mock()
        e.event("info", m)
        e.notifier.engine_event.assert_called_once_with(m)
        e.trigger()
        self.assertTrue(e.wake.is_set())


# ------------------------------------------------------------------------ Я13б.29, п. 2: смена порта, упавший и остановленный сервер
NAME, DIR, CONF = "amnezia-awg2", "/opt/amnezia/awg", "/opt/amnezia/awg/awg0.conf"


class DockerFixture(unittest.TestCase):
    """Поддельный Docker на месте сокета, сети процессов — на месте nsenter: код панели до них — весь настоящий."""

    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        self.d = fakecmd.Docker()
        self.data, self.now = tempfile.mkdtemp(), [1000.0]
        self.addCleanup(shutil.rmtree, self.data)
        self.gate = {"on": False, "ports": set(), "pairs": False}
        for obj, name, new in ((system, "_UnixHTTP", self.d.conn), (system, "run", self.d.machine.run), (config, "DATA_DIR", self.data),
                               (config, "AWG_MODE", "container"), (config, "AWG_CONTAINER", ""), (config, "AWG_IFACE", ""),
                               (system.time, "sleep", self.nap), (system.time, "monotonic", lambda: self.now[0]),
                               (system, "_gate", self.gate), (system, "APP_AUTOSTART", os.path.join(self.data, "app-autostart.json")),
                               (system, "APP_HAND", os.path.join(self.data, "app-hand.json"))):
            p = mock.patch.object(obj, name, new)
            p.start()
            self.addCleanup(p.stop)

    def nap(self, secs):
        self.now[0] += secs
        if secs >= system.RESTART_HOLD:
            self.d.fall()                       # сервер, который не держится, к концу паузы упал

    def closed(self):
        return system.gate_ports()


class PortChangeTest(DockerFixture):
    """Смена порта: Docker отказал на любом шаге или сервер с новым портом не поднялся — прежний контейнер снова работает, со своим
    именем, портом, конфигом и автозапуском, а лишнего не осталось. Не поймали бы ни юнит-тесты, ни установка с обновлением."""

    def change(self, on_disk=False, gate=True, **kw):
        d = self.d
        d.cs[:] = [c for c in d.cs if c["name"] == "site"]
        d.log.clear()
        self.gate.update(on=False, ports=set())
        d.machine.nets[1].tables.clear()
        c = d.add(NAME, ports=[4242], files={CONF: "NEW", DIR + "/clientsTable": "[]"}, policy="unless-stopped",
                  mounts=[{"Destination": DIR, "Type": "bind", "Source": "/x"}] if on_disk else ())
        c["nets"].append("amnezia-dns-net")
        c.update(kw)
        self.was = c["id"]
        system.recreate_with_port(NAME, DIR, "awg0", 4242, 4343, "OLD", gate=gate)

    def one(self):
        """Единственный контейнер: имя обычное, работает, отметки о смене нет."""
        self.assertEqual([c["name"] for c in self.d.cs], [NAME])
        self.assertTrue(self.d.cs[0]["pid"])
        self.assertEqual(os.listdir(self.data), [])
        return self.d.cs[0]

    def test_done(self):
        for on_disk in (False, True):
            self.d.next_comes = "up"
            self.change(on_disk)
            c = self.one()
            self.assertNotEqual(c["id"], self.was)
            self.assertEqual((c["ports"], c["policy"], c["nets"]), ([4343], "unless-stopped", ["bridge", "amnezia-dns-net"]))
            # папки на диске хоста нет — всё содержимое из снятого образа: ключи и клиенты; есть — образ не снимается
            self.assertEqual(c["files"], {} if on_disk else {CONF: "NEW", DIR + "/clientsTable": "[]"})
            self.assertEqual(self.closed(), {4343})                     # до стража — закрыт: своим NAT мимо не уйдёт
        self.assertEqual(len(self.d.images), 1)

    def test_image_of_the_previous_change_goes(self):
        old = system.PORT_IMAGE + ":20260101-000000"
        self.d.images[old] = {}
        self.change(image=old)
        self.assertNotIn(old, self.d.images)

    def test_refused_or_did_not_come_up(self):
        for what in (("POST", "/stop", 500), ("POST", "/rename", 500), ("POST", "/commit", 500), ("POST", "/create", 409),
                     ("POST", "/connect", 500), ("POST", "/start", 500), "down", "falls"):
            with self.subTest(what):
                self.d.fail = [what] if isinstance(what, tuple) else []
                self.d.next_comes = what if isinstance(what, str) else "up"
                with self.assertRaises(system.SysError):
                    self.change()
                self.d.fail = []
                c = self.one()
                self.assertEqual((c["id"], c["ports"], c["policy"]), (self.was, [4242], "unless-stopped"))
                self.assertEqual(c["files"][CONF], "OLD")               # порт в конфиге и у Docker — один
                self.assertIn(4242, self.closed())                      # и прежний — через ворота, до стража
        self.d.next_comes = "falls"
        with self.assertRaises(system.SysError):
            self.change(gate=False)                                     # свой контейнер ставит стража сам
        self.assertEqual(self.closed(), set())

    def test_port_of_another_container(self):
        self.d.next_comes = "up"
        self.d.add("site", ports=[4343])
        with self.assertRaisesRegex(system.SysError, "already allocated"):
            self.change()
        self.assertEqual([(c["name"], bool(c["pid"]), c["ports"]) for c in self.d.cs], [("site", True, [4343]), (NAME, True, [4242])])

    def test_no_place_for_the_mark(self):
        """Отметку «идёт смена» не записать (диск полон) — смены нет: обрыв без неё оставил бы сервер выключенным навсегда (Л0.01)."""
        with mock.patch.object(system.os, "fsync", side_effect=OSError(28, "No space left")), self.assertRaises(system.SysError):
            self.change()
        self.assertEqual((self.d.cs[0]["id"], self.d.cs[0]["files"][CONF]), (self.was, "OLD"))
        self.assertEqual([x[1].split("?")[0].rsplit("/", 1)[1] for x in self.d.log], ["json", "archive"])

    def test_already_stopped(self):
        """Выключенный AmneziaWG включают с новым портом: Docker на «остановить» отвечает 304 — это не отказ."""
        self.d.next_comes = "up"
        d = self.d
        d.cs.clear()
        d.add(NAME, ports=[4242], files={CONF: "NEW"}, running=False)
        system.recreate_with_port(NAME, DIR, "awg0", 4242, 4343, "OLD")
        self.assertEqual(self.one()["ports"], [4343])


class GateTest(DockerFixture):
    """Ворота порта — на честном nft: «нет таблицы» и «нет такого порта» у настоящего — отказ."""

    def test_open_that_failed_is_remembered(self):
        """Я1б.17: nft не ответил — панель помнит, что ворота за ней, и открывает следующим проходом; иначе порт закрыт насовсем."""
        for how in ({"ports": [4242]}, {}):
            system.gate_close([4242])
            self.gate.update(on=False, ports=set())                     # закрывала прежняя панель: эта о воротах не знает
            with mock.patch.object(system, "run", side_effect=subprocess.TimeoutExpired("nft", 15)):
                system.gate_open(always=True, **how)
            self.assertTrue(system.gate_pending())
            self.assertEqual(self.closed(), {4242})
            system.gate_open(always=not how, **how)
            self.assertEqual((self.closed(), system.gate_pending()), (set(), False))
            self.assertNotIn("inet " + system.GATE_TABLE, self.d.machine.nets[1].tables)

    def test_nothing_to_open(self):
        system.gate_open(always=True)                                   # ворот нет — обычный случай удаления, отката, остановки
        system.gate_open(always=True, ports=[4242])
        system.gate_close([4242, 4343])
        system.gate_open(ports=[4242, 5555])
        self.assertEqual(self.closed(), {4343})                         # ворота соседнего входа — его

    def test_the_switch_leaves_the_gate(self):
        """Контейнер, поставленный не панелью, на месте — взгляд на выключатель его ворот не открывает: раньше стража — мимо выходов."""
        e, t = tr.eng(), tr.FakeRouter(tr.FakeSrv())
        system.gate_close([4242])
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(system, "awg_switched", []):
            e._sync_awg_switch(t, tr.st())
        self.assertEqual(self.closed(), {4242})


class NothingThereTest(DockerFixture):
    """Убрать то, чего уже нет, — обычное дело каждого прохода (Я13б.14): ответ «нет такого» — не ошибка, проход идёт дальше."""

    def test_exit_that_never_came_up(self):
        for t in (tr.FakeRouter(tr.FakeSrv()), FakeHost()):
            e = tr.eng()
            e.target, e.rt = t, {"u1": common.UpRT(1, "h", t.key)}
            e._stop_up("u1")
            self.assertEqual((e.rt, t.net.seen[-1]), ({}, ["ip", "link", "del", "awgr1"]))

    def test_teardown_where_nothing_stands(self):
        """«Вернуть всё напрямую», удаление и уход из режима: таблиц уже нет (их сбросили) — снятие доходит до конца, а не обрывается."""
        for t in (tr.FakeRouter(tr.FakeSrv()), FakeHost()):
            e = Engine(store.Store(os.path.join(self.data, "state.json")))
            e.target = t
            t.net.lacks = ["masquerade"]                                # и таблица «напрямую» вместо снятой не встала
            with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(system, "app_autostart_back"), \
                    mock.patch.object(routernet, "flush_exits") as last, mock.patch("app.inaddr.drop"), \
                    contextlib.ExitStack() as es:
                for n in ("_clear_shaping", "_drop_hold", "_input_rule", "_sox_input"):
                    es.enter_context(mock.patch.object(e, n))
                e.teardown()
            last.assert_called_once()

    def test_kind_of_the_link(self):
        net = self.d.machine.nets[1]
        self.assertTrue(routernet._probe_once(1))
        net.lacks = ["macvlan"]
        self.assertFalse(routernet._probe_once(2))
        self.assertEqual(list(net.links), ["eth0"])                     # пробные интерфейсы убраны

    def test_closing_an_input_with_no_guard(self):
        srv = tr.FakeSrv()
        self.assertTrue(routernet.close_input(srv))
        self.assertIn('iifname "awg0" reject', srv.guard)
        self.assertFalse(routernet.close_input(srv))                    # стоит — не трогать

    def test_service_that_is_off(self):
        t = FakeHost()
        del t.net.links["awg0"]
        for state in ("inactive", "failed"):
            t.net.units["awg-quick@awg0"] = state
            system.unit_ready(t.native, "awg-quick@awg0", "awg0")
        t.net.links["awg0"] = []                                        # остался от остановки, которую systemd не довёл
        system.unit_ready(t.native, "awg-quick@awg0", "awg0")
        self.assertFalse(t.is_up())


class StoppedServerTest(DockerFixture):
    """Остановленный контейнер, поставленный не панелью: файлы — только через Docker. Не нашлись — панель теряла бы цель, и выходы
    вставали и у клиентов WireGuard и SOCKS5."""

    def test_files_of_a_stopped_container(self):
        c = self.d.add(NAME, running=False, files={CONF: tr.CONF, DIR + "/awgr-x.conf": "", DIR + "/clientsTable": "[]"})
        a = system.awg_off_container(NAME, hand=True)
        self.assertEqual((a.iface, a.conf_path, a.exists, a.read_file(CONF)), ("awg0", CONF, True, tr.CONF))
        self.assertIsNone(a.read_file(DIR + "/none"))
        a.write_files([(CONF, "NEW", 0o600), (DIR + "/clientsTable", "[1]", 0o600)])
        self.assertEqual((c["files"][CONF], a.read_file(DIR + "/clientsTable")), ("NEW", "[1]"))
        self.assertFalse(system.awg_off_container(NAME).is_up())

    def test_which_container_is_the_server(self):
        self.d.add("awg-router")
        self.d.add("amnezia-awg2-old-20261230-010101")
        self.d.add("nextcloud-app-1")
        self.assertIsNone(system.find_amnezia_container())              # отложенный и чужие — не сервер
        self.d.add("amnezia-awg")
        self.assertEqual(system.find_amnezia_container(), "amnezia-awg")
        c = self.d.add(NAME)
        self.assertEqual(system.find_amnezia_container(), NAME)         # два сервера приложения — новый
        self.d.stop(c)
        self.assertEqual(system.find_amnezia_container(), "amnezia-awg")

    def test_host_mode_beside_a_container(self):
        self.d.add(NAME)
        with mock.patch.object(config, "AWG_MODE", "host"):
            t = system.discover()
        self.assertEqual((t.kind, t.iface), ("host", "awg0"))
        self.assertEqual(self.d.log, [])                                # режим хоста контейнер не ведёт и не спрашивает

    def test_stopped_by_hand_is_about_that_stop(self):
        """Остановили руками однажды — не «руками» навсегда: упал потом сам — панель поднимает."""
        with mock.patch.object(system, "_docker_run", return_value="boot 1:2"):
            system._hand_save("id 2026-12-01")
            self.assertTrue(system._hand_saved("id 2026-12-01"))
            self.assertFalse(system._hand_saved("id 2026-12-30"))
        with mock.patch.object(system, "_docker_run", return_value="boot 9:9"):
            self.assertFalse(system._hand_saved("id 2026-12-01"))       # Docker перезапускался


class ServerUpTest(DockerFixture):
    """«Поднялся» — это поднялся и держится; пропал — ответ «нет», а не ошибка, которая обрывает проход."""

    def test_holds(self):
        for comes, want in (("up", True), ("falls", False), ("down", False)):
            c = self.d.add("x-" + comes, comes=comes)
            self.assertIs(system._holds(lambda c=c: "awg0" in self.d.machine.nets[c["pid"]].links), want, comes)

    def test_interface_gone(self):
        for t in (FakeHost(), tr.FakeSrv()):
            self.assertTrue(t.is_up())
            del t.net.links["awg0"]
            self.assertIs(t.is_up(), False)

    def test_files_are_whole_before_they_are_in_place(self):
        """Питание пропало сразу после сохранения: на диске — весь текст, а не пустой awg0.conf (ключ сервера и все клиенты)."""
        t, seen = system.HostTarget("awg0"), []
        with mock.patch.object(system.HostTarget, "host_path", lambda s, p: self.data + p), \
                mock.patch.object(system.os, "fsync", side_effect=lambda fd: seen.append(os.fstat(fd).st_size)):
            t.write_files([("/a/awg0.conf", "x" * 100, 0o600), ("/a/names", "y" * 7, 0o600)])
        self.assertEqual(seen, [100, 7])

    def test_kernel_module(self):
        os.makedirs(self.data + "/module/amneziawg")
        self.assertEqual(hostnet.awg_module(self.data), {"loaded": True, "version": None})
        with open(self.data + "/module/amneziawg/version", "w") as f:
            f.write("3.1.20260812\n")
        self.assertEqual(hostnet.awg_module(self.data), {"loaded": True, "version": "3.1.20260812"})


# ------------------------------------------------------------------------- правила «на миг» и «до панели»: чьи клиенты в них
class NobodyIsForgottenTest(unittest.TestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        p = mock.patch.object(config, "DRY_RUN", False)
        p.start()
        self.addCleanup(p.stop)

    def test_closed_table_on_the_host(self):
        """Я1б.18: набор не встал — закрыт и выключенный сервер: его как раз запускают, и его клиенты пошли бы мимо. Прежний набор
        стоит — действует он: «закрыто» поверх него выключило бы интернет всем."""
        t, name = FakeHost(), "ip " + config.NFT_TABLE
        t.wg_net = None                                                     # WireGuard выключен
        tr.eng()._close_forward(t)
        self.assertIn(f'iifname {nftgen.ifm(["awg0", config.WG_IFACE])} reject', t.net.tables[name])
        t.net.tables[name] = good = "\tchain c_prerouting {\n\t}\n"
        tr.eng()._close_forward(t)
        self.assertEqual(t.net.tables[name], good)

    def test_container_without_start_sh(self):
        """Контейнер не панелью, без /opt/amnezia/start.sh: автозапуск Docker выключить — иначе после перезагрузки он раньше панели.
        Упал под рукой — «не прочитался», а не «не наш»: решит следующий проход."""
        srv = tr.FakeSrv()
        for gone, off in ((False, 1), (True, 0)):
            srv.gone = lambda gone=gone: gone
            with mock.patch.object(system, "app_autostart_off", return_value=False) as f, mock.patch.object(system, "app_autostart_forget"):
                tr.eng()._app_autostart(tr.FakeRouter(srv), tr.st())
            self.assertEqual(f.call_count, off)

    def test_two_addresses_are_two_ways(self):
        """Два клиента с разными «Напрямую — адрес» — две политики: иначе второй выходит с чужого адреса."""
        a, b = ({"rules": [], "default": nftgen.Addr(f"203.0.113.{k}", k), "domain": []} for k in (1, 2))
        pol, who = nftgen.layout({"rules": [], "default": "direct"}, {"10.8.1.2": a, "10.8.1.3": b}, set())
        self.assertEqual([pol[who[ip]]["default"].k for ip in ("10.8.1.2", "10.8.1.3")], [1, 2])

    def test_every_chain_and_set_is_there(self):
        """Файл «до панели» (addrs ещё нет) с адресом только в правиле: ядро не взяло бы файл с переходом в цепочку, которой нет, —
        после перезагрузки сервер на хосте пускал бы клиентов без правил."""
        rule = {"rules": [(["ru"], nftgen.Addr("203.0.113.1", 1))], "default": "direct", "domain": []}
        for hold in (True, False):
            text = nftgen.generate("awg0", {"ru": ["198.51.100.0/24"]}, [], rule, {"10.8.1.2": rule}, None, hold=hold)
            for word, kind in ((r"(?:goto|jump) (\w+)", "chain"), (r"@(\w+)", "(?:set|map)")):
                for x in set(re.findall(word, text)):
                    self.assertRegex(text, rf"(?m)^\t{kind} {x} \{{", hold)


# ------------------------------------------------------------------------------ Я13б.21: сохранил — соседнее на месте
class SaveKeepsTheRestTest(unittest.TestCase):
    """Окно меняет своё, а чужое — правила, списки, адреса — не трогает. Пять таких мест можно было сломать при зелёных тестах, и
    сайты пошли бы мимо выбранного выхода или «Блокировать»."""
    A, B = "203.0.113.1", "203.0.113.2"

    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        self.store = store.Store(os.path.join(d, "state.json"))
        self.e = Engine(self.store)
        for m in (exits, addrs, routing):
            for k, v in {"store": self.store, "engine": self.e, "refresh_now_or_bg": lambda x: None}.items():
                if hasattr(m, k):
                    p = mock.patch.object(m, k, v)
                    p.start()
                    self.addCleanup(p.stop)
        lst = lambda i, text: {"id": i, "kind": "domains", "name": i, "source": text}  # noqa: E731
        rule = lambda i, ids, out: {"id": i, "lists": ids, "outbound": out, "enabled": True, "comment": ""}  # noqa: E731
        self.rules = [rule("r1", ["d1"], "block"), rule("r2", ["own", "d2"], "up:u1"), rule("r3", ["d3"], "up:u2")]
        self.store.mutate(lambda st: (
            st.update(lists=[lst("d1", "a.com"), lst("own", "mine.com"), lst("d2", "b.com"), lst("d3", "c.com")],
                      clients={"K": {"outbound": "direct@" + self.B}}, upstreams=[
                          {"id": f"u{n}", "name": f"E{n}", "num": n, "config": f"socks5://198.51.100.{n}:1080", "enabled": True,
                           "fallback": "block", "quota_action": "notify", **({"own_list": "own"} if n == 1 else {"bind": self.B})}
                          for n in (1, 2)]),
            st["routing"].update(default="direct@" + self.A, rules=[dict(x) for x in self.rules]),
            st["settings"].update(out_hosts=[self.A, self.B])))

    def got(self):
        st = self.store.snapshot()
        return [x["id"] for x in st["lists"]], [(r["id"], r["lists"], r["outbound"]) for r in st["routing"]["rules"]]

    def was(self, own=True, u1=True):
        ids = ["d1", "own", "d2", "d3"] if own else ["d1", "d2", "d3"]
        return ids, [("r1", ["d1"], "block"), ("r2", ["own", "d2"] if own else ["d2"], "up:u1" if u1 else "up:u2"), ("r3", ["d3"], "up:u2")]

    def test_exit_window(self):
        """Стёрли свои сайты выхода — ушли только они: отмеченные списки, чужие правила и списки на месте."""
        put = lambda **kw: exits.edit_upstream(Req(kw), "u1")  # noqa: E731
        put(routing={"domains": "mine.com", "domain_lists": ["d2"], "net_lists": []})
        self.assertEqual(self.got(), self.was())                            # ничего не меняли
        put(routing={"domains": "", "domain_lists": ["d2"], "net_lists": []})
        self.assertEqual(self.got(), self.was(own=False))
        self.assertNotIn("own_list", self.up("u1"))

    def test_own_list_used_by_another_rule_stays(self):
        self.store.mutate(lambda st: st["routing"]["rules"][2]["lists"].append("own"))
        exits.edit_upstream(Req({"routing": {"domains": "", "domain_lists": ["d2"], "net_lists": []}}), "u1")
        self.assertIn("own", self.got()[0])

    def up(self, uid):
        return next(u for u in self.store.snapshot()["upstreams"] if u["id"] == uid)

    def test_exit_switch_and_address(self):
        for body, key, want in (({"enabled": False}, "enabled", False), ({"bind": self.A}, "bind", self.A), ({"bind": ""}, "bind", None)):
            exits.edit_upstream(Req(body), "u1")
            self.assertEqual(self.up("u1").get(key), want)
            self.assertEqual(self.got(), self.was())
        self.assertEqual((self.up("u2")["enabled"], self.up("u2")["bind"]), (True, self.B))

    def test_new_exit(self):
        """Новый выход: «Подключаться с адреса» — записан, его сайты — выше чужих правил, иначе они шли бы не через него."""
        exits.add_upstream(Req({"name": "E3", "config": "socks5://198.51.100.3:1080", "bind": self.B, "routing": {"domains": "new.com"}}))
        uid = next(u["id"] for u in self.store.snapshot()["upstreams"] if u["name"] == "E3")
        self.assertEqual((self.up(uid)["bind"], self.got()[1][0][2], self.got()[1][1:]), (self.B, "up:" + uid, self.was()[1]))

    def test_incoming_address_window(self):
        """Окно входящего адреса A: клиент, которому выбран B, остаётся на B — иначе у него другой адрес в конфиге."""
        self.store.mutate(lambda st: (st["settings"].update(client_host="203.0.113.9", extra_hosts=[self.A, self.B]), st.update(chost={"K": self.B})))
        self.e.clients = [{"public_key": k, "name": k, "ip": f"10.8.1.{n}", "proto": "awg"} for n, k in enumerate("KL", 2)]
        addrs.put_addr_in(Req({"host": self.A, "clients": ["L"]}))
        self.assertEqual(self.store.snapshot()["chost"], {"K": self.B, "L": self.A})

    def test_exit_deleted(self):
        exits.del_upstream(Req({"replace": "up:u2"}), "u1")
        ids, rules = self.got()
        self.assertEqual(ids, ["d1", "d2", "d3"])                           # ушёл только свой список
        self.assertEqual([(x[1], x[2]) for x in rules], [(["d1"], "block"), (["d2"], "up:u2"), (["d3"], "up:u2")])

    def test_outgoing_address_window(self):
        """Окно адреса A, «Сохранить» без единой правки: места и выходы, где выбран B, — на B."""
        before = self.store.snapshot()
        for a, place, ups in ((self.A, "default", []), (self.B, "client:K", ["u2"])):
            now = [x["key"] for x in addrs.addr_places(Req({}))["direct"] if x["addr"] == a]
            self.assertEqual(now, [place])
            addrs.put_addr_out(Req({"addr": a, "direct": now, "exits": ups}))
            st = self.store.snapshot()
            self.assertEqual((st["routing"], st["clients"], st["upstreams"]), (before["routing"], before["clients"], before["upstreams"]))

    def test_ready_rules_again(self):
        """«Готовые правила» нажали ещё раз: свои правила человека — выше и ниже — на месте и в том же порядке."""
        with mock.patch.object(self.e.srv, "update_server", return_value={}):
            routing.country_preset(Req({"cc": "ru"}))
            self.store.mutate(lambda st: st["routing"]["rules"].append(dict(self.rules[0], id="r9", outbound="up:u2")))
            rows = self.got()[1]
            self.assertEqual(rows[:3], self.was()[1])
            for _ in range(2):
                routing.country_preset(Req({"cc": "ru"}))
        key = lambda rs: [(x[1], x[2]) for x in rs]  # noqa: E731
        self.assertEqual(sorted(key(self.got()[1])), sorted(key(rows)))
        mine = [x for x in self.got()[1] if x[0] in ("r1", "r2", "r3", "r9")]
        self.assertEqual(mine, [x for x in rows if x[0] in ("r1", "r2", "r3", "r9")])


class FallbackChainTest(unittest.TestCase):
    """Я1а.17: «если сервер не отвечает — другой выход», и так по цепочке. Предел — от круга, а не от цепочки."""

    def chain(self, n, last="up"):
        """n выходов, каждый — резерв предыдущего; работает только последний."""
        e = tr.eng()
        ups = [{"id": f"u{i}", "num": i, "enabled": True, "config": "", "fallback": f"up:u{i + 1}" if i < n else "block"} for i in range(1, n + 1)]
        e.health = {u["id"]: {"state": "up" if u["num"] == n else "error", "healthy": u["num"] == n and last == "up"} for u in ups}
        e.over_quota = lambda u: False
        return e, {"settings": {}, "routing": {"default": "up:u1", "rules": []}, "upstreams": ups}

    def test_chain(self):
        for n in (2, 3, 7, 8, 40):              # из восьми, где работает последний, выходил «Блокировать» (Я1а.07)
            e, st = self.chain(n)
            self.assertEqual(e.resolve("up:u1", st), n)
            e, st = self.chain(n, last="error")
            self.assertEqual(e.resolve("up:u1", st), "block")

    def test_circle(self):
        """Круг через лимит (выход → по лимиту второй → его резерв первый) `checks.fallback_loops` не ловит: держит только предел."""
        e, st = self.chain(2)
        st["upstreams"][0]["fallback"], st["upstreams"][1]["fallback"] = "block", "up:u1"
        e.health = {"u1": {"state": "up", "healthy": True}, "u2": {"state": "error", "healthy": False}}
        e.over_quota = lambda u: u["id"] == "u1"
        e.quota_target = lambda u: "up:u2"
        self.assertEqual(e.resolve("up:u1", st), "block")


if __name__ == "__main__":
    unittest.main()

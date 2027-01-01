"""1.27.0, этап 3.1, часть 3б — движок выходов SOCKS5 (app/engine/sox.py) и их дорога (nftgen.sox_chains): запуск и присмотр за
программой, порты, маршруты, учёт, предел правила, «жив ли», обрыв соединений при смене пути. Настоящее ядро — в своей сети
(`unshare -n`, только root): RoadTest запускает этот же файл. Каждая защита проверена ломкой (скрипт вне репозитория).
python3 -m unittest tests.test_v127_s31f"""
import contextlib
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import balance, config, ctflush, nftgen, routernet, socks, socksout as so, system, traffic  # noqa: E402
from app.engine import common, sox, tunnels  # noqa: E402

import sox_net  # noqa: E402
import test_v127_router as tr  # noqa: E402
import test_v127_s31e as e31  # noqa: E402

INNER = os.environ.get("AWGR_S31F_INNER") == "1"
SITE, SITE2 = "198.51.100.80", "198.51.100.81"
CLIENT, SERVER, PUB = "10.8.1.2", "10.8.1.1", "203.0.113.9"
M1, M2 = nftgen.mark_for(1), nftgen.mark_for(2)


def up(n=1, port=1080, host="127.0.0.1", **kw):
    return {"id": f"u{n}", "num": n, "name": f"x{n}", "enabled": True, "config": f"socks5://alice:s3cret@{host}:{port}",
            "fallback": "block", **kw}


def state(ups, default="up:u1", rules=(), clients=None, **settings):
    st = tr.st(**settings)
    st.update(upstreams=list(ups), lists=[{"id": "n1", "kind": "cidrs"}], clients=clients or {},
              routing={"rules": list(rules), "default": default})
    return st


def engine(t):
    """Настоящий Engine с тем, что читает проход; цель — t."""
    e = tr.eng()
    e.target, e.rt, e.health, e._up_fail, e._parsed = t, {}, {}, {}, {}
    e.kernel_fallback, e.server_engine, e._srv_iface, e._waiting = None, "go", True, set()
    e._socks_res, e._socks_busy, e._beyond_res, e._beyond_busy = {}, set(), {}, set()
    e.traffic = traffic.Traffic()
    e.acct_state, e.acct_error, e._acct_key, e._acct_retry, e.racct_state = None, None, None, 0.0, None
    e.clients = [{"public_key": "a", "ip": CLIENT, "name": "a", "proto": "awg"}]
    e.bal, e.bal_new, e.bal_nums, e._addr_live, e._labels, e._rlim_ok = {}, None, set(), {}, True, None
    e._sniff_slots, e.sni_state, e._hold_unknown = {}, None, None
    e._cidrs = lambda lid: {"n1": [SITE2 + "/32"]}[lid]
    e.wake = threading.Event()
    e.docker_block = lambda t, st: None
    e.own_nets = lambda t: ["10.8.1.0/24"]
    return e


# ============================================================================================ без ядра
class FakeT:
    """Цель: команды запоминаются; answers — {первое слово после ключевого: ответ}."""

    def __init__(self, kind="router", key="k"):
        self.kind, self.key, self.iface, self.pid, self.log, self.rc, self.link = kind, key, "awg0", 1, [], 0, {}

    def ns(self, cmd, input=None, **kw):  # noqa: A002
        self.log.append((cmd, input))
        return mock.Mock(returncode=self.rc, stdout="[]", stderr="no such thing")
    native = ns


class UnitCase(unittest.TestCase):
    """Движок без ядра: программа — подменённые ответы (self.answers — по op), время — self.now."""

    def setUp(self):
        self.now, self.asked, self.started, self.dirs = 1000.0, [], [], tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dirs)
        self.t = FakeT()
        e = self.e = engine(self.t)
        e.event = lambda level, msg: e.events.append((level, msg.key, msg.p.get("name")))
        e.events = []
        self.answers = {"stats": self.stats, "reload": lambda m: {"ok": True, "failed": []}, "conns": lambda m: {"conns": []},
                        "cut": lambda m: {"ok": True, "cut": 0}}
        real_popen = subprocess.Popen

        def popen(cmd, **kw):
            if cmd[0] != "nsenter":
                return real_popen(cmd, **kw)
            p = mock.Mock(pid=4242, returncode=None)
            p.poll.side_effect = lambda: p.returncode
            p.terminate.side_effect = lambda: setattr(p, "returncode", -15)
            self.started.append(cmd)
            return p
        for p in (mock.patch.object(config, "DRY_RUN", False), mock.patch.object(sox, "clock", lambda: self.now),
                  mock.patch.object(common, "clock", lambda: self.now), mock.patch.object(sox.time, "sleep", lambda s: None),
                  mock.patch.object(sox.subprocess, "Popen", popen),
                  mock.patch.object(sox.socksinput, "control", lambda path, m, timeout=0: self.answers[m["op"]](m)),
                  mock.patch.object(system, "client_ifaces", lambda t: ["awg0"]),
                  *(mock.patch.object(sox, k, os.path.join(self.dirs, k)) for k in ("SOX_CONF", "SOX_CTL", "SOX_HAND", "SOX_BEAT", "LOG_DIR", "RUN_DIR"))):
            p.start()
            self.addCleanup(p.stop)
        os.mkdir(sox.LOG_DIR)
        os.mkdir(sox.RUN_DIR)
        real_ask = e.sox_ask
        e.sox_ask = lambda m, quiet=False: self.asked.append(m) or real_ask(m, quiet)

    def conf(self):
        with open(sox.SOX_CONF) as f:
            return json.load(f)

    def stats(self, m):
        c = self.conf()
        return {"ok": True, "ports": [x["port"] for x in c["listen"]], "exits": {u: {} for u in c["exits"]}}

    def run_exit(self, n, ip="192.0.2.7", **kw):
        r = common.UpRT(n, "h", self.t.key, "socks5")
        r.socks_ip = ip
        for k, v in kw.items():
            setattr(r, k, v)
        self.e.rt[f"u{n}"] = r
        return r

    def ops(self):
        out, self.asked = [m["op"] for m in self.asked], []
        return out


class PortsTest(UnitCase):
    def ports(self, exits, pairs=()):
        return self.e._sox_assign(dict.fromkeys(exits), set(pairs))

    def test_a_pair_keeps_its_port(self):
        a = self.ports(["u1", "u2"], [("u1", 3)])
        self.assertEqual(len(set(a.values())), 3)
        b = self.ports(["u0", "u1", "u2"], [("u1", 3), ("u2", 1)])
        self.assertEqual({k: b[k] for k in a}, a)                   # новый выход чужих портов не сдвигает

    def test_gone_pair_is_open_one_more_pass(self):
        """Правила nftables меняются после программы: до них пакеты идут на прежний порт."""
        a = self.ports(["u1"], [("u1", 3)])
        self.ports(["u1"])
        self.assertEqual(self.e._sox_late, {a[("u1", 3)]: "u1"})
        self.ports(["u1"])
        self.assertEqual(self.e._sox_late, {})

    def test_port_of_a_removed_exit_is_not_given_at_once(self):
        a = self.ports(["u1"])
        b = self.ports(["u2"])
        self.assertNotEqual(a[("u1", None)], b[("u2", None)])       # по прежним правилам клиенты u1 попали бы в u2
        self.assertEqual(self.e._sox_late, {})                      # и выход удалён — его порт закрыт сразу

    def test_busy_port_is_left_for_a_while(self):
        self.e._sox_bad = {config.SOX_PORTS[0]: self.now + 600}
        self.assertEqual(self.ports(["u1"])[("u1", None)], config.SOX_PORTS[1])
        self.now += 601
        self.e._sox_ports = {}
        self.assertEqual(self.ports(["u1"])[("u1", None)], config.SOX_PORTS[0])

    def test_too_many_pairs(self):
        got = self.ports(["u1", "u2"], [(u, j) for u in ("u1", "u2") for j in range(2000)])
        self.assertEqual(len(got), 2 + sox.SOX_PAIRS_MAX)           # лишним правилам — порт выхода без своего предела
        self.assertIn(("u2", None), got)

    def test_ports_for_the_rules(self):
        a = self.ports(["u1", "u2"], [("u1", 3)])
        self.assertEqual(self.e.sox_ports("u1"), {"port": a[("u1", None)], "lims": {3: a[("u1", 3)]}})
        self.assertEqual(self.e.sox_ports("нет"), {"port": None, "lims": {}})


class PairsTest(UnitCase):
    """Какие пары «выход, ограничение правила» встречаются: порт есть у каждой, иначе предел не действовал бы."""

    def pairs(self, rules, clients=None, ups=None, default="direct"):
        ups = ups or [up(1), up(2, host="192.0.2.8"), {"id": "a3", "num": 3, "name": "awg", "enabled": True, "config": "", "fallback": "block"}]
        for u in ups[:2]:
            self.run_exit(u["num"])
        self.e.health = {u["id"]: {"healthy": True} for u in ups}
        s = state(ups, default, rules, clients)
        self.e._rlim_ok = True
        self.e.limits_on = lambda: True
        self.lims = {k: v[0] for k, v in self.e.rule_limits(s).items()}
        return self.e._sox_pairs(s)

    @staticmethod
    def rule(rid, to, lst="n1", **kw):
        return {"id": rid, "lists": [lst], "outbound": to, "enabled": True, "rate_down": 8, **kw}

    def test_rules(self):
        got = self.pairs([self.rule("r1", "up:u1"), self.rule("r2", "up:a3"), self.rule("r3", "direct"),
                          self.rule("r4", "up:u2", rate_down=None)])
        self.assertEqual(got, {("u1", self.lims["r1"])})

    def test_rule_by_names(self):
        """Правило по доменам: сам сайт ведёт посредник, а QUIC по имени — с меткой выхода и номером правила."""
        with mock.patch.object(self.e, "_policies", lambda s: ({"rules": [], "domain": [(["d1"], "up:u1")], "dlims": [4]}, {})):
            got = self.pairs([self.rule("r1", "direct")])
        self.assertEqual(got, {("u1", 4)})

    def test_policy_of_a_client(self):
        with mock.patch.object(self.e, "_policies", lambda s: ({"rules": [], "domain": []},
                                                               {CLIENT: {"rules": [(["n1"], 2)], "lims": [5], "domain": []}})):
            got = self.pairs([self.rule("r1", "direct")])
        self.assertEqual(got, {("u2", 5)})

    def test_own_rules_of_a_client(self):
        got = self.pairs([], {"a": {"rules_mode": "custom", "rules": [self.rule("r9", "up:u2")]}})
        self.assertEqual(got, {("u2", self.lims["a|r9"])})
        got = self.pairs([], {"a": {"rules_mode": "custom", "rules": [self.rule("r9", "up:u2", balance=["u1", "u2"])]}})
        self.assertEqual(got, {(u, self.lims["a|r9"]) for u in ("u1", "u2")})

    def test_every_exit_of_a_balanced_rule(self):
        got = self.pairs([self.rule("r1", "up:u1", balance=["u1", "u2", "a3"])])
        self.assertEqual(got, {("u1", self.lims["r1"]), ("u2", self.lims["r1"])})

    def test_fallback(self):
        ups = [up(1, fallback="up:u2"), up(2, host="192.0.2.8")]
        with mock.patch.object(type(self.e), "resolve", lambda s, o, st, *a, **k: 2 if o == "up:u1" else o):
            got = self.pairs([self.rule("r1", "up:u1")], ups=ups)
        self.assertEqual(got, {("u2", self.lims["r1"])})            # выход лежит — порт у того, кто его заменяет


class ConfTest(UnitCase):
    def test_what_the_program_gets(self):
        self.run_exit(1, mark=0x2101, burst=True)
        self.run_exit(2, ip="192.0.2.8")
        ups = [up(1, rate_up=5, rate_down=8), {**up(2, host="192.0.2.8"), "config": "socks5://192.0.2.8:1081"}]
        with mock.patch.object(sox, "tcp_mem", lambda: [1, 2, 3]):
            self.e._sync_sox(self.t, state(ups))
        c = self.conf()
        self.assertEqual(c["exits"], {
            "u1": {"ip": "192.0.2.7", "port": 1080, "user": "alice", "password": "s3cret", "mark": 0x2101, "burst": True, "up": 625_000, "down": 1_000_000},
            "u2": {"ip": "192.0.2.8", "port": 1081, "user": "", "password": "", "mark": 0, "burst": False, "up": 0, "down": 0}})
        self.assertEqual((c["beat"], c["cc"], c["tcp_mem"], c["nets"]), (sox.SOX_BEAT, "bbr", [1, 2, 3], ["10.8.1.0/24"]))
        self.assertEqual([(x["exit"], x["lim"]) for x in c["listen"]], [("u1", None), ("u2", None)])
        self.assertEqual(os.stat(sox.SOX_CONF).st_mode & 0o777, 0o600)         # пароли прокси
        self.assertEqual(self.started, [["nsenter", "-t", "1", "-n", "--", "python3", sox.SOCKSOUT, "--conf", sox.SOX_CONF, "--ctl", sox.SOX_CTL,
                                         "--hand", sox.SOX_HAND]])
        with open(sox.SOX_CONF, "rb") as f:
            p = so.Conf(f.read())                                   # и сама программа это понимает
        self.assertEqual((p.exits["u1"]["rates"], sorted(p.listen.values())), ((625_000, 1_000_000), [("u1", None), ("u2", None)]))

    def test_limits_of_rules(self):
        self.run_exit(1)
        s = state([up(1)], rules=[PairsTest.rule("r1", "up:u1", rate_up=4)])
        self.e.limits_on = lambda: True
        self.e.health = {"u1": {"healthy": True}}
        self.e._sync_sox(self.t, s)
        c, j = self.conf(), self.e.rule_limits(s)["r1"][0]
        self.assertEqual(c["limits"], {str(j): {"down": 1_000_000, "up": 500_000}})
        self.assertEqual([x["lim"] for x in c["listen"]], [None, str(j)])

    def test_tcp_mem(self):
        for text, want in (("100 200 300\n", [100, 200, 300]), ("", None), ("1 2", None), ("0 1 2", None), ("a b c", None)):
            p = os.path.join(self.dirs, "mem")
            with open(p, "w") as f:
                f.write(text)
            self.assertEqual(sox.tcp_mem(p), want, text)
        self.assertIsNone(sox.tcp_mem(os.path.join(self.dirs, "nope")))        # в сети без этого файла — программа решает сама


class KeeperTest(UnitCase):
    """Запуск и присмотр за программой."""

    def go(self, n=1, **kw):
        self.st = state([up(i + 1, **kw) for i in range(n)])
        self.e._sync_sox(self.t, self.st)

    def test_the_same_settings_are_not_sent_again(self):
        self.run_exit(1)
        self.go()
        self.assertEqual(self.ops(), ["stats", "stats"])
        self.go()
        self.assertEqual((self.ops(), len(self.started)), ([], 1))
        self.go(rate_down=8)                                        # новый предел — без перезапуска: соединения живут
        self.assertEqual((self.ops(), len(self.started)), (["reload"], 1))

    def test_settings_not_taken_are_sent_again(self):
        self.run_exit(1)
        self.go()
        self.answers["reload"] = lambda m: None
        self.go(rate_down=8)
        self.answers["reload"] = lambda m: {"ok": True, "failed": []}
        self.ops()
        self.go(rate_down=8)
        self.assertEqual(self.ops(), ["reload"])

    def test_the_last_exit_is_gone(self):
        r = self.run_exit(1)
        self.go()
        p = self.e.sox.proc
        del self.e.rt["u1"]
        self.go()
        self.assertTrue(p.terminate.called)
        self.assertIsNone(self.e.sox)
        self.assertFalse(os.path.exists(sox.SOX_CONF))              # пароли на диске не остаются
        self.e.rt["u1"] = r
        self.go()
        self.assertEqual(len(self.started), 2)                      # включили сразу снова — без паузы

    def test_dead_after_work_is_started_at_once(self):
        self.run_exit(1)
        self.go()
        self.now += sox.SOX_PAUSE
        self.e.sox.proc.returncode = -9
        self.go()
        self.assertEqual((len(self.started), self.e.events), (2, [("warn", "ev.exit_down", "x1")]))

    def test_dead_at_once_waits(self):
        self.run_exit(1)
        self.go()
        self.e.sox.proc.returncode = 1
        self.now += 2
        self.go()
        self.assertEqual((len(self.started), self.e.sox), (1, None))
        self.now += sox.SOX_PAUSE
        self.go()
        self.assertEqual(len(self.started), 2)

    def test_journal_is_not_flooded(self):
        self.run_exit(1)
        for _ in range(6):
            self.go()
            self.now += sox.SOX_PAUSE
            self.e.sox.proc.returncode = 1
        self.go()
        self.assertEqual(len(self.e.events), 1)
        self.now += 60
        self.e.sox.proc.returncode = 1
        self.go()
        self.assertEqual(len(self.e.events), 2)

    def test_hung_is_restarted(self):
        self.run_exit(1)
        self.go()
        with open(sox.SOX_BEAT, "w"):
            pass
        self.go()
        self.now += sox.SOX_HANG - 1
        self.go()
        self.assertEqual(len(self.started), 1)
        self.now += 2
        p = self.e.sox.proc
        self.go()
        self.assertTrue(p.terminate.called)
        self.assertEqual(len(self.started), 2)

    def test_server_container_is_new(self):
        """Контейнер маршрутизатора перезапущен: программа осталась в прежней сети."""
        self.run_exit(1)
        self.go()
        self.t.key = "k2"
        self.go()
        self.assertEqual((len(self.started), self.e.events), (2, []))      # не «упала»

    def test_does_not_start(self):
        self.run_exit(1)

        def popen(cmd, stdout=None, **kw):
            stdout.write("no module named x")
            stdout.flush()
            return mock.Mock(poll=lambda: 3, returncode=3)
        with mock.patch.object(sox.subprocess, "Popen", popen):
            self.go()
        self.assertIsNone(self.e.sox)
        self.assertIn("no module named x", self.e.sox_error.p["detail"])
        self.now += sox.SOX_PAUSE
        self.go()
        self.assertIsNone(self.e.sox_error)

    def test_busy_port_is_replaced_at_once(self):
        self.run_exit(1)
        busy = {config.SOX_PORTS[0], config.SOX_PORTS[1]}
        self.answers["stats"] = lambda m: {**self.stats(m), "ports": [p for p in self.stats(m)["ports"] if p not in busy]}
        self.answers["reload"] = lambda m: {"ok": True, "failed": [x["port"] for x in self.conf()["listen"] if x["port"] in busy]}
        self.go()
        self.assertEqual(self.e.sox_ports("u1")["port"], config.SOX_PORTS[2])
        self.assertEqual(len(self.started), 1)

    def test_watch(self):
        """Присмотр раз в секунду: упала — проход сейчас же; нет дольше срока — проход, и клиенты по резерву."""
        self.run_exit(1)
        self.go()
        self.e.sni = self.e.dns = None
        self.e.wake = mock.Mock()

        def tick():
            self.e.stop_ev = mock.Mock(wait=mock.Mock(side_effect=[False, True]))
            self.e._watch_sni()
            got, self.e.wake = self.e.wake.set.called, mock.Mock()
            return got
        self.assertFalse(tick())
        self.e.sox.proc.returncode = -9
        self.assertTrue(tick())
        self.e.sox = None
        r = self.e.rt["u1"]
        r.sox_lost, self.e.health = self.now, {"u1": {"healthy": True}}
        self.assertFalse(tick())
        self.now += sox.SOX_GRACE
        self.assertTrue(tick())
        self.e.health["u1"]["healthy"] = False
        self.assertFalse(tick())                                    # проход уже был


class AliveTest(UnitCase):
    """Программы нет — сначала отказ (её поднимают), и только потом резерв выхода: с «Напрямую» он ведёт мимо."""

    def test_grace(self):
        r, ok = self.run_exit(1), {"ports": [10500], "exits": {"u1": {}}}
        self.e._sox_ports = {("u1", None): 10500}
        self.assertTrue(self.e.sox_alive("u1", r, ok))
        self.assertTrue(self.e.sox_alive("u1", r, None))
        self.now += sox.SOX_GRACE - 1
        self.assertTrue(self.e.sox_alive("u1", r, {**ok, "ports": []}))
        self.now += 1
        for bad in (None, {**ok, "ports": []}, {**ok, "exits": {}}):
            self.assertFalse(self.e.sox_alive("u1", r, bad), bad)
        self.assertTrue(self.e.sox_alive("u1", r, ok))
        self.assertTrue(self.e.sox_alive("u1", r, None))            # срок — заново

    def test_hung_is_back_before_the_fallback(self):
        """Зависшую замечают через SOX_HANG (и секунду присмотра) — к этому времени клиенты ещё не на резерве."""
        r = self.run_exit(1)
        self.e.sox_alive("u1", r, None)                             # зависла сразу после ответа
        self.now += sox.SOX_HANG + 5
        self.assertTrue(self.e.sox_alive("u1", r, None))


    def check_proxy(self, r, **got):
        seen = []

        class Now:
            def __init__(self, target, **kw):
                self.start = target
        with mock.patch.object(tunnels.threading, "Thread", Now), \
                mock.patch.object(socks, "check_in", lambda t, conf, ip: seen.append(conf) or {"ok": True, "ms": 5, "at": self.now, "error": None, **got}):
            self.e._socks_res.clear()
            self.e._socks_health(self.t, up(1), r, self.now, None, {"upstreams": [up(1)]})
        return seen[0]

    def test_what_the_proxy_can(self):
        """Рукопожатие одной отправкой — только прокси, который его понимает; «не узнать» — оставить, как было."""
        r = self.run_exit(1)
        self.e.trigger = mock.Mock()
        self.assertIs(self.check_proxy(r, burst=True)["burst"], True)
        self.assertIs(r.burst, True)
        self.assertTrue(self.e.trigger.called)
        for got, want in (({"burst": None}, True), ({}, True), ({"burst": False}, False), ({"burst": None}, False)):
            self.check_proxy(r, **got)
            self.assertIs(r.burst, want, got)


class CutTest(UnitCase):
    """Обрыв в программе соединений, у которых сменился путь."""

    def setUp(self):
        super().setUp()
        self.run_exit(1)
        self.e.sox = mock.Mock()
        block, direct = {"rules": [], "default": "block"}, {"rules": [], "default": "direct"}
        self.job = {"clients": {CLIENT: {"old": direct, "new": block}}, "lists": {}, "nets": []}

    def cuts(self):
        out, self.asked = [(m["exits"], m["conns"]) for m in self.asked if m["op"] == "cut"], []
        return out

    @staticmethod
    def busy(m):
        raise OSError("busy")

    def test_connections_with_a_new_path(self):
        self.answers["conns"] = lambda m: {"conns": [[CLIENT, SITE, "u1", 6, 443]]}
        self.e._cut_sox(self.t, self.job, ())
        self.assertEqual(self.cuts(), [([], [[CLIENT, SITE]])])
        self.e._cut_sox(self.t, {"clients": {CLIENT: {"old": self.job["clients"][CLIENT]["old"], "new": self.job["clients"][CLIENT]["old"]}},
                         "lists": {}, "nets": []}, ())
        self.assertEqual(self.cuts(), [])                           # путь тот же

    def test_no_answer_is_asked_again(self):
        self.answers["conns"] = self.busy
        self.e._cut_sox(self.t, self.job, ())
        self.assertEqual(self.cuts(), [])
        self.answers["conns"] = lambda m: {"conns": [[CLIENT, SITE, "u1", 17, 443]]}
        self.answers["cut"] = self.busy
        st = state([up(1)])
        self.e.health = {"u1": {"healthy": True}}
        self.e._sox_drops(self.t, st)
        self.assertEqual(self.cuts(), [([], [[CLIENT, SITE]])])
        self.answers["cut"] = lambda m: {"ok": True, "cut": 1}
        self.e._sox_drops(self.t, st)
        self.assertEqual(self.cuts(), [([], [[CLIENT, SITE]])])
        self.e._sox_drops(self.t, st)
        self.assertEqual(self.cuts(), [])

    def test_exit_went_down(self):
        st = state([up(1)])
        self.e.health = {"u1": {"healthy": True}}
        self.e._sox_drops(self.t, st)
        self.assertEqual((self.cuts(), self.t.log), ([], []))
        self.e.health = {"u1": {"healthy": False}}
        self.e._sox_drops(self.t, st)
        self.assertEqual(self.cuts(), [(["u1"], [])])
        (cmd, job), = self.t.log
        self.assertEqual((os.path.basename(cmd[1]), json.loads(job)), ("ctflush.py", {"marks": [M1], "who": [CLIENT]}))
        self.e._sox_drops(self.t, st)
        self.assertEqual(self.cuts(), [])                           # один раз

    def test_limit_of_an_exit_is_reached(self):
        self.e._cut_sox(self.t, {}, {"u1"})
        self.assertEqual(self.cuts(), [(["u1"], [])])

    def test_no_program_no_connections(self):
        self.e.sox = None
        self.e._cut_sox(self.t, self.job, {"u1"})
        self.assertEqual((self.asked, any(self.e._sox_todo.values())), ([], False))


class FirewallTest(UnitCase):
    """Режим хоста: пакет, отданный программе, для ufw — входящий."""

    def test_host_only(self):
        self.e._sox_input(self.t, "add")
        self.assertEqual(self.t.log, [])
        self.t.kind = "host"
        with mock.patch.object(system, "client_ifaces", lambda t: ["awg0", "awgw0"]):
            self.e._sox_input(self.t, "add")
        cmd = self.t.log[0][0][-1]
        for i in ("awg0", "awgw0"):
            rule = f"INPUT -i {i} -m mark --mark 0x2000/0xffffff00 -m addrtype ! --dst-type LOCAL -j ACCEPT"
            self.assertIn(f"iptables -C {rule} 2>/dev/null || {{ iptables -I {rule} && echo AWGR_BACK; }}", cmd)

    def test_all_of_it_is_taken_away(self):
        self.t.kind = "host"
        self.run_exit(1)
        self.e._sync_sox(self.t, state([up(1)]))
        self.t.log.clear()
        self.e.rt.clear()
        self.e._sync_sox(self.t, state([up(1)]))
        cmd = self.t.log[0][0][-1]
        for i in ("awg0", config.WG_IFACE, config.SOCKS_IFACE):     # и у протокола, который уже выключили
            self.assertIn(f"iptables -D INPUT -i {i} -m mark", cmd)
        self.assertNotIn("-I INPUT", cmd)


class KernelProbeTest(UnitCase):
    def test_ways(self):
        for codes, want in (([0], "reject"), ([1, 0], "drop"), ([1, 1], "no such thing")):
            self.e._sox_kernel, left, gone = None, list(codes), []

            def ns(cmd, left=left, gone=gone, **kw):
                if cmd[1] == "delete":
                    gone.append(cmd[-1])
                    return
                self.assertNotIn("-c", cmd)                         # 5.4 так не проверяет, где «отказ» стоит
                with open(cmd[-1]) as f:
                    self.assertIn("tproxy", f.read())
                return mock.Mock(returncode=left.pop(0), stdout="", stderr="no such thing")
            self.t.ns = ns
            self.assertEqual(self.e.sox_probe(self.t), want)
            self.assertEqual(self.e.sox_probe(self.t), want)        # один раз на цель
            self.assertEqual((left, gone), ([], [sox.PROBE] if want != "no such thing" else []))

    def test_rules_of_an_old_kernel(self):
        """5.4 (Ubuntu 20.04): отказа в prerouting нет — весь набор правил из-за одной строки не встал бы."""
        self.run_exit(1)
        self.e.health = {"u1": {"healthy": True}}
        for way in ("reject", "drop"):
            self.e._sox_kernel = (self.t.key, way)
            self.t.kind = "host"
            with mock.patch.object(system, "closed_ifaces", lambda t: []), \
                    mock.patch.object(system, "client_groups", lambda t, strict=False: [("awg", "iface", "awg0")]):
                text = self.e.build_ruleset(self.t, state([up(1)]), None).split("chain c_socks {")[1].split("\n\t}")[0]
            self.assertEqual(" reject with" in text, way == "reject")

    def test_kernel_cannot(self):
        """Ядро без tproxy: выход не запускается и говорит почему, остальное работает."""
        self.e._sox_kernel = (self.t.key, "Could not process rule: No such file or directory")
        with mock.patch.object(socks, "resolve", lambda h: "192.0.2.7"), self.assertRaises(system.SysError) as c:
            self.e._start_socks(self.t, common.UpRT(1, "h", "k", "socks5"), self.e.parsed(up(1)))
        self.assertIn("No such file", str(c.exception.msg.p))


class RulesTextTest(unittest.TestCase):
    """Текст правил (nftgen)."""
    AWG = {"num": 3, "snat": "10.9.0.2", "mtu": 1280}
    SOX = {"num": 1, "snat": "", "mtu": 8500, "sox": {"port": 10500, "lims": {2: 10501}}}

    def text(self, ups, pol=None, **kw):
        return nftgen.generate("awg0", {}, ups, pol or {"rules": [], "default": 1}, {}, **kw)

    def test_nothing_new_without_such_an_exit(self):
        a = self.text([self.AWG], {"rules": [], "default": 3}, labels=True, limits={0: (1000, 1000)})
        for x in ("c_socks", "tproxy", "dnat limit", "admin-prohibited\n\t\tct mark"):
            self.assertNotIn(x, a)
        self.assertNotIn("_m", nftgen.acct_ruleset("awg0"))
        self.assertNotIn("c_racct_input", nftgen.racct_ruleset("awg0", [0]))

    def test_no_tunnel_lines_for_it(self):
        a = self.text([self.AWG, self.SOX])
        self.assertIn('"awgr3"', a)
        self.assertNotIn('"awgr1"', a)

    def test_ports(self):
        c = "\n".join(nftgen.sox_chains("awg0", [self.SOX]))
        own, plain = (c.index(f"meta mark {M1:#x} {x}meta l4proto {{ tcp, udp }} tproxy to 127.0.0.1:{p} accept")
                      for x, p in ((f"ct label {config.RULE_LIM_BASE + 2} ", 10501), ("", 10500)))
        self.assertLess(own, plain)                                 # правило с пределом — раньше порта без предела
        self.assertLess(c.index(f"meta mark {config.MARK_BLOCK:#x} reject"), c.index("tproxy"))
        self.assertTrue(c.index("ct status dnat return") < c.index("fib daddr type local return") < c.index("tproxy"))

    def test_no_port_is_a_refusal(self):
        for s in ({"port": None, "lims": {}}, {"port": None}):
            c = "\n".join(nftgen.sox_chains("awg0", [{"num": 1, "sox": s}]))
            self.assertNotIn("tproxy", c)
            self.assertIn("meta l4proto tcp reject with tcp reset\n\t\treject with icmp type admin-prohibited\n\t}", c)

    def test_old_kernel(self):
        a = self.text([self.SOX], sox_reject=False).split("chain c_socks {")[1].split("chain c_socks_out")[0]
        self.assertNotIn("reject", a)
        self.assertIn(f"meta mark {config.MARK_BLOCK:#x} drop", a)
        self.assertTrue(a.rstrip().endswith("drop\n\t}"))

    def test_limit_is_kept_by_the_program(self):
        """Предел правила на дороге программы держит она сама: второй такой же в ядре терял бы пакеты."""
        a = self.text([self.AWG, self.SOX], labels=True, limits={2: (1000, 2000)})
        inp = a.split("chain rl_i {")[1].split("\n\t}")[0]
        self.assertIn('iifname "awg0" ct status dnat ct label', inp)
        self.assertIn('iifname != { "awg0", "lo" } ct label', inp)


class HostNftTest(unittest.TestCase):
    """Режим хоста: таблицу панели читает и nft самой системы. Прежние (Debian 11 и 12) падают на карте вердиктов от нового nft —
    на любой команде, и служба сервера WireGuard не запускалась. Там выбор политики — сравнениями."""

    @staticmethod
    def walk(text, at, ip):
        """Куда попал бы пакет: цепочка at, правила `ip saddr …`."""
        chains = {m[1]: [x.strip() for x in m[2].strip().split("\n")] for m in re.finditer(r"\tchain (\S+) \{\n(.*?)\n\t\}", text, re.S)}
        num, steps = int(ipaddress.ip_address(ip)), []

        def run(name):
            for ln in chains[name]:
                steps.append(ln)
                m = re.fullmatch(r"(?:ip saddr (< )?(\S+) )?(goto|jump) (\S+)", ln)
                if m is None or m[2] and not (num < int(ipaddress.ip_address(m[2])) if m[1] else ip == m[2]):
                    continue
                got = m[4] if m[4].startswith("p_") else run(m[4])
                if got or m[3] == "goto":               # после jump разбор идёт дальше, после goto — нет
                    return got
            return None
        return run(at), len(steps)

    def clients(self, n):
        return {f"10.8.{i // 250 + 1}.{i % 250 + 2}": {"rules": [([f"n{i % 40}"], 1)], "default": "block" if i % 3 else "direct"} for i in range(n)}

    def both(self, n):
        a, b = (nftgen.generate("awg0", {f"n{i}": [f"1.1.1.{i}/32"] for i in range(40)}, [{"num": 1, "snat": "10.9.0.2", "mtu": 1280}],
                                {"rules": [], "default": "direct"}, self.clients(n), host_nft=v) for v in (False, True))
        return dict(re.findall(r"(10\.8\.\S+) : goto (p_\w+),", a)), b

    def test_the_same_way_for_everyone(self):
        for n in (0, 1, 8, 9, 17, 300):
            want, text = self.both(n)
            self.assertEqual(len(want), n)
            self.assertNotRegex(text, r"vmap|verdict|\ttype ipv4_addr\n")
            for ip in [*want, "10.7.0.1", "10.8.1.1", "10.8.9.9"]:
                got, steps = self.walk(text, "c_prerouting", ip)
                self.assertEqual(got, want.get(ip, "p_global"), (n, ip))
                self.assertLess(steps, 30)

    def test_a_limit_shared_with_the_program(self):
        """Предел правила делят ядро и программа выходов SOCKS5: набор её адресов — тоже без `type` (Я13а.05). С ним nft самой системы
        (Debian 11 и 12) падал на любой команде: службы серверов и fail2ban не запускались."""
        for host_nft, key in ((True, "typeof ip saddr"), (False, "type ipv4_addr")):
            text = nftgen.generate("awg0", {"n1": ["1.1.1.1/32"]}, [{"num": 1, "snat": "10.9.0.2", "mtu": 1280}], {"rules": [], "default": "direct"},
                                   self.clients(3), host_nft=host_nft, labels=True, limits={2: (1000, 0)}, shared={2})
            self.assertIn(f"\tset rc_2 {{\n\t\t{key}\n", text)
            if host_nft:
                self.assertNotRegex(text, r"vmap|verdict|\ttype ipv4_addr\n")

    def test_where(self):
        with mock.patch.object(system, "closed_ifaces", lambda t: []), mock.patch.object(system, "client_ifaces", lambda t: ["awg0"]), \
                mock.patch.object(system, "client_groups", lambda t, strict=False: [("awg", "iface", "awg0")]), \
                mock.patch.object(system, "input_nets", lambda t: []):
            for kind, has in (("host", False), ("router", True)):
                t = FakeT(kind)
                t.link = {"subnet": "10.255.255.240/28"}
                e = engine(t)
                with mock.patch.object(e, "_policies", lambda st, *a: ({"rules": [], "default": "direct", "domain": [(["d1"], "block")]},
                                                                   {CLIENT: {"rules": [], "default": "block", "domain": []}})):
                    text = e.build_ruleset(t, state([]), 10443)
                self.assertEqual(("vmap @clients" in text, "meta mark vmap" in text, "\ttype ipv4_addr\n" in text), (has,) * 3, kind)

    def test_file_for_the_system_itself(self):
        """Файл «до панели» загружает nft системы: `typeof` самый старый (Ubuntu 20.04) не знает."""
        text = nftgen.generate("awg0", {}, [], {"rules": [], "default": "block"}, self.clients(3), host_nft=True, hold=True)
        self.assertNotIn("typeof", text)
        self.assertNotIn("verdict", text)

    def test_other_tables_of_the_host(self):
        from app import socksbox
        with mock.patch.object(system, "run") as run, mock.patch.object(system, "gate_ports", lambda: set()), mock.patch.dict(system._gate):
            system.gate_close([47201])
        for text in (run.call_args.kwargs["input"], socksbox.fw_ruleset(1080, {"internet": False, "local": True})):
            self.assertIn("\tset ", text)
            self.assertNotRegex(text, r"\t\ttype (ipv|inet_service)")


class OldKernelTest(unittest.TestCase):
    """Ядро до 5.7 (Ubuntu 20.04) после выбора маршрута не помнит, откуда пришёл пакет: `iifname` там не совпадает никогда. Подмена
    адреса «Напрямую» в маршрутизаторе так и не делалась — клиенты в режиме контейнера были без интернета."""

    def test_no_incoming_interface_after_routing(self):
        lay = routernet.layout("10.255.255.240/28")
        sox = {"num": 1, "snat": "", "mtu": 8500, "sox": {"port": 10500}}
        awg = {"num": 3, "snat": "10.9.0.2", "mtu": 1280}
        pol = {"rules": [], "default": 1, "domain": [(["d1"], "up:u1")]}
        texts = [nftgen.generate(["awg0"], {}, [sox, awg], pol, {}, 10443, quic=True, labels=True, limits={0: (1, 1)},
                                 addrs={1: {"ip": "192.0.2.5", "dev": "eth0", "nat": "snat"}}, dns_to="10.8.1.1", host_nft=host, link=link)
                 for host, link in ((True, None), (False, {"subnets": ["10.8.1.0/24"], "net": lay["subnet"]}))]
        texts += [routernet.restore_ruleset("eth1"),
                  routernet.guard_ruleset("awg0", lay, "10.8.1.0/24", nat_direct=True, dns_to=lay["router"], direct_dns=["172.29.172.254"], link="eth1", c2c=True)]
        seen = 0
        for text in texts:
            for c in re.findall(r"\tchain \S+ \{\n(.*?)\n\t\}", text, re.S):
                if "hook postrouting" in c:
                    seen += 1
                    self.assertNotIn("iifname", c)
        self.assertGreater(seen, 8)


class AccountTextTest(unittest.TestCase):
    def el(self, name, ip, key, n):
        return {"set": {"table": nftgen.ACCT_TABLE, "name": name, "elem": [{"elem": {"val": {"concat": [ip, key]}, "counter": {"packets": 1, "bytes": n}}}]}}

    def test_counted_under_the_name_of_the_exit(self):
        mark = {"rule": {"comment": nftgen.acct_marker("awg0")}}
        data = {"nftables": [mark, self.el("up", CLIENT, "eth0", 5), self.el("up_m", CLIENT, M1, 10),
                             self.el("down_m", CLIENT, M1, 100), self.el("down_m", "10.8.1.3", M2 | config.QUIC_CT_BIT, 7),
                             self.el("up_m", CLIENT, 0x51820, 99)]}
        self.assertEqual(nftgen.parse_acct(data, "awg0"), {(CLIENT, "eth0"): [5, 0], (CLIENT, "awgr1"): [10, 100], ("10.8.1.3", "awgr2"): [0, 7]})

    def test_quic_by_name_adds_up(self):
        mark = {"rule": {"comment": nftgen.acct_marker("awg0")}}
        both = {"nftables": [mark, {"set": {"table": nftgen.ACCT_TABLE, "name": "down_m", "elem": [
            {"elem": {"val": {"concat": [CLIENT, m]}, "counter": {"packets": 1, "bytes": b}}} for m, b in ((M1, 3), (M1 | config.QUIC_CT_BIT, 4))]}}]}
        self.assertEqual(nftgen.parse_acct(both, "awg0"), {(CLIENT, "awgr1"): [0, 7]})

    def test_chains_are_added_once(self):
        self.assertFalse(nftgen.acct_has_sox({}, "awg0"))
        have = {"nftables": [{"rule": {"comment": nftgen.acct_sox_marker("awg0")}}]}
        self.assertTrue(nftgen.acct_has_sox(have, "awg0"))
        self.assertFalse(nftgen.acct_has_sox(have, ["awg0", "awgw0"]))      # интерфейсов стало больше — заново


class RoutesTest(UnitCase):
    """ip rule и маршруты: к клиентам — по основной таблице раньше меток выходов; «всё — этот сервер» — только после правил."""

    def batch(self, add_only, have=()):
        self.t.log.clear()
        self.e._ip_rules = lambda t: list(have)
        self.e._sync_rules(self.t, add_only=add_only)
        return [x for c, i in self.t.log if "-batch" in c for x in (i or "").strip().split("\n")]

    def test_order(self):
        self.run_exit(1)
        r = common.UpRT(3, "h", "k")
        self.e.rt["a3"] = r
        self.t.kind, self.t.link = "router", {"subnet": "10.255.255.240/28"}
        a = self.batch(True)
        rules = [x for x in a if x.startswith("rule")]
        self.assertEqual(rules[:2], [f"rule add to {n} lookup main priority 19990" for n in ("10.255.255.240/28", "10.8.1.0/24")])
        self.assertIn("route replace unreachable default metric 4096 table 2001", a)
        self.assertIn("route replace default dev awgr3 table 2003", a)
        self.assertNotIn("local default", " ".join(a))              # правил nftables ещё нет: пакет взяла бы любая программа сервера
        self.assertIn("route replace local default dev lo src 127.0.0.1 table 2001", self.batch(False))

    def test_not_needed_any_more(self):
        have = [{"priority": 19990, "dst": "10.8.1.0", "dstlen": 24, "table": "main"},
                {"priority": 19990, "dst": "10.77.0.0", "dstlen": 24, "table": "main"}]
        self.run_exit(1)
        got = self.batch(False, have)
        self.assertIn("rule del priority 19990 to 10.77.0.0/24 lookup main", got)     # подсеть сменили
        self.assertNotIn("rule del priority 19990 to 10.8.1.0/24 lookup main", got)
        self.assertNotIn("rule add to 10.8.1.0/24 lookup main priority 19990", got)
        self.e.own_nets = lambda t: []                                                 # файл не прочитался — не «подсетей нет»
        self.assertNotIn("rule del", " ".join(self.batch(False, have)))
        self.e.rt.clear()
        self.assertEqual(self.batch(False, have), [f"rule del priority 19990 to {n} lookup main" for n in ("10.8.1.0/24", "10.77.0.0/24")])

    def test_route_comes_with_the_end_of_the_pass(self):
        """Проход ставит маршруты дважды: до правил — без «всё — этот сервер», после — с ним, и больше не пишет."""
        self.run_exit(1)
        self.batch(True)
        have = [{"priority": 19990, "dst": "10.8.1.0", "dstlen": 24, "table": "main"},
                {"priority": config.RULE_PRIO_BASE + 1, "fwmark": hex(M1), "table": str(config.TABLE_BASE + 1)}]
        self.assertIn("route replace local default dev lo src 127.0.0.1 table 2001", self.batch(False, have))
        self.assertEqual((self.batch(True, have), self.batch(False, have)), ([], []))

    def test_speed_is_not_for_the_kernel(self):
        self.run_exit(1)
        self.e.rt["a3"] = common.UpRT(3, "h", "k")
        a3 = {"id": "a3", "num": 3, "name": "a", "enabled": True, "config": "", "rate_down": 8}
        with mock.patch.object(system, "client_groups", lambda t, strict=False: [("awg", "iface", "awg0")]):
            plan = str(self.e.shaping_plan(self.t, state([up(1, rate_down=8), a3])))
        self.assertIn("awgr3", plan)
        self.assertNotIn("awgr1", plan)


class BackTest(UnitCase):
    """Вернуть своё после чужого сброса и убрать за собой."""

    def setUp(self):
        super().setUp()
        self.run_exit(1)
        self.st = state([up(1)])
        self.e.sni, self.e.dns, self.e._drop_upto = None, None, 0
        self.e._sync_sni = self.e._sync_dns = mock.Mock()

    def test_docker_is_silent(self):
        self.e._helpers_back()
        self.assertEqual(self.started, [])                          # удачных проходов ещё не было
        self.e._done = (self.st, 7)
        self.e._helpers_back()
        self.e._helpers_back()
        self.assertEqual(len(self.started), 1)                      # подняли — и больше не трогаем
        self.e.sox.proc.returncode, self.now = -9, self.now + 60
        self.e._helpers_back()
        self.assertEqual(len(self.started), 2)

    def firewall(self):
        out = [c for c, _ in self.t.log if c[0] == "sh" and "0x2000/0xffffff00" in c[-1]]
        self.t.log.clear()
        return len(out)

    def test_firewall_was_reset(self):
        self.t.kind, self.t.is_up, self.t.starting = "host", lambda: False, lambda: False
        self.e._host_nat_watch(self.t)
        self.assertEqual(self.firewall(), 0)                        # выхода ещё нет
        self.e._sync_sox(self.t, self.st)
        self.assertEqual(self.firewall(), 1)
        self.e._nat_watch_at = 0.0
        self.e._host_nat_watch(self.t)
        self.assertEqual(self.firewall(), 1)
        self.e._input_ifs = ("awg0",)
        self.e._input_rules_follow(self.t)
        self.assertEqual(self.firewall(), 0)
        with mock.patch.object(system, "client_ifaces", lambda t: ["awg0", "awgw0"]):
            self.e._input_rules_follow(self.t)
        self.assertEqual(self.firewall(), 1)                        # включили сервер WireGuard

    def test_taken_away(self):
        import test_v127_away as ta
        rules = json.dumps([{"priority": 19990, "src": "all", "dst": "10.8.1.0", "dstlen": 24, "table": "main"},
                            *({"priority": p} for p in (0, 19989, 19990, 19991, 20001, 32766))])

        def ns(cmd, **kw):
            calls.append(cmd)
            return mock.Mock(returncode=0, stdout=rules if cmd[-2:] == ["rule", "show"] else "[]", stderr="")
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(mock.patch.object(config, "DRY_RUN", True))     # настоящего хоста не касаться
        for what in ("teardown", "clean_input"):
            calls = []
            srv = tr.FakeSrv()
            srv.ns = ns
            if what == "teardown":
                t = tr.FakeRouter(srv)
                t.ns, d = ns, tempfile.mkdtemp()
                self.addCleanup(shutil.rmtree, d)
                t.host_path = lambda p, d=d: d + p
                ta.StopTest.bare(self, t).teardown()
            else:
                routernet.clean_input(srv)
            self.assertEqual([" ".join(c[3:]) for c in calls if c[:3] == ["ip", "rule", "del"]],
                             ["priority 19990 to 10.8.1.0/24 lookup main", "priority 20001"], what)


class ProgramTest(e31.Case):
    """Что часть 3б добавила самой программе (остальное — test_v127_s31e)."""

    def test_limit_per_address_is_for_clients(self):
        """Посредник правил по доменам ведёт соединения сразу всех клиентов с адреса сервера."""
        with mock.patch.object(so, "CLIENT_MAX", 2):
            b = self.box(self.proxy(), nets=["127.0.0.8/29"])
            for host, n in (("127.0.0.9", 2), ("127.0.0.1", 5)):
                for _ in range(n):
                    self.says(self.conn(b, host=host))
            self.turned_away(b, host="127.0.0.9")
            self.says(self.conn(b, host="127.0.0.1"))

    def test_udp_limit_per_address_is_for_clients(self):
        with mock.patch.object(so, "UDP_CLIENT", 2):
            b = self.box(self.proxy(), nets=["10.8.1.0/24"])
            f = [e31.UdpLoopTest.flow(self, b, (ip, n)) for ip in ("10.8.1.2", "127.0.0.1") for n in (1, 2, 3)]
        self.assertEqual([x.dead for x in f], [True, False, False, False, False, False])

    def test_ordinary_end_loses_nothing(self):
        """Сокеты с начала стоят «закрыть сбросом» (программу убили — это не конец файла), а обычный конец отдаёт всё: приложение
        отдало файл и закрылось, сайт уже ответил и дочитывает не торопясь."""
        got, done = [], threading.Event()

        def site(c, to):
            e31.Proxy.hello(c)
            c.shutdown(socket.SHUT_WR)
            time.sleep(0.5)
            n = 0
            try:
                while d := c.recv(1 << 15):
                    n += len(d)
                    time.sleep(0.001)
                got.append(n)
            except OSError as e:
                got.append(e)
            done.set()
        b = self.box(self.proxy(site=site))
        c = self.conn(b)
        self.assertEqual(c.recv(1), b"")
        c.sendall(bytes(2_000_000))
        c.close()
        self.assertTrue(done.wait(10))
        self.assertEqual(got, [2_000_000])

    def test_answers_may_be_split(self):
        """Ответ UDP больше MTU туннеля клиента (сайт его видит как «обычный интернет» в 1500) делится, а не пропадает."""
        for fam, level, opt in ((socket.AF_INET, socket.SOL_IP, 10), (socket.AF_INET6, socket.IPPROTO_IPV6, 23)):
            try:
                s = socket.socket(fam, socket.SOCK_DGRAM)
            except OSError:
                continue                                            # ядро без IPv6
            with s:
                s.setsockopt(level, opt, 2)
                so.whole(s)
                self.assertEqual(s.getsockopt(level, opt), 0)


# ============================================================================================ настоящее ядро
def real_cases():
    class Target:
        """Цель режима хоста — эта сеть; `ip` — на netlink (sox_net)."""
        kind, key, iface, name, conf_path = "host", "host:awg0", "awg0", "host", "/nonexistent"
        pid, exists, wg, wg_net, socks, socks_net = os.getpid(), True, None, None, None, None

        def ns(self, cmd, input=None, check=True, timeout=60):  # noqa: A002
            r = sox_net.ip(cmd[1:], input) if cmd[0] == "ip" else \
                subprocess.run(cmd, input=input, capture_output=True, text=True, timeout=timeout)
            if check and r.returncode:
                raise system.SysError(r.stderr)
            return r
        native = ns

    class Road(unittest.TestCase):
        """Клиент (своя сеть) — awg0 — сервер (эта) — wan0 — «интернет» (своя): сайт отвечает DIRECT и то, что пришло, прокси —
        PROXY. Прокси — на самом сервере, порт 127.0.0.1."""

        def setUp(self):
            self.stack = contextlib.ExitStack()
            self.addCleanup(self.stack.close)
            for p in (mock.patch.object(config, "DRY_RUN", False), mock.patch.object(system, "client_ifaces", lambda t: ["awg0"]),
                      mock.patch.object(system, "closed_ifaces", lambda t: []), mock.patch.object(socks, "CHECK_RETRY", 0.1),
                      mock.patch.object(system, "client_groups", lambda t, strict=False: [("awg", "iface", "awg0")])):
                self.stack.enter_context(p)
            for d in (common.RUN_DIR, common.LOG_DIR):
                os.makedirs(d, exist_ok=True)
            sox_net.link_up("lo")
            self.cli, self.net = sox_net.Space(), sox_net.Space()
            self.stack.callback(self.net.close)
            self.stack.callback(self.cli.close)
            self.cli.wire("awg0", "c0")
            self.net.wire("wan0", "i0")
            for dev, a in (("awg0", SERVER + "/24"), ("wan0", "192.0.2.1/24"), ("lo", PUB + "/32")):
                sox_net.link_up(dev)
                sox_net.addr(dev, a)
            sox_net.route(via="192.0.2.2")

            def cli():
                sox_net.link_up("lo")
                sox_net.link_up("c0")
                sox_net.addr("c0", CLIENT + "/24")
                sox_net.route(via=SERVER)

            def inet():
                sox_net.link_up("lo")
                sox_net.link_up("i0")
                sox_net.addr("i0", "192.0.2.2/24")
                for a in (SITE, SITE2):
                    sox_net.addr("lo", a + "/32")
                sox_net.route("10.8.1.0/24", via="192.0.2.1")
                return [self.serve("DIRECT", (a, p), udp=p == 53) for a in (SITE, SITE2) for p in (443, 53)]
            self.cli.run(cli)
            self.net.run(inet)
            for k, v in (("ip_forward", 1), ("conf.all.src_valid_mark", 1), ("conf.all.rp_filter", 2)):
                sox_net.sysctl(f"net.ipv4.{k}", v)
            self.proxy = self.make_proxy()
            self.e = engine(Target())
            self.stack.callback(self.e._stop_sox)

        def make_proxy(self, name=b"PROXY ", **kw):
            def site(c, to):
                e31.Proxy.hello(c)
                if to[1] == 5001:                       # поток
                    with contextlib.suppress(OSError):
                        while True:
                            c.sendall(bytes(65536))
                with contextlib.suppress(OSError):
                    while d := c.recv(65536):
                        c.sendall(name + d)
            p = e31.Proxy(site=kw.pop("site", site), **kw)
            self.stack.callback(p.close)
            return p

        def serve(self, name, at, udp=False):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(at)
            self.stack.callback(s.close)

            def one(c):
                with c, contextlib.suppress(OSError):
                    while d := c.recv(65536):
                        c.sendall(name.encode() + b" " + d)

            def loop():
                with contextlib.suppress(OSError):
                    while True:
                        if udp:
                            d, a = s.recvfrom(65536)
                            s.sendto(name.encode() + b" " + d, a)
                        else:
                            threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()
            if not udp:
                s.listen(64)
            threading.Thread(target=loop, daemon=True).start()
            return s

        # --- проход панели ---
        balanced = names = False        # names — и посредник правил по доменам (test_v127_s31g)

        def step(self, st, drops=True):
            e, t = self.e, self.e.target
            e._pol_memo, e._drop_upto = None, getattr(e, "_drop_gen", 0)
            e._account(t, st)
            e._account_rules(t, st)
            e._sync_upstreams(t, st)
            e._sync_rules(t, add_only=True)
            e._update_health(t, st)
            if self.balanced:
                e._balance(st)
            e._sync_sox(t, st)
            e._put_rules(t, st, os.path.join(common.RUN_DIR, "ruleset.nft"), e.build_ruleset(t, st, e._sync_sni(t, st) if self.names else None))
            e._sync_rules(t)
            if drops:
                e._run_drops(t, st)
                e._sox_drops(t, st)

        def ready(self, st):
            """Проходы, пока проверка прокси не скажет «работает»."""
            end = time.monotonic() + 15
            while time.monotonic() < end:
                self.step(st)
                if all((self.e.health.get(u["id"]) or {}).get("healthy") for u in st["upstreams"]) and \
                        all(r.burst is not None for r in self.e.rt.values()):
                    self.step(st)
                    return
                time.sleep(0.05)
            raise AssertionError(self.e.health)

        # --- клиент ---
        def dial(self, ip=SITE, port=443, udp=False, timeout=1.5):
            def go():
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
                self.stack.callback(s.close)
                s.settimeout(timeout)
                s.connect((ip, port))
                return s
            return self.cli.run(go)

        def says(self, s, data=b"hi"):
            for last in (False, False, True) if s.type == socket.SOCK_DGRAM else (True,):
                s.send(data)
                try:
                    return s.recv(65536)
                except TimeoutError:            # датаграмма в миг смены пути пропадает, как в жизни
                    if last:
                        raise

    class RealRoad(Road):
        def test_through_the_exit(self):
            """TCP и UDP клиента — через прокси, учёт — в трафик выхода, клиента и правила, числа карточки — от программы."""
            st = state([up(port=self.proxy.port)], rules=[{"id": "r1", "lists": ["n1"], "outbound": "up:u1", "enabled": True}])
            self.ready(st)
            s = self.dial()
            self.assertEqual(self.says(s), b"PROXY hi")
            u = self.dial(port=53, udp=True)
            for _ in range(20):
                self.assertEqual(self.says(u, b"x" * 500), b"x" * 500)
            b = self.dial(SITE2)
            self.assertEqual(self.says(b, b"y" * 3000)[:7], b"PROXY y")
            # последний CONNECT: проверка прокси панелью (UDP ASSOCIATE) может прийти и после него (net-tests 50691968216)
            self.assertEqual([a for a in self.proxy.asked if a[0] == 1][-1], (1, SITE2, 443))
            self.assertEqual(self.proxy.bursts[-1], 6 + len("alice") + len("s3cret") + 10)     # одной отправкой: проверка сказала «понимает»
            self.step(st)
            self.step(st)
            c = self.e.traffic.data["a"] if "a" in self.e.traffic.data else {}
            self.assertEqual(c, {})                     # клиента VPN заводит его счётчик, не таблица
            tot = self.e.traffic.outs["u1"]["total"]
            self.assertTrue(13_000 < tot[0] < 18_000 and 13_000 < tot[1] < 18_000, tot)
            self.assertNotIn("direct", self.e.traffic.outs)
            rules = {k: sum(v["months"].popitem()[1]) for k, v in self.e.traffic.rules.items()}
            self.assertTrue(6000 < rules["r1"] < 8000 and 20_000 < rules["_default"] < 28_000, rules)
            h = self.e.health["u1"]
            self.assertTrue(h["tx"] > 13_000 and h["rx"] > 13_000 and h["tx"] < tot[0], h)
            self.assertEqual((h["udp"] is not None or True, h["kind"], h["state"]), (True, "socks5", "up"))

        def test_requests_of_the_server(self):
            """DNS на сервере, проверки, бот: сокет сервера с меткой выхода идёт той же дорогой."""
            self.ready(state([up(port=self.proxy.port)]))
            for typ, port in ((socket.SOCK_STREAM, 443), (socket.SOCK_DGRAM, 53)):
                with socket.socket(socket.AF_INET, typ) as s:
                    s.setsockopt(socket.SOL_SOCKET, 36, M1)
                    s.settimeout(3)
                    s.connect((SITE, port))
                    self.assertEqual(self.says(s), b"PROXY hi" if typ == socket.SOCK_STREAM else b"hi")

        def test_program_dies(self):
            """Программы нет — отказ сразу, мимо выхода ничего; следующий проход поднимает её с теми же портами."""
            st = state([up(port=self.proxy.port, fallback="direct")])
            self.ready(st)
            s = self.dial()
            self.says(s)
            ports = dict(self.e._sox_ports)
            os.killpg(self.e.sox.proc.pid, signal.SIGKILL)
            self.e.sox.proc.wait()
            self.assertEqual(e31.ending(s), "reset")
            t, quick = time.monotonic(), self.e.sox_probe(self.e.target) == "reject"      # ядро до 5.9 отказать здесь не умеет: молчит
            with self.assertRaises(ConnectionRefusedError if quick else TimeoutError):
                self.dial()
            u = self.dial(port=53, udp=True, timeout=1)
            with self.assertRaises(OSError):
                self.says(u)
                self.says(u)
            if quick:
                self.assertLess(time.monotonic() - t, 1)
            self.e._sox_retry -= sox.SOX_PAUSE      # проработала дольше паузы
            self.step(st)
            self.assertEqual(self.says(self.dial()), b"PROXY hi")
            self.assertEqual(self.e._sox_ports, ports)
            self.assertEqual([c.args[1].key for c in self.e.event.call_args_list if c.args[0] == "warn"], ["ev.exit_down"])

        def test_kernel_route_never_leaves(self):
            """Ни программы, ни правил c_socks — пакет с меткой выхода всё равно не уходит с сервера."""
            self.ready(state([up(port=self.proxy.port)]))
            text = self.e.ruleset_of = "table ip awgr\ndelete table ip awgr\ntable ip awgr {\nchain c {\ntype filter hook prerouting " \
                f"priority mangle + 10;\niifname awg0 meta mark set {M1:#x}\n}}\n}}\n"
            subprocess.run(["nft", "-f", "-"], input=text, text=True, check=True)
            with self.assertRaises(OSError):
                self.dial(timeout=1)
            u = self.dial(port=53, udp=True, timeout=0.5)
            with self.assertRaises(OSError):
                self.says(u)
                self.says(u)

        def test_block_stops_what_is_open(self):
            """«Блокировать» — раньше сокета программы: ядро отдаёт ему пакет живого соединения, не доходя до forward."""
            st = state([up(port=self.proxy.port)])
            self.ready(st)
            s, u = self.dial(timeout=1), self.dial(port=53, udp=True, timeout=1)
            self.says(s)
            for _ in range(20):
                self.says(u)
            st["routing"]["default"] = "block"
            self.step(st, drops=False)
            for x in (s, u):
                with self.assertRaises(OSError):
                    self.says(x)
                    self.says(x)

        def test_new_path_moves_what_is_open(self):
            """Сменили выход: TCP обрывается, живой поток UDP идёт новым путём, а остальные соединения клиента живут."""
            old = state([up(port=self.proxy.port), up(2, port=self.make_proxy(b"SECOND ").port)],
                        rules=[{"id": "r1", "lists": ["n1"], "outbound": "up:u2", "enabled": True}])
            self.ready(old)
            s, other, u = self.dial(), self.dial(SITE2), self.dial(port=53, udp=True)
            self.assertEqual((self.says(s), self.says(other)), (b"PROXY hi", b"SECOND hi"))
            for _ in range(20):
                self.assertEqual(self.says(u), b"hi")
            new = state(old["upstreams"], "direct", old["routing"]["rules"])
            self.assertTrue(self.e.note_change(old, new))
            self.step(new)
            self.assertEqual(e31.ending(s), "reset")
            self.assertEqual(self.says(u), b"DIRECT hi")
            self.assertEqual(self.says(other), b"SECOND hi")
            self.assertEqual(self.says(self.dial()), b"DIRECT hi")

        def test_exit_goes_down(self):
            """Выход лёг: открытое через него обрывается — поток UDP иначе остался бы на нём навсегда, — новое идёт по резерву."""
            st = state([up(port=self.proxy.port, fallback="direct")])
            self.ready(st)
            s, u = self.dial(), self.dial(port=53, udp=True)
            self.says(s)
            for _ in range(20):
                self.says(u)
            with mock.patch.object(self.e, "_socks_res", {"u1": {"ok": False, "ms": None, "error": None, "at": time.time()}}):
                self.step(st)
            self.assertEqual(e31.ending(s), "reset")
            self.assertEqual(self.says(u), b"DIRECT hi")
            self.assertEqual(self.says(self.dial()), b"DIRECT hi")
            with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, ctflush.NETLINK_NETFILTER) as nl:
                nl.bind((0, 0))                         # запись потока — новая: подмена адреса у неё своя, а не «никакой»
                self.assertEqual({x["mark"] for x in ctflush.dump(nl, {CLIENT})}, {0})

        def test_balancing(self):
            """Балансировка: клиента перенесли на другой выход — открытое доживает на прежнем, новое — через новый; выход лёг —
            его клиенты на другом."""
            one, two = (self.make_proxy(name=n) for n in (b"ONE ", b"TWO "))
            st = state([up(1, one.port), up(2, two.port)], default="direct")
            st["routing"]["balance"] = {"on": True}
            self.balanced, self.e.balancer = True, balance.Balancer()
            self.e._bal_load = lambda: {"default": {}, "rules": {}}
            self.e._bal_save = lambda: None
            self.ready(st)
            self.e.balancer.assign["a"] = "u1"
            self.step(st)
            s, u = self.dial(), self.dial(port=53, udp=True)
            self.assertEqual(self.says(s), b"ONE hi")
            for _ in range(20):
                self.says(u)
            self.e.balancer.assign["a"] = "u2"
            self.step(st)
            self.assertEqual(self.says(self.dial()), b"TWO hi")
            self.assertEqual(self.says(s), b"ONE hi")
            n = len(one.grams)
            self.says(u)
            self.assertEqual(len(one.grams), n + 1)         # и поток UDP — тот же
            with mock.patch.object(self.e, "_socks_res", {**self.e._socks_res, "u1": {"ok": False, "ms": None, "error": None, "at": time.time()}}):
                self.step(st)
                self.assertEqual(e31.ending(s), "reset")    # его выход лёг
                self.assertEqual(self.says(self.dial()), b"TWO hi")

        def test_late_data_after_a_path_change(self):
            """Записи conntrack уже убраны, а программа ещё шлёт клиенту: записи «сайт → клиент» это завести не должно."""
            st = state([up(port=self.proxy.port)])
            self.ready(st)
            s = self.dial(port=5001)
            s.recv(1000)
            with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, ctflush.NETLINK_NETFILTER) as nl:
                nl.bind((0, 0))
                nl.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
                subprocess.run(["nft", "add", "rule", "ip", "awgr", "c_prerouting", "drop"], check=False)
                subprocess.run(["nft", "insert", "rule", "ip", "awgr", "c_prerouting", "iifname", "awg0", "drop"], check=True)
                time.sleep(0.2)
                ctflush.delete(nl, [x for x in ctflush.dump(nl, {CLIENT})])
                nl.setblocking(True)
                time.sleep(1.5)                         # программа повторяет неподтверждённое
                self.assertEqual([x for x in ctflush.dump(nl, {SITE})], [])

        def test_rule_limit_has_a_port_of_its_own(self):
            """Ограничение скорости правила держит программа: 8 Мбит/с к клиенту у сайта из правила, у остальных — полная."""
            st = state([up(port=self.proxy.port)], rules=[{"id": "r1", "lists": ["n1"], "outbound": "up:u1", "enabled": True,
                                                          "rate_down": 8.0}])
            self.ready(st)
            self.assertEqual(sorted((k[1] is None) for k in self.e._sox_ports), [False, True])

            def rate(ip):
                s = self.dial(ip, 5001, timeout=5)
                n, t = 0, time.monotonic()
                while time.monotonic() - t < 1.5:
                    n += len(s.recv(1 << 18))
                s.close()
                return n * 8 / 1.5 / 1e6
            self.assertTrue(6.5 < (got := rate(SITE2)) < 10.5, got)
            self.assertGreater(rate(SITE), 100)

        def test_busy_port(self):
            """Порт занят другой программой сервера — выход на следующем, в этом же проходе."""
            with socket.socket() as s:
                s.bind(("0.0.0.0", config.SOX_PORTS[0]))
                s.listen(1)
                st = state([up(port=self.proxy.port)])
                self.ready(st)
                self.assertEqual(self.says(self.dial()), b"PROXY hi")
                self.assertNotIn(config.SOX_PORTS[0], self.e._sox_ports.values())

        def test_addresses_of_the_server(self):
            """К самому серверу — как через любой выход: на месте, а не через прокси."""
            self.serve("HERE", (PUB, 8443))
            self.ready(state([up(port=self.proxy.port)]))
            self.assertEqual(self.says(self.dial(PUB, 8443)), b"HERE hi")

        def test_exit_goes_and_another_comes(self):
            """Выход удалён, новый занял его место: соединения прежнего оборваны, порт его другому сразу не достаётся; последний ушёл —
            программы и «к подсетям клиентов — основная таблица» нет."""
            st = state([up(port=self.proxy.port)])
            self.ready(st)
            s = self.dial()
            self.says(s)
            p1 = self.e._sox_ports[("u1", None)]
            st2 = state([up(2, port=self.make_proxy(b"SECOND ").port)], "up:u2")
            self.step(st2)
            self.assertEqual(e31.ending(s), "reset")
            self.assertNotIn(p1, self.e._sox_ports.values())
            self.ready(st2)
            self.assertEqual(self.says(self.dial()), b"SECOND hi")
            self.assertEqual({r["priority"] for r in sox_net.rules()}, {0, config.RULE_PRIO_CLIENTS, 20002, 32766, 32767})
            proc = self.e.sox.proc
            self.step(state([], "direct"))
            self.assertIsNotNone(proc.poll())
            self.assertIsNone(self.e.sox)
            self.assertEqual({r["priority"] for r in sox_net.rules()}, {0, 32766, 32767})
            self.assertEqual(self.says(self.dial()), b"DIRECT hi")

    class TooBig(Road):
        """Режим контейнера: клиент — вход (туннель с MTU 1280) — связь — здесь."""

        def test_packet_too_big(self):
            """Сообщение входа «пакет велик» доходит до программы: у клиента с большими сегментами (сеть за роутером)
            загрузка иначе висела бы с первого пакета."""
            inp = sox_net.Space()
            self.stack.callback(inp.close)
            far = sox_net.Space()
            self.stack.callback(far.close)
            inp.wire("rt0", "l1")
            far.wire("cl1", "f0", other=inp)
            sox_net.link_up("rt0")
            sox_net.addr("rt0", "172.31.9.1/28")

            def mid():
                sox_net.link_up("lo")
                sox_net.link_up("l1")
                sox_net.addr("l1", "172.31.9.2/28")
                sox_net.link_up("cl1", 1280)
                sox_net.addr("cl1", "10.8.2.1/24")
                sox_net.route(via="172.31.9.1")
                sox_net.sysctl("net.ipv4.ip_forward", 1)

            def end():
                sox_net.link_up("lo")
                sox_net.link_up("f0")
                sox_net.addr("f0", "10.8.2.2/24")
                sox_net.route(via="10.8.2.1")
            inp.run(mid)
            far.run(end)
            sox_net.route("10.8.2.0/24", via="172.31.9.2")
            t = self.e.target
            t.kind, t.iface, t.link = "router", "rt0", {"subnet": "172.31.9.0/28", "router": "172.31.9.1"}
            self.e.own_nets = lambda t: ["10.8.2.0/24"]
            self.e.clients[0]["ip"] = "10.8.2.2"
            with mock.patch.object(system, "client_ifaces", lambda t: ["rt0"]), \
                    mock.patch.object(system, "input_nets", lambda t: [("10.8.2.0/24", "172.31.9.2")]), \
                    mock.patch.object(system, "client_groups", lambda t, strict=False: [("awg", "net", "10.8.2.0/24")]):
                self.ready(state([up(port=self.proxy.port)]))
                self.cli = far
                u = self.dial(udp=True, port=53)        # ответ UDP больше этого MTU — частями, с первого раза: ядро о нём ещё не знает
                for talk in (0, 2 * so.UDP_LIVE):       # редкий собеседник и живой поток: у программы это разные сокеты
                    self.proxy.tail = b""
                    for _ in range(talk):
                        u.send(b"?")
                        u.recv(100)
                    self.proxy.tail = bytes(1400)
                    u.send(b"?")
                    self.assertEqual(len(u.recv(65536)), 1401)
                s, n = self.dial(port=5001), 0
                while n < 1_000_000:
                    n += len(s.recv(1 << 18))

    return RealRoad, TooBig


if INNER:
    RealRoad, TooBig = real_cases()


@unittest.skipUnless(os.geteuid() == 0 and not INNER and shutil.which("nft") and shutil.which("nsenter"), "нужны root, nft и своя сеть")
class RoadTest(unittest.TestCase):
    """Каждая проверка RealRoad и TooBig — в своей сети и своём процессе: после себя ядро ничего не оставляет следующей."""


def _in_a_network_of_its_own(cls, name, module="tests.test_v127_s31f", env="AWGR_S31F_INNER"):
    def test(self):
        with tempfile.TemporaryFile("w+") as f, tempfile.TemporaryDirectory() as d:
            r = subprocess.run(["unshare", "-n", sys.executable, "-W", "error::ResourceWarning", "-m", "unittest",
                                f"{module}.{cls}.{name}"], cwd=ROOT, stdout=f, stderr=f,
                               env={**os.environ, "AWGR_S31F_INNER": "1", env: "1", "DATA_DIR": d}, timeout=90)
            f.seek(0)
            out = f.read()
        self.assertEqual(r.returncode, 0, out[-7000:])
        self.assertIn("Ran 1 test", out)
    return test


for _c in real_cases():
    for _n in unittest.TestLoader().getTestCaseNames(_c):
        _t = _in_a_network_of_its_own(_c.__name__, _n)
        _t.__doc__ = getattr(_c, _n).__doc__
        setattr(RoadTest, _n, _t)
del _c                          # иначе unittest нашёл бы в модуле и сам класс


if __name__ == "__main__":
    unittest.main()

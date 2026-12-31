"""1.27.0, решения по проверке Щ, часть 2 — смена пути и программа выходов SOCKS5. Одно правило «сменился путь — обрыв»: бот и
восстановление копии (Щ2.05), сайты списка и «Если не работает» (Щ4.10), больше десяти тысяч соединений (Щ2.03), звонок, чей пакет
пришёл посреди обрыва (Щ1.05), посредник, которого панель остановила сама (Щ1.03). Настоящее ядро — в своей сети (`unshare -n`,
только root): RealTest запускает этот же файл. Каждая защита проверена ломкой (скрипт вне репозитория).
python3 -m unittest tests.test_v127_shch2"""
import asyncio
import contextlib
import copy
import json
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import config, ctflush, domains, lists, nftgen, sniproxy, socksinput, socksout as so, system, tcpmem, traffic  # noqa: E402
from app.engine import Engine, share, sox  # noqa: E402

import test_v127_s31e as e31  # noqa: E402
import test_v127_s31f as f31  # noqa: E402
import test_v127_s31g as g31  # noqa: E402
import test_v127_s31h as h31  # noqa: E402
import test_v127_sh3 as sh3  # noqa: E402
import sox_net  # noqa: E402

INNER = os.environ.get("AWGR_SHCH2_INNER") == "1"
CLIENT, SITE, SITE2 = f31.CLIENT, f31.SITE, f31.SITE2


# ---------------------------------------------------------------------------- Щ1.03
class HandlerStoppedByUsTest(h31.HandlerBackTest):
    """Посредника остановила сама панель — он вернётся сразу, а не через паузу упавшего: до неё сайты из правил шли бы мимо выхода."""

    def back(self, away):
        e, st = self.e, f31.state([])
        self.assertEqual(e._sync_sni(e.target, st), config.SNI_PROXY_PORT)
        self.now += 5
        away(e, st)
        self.now += 5
        return e._sync_sni(e.target, st)

    def test_rules_are_back(self):
        def off(e, st):
            with mock.patch.object(e, "_policies", return_value=({"rules": [], "default": "direct", "domain": []}, {})):
                self.assertIsNone(e._sync_sni(e.target, st))
        self.assertEqual(self.back(off), config.SNI_PROXY_PORT)

    def test_new_network(self):
        self.assertEqual(self.back(lambda e, st: setattr(e.target, "key", "k2")), config.SNI_PROXY_PORT)


# ---------------------------------------------------------------------------- Щ4.10: пути
def way(default="up:u1", rules=(), drules=()):
    return {"rules": [[list(a), b] for a, b in rules], "drules": [[list(a), b] for a, b in drules], "default": default}


class ListsMovedTest(unittest.TestCase):
    """Что уходит в ctflush.py, когда сменились сайты списка, а не правила."""

    def setUp(self):
        e = self.e = Engine.__new__(Engine)
        self.jobs, self.cuts, self.now = [], [], {}
        e.trigger, e._cut_socks, e.clients = mock.Mock(), mock.Mock(), []
        e._cidrs = lambda lid: self.now.get(lid, [])
        e._cut_sox = lambda t, job, over: self.cuts.append(job)
        self.way = {CLIENT: way(rules=[(["n1", "n2"], "up:u2")], drules=[(["yt"], "up:u2")]), "10.8.1.3": way()}
        e.paths = lambda st, down=frozenset(): copy.deepcopy(self.way)
        self.t = mock.Mock()
        self.t.ns = lambda cmd, input=None, **k: self.jobs.append(json.loads(input)) or types.SimpleNamespace(stdout='{"seen": 0, "deleted": 0}', stderr="")
        p = mock.patch.object(config, "DRY_RUN", False)
        p.start()
        self.addCleanup(p.stop)
        self.run_pass(n1=["203.0.113.0/24"], n2=["192.0.2.0/24"])

    def run_pass(self, names=None, **nets):
        """Проход, чьи правила стоят с этими списками."""
        self.now = nets
        self.e._lists_now, self.e._names_now = {k: list(v) for k, v in nets.items()}, names or {"yt": "a"}
        self.e._run_drops(self.t, {"upstreams": []})
        out, self.jobs = self.jobs, []
        return out

    def test_sites_moved(self):
        (job,) = self.run_pass(n1=["203.0.113.0/25", "198.51.100.0/24"], n2=["192.0.2.0/24"])
        self.assertEqual(list(job["clients"]), [CLIENT])                # у второго этого списка нет
        self.assertEqual(job["quic"], [])
        rows = [{"src": CLIENT, "dst": d, "proto": 6, "dport": 443, "mark": 0} for d in
                ("203.0.113.5", "203.0.113.200", "198.51.100.7", "192.0.2.9", "9.9.9.9")]
        self.assertEqual([r["dst"] for r in ctflush.changed(job, rows)], ["203.0.113.200", "198.51.100.7"])  # ушёл и пришёл
        self.assertEqual(self.cuts, [job])

    def test_nothing_moved(self):
        self.assertEqual(self.run_pass(n1=["203.0.113.0/24"], n2=["192.0.2.0/24"]), [])      # скачали то же самое

    def test_first_pass_knows_nothing(self):
        self.e._lists_was = None
        self.assertEqual(self.run_pass({"yt": "b"}, n1=["1.0.0.0/8"], n2=[]), [])

    def test_rule_removed_with_its_list(self):
        """Удалили правило, и список вместе с ним: на диске его уже нет, а открытое шло через него."""
        self.e._drops = {CLIENT: {"old": self.way[CLIENT], "new": way()}}
        self.way[CLIENT] = way()
        (job,) = self.run_pass({})
        row = {"src": CLIENT, "dst": "203.0.113.5", "proto": 6, "dport": 443, "mark": 0}
        self.assertEqual(ctflush.changed(job, [row, {**row, "dst": "9.9.9.9"}]), [row])

    def test_exit_and_sites_changed_together(self):
        self.e._drops = {CLIENT: {"old": self.way[CLIENT], "new": way("block", [(["n1", "n2"], "up:u2")], [(["yt"], "up:u2")])}}
        (job,) = self.run_pass(n1=["198.51.100.0/24"], n2=["192.0.2.0/24"])
        rows = [{"src": CLIENT, "dst": d, "proto": 6, "dport": 443, "mark": 0} for d in ("203.0.113.5", "192.0.2.9", "9.9.9.9")]
        self.assertEqual([r["dst"] for r in ctflush.changed(job, rows)], ["203.0.113.5", "9.9.9.9"])

    def test_names_moved(self):
        """Список доменов: решение QUIC по имени живёт в записи ядра, и к какому сайту оно было, не видно — убрать все этого клиента."""
        (job,) = self.run_pass({"yt": "b"}, n1=["203.0.113.0/24"], n2=["192.0.2.0/24"])
        self.assertEqual((job["quic"], list(job["clients"])), ([CLIENT], [CLIENT]))
        rows = [{"src": CLIENT, "dst": "9.9.9.9", "proto": 17, "dport": 443, "mark": m} for m in (ctflush.QUIC_CT_BIT | 1, 0)]
        self.assertEqual(ctflush.changed(job, rows), rows[:1])
        self.assertEqual(self.run_pass({"yt": "b", "new": "c"}, n1=["203.0.113.0/24"], n2=["192.0.2.0/24"]), [])

    def test_only_the_rules_that_stand(self):
        """Содержимое — то, с которым собран набор правил; файлы «до панели» (hold) и маршрутизатора его не подменяют."""
        with mock.patch.object(nftgen, "generate", return_value=""), mock.patch.object(f31.system, "client_ifaces", lambda t: ["awg0"]):
            e = f31.engine(f31.FakeT("host"))
            st = f31.state([], "direct", [{"id": "r", "lists": ["n1"], "outbound": "block", "enabled": True}])
            e.build_ruleset(e.target, st)
            self.assertEqual(e._lists_now, {"n1": [SITE2 + "/32"]})
            e._cidrs = lambda lid: []
            e._pol_memo = None
            e.build_ruleset(e.target, st, hold=True)
            e.build_ruleset(e.target, st, iface="eth9")
            self.assertEqual(e._lists_now, {"n1": [SITE2 + "/32"]})


class NamesOfTest(unittest.TestCase):
    def test_content_not_time(self):
        e, d = Engine.__new__(Engine), tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        p = os.path.join(d, "yt")

        def put(text, at):
            with open(p, "w") as f:
                f.write(text)
            os.utime(p, (at, at))
            return e._names_of("yt")
        with mock.patch.object(domains, "path_for", lambda lid: p):
            self.assertEqual(e._names_of("yt"), "")
            a, b, c = put("a.example\n", 1), put("a.example\n", 2), put("b.example\n", 3)
        self.assertEqual(a, b)
        self.assertNotEqual(b, c)


class FallbackIsAPathTest(f31.UnitCase):
    """«Если не работает» — часть пути, только пока самого выхода нет: сам переход на резерв сменой человека не считается."""

    def changed(self, healthy, was, now, default="up:u1", rules=(), **old):
        a = f31.state([f31.up(1, fallback=was, **old), f31.up(2)], default, rules)
        b = copy.deepcopy(a)
        b["upstreams"][0].update(fallback=now)
        self.e.health = {"u1": healthy, "u2": {"healthy": True}}
        self.e._drops = {}
        for n in (1, 2):
            self.run_exit(n)
        got = self.e.note_change(a, b)
        self.assertEqual(got, bool(self.e._drops))
        return got

    def test_exit_is_down(self):
        down = {"healthy": False}
        self.assertTrue(self.changed(down, "up:u2", "direct"))
        self.assertFalse(self.changed(down, "direct", "direct"))
        self.assertTrue(self.changed({"healthy": True}, "up:u2", "block", enabled=False))
        self.assertTrue(self.changed(down, "up:u2", "direct", "direct", [{"id": "r", "lists": ["n1"], "outbound": "up:u1", "enabled": True}]))
        self.assertFalse(self.changed(down, "up:u2", "direct", "up:u2"))         # через u1 никто не идёт

    def test_exit_works_or_is_connecting(self):
        self.assertFalse(self.changed({"healthy": True}, "up:u2", "direct"))
        self.assertFalse(self.changed({"healthy": False, "state": "connecting"}, "up:u2", "direct"))

    def test_health_alone_is_not_a_change(self):
        st = f31.state([f31.up(1, fallback="direct"), f31.up(2)])
        self.e.health = {"u1": {"healthy": False}, "u2": {"healthy": True}}
        self.assertFalse(self.e.note_change(st, copy.deepcopy(st)))

    def test_a_chain_and_a_circle(self):
        self.e.health = {"u1": {"healthy": False}, "u2": {"healthy": False}}
        a = f31.state([f31.up(1, fallback="up:u2"), f31.up(2, fallback="direct")])
        b = copy.deepcopy(a)
        b["upstreams"][1]["fallback"] = "block"
        self.assertTrue(self.e.note_change(a, b))
        for st in (a, b):
            st["upstreams"][1]["fallback"] = "up:u1"
        self.assertFalse(self.e.note_change(a, b))

    def test_limit_target(self):
        """Лимит выхода исчерпан: ведёт «Лимит исчерпан», а не «Если не работает»."""
        self.e.health = {"u1": {"healthy": True}, "u2": {"healthy": True}}
        a = f31.state([f31.up(1, quota=1, quota_action="up:u2", fallback="block"), f31.up(2)])
        b, c = copy.deepcopy(a), copy.deepcopy(a)
        b["upstreams"][0]["quota_action"], c["upstreams"][0]["fallback"] = "direct", "direct"
        with mock.patch.object(self.e.traffic, "out_used", lambda uid: 5):
            self.assertTrue(self.e.note_change(a, b))
            self.assertFalse(self.e.note_change(a, c))


class RelistTest(unittest.TestCase):
    """Посредник: сайт перешёл в другой список — его соединение закрыть, остальные не трогать."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.p = os.path.join(self.d, "sni.json")
        self.lists(yt="video.example", ru="ru.example", n1="203.0.113.0/24", n2="198.51.100.0/24")
        self.s = sniproxy.Sniffer(self.p)
        self.stops = {}
        self.s.live = {self.live(k, *x) for k, x in {"video": ("video.example", "192.0.2.1", "de"), "other": ("site.example", "192.0.2.2", "nl"),
                       "ru": ("ru.example", "192.0.2.3", "direct"), "net": ("a.example", "203.0.113.7", "de"), "net2": (None, "198.51.100.7", "direct")}.items()}
        p = mock.patch.object(sniproxy, "log")
        p.start()
        self.addCleanup(p.stop)

    def live(self, k, name, ip, out):
        self.stops[k] = sh3.Stop()
        return sniproxy.Live(CLIENT, name, ip, out, self.stops[k])

    def lists(self, **text):
        for k, v in text.items():
            with open(os.path.join(self.d, k), "w") as f:
                f.write(v.replace(" ", "\n") + "\n")
        at = lambda *ks: {k: os.path.join(self.d, k) for k in ks}  # noqa: E731
        with open(self.p, "w") as f:
            json.dump({"listen": "127.0.0.1", "lists": at("yt", "ru"), "cidrs": at("n1", "n2"), "policies": {"p_global": {
                "mark": 9, "rules": [{"lists": ["yt"], "to": {"exit": "de", "acct": "de"}}, {"lists": ["ru"], "to": {"mark": 0, "acct": "direct"}}],
                "acct": {"rules": [[["n1"], "de"], [["n2"], "direct"]], "default": "nl"}}}}, f)

    def closed(self, **text):
        self.lists(**text)
        self.s.apply(sniproxy.load(self.p, self.s.files))
        return sorted(k for k, x in self.stops.items() if x.shut)

    def test_name_is_out(self):
        self.s.qdone = {(CLIENT, 5, "1.1.1.1", 443): (1, 0)}
        self.assertEqual(self.closed(yt="film.example"), ["video"])
        self.assertEqual(self.s.qdone, {})
        self.assertNotIn(None, [x.name for x in self.s.live if x.name == "video.example"])

    def test_name_is_in(self):
        self.assertEqual(self.closed(yt="video.example site.example"), ["other"])

    def test_address_moved(self):
        self.assertEqual(self.closed(n1="203.0.113.0/30"), ["net"])
        self.assertEqual(self.closed(n2="192.0.2.128/25"), ["net", "net2"])

    def test_same_way_another_rule(self):
        self.assertEqual(self.closed(yt="video.example a.example"), [])         # из списка сетей в список имён, а выход тот же
        self.assertEqual(self.closed(yt="video.example a.example more.example"), [])

    def test_same_content(self):
        self.s.qdone = {1: (1, 0)}
        os.utime(os.path.join(self.d, "yt"), (5, 5))
        self.assertEqual((self.closed(), self.s.qdone), ([], {1: (1, 0)}))


# ---------------------------------------------------------------------------- Щ2.05
class WhoTellsTest(unittest.TestCase):
    """Путь меняют не только в окне «Маршрутизация»: бот и восстановление копии — той же дорогой."""

    def setUp(self):
        from app import panel
        from app.api import backup, routing, telegram
        self.panel, self.backup, self.routing, self.telegram = panel, backup, routing, telegram
        self.was = panel.store.snapshot()
        self.addCleanup(lambda: panel.store.mutate(lambda s: (s.clear(), s.update(self.was))))
        for n in ("refresh_lists", "refresh_lists_bg", "trigger"):
            p = mock.patch.object(panel.engine, n)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(panel.engine, "clients", [{"public_key": "a" * 43 + "=", "ip": CLIENT, "proto": "awg"}])
        p.start()
        self.addCleanup(p.stop)
        self.reset()

    def reset(self, to="up:u1"):
        ups = [{**f31.up(n, host=f"192.0.2.{n}"), "created": 1.0} for n in (1, 2)]
        self.panel.store.mutate(lambda s: s.update(upstreams=ups, routing={"default": to, "rules": []}, lists=[], clients={}))
        self.panel.engine.__dict__.update(_drops={}, _drops_sni={})

    def queue(self):
        e = self.panel.engine
        return [(x["old"]["default"], x["new"]["default"]) for q in (e._drops, e._drops_sni) for x in q.values()]

    @staticmethod
    def req(body):
        return type("R", (), {"json": lambda s, *a: body})()

    def test_bot(self):
        self.telegram.bot_ops.set_default("up:u2")
        self.assertEqual(self.queue(), [("up:u1", "up:u2")] * 2)

    def test_restore(self):
        self.reset("up:u2")
        b = json.loads(json.dumps(self.backup.make_backup()))
        self.reset()
        r = self.backup.restore_backup(self.req({"backup": b, "server": False}))
        self.assertEqual((self.queue(), r.get("reconnect")), ([("up:u1", "up:u2")] * 2, True))
        self.reset("up:u2")
        self.assertNotIn("reconnect", self.backup.restore_backup(self.req({"backup": b, "server": False})))

    def test_list_edit_says_so(self):
        with mock.patch.object(self.panel.engine, "refresh_lists", Engine.refresh_lists.__get__(self.panel.engine)):
            lid = self.routing.add_list(self.req({"kind": "manual", "source": "203.0.113.0/24", "name": "x"}))["id"]
            self.addCleanup(lists.delete_cidrs, lid)
            edit = lambda text: self.routing.edit_list(self.req({"source": text}), lid).get("reconnect")  # noqa: E731
            self.assertIsNone(edit("203.0.113.0/25"))                   # ни в одном правиле его нет
            self.panel.store.mutate(lambda s: s["routing"].update(rules=[{"id": "r", "lists": [lid], "outbound": "up:u2", "enabled": True}]))
            self.assertTrue(edit("203.0.113.0/26"))
            self.assertIsNone(edit("203.0.113.0/26"))


# ---------------------------------------------------------------------------- Щ2.03, Щ1.05: обрыв в программе
class ManyConnectionsTest(unittest.TestCase):
    """Настоящие программа с её сокетом управления и _cut_sox; соединения — подделки в списке выхода."""

    class S:
        def __init__(self, ex, client, site):
            self.ex, self.client, self.site, self.sport, self.link = ex, client, site, 443, None

        def abort(self):
            self.ex.sessions.discard(self)

    def setUp(self):
        self.b = e31.Box({"e1": {"ip": "127.0.0.1", "port": 9}, "e2": {"ip": "127.0.0.1", "port": 9}})
        self.addCleanup(self.b.close)
        self.addCleanup(lambda: [ex.sessions.clear() for ex in self.b.prog.exits.values()])
        self.ips = [f"10.8.0.{i + 2}" for i in range(250)]
        e = self.e = type("E", (sox.SoxMixin,), {"led": Engine.led, "behind_rows": Engine.behind_rows, "behind_job": Engine.behind_job})()
        e.sox, e.rt, e.clients = types.SimpleNamespace(), {}, [{"ip": ip} for ip in self.ips]
        self.t = mock.Mock()
        for p in (mock.patch.object(config, "DRY_RUN", False), mock.patch.object(sox, "SOX_CTL", self.b.ctl)):
            p.start()
            self.addCleanup(p.stop)

    def fill(self, uid, n):
        ex = self.b.prog.exits[uid]
        ex.sessions |= {self.S(ex, self.ips[i % 250], f"142.{i >> 14 & 63}.{i >> 7 & 127}.{i % 250}") for i in range(n)}
        return ex.sessions

    def job(self, ips):
        return {"clients": {ip: {"old": way("up:e1"), "new": way("block")} for ip in ips}, "lists": {}, "skip": [], "quic": []}

    def test_sixteen_thousand(self):
        live = self.fill("e1", 16_000)
        self.assertTrue(self.e._cut_sox(self.t, self.job(self.ips[1:]), ()))
        self.assertEqual({s.client for s in live}, {self.ips[0]})       # чей путь прежний — живёт
        self.assertEqual(len(live), 64)

    def test_whole_exit_does_not_wait_for_the_list(self):
        """Список соединений не пришёл — выход, у которого кончился лимит, всё равно оборван."""
        a, b, real = self.fill("e1", 50), self.fill("e2", 50), self.e.sox_ask
        self.e.sox_ask = lambda m, quiet=False: None if m["op"] == "conns" else real(m, quiet)
        self.assertFalse(self.e._cut_sox(self.t, self.job(self.ips), {"e2"}))
        self.assertEqual((len(a), len(b), self.e._sox_todo["exits"], len(self.e._sox_jobs)), (50, 0, set(), 1))

    def test_pages(self):
        self.fill("e1", 9000)
        got, after = [], None
        for more in (True, True, False):
            x = self.b.ask(op="conns", clients=self.ips, **({"after": after} if after else {}))
            self.assertEqual((x["more"], len(x["conns"]) <= so.CONNS_PART), (more, True))
            got += x["conns"]
            after = got[-1]
        self.assertEqual(got, self.b.prog.conns(self.ips))


class AnswerAfterTheSocketsTest(unittest.TestCase):
    def test_cut_waits_for_the_udp_thread(self):
        """Ответ «оборвано» — когда закрыты и сокеты UDP: пакет клиента, пришедший в сокет после ответа, снова завёл бы запись без NAT."""
        b = e31.Box({"e1": {"ip": "127.0.0.1", "port": 9}})
        self.addCleanup(b.close)
        order, hold = [], threading.Event()
        b.prog.udp.call(hold.wait, 5)
        conns = {b"\x01\x01\x01\x01\x01\x00\x35": mock.Mock(close=lambda: order.append("closed"))}
        f = mock.Mock(ex=b.prog.exits["e1"], src=("10.9.0.1", 5), conns=conns, close=lambda: order.append("flow"),
                      stale=lambda now: False)
        b.prog.udp.flows[(f.ex, f.src)] = f
        self.addCleanup(b.prog.udp.flows.clear)
        t = threading.Thread(target=lambda: order.append(b.ask(op="cut", conns=[["10.9.0.1", "1.1.1.1"]])))
        t.start()
        time.sleep(0.3)
        self.assertEqual(order, [])
        hold.set()
        t.join(5)
        self.assertEqual(order, ["closed", {"ok": True, "cut": 0, "udp": 1}])
        self.assertEqual(b.ask(op="cut", exits=["e1"])["udp"], 1)


class StrayRecordsTest(f31.UnitCase):
    """Когда звать уборку записей без подмены адреса и какие из них она берёт."""

    def setUp(self):
        super().setUp()
        self.run_exit(1)
        self.run_exit(2)
        self.e.sox = mock.Mock()
        self.job = {"clients": {CLIENT: {"old": way("up:u1"), "new": way("direct")}}, "lists": {}}
        self.answers["conns"] = lambda m: {"conns": [[CLIENT, SITE, "u1", 17, 5000]]}

    def strays(self):
        out, self.t.log = [json.loads(i) for c, i in self.t.log if "stray" in (i or "")], []
        return out

    def test_only_after_a_live_flow(self):
        for udp, want in ((0, 0), (3, 1)):
            self.answers["cut"] = lambda m, udp=udp: {"ok": True, "cut": 1, "udp": udp}
            self.assertTrue(self.e._cut_sox(self.t, self.job, ()))
            got = self.strays()
            self.assertEqual(len(got), want)
        self.assertEqual((got[0]["stray"], got[0]["marks"]), ([CLIENT], [nftgen.mark_for(1), nftgen.mark_for(2)]))

    def test_no_answer_then_nothing_left(self):
        """Просьба сделана, а ответ не дошёл: во второй раз закрывать нечего, а записи остались."""
        def busy(m):
            raise OSError("busy")
        self.answers["cut"] = busy
        self.assertFalse(self.e._cut_sox(self.t, self.job, ()))
        self.answers["cut"] = lambda m: {"ok": True, "cut": 0, "udp": 0}
        self.e.health = {"u1": {"healthy": True}, "u2": {"healthy": True}}
        self.e._sox_drops(self.t, f31.state([f31.up(1), f31.up(2)]))
        self.assertEqual(len(self.strays()), 1)
        self.e._sox_drops(self.t, f31.state([f31.up(1), f31.up(2)]))
        self.assertEqual(self.strays(), [])

    def test_whole_exit_is_about_every_client(self):
        self.answers["cut"] = lambda m: {"ok": True, "cut": 0, "udp": 1}
        self.assertTrue(self.e._cut_sox(self.t, {}, {"u1"}))
        self.assertEqual([x["stray"] for x in self.strays()], [[CLIENT]])

    def test_which(self):
        row = {"src": CLIENT, "dst": SITE, "rsrc": SITE, "rdst": CLIENT, "proto": 17, "dport": 5000, "mark": 0}
        dead = nftgen.mark_for(5)
        rows = [row, {**row, "mark": dead}, {**row, "proto": 6}, {**row, "rdst": "203.0.113.9"}, {**row, "rsrc": "10.8.1.1"},
                {**row, "mark": f31.M1}, {**row, "mark": f31.M2 | ctflush.QUIC_CT_BIT}, {**row, "dst": "192.168.1.5", "rsrc": "192.168.1.5"}]
        self.assertEqual(ctflush.orphans(rows, [f31.M1, f31.M2], nftgen.LOCAL_NETS), rows[:2])


# ---------------------------------------------------------------------------- Щ2.14: быстрое приветствие
class Odd(e31.Proxy):
    """Прокси, которому приветствие одной отправкой не нравится: "rst" — сброс, "shut" — закрыл, "mute" — молчит; по шагам работает.
    only — столько первых раз, дальше понимает. late — и способ входа называет только с ответом сайта."""

    def __init__(self, how, only=10 ** 6, late=0.0, **kw):
        self.how, self.only, self.late, self.odd = how, only, late, 0
        super().__init__(**kw)

    def talk(self, c):
        b = c.recv(4096, socket.MSG_PEEK)
        if len(b) > 2 + b[1] and self.odd < self.only:
            self.odd += 1
            c.recv(4096)
            if self.how == "rst":
                c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, so.LINGER0)
            if self.how != "mute":
                c.close()
            return
        time.sleep(self.late)
        super().talk(c)


class BurstTest(e31.Case):
    def one(self, b, secs=1.0):
        t = time.monotonic()
        self.says(self.conn(b))
        self.assertLess(time.monotonic() - t, secs)
        return time.monotonic() - t

    def test_every_connection_opens(self):
        """Сбросил, закрыл или молчит — это соединение всё равно открывается, по шагам; три раза подряд — дальше всегда по шагам."""
        with mock.patch.object(so, "BURST_SLOW", 0.2):
            for how in ("rst", "shut", "mute"):
                p = self.proxy_(how)
                b = self.box(p)
                for i in range(1, 4):
                    self.one(b)
                    self.assertEqual((p.odd, b.stat()["burst"]), (i, i < 3), how)
                self.assertLess(self.one(b), 0.2)
                self.assertEqual((p.odd, b.stat()["fails"]), (3, 0))

    def proxy_(self, how, **kw):
        p = Odd(how, **kw)
        self.addCleanup(p.close)
        return p

    def test_once_is_not_a_habit(self):
        """Соединение с прокси оборвалось само: пачка остаётся, и прежний раз забыт, как только она прошла."""
        p = self.proxy_("rst", only=2)
        b = self.box(p)
        for _ in range(3):
            self.one(b)
        self.assertEqual((p.odd, b.prog.exits["e1"].misses, b.stat()["burst"]), (2, 0, True))
        p.odd = 0
        self.one(b)
        self.one(b)
        self.assertTrue(b.stat()["burst"])

    def test_a_crowd_is_one_time(self):
        """Прокси перезапустили — двадцать соединений оборвались разом: один раз, а не двадцать."""
        p = self.proxy_("mute")
        with mock.patch.object(so, "BURST_SLOW", 0.3):
            b = self.box(p)
            cs = [self.conn(b) for _ in range(20)]
            for c in cs:
                self.says(c)
        self.assertEqual((b.prog.exits["e1"].misses, b.stat()["burst"]), (1, True))

    def test_talks_only_with_the_site(self):
        """Такой прокси молчит, пока не ответит сайт: увидели это раз — молчание больше ничего не значит, второй раз не подключаться."""
        with mock.patch.multiple(so, BURST_SLOW=0.5, BURST_QUICK=0.1):
            p = self.proxy_("rst", only=0, late=0.3)
            b = self.box(p)
            self.one(b)
            p.late = 0.9
            self.one(b, 1.5)
            self.assertEqual((len(p.bursts), b.stat()["burst"]), (2, True))
            b.reload(exits={"e1": e31.exit_(p, password="other")})
            self.assertFalse(b.prog.exits["e1"].tardy)          # прокси другой

    def test_silent_for_good(self):
        """Молчит и по шагам — отказ в тот же срок, что и раньше."""
        with mock.patch.multiple(so, DIAL_SECS=0.8, BURST_SLOW=0.2):
            b = self.box(self.proxy(mode="silent"))
            t = time.monotonic()
            self.turned_away(b)
            self.assertTrue(0.6 < time.monotonic() - t < 1.6)
            self.assertTrue(b.stat()["burst"])


class PanelLearnsBurstTest(f31.UnitCase):
    check_proxy = f31.AliveTest.check_proxy

    def test_twice_in_a_row(self):
        r = self.run_exit(1)
        self.e.trigger = mock.Mock()
        r.burst = True
        for got, want in ((None, True), (True, True), (None, True), (None, False), (None, False), (True, True)):
            self.check_proxy(r, burst=got)
            self.assertIs(r.burst, want)
        self.check_proxy(r, burst=None)
        self.check_proxy(r, ok=False)                           # прокси лежит: про пачку это ничего не говорит
        self.assertIs(r.burst, True)
        self.check_proxy(r, burst=None)
        self.assertIs(r.burst, False)


# ---------------------------------------------------------------------------- Щ2.19
class StrangerTest(e31.Case):
    """К сокетам программы подключился чужой пользователь: ни ответа, ни места посредника. Права на файлы — первый слой."""

    def test_both_sockets(self):
        b = self.box(self.proxy())
        with mock.patch.object(so, "peer_uid", lambda c: 12345), mock.patch.object(so.os, "geteuid", lambda: 54321):
            with self.assertRaises((OSError, ValueError, TypeError, AssertionError)):
                self.assertIsNotNone(b.ask(op="stats"))
            s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            self.addCleanup(s.close)
            s.settimeout(3)
            s.connect(b.hand)
            self.assertEqual(s.recv(10), b"")
        self.assertEqual(b.ask(op="stats")["links"], 0)

    def test_own(self):
        a, c = socket.socketpair(socket.AF_UNIX)
        with a, c:
            self.assertEqual(so.peer_uid(a), os.geteuid())


# ---------------------------------------------------------------------------- Щ2.08, Щ2.13, Щ4.06: UDP под пределом
class Clock:
    """Часы и цикл событий под ними."""

    def __init__(self):
        self.now, self.q = 1000.0, []

    def call_later(self, d, fn, *a):
        h = types.SimpleNamespace(at=self.now + d, fn=fn, a=a, dead=False)
        h.cancel = lambda: setattr(h, "dead", True)
        self.q.append(h)
        return h

    def go(self, secs, each):
        end = self.now + secs
        while self.now < end:
            self.now += 0.0005
            for h in [h for h in self.q if h.at <= self.now]:
                self.q.remove(h)
                if not h.dead:
                    h.fn(*h.a)
            each()


class Load:
    """Загрузка TCP: берёт всё, что дают."""

    def __init__(self, g):
        self.gates, self.step, self.lent, self.busy, self.dead, self.blocked, self.eof, self.n = (g,), 0, None, True, False, False, False, 0
        g.enter(self)

    def move(self, most):
        self.n += most
        return most

    def repay(self, n):
        self.lent = None

    def again(self):
        self.step = 0
        self.gates[0].enter(self)


class Grams:
    """Поток UDP: rate Мбит/с датаграммами по size байт; got и lost — прошло и выброшено."""

    def __init__(self, clock, gates, rate, size=1200):
        self.clock, self.gates, self.size, self.gap, self.t = clock, gates, size, size / (rate * 125_000), clock.now
        self.f = so.Flow.__new__(so.Flow)
        self.f.src = ("10.9.0.1", 5)
        self.f.win, self.got, self.lost = [0.0, 0, 0.0, 0], 0, 0

    def go(self):
        while self.t <= self.clock.now:
            self.t += self.gap
            n = self.f.cut(self.gates, 1, [self.size], self.size)[1]
            self.got += n
            self.lost += not n


class UdpUnderALimitTest(unittest.TestCase):
    """UDP и TCP делят предел пополам, пока качают оба, — сколько бы UDP ни просил и сколько бы ни шёл один; звонок проходит всегда."""

    def setUp(self):
        c = self.c = Clock()
        p = mock.patch.object(so.time, "monotonic", lambda: c.now)
        p.start()
        self.addCleanup(p.stop)

    def fair(self, mbit):
        return so.Fair(mbit * 125_000, self.c)

    def run_(self, secs, *flows):
        was = [x.got for x in flows]
        self.c.go(secs, lambda: [x.go() for x in flows])
        return [round((x.got - w) / secs / 125_000, 1) for x, w in zip(flows, was)]

    def test_asks_for_more_than_half(self):
        for ask, want in ((4.8, 4.8), (5.5, 4.9), (12, 4.9)):
            g = self.fair(10)
            load, u, call = Load(g), Grams(self.c, (g,), ask), Grams(self.c, (g,), 0.08, 200)
            got = self.run_(8, u, call)[0]
            self.assertAlmostEqual(got, want, delta=0.4, msg=ask)
            self.assertAlmostEqual(load.n / 8 / 125_000, 10 - got, delta=0.6, msg=ask)
            self.assertEqual(call.lost, 0)

    def test_had_been_alone(self):
        g = self.fair(20)
        u, call = Grams(self.c, (g,), 22), Grams(self.c, (g,), 0.08, 200)
        self.assertGreater(self.run_(20, u, call)[0], 18.5)
        load = Load(g)
        self.assertGreater(self.run_(4, u, call)[0], 8.5)       # сразу, а не через полминуты
        self.assertGreater(load.n / 4 / 125_000, 8.5)
        self.assertEqual(call.lost, 0)

    def test_the_rule_gets_back_what_the_exit_threw_away(self):
        """Наплыв в узкий выход правила: второму выходу того же правила — всё, что он просит, и рядом с загрузкой."""
        for busy in (False, True):
            rule, slim, wide = self.fair(80), self.fair(0.8), self.fair(800)
            if busy:
                Load(rule)
            flood, b, call = Grams(self.c, (rule, slim), 80), Grams(self.c, (rule, wide), 32), Grams(self.c, (rule, wide), 0.08, 200)
            got = self.run_(4, flood, b, call)
            self.assertAlmostEqual(got[1], 32, delta=1.5, msg=busy)
            self.assertAlmostEqual(got[0], 0.7, delta=0.3, msg=busy)
            self.assertEqual(call.lost, 0)

    def test_together_not_more_than_the_limit(self):
        """Возврат не выдаёт лишнего: наплывы двух выходов правила вместе — не больше его предела."""
        rule, a, b = self.fair(10), self.fair(8), self.fair(8)
        got = self.run_(8, Grams(self.c, (rule, a), 40), Grams(self.c, (rule, b), 40))
        self.assertLess(sum(got), 10.6)
        self.assertGreater(sum(got), 9)


# ---------------------------------------------------------------------------- Щ2.17: память в тесноте
MB, Sk, Con = e31.MB, e31.Sk, e31.Con


class CrowdTest(unittest.TestCase):
    """Нижняя граница — 64 МБ: доля — 32, вместе с обещанным — не больше 51,2. Дорога до прокси — 20 мс."""

    def setUp(self):
        self.now, self.todo, self.used = 1000.0, [], None
        self.c = tcpmem.Ceiling(lambda t, fn: self.todo.append(fn), [64 * 256], lambda: self.used, lambda: self.now, lambda: 7.0)

    def tick(self, moving, n=1, dt=0.1):
        """n просмотров через dt; moving — [(соединение, байт/с)], у остальных ничего не идёт."""
        for _ in range(n):
            for c, rate in moving:
                c.took = [0, int(rate * dt)]
                if not c.hot:
                    self.c.add(c)
            self.now += dt
            todo, self.todo = self.todo, []
            for fn in todo:
                fn()

    @staticmethod
    def con(rb=131_072, r=0, w=0, **kw):
        """Соединение: rb — окно к прокси, r — принято и не прочитано, w — не дошло до клиента."""
        return Con(Sk(w=w, **kw), Sk(r=r, rb=rb, **kw))

    @staticmethod
    def bufs(cons):
        return [c.socks[1].buf[0] for c in cons]

    def test_promises_are_counted(self):
        """Ядро раздуло окна, очереди пусты: занято ничего, а обещано 80 МБ. Встанут приложения — придёт всё; лишнее — убрать."""
        cs = [self.con(2 * MB) for _ in range(40)]
        self.tick([(c, 1_000_000) for c in cs], n=80)
        need = tcpmem.WINDOWS * 1_000_000 * (0.02 + tcpmem.STALL)
        self.assertLess(sum(self.bufs(cs)), 51.2 * MB)
        self.assertTrue(all(b >= need * 0.95 for b in self.bufs(cs)))        # но не меньше, чем нужно: скорость прежняя
        self.assertEqual({x for c in cs for x in c.socks[0].sets}, {(0, c.socks[0].buf[0]) for c in cs})      # к клиенту — без перемен

    def test_only_where_something_goes(self):
        """Сотня загрузок: от клиентов не идёт ничего, и их окна (13 МБ) не считаются. Раньше они съедали запас, и окна к прокси
        сжимались до 16 КБ навсегда."""
        self.c.low = 24 * MB
        cs = [Con(Sk(w=60_000, rb=131_072), Sk(rb=60_000)) for _ in range(100)]
        self.tick([(c, 1_500_000) for c in cs], n=10)
        self.assertEqual({b > 60_000 for b in self.bufs(cs)}, {False})
        self.assertEqual({b >= 50_000 for b in self.bufs(cs)}, {True})

    def test_fits(self):
        """Обещанное помещается. Окно, которое не мешает, заперто как есть; мешает — растит ядро, а не мы. Соединений мало — никого."""
        cs = [self.con(300_000) for _ in range(60)]
        self.tick([(c, 1_000_000) for c in cs[:30]] + [(c, 9_000_000) for c in cs[30:]], n=20)
        self.assertEqual([c.socks[1].sets for c in cs], [[(0, 300_000)]] * 30 + [[]] * 30)
        self.tick([(cs[0], 9_000_000)] + [(c, 1_000_000) for c in cs[1:]])
        self.assertEqual(cs[0].socks[1].sets[-1], ("lock", 0))
        self.setUp()
        cs = [self.con(300_000) for _ in range(20)]
        self.tick([(c, 1_000_000) for c in cs], n=20)
        self.assertEqual([c.socks[1].sets for c in cs], [[]] * 20)

    def test_old_kernel(self):
        """Ядро до 5.14 размер назад не возьмёт — окно, которое не мешает, не запираем."""
        cs = [self.con(300_000, lock=False) for _ in range(60)]
        self.tick([(c, 1_000_000) for c in cs], n=20)
        self.assertEqual([c.socks[1].sets for c in cs], [[]] * 60)

    def small(self, n=200):
        """Открылись толпой: окна малые, прежний размер — 128 КБ."""
        cs = [self.con() for _ in range(n)]
        for c in cs:
            self.c.open(c.socks[1])
        c = cs[-1]
        self.assertLess(c.socks[1].buf[0], 131_072)
        return c, c.socks[1]

    def test_window_that_is_not_in_the_way_stays(self):
        """Сайт отдаёт 200 КБ/с: очередь пуста всегда, а окно не мешает. Раньше оно удваивалось до 4 МБ."""
        c, s = self.small(150)
        cs = [self.con() for _ in range(60)]
        size = s.buf[0]
        self.assertGreater(size, tcpmem.SMALL)
        self.tick([(x, 200_000) for x in [c, *cs]], n=50)
        self.assertEqual(s.buf[0], size)

    def test_window_in_the_way_grows_and_goes_back_to_the_kernel(self):
        c, s = self.small()
        cs = [self.con() for _ in range(60)]
        self.tick([(c, s.buf[0] / 2 / 0.02), *((x, 200_000) for x in cs)], n=6)
        self.assertEqual((s.buf[0], s.sets[-1], (s, 0) in self.c.tight), (131_072, ("lock", 0), False))

    def test_given_back_on_account_of_what_is_free(self):
        """Шестьдесят начали разом, окно мешает каждому: отпущенное ядро растит вдвое за оборот, и все вместе набрали бы 80 МБ. Отпущены —
        в счёт свободного; отпущенные ещё не выросли, а место за ними уже занято."""
        cs = [self.con() for _ in range(60)]
        for c in cs:
            self.c.open(c.socks[1])
        free = lambda: [c for c in cs if (c.socks[1], 0) not in self.c.tight]  # noqa: E731
        soon, will = [], tcpmem.OPEN * tcpmem.WINDOWS * 3_000_000 * (0.02 + tcpmem.STALL)
        self.c.later = lambda t, fn: (soon.append(t), self.todo.append(fn))
        self.tick([(c, 3_000_000) for c in cs], dt=0.025)
        self.assertTrue(0 < len(free()) * will < 16 * MB, len(free()))
        self.assertEqual(soon[-1], tcpmem.SOON)                         # и посмотреть скоро
        for _ in range(8):
            self.tick([(c, 3_000_000) for c in cs], dt=0.025)
            self.assertLess(len(free()) * will + (60 - len(free())) * 131_072, 32 * MB)
        n = len(free())
        self.assertGreater(n, 20)
        self.tick([(c, 3_000_000) for c in cs], n=8)                    # не выросли, хоть и могли: место снова свободно
        self.assertGreater(len(free()), n)

    def test_silent_crowd_does_not_stop_the_rest(self):
        """Те, у кого ничего не идёт, заняли всю долю: их не сжать, а остальным — не меньше RESERVE, а не крохи поровну со всеми."""
        crowd = [self.con(r=300_000, w=100_000, rb=300_000) for _ in range(100)]
        self.tick([(c, 1000) for c in crowd])
        self.tick([], n=6)
        live = [self.con(w=400_000, sb=MB) for _ in range(4)]
        self.tick([(c, 5_000_000) for c in live], n=10)
        self.assertGreater(self.c.total, 32 * MB)
        self.assertEqual([x for c in live for x in c.socks[0].sets if x[0] == 1], [])
        self.assertEqual(self.bufs(live), [131_072] * 4)
        self.assertEqual(self.bufs(crowd), [300_000] * 100)

    def test_silent_after_a_while(self):
        """Молчит меньше HOLD — ещё не толпа: между порциями бывает и пауза."""
        cs = [self.con(w=MB, sb=2 * MB) for _ in range(60)]
        self.tick([(c, 1000) for c in cs])
        self.assertEqual(self.c.L, tcpmem.level([MB, 0] * 60, 32 * MB))
        self.tick([(cs[0], 1000)], n=int(tcpmem.HOLD / 0.1) + 1)
        self.assertAlmostEqual(self.c.L, 64 * MB * tcpmem.RESERVE)      # одному из шестидесяти — всё, что осталось, а не шестидесятая часть

    def test_need(self):
        c = self.con()
        s = c.socks[1]
        self.c.spare(s, 0, 0, 0, self.now)
        ask = lambda took, dt=0.1: self.c.need(s, took, dt)  # noqa: E731
        self.assertEqual(ask(100), tcpmem.SMALL)
        for _ in range(3):
            self.assertAlmostEqual(ask(1_000_000), 2.5 * 10_000_000 * 0.04)
        self.assertEqual(s.asked, 1)                                    # дорогу спрашиваем раз за HOLD, а не каждый раз
        self.now += 1
        self.c.spare(s, 0, 0, 2_000_000, self.now)                      # за прошлую секунду — 2 МБ
        s.rtt = 0.1
        self.assertAlmostEqual(ask(0), 2.5 * 2_000_000 * 0.12)
        self.assertEqual(s.asked, 2)

    def test_grows_only_into_what_is_free(self):
        """Сжатым мало, а свободного почти нет: растут, но вместе — не больше половины свободного за раз."""
        cs = [self.con(500_000) for _ in range(60)]
        few = [self.con() for _ in range(10)]
        for c in few:
            self.c.tight[(c.socks[1], 0)] = 4 * MB
        self.tick([(c, 1_000_000) for c in cs] + [(c, 9_000_000) for c in few])
        self.assertEqual(self.bufs(cs), [500_000] * 60)
        self.assertTrue(all(131_072 < b < 250_000 for b in self.bufs(few)), self.bufs(few))      # без этого — вдвое
        self.assertLess(sum(self.bufs(cs + few)), 32 * MB)

    def test_without_the_right_to_receive(self):
        """Вход SOCKS5: окон не трогает и о них не спрашивает."""
        self.c.recv = False
        cs = [self.con(2 * MB, r=100_000, w=MB, sb=2 * MB) for _ in range(60)]
        self.tick([(c, 1_000_000) for c in cs], n=5)
        self.assertEqual([c.socks[1].sets for c in cs], [[]] * 60)
        self.assertEqual({c.socks[0].buf[1] for c in cs}, {int(self.c.L) // 2 * 2})
        self.assertEqual(sum(c.socks[1].asked for c in cs), 0)

    def test_forget(self):
        c = self.con(w=MB)
        self.tick([(c, 1000)])
        c.closed = True
        self.c.forget(c)
        self.assertEqual((self.c.alive, self.c.idle), ({}, {}))


class SlimTest(e31.Case):
    def test_small_reserve_in_a_very_big_crowd(self):
        """Открылось в большой толпе — неотправленного клиенту немного, пока он не забирает быстро."""
        b = self.box(self.proxy())
        low = lambda s: s.cli.getsockopt(socket.IPPROTO_TCP, so.TCP_NOTSENT_LOWAT)  # noqa: E731

        def one():
            c = self.conn(b)
            self.says(c)
            return next(s for s in b.prog.exits["e1"].sessions if s.cli.getpeername() == c.getsockname())
        a = one()
        b.prog.ceil.busy = 100_000
        s = one()
        self.assertEqual((low(a), low(s), s.pumps[1].slim, s.pumps[0].slim), (so.LOWAT, so.SLIM, True, False))
        for rate, want in ((so.SLIM_FAST / 2, so.SLIM), (so.SLIM_FAST * 2, so.LOWAT), (so.FAST * 2, so.LOWAT_FAST), (0, so.LOWAT)):
            b.do(s.pace, 1, rate)
            self.assertEqual(low(s), want)


# ---------------------------------------------------------------------------- Щ4.07: «готов», а места нет
class NoRoomTest(e31.Case):
    """Память TCP кончилась: сокет «готов к записи», а запись не проходит. Все три программы повторяют её по часам."""

    def setUp(self):
        self.real, self.full, self.tries = os.splice, set(), 0

        def splice(a, b, n, **kw):
            if b in self.full:
                self.tries += 1
                raise BlockingIOError
            return self.real(a, b, n, **kw)
        p = mock.patch.object(os, "splice", splice)
        p.start()
        self.addCleanup(p.stop)

    def test_when(self):
        self.assertEqual([tcpmem.nap(n) for n in (0, 1, 2)], [None] * 3)
        self.assertEqual([tcpmem.nap(n) for n in (3, 4, 5, 6, 7, 10 ** 9)], [0.05, 0.1, 0.2, 0.4, 0.5, 0.5])

    def starve(self, fd, get):
        """Секунду места нет: попыток — единицы; появилось — всё дошло."""
        self.full.add(fd)
        time.sleep(1)
        self.assertTrue(4 <= self.tries <= 12, self.tries)
        self.full.clear()
        self.assertEqual(get(), b"x" * 50_000)

    def test_exits(self):
        go = threading.Event()

        def site(c, to):
            e31.Proxy.hello(c)
            go.wait(5)
            c.sendall(b"x" * 50_000)
            time.sleep(3)
        b = self.box(self.proxy(site=site))
        c = self.conn(b)
        e31.until(lambda: any(s.pumps for s in b.prog.exits["e1"].sessions))
        (s,) = b.prog.exits["e1"].sessions
        self.full.add(s.cli.fileno())
        go.set()
        self.starve(s.cli.fileno(), lambda: e31.recvn(c, 50_000))
        e31.until(lambda: b.prog.held == 0)
        self.assertEqual((s.pumps[1].miss, s.pumps[1].nap, s.pumps[1].blocked), (0, None, False))

    def test_closed_while_it_waits(self):
        def site(c, to):
            e31.Proxy.hello(c)
            c.sendall(b"x" * 50_000)
            time.sleep(3)
        with mock.patch.object(so.Session, "run", autospec=True, side_effect=lambda s, run=so.Session.run: (self.full.add(s.cli.fileno()), run(s))[1]):
            b = self.box(self.proxy(site=site))
            self.conn(b)
            e31.until(lambda: self.tries > so.tcpmem.MISSES)
        (s,) = b.prog.exits["e1"].sessions
        p = s.pumps[1]
        self.assertIsNotNone(p.nap)
        b.do(s.abort)
        self.assertEqual((p.nap, b.prog.held), (None, 0))

    def pair(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.setblocking(False)
        return a, b

    def test_domain_handler(self):
        (src, far), (dst, app) = self.pair(), self.pair()
        r = sniproxy.Relay(dst, src, None, mock.Mock())
        self.full.add(dst.fileno())
        far.sendall(b"x" * 50_000)

        async def go():
            t = asyncio.ensure_future(r.pipe(1))
            await asyncio.get_running_loop().run_in_executor(None, self.starve, dst.fileno(), lambda: e31.recvn(app, 50_000))
            t.cancel()
            await asyncio.gather(t, return_exceptions=True)
        asyncio.run(go())

    def test_input(self):
        (src, far), (dst, app) = self.pair(), self.pair()
        self.full.add(dst.fileno())
        far.sendall(b"x" * 50_000)

        async def go():
            loop = asyncio.get_running_loop()
            pipes = socksinput.Pipes()
            s = mock.Mock(loop=loop, lost=None, closed=False, srv=mock.Mock(pipes=pipes))
            p = socksinput.Pump(s, 1, src, dst)
            p.start()
            await loop.run_in_executor(None, self.starve, dst.fileno(), lambda: e31.recvn(app, 50_000))
            self.assertEqual((p.miss, p.nap, p.blocked), (0, None, False))
            self.full.add(dst.fileno())
            far.sendall(b"y")
            await asyncio.sleep(0.3)
            self.assertIsNotNone(p.nap)
            p.close()
            self.assertIsNone(p.nap)
            pipes.close()
        asyncio.run(go())


# ---------------------------------------------------------------------------- Щ2.15
class LookTest(e31.Case):
    def test_site_is_gone_and_the_app_does_not_read(self):
        """Приложение на паузе, а сайт оборвал: взгляд это замечает, и соединение не держится, пока приложение не вернётся. Живое — цело."""
        dead = threading.Event()

        def site(c, to):
            e31.Proxy.hello(c)
            c.settimeout(0.5)
            with contextlib.suppress(OSError):
                while True:
                    c.sendall(bytes(65_536))
            dead.wait(5)
            if len(self.p.conns) == 1:                          # первое — оборвать, второе — держать
                c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, so.LINGER0)
                c.close()
            else:
                time.sleep(5)
        self.p = self.proxy(site=site)
        with mock.patch.multiple(so, LOOK_EVERY=0.3, RST_WAIT=0.5, RST_POLL=0.1):
            b = self.box(self.p)
            a = self.conn(b)
            ex = b.prog.exits["e1"]
            e31.until(lambda: any(s.pumps and s.pumps[1].blocked for s in ex.sessions))
            time.sleep(0.8)
            self.assertEqual(len(ex.sessions), 1)               # сайт жив, приложение просто не читает
            dead.set()
            e31.until(lambda: not ex.sessions)
            self.assertEqual(e31.ending(a), "reset")            # а не обычный конец: недокачанное не выглядит целым
            self.assertFalse(b.prog._look.cancelled())
            self.unbox()
            self.assertTrue(b.prog._look.cancelled())


# ---------------------------------------------------------------------------- Щ2.11: один предел — ядру и программе
class PartTest(unittest.TestCase):
    """Кому какая доля. Числа — в долях предела."""

    def run_(self, p, n, kern=0.0, prog=0.0, who=(1, 1)):
        """n взглядов: ядру надо kern, программе prog; доля программы растёт взглядом позже. → что прошло у обоих за каждый."""
        part, out = getattr(p, "part", share.other(p.kern)), []
        for _ in range(n):
            a, b = min(kern, p.kern), min(prog, part)
            out.append((a, b))
            k = p.step(a, kern > p.kern, who[0], b, prog > part, who[1], part)
            part = p.part = share.other(max(p.kern, k))
            p.changes = getattr(p, "changes", 0) + (k != p.kern)
            p.kern = k
        return out

    def test_the_only_one_has_it_all(self):
        for name, at in (("kern", 0), ("prog", 1)):
            p = share.Part()
            got = self.run_(p, 10, **{name: 2.0})
            self.assertEqual((got[-1][at], got[-1][1 - at], p.changes), (1.0, 0.0, 1), name)

    def test_the_second_one_starts(self):
        """Через две-три секунды — поровну; у первого доля уходит, а не пропадает; вместе — не больше предела."""
        for first in ("kern", "prog"):
            p = share.Part()
            self.run_(p, 10, **{first: 2.0})
            got = self.run_(p, 6, kern=2.0, prog=2.0)
            self.assertEqual(got[3], (0.5, 0.5), first)
            self.assertLessEqual(max(a + b for a, b in got), 1 + share.FLOOR + 1e-9)
            self.assertGreaterEqual(min(max(g) for g in got), 0.5)

    def test_by_clients(self):
        for who, want in (((3, 1), 0.75), ((1, 4), 0.2), ((50, 1), 0.9), ((0, 1), 0.1)):
            p = share.Part()
            self.run_(p, 12, 2.0, 2.0, who)
            self.assertAlmostEqual(p.kern, want, msg=who)

    def test_a_little_goes(self):
        """У одного идёт немного — ему с запасом, остальное второму; и доли не пляшут: у ядра каждая смена — новый предел."""
        for kern, prog, want in ((2.0, 0.1, 0.85), (0.1, 2.0, 0.15), (2.0, 0.02, 1.0), (0.02, 2.0, share.FLOOR), (0.3, 0.3, 0.5)):
            p = share.Part()
            got = self.run_(p, 60, kern, prog)
            self.assertAlmostEqual(p.kern, want, msg=(kern, prog))
            self.assertLessEqual(p.changes, 1, (kern, prog))
            self.assertAlmostEqual(sum(got[-1]), min(1.0 if want in (1.0, share.FLOOR) else 0.95, kern + prog), delta=0.05)

    def test_a_page_now_and_then(self):
        """Загрузка через туннель, а рядом открывают страницы: ей остаётся большая часть, а не половина."""
        p, got = share.Part(), 0.0
        self.run_(p, 10, kern=2.0)
        for _ in range(5):
            got += sum(a for a, _ in self.run_(p, 1, 2.0, 0.1) + self.run_(p, 9, 2.0, 0.0))
        self.assertGreater(got / 50, 0.9)

    def test_enough_and_much(self):
        """По клиентам ядру положено 5/6, а идёт 0,7 — ему хватает, но и отдавать нечего: доля не скачет между 5/6 и половиной."""
        p = share.Part()
        self.run_(p, 60, 0.7, 2.0, (5, 1))
        self.assertAlmostEqual(p.kern, 5 / 6)
        self.assertLessEqual(p.changes, 1)

    def test_waves(self):
        """Загрузка через ядро заполняет долю волнами — на шесть десятых, с потерей раз в четыре секунды: ей мало, и доля прежняя.
        Раньше срока её урезали бы до того, что идёт, она упала бы снова, и так до крох."""
        p = share.Part()
        for i in range(60):
            p.kern = p.step(0.6 * p.kern, i % 4 == 0, 1, 0.5, True, 1, 0.5)
        self.assertEqual(p.kern, 0.5)

    def test_nobody(self):
        p = share.Part()
        self.run_(p, 10, kern=2.0)
        self.run_(p, share.REST - 1)
        self.assertEqual(p.kern, 1.0)
        self.run_(p, 1)
        self.assertEqual(p.kern, 0.5)

    def test_any_load(self):
        """Кому сколько ни надо: вместе не больше предела (и доли того, кто молчит), а место не пустует."""
        rnd = random.Random(7)
        for _ in range(60):
            p = share.Part()
            for _ in range(4):
                kern, prog = (rnd.choice((0, 0.05, 0.3, 0.7, 2.0)) for _ in "ab")
                got = self.run_(p, 16, kern, prog, (rnd.randint(1, 5), rnd.randint(1, 5)))
                self.assertLessEqual(max(a + b for a, b in got), 1 + share.FLOOR + 1e-9)
                self.assertGreaterEqual(sum(got[-1]), min(1.0, kern + prog) * 0.74, (kern, prog, p.kern))

    def test_counters_start_again(self):
        p = share.Part()
        self.assertIsNone(p.seen(10.0, 100, 0, 5, 0))
        self.assertEqual(p.seen(12.0, 300, 1, 5, 0), (2.0, 200, 1, 0, 0))
        self.assertIsNone(p.seen(13.0, 7, 0, 5, 0))                     # набор правил поставили заново
        self.assertEqual(p.seen(14.0, 8, 0, 9, 0), (1.0, 1, 0, 4, 0))


class ShareTickTest(f31.UnitCase):
    """Взгляд панели: порядок смен и что делать, когда не вышло."""

    def setUp(self):
        super().setUp()
        self.e.sox, self.e.ruleset, self.e._shared = mock.Mock(), self.text(), frozenset({3})
        self.st = state = f31.state([])
        with mock.patch.object(self.e, "limit_rates", lambda st: {3: (1000, 0), 4: (500, 500)}):
            self.e._put_rules(self.t, state, os.path.join(self.dirs, "r.nft"), self.e.ruleset)
        self.did, self.t.log, self.answer = [], [], True
        self.kern, self.prog, self.part, self.now = [0, 0], 0, 0.5, 100.0
        self.e.sox_ask = self.ask
        self.stack = [mock.patch.object(share.time, "monotonic", lambda: self.now)]
        for p in self.stack:
            p.start()
            self.addCleanup(p.stop)
        real = self.t.ns

        def ns(cmd, **kw):
            with open(cmd[2]) as f:
                self.did.append(("nft", re.findall(r"add limit ip \S+ rs_3_d {\s*rate over (\d+)", f.read())))
            return real(cmd, **kw)
        self.t.ns = ns

    @staticmethod
    def text():
        return nftgen.generate("awg0", {"n1": ["1.2.3.0/24"]}, [{"num": 1, "snat": None, "mtu": 1420, "sox": {"port": 1, "lims": {3: 2}}}],
                               {"rules": [(["n1"], 1)], "default": "direct", "lims": [3], "slots": [0], "domain": []}, {},
                               labels=True, limits={3: (1000, 0), 4: (500, 500)}, shared={3})

    def ask(self, m, quiet=False):
        if m["op"] == "share":
            self.did.append(("share", m["set"]))
            if self.answer:
                self.part = m["set"]["3"]["d"]
            return {"ok": True} if self.answer else None
        if self.kern is None:
            return None
        return {"ok": True, "lims": {"3": {"part": [0.5, self.part], "got": [0, self.prog], "lack": [0, 0], "who": 1,
                                           "kern": self.nft and {"got": [None, self.kern[0]], "lost": [None, self.kern[1]], "who": 1}}}}
    nft = True

    def go(self, n=1, kern=0, prog=0):
        for _ in range(n):
            self.now += 1
            if self.kern:
                self.kern[0] += kern
            self.prog += prog
            self.e._share_tick(self.t)

    def test_one_grows_after_the_other(self):
        self.go(4, kern=500)
        self.assertEqual(self.did, [("share", {"3": {"d": 0.04}}), ("nft", ["1000"])])       # сперва убавить программе
        self.did.clear()
        self.go(1, kern=1000, prog=40)
        self.assertEqual(self.did, [("nft", ["840"])])                                       # ядру убавлено, программе — пока нет
        self.go(1, kern=840, prog=40)
        self.assertEqual(self.did[1:], [("share", {"3": {"d": share.other(0.84)}}), ("nft", ["500"])])
        self.go(1, kern=500, prog=160)
        self.assertEqual(self.did[-1], ("share", {"3": {"d": 0.5}}))

    def test_program_does_not_answer(self):
        """Не убавила — ядру не прибавлять: вместе было бы больше предела."""
        self.answer = False
        self.go(6, kern=500)
        self.assertEqual({x[0] for x in self.did}, {"share"})
        self.assertEqual(self.e._parts[(3, "d")].kern, 0.5)

    def test_program_is_gone(self):
        self.kern = None
        self.go(1)
        self.assertEqual(self.did, [("nft", ["1000"])])
        self.kern, self.part = [0, 0], 0.5                              # запустилась снова, с долей по умолчанию
        self.go(1)
        self.assertEqual(self.did[-1], ("share", {"3": {"d": 0.04}}))

    def test_not_possible(self):
        """Ядро счётчиков не отдаёт или предел не меняет: пять раз подряд — и каждый снова держит свой, на десять минут."""
        for bad in ("nft", "rc"):
            self.setUp()
            if bad == "nft":
                self.nft = None
            else:
                self.t.rc = 1
            with self.assertLogs("awgr.engine", "WARNING"):
                self.go(share.MISSES + (0 if bad == "nft" else 4), kern=500)
            self.assertTrue(self.e.wake.is_set())
            self.assertFalse(self.e.share_allowed(self.t))
            self.assertTrue(self.e.share_allowed(mock.Mock(key="other")))
            self.now += share.AGAIN
            self.assertTrue(self.e.share_allowed(self.t))
            self.nft = True

    def test_new_ruleset_keeps_the_shares(self):
        self.go(4, kern=500)
        path = os.path.join(self.dirs, "r.nft")
        self.t.ns = lambda cmd, **kw: None
        with mock.patch.object(self.e, "limit_rates", lambda st: {3: (2000, 0)}):
            self.e._put_rules(self.t, self.st, path, self.text())
        with open(path) as f:
            self.assertRegex(f.read(), r"limit rs_3_d {\s*rate over 2000 ")
        self.assertEqual((self.e._parts[(3, "d")].kern, self.e._parts[(3, "d")].last), (1.0, None))
        self.e._shared = frozenset()
        self.e._put_rules(self.t, self.st, path, self.text())
        self.assertEqual((self.e._share_full, self.e._parts), ({}, {}))

    def test_ruleset_that_did_not_stand(self):
        def ns(cmd, **kw):
            raise system.SysError("no")
        self.t.ns, was = ns, (self.e._share_full, self.e._parts, self.e.ruleset)
        self.e._shared = frozenset()
        with self.assertRaises(system.SysError):
            self.e._put_rules(self.t, self.st, os.path.join(self.dirs, "r.nft"), "x")
        self.assertEqual((self.e._share_full, self.e._parts, self.e.ruleset), was)


class ShareRulesTest(f31.UnitCase):
    """Строки правил: сам предел стоит на месте, меняется доля; у остальных пределов — всё как было."""
    pairs, rule = f31.PairsTest.pairs, staticmethod(f31.PairsTest.rule)

    def test_text(self):
        t = ShareTickTest.text()
        for k in ("rl_4_d", "rl_4_u"):
            self.assertEqual(len(re.findall(rf"limit name \"{k}\" drop", t)), 2)
        self.assertNotRegex(t, r"r[spdc]_4")
        self.assertEqual(re.findall(r"limit (r._3_\S+) {\s*rate over (\d+)", t), [("rl_3_d", "1000"), ("rs_3_d", "1000")])
        rows = [ln for ln in t.split("chain rl_f {")[1].split("\n\t}")[0].split("\n") if "label" in ln]
        for kind in ("rs", "rl"):                       # сперва доля, потом сам предел: у новой доли в запасе секунда её скорости
            self.assertTrue(any(f'limit name "{kind}_3_d" counter name "rd_3_d" drop' in ln for ln in rows), kind)
        self.assertLess(*(next(i for i, ln in enumerate(rows) if f"{k}_3_d" in ln) for k in ("rs", "rl")))
        new = nftgen.with_rates(t, {(3, "d"): 40})
        self.assertEqual(re.findall(r"limit (r._3_\S+) {\s*rate over (\d+)", new), [("rl_3_d", "1000"), ("rs_3_d", "40")])
        swap = nftgen.limit_swap(t, {(3, "d"): 40})
        self.assertEqual(swap.count("delete limit"), 1)
        self.assertNotIn("rl_3_d {", swap)
        for name in ("rl_f", "rl_i"):
            body = [ln.strip() for ln in t.split(f"chain {name} {{\n")[1].split("\n\t}")[0].split("\n")]
            self.assertEqual([ln.split(name + " ", 1)[1] for ln in swap.split("\n") if ln.startswith("add rule") and f" {name} " in ln], body)
        self.assertEqual(nftgen.limit_swap("", {(3, "d"): 40}), "")

    def shared(self, rules, **kw):
        pairs = self.pairs(rules, **kw)
        s = f31.state([f31.up(1), f31.up(2, host="192.0.2.8"),
                       {"id": "a3", "num": 3, "name": "awg", "enabled": True, "config": "", "fallback": "block"}], "direct", rules, kw.get("clients"))
        return {k for k, v in self.lims.items() if v in self.e._sox_shared(self.t, s, pairs)}

    def test_which(self):
        r = self.rule
        self.assertEqual(self.shared([r("r1", "up:u1"), r("r2", "up:a3"), r("r3", "direct")]), set())
        self.assertEqual(self.shared([r("r1", "up:u1", balance=["u1", "u2"])]), set())
        self.assertEqual(self.shared([r("r1", "up:u1", balance=["u1", "a3"]), r("r2", "up:u2")]), {"r1"})
        self.assertEqual(self.shared([], clients={"a": {"rules_mode": "custom", "rules": [r("r9", "up:u2", balance=["a3", "u2"])]}}), {"a|r9"})
        for out, want in (("direct", {"r1"}), ("up:a3", {"r1"}), ("block", set()), ("up:u2", set())):        # клиенту — мимо
            with mock.patch.object(self.e, "rule_out", lambda st, x, pk, own, out=out: (out, False)):
                self.assertEqual(self.shared([r("r1", "up:u1", balance=["u1", "u2"])]), want, out)
        self.e._share_off = (self.t.key, time.monotonic() + 60)
        self.assertEqual(self.shared([r("r1", "up:u1", balance=["u1", "a3"])]), set())


# ---------------------------------------------------------------------------- Щ2.12: выброшенное — не трафик
class NotTrafficTest(f31.UnitCase):
    def test_taken_off(self):
        t = traffic.Traffic(os.path.join(self.dirs, "t.json"))
        lost = {("1.1.1.1", "awgr1"): 150, ("2.2.2.2", "awgr1"): 5}
        for cur, want, left in ((100, 0, 50), (400, 250, 0), (500, 350, 0)):         # не поместилось — из следующего прироста
            t.update_outs({("1.1.1.1", "awgr1"): [cur, 7]}, lambda i: "u1", {"1.1.1.1": "a"}, fresh=True, lost=lost)
            self.assertEqual((t.outs["u1"]["total"], lost.get(("1.1.1.1", "awgr1"), 0)), ([want, 7], left))
        self.assertEqual(lost, {("2.2.2.2", "awgr1"): 5})
        lost = {("1.1.1.1", 3): 30}
        t.update_rules({("1.1.1.1", 3): [100, 7]}, lambda ip, k: ("r1", "r1"), {"1.1.1.1": "a"}, fresh=True, lost=lost)
        self.assertEqual((t.rules["r1"]["months"], lost), ({traffic.month_key(): [70, 7]}, {}))
        t.update_rules({("1.1.1.1", 3): [200, 7]}, lambda ip, k: ("r1", "r1"), {"1.1.1.1": "a"})
        self.assertEqual(t.rules["r1"]["months"], {traffic.month_key(): [170, 7]})

    def test_since_the_last_time(self):
        said = [("A", [["1.1.1.1", "u1", 2, 100], ["1.1.1.1", "gone", 63, 7], ["1.1.1.1", "u1", None, 50]]),
                ("A", [["1.1.1.1", "u1", 2, 130], ["1.1.1.1", "gone", 63, 7], ["1.1.1.1", "u1", None, 50]]),
                ("B", [["1.1.1.1", "u1", 2, 10]])]                                   # программа запускалась заново: у неё всё с нуля
        want = [({("1.1.1.1", "awgr1"): 150}, {("1.1.1.1", 2): 100, ("1.1.1.1", 63): 7}),
                ({("1.1.1.1", "awgr1"): 180}, {("1.1.1.1", 2): 130, ("1.1.1.1", 63): 7}),
                ({("1.1.1.1", "awgr1"): 190}, {("1.1.1.1", 2): 140, ("1.1.1.1", 63): 7})]
        self.e.sox, st = mock.Mock(), f31.state([f31.up(1)])
        for (born, rows), w in zip(said, want):
            self.e.sox_ask = lambda m, quiet=False, born=born, rows=rows: {"ok": True, "born": born, "lost": rows}
            self.e._sox_lost(st)
            self.assertEqual((self.e._lost["outs"], self.e._lost["rules"]), w)
        for ans in (None, {"ok": False, "error": "unknown op 'lost'"}):
            self.e.sox_ask = lambda m, quiet=False, ans=ans: ans
            self.e._sox_lost(st)
            self.assertEqual((self.e._lost["outs"], self.e._lost["rules"]), want[-1])


class LostTest(e31.Case):
    def test_every_way_to_lose(self):
        """Предел у начала потока, предел у живого, очередь переполнена, связки так и нет — всё посчитано, с заголовками."""
        b = self.box(self.proxy())
        ex, u = b.prog.exits["e1"], b.prog.udp
        key, f = so.key_of("1.1.1.1", 53), None

        def do(fn):
            done = threading.Event()
            u.call(lambda: (fn(), done.set()))
            self.assertTrue(done.wait(5))
        port = types.SimpleNamespace(ex=ex, lim=None)
        ex.dial_udp = lambda f, done: None
        with mock.patch.object(so.Flow, "start", lambda s: None, create=True), mock.patch.object(so, "UDP_WAIT", 2):
            def begin():
                nonlocal f
                f = so.Flow.__new__(so.Flow)
                f.loop, f.ex, f.src, f.win, f.wait, f.out, f.ctl, f.fd = u, ex, ("10.9.0.1", 5), [0.0, 0, 0.0, 0], [], None, None, -1
                f.peers, f.conns, f.dead, f.at, f.n = {}, {}, False, 0.0, [0, 0]
                for _ in range(3):
                    f.up(port, key, memoryview(bytes(100)))
            do(begin)
            self.assertEqual(sum(u.lost.values()), 128)                         # третья не поместилась
            do(lambda: setattr(u, "forget", lambda f: None) or f.close())
            self.assertEqual(u.lost, {("e1", "10.9.0.1", 5, key): 3 * 128})     # и две, которые ждали
        with mock.patch.object(so.Program, "gates", lambda s, *a: (mock.Mock(rate=1.0, udp=lambda n, q: 0),)):
            f.dead, f.wait = False, []
            do(lambda: f.up(port, key, memoryview(bytes(100))))
        self.assertEqual(sum(u.lost.values()), 4 * 128)
        f.wait = None
        do(lambda: f.up(port, key, memoryview(bytes(100))))
        self.assertEqual(sum(u.lost.values()), 5 * 128)
        with mock.patch.object(so.nftread.Reader, "rule", lambda s, *a: 7 if a == ("10.9.0.1", 5, "1.1.1.1", 53) else None):
            x = b.ask(op="lost")
            self.assertEqual((x["lost"], u.lost), ([["10.9.0.1", "e1", 7, 640]], {}))
            do(lambda: f.up(port, key, memoryview(bytes(100))))
            self.assertEqual((b.ask(op="lost")["lost"], b.ask(op="lost")["born"]), ([["10.9.0.1", "e1", 7, 768]], x["born"]))


class ShareProgramTest(e31.Case):
    """Доля предела у самой программы."""

    def test_part(self):
        site = lambda c, to: (e31.Proxy.hello(c), [c.sendall(bytes(65_536)) for _ in range(400)])  # noqa: E731
        p, port = self.proxy(site=site), e31.free_port()
        b = self.box(p, limits={"3": {"down": 4_000_000, "up": 0, "shared": True}, "4": {"down": 4_000_000}},
                     listen=[{"port": port, "exit": "e1", "lim": "3"}])
        rate = lambda k: b.prog.lims[k][1].rate  # noqa: E731
        self.assertEqual((rate("3"), rate("4"), b.prog.lims["3"][0]), (2_000_000, 4_000_000, None))
        self.assertEqual(b.ask(op="share", set={"3": {"u": 0.04, "d": 0.25}, "4": {"d": 0.1}, "9": {"d": 1}}), {"ok": True})
        self.assertEqual((rate("3"), rate("4")), (1_000_000, 4_000_000))
        b.conf["limits"]["3"]["down"] = 8_000_000                       # другой предел — та же доля
        b.write()
        b.ask(op="reload")
        self.assertEqual(rate("3"), 2_000_000)
        c = self.conn(b)
        e31.recvn(c, 1_000_000)
        x = b.ask(op="shares", table="no_such_table")["lims"]
        self.assertEqual(sorted(x), ["3"])
        self.assertEqual((x["3"]["part"], x["3"]["who"], x["3"]["got"][0]), ([0.04, 0.25], 1, 0))
        self.assertGreater(x["3"]["got"][1], 900_000)
        self.assertGreater(x["3"]["lack"][1], 0)
        self.assertIn(x["3"]["kern"], (None, {"got": [None, None], "lost": [None, None], "who": None}))
        c.close()
        time.sleep(0.2)
        b.ask(op="shares", table="no_such_table")
        self.assertEqual(b.ask(op="shares", table="no_such_table")["lims"]["3"]["who"], 0)
        b.conf["limits"]["3"].pop("shared")
        b.write()
        b.ask(op="reload")
        self.assertEqual((rate("3"), b.ask(op="shares", table="t")["lims"]), (8_000_000, {}))


# ---------------------------------------------------------------------------- настоящее ядро
def real_cases():
    class Paths(f31.real_cases()[0].__base__):
        """Настоящие проход, правила и программа (стенд части 3б)."""

        def two(self):
            t = self.make_proxy(b"TWO ")
            return t, [f31.up(1, self.proxy.port), f31.up(2, t.port)]

        def open(self, site):
            s, u = self.dial(site), self.dial(site, 53, udp=True)
            self.says(s)
            for _ in range(20):
                self.says(u)
            return s, u

        def moved(self, s, u, old_proxy, say):
            """Открытое закрыто: TCP — сброс, поток UDP — новым путём, прежний прокси больше ничего не слышит."""
            self.assertEqual(e31.ending(s), "reset")
            self.assertEqual(self.says(u), say)
            n = len(old_proxy.grams)
            self.assertEqual(self.says(u), say)
            self.assertEqual(len(old_proxy.grams), n)

        def test_site_leaves_the_list(self):
            t, ups = self.two()
            st = f31.state(ups, "direct", [{"id": "r2", "lists": ["n1"], "outbound": "up:u2", "enabled": True}])
            self.ready(st)
            s, u = self.open(SITE2)
            self.e._cidrs = lambda lid: ["203.0.113.0/24"]
            self.step(st)
            self.moved(s, u, t, b"DIRECT hi")

        def test_site_comes_into_the_list(self):
            t, ups = self.two()
            self.e._cidrs = lambda lid: [SITE2 + "/32"]
            st = f31.state(ups, "up:u1", [{"id": "r2", "lists": ["n1"], "outbound": "up:u2", "enabled": True}])
            self.ready(st)
            s, u = self.open(SITE)
            live = self.open(SITE2)
            self.e._cidrs = lambda lid: [SITE2 + "/32", SITE + "/32"]
            self.step(st)
            self.moved(s, u, self.proxy, b"TWO hi" if self.udp_named else b"hi")
            self.assertEqual(self.says(live[0]), b"TWO hi")             # чей путь прежний — живёт
        udp_named = False                       # прокси стенда на UDP отвечает эхом, без имени

        def test_rule_removed_with_its_list(self):
            t, ups = self.two()
            st = f31.state(ups, "direct", [{"id": "r2", "lists": ["n1"], "outbound": "up:u2", "enabled": True}])
            self.ready(st)
            s, u = self.open(SITE2)
            new = f31.state(ups, "direct")
            self.e._cidrs = lambda lid: []                              # файл удалён вместе с правилом
            self.e.note_change(st, new)
            self.step(new)
            self.moved(s, u, t, b"DIRECT hi")

        def test_fallback_of_an_exit_that_is_off(self):
            t, ups = self.two()
            ups[0].update(enabled=False, fallback="up:u2")
            st = f31.state(ups, "up:u1")
            end = time.monotonic() + 10
            while time.monotonic() < end and not (self.e.health.get("u2") or {}).get("healthy"):
                self.step(st)
                time.sleep(0.1)
            self.step(st)
            s, u = self.open(SITE)
            new = copy.deepcopy(st)
            new["upstreams"][0]["fallback"] = "direct"
            self.assertTrue(self.e.note_change(st, new))
            self.step(new)
            self.moved(s, u, t, b"DIRECT hi")

        def test_what_was_thrown_away_is_not_traffic(self):
            """UDP от клиента вчетверо быстрее предела — правила, потом выхода: в трафике то, что дошло до прокси (Щ2.12)."""
            rule = {"id": "r1", "lists": ["n1"], "outbound": "up:u1", "enabled": True}
            count = lambda: (self.e.traffic.outs.get("u1", {}).get("total", [0])[0],  # noqa: E731
                             sum(m[0] for m in self.e.traffic.rules.get("r1", {}).get("months", {}).values()))
            for rate in ("rule", "exit"):
                st = f31.state([f31.up(1, self.proxy.port, **({"rate_up": 8.0} if rate == "exit" else {}))], "block",
                               [{**rule, **({"rate_up": 8.0} if rate == "rule" else {})}])
                self.ready(st)
                self.step(st)
                was, heard = count(), len(self.proxy.grams)
                u, t0, n = self.dial(SITE2, 53, udp=True), time.monotonic(), 0
                u.setblocking(False)
                while time.monotonic() - t0 < 2:
                    while n < (time.monotonic() - t0) * 4_000_000:
                        with contextlib.suppress(OSError):
                            u.send(bytes(1200))
                        n += 1200
                    time.sleep(0.002)
                time.sleep(0.5)
                got = sum(len(d) - 10 + 28 for _, d in self.proxy.grams[heard:] if len(d) > 1000)
                self.step(st)
                self.step(st)
                self.assertLess(got, n * 0.5, rate)
                for name, x in zip(("exit", "rule"), (a - b for a, b in zip(count(), was))):
                    self.assertAlmostEqual(x / got, 1, delta=0.02, msg=(rate, name, n, got, x))

    class Calls(f31.real_cases()[0].__base__):
        """Звонки (по сокету UDP на каждый, 50 пакетов в секунду) переживают смену пути: в «интернет» — только с адреса сервера."""
        N = 20

        def many(self, silent=False, rounds=4):
            subprocess.run(["nft", "-f", "-"], input="table ip post {\n chain p {\n type nat hook postrouting priority 100; policy accept;\n"
                           " oifname \"wan0\" masquerade\n }\n}\n", text=True, check=True)
            seen: dict = {}

            def peers():
                out = []
                for i in range(self.N):
                    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    s.bind((SITE, 5400 + i))
                    s.settimeout(1)
                    self.stack.callback(s.close)
                    out.append(s)
                return out

            def serve(srv):
                while True:
                    try:
                        d, a = srv.recvfrom(100)
                    except TimeoutError:
                        continue
                    except OSError:
                        return
                    seen.setdefault(d, []).append((time.monotonic(), a[0]))
            for srv in self.net.run(peers):
                threading.Thread(target=serve, args=(srv,), daemon=True).start()
            old, new = (f31.state([f31.up(1, self.proxy.port)], x) for x in ("up:u1", "direct"))
            self.ready(old)
            real, left = self.e.sox_ask, []
            for r in range(rounds):
                socks = [self.dial(port=5400 + i, udp=True) for i in range(self.N)]
                stop = threading.Event()

                def send(socks=socks, stop=stop, r=r):
                    while not stop.wait(0.02):
                        for i, s in enumerate(socks):
                            with contextlib.suppress(OSError):
                                s.send(b"%02d.%02d" % (r, i))
                th = threading.Thread(target=send, daemon=True)
                th.start()
                time.sleep(0.7)
                self.assertTrue(self.e.note_change(old, new))
                self.e.sox_ask = (lambda m, quiet=False: None if m["op"] in ("conns", "cut") else real(m, quiet)) if silent else real
                self.step(new)
                self.e.sox_ask = real
                if silent:
                    time.sleep(0.5)
                self.step(new)
                time.sleep(1.2)
                stop.set()
                th.join()
                t = time.monotonic()
                left.append([{a for at, a in seen.get(b"%02d.%02d" % (r, i), []) if t - at < 0.7} for i in range(self.N)])
                for s in socks:
                    s.close()
                self.e.note_change(new, old)
                self.step(old)
                self.step(old)
            self.assertEqual(left, [[{"192.0.2.1"}] * self.N] * rounds)

        def test_change(self):
            self.many()

        def test_program_did_not_answer(self):
            self.many(True, 2)

    class Living(g31.real_case()):
        """Уборка записей без подмены адреса не трогает живое, у которого её нет законно: посредник, другой выход SOCKS5."""

        def test_living_stay(self):
            go = threading.Event()

            def site(c, to):
                e31.Proxy.hello(c)
                c.sendall(b"R:" + c.recv(65536)[:4])
                go.wait(20)
                c.sendall(b"PUSH")
                time.sleep(5)
            st = self.st()
            self.ready(st)
            self.proxy.site = self.two.site = site
            conns = []
            for hello, port in ((g31.HELLO, 443), (g31.OTHER, 443), (b"abcd", 5002)):
                s = self.dial(port=port, timeout=4)
                s.sendall(hello)
                self.assertEqual(s.recv(100)[:2], b"R:")
                conns.append(s)
            u = self.dial(port=53, udp=True)
            for _ in range(20):
                self.says(u)
            with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, ctflush.NETLINK_NETFILTER) as nl:
                nl.bind((0, 0))
                self.assertGreater(len(ctflush.unnatted(ctflush.dump(nl, {CLIENT}))), 2)        # они и правда без подмены
            self.e._sox_stray(self.e.target, [CLIENT])
            go.set()
            for s in conns:
                self.assertEqual(s.recv(100), b"PUSH")
            n = len(self.proxy.grams)
            self.says(u)
            self.assertEqual(len(self.proxy.grams), n + 1)

    class Shares(f31.real_cases()[0].__base__):
        """Одно правило ведёт одного клиента в выход SOCKS5, другого — «Напрямую»; предел у них один (Щ2.11)."""
        RATE = 24                               # Мбит/с

        def road(self, **rate):
            other = CLIENT[:-1] + "9"
            self.cli.run(lambda: sox_net.addr("c0", other + "/24"))
            self.who = {"proxy": CLIENT, "direct": other}
            self.e.clients.append({"public_key": "b", "ip": other, "name": "b", "proto": "awg"})
            self.e.rule_out = lambda st, r, pk, own: ("direct" if pk == "b" else "up:u1", False)
            self.st = f31.state([f31.up(1, self.proxy.port)], "direct", [
                {"id": "r1", "lists": ["n1"], "outbound": "up:u1", "balance": ["u1", "u9"], "enabled": True, **rate}])

            def flood(s):
                with contextlib.suppress(OSError):
                    while True:
                        c, z = s.accept()[0], bytes(65_536)

                        def go(c=c):
                            with contextlib.suppress(OSError):
                                while True:
                                    c.sendall(z)
                        threading.Thread(target=go, daemon=True).start()

            def site():
                s = socket.create_server((SITE2, 5001))
                self.stack.callback(s.close)
                threading.Thread(target=flood, args=(s,), daemon=True).start()
            self.net.run(site)
            self.ready(self.st)
            self.got, self.socks = {}, {}

        def load(self, name):
            """Загрузка этого клиента: читает, пока не закроют."""
            def dial():
                s = socket.socket()
                s.bind((self.who[name], 0))
                s.settimeout(5)
                s.connect((SITE2, 5001))
                return s
            s = self.socks[name] = self.cli.run(dial)
            self.stack.callback(s.close)
            self.got.setdefault(name, 0)

            def read():
                buf = bytearray(1 << 18)
                with contextlib.suppress(OSError):
                    while n := s.recv_into(buf):
                        self.got[name] += n
            threading.Thread(target=read, daemon=True).start()

        def stop(self, name):
            self.socks[name].shutdown(socket.SHUT_RDWR)

        def secs(self, n, tick=True):
            """n взглядов панели через секунду → сколько за каждую секунду прошло у каждого, в долях предела."""
            out = []
            for _ in range(n):
                was, t0 = dict(self.got), time.monotonic()
                time.sleep(1)
                dt = time.monotonic() - t0
                out.append({k: (self.got[k] - was.get(k, 0)) / dt / self.RATE / 125_000 for k in self.got})
                if tick:
                    self.e._share_tick(self.e.target)
                if os.environ.get("SHOW"):
                    p = self.e._parts.get((0, "d"))
                    print({k: round(v, 2) for k, v in out[-1].items()}, p and round(p.kern, 2), file=sys.stderr, flush=True)
            return out

        def test_one_limit(self):
            self.road(rate_down=self.RATE)
            mean = lambda rows, k: sum(r.get(k, 0) for r in rows) / len(rows)  # noqa: E731
            self.load("direct")
            self.assertGreater(mean(self.secs(8)[5:], "direct"), 0.7)           # половина — это 0,5
            self.load("proxy")
            both = self.secs(9)
            self.assertGreater(mean(both[4:], "proxy"), 0.35)
            self.assertGreater(mean(both[4:], "direct"), 0.2)                   # загрузка через ядро свою долю заполняет волнами
            self.assertGreater(min(r["direct"] for r in both), 0.05)            # доля уходит, а не пропадает
            self.assertLess(mean(both, "proxy") + mean(both, "direct"), 1.12)
            self.assertLess(mean(both[4:], "proxy") + mean(both[4:], "direct"), 1.08)
            self.stop("direct")
            alone = self.secs(7)[5:]
            self.assertGreater(mean(alone, "proxy"), 0.7)
            self.assertLess(mean(alone, "proxy"), 1.06)

    for n in unittest.TestLoader().getTestCaseNames(g31.real_case()):
        setattr(Living, n, None)                # стенд — от части 3в, а её проверки здесь не повторять
    return Paths, Calls, Living, Shares


if INNER:
    Paths, Calls, Living, Shares = real_cases()


@unittest.skipUnless(os.geteuid() == 0 and not INNER and not f31.INNER and shutil.which("nft") and shutil.which("nsenter"),
                     "нужны root, nft и своя сеть")
class RealTest(unittest.TestCase):
    """Каждая проверка — в своей сети и своём процессе."""


if not INNER and not f31.INNER:
    for _c in real_cases():
        for _n in unittest.TestLoader().getTestCaseNames(_c):
            if getattr(_c, _n):
                _t = f31._in_a_network_of_its_own(_c.__name__, _n, "tests.test_v127_shch2", "AWGR_SHCH2_INNER")
                _t.__doc__ = getattr(_c, _n).__doc__
                setattr(RealTest, _n, _t)
    del _c


if __name__ == "__main__":
    unittest.main()

"""1.27.0, решения проверки Ш, часть 3 — движок, DNS, посредник правил по доменам, копии: Ш3.01 (имена правила, чей выход закрыт, при «По
умолчанию — Блокировать»), Ш3.02 (три сохранения подряд), Ш2.11 (лимит кончился — начатые соединения закрываются), Ш3.03 (отметка
восстановления на полном диске), Ш3.04 (часы назад), Ш3.05 (Docker молчит, программа упала), Ш3.09 (свой DNS правила, вписанный именем);
из Ш3.11 — защиты, которых не видел ни один тест. Каждая защита — тестом, который краснеет при её поломке (проверено ломкой)."""
import asyncio
import contextlib
import copy
import errno
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from app import config, ctflush, dnsproxy, nftgen, sniproxy, system  # noqa: E402
from app.engine import Engine  # noqa: E402
from app.engine import common as engine_common  # noqa: E402
from app.engine import dns as dns_mod  # noqa: E402
from app.engine import sni as sni_mod  # noqa: E402
from app.engine.common import UpRT  # noqa: E402
from app.store import Store  # noqa: E402
import test_v121f  # noqa: E402
import test_v125_z  # noqa: E402
import test_v127_ch6 as ch6  # noqa: E402
import test_v127_dns as td  # noqa: E402
import test_v127_router as tr  # noqa: E402

A, B, C = "10.8.1.2", "10.8.1.3", "10.8.1.4"


def patch(case, *ps):
    for p in ps:
        p.start()
        case.addCleanup(p.stop)


# ============================================================================================================ Ш3.01
class HeldUnderBlockTest(td.Base):
    """«Всё закрыто, кроме списка через выход»: выход лежит или подключается — имена списка спрашивались прямо с сервера."""

    def policy(self, e=None, rules=({"outbound": "up:de"},), default="block", **st):
        e = e or td.engine()
        e._labels = True
        s = td.state(default=default, rules=[{"lists": ["yt"], **r} for r in rules], **st)
        return e, s

    def way(self, e=None, rule=None, **st):
        e, s = self.policy(e, ({"outbound": "up:de", **(rule or {})},), **st)
        return e.dns_domains(s)["policies"].get("p_global", [[None, "нет правила"]])[0][1]

    def test_refused_while_the_exit_is_closed(self):
        self.assertEqual(self.way(), {"mark": nftgen.mark_for(1), "tcp": False})
        self.assertIs(self.way(td.engine(healthy=("nl",), connecting=("de",))), False)
        self.assertIs(self.way(td.engine(healthy=("nl",))), False)                       # лежит, резерв «Блокировать»
        e = td.engine()
        e.traffic.rule_used.return_value = 10 ** 15
        self.assertIs(self.way(e, {"quota": 1, "quota_action": "block"}), False)
        e = td.engine(healthy=("nl",), clients=[("k", A)])                             # «Блокировать» — у самого клиента
        e, s = self.policy(e, default="up:nl", clients={"k": {"outbound": "block"}})
        got = e.dns_domains(s)
        self.assertIs(got["policies"][got["clients"][A]][0][1], False)

    def test_block_rule_still_changes_nothing(self):
        """Правило «Блокировать» при «По умолчанию — Блокировать» по-прежнему лишнее: посредник ради него не нужен."""
        e, s = self.policy(rules=({"outbound": "block"},))
        self.assertEqual(e._policies(s)[0]["domain"], [])
        self.assertFalse(e.domain_rules_on(s))

    def test_rule_that_leads_where_default_does(self):
        """«По умолчанию» — тот же выход: и лежащий, он не включает посредника — путь клиента и так отказ."""
        for e in (td.engine(), td.engine(healthy=())):
            e, s = self.policy(e, default="up:de")
            self.assertEqual(e._policies(s)[0]["domain"], [])
            self.assertIn(e.dns_routes(s)[0], (None, {"mark": nftgen.mark_for(1), "tcp": False}))


# ============================================================================================================ Ш3.09
class NameWhileCheckedTest(unittest.TestCase):
    """Имя своего DNS правила, пока его путь «Напрямую — адрес» проверяется: без шифрования в настройках не спрашивался никто, а «не
    нашёлся» помнится минуту."""

    def find(self, enc, busy):
        async def go():
            p = dnsproxy.Proxy.__new__(dnsproxy.Proxy)
            p.cfg = {"encrypt": enc, "upstreams": ["9.9.9.9"]}
            asked, cache = [], {}

            async def forward(q, pq, mark, tcp, servers):
                asked.append(servers)
                return None
            probe = asyncio.ensure_future(asyncio.sleep(5)) if busy else None
            p.forward, p.is_direct, p._dp = forward, lambda m: True, lambda m: types.SimpleNamespace(probe=probe)
            await p._find_name("dns.example", 0x2001, False, cache)
            if probe:
                probe.cancel()
            return asked
        return asyncio.run(go())

    def test_somebody_is_always_asked(self):
        self.assertEqual(self.find("plain", False), [()])
        self.assertEqual(self.find("plain", True), [()])
        self.assertEqual(self.find("dot", False), [(), ("9.9.9.9",)])
        self.assertEqual(self.find("dot", True), [("9.9.9.9",)])        # шифрованные проверяются — те же без шифрования


# ============================================================================================================ Ш3.03
class RestoreMarkTest(unittest.TestCase):
    def test_no_room_leaves_no_mark(self):
        """Диск полон на самой отметке: ничего не тронуто — и следующий запуск не говорит «восстановлено не полностью»."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        s = Store(os.path.join(d, "state.json"))
        os.symlink("/dev/full", os.path.join(d, "restoring"))       # настоящий отказ записи: места нет
        with self.assertRaises(OSError) as cm:
            s.restoring(True)
        self.assertEqual(cm.exception.errno, errno.ENOSPC)
        self.assertFalse(os.path.lexists(os.path.join(d, "restoring")))
        self.assertFalse(s.restore_left())
        s.restoring(True)
        self.assertTrue(s.restore_left())


# ============================================================================================================ Ш3.04
class ClockBackTest(ch6.DiedTest):
    """Часы сервера перевели назад, пока программы работали: пауза после падения растягивалась на весь сдвиг, а зависшей присмотр не видел."""

    def setUp(self):
        super().setUp()
        self.wall = 2_000_000.0
        patch(self, mock.patch.object(dns_mod.time, "time", side_effect=lambda: self.wall))

    test_worked_a_while_starts_at_once = test_died_at_once_waits_and_says_so = test_reason_of_a_failed_start_stays = None
    test_hung = test_paused_machine_is_not_a_hang = test_config_names_the_beat = test_proxy_beats_every_second = None

    def test_died_after_the_clock_went_back(self):
        self.go()
        self.beat()
        self.wall -= 3 * 3600
        self.die()
        self.assertEqual(self.go(600), (2, "on"))

    def test_hung_after_the_clock_went_back(self):
        self.go()
        for back in (0, 3 * 3600):                              # пульс до сдвига — из «будущего», после — по новым часам
            self.now += 20
            self.beat(age=back)
            self.assertFalse(self.e._dns_hung())
            self.wall -= 3 * 3600
            self.now += 16
            self.assertTrue(self.e._dns_hung())

    def test_machine_that_has_just_booted(self):
        """Счётчик меньше минуты (сервер только загрузился): «ещё не запускали» — не «минуту назад»."""
        self.now = 5.0
        self.assertEqual(self.go(), (1, "on"))
        self.beat()
        self.die()
        self.assertEqual(self.go(11), (2, "on"))
        self.assertEqual(self.events(), ["ev.dns_died"])


class ClockTest(unittest.TestCase):
    def test_not_the_wall_one(self):
        with mock.patch.object(engine_common.time, "time", side_effect=AssertionError("настенные часы")):
            engine_common.clock()


class HandlerClockTest(unittest.TestCase):
    """То же у посредника правил по доменам — настоящим проходом."""

    def setUp(self):
        self.o = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
        self.o.setUp()
        self.addCleanup(self.o.doCleanups)
        self.e = self.o.e
        self.e.store.mutate(test_v125_z._domain_rule)
        self.e.tunnel_addr = lambda tg: ("10.8.1.1", "10.8.1.0/24")
        self.now, self.procs = 30.0, []                         # счётчик меньше минуты: сервер только загрузился

        def popen(cmd, **kw):
            p = mock.Mock(pid=100 + len(self.procs), rc=None)
            p.poll = lambda: p.rc
            self.procs.append(p)
            return p
        patch(self, mock.patch.object(config, "DRY_RUN", False), mock.patch.object(sni_mod, "_trim_log"),
              mock.patch.object(sni_mod, "clock", side_effect=lambda: self.now),
              mock.patch.object(engine_common, "clock", side_effect=lambda: self.now),
              mock.patch.object(sni_mod.time, "sleep"), mock.patch.object(sni_mod.subprocess, "Popen", side_effect=popen))

    def go(self, after=0):
        self.now += after
        self.o.reconcile(self.o.t)
        return len(self.procs)

    def test_started_paused_and_seen_hung(self):
        self.assertEqual(self.go(), 1)                          # первый запуск — без паузы
        with open(sni_mod.SNI_BEAT, "w"):
            pass
        self.procs[-1].rc = 1
        with mock.patch.object(sni_mod.time, "time", side_effect=lambda: 1000.0):       # часы ушли назад на годы
            # проработал меньше SNI_LIVED (10 с) — пауза; дольше — подняли бы сразу (этап 3.1, часть 3г)
            self.assertEqual(self.go(9), 1)
            self.assertEqual(self.e.sni_state["error"].p, {"s": 51})                    # а не «через 10 250 с»
            self.assertEqual(self.go(52), 2)
            with open(sni_mod.SNI_BEAT, "w"):
                pass
            self.assertFalse(self.e._sni_hung())
            self.now += 14
            self.assertFalse(self.e._sni_hung())
            self.now += 2
            self.assertTrue(self.e._sni_hung())

    def test_no_beat_at_all_is_not_started(self):
        self.go()
        self.assertFalse(os.path.exists(sni_mod.SNI_BEAT))
        self.procs[-1].rc = 1
        self.go(10)
        self.assertTrue(self.e._sni_no_start)                   # ни одного пульса — не запустился: веб этих клиентов — в блок


# ============================================================================================================ Ш3.02
class DropQueueTest(unittest.TestCase):
    """Что из сохранённого подряд доходит до посредника и до conntrack: порядок прохода — номер, снимок, посредник, правила, conntrack."""

    def setUp(self):
        e = self.e = Engine.__new__(Engine)
        self.st = {A: 1, B: 1, C: 1}
        self.flushed = []
        e.sni, e.sni_stats = mock.Mock(), lambda: {}            # посредник работает, до смен ещё не дошёл
        e.trigger, e._cidrs, e._cut_socks, e.clients = mock.Mock(), lambda lid: [], mock.Mock(), []
        e.paths = lambda s, down=frozenset(): {ip: {"rules": [], "drules": [], "default": str(s[ip])} for ip in s}
        self.t = mock.Mock()
        self.t.ns = lambda cmd, input=None, **k: (self.flushed.append(sorted(json.loads(input)["clients"])),
                                                  types.SimpleNamespace(stdout='{"seen": 0, "deleted": 0}', stderr=""))[1]
        patch(self, mock.patch.object(config, "DRY_RUN", False))

    def save(self, ip):
        old = dict(self.st)
        self.st[ip] += 1
        self.assertTrue(self.e.note_change(old, dict(self.st)))

    def steps(self, *order):
        for x in order:
            if x in self.st:
                self.save(x)
            elif x == "begin":
                self.e._drop_upto = getattr(self.e, "_drop_gen", 0)
            elif x == "sni":
                self.batches = self.e._sni_drops()
            else:
                self.e._run_drops(self.t, {"upstreams": []})

    def heard(self):
        return [sorted(d["clients"]) for d in self.batches]

    def test_three_in_a_row(self):
        self.steps(A, "begin", B, "sni", "drops", C, "begin", "sni", "drops")
        self.assertEqual(self.heard(), [[A], [B, C]])           # первый терялся: conntrack убирал его из общей очереди
        self.assertEqual(self.flushed, [[A], [B, C]])

    def test_later_one_waits_for_its_policies(self):
        self.steps("begin", A, "sni")
        self.assertEqual(self.heard(), [])
        self.steps("begin", "sni")
        self.assertEqual(self.heard(), [[A]])

    def test_changed_twice_before_a_pass(self):
        self.steps(A, A, "begin", "sni")
        self.assertEqual(self.batches[0]["clients"][A]["old"]["default"], "1")      # прежний путь — самый первый
        self.assertEqual(self.batches[0]["clients"][A]["new"]["default"], "3")

    def test_changed_again_after_it_was_handed_over(self):
        self.steps(A, "begin", "sni", A, "begin", "sni")
        self.assertEqual([(d["clients"][A]["old"]["default"], d["clients"][A]["new"]["default"]) for d in self.batches],
                         [("1", "2"), ("2", "3")])

    def test_changed_while_it_is_taken(self):
        """Смена того же клиента, пока очередь разбирается (сохранение идёт без замка движка), не пропадает."""
        pend = {}

        class Ready(dict):
            def items(s):
                out = list(dict.items(s))
                pend[A] = {"новая": 1}                          # сохранили ещё раз — в этот миг
                return out
        pend = Ready({A: {"прежняя": 1}})
        self.e._drop_at, self.e._drop_upto = {A: 1}, 1
        self.assertEqual(self.e.drops_ready(pend), {A: {"прежняя": 1}})
        self.assertEqual(dict(pend), {A: {"новая": 1}})

    def test_kept_until_the_handler_has_seen_them(self):
        e = self.e
        self.steps(A, "begin", "sni", B, "begin", "sni")
        self.assertEqual(self.heard(), [[A], [B]])
        before = self.batches
        with mock.patch.object(e, "sni_stats", return_value={"drop": before[0]["gen"]}):
            self.steps("begin", "sni")
            self.assertEqual(self.batches, before)              # убрать одно — лишний SIGHUP: ждёт новой смены
            self.steps(C, "begin", "sni")
            self.assertEqual(self.heard(), [[B], [C]])
        e.sni = None                                            # посредника нет — новому закрывать нечего
        self.steps(A, "begin", "sni")
        self.assertEqual(self.heard(), [[A]])


class Stop:
    """Чем закрыть соединение (sniproxy.Live.stop)."""

    def __init__(self):
        self.shut = False

    def __call__(self):
        self.shut = True


class SnifferDropTest(unittest.TestCase):
    """Посредник: смены по порядку, каждая — один раз; выход с кончившимся лимитом — все его соединения."""

    OLD = {"rules": [], "drules": [[["yt"], "up:de"]], "default": "direct"}
    NEW = {"rules": [], "drules": [[["yt"], "block"]], "default": "direct"}

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.p = os.path.join(self.d, "sni.json")
        with open(os.path.join(self.d, "yt"), "w") as f:
            f.write("video.example\n")
        self.conf([])
        self.s = sniproxy.Sniffer(self.p)
        self.stops = {k: Stop() for k in ("yt", "other", "b", "opening")}
        self.s.live = {sniproxy.Live(A, "video.example", "203.0.113.1", "de", self.stops["yt"]),
                       sniproxy.Live(A, "site.example", "203.0.113.2", "direct", self.stops["other"]),
                       sniproxy.Live(B, "video.example", "203.0.113.1", "de", self.stops["b"]),
                       sniproxy.Live(B, None, "203.0.113.4", "nl", self.stops["opening"])}
        self.s.qdone = {(A, 5, "1.1.1.1", 443): (1, 0), (B, 5, "1.1.1.1", 443): (1, 0)}
        patch(self, mock.patch.object(sniproxy, "log"))

    def conf(self, drop):
        with open(self.p, "w") as f:
            json.dump({"listen": "127.0.0.1", "lists": {"yt": os.path.join(self.d, "yt")}, "drop": drop}, f)

    def apply(self, *drop):
        self.conf(list(drop))
        self.s.apply(sniproxy.load(self.p, self.s.files))
        return sorted(k for k, x in self.stops.items() if x.shut)

    def test_every_batch_once(self):
        one = {"gen": 1, "clients": {A: {"old": self.OLD, "new": self.NEW}}, "exits": []}
        two = {"gen": 2, "clients": {B: {"old": self.OLD, "new": self.NEW}}, "exits": []}
        self.assertEqual(self.apply(one, two), ["b", "yt"])      # обе, хотя файл прочитан один раз
        self.assertEqual(self.s.stats["drop"], 2)
        self.s.live = {sniproxy.Live(A, "video.example", "203.0.113.1", "de", self.stops["other"])}
        self.assertEqual(self.apply(one, two), ["b", "yt"])      # сделанные — не повторяются: соединение уже новое

    def test_exit_with_a_used_up_limit(self):
        self.assertEqual(self.apply({"gen": 1, "clients": {}, "exits": ["de"]}), ["b", "yt"])
        self.assertEqual(self.s.qdone, {})                       # и решения QUIC, которых ещё нет в conntrack
        self.assertEqual(self.apply({"gen": 2, "clients": {}, "exits": ["nl"]}), ["b", "opening", "yt"])
        self.assertEqual([x.out for x in self.s.live], ["direct"])

    def test_only_its_clients_forget_quic(self):
        self.apply({"gen": 1, "clients": {A: {"old": self.OLD, "new": self.NEW}}, "exits": []})
        self.assertEqual([k[0] for k in self.s.qdone], [B])


class OpeningTest(unittest.TestCase):
    """Настоящее соединение через посредника: путь сменился, пока оно открывалось к сайту, — не остаётся на прежнем."""

    def test_drop_while_it_opens(self):
        for dropped, want in ((None, b"SITE"), ("de", b""), ("nl", b"SITE")):
            with self.subTest(dropped=dropped):
                self.assertEqual(asyncio.run(self.go(dropped, want)), want)

    def test_drop_of_a_rule_s_exit(self):
        """Сайт — из списка правила: выход соединения — правила, а не «По умолчанию»."""
        self.assertEqual(asyncio.run(self.go("nl", b"", rule=True)), b"")
        self.assertEqual(asyncio.run(self.go("de", b"SITE", rule=True)), b"SITE")

    async def go(self, dropped, says, rule=False):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        p = os.path.join(d, "sni.json")
        with open(os.path.join(d, "yt"), "w") as f:
            f.write("site.example\n")
        with open(p, "w") as f:
            json.dump({"listen": "127.0.0.1", "clients": "127.0.0.0/8", "lists": {"yt": os.path.join(d, "yt")}, "policies": {
                "p_global": {"mark": 0, "rules": [{"lists": ["yt"], "to": {"mark": 0, "acct": "nl"}}] if rule else [], "acct": {"default": "de"}}}}, f)
        s = sniproxy.Sniffer(p)
        app, mine = socket.socketpair()
        site, out = socket.socketpair()

        class Conn:                                             # соединение клиента: адреса — как после перенаправления
            def __getattr__(c, n):
                return getattr(mine, n)

            def getpeername(c):
                return (("127.0.0.1", 5))

            def getsockname(c):
                return ("127.0.0.1", 10443)

            def getsockopt(c, lvl, opt, n=0):
                return b"\x02\x00\x00\x50" + socket.inet_aton("203.0.113.9") + bytes(8)

            def setsockopt(c, *a):
                pass

        async def peek(sock, port):
            return b"GET / HTTP/1.1\r\n\r\n", "site.example"

        async def direct(*a):
            await asyncio.sleep(0.05)
            if dropped:
                s.cfg = {**s.cfg, "drop": [{"gen": 1, "clients": {}, "exits": [dropped]}]}
                s.drop(({}, {}))
            return out
        out.setblocking(False)
        if says:                                                # сайт ещё молчит — и всё равно закрыто сразу
            site.sendall(says)
        app.settimeout(3)
        with mock.patch.object(sniproxy, "peek_name", peek), mock.patch.object(sniproxy, "direct_socket", direct), \
                mock.patch.object(sniproxy, "tune"), mock.patch.object(sniproxy, "log"):
            task = asyncio.ensure_future(s.client(Conn()))
            got = await asyncio.get_running_loop().run_in_executor(None, lambda: app.recv(100))
            if not got:                                         # закрыто сразу, а не когда сайт сам закроет соединение
                self.assertTrue((await asyncio.wait([task], timeout=2))[0])
            for x in (app, site):
                x.close()
            self.assertTrue((await asyncio.wait([task], timeout=5))[0])
        self.assertEqual(s.live, set())
        return got


# ============================================================================================================ Ш2.11
class LimitTest(td.Base):
    """Месячный лимит кончился: начатые соединения закрываются — «Блокировать», «Напрямую» и «другой выход» (владелец 2026-12-18)."""

    def setUp(self):
        super().setUp()
        e = self.e = td.engine(clients=[("k1", A), ("k2", B)])
        e.acct_state = e.racct_state = "ok"
        e._labels, e.event, e.trigger, e._cidrs, e.sni = True, mock.Mock(), mock.Mock(), lambda lid: [], None
        for u in e.clients:
            u["name"] = u["public_key"]

    def run_quotas(self, st, n=1):
        box = [copy.deepcopy(st)]
        self.e.store = mock.Mock(mutate=lambda fn: fn(box[0]), snapshot=lambda: copy.deepcopy(box[0]))
        for _ in range(n):
            self.e._exit_quotas(self.e.store.snapshot())
            self.e._rule_quotas(self.e.store.snapshot())
        self.e._drop_upto = getattr(self.e, "_drop_gen", 0)
        return self.e._sni_drops()

    def rule(self, action, **kw):
        return {"lists": ["yt"], "outbound": "up:de", "quota": 100, "quota_action": action, **kw}

    def test_rule_whatever_comes_next(self):
        self.e.traffic.rule_used.return_value = 100
        for action in ("block", "direct", "up:nl"):
            with self.subTest(action=action):
                self.e._drops_sni, self.e._sni_sent = {}, []
                (d,) = self.run_quotas(td.state(default="direct", rules=[self.rule(action)]), n=3)      # и только один раз
                self.assertEqual(sorted(d["clients"]), [A, B])
                self.assertEqual((d["clients"][A]["old"]["drules"], d["clients"][A]["new"]["drules"]),
                                 ([[["yt"], "up:de"]], [[["yt"], action if action != "direct" else "direct@system"]]))
                self.e.trigger.assert_called()                  # следующим проходом, сразу: правила стоят с этого

    def test_rule_that_only_tells(self):
        self.e.traffic.rule_used.return_value = 100
        self.assertEqual(self.run_quotas(td.state(default="direct", rules=[self.rule("notify")])), [])
        self.assertEqual([c.args[1].key for c in self.e.event.call_args_list], ["ev.rule_quota_notify"])

    def test_exit_that_only_tells(self):
        self.e.traffic.out_used.side_effect = lambda uid: 100
        self.assertEqual(self.run_quotas(self.exit_state("notify", default="up:de")), [])
        self.assertEqual([c.args[1].key for c in self.e.event.call_args_list], ["ev.upstream_quota_notify"])

    def test_not_yet(self):
        self.e.traffic.rule_used.return_value = 99
        self.assertEqual(self.run_quotas(td.state(default="direct", rules=[self.rule("block")])), [])

    def test_own_rule_of_a_client_and_balancing(self):
        self.e.traffic.client_rules.return_value = {"r9": [60, 40]}
        own = {"k2": {"rules_mode": "custom", "rules": [{"id": "r9", "enabled": True, "comment": "",
                                                        **self.rule("block", balance=["de", "nl"], balance_fb="block")}]}}
        (d,) = self.run_quotas(td.state(default="direct", clients=own))
        self.assertEqual(sorted(d["clients"]), [B])
        self.assertEqual(d["clients"][B]["new"]["drules"], [[["yt"], "block"]])

    def exit_state(self, action, **kw):
        st = td.state(**kw)
        next(u for u in st["upstreams"] if u["id"] == "de").update(quota=100, quota_action=action)
        return st

    def test_exit(self):
        self.e.traffic.out_used.side_effect = lambda uid: 100 if uid == "de" else 0
        st = self.exit_state("direct", default="up:de", rules=[{"lists": ["yt"], "outbound": "up:de"}, {"lists": ["yt"], "outbound": "up:nl"}],
                             clients={"k2": {"outbound": "up:nl"}})
        want = copy.deepcopy(st)
        (d,) = self.run_quotas(st, n=2)
        self.assertEqual(st, want)                              # снимок прохода не тронут
        self.assertEqual(d["exits"], ["de"])
        self.assertEqual((d["clients"][A]["new"]["default"], d["clients"][A]["new"]["drules"]),
                         ("direct@system", [[["yt"], "direct@system"], [["yt"], "up:nl"]]))
        self.assertEqual(d["clients"][B]["old"]["default"], d["clients"][B]["new"]["default"])      # его «По умолчанию» — другой выход

    def test_exit_of_the_balancing(self):
        """Выход соединения у балансировки в настройках не виден: остальные её соединения живут, а через этот выход — закрываются."""
        self.e.traffic.out_used.side_effect = lambda uid: 100 if uid == "de" else 0
        st = self.exit_state("block", default="up:de", balance={"on": True, "skip": []},
                             rules=[{"lists": ["yt"], "outbound": "up:de", "balance": ["de", "nl"], "balance_fb": "block"}])
        (d,) = self.run_quotas(st)
        self.assertEqual((d["clients"], d["exits"]), ({}, ["de"]))
        jobs = []
        t = mock.Mock()
        t.ns = lambda cmd, input=None, **k: (jobs.append(json.loads(input)), types.SimpleNamespace(stdout='{"seen": 0, "deleted": 0}', stderr=""))[1]
        with mock.patch.object(self.e, "_cut_socks"):
            self.e._run_drops(t, st)
            self.e._run_drops(t, st)
        self.assertEqual([(j["clients"], j["marks"], j["who"]) for j in jobs], [({}, [nftgen.mark_for(1)], [A, B])])

    def test_records_of_the_exit(self):
        """ctflush: записи клиентов, которые держат выход сами (балансировка, QUIC по имени), — прочь; чужие и другие выходы живут."""
        m1, m2 = nftgen.mark_for(1), nftgen.mark_for(2)
        row = lambda src, mark, dst="203.0.113.1": {"src": src, "dst": dst, "proto": 17, "dport": 443, "mark": mark}  # noqa: E731
        rows = [row(A, m1), row(A, m1 | ctflush.QUIC_CT_BIT), row(A, m2), row(A, 0), row(B, m2 | ctflush.QUIC_CT_BIT), row("10.9.9.9", m1)]
        job = {"clients": {}, "lists": {}, "marks": [m1], "who": [A, B]}
        self.assertEqual(ctflush.changed(job, rows), rows[:2])
        with mock.patch.object(sys, "stdin", io.StringIO(json.dumps(job))), mock.patch.object(ctflush.socket, "socket"), \
                mock.patch.object(ctflush, "dump", side_effect=lambda s, want: [r for r in rows if r["src"] in want]), \
                mock.patch.object(ctflush, "delete", side_effect=lambda s, es: len(es)), mock.patch("builtins.print") as said:
            ctflush.main()                                      # из ядра берутся записи только названных клиентов
        self.assertEqual(json.loads(said.call_args[0][0]), {"seen": 5, "deleted": 2})


# ============================================================================================================ Ш3.05
class SilentHelpersTest(unittest.TestCase):
    """Docker молчит, маршрутизатор жив: упавшие программы DNS и правил по доменам поднимаются, остальное ждёт."""

    def setUp(self):
        self.o = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
        self.o.setUp()
        self.addCleanup(self.o.doCleanups)
        e = self.e = self.o.e
        e.store.mutate(test_v125_z._domain_rule)
        e.store.mutate(lambda st: st["settings"].update(panel_dns=True))
        e.tunnel_addr = lambda tg: ("10.8.1.1", "10.8.1.0/24")
        self.now, self.procs = 1000.0, {}

        def popen(cmd, **kw):
            p = mock.Mock(pid=100, rc=None)
            p.poll = lambda: p.rc
            self.procs.setdefault(os.path.basename(cmd[-2]), []).append(p)
            return p
        clock = {"side_effect": lambda: self.now}
        patch(self, mock.patch.object(config, "DRY_RUN", False), mock.patch.object(sni_mod, "_trim_log"), mock.patch.object(dns_mod, "_trim_log"),
              mock.patch.object(sni_mod, "clock", **clock), mock.patch.object(dns_mod, "clock", **clock),
              mock.patch.object(engine_common, "clock", **clock),
              mock.patch.object(sni_mod.time, "sleep"), mock.patch.object(sni_mod.subprocess, "Popen", side_effect=popen))
        self.o.reconcile(self.o.t)
        self.o.t.kind, self.o.t.gone, self.o.t.link = "router", lambda: False, dict(tr.LAY)
        self.nets = [("awg", "net", "10.8.1.0/24")]
        patch(self, mock.patch.object(system, "input_nets", return_value=[]), mock.patch.object(e, "_vpn_addr", return_value="10.8.1.1"),
              mock.patch.object(system, "client_groups", side_effect=lambda t: self.nets))
        e.target = self.o.t
        self.assertEqual(self.started(), {"sniproxy.py": 1, "dnsproxy.py": 1})

    def started(self):
        return {k: len(v) for k, v in self.procs.items()}

    def silent(self, after=20.0, error=None):
        self.now += after
        for f in (sni_mod.SNI_BEAT, dns_mod.DNS_BEAT):          # работающие подают пульс
            with open(f, "w"):
                pass
            os.utime(f, (self.now, self.now))
        self.o.log.clear()
        with mock.patch.object(system, "discover", side_effect=error or TimeoutError("timed out")), \
                mock.patch.object(self.e, "_stop_all") as stop, mock.patch.object(self.e, "_input_rule"):
            self.e.reconcile()
        stop.assert_not_called()
        self.assertFalse([x for x in self.o.log if x[0] in ("nft", "tunnel", "ip")], self.o.log)        # правил и выходов не трогает
        return self.started()

    def test_living_ones_are_left_alone(self):
        # и с тем, чего сейчас не прочитать (файлы выключенного контейнера — через Docker): работающую это остановило бы
        self.e.tunnel_addr, self.nets = lambda tg: None, []
        self.assertEqual(self.silent(), {"sniproxy.py": 1, "dnsproxy.py": 1})
        self.assertFalse(self.procs["dnsproxy.py"][0].terminate.called or self.procs["sniproxy.py"][0].terminate.called)

    def test_the_dead_one_comes_back(self):
        self.procs["dnsproxy.py"][-1].rc = -9
        self.assertEqual(self.silent(), {"sniproxy.py": 1, "dnsproxy.py": 2})
        self.assertEqual(self.e.dns_state["state"], "on")
        self.procs["sniproxy.py"][-1].rc = -9
        self.silent()                                           # пауза после падения — как всегда
        self.assertEqual(self.silent(60), {"sniproxy.py": 2, "dnsproxy.py": 2})
        self.assertEqual(self.e.target_error.key, "ev.docker_silent")

    def test_the_hung_one_too(self):
        with mock.patch.object(self.e, "_dns_hung", return_value=True), mock.patch.object(self.e, "_sni_hung", return_value=False):
            self.assertEqual(self.silent()["dnsproxy.py"], 2)

    def test_changes_wait_all_together(self):
        """Настройки поднятой программы — последнего прохода, как и правила в ядре; смена пути не отдана раньше времени."""
        e = self.e
        e.clients = [{"ip": A, "public_key": "k"}]
        old = e.store.snapshot()
        e.store.mutate(lambda st: st["routing"].update(default="block"))
        self.assertTrue(e.note_change(old, e.store.snapshot()))
        with open(sni_mod.SNI_CONF) as f:
            before = json.load(f)
        self.procs["sniproxy.py"][-1].rc = -9
        self.assertEqual(self.silent(100)["sniproxy.py"], 2)
        with open(sni_mod.SNI_CONF) as f:
            now = json.load(f)
        self.assertEqual(now["policies"], before["policies"])
        self.assertEqual(now["drop"], [])
        self.assertIn(A, e._drops_sni)                          # дойдёт первым проходом, когда Docker ответит
        self.o.t.kind = "container"
        self.o.reconcile(self.o.t)
        with open(sni_mod.SNI_CONF) as f:
            self.assertEqual([list(d["clients"]) for d in json.load(f)["drop"]], [[A]])

    def test_not_wanted_ones_stay_down(self):
        self.e.store.mutate(lambda st: st["settings"].update(panel_dns=False))
        self.o.t.kind = "container"
        self.o.reconcile(self.o.t)
        self.assertIsNone(self.e.dns)
        self.o.t.kind = "router"
        self.e.target = self.o.t
        self.assertEqual(self.silent()["dnsproxy.py"], 1)

    def test_no_pass_yet(self):
        del self.e._done
        self.procs["dnsproxy.py"][-1].rc = -9
        self.assertEqual(self.silent()["dnsproxy.py"], 1)       # с чем запускать, ещё не известно


# ============================================================================================================ Ш3.11
class UnwatchedTest(unittest.TestCase):
    """Защиты, которые можно было сломать, и ни один тест этого не замечал."""

    def test_dns_program_beats_by_itself(self):
        """beat: сама программа подаёт пульс — без него присмотр убивал бы здоровую каждые 15 секунд."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        beat, conf = os.path.join(d, "beat"), os.path.join(d, "dns.json")
        with open(conf, "w") as f:
            json.dump({"listen": "127.0.0.1", "port": ch6.free_port(), "clients": "127.0.0.0/8", "upstreams": ["127.0.0.1"],
                       "default": ch6.DIRECT, "stats": os.path.join(d, "stats"), "beat": beat}, f)
        p = subprocess.Popen([sys.executable, dnsproxy.__file__, conf], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            end, seen = time.monotonic() + 15, set()
            while time.monotonic() < end and len(seen) < 2:
                with contextlib.suppress(OSError):
                    seen.add(os.stat(beat).st_mtime_ns)
                time.sleep(0.1)
            self.assertEqual(len(seen), 2)
        finally:
            p.kill()
            p.wait()

    def test_handler_without_the_amneziawg_server(self):
        """sni-absent: контейнера AmneziaWG нет — правила по доменам клиентов WireGuard работают."""
        e = Engine.__new__(Engine)
        t = tr.FakeRouter(system.AwgOff("amnezia-awg2", "awg0", "/opt/amnezia/awg/awg0.conf", "container", None, missing=True))
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(system, "input_nets", return_value=[("10.8.2.0/24", "wg")]):
            self.assertEqual(e.tunnel_addr(t), (tr.LAY["router"], "10.8.2.0/24"))
            t.server.missing = False                            # есть, а подсеть не прочиталась — ждать её
            self.assertIsNone(e.tunnel_addr(t))

    def test_two_exits_that_are_each_other_s_fallback(self):
        """exit-then: куда ушли клиенты упавшего выхода — от его резерва, а не «через него самого»."""
        e = Engine.__new__(Engine)
        ups = [{"id": "a", "num": 1, "name": "NL", "enabled": True, "fallback": "up:b"},
               {"id": "b", "num": 2, "name": "DE", "enabled": True, "fallback": "up:a"}]
        st = {"upstreams": ups, "settings": {}, "routing": {}, "clients": {}}
        e.rt, e.traffic = {"a": UpRT(1, "h", "k"), "b": UpRT(2, "h", "k")}, mock.Mock()
        e.health = {"a": {"healthy": True}, "b": {"healthy": True}}      # запись «лежит» ещё не сделана
        got = e._exit_then(st, ups[0])
        self.assertEqual((got.key, got.p), ("ev.then_via", {"to": "DE"}))

    def test_one_noisy_client_is_not_the_servers_fault(self):
        """tally-own: имя, отказанное потому, что все места занял сам этот клиент, в «имена без ответа» сервера не входит."""
        for full, want in (("inflight_full", [True]), ("client_full", [])):
            with self.subTest(full=full):
                p, said = ch6.proxy(ch6.Servers(s1=lambda n: 0)), []
                p._full, p._tally = lambda ip, full=full: full, said.append
                self.assertEqual(asyncio.run(ch6.ask(p, "site.example"))[0], dnsproxy.RC_SERVFAIL)
                self.assertEqual((said, p.stats[full]), (want, 1))


if __name__ == "__main__":
    unittest.main()

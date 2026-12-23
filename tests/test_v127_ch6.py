"""1.27.0, решения по проверке Ч, часть 6 — DNS на сервере (тринадцать находок; владелец 2026-12-16 05:54, «да» на всё):
Ч1а.05 — один клиент с медленными именами не оставляет без имён остальных (места у сервера — по клиентам, Seats);
Ч1а.06 — очередь к первому серверу дольше QUEUE_WAIT — имя идёт к следующему; Ч1а.07 — очередь приёма сокета; Ч1а.03 — адрес,
открытый наполовину; Ч1а.04 — один поиск адреса сервиса DNS, прежний не забывается; Ч1а.09 — доля имён без ответа; Ч1а.01 —
лёгкое перечитывание по содержанию политик; Ч1а.08 — выход сменил конфиг; Ч1а.02 — присмотр за программой; Ч6.23 — имена
правила, чей выход сейчас в блоке; Ч6.06 — «Запасной DNS» убран; Ч1а.11 — таблица соединений ядра; Ч1а.10 — три защиты,
которых не видел ни один тест. Каждая защита проверена ломкой. python3 -m unittest tests.test_v127_ch6"""
import asyncio
import json
import os
import shutil
import socket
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

from app import awgserver, config, dnsproxy, domains, hostnet, nftgen, notify, system  # noqa: E402
from app.engine import Engine  # noqa: E402
from app.engine import common as engine_common  # noqa: E402
from app.engine import dns as dns_mod  # noqa: E402
from app.engine import sni as sni_mod  # noqa: E402
from app.i18n import Msg  # noqa: E402
from app.store import DNS_GONE, Store  # noqa: E402
from tests.test_v115 import a_reply, free_port, q_msg  # noqa: E402

import test_v127_dns as td  # noqa: E402
import test_v127_dnsaddr as da  # noqa: E402
import test_v127_router as tr  # noqa: E402
import test_v127_socks9 as s9  # noqa: E402
from test_v127_p4 import node_page, srv_view  # noqa: E402

S1, S2, S3 = "192.0.2.1", "192.0.2.2", "192.0.2.3"
DIRECT = {"mark": 0, "tcp": False}
EXIT = nftgen.mark_for(1)


def rcode(reply) -> int | None:
    return None if reply is None else reply[3] & 0xF


class FakeConn:
    reusable, used, h2 = True, 1e18, None

    def __init__(self, server):
        self.server = server
        self.reader = type("R", (), {"at_eof": lambda s: False})()

    def close(self):
        pass


class Servers:
    """Серверы DNS за настоящими пулами соединений (Pool, Seats): how[сервер](имя) → сколько секунд думает (None — не ответит
    никогда); asked — кого о чём спрашивали, busy и peak — сколько имён у сервера сразу, всего и каждого клиента."""

    def __init__(self, **how):
        self.how = {"s1": S1, "s2": S2, "s3": S3}
        self.how = {self.how[k]: v for k, v in how.items()}
        self.asked, self.busy, self.peak = [], {}, {}

    async def query(self, conn, msg):
        rec = dnsproxy._REC.get()
        name, who = dnsproxy.read_name(msg, 12), rec.ip if rec else ""
        self.asked.append((conn.server, name))
        keys = ((conn.server,), (conn.server, who))
        for k in keys:
            self.busy[k] = self.busy.get(k, 0) + 1
            self.peak[k] = max(self.peak.get(k, 0), self.busy[k])
        try:
            wait = 0 if name == "." else self.how[conn.server](name)
            await asyncio.sleep(3600 if wait is None else wait)
        finally:
            for k in keys:
                self.busy[k] -= 1
        return a_reply(msg, ["203.0.113.7"])

    def names(self, server):
        return [n for s, n in self.asked if s == server and n != "."]


def proxy(srv: Servers, ups=(S1, S2), **cfg) -> dnsproxy.Proxy:
    """Настоящий Proxy с DoT; соединения — поддельные (Servers), остальное — как в работе."""
    d = tempfile.mkdtemp()
    conf = os.path.join(d, "dns.json")
    with open(conf, "w") as f:
        json.dump({"listen": "10.8.1.1", "port": 53, "clients": "10.8.1.0/24", "upstreams": list(ups), "encrypt": "dot",
                   "default": DIRECT, "routes": {}, "addr_marks": [0x2101, 0x2110], "dom": {}, "self": [], **cfg}, f)
    p = dnsproxy.Proxy(conf)
    real = p._enc

    async def enc(msg, server, mark, mode):
        key = (mode, mark, server)
        if key not in p.pools:
            async def open_fn():
                return FakeConn(server)
            p.pools[key] = dnsproxy.Pool(open_fn)
        return await real(msg, server, mark, mode)
    p._enc = enc
    return p


async def ask(p, name, ip="10.8.1.5"):
    m = q_msg(name)
    t = time.monotonic()
    r = await p.resolve(m, dnsproxy.parse_query(m), ip)
    return rcode(r), time.monotonic() - t


def run(srv, coro, enc=0.4, queue=0.05, slow=0.1, turn=None):
    """Сроки — в 12 раз короче настоящих: ответ сервера ENC_TIMEOUT, ждать места QUEUE_WAIT, «подолгу» SLOW_HOLD."""
    with mock.patch.object(dnsproxy, "dot_query", srv.query), mock.patch.object(dnsproxy, "ENC_TIMEOUT", enc), \
            mock.patch.object(dnsproxy, "CHECK_TIMEOUT", enc), mock.patch.object(dnsproxy, "QUEUE_WAIT", queue), \
            mock.patch.object(dnsproxy, "SLOW_HOLD", slow), \
            mock.patch.object(dnsproxy, "TURN_WAIT", enc * 2 if turn is None else turn):
        return asyncio.run(coro)


def idle(test, p):
    """Все счёты вернулись к нулю: ни мест, ни ждущих, ни имён в пути."""
    test.assertEqual((p.inflight, p.active, p.followers, p.joins), (0, {}, 0, {}))
    for pool in p.pools.values():
        s = pool.seats
        test.assertEqual((s.free, s.held, s.wait), (dnsproxy.POOL_SIZE, {}, {}))
    for s in p.seats.values():
        test.assertEqual((s.held, s.wait), ({}, {}))


# =================================================================================================== Ч1а.05: места по клиентам
class SeatsTest(unittest.TestCase):
    """Места у одного сервера: клиенту — each, сверх — пока свободно больше четверти; чьи имена держат место подолгу — не
    больше each и никогда не последняя четверть; свободное место — тому, кто держит меньше."""

    def go(self, coro):
        return asyncio.run(coro)

    async def take(self, s, who):
        dnsproxy._REC.set(dnsproxy.Asking(who))
        return await s._take()

    def hold(self, s, who, n):
        """n имён клиента who → сколько из них получили место сразу."""
        ts = [asyncio.ensure_future(self.take(s, who)) for _ in range(n)]
        return ts

    async def got(self, ts):
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        return sum(t.done() for t in ts)

    def test_one_client_never_takes_all(self):
        async def go():
            s = dnsproxy.Seats(16, 8)
            a = self.hold(s, "a", 30)
            self.assertEqual(await self.got(a), 12)             # обычный клиент: и сверх 8, но четверть — другим
            b = self.hold(s, "b", 30)
            self.assertEqual(await self.got(b), 4)              # соседу место есть сразу
            for t in a + b:
                t.cancel()
            await asyncio.gather(*a, *b, return_exceptions=True)
        self.go(go())

    def test_slow_client_is_held_to_each(self):
        async def go():
            s = dnsproxy.Seats(16, 8)
            s.hold["n"] = 5.0                                   # его имена держат место по 5 с
            n = self.hold(s, "n", 30)
            self.assertEqual(await self.got(n), 8)
            s.hold["m"] = 5.0
            m = self.hold(s, "m", 30)
            self.assertEqual(await self.got(m), 4)              # и второму такому — не последняя четверть
            self.assertEqual(s.free, 4)
            q = self.hold(s, "q", 3)
            self.assertEqual(await self.got(q), 3)              # а обычному клиенту — она
            for t in n + m + q:
                t.cancel()
            await asyncio.gather(*n, *m, *q, return_exceptions=True)
        self.go(go())

    def test_freed_seat_goes_to_who_holds_less(self):
        async def go():
            s = dnsproxy.Seats(4, 4)
            a = self.hold(s, "a", 6)
            self.assertEqual(await self.got(a), 4)
            s.hold["slow"] = 9.0
            slow, b = self.hold(s, "slow", 1), self.hold(s, "b", 1)     # «slow» встал раньше
            self.assertEqual(await self.got(slow + b), 0)
            s._give_back("a")
            self.assertEqual([t.done() for t in slow + b], [False, False])
            self.assertEqual(await self.got(b), 1)              # держит 0 и быстрый — раньше и «slow», и «a» с его очередью
            self.assertEqual(await self.got(slow), 0)
            for t in a + b + slow:
                t.cancel()
            await asyncio.gather(*a, *b, *slow, return_exceptions=True)
        self.go(go())

    def test_hold_is_learnt_and_forgotten(self):
        async def go():
            s = dnsproxy.Seats(16, 8)
            s.free, s.held = 15, {"a": 1}
            s._give_back("a", 5.0)
            self.assertFalse(s.rank("a")[0])                    # одно медленное имя — ещё не «подолгу»
            for _ in range(2):
                s.free, s.held = 15, {"a": 1}
                s._give_back("a", 5.0)
            self.assertTrue(s.rank("a")[0])
            for _ in range(8):
                s.free, s.held = 15, {"a": 1}
                s._give_back("a", 0.05)
            self.assertFalse(s.rank("a")[0])                    # и снова обычный
        self.go(go())

    def test_cancelled_in_the_queue_and_at_the_last_moment(self):
        async def go():
            s = dnsproxy.Seats(1, 1)
            a, b, c = (self.hold(s, w, 1)[0] for w in "abc")
            await asyncio.sleep(0.01)
            b.cancel()
            await asyncio.gather(b, return_exceptions=True)
            self.assertEqual(list(s.wait), ["c"])               # ушёл — в очереди его нет
            s._give_back("a")                                   # место дано «c», но он об этом ещё не знает
            c.cancel()
            await asyncio.gather(c, return_exceptions=True)
            self.assertEqual((s.free, s.held, s.wait), (1, {}, {}))
            self.assertTrue(a.done())
        self.go(go())

    def test_run_gives_back_on_an_error(self):
        async def go():
            s = dnsproxy.Seats(2, 1)

            async def bad():
                raise OSError("x")
            with self.assertRaises(OSError):
                await s.run(bad)
            self.assertEqual((s.free, s.held), (2, {}))
        self.go(go())


class NoisyClientTest(unittest.TestCase):
    """Один клиент спрашивает имена, над которыми сервер думает секунды, — у соседа имена открываются, как без него (до
    исправления: 184 имени соседа из 199 без ответа, песочница)."""

    @staticmethod
    def dead(name):
        return None if name.startswith("dead") else 0.005

    def flood(self, noisy, names=40):
        srv = Servers(s1=self.dead, s2=self.dead)
        p = proxy(srv)

        async def go():
            bad = [asyncio.ensure_future(ask(p, f"dead{n}x{i}.example", f"10.8.1.{100 + n}"))
                   for i in range(30) for n in range(noisy)]
            await asyncio.sleep(0.01)
            out = []
            for i in range(names):
                out.append(asyncio.ensure_future(ask(p, f"live{i}.example", "10.8.1.5")))
                await asyncio.sleep(0.02)
            out = await asyncio.gather(*out)
            await asyncio.gather(*bad)
            return out
        out = run(srv, go())
        idle(self, p)
        return out, p, srv

    def test_neighbour_does_not_notice(self):
        out, p, srv = self.flood(1)
        self.assertEqual([r for r, _ in out], [0] * 40)
        self.assertLess(sorted(t for _, t in out)[20], 0.2)     # сроки — не по худшему имени: машина может задуматься сама
        self.assertLessEqual(srv.peak[(S1, "10.8.1.100")], 12)
        self.assertLessEqual(p._recent()[1], 12)                # 30 имён без ответа, но ждавшие из-за него же — не в счёт

    def test_five_noisy_clients(self):
        """Пятеро по 8 имён — больше, чем мест у обоих серверов: у соседа ответы есть у всех имён."""
        out, _, _ = self.flood(5, 60)
        self.assertEqual([r for r, _ in out], [0] * 60)
        self.assertLess(sorted(t for _, t in out)[30], 0.2)     # и большинство — без ожидания

    def test_slow_client_at_a_server_without_a_pool(self):
        """Обычный DNS и HTTP/3 — без пула соединений: предел на клиента — тот же (Proxy._seated)."""
        for mode, seats in (("plain", 8), ("h3", 4)):
            with self.subTest(mode):
                p = proxy(Servers(s1=self.dead), ups=(S1,), encrypt="plain")
                busy, peak = [0], [0]

                async def work():
                    busy[0] += 1
                    peak[0] = max(peak[0], busy[0])
                    await asyncio.sleep(0.02)
                    busy[0] -= 1
                    return b"x"

                async def one(n):
                    dnsproxy._REC.set(dnsproxy.Asking("10.8.1.5"))
                    return await p._seated(S1, 0, work, *([dnsproxy.H3_SEATS] if mode == "h3" else []))

                async def go():
                    await one(0)
                    p.seats[(S1, 0)].hold["10.8.1.5"] = 1e9         # имена держат место подолгу — и останутся такими
                    peak[0] = 0
                    await asyncio.gather(*(one(i) for i in range(30)))
                asyncio.run(go())
                self.assertEqual(peak[0], seats)
                idle(self, p)

    def test_real_queries_take_seats(self):
        """Имя обычным DNS и HTTP/3 правда идёт через места; проверка и вторая попытка — мимо них."""
        p = proxy(Servers(s1=self.dead), ups=(S1,), encrypt="plain")
        seen = []

        async def seated(server, mark, work, n=dnsproxy.MAX_INFLIGHT):
            seen.append((server, mark, n))
            return await work()

        async def reply(msg, server, mark):
            return a_reply(msg, ["203.0.113.7"])
        p._seated, p._udp, p._tcp, p._h3 = seated, reply, reply, reply
        m = q_msg("a.example")
        h3 = f"h3://{S2}/dns-query"
        del p._enc                                              # настоящий _enc: h3:// — через _seated

        async def go():
            for tcp, servers, server in ((False, (), S1), (True, (), S1), (False, (h3,), h3)):
                self.assertIsNotNone(await p._ask(m, dnsproxy.parse_query(m), 7, tcp, servers, server))
        asyncio.run(go())
        self.assertEqual(seen, [(S1, 7, 512), (S1, 7, 512), (h3, 7, 8)])
        p2 = proxy(Servers(s1=self.dead), ups=(S1,), encrypt="plain")

        async def work():
            return len(p2.seats)

        async def aside():
            out = []
            for var in (dnsproxy._CHECKING, dnsproxy._FRESH):
                tok = var.set(True)
                out.append(await p2._seated(S1, 0, work))
                var.reset(tok)
            return out
        self.assertEqual(asyncio.run(aside()), [0, 0])

    def test_full_queue_refuses_only_its_client(self):
        p = proxy(Servers(s1=self.dead), ups=(S1,))
        full = dnsproxy.PER_CLIENT + dnsproxy.PER_CLIENT_WAIT
        self.assertEqual(full, 72)

        def names(n, age):
            recs = {dnsproxy.Asking(): None for _ in range(n)}
            if recs:
                next(iter(recs)).started -= age
            return recs
        p.active, p.inflight = {"a": names(full, 3), "b": names(7, 3), "c": names(8, 3), "e": names(200, 0.3)}, 250
        self.assertEqual([p._full(x) for x in "abcde"], ["client_full", None, None, None, None])     # «e» — всплеск: имена идут
        p.active.pop("e")
        p.inflight = dnsproxy.MAX_INFLIGHT // 2                 # занята половина: у кого восемь — хватит, остальным — есть
        self.assertEqual([p._full(x) for x in "abcd"], ["client_full", None, "client_full", None])
        p.inflight = dnsproxy.MAX_INFLIGHT
        self.assertEqual([p._full(x) for x in "abcd"], ["inflight_full"] * 4)

    def test_refused_when_its_queue_is_full(self):
        srv = Servers(s1=self.dead, s2=self.dead)
        p = proxy(srv)

        async def go():
            ts = [asyncio.ensure_future(ask(p, f"dead{i}.example", "10.8.1.9")) for i in range(72)]
            await asyncio.sleep(0.15)
            ts += [asyncio.ensure_future(ask(p, f"more{i}.example", "10.8.1.9")) for i in range(8)]
            await asyncio.sleep(0.01)
            early = sum(t.done() for t in ts)
            other = await ask(p, "live.example", "10.8.1.5")
            await asyncio.gather(*ts)
            return early, other
        early, other = run(srv, go(), enc=1.0)
        self.assertEqual((early, p.stats["client_full"]), (8, 8))       # 72 в пути и стоят — новым отказ сразу
        self.assertEqual(other[0], 0)
        self.assertNotIn("inflight_full", p.stats)
        self.assertLessEqual(p._recent()[1], 16)                # отказ за свою очередь — не «имя без ответа»
        idle(self, p)

    def test_a_burst_of_one_client_is_answered(self):
        """200 новых имён разом от одного клиента: программа свободна — отвечено всё, ни одного отказа."""
        srv = Servers(s1=lambda n: 0.02, s2=lambda n: 0.02)
        p = proxy(srv)

        async def go():
            return await asyncio.gather(*(ask(p, f"n{i}.example") for i in range(200)))
        self.assertEqual([r for r, _ in run(srv, go(), enc=3.0, queue=0.5)], [0] * 200)
        self.assertNotIn("client_full", p.stats)
        idle(self, p)

    def test_same_name_of_a_neighbour_does_not_wait_in_a_foreign_queue(self):
        srv = Servers(s1=self.dead)
        p = proxy(srv, ups=(S1,))

        async def go():
            for _ in range(3):
                await ask(p, "warm.example", "10.8.1.9")
            p.pools[("dot", 0, S1)].seats.hold["10.8.1.9"] = 9.0
            bad = [asyncio.ensure_future(ask(p, f"dead{i}.example", "10.8.1.9")) for i in range(20)]
            await asyncio.sleep(0.01)
            mine = asyncio.ensure_future(ask(p, "popular.example", "10.8.1.9"))         # в хвосте своей очереди
            await asyncio.sleep(0.03)
            self.assertFalse(mine.done())
            got = await ask(p, "popular.example", "10.8.1.5")                          # то же имя — у соседа
            self.assertTrue(mine.done() or await asyncio.wait_for(mine, 0.1))
            await asyncio.gather(*bad)
            return got
        got = run(srv, go())
        self.assertEqual(got[0], 0)
        self.assertLess(got[1], 0.3)                            # мёртвые имена отпускают места через 0,4–0,8 с
        self.assertEqual(srv.names(S1).count("popular.example."), 1)
        idle(self, p)

    def test_no_second_attempt_past_the_limit(self):
        """Повтор имени, которое ждёт потому, что клиент занял свои места, второй попытки (Ж1, мимо пула) не начинает."""
        srv = Servers(s1=self.dead)
        p = proxy(srv, ups=(S1,))

        async def go():
            p.pools[("dot", 0, S1)] = pool = dnsproxy.Pool(lambda: None)

            async def open_fn():
                return FakeConn(S1)
            pool.open_fn = open_fn
            pool.seats.hold["10.8.1.9"] = 9.0
            ts = [asyncio.ensure_future(ask(p, f"dead{i}.example", "10.8.1.9")) for i in range(12)]
            await asyncio.sleep(0.05)
            again = [asyncio.ensure_future(ask(p, f"dead{i}.example", "10.8.1.9")) for i in range(12)]
            await asyncio.sleep(0.02)
            hedges = p.stats.get("hedges", 0)
            await asyncio.gather(*ts, *again)
            return hedges
        with mock.patch.object(dnsproxy, "HEDGE_AFTER", 0.03), mock.patch.object(dnsproxy, "HEDGE_MAX", 99):
            self.assertEqual(run(srv, go()), 8)                 # у серверов 8 — им можно; ждущим четырём — нет
        idle(self, p)


# =================================================================================================== Ч1а.06: перегружен первый
class QueueToTheNextTest(unittest.TestCase):
    """Первый сервер жив, но отвечает медленно: имя ждёт его места не дольше QUEUE_WAIT — и к следующему."""

    @staticmethod
    def live(secs):
        return lambda name: secs

    def stream(self, srv, p, n=40, gap=0.01, clients=1, **kw):
        async def go():
            ts = []
            for i in range(n):
                ts.append(asyncio.ensure_future(ask(p, f"n{i}.example", f"10.8.1.{5 + i % clients}")))
                await asyncio.sleep(gap)
            return await asyncio.gather(*ts)
        return run(srv, go(), **kw)

    def test_slow_first_quick_second(self):
        for clients in (1, 40):
            with self.subTest(clients=clients):
                srv = Servers(s1=self.live(0.25), s2=self.live(0.001))
                p = proxy(srv)
                out = self.stream(srv, p, 80, clients=clients)
                self.assertEqual([r for r, _ in out], [0] * 80)
                self.assertGreater(len(srv.names(S2)), 10)
                self.assertGreater(p.stats["busy"], 10)
                # это не «сервер молчит»: ни проверки, ни «в конец очереди»
                self.assertFalse(any(x.last for x in p.sstates.values()))
                self.assertNotIn("srv_checks", p.stats)
                idle(self, p)

    def test_the_last_one_waits(self):
        srv = Servers(s1=self.live(0.1))
        p = proxy(srv, ups=(S1,))
        out = self.stream(srv, p, 40, gap=0, enc=1.0)
        self.assertEqual([r for r, _ in out], [0] * 40)         # 12 мест по 0,1 с: последние ждали втрое дольше QUEUE_WAIT
        self.assertGreater(max(t for _, t in out), 0.25)
        self.assertNotIn("busy", p.stats)

    def test_back_to_the_first_when_the_next_is_dead(self):
        """Ушли к следующему, а он не ответил — снова к первому, уже без спешки: он жив, только занят."""
        srv = Servers(s1=self.live(0.15), s2=self.live(None))
        p = proxy(srv)
        out = self.stream(srv, p, 24, gap=0, enc=0.6)
        self.assertEqual([r for r, _ in out], [0] * 24)
        self.assertGreater(len(srv.names(S2)), 5)
        self.assertEqual(sorted(srv.names(S1)), sorted(f"n{i}.example." for i in range(24)))

    def test_no_hurry_past_a_live_server_to_a_silent_one(self):
        """Следующий — в конце очереди (не ответил своей проверке): спешить не к кому, имена ждут первого."""
        srv = Servers(s1=self.live(0.1), s2=self.live(None))
        p = proxy(srv)
        st = p.sstates[(False, S2, 0)] = dnsproxy.ServerState()
        st.last, st.checked = True, time.monotonic()
        out = self.stream(srv, p, 30, gap=0, enc=1.0)
        self.assertEqual([r for r, _ in out], [0] * 30)
        self.assertEqual(srv.names(S2), [])
        self.assertNotIn("busy", p.stats)

    def test_own_dns_and_each_server_its_own_way(self):
        """Свой DNS правила и «свой путь у каждого сервера» — тем же правилом; путь «напрямую» без ответа не считается."""
        for what in ("own", "each"):
            with self.subTest(what):
                srv = Servers(s1=self.live(0.25), s2=self.live(0.001))
                if what == "each":
                    p = proxy(srv, default={**DIRECT, "each": [[S1, 0, False], [S2, EXIT, False]]})
                else:
                    lst = os.path.join(tempfile.mkdtemp(), "l.txt")
                    with open(lst, "w") as f:
                        f.write("example\n")
                    p = proxy(srv, ups=(S3,), dom={"lists": {"a": lst}, "clients": {}, "policies": {
                        "p_global": [[["a"], {"mark": EXIT, "tcp": False}, [f"tls://{S1}", f"tls://{S2}"]]]}})
                    srv.how = {f"tls://{k}": v for k, v in srv.how.items()}
                out = self.stream(srv, p, 60)
                self.assertEqual([r for r, _ in out], [0] * 60)
                self.assertGreater(p.stats["busy"], 10)
                self.assertNotIn("checks", p.stats)             # проверки пути «напрямую» нет: сервер занят, а не молчит
                idle(self, p)

    def test_waiting_has_an_end(self):
        srv = Servers(s1=self.live(None))
        p = proxy(srv, ups=(S1,))
        t = time.monotonic()
        out = self.stream(srv, p, 40, gap=0, enc=0.2)
        self.assertEqual([r for r, _ in out], [2] * 40)
        self.assertLess(time.monotonic() - t, 5)
        idle(self, p)


# ==================================================================================================== Ч1а.07: очередь приёма
class ReceiveQueueTest(unittest.TestCase):
    def test_udp_socket_has_room(self):
        s = dnsproxy._bound(socket.SOCK_DGRAM, "127.0.0.1", 0)
        self.addCleanup(s.close)
        got = s.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
        with open("/proc/sys/net/core/rmem_max") as f:
            top = int(f.read())
        self.assertEqual(dnsproxy.UDP_RCVBUF, 512 * 1024)           # больше — имена ждали бы в очереди дольше, чем их ждут
        self.assertGreaterEqual(got, 2 * min(dnsproxy.UDP_RCVBUF, top))

    def opts(self, now, refuse=()):
        s = mock.Mock()
        s.getsockopt.return_value = now

        def setopt(level, opt, size):
            if opt in refuse:
                raise OSError("not permitted")
        s.setsockopt.side_effect = setopt
        dnsproxy._room(s, dnsproxy.UDP_RCVBUF)
        return [c.args[1:] for c in s.setsockopt.call_args_list]

    def test_past_the_system_limit_or_as_much_as_allowed(self):
        n = dnsproxy.UDP_RCVBUF
        self.assertEqual(self.opts(212992), [(33, n)])
        self.assertEqual(self.opts(212992, refuse=(33,)), [(33, n), (socket.SO_RCVBUF, n)])
        self.assertEqual(self.opts(212992, refuse=(33, socket.SO_RCVBUF)), [(33, n), (socket.SO_RCVBUF, n)])
        self.assertEqual(self.opts(4 << 20), [])                # у системы больше — не убавлять


# ==================================================================================== Ч1а.03 и Ч1а.10: адрес не открылся
class HalfOpenTest(unittest.TestCase):
    """UDP открылся, TCP — нет: закрыть оба, иначе порт держит сама программа и повтор не проходит никогда. Повтор — раз в
    секунду, сам."""

    def test_opens_by_itself(self):
        port = free_port()
        p = proxy(Servers(s1=lambda n: 0), listen=["127.0.0.1"], port=port, stats=os.path.join(tempfile.mkdtemp(), "s.json"))
        real, n = asyncio.start_server, [0]

        async def start(*a, **kw):
            n[0] += 1
            if n[0] == 1:
                raise OSError(98, "Address already in use")     # другой слушатель встал между bind и listen
            return await real(*a, **kw)

        async def go():
            with mock.patch.object(dnsproxy.asyncio, "start_server", start):
                await p.sync_listeners()
                first = (dict(p.listeners), dict(p.listen_err))
                p.stats_loop()
                with open(p.cfg["stats"]) as f:
                    stats = json.load(f)
                for _ in range(40):
                    await asyncio.sleep(0.1)
                    if p.listeners:
                        break
            got = (list(p.listeners), dict(p.listen_err), p._listen_retry)
            for udp, server, _ in p.listeners.values():
                udp.close()
                server.close()
            return first, stats, got
        first, stats, got = asyncio.run(go())
        self.assertEqual(first[0], {})
        self.assertIn("already in use", first[1]["127.0.0.1"])
        self.assertEqual(stats["closed"], first[1])             # и панель об этом знает
        self.assertEqual(got, (["127.0.0.1"], {}, None))

    def test_no_answer_into_a_closed_socket(self):
        """Адрес закрыли (выключили протокол), пока имя спрашивалось: отвечать не с чего — и не ошибка в журнал."""
        srv = dnsproxy.UDPServer(mock.Mock())
        sent = []

        async def resolve(*a):
            return a_reply(q_msg("a.example"), ["203.0.113.7"])
        srv.proxy.resolve = resolve
        m = q_msg("a.example")
        for closing, n in ((False, 1), (True, 1)):
            srv.transport = mock.Mock(is_closing=lambda c=closing: c, sendto=lambda *a: sent.append(a))
            asyncio.run(srv._answer(m, dnsproxy.parse_query(m), ("10.8.1.5", 5)))
            self.assertEqual(len(sent), n)


# ================================================================================================ Ч1а.04: адрес имени сервиса
class ServiceNameTest(unittest.TestCase):
    def setUp(self):
        self.p = proxy(Servers(s1=lambda n: 0))
        self.asked, self.found, self.wait = [], "198.51.100.5", 0.05

        async def forward(query, q, mark, tcp, servers=(), **kw):
            self.asked.append((q["name"], mark, dnsproxy._CHECKING.get()))
            await asyncio.sleep(self.wait)
            return a_reply(query, [self.found]) if self.found else None
        self.p.forward = forward

    def addr(self, mark=EXIT):
        return self.p._name_addr("dns.test", mark, False)

    def test_one_search_for_all(self):
        async def go():
            return await asyncio.gather(*(self.addr() for _ in range(150)), self.addr(EXIT + 1))
        self.assertEqual(asyncio.run(go()), ["198.51.100.5"] * 151)
        self.assertEqual(len(self.asked), 2)                    # один на (путь, имя)
        self.assertEqual(self.p.finding, {})

    def test_first_one_leaves_the_rest_get_it(self):
        async def go():
            first = asyncio.ensure_future(self.addr())
            await asyncio.sleep(0.01)
            rest = asyncio.ensure_future(self.addr())
            await asyncio.sleep(0.01)
            first.cancel()
            return await rest
        self.assertEqual(asyncio.run(go()), "198.51.100.5")
        self.assertEqual(len(self.asked), 1)

    def test_known_address_outlives_a_failure(self):
        k = (EXIT, "dns.test")

        async def go():
            self.p.names[k] = ("192.0.2.53", time.monotonic() - 1)
            self.found = None
            a = await self.addr()                               # срок вышел: прежний — сразу, новый ищется рядом
            quick = bool(self.p.finding)
            await asyncio.sleep(0.2)
            kept = self.p.names[k]
            b = await self.addr()
            n = len(self.asked)
            self.found = "198.51.100.5"
            self.p.names[k] = (kept[0], time.monotonic() - 1)
            await self.addr()
            await asyncio.sleep(0.2)
            return a, quick, kept, b, n, await self.addr()
        a, quick, kept, b, n, new = asyncio.run(go())
        self.assertEqual((a, b, n, new), ("192.0.2.53", "192.0.2.53", 1, "198.51.100.5"))
        self.assertTrue(quick)
        self.assertEqual(kept[0], "192.0.2.53")
        self.assertGreater(kept[1], time.monotonic() + 40)      # следующий поиск — через NAME_FAIL, а не на каждое имя

    def test_very_old_address_is_not_used(self):
        async def go():
            self.p.names[(EXIT, "dns.test")] = ("192.0.2.53", time.monotonic() - dnsproxy.NAME_TTL_MAX - 1)
            return await self.addr()
        self.assertEqual(asyncio.run(go()), "198.51.100.5")

    def test_never_found_is_remembered(self):
        self.found = None

        async def go():
            return [await self.addr(), await self.addr()]
        self.assertEqual(asyncio.run(go()), [None, None])
        self.assertEqual(len(self.asked), 1)

    def test_a_check_searches_by_itself(self):
        """Проверка сервера (срок 5 с) к чужому поиску (дольше) не присоединяется: ложно «не ответит», и запись — в конец."""
        self.wait = 1.0

        async def go():
            slow = asyncio.ensure_future(self.addr())
            await asyncio.sleep(0.01)
            self.wait = 0

            async def check():
                dnsproxy._CHECKING.set(True)
                return await self.addr()
            got = await asyncio.wait_for(asyncio.ensure_future(check()), 0.8)
            await slow
            return got
        self.assertEqual(asyncio.run(go()), "198.51.100.5")
        self.assertEqual([x[2] for x in self.asked], [False, True])

    def test_reload_keeps_the_old_address_until_a_new_one(self):
        p = self.p
        p.names = {(EXIT, "dns.test"): ("192.0.2.53", time.monotonic() + 999), (EXIT, "x"): (None, time.monotonic() + 999)}
        with open(p.conf_path, "w") as f:
            json.dump({**p.cfg, "upstreams": [S2]}, f)
        p.load()
        self.assertEqual(list(p.names), [(EXIT, "dns.test")])

        async def go():
            a = await self.addr()
            await asyncio.sleep(0.1)
            return a, await self.addr()
        self.assertEqual(asyncio.run(go()), ("192.0.2.53", "198.51.100.5"))


# =============================================================================================== Ч1а.09: доля имён без ответа
class UnansweredTest(unittest.TestCase):
    def names(self, replies, p=None):
        """Имена по одному: rcode, None — никто не ответил, секунды — столько отвечал."""
        p = p or proxy(Servers(s1=lambda n: 0))

        async def forward(query, q, *a, **kw):
            x = replies[int(q["name"].split(".")[0][1:])]
            if x is None:
                return None
            if isinstance(x, float):
                await asyncio.sleep(x)
                x = 0
            r = a_reply(query, ["203.0.113.7"])
            return r[:3] + bytes([r[3] & 0xF0 | x]) + r[4:]
        p.forward = forward

        async def go():
            for i in range(len(replies)):
                await ask(p, f"n{i}.example")
        with mock.patch.object(dnsproxy, "LATE", 0.4):
            asyncio.run(go())
        return p

    def test_what_counts(self):
        p = self.names([0, 3, dnsproxy.RC_SERVFAIL, None, 0.5, 0.0])
        self.assertEqual(p._recent(), [6, 2])                   # сломанный домен (SERVFAIL сервера) — не в счёт
        self.assertEqual(p.stats["errors"], 2)                  # а в errors он есть — этим числом нельзя
        self.names([0], p)                                      # из кэша — тоже имя
        self.assertEqual(p._recent(), [7, 2])

    def test_refusals_of_a_full_program(self):
        p = proxy(Servers(s1=lambda n: 0))
        for attr in ("MAX_INFLIGHT", "JOIN_MAX"):
            async def go():
                if attr == "JOIN_MAX":
                    gate = asyncio.Event()

                    async def forward(query, *a, **kw):
                        await gate.wait()
                        return a_reply(query, ["203.0.113.7"])
                    p.forward = forward
                    first = asyncio.ensure_future(ask(p, "a.example"))
                    await asyncio.sleep(0.01)
                await ask(p, "a.example")
                if attr == "JOIN_MAX":
                    gate.set()
                    await first
            p.mins = {}
            with mock.patch.object(dnsproxy, attr, 0):
                asyncio.run(go())
            self.assertEqual(p._recent()[1], 1, attr)

    def test_only_the_last_minutes(self):
        p = proxy(Servers(s1=lambda n: 0))
        now = 60_000.0
        with mock.patch.object(dnsproxy.time, "monotonic", side_effect=lambda: now):
            p._tally(True)
            now += 9 * 60
            p._tally(False)
            self.assertEqual(p._recent(), [2, 1])
            now += 60
            self.assertEqual(p._recent(), [1, 0])
            for _ in range(30):
                now += 60
                p._tally(False)
            self.assertLessEqual(len(p.mins), dnsproxy.BAD_MINUTES + 1)

    def test_new_servers_start_clean(self):
        p = self.names([None, None])
        for kw, want in (({"routes": {"10.8.1.9": None}}, [2, 2]), ({"upstreams": [S3]}, [0, 0])):
            with open(p.conf_path, "w") as f:
                json.dump({**p.cfg, **kw}, f)
            p.load()
            self.assertEqual(p._recent(), want)

    def view(self, **stats):
        e = Engine.__new__(Engine)
        e.dns = mock.Mock()
        e.dns.proc.pid = 77
        e.dns_state = {"state": "on", "listen": "10.8.1.1", "listens": ["10.8.1.1", "10.8.2.1"], "port": 53, "encrypt": "doh",
                       "addrs": {"awg": "10.8.1.1", "wg": "10.8.2.1"}}
        f = os.path.join(tempfile.mkdtemp(), "s.json")
        with open(f, "w") as x:
            json.dump({"pid": 77, "at": time.time(), "queries": 5, "cached": 1, "errors": 0, **stats}, x)
        with mock.patch.object(dns_mod, "DNS_STATS", f), mock.patch.object(config, "DRY_RUN", False):
            return e.dns_view()

    def test_panel_says_it_only_when_it_is_bad(self):
        for asked, bad, want in ((1000, 51, 5), (1000, 50, None), (300, 19, None), (40, 30, 75), (0, 0, None)):
            self.assertEqual(self.view(recent=[asked, bad]).get("unanswered"), want, (asked, bad))
        self.assertNotIn("unanswered", self.view())             # программа прежнего выпуска числа не пишет

    def test_closed_address(self):
        """Ч1а.03: не открылся адрес одного протокола — сказать и убрать его из «Работает на …»; не открылся ни один — ошибка."""
        v = self.view(closed={"10.8.2.1": "[Errno 98] Address already in use"})
        self.assertEqual((v["state"], v["addrs"]), ("on", {"awg": "10.8.1.1"}))
        self.assertEqual((v["closed"].key, v["closed"].p["detail"]),
                         ("dns.start_failed", "10.8.2.1: [Errno 98] Address already in use"))
        v = self.view(closed={"10.8.1.1": "a", "10.8.2.1": "b"})
        self.assertEqual((v["state"], v["error"].key), ("error", "dns.start_failed"))

    def test_on_the_tab(self):
        st = {"state": "on", "listen": "10.8.1.1", "addrs": {"awg": "10.8.1.1"}, "encrypt": "doh", "queries": 5, "cached": 1}
        line = lambda **kw: node_page("return panelDnsStatus();", srv_view(panel_dns_state={**st, **kw}))  # noqa: E731
        self.assertNotIn("warn-text", line())
        self.assertRegex(line(unanswered=7), r'warn-text">srv.pdns_unanswered\{.*pct.*7')
        self.assertRegex(line(closed={"$t": "dns.start_failed", "p": {"detail": "x"}}), r'warn-text">dns.start_failed')


# ================================================================================ Ч1а.01, Ч1а.08: когда перечитывать целиком
class LightReloadTest(da.LiveData):
    """Выключатель одного протокола — лёгкое перечитывание и тогда, когда у клиентов свои выходы и правила (настоящие
    _policies, nftgen.layout, dns_domains): имена политик — порядковые номера, и раньше они сдвигались."""
    UPS = [{"id": f"u{n}", "num": n, "name": f"x{n}", "enabled": True, "config": f"conf-{n}"} for n in (1, 2, 3)]
    IPS = {"a5": "10.8.1.5", "w5": "10.8.2.5", "s5": "10.8.3.5"}
    ALL = ("awg", "wg", "socks")

    def setUp(self):
        super().setUp()
        for p in (mock.patch.object(dns_mod, "_trim_log"), mock.patch.object(dns_mod.time, "sleep"),
                  mock.patch("app.wginput.read_conf", return_value=awgserver.parse(da.WG_CONF)),
                  mock.patch.object(dns_mod.subprocess, "Popen", side_effect=lambda *a, **k: mock.Mock(pid=7, poll=lambda: None))):
            p.start()
            self.addCleanup(p.stop)
        for lid in ("d1", "d2"):
            os.makedirs(os.path.dirname(domains.path_for(lid)), exist_ok=True)
            with open(domains.path_for(lid), "w") as f:
                f.write(f"{lid}.test\n")

    @staticmethod
    def rule(lid, out):
        return {"id": "r" + lid, "lists": [lid], "outbound": out, "enabled": True}

    def own(self, out="inherit", *rules):
        return {"outbound": out, **({"rules_mode": "custom", "rules": list(rules)} if rules else {})}

    def cfg(self, clients, protos, host, ups=None, general=()):
        e = tr.eng()
        e._input_rule = mock.Mock()
        ups = ups or self.UPS
        e.health = {u["id"]: {"healthy": True} for u in ups}
        e.rt = {u["id"]: mock.Mock(num=u["num"]) for u in ups}
        e.over_quota = lambda u: False
        e.parsed = lambda u: mock.Mock(kind="awg", address="10.0.0.2", mtu=1420)
        e.bal, e.bal_new, e.bal_nums, e._addr_live, e._labels = {}, None, set(), {}, True
        e.sticky_nums = lambda: frozenset()
        e.clients = [{"public_key": k, "ip": ip, "name": k} for k, ip in self.IPS.items()
                     if k == "a5" or k == "w5" and "wg" in protos or k == "s5" and "socks" in protos]
        st = tr.st(panel_dns=True, panel_dns_enc="dot", client_dns=["1.1.1.1", "8.8.8.8"])
        st.update(upstreams=ups, lists=[{"id": "d1", "kind": "domains"}, {"id": "d2", "kind": "domains"}], clients=clients,
                  routing={"rules": list(general), "default": "direct", "balance": {}})
        if host:
            t = da.host(awg_off="awg" not in protos, wg_net="10.8.2.0/24" if "wg" in protos else None)
            if "socks" in protos:
                t.socks_net, t.socks_lay = s9.NET, s9.CAB
            e._sync_dns(t, st)
        else:
            nets = {"awg": "10.8.1.0/24", "wg": "10.8.2.0/24", "socks": "10.8.3.0/24"}
            t = mock.Mock(kind="router", link=dict(tr.LAY), key="r", pid=1)
            e._vpn_addr = lambda tg, pr: {"awg": "10.8.1.0", "wg": "10.8.2.1"}.get(pr)
            with mock.patch.object(system, "client_groups", return_value=[(p, "net", nets[p]) for p in protos]):
                e._sync_dns(t, st)
        with open(dns_mod.DNS_CONF) as f:
            return json.load(f)

    def cases(self):
        o, r = self.own, self.rule
        return {"у каждого свой выход": {"a5": o("up:u1"), "w5": o("up:u2"), "s5": o("up:u3")},
                "выход у WireGuard и SOCKS5": {"w5": o("up:u2"), "s5": o("up:u3")},
                "правила по доменам у WireGuard": {"w5": o("inherit", r("d1", "up:u2"))},
                "разные правила": {"a5": o("inherit", r("d1", "up:u1")), "w5": o("inherit", r("d2", "up:u2"))}}

    def test_every_switch_is_light(self):
        moved = 0
        for host in (True, False):
            for name, clients in self.cases().items():
                full = self.cfg(clients, self.ALL, host)
                for off in self.ALL:
                    part = self.cfg(clients, tuple(p for p in self.ALL if p != off), host)
                    with self.subTest(name, host=host, off=off):
                        self.assertNotEqual(full, part)
                        self.assertTrue(dnsproxy.listen_only(full, part))
                        self.assertTrue(dnsproxy.listen_only(part, full))
                    moved += full["dom"]["clients"].get("10.8.3.5") != part["dom"]["clients"].get("10.8.3.5")
        self.assertGreater(moved, 2)                            # номера политик правда сдвигались

    def test_a_changed_rule_is_not(self):
        o, r = self.own, self.rule
        one = self.cfg({"a5": o("inherit", r("d1", "up:u1"))}, self.ALL, True)
        for what, two in {
                "путь правила клиента": self.cfg({"a5": o("inherit", r("d1", "up:u2"))}, ("awg", "wg"), True),
                "список правила": self.cfg({"a5": o("inherit", r("d2", "up:u1"))}, ("awg", "wg"), True),
                "правила больше нет": self.cfg({}, ("awg", "wg"), True),
                "общее правило": self.cfg({"a5": o("inherit", r("d1", "up:u1"))}, ("awg", "wg"), True,
                                          general=[r("d2", "up:u3")])}.items():
            self.assertFalse(dnsproxy.listen_only(one, two), what)
        moved = json.loads(json.dumps(one))
        moved["dom"]["lists"]["d1"] = "/elsewhere"              # тот же список другим файлом
        self.assertFalse(dnsproxy.listen_only(one, moved))

    def test_exits_fingerprints(self):
        """Ч1а.08: конфиг выхода сменился — другой отпечаток, и перечитывание полное; имя выхода — нет."""
        a = self.cfg({}, self.ALL, True)
        self.assertEqual(sorted(a["exits"]), sorted(str(nftgen.mark_for(n)) for n in (1, 2, 3)))
        self.assertEqual(len(set(a["exits"].values())), 3)
        self.assertNotIn("conf-1", json.dumps(a["exits"]))          # отпечаток, а не сам конфиг с ключами
        b = self.cfg({}, self.ALL, True, ups=[{**self.UPS[0], "config": "new"}, *self.UPS[1:]])
        self.assertEqual([k for k in a["exits"] if a["exits"][k] != b["exits"][k]], [str(nftgen.mark_for(1))])
        self.assertFalse(dnsproxy.listen_only(a, b))
        self.assertEqual(self.cfg({}, self.ALL, True, ups=[{**self.UPS[0], "name": "n"}, *self.UPS[1:]]), a)


class MovedExitTest(unittest.TestCase):
    """Ч1а.08: у выхода новый конфиг (или новый выход занял номер удалённого) — ответы, полученные через прежний, забыты, и
    у пути «каждый сервер — своим путём» тоже; остальные — из кэша."""

    def test_only_its_answers(self):
        legs = ((S1, 0, False), (S2, 11, False))
        for after, gone in (({"11": "y", "12": "x"}, {"exit", "legs"}), ({"12": "x"}, {"exit", "legs"}),
                            ({"11": "x", "12": "x", "13": "new"}, set()), ({"11": "x", "12": "x"}, set())):
            with self.subTest(after=after):
                p = proxy(Servers(s1=lambda n: 0), exits={"11": "x", "12": "x"})
                keys = {"direct": 0, "exit": 11, "other": 12, "legs": legs}
                for k in keys.values():
                    p.cache[(k, (), "a.example.", 1, 1, 0)] = (1e18, 0, b"12345", [])
                p.cache_bytes = 5 * len(keys)
                for m in (0, 11, 12):
                    p.sstates[(False, S1, m)] = dnsproxy.ServerState()
                with open(p.conf_path, "w") as f:
                    json.dump({**p.cfg, "exits": after}, f)
                p.load()
                self.assertEqual({n for n, k in keys.items() if not any(x[0] == k for x in p.cache)}, gone)
                self.assertEqual(p.cache_bytes, 5 * len(p.cache))
                self.assertEqual([m for m in (0, 11, 12) if (False, S1, m) not in p.sstates], [11] if gone else [])


# ==================================================================================== Ч1а.02 и Ч1а.10: присмотр за программой
class DiedTest(da.LiveData):
    def setUp(self):
        super().setUp()
        self.e = Engine.__new__(Engine)
        self.e.event, self.e._input_rule = mock.Mock(), mock.Mock()
        self.e._dns_retry, self.procs, self.rc = 0.0, [], None
        self.now = 1_000_000.0
        self.t = mock.Mock(key="k", pid=1)

        def popen(*a, **k):
            p = mock.Mock(pid=100 + len(self.procs))
            p.poll.return_value = self.rc
            self.procs.append(p)
            return p
        for p in (mock.patch.object(dns_mod.subprocess, "Popen", side_effect=popen), mock.patch.object(dns_mod.time, "sleep"),
                  mock.patch.object(dns_mod, "clock", side_effect=lambda: self.now),
                  mock.patch.object(engine_common, "clock", side_effect=lambda: self.now),
                  mock.patch.object(dns_mod, "_trim_log")):
            p.start()
            self.addCleanup(p.stop)

    def go(self, after=0):
        self.now += after
        self.e._run_dns(self.t, {"a": 1}, {}, {"state": "on", "listen": "10.8.1.1"})
        return len(self.procs), (self.e.dns_state or {}).get("state")

    def beat(self, age=0.0):
        with open(dns_mod.DNS_BEAT, "w"):
            os.utime(dns_mod.DNS_BEAT, (self.now - age, self.now - age))

    def die(self):
        self.procs[-1].poll.return_value = -9

    def events(self):
        return [c.args[1].key for c in self.e.event.call_args_list]

    def test_worked_a_while_starts_at_once(self):
        """Первое же падение в первую минуту после запуска оставляло всех без имён до минуты: пауза шла от запуска."""
        self.assertEqual(self.go(), (1, "on"))
        self.beat()
        self.die()
        self.assertEqual(self.go(11), (2, "on"))
        self.beat()
        self.die()
        self.assertEqual(self.go(11), (3, "on"))
        self.assertEqual(self.events(), ["ev.dns_died"])        # падает раз за разом — одно событие в минуту
        self.beat()
        self.die()
        self.assertEqual(self.go(60), (4, "on"))
        self.assertEqual(self.events(), ["ev.dns_died"] * 2)

    def test_died_at_once_waits_and_says_so(self):
        self.go()
        self.die()
        self.assertEqual(self.go(5), (1, "error"))
        self.assertEqual((self.e.dns_state["error"].key, self.e.dns_state["error"].p), ("dns.restart_wait", {"s": 55}))
        self.assertEqual(self.e.dns_state["listen"], "10.8.1.1")
        self.assertEqual(self.go(30)[0], 1)
        self.assertEqual(self.e.dns_state["error"].p, {"s": 25})
        self.assertEqual(self.go(26), (2, "on"))

    def test_reason_of_a_failed_start_stays(self):
        self.rc = 1
        self.assertEqual(self.go(), (1, "error"))
        self.assertEqual(self.e.dns_state["error"].key, "dns.start_failed")
        self.assertEqual(self.go(10), (1, "error"))
        self.assertEqual(self.e.dns_state["error"].key, "dns.start_failed")

    def test_hung(self):
        """Жива, но цикл стоит: пульса нет дольше DNS_HANG (раньше — по счётчикам, две минуты)."""
        self.beat(age=40)                                       # остался от прежнего процесса
        self.go()
        self.assertFalse(os.path.exists(dns_mod.DNS_BEAT))      # пульс прежнего процесса новому не засчитан
        self.now += 14
        self.assertFalse(self.e._dns_hung())                    # разбирает списки: пульса ещё не было
        self.now += 30
        self.assertFalse(self.e._dns_hung())
        self.now += 20
        self.assertTrue(self.e._dns_hung())                     # и за минуту до цикла не дошла
        self.beat()
        self.assertFalse(self.e._dns_hung())
        self.now += 14
        self.assertFalse(self.e._dns_hung())
        self.now += 2
        self.assertTrue(self.e._dns_hung())
        self.assertEqual(self.go()[0], 2)

    def test_paused_machine_is_not_a_hang(self):
        """Перенос VPS, `docker pause`: пульс живой программы прежний только до её следующей секунды — смотрим дважды."""
        self.go()
        self.beat(age=40)
        self.assertFalse(self.e._dns_hung())
        self.now += 100
        # пульс обновляет только сам второй взгляд: sleep подменён у всего процесса, и поток другого теста, который в нём спит,
        # «оживлял» бы программу до первого взгляда
        dns_mod.time.sleep.side_effect = lambda s: self.beat() if s == 1.5 else None
        self.assertFalse(self.e._dns_hung())
        dns_mod.time.sleep.assert_any_call(1.5)                 # не «последний вызов»: sleep подменён у всего процесса

    def test_config_names_the_beat(self):
        e = da.eng()
        with mock.patch.object(e, "_run_dns") as r:
            e._sync_dns(da.host(), tr.st(panel_dns=True))
        self.assertEqual(r.call_args.args[1]["beat"], dns_mod.DNS_BEAT)

    def test_proxy_beats_every_second(self):
        f = os.path.join(tempfile.mkdtemp(), "beat")
        p = proxy(Servers(s1=lambda n: 0), beat=f)

        async def go():
            p.beat_loop()
            os.utime(f, (1, 1))
            await asyncio.sleep(1.1)
            return os.stat(f).st_mtime
        self.assertGreater(asyncio.run(go()), 1000)


class WatchTest(da.LiveData):
    """Присмотр раз в секунду — и за программой DNS: упала или зависла — проход сразу, а не через 10 с."""

    def watch(self, secs=0.15, **kw):
        e = Engine.__new__(Engine)
        e.stop_ev, e.wake, e.sni = threading.Event(), threading.Event(), kw.get("sni")
        e.dns = kw.get("dns")
        e._sni_hung = lambda: kw.get("sni_hung", False)
        e._dns_hung = lambda: kw.get("hung", False)
        with mock.patch.object(sni_mod, "SNI_WATCH_EVERY", 0.01):
            th = threading.Thread(target=e._watch_sni, daemon=True)
            th.start()
            e.wake.wait(secs)
            e.stop_ev.set()
            th.join(5)
        return e.wake.is_set()

    @staticmethod
    def proc(rc=None):
        d = mock.Mock()
        d.proc.poll.return_value = rc
        return d

    def test_dns_program(self):
        self.assertFalse(self.watch(dns=self.proc(), sni=self.proc()))
        self.assertTrue(self.watch(5, dns=self.proc(1), sni=self.proc()))
        self.assertTrue(self.watch(5, dns=self.proc(1)))         # и когда посредника нет (правил по доменам нет)
        d = self.proc()
        self.assertTrue(self.watch(5, dns=d, hung=True))
        d.proc.kill.assert_called()                             # зависшую — убить: иначе проход ждал бы её 5 с
        self.assertFalse(self.watch())

    def test_handler_as_before(self):
        self.assertTrue(self.watch(5, sni=self.proc(1), dns=self.proc()))
        d = self.proc()
        self.assertTrue(self.watch(5, sni=d, sni_hung=True, dns=self.proc()))
        d.proc.kill.assert_called()


class KnownAddressTest(unittest.TestCase):
    """Ч1а.10: режим хоста, три протокола, адрес одного ещё не известен — его клиентам перехват DNS к первому известному, а
    не мимо перехвата (на двух интерфейсах поломка ничего не меняет — нужны три)."""

    def test_three_interfaces_one_without_an_address(self):
        pol = {"rules": [], "default": "direct", "domain": []}
        for miss in ({"awgs0": None}, {}):
            text = nftgen.generate(["awg0", "awgw0", "awgs0"], {}, [], pol, {},
                                   dns_to={"awg0": "10.8.1.1", "awgw0": "10.8.2.1", **miss})
            lines = text.split("chain c_dns")[1].split("\n\t}")[0]
            for ifn, to in (("awg0", "10.8.1.1"), ("awgw0", "10.8.2.1"), ("awgs0", "10.8.1.1")):
                got = [ln for ln in lines.split("\n") if f'iifname "{ifn}"' in ln and "dnat" in ln]
                self.assertTrue(got and all(to in ln for ln in got), (ifn, miss, lines))


# ==================================================================================== Ч6.23: выход правила сейчас в блоке
class HeldRuleTest(td.Base):
    """Имена сайтов правила, чей выход подключается, лежит или исчерпал лимит, — отказ, а не путём клиента (владелец
    2026-12-16, ответ Д; раньше — общие серверы, часто прямо с сервера)."""

    def way(self, rule, e=None, default="direct", **st):
        e = e or td.engine()
        e._labels = True
        s = td.state(default=default, rules=[{"lists": ["yt"], **rule}], **st)
        return e.dns_domains(s)["policies"].get("p_global", [[None, "нет правила"]])[0][1]

    def test_by_the_state_of_the_exit(self):
        ok = {"mark": nftgen.mark_for(1), "tcp": False}
        self.assertEqual(self.way({"outbound": "up:de"}), ok)
        self.assertIs(self.way({"outbound": "up:de"}, td.engine(healthy=("nl",), connecting=("de",))), False)
        self.assertIs(self.way({"outbound": "up:de"}, td.engine(healthy=("nl",))), False)       # лежит, резерв «Блокировать»
        # резерв «Напрямую» — его путь, как и у трафика
        self.assertEqual(self.way({"outbound": "up:nl"}, td.engine(healthy=("de",)), default="up:de"), DIRECT)
        e = td.engine()
        del e.rt["de"]                                          # числится рабочим, а туннеля ещё нет
        self.assertIs(self.way({"outbound": "up:de"}, e), False)

    def test_block_rule_goes_the_client_s_way(self):
        self.assertIsNone(self.way({"outbound": "block"}))

    def test_used_up_limit_and_balancing(self):
        e = td.engine()
        e.traffic.rule_used.return_value = 10 ** 15
        self.assertIs(self.way({"outbound": "up:de", "quota": 1, "quota_action": "block"}, e), False)
        e = td.engine(healthy=())
        self.assertIs(self.way({"outbound": "up:de", "balance": ["de", "sx"], "balance_fb": "block"}, e), False)
        e = td.engine(healthy=(), connecting=("de",))
        self.assertIs(self.way({"outbound": "block", "balance": ["de", "sx"], "balance_fb": "direct"}, e), False)

    def test_own_dns_of_the_rule(self):
        e = td.engine(healthy=())
        e._labels = True
        d = e.dns_domains(td.state(default="direct", rules=[{"lists": ["yt"], "outbound": "up:de", "dns": ["9.9.9.9"]}]))
        self.assertEqual(d["policies"]["p_global"], [[["yt"], False, ["9.9.9.9"]]])

    def test_traffic_is_blocked_as_before(self):
        """Метка «временный блок» — только для DNS: трафику и QUIC правила — тот же блок."""
        e = td.engine()
        st = td.state()
        self.assertEqual(e.resolve(engine_common.HELD, st), "block")
        self.assertEqual(e._sni_target(st, engine_common.HELD), {"block": True})
        self.assertEqual(e._quic_mark(st, engine_common.HELD), config.MARK_BLOCK)

    def ask(self, way, own=False):
        lst = os.path.join(tempfile.mkdtemp(), "l.txt")
        with open(lst, "w") as f:
            f.write("site.example\n")
        srv = Servers(s1=lambda n: 0, s2=lambda n: 0)
        p = proxy(srv, dom={"lists": {"a": lst}, "clients": {},
                            "policies": {"p_global": [[["a"], way, *([["tls://9.9.9.9"]] if own else [])]]}})

        async def go():
            return [(await ask(p, n))[0] for n in ("www.site.example", "other.example")]
        return run(srv, go()), [n for _, n in srv.asked], p

    def test_refused_and_nobody_asked(self):
        for own in (False, True):
            got, asked, p = self.ask(False, own)
            self.assertEqual((got, asked), ([dnsproxy.RC_REFUSED, 0], ["other.example."]))
            self.assertEqual(p.stats["refused"], 1)
            got, asked, _ = self.ask(None, own)                 # правило «Блокировать» — общие серверы путём клиента
            self.assertEqual((got, asked), ([0, 0], ["www.site.example.", "other.example."]))


# ==================================================================================================== Ч6.06: запасной DNS убран
class FallbackGoneTest(unittest.TestCase):
    OLD = {"panel_dns": True, "panel_dns_enc": "doh", "client_dns": ["1.1.1.1"], "fallback_dns": ["77.88.8.8", "77.88.8.1"],
           "fallback_dns_on": True}

    def store(self, **kw):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        p = os.path.join(d, "state.json")
        with open(p, "w") as f:
            json.dump({"version": 1, "settings": {**self.OLD, **kw}, "upgraded": ["rule_names", "client_bot", "bot_switch"]}, f)
        return Store(p), p

    def said(self, store):
        e = Engine.__new__(Engine)
        e.store, e.event = store, mock.Mock()
        e.tell()
        return [(c.args[0], c.args[1].key, c.args[1].p) for c in e.event.call_args_list]

    def test_once(self):
        s, p = self.store()
        want = [("warn", "ev.dns_fallback_gone", {"addr": "77.88.8.8, 77.88.8.1"})]
        # модуль установщика открыл состояние раньше панели (перенос, уборка): сказать всё равно — панели
        s = Store(p)
        self.assertNotIn("fallback_dns", s.state["settings"])
        self.assertEqual(self.said(s), want)
        self.assertEqual(self.said(s), [])
        self.assertEqual(self.said(Store(p)), [])               # и после перезапуска панели
        self.assertIn(DNS_GONE, s.state["upgraded"])

    def test_only_who_relied_on_it(self):
        for kw in ({"fallback_dns_on": False}, {"fallback_dns": []}, {"panel_dns": False}, {"fallback_dns": None}):
            with self.subTest(kw):
                self.assertEqual(self.said(self.store(**kw)[0]), [])

    def test_backup_of_an_earlier_release(self):
        from app import panel
        from app.api import backup
        new = {"version": 1, "settings": dict(self.OLD), "routing": {"default": "direct", "rules": []}, "upstreams": [],
               "lists": [], "clients": {}, "upgraded": ["rule_names", "client_bot", "bot_switch"]}
        st = backup.clean_backup_state(json.loads(json.dumps(new)))
        self.assertEqual(st["tell"], [["ev.dns_fallback_gone", {"addr": "77.88.8.8, 77.88.8.1"}]])
        cur = panel.store.snapshot()
        self.addCleanup(panel.store.mutate, lambda s: (s.clear(), s.update(cur)))
        with mock.patch.object(backup.engine, "event") as ev, mock.patch.object(backup.engine, "trigger"), \
                mock.patch.object(backup.engine, "refresh_lists"), mock.patch.object(backup, "_socks_now"):
            data = {"format": backup.BACKUP_FORMAT, "version": 1, "state": new, "traffic": {}}
            backup.restore_backup(type("R", (), {"json": lambda s, limit=None: {"backup": data}})())
        self.assertEqual([c.args[1].key for c in ev.call_args_list].count("ev.dns_fallback_gone"), 1)
        self.assertNotIn("tell", panel.store.snapshot())

    def test_in_telegram(self):
        self.assertEqual(notify.ENGINE_EVENTS["ev.dns_fallback_gone"], ("server", "dns_fallback_gone"))
        n = notify.Notifier.__new__(notify.Notifier)
        n.event = mock.Mock()
        n.engine_event(Msg("ev.dns_fallback_gone", addr="77.88.8.8"))
        self.assertEqual(n.event.call_args.kwargs["addr"], "77.88.8.8")
        for lang in notify.LANGS:
            self.assertIn("{addr}", notify.TEXTS[lang]["dns_fallback_gone"])

    def test_panel_says_it_at_start(self):
        with open(os.path.join(ROOT, "app", "panel.py"), encoding="utf-8") as f:
            text = f.read()
        self.assertLess(text.index("engine.notifier = notifier"), text.index("\nengine.tell()"))


# ========================================================================================== Ч1а.11: таблица соединений ядра
class ConntrackRoomTest(unittest.TestCase):
    def room(self, **files):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        for k, v in files.items():
            with open(os.path.join(d, "nf_conntrack_" + k), "w") as f:
                f.write(f"{v}\n")
        done = hostnet.conntrack_room(base=d)
        out = {}
        for k in os.listdir(d):
            with open(os.path.join(d, k)) as f:
                out[k[len("nf_conntrack_"):]] = int(f.read())
        return done, out

    def test_less_is_raised_more_is_left(self):
        self.assertEqual(self.room(max=8192, buckets=8192), (True, {"max": 65536, "buckets": 65536}))
        self.assertEqual(self.room(max=8192, buckets=262144), (True, {"max": 65536, "buckets": 262144}))
        for n in (65536, 262144):
            self.assertEqual(self.room(max=n, buckets=16384), (True, {"max": n, "buckets": 16384}))

    def test_no_table_yet(self):
        self.assertEqual(self.room(), (False, {}))              # модуль ещё не загружен: спросить в следующем проходе

    def test_not_allowed(self):
        real = open

        def deny(path, mode="r", *a, **k):
            if "w" in mode:
                raise PermissionError(path)
            return real(path, mode, *a, **k)
        with mock.patch("builtins.open", side_effect=deny):
            d = tempfile.mkdtemp()
            with real(os.path.join(d, "nf_conntrack_max"), "w") as f:
                f.write("8192")
            self.assertTrue(hostnet.conntrack_room(base=d))     # LXC: только чтение — молча и один раз

    def test_engine_until_done_then_never(self):
        e = Engine.__new__(Engine)
        e._watch_resources = mock.Mock()
        e.lock = mock.MagicMock()
        e.lock.__enter__.side_effect = RuntimeError("дальше проход не нужен")
        with mock.patch.object(hostnet, "conntrack_room", side_effect=[False, True, True]) as room:
            for dry, n in ((True, 0), (False, 1), (False, 2), (False, 2)):
                with mock.patch.object(config, "DRY_RUN", dry), self.assertRaises(RuntimeError):
                    e.reconcile()
                self.assertEqual(room.call_count, n)


if __name__ == "__main__":
    unittest.main()

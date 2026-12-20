"""1.27.0, этап 2.3, часть 2д — молчащий сервер DNS уходит в конец очереди только после проверки его самого (вариант В
владельца 2026-12-07 20:35, и у своего DNS правил). Сервер не ответил на имя (нет соединения, TLS или ответа за срок;
SERVFAIL — ответ) — в фоне контрольный «. NS» к нему одному на новом соединении, тем же путём и способом: одна проверка на
сервер и путь, не чаще SERVER_RECHECK. Не ответил — последним на этом пути, пока проверка (снова раз в SERVER_RECHECK при
именах на пути) или имя не получит от него ответ; ответил — порядок прежний (одно медленное имя очередь не трогает).
Молчат все — порядок как вписан. У своего DNS правил это заменило ENTRY_DOWN («на минуту в конец после любого имени без
ответа»). Строка на «Сервере» — dnsproxy пишет «last» в файл счётчиков, панель (dns_view → dns_last) — путь словами и
правила. Подделки сети — tests/test_v125_p31.py (Net); настоящие сокеты — DohFixTest в tests/test_doh_http.py.
python3 -m unittest tests.test_v127_p2e"""
import asyncio
import json
import os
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
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from app import config, dnsproxy, dohttp  # noqa: E402
from tests.test_v125_p31 import ENC, EXIT, FB, FB2, Net, ask, proxy, settle  # noqa: E402

A, B, C = "9.9.9.9", "8.8.8.8", "77.88.8.8"
RECHECK = 0.3                   # с: SERVER_RECHECK подделки (вместо 30)


def run(coro_fn, *a, early=None, recheck=RECHECK, again=RECHECK):
    """Сроки подделки: ENC_TIMEOUT и CHECK_TIMEOUT — ENC, повторная проверка последнего — recheck, сервера на месте после
    пройденной — again; early — CHECK_EARLY (None — проверка только после срока имени)."""
    with mock.patch.object(dnsproxy, "ENC_TIMEOUT", ENC), mock.patch.object(dnsproxy, "CHECK_TIMEOUT", ENC), \
            mock.patch.object(dnsproxy, "SERVER_RECHECK", recheck, create=True), \
            mock.patch.object(dnsproxy, "CHECK_AGAIN", again, create=True), \
            mock.patch.object(dnsproxy, "CHECK_EARLY", early, create=True):
        return asyncio.run(coro_fn(*a))


def shared(net, ups=(A, B), **cfg):
    """Прокси с общими серверами ups (шифрование DoH): у A — ответ FB, у B — FB2, у C — адрес общего."""
    net.answer.update({A: FB, B: FB2})
    return proxy(net, upstreams=list(ups), **cfg)


async def checked(p):
    """Дождаться проверок серверов (и путей)."""
    for _ in range(3):
        for st in list(getattr(p, "sstates", {}).values()):
            if st.probe is not None and not st.probe.done():
                await st.probe
        await settle(p)


def names_to(net, server, since=0):
    """Имена (не «. NS»), которые спрашивали у сервера, начиная с записи since."""
    return [n for _k, s, _m, n in net.seen[since:] if s == server and n != "."]


def checks_to(net, server, since=0):
    return [x for x in net.seen[since:] if x[1] == server and x[3] == "."]


def last(p, server, mark=0, own=False) -> bool:
    st = getattr(p, "sstates", {}).get((own, server, mark))
    return bool(st and st.last)


class SilentFirstTest(unittest.TestCase):
    """Первый молчит, второй отвечает: после проверки первого имена — сразу ко второму (раньше — каждое ждало первого)."""

    def test_silent_first_goes_last_after_its_check(self):
        net = Net()
        net.mode[A] = "syn"
        p = shared(net)

        async def go():
            r1 = await ask(p, "a.example")
            await checked(p)
            mark = len(net.seen)
            r2 = await ask(p, "b.example")
            return r1, r2, mark
        (w1, t1), (w2, t2), mark = run(go)
        self.assertEqual((w1, w2), ("fb2", "fb2"))
        self.assertGreater(t1, ENC)                     # первое имя ждало молчащий
        self.assertLess(t2, ENC / 2)                    # следующее — сразу ко второму
        self.assertEqual(names_to(net, A, mark), [])
        self.assertTrue(last(p, A))
        self.assertEqual(len(checks_to(net, A)), 1)     # одна проверка — «. NS» самому A

    def test_check_is_the_server_alone_its_way(self):
        # проверка — только этому серверу, тем же способом (DoH из настроек) и путём; на новом соединении (_CHECKING)
        net = Net()
        net.mode[A] = "rst"
        p = shared(net)
        seen = []
        orig = p._enc

        async def enc(msg, server, mark, mode):
            if dnsproxy.read_name(msg, 12) == ".":
                seen.append((server, mark, mode, dnsproxy._CHECKING.get()))
            return await orig(msg, server, mark, mode)
        p._enc = enc

        async def go():
            await ask(p, "a.example", ip="10.8.1.7")       # клиент через выход EXIT
            await checked(p)
        run(go)
        self.assertEqual(seen, [(A, EXIT, "doh", True)])
        self.assertTrue(last(p, A, EXIT))
        self.assertFalse(last(p, A, 0))                 # у другого пути — своё

    def test_plain_dns_check_tries_twice(self):
        # обычный DNS: проверка — две попытки по UDP (один потерянный пакет — ещё не «молчит»)
        net = Net()
        net.mode[A] = "drop"
        p = shared(net, encrypt="plain")

        async def go():
            await ask(p, "a.example")
            await checked(p)
        run(go)
        self.assertEqual(len(checks_to(net, A)), 2)
        self.assertTrue(last(p, A))

    def test_servfail_is_an_answer(self):
        # SERVFAIL — ответ: сервер на связи, проверки нет, порядок прежний
        net = Net()
        p = shared(net)
        orig = p._enc

        async def enc(msg, server, mark, mode):
            r = await orig(msg, server, mark, mode)
            if server == A and dnsproxy.read_name(msg, 12) != ".":
                r = r[:3] + bytes([(r[3] & 0xF0) | dnsproxy.RC_SERVFAIL]) + r[4:]
            return r
        p._enc = enc

        async def go():
            await ask(p, "a.example")
            await checked(p)
            return await ask(p, "b.example")
        self.assertEqual(run(go)[0], "fb2")
        self.assertEqual(checks_to(net, A), [])
        self.assertFalse(last(p, A))
        self.assertEqual(names_to(net, A), ["a.example.", "b.example."])

    def test_nobody_after_it_no_check(self):
        # последнему в очереди уходить некуда — его не проверяют (один сервер; второй, когда первый тоже молчит)
        net = Net()
        net.mode[A] = "syn"
        p = shared(net, ups=(A,))
        run(one_name, p)
        self.assertEqual(p.sstates, {})
        net2 = Net()
        net2.mode[B] = "syn"
        p2 = shared(net2)
        run(one_name, p2)
        self.assertNotIn((False, B, 0), p2.sstates)


async def one_name(p):
    await ask(p, "a.example")
    await checked(p)


class OneCheckTest(unittest.TestCase):
    """Одна проверка на сервер и путь, сколько бы имён ни ждали; не чаще SERVER_RECHECK."""

    def test_many_names_one_check(self):
        net = Net()
        net.mode[A] = "syn"
        p = shared(net)

        async def go():
            await asyncio.gather(*(ask(p, f"n{i}.example", f"10.8.1.{i + 10}") for i in range(30)))
            await checked(p)
        run(go)
        self.assertEqual(len(checks_to(net, A)), 1)
        self.assertEqual(p.stats.get("srv_checks"), 1)

    def test_recheck_only_while_last_and_not_too_often(self):
        net = Net()
        net.mode[A] = "syn"
        p = shared(net)

        async def go():
            await ask(p, "a.example")
            await checked(p)
            n1 = len(checks_to(net, A))
            await ask(p, "b.example")               # раньше RECHECK — новой проверки нет
            await checked(p)
            n2 = len(checks_to(net, A))
            await asyncio.sleep(RECHECK + 0.05)
            await ask(p, "c.example")               # он последним, имя на его пути — снова проверка
            await checked(p)
            return n1, n2, len(checks_to(net, A))
        self.assertEqual(run(go), (1, 1, 2))

    def test_silent_soon_after_a_passed_check(self):
        # медленное имя — проверка прошла; сразу после неё сервер замолчал: следующая проверка — через CHECK_AGAIN, а не
        # через SERVER_RECHECK (стенд части 2д, R10: имена полминуты ждали молчащий по 5 с)
        net = Net()
        net.slow[A] = {"slow.example."}
        p = shared(net)

        async def go():
            await ask(p, "slow.example")
            await checked(p)
            ok_first = last(p, A)
            net.mode[A] = "syn"
            await asyncio.sleep(0.25)
            await ask(p, "a.example")
            await checked(p)
            return ok_first, last(p, A), len(checks_to(net, A))
        self.assertEqual(run(go, recheck=30, again=0.2), (False, True, 2))


class BackTest(unittest.TestCase):
    """Ответил проверке или имени — на место сразу."""

    def test_back_by_recheck(self):
        net = Net()
        net.mode[A] = "syn"
        p = shared(net)

        async def go():
            await ask(p, "a.example")
            await checked(p)
            net.mode[A] = "ok"                      # сервер снова отвечает
            await asyncio.sleep(RECHECK + 0.05)
            r = await ask(p, "b.example")           # ответил B (A — последним), а A проверен снова
            await checked(p)
            mark = len(net.seen)
            return r, await ask(p, "c.example"), mark
        r1, r2, mark = run(go)
        self.assertEqual(r1[0], "fb2")
        self.assertEqual(r2[0], "fb")               # A снова первый
        self.assertFalse(last(p, A))
        self.assertEqual(names_to(net, A, mark), ["c.example."])
        self.assertEqual(p.stats.get("srv_back"), 1)

    def test_back_by_a_name(self):
        # A последним; B тоже замолчал — имя спросило A и получило ответ: A на месте сразу
        net = Net()
        net.mode[A] = "syn"
        p = shared(net)

        async def go():
            await ask(p, "a.example")
            await checked(p)
            net.mode[A], net.mode[B] = "ok", "syn"
            return await ask(p, "b.example")
        self.assertEqual(run(go)[0], "fb")
        self.assertFalse(last(p, A))

    def test_back_by_servfail(self):
        # SERVFAIL — тоже ответ: сервер на связи, на место
        net = Net()
        net.mode[A] = "syn"
        p = shared(net)
        orig = p._enc

        async def enc(msg, server, mark, mode):
            r = await orig(msg, server, mark, mode)
            if server == A:
                r = r[:3] + bytes([(r[3] & 0xF0) | dnsproxy.RC_SERVFAIL]) + r[4:]
            return r
        p._enc = enc

        async def go():
            await ask(p, "a.example")
            await checked(p)
            net.mode[A], net.mode[B] = "ok", "syn"
            return await ask(p, "b.example")
        self.assertEqual(run(go)[0], "SF")
        self.assertFalse(last(p, A))

    def test_answer_during_the_check_wins(self):
        # проверка не прошла, но, пока она шла, сервер ответил имени — в конец не уходит
        net = Net()
        p = shared(net)
        p.sstates = {}

        async def go():
            st = p.sstates[(False, A, 0)] = dnsproxy.ServerState()

            async def slow_fail(key, tcp):
                await asyncio.sleep(0.05)
                p._answered(key)                    # имя получило ответ от A
                return False
            p._server_check = slow_fail
            p._server_failed((False, A, 0), False)
            await st.probe
            return st.last
        self.assertFalse(run(go))


class SlowNameTest(unittest.TestCase):
    """Одно медленное имя очередь не трогает: проверка ответила — первый остаётся первым (у Б — сдвинул бы на минуту)."""

    def test_slow_name_moves_nothing(self):
        net = Net()
        net.slow[A] = {"slow.example."}
        p = shared(net)

        async def go():
            r = await ask(p, "slow.example")
            await checked(p)
            mark = len(net.seen)
            return r, await ask(p, "b.example"), mark
        r1, r2, mark = run(go)
        self.assertEqual(r1[0], "fb2")              # медленное имя ответил второй
        self.assertEqual(r2[0], "fb")               # следующее — снова первый
        self.assertFalse(last(p, A))
        self.assertEqual(len(checks_to(net, A)), 1)
        self.assertEqual(names_to(net, A, mark), ["b.example."])

    def test_stream_of_slow_names_one_check(self):
        # поток разных медленных имён — проверка одна на SERVER_RECHECK, порядок не меняется
        net = Net()
        net.slow[A] = {f"s{i}.example." for i in range(10)}
        p = shared(net)

        async def go():
            await asyncio.gather(*(ask(p, f"s{i}.example", f"10.8.1.{i + 10}") for i in range(10)))
            await checked(p)
            return await ask(p, "ok.example")
        self.assertEqual(run(go)[0], "fb")
        self.assertEqual(len(checks_to(net, A)), 1)
        self.assertFalse(last(p, A))


class EarlyCheckTest(unittest.TestCase):
    """CHECK_EARLY: шифрованный сервер не ответил имени за столько — проверка уже идёт, окно короче."""

    def test_check_starts_before_the_name_deadline(self):
        net = Net()
        net.mode[A] = "freeze"
        p = shared(net)
        started = []
        orig = p._server_failed

        def spy(key, tcp):
            started.append(time.monotonic())
            return orig(key, tcp)
        p._server_failed = spy

        async def go():
            t0 = time.monotonic()
            await ask(p, "a.example")
            await checked(p)
            return t0
        t0 = run(go, early=0.05, recheck=5)         # повторная — как у людей: дольше срока имени
        self.assertLess(started[0] - t0, ENC)       # до срока имени (ENC × 2)
        self.assertEqual(len(checks_to(net, A)), 1)
        self.assertTrue(last(p, A))

    def test_no_early_check_for_plain_or_last(self):
        net = Net()
        net.slow[B] = {"x.example."}
        p = shared(net, ups=(B,))                   # один сервер — уходить некуда

        async def go():
            await ask(p, "x.example")
            await checked(p)
        run(go, early=0.01)
        self.assertEqual(p.sstates, {})             # «. NS» к B — только проверка пути (П31): имя без ответа
        self.assertIsNone(p.stats.get("srv_checks"))


class AllSilentTest(unittest.TestCase):
    """Молчат все — порядок как вписан (последние между собой — как вписаны)."""

    def test_order_as_written(self):
        net = Net()
        p = shared(net, ups=(A, B, C))
        for s in (A, B):
            st = p.sstates[(False, s, 0)] = dnsproxy.ServerState()
            st.last = True
        self.assertEqual(p._order(0, ()), [C, A, B])
        p.sstates[(False, C, 0)] = dnsproxy.ServerState()
        p.sstates[(False, C, 0)].last = True
        self.assertEqual(p._order(0, ()), [A, B, C])
        self.assertEqual(p._order(EXIT, ()), [A, B, C])     # на другом пути — своё


class EachPathTest(unittest.TestCase):
    """Путь у каждого сервера (each): тем же правилом, состояние — у сервера на его пути."""

    def test_legs_reordered(self):
        net = Net()
        net.mode[A] = "syn"
        net.answer.update({A: FB, B: FB2})
        p = proxy(net, upstreams=[A, B],
                  routes={"10.8.1.5": {"mark": 0, "tcp": False, "each": [[A, 0, False], [B, EXIT, False]]}})

        async def go():
            await ask(p, "a.example")
            await checked(p)
            mark = len(net.seen)
            r = await ask(p, "b.example")
            return r, mark
        (w, t), mark = run(go)
        self.assertEqual(w, "fb2")
        self.assertLess(t, ENC / 2)
        self.assertEqual([(s, m) for _k, s, m, n in net.seen[mark:] if n == "b.example."], [(B, EXIT)])
        self.assertTrue(last(p, A, 0))
        self.assertEqual(p._order_legs(((A, 0, False), (B, EXIT, False))), ((B, EXIT, False), (A, 0, False)))


class OwnDnsTest(unittest.TestCase):
    """Свой DNS правила: тот же механизм вместо ENTRY_DOWN; запись проверяется как вписана."""

    def own(self, net, entries):
        d = tempfile.mkdtemp()
        lst = os.path.join(d, "l.txt")
        with open(lst, "w") as f:
            f.write("site.example\n")
        return proxy(net, dom={"lists": {"l": lst}, "clients": {},
                               "policies": {"p_global": [[["l"], {"mark": 0, "tcp": False}, entries]]}})

    def test_silent_entry_last_after_its_check(self):
        net = Net()
        e1, e2 = "tls://dns.one#192.0.2.1", "198.51.100.2"
        net.mode["192.0.2.1"] = "hello"
        p = self.own(net, [e1, e2])
        kinds = []
        orig = p._enc

        async def enc(msg, server, mark, mode):
            if dnsproxy.read_name(msg, 12) == ".":
                kinds.append((server, mode))
            return await orig(msg, server.split("#")[-1] if "#" in server else server, mark, mode)
        p._enc = enc

        async def go():
            await ask(p, "site.example")
            await checked(p)
            mark = len(net.seen)
            return await ask(p, "x.site.example"), mark
        (w, t), mark = run(go)
        self.assertEqual(kinds, [(e1, "dot")])          # как вписана: DoT
        self.assertTrue(last(p, e1, 0, own=True))
        self.assertLess(t, ENC / 2)
        self.assertEqual([s for _k, s, _m, n in net.seen[mark:] if n != "."], [e2])
        self.assertFalse(hasattr(dnsproxy, "ENTRY_DOWN"))

    def test_one_slow_name_keeps_the_entry_first(self):
        # раньше (ENTRY_DOWN) одно медленное имя ставило запись последней на минуту
        net = Net()
        e1, e2 = "198.51.100.1", "198.51.100.2"
        net.slow[e1] = {"slow.site.example."}
        p = self.own(net, [e1, e2])

        async def go():
            await ask(p, "slow.site.example")
            await checked(p)
            mark = len(net.seen)
            await ask(p, "x.site.example")
            return mark
        mark = run(go)
        self.assertFalse(last(p, e1, 0, own=True))
        self.assertEqual([s for _k, s, _m, n in net.seen[mark:] if n != "."], [e1])

    def test_h3_entry_check_in_its_own_threads(self):
        # запись h3:// проверяется на своём новом соединении в своих потоках (run_h3 own=True) и в срок проверки
        net = Net()
        p = self.own(net, ["h3://dns.one/dns-query#192.0.2.1", "198.51.100.2"])
        calls = []

        async def fake_run_h3(pool, msg, host, path, timeout, own=False, wait=None):
            calls.append((own, timeout, dnsproxy.read_name(msg, 12)))
            raise dohttp.DohError("HTTP/3: silent")
        del p._h3                                   # настоящий _h3 с поддельным run_h3
        with mock.patch.object(dohttp, "run_h3", fake_run_h3), mock.patch.object(dohttp, "h3_supported", lambda: True):
            async def go():
                await ask(p, "site.example")
                await checked(p)
            run(go)
        self.assertEqual(calls, [(False, ENC, "site.example."), (True, ENC, ".")])
        self.assertTrue(last(p, "h3://dns.one/dns-query#192.0.2.1", 0, own=True))

    def test_h3_once_ends_by_its_deadline(self):
        # H3Pool.once: соединение и запрос — до одного срока, соединение закрывается (поток не висит после проверки)
        made = []

        class Conn:
            def __init__(self, sock, ip, port, name, cafile, deadline):
                self.deadline = deadline
                made.append(self)

            def query(self, msg, host, path, deadline):
                time.sleep(max(0.0, deadline - time.monotonic()))
                raise TimeoutError("HTTP/3: timeout")

            def close(self):
                self.closed = True
        pool = dohttp.H3Pool(lambda: None, "192.0.2.1", 443, "dns.one", 2, 50)
        t0 = time.monotonic()
        with mock.patch.object(dohttp, "H3Conn", Conn), self.assertRaises(TimeoutError):
            pool.once(b"x", "dns.one", "/dns-query", 0.2)
        self.assertLess(time.monotonic() - t0, 0.5)
        self.assertTrue(made[0].closed)
        self.assertLessEqual(made[0].deadline, t0 + 0.25)
        self.assertEqual(pool.free, [])

    def test_own_check_threads_apart(self):
        async def go():
            pool = types.SimpleNamespace(once=lambda *a: ("once", threading.current_thread().name),
                                         query=lambda *a: ("query", threading.current_thread().name))
            return (await dohttp.run_h3(pool, b"x", "h", "/p", 1.0, own=True),
                    await dohttp.run_h3(pool, b"x", "h", "/p", 1.0))
        own, common = asyncio.run(go())
        self.assertEqual(own[0], "once")            # своё новое соединение, мимо пула
        self.assertTrue(own[1].startswith("doh3-check"), own)
        self.assertEqual(common[0], "query")
        self.assertTrue(common[1].startswith("doh3_"), common)


class SighupTest(unittest.TestCase):
    """SIGHUP: новые общие серверы или шифрование — их состояние сброшено; записи своего DNS — только ушедшие из правил."""

    def test_reset(self):
        net = Net()
        p = OwnDnsTest().own(net, ["198.51.100.1", "198.51.100.2"])
        for k in ((False, A, 0), (True, "198.51.100.1", 0), (True, "192.0.2.9", 0)):
            p.sstates[k] = dnsproxy.ServerState()
            p.sstates[k].last = True
        p.load()                                    # те же настройки
        self.assertEqual(set(p.sstates), {(False, A, 0), (True, "198.51.100.1", 0)})
        cfg = dict(p.cfg, upstreams=[B])
        with open(p.conf_path, "w") as f:
            json.dump(cfg, f)
        p.load()
        self.assertEqual(set(p.sstates), {(True, "198.51.100.1", 0)})
        with open(p.conf_path, "w") as f:
            json.dump(dict(cfg, encrypt="dot"), f)
        p.sstates[(False, B, 0)] = dnsproxy.ServerState()
        p.load()
        self.assertNotIn((False, B, 0), p.sstates)


class LastViewTest(unittest.TestCase):
    """Файл счётчиков (last) и строка на «Сервере» (dns_view → dns_last)."""

    def test_only_moved_and_fresh(self):
        net = Net()
        p = shared(net, ups=(A, B))
        now = time.monotonic()
        st = p.sstates[(False, A, 0)] = dnsproxy.ServerState()
        st.last, st.since, st.checked = True, time.time() - 100, now
        self.assertEqual(p._last_view(), [[False, A, 0, st.since]])
        p.sstates[(False, B, 0)] = dnsproxy.ServerState()
        p.sstates[(False, B, 0)].last = True       # молчат все — порядок как вписан, строки нет
        self.assertEqual(p._last_view(), [])
        del p.sstates[(False, B, 0)]
        st.checked = now - dnsproxy.LAST_FRESH - 1  # путь, где давно не спрашивали
        self.assertEqual(p._last_view(), [])
        st.checked = now
        st2 = p.sstates[(False, B, 0)] = dnsproxy.ServerState()
        st2.last, st2.checked = True, now          # B — последний в списке: раньше него никто не отвечает за него
        self.assertEqual([x[1] for x in p._last_view()], [])

    def view(self, raw, st):
        from app.engine import Engine
        from app.engine import dns as edns
        e = Engine.__new__(Engine)
        e.dns_state = {"state": "on", "listen": "10.8.1.1", "encrypt": "doh"}
        e.dns = types.SimpleNamespace(proc=types.SimpleNamespace(pid=4242))
        e.store = types.SimpleNamespace(snapshot=lambda: st)
        e._addr_live = {1: {"ip": "198.51.100.7"}}
        e.clients = [{"public_key": "PK1", "name": "Ann"}]
        path = os.path.join(tempfile.mkdtemp(), "dns-stats.json")
        with open(path, "w") as f:
            json.dump({"pid": 4242, "at": time.time(), "last": raw}, f)
        with mock.patch.object(edns, "DNS_STATS", path), mock.patch.object(config, "DRY_RUN", False):
            return e.dns_view()

    def test_engine_lines(self):
        old, now = time.time() - 600, time.time()
        st = {"upstreams": [{"num": 1, "name": "Finland", "id": "u1"}],
              "routing": {"rules": [{"lists": ["ru"], "comment": "", "outbound": "direct", "dns": ["tls://dns.one", C]},
                                    {"lists": ["cn"], "comment": "China", "outbound": "up:u1", "dns": ["tls://dns.one"],
                                     "enabled": False}]},
              "clients": {"PK1": {"rules_mode": "custom", "rules": [{"lists": ["ir"], "comment": "Iran", "outbound": "direct",
                                                                    "dns": ["tls://dns.one"]}]}}}
        raw = [[False, A, 0, old], [False, A, 0x2001, old], [False, B, 0x2101, old], [False, C, 0, now],
               [False, C, 0x20FF, old], [True, "tls://dns.one#192.0.2.1", 0, old], ["bad"]]
        v = self.view(raw, st)
        lines = {(x["own"], x["server"]): x for x in v["dns_last"]}
        self.assertEqual(lines[(False, A)]["paths"], [{"via": "direct"}, {"via": "exit", "name": "Finland"}])
        self.assertEqual(lines[(False, B)]["paths"], [{"via": "addr", "ip": "198.51.100.7"}])
        self.assertNotIn((False, C), lines)         # меньше DNS_LAST_SHOW и путь, которого нет
        own = lines[(True, "tls://dns.one")]
        self.assertEqual(own["paths"], [{"via": "direct"}])
        self.assertEqual(own["rules"], [{"lists": ["ru"], "comment": "", "outbound": "direct"},
                                        {"lists": ["ir"], "comment": "Iran", "outbound": "direct", "client": "Ann"}])
        self.assertNotIn("dns_last", self.view([], st))

    def test_stats_file_from_the_program(self):
        net = Net()
        net.mode[A] = "syn"
        p = shared(net)

        async def go():
            await ask(p, "a.example")
            await checked(p)
            p.stats_loop()
        run(go)
        with open(p.cfg["stats"]) as f:
            s = json.load(f)
        self.assertEqual([x[:3] for x in s["last"]], [[False, A, 0]])
        self.assertEqual((s.get("srv_checks"), s.get("srv_failed"), s.get("srv_last")), (1, 1, 1))


class TextsTest(unittest.TestCase):
    """Строка на «Сервере» — ×4 языка, в окне DNS на сервере (server.js)."""

    def test_keys_and_drawing(self):
        root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "app", "static")
        with open(os.path.join(root, "i18n.js"), encoding="utf-8") as f:
            i18n = f.read()
        for k in ("srv.pdns_last", "srv.pdns_last_own", "srv.pdns_rule", "srv.pdns_via_direct", "srv.pdns_via_addr",
                  "srv.pdns_via_exit"):
            self.assertEqual(i18n.count(f'"{k}"'), 4, k)
        with open(os.path.join(root, "js", "server.js"), encoding="utf-8") as f:
            js = f.read()
        self.assertIn("(d.dns_last || []).map(pdnsLastLine)", js)


if __name__ == "__main__":
    unittest.main()

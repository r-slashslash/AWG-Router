"""1.27.0, «Решения Ю», часть 2: серверы DNS. У имени сервиса два адреса — молчит первый, отвечает второй (Ю2.02); молчащий DNS самого
сервера держит проход не дольше трёх секунд, сколько бы правил ни было (Ю2.04); два вписанных адреса одного сервиса видны порознь
(Ю2.05); молчащий сервер без шифрования не съедает все места (Ю2.07); время — только путями, которыми сейчас ходят (Ю2.08), и без
рукопожатия (Ю2.12); сервер, который отказывает этому пути во всём, — в конец очереди, а запрет фильтра рекламы остаётся запретом
(Ю2.09). И охрана, которой не было (Ю2.11). Каждая защита проверена ломкой (скрипт вне репозитория)."""
import asyncio
import json
import os
import re
import socket
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_v127_dns as td  # noqa: E402
from app import config, dnsaddr, dnsproxy  # noqa: E402
from app.engine import dns as edns  # noqa: E402
from test_v115 import a_reply  # noqa: E402
from test_v125_p31 import EXIT, FB, SHARED, Net, ask, proxy, run  # noqa: E402
from test_v125_p31d import reload  # noqa: E402

ONE = "https://dns.one/dns-query"
A1, A2 = ONE + "#192.0.2.1", ONE + "#192.0.2.2"
APP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "app")


def refusing(net, *servers, names=("*",)):
    """Серверы отвечают отказом (REFUSED): «*» — на всё, «.» — и на контрольный запрос, имя — только на него."""
    def wrap(fn, i):
        async def f(*a):
            r = await fn(*a)
            name = dnsproxy.read_name(a[0], 12)
            if r and a[i] in servers and ("*" in names or name in names):
                r = dnsproxy.error_reply(a[0], dnsproxy.parse_query(a[0]), dnsproxy.RC_REFUSED)
            return r
        return f
    net.enc, net.udp = wrap(net.enc, 1), wrap(net.udp, 1)
    return net


def names_seen(net, server):
    return [x[3] for x in net.seen if x[1] == server and x[3] != "."]


class Names(td.Base):
    def setUp(self):
        super().setUp()
        d = tempfile.mkdtemp()
        self.f = os.path.join(d, "dns-names.json")
        for p in (mock.patch.object(edns, "DNS_NAMES", self.f), mock.patch.object(config, "DRY_RUN", False)):
            p.start()
            self.addCleanup(p.stop)

    def dns(self, **ips):
        def f(h, *a, **k):
            if h not in ips:
                raise socket.gaierror(-2, "no name")
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in ips[h].split()]
        return mock.patch.object(dnsaddr.socket, "getaddrinfo", side_effect=f)


class TwoAddressesTest(Names):
    """Ю2.02."""

    def test_the_spare_goes_last(self):
        e = td.engine()
        st = td.state("direct", servers=(ONE, "tls://two.test", "9.9.9.9", "tls://three.test#192.0.2.33"))
        with self.dns(**{"dns.one": "192.0.2.2 192.0.2.1 192.0.2.3", "two.test": "198.51.100.5", "three.test": "192.0.2.34 192.0.2.35"}):
            got = e.dns_servers(st)
        self.assertEqual(got, [A1, "tls://two.test#198.51.100.5", "9.9.9.9", "tls://three.test#192.0.2.33", A2])      # вписанный руками — один
        with open(self.f) as f:
            self.assertEqual(json.load(f), {"dns.one": ["192.0.2.1", "192.0.2.2"], "two.test": ["198.51.100.5"]})
        with self.dns():                                        # после перезагрузки резолвер молчит — оба с диска
            self.assertEqual(td.engine().dns_servers(st), got)
        with self.dns(**{"dns.one": "192.0.2.2 192.0.2.3 192.0.2.4"}):          # прежние, что есть и сейчас, остаются
            self.assertEqual(td.engine().dns_servers(td.state(servers=(ONE,))), [A2, ONE + "#192.0.2.3"])

    def test_own_dns_of_a_rule(self):
        with self.dns(**{"dns.one": "192.0.2.1 192.0.2.2"}):
            self.assertEqual(td.engine().dns_entries([ONE, "9.9.9.9"]), [A1, "9.9.9.9", A2])
            self.assertEqual(td.engine().dns_entries([ONE], direct=False), [ONE])       # через выход ищет программа: мимо выхода — никогда

    def test_not_an_address_of_a_service(self):
        with self.dns(**{"dns.one": "0.0.0.0 127.0.0.1 224.0.0.1 192.0.2.9", "two.test": "127.0.0.1"}):
            self.assertEqual(dnsaddr.lookup(["dns.one", "two.test"]), {"dns.one": ["192.0.2.9"]})

    def test_the_old_file_is_not_an_error(self):
        with open(self.f, "w") as f:
            json.dump({"dns.one": "192.0.2.1"}, f)
        with self.dns():
            self.assertEqual(td.engine().dns_servers(td.state(servers=(ONE,))), [ONE])

    def test_the_save_asks_both(self):
        e = td.engine()
        e.target = mock.Mock()
        no, yes = ({"mode": "doh", "enc": x, "plain": False, "cert": not x} for x in (False, True))
        e.target.ns.return_value = mock.Mock(stdout=json.dumps({A1: no, "9.9.9.9": yes, A2: yes}))
        with self.dns(**{"dns.one": "192.0.2.1 192.0.2.2"}):
            got = e.dns_probe([ONE, "9.9.9.9"], "doh")
        self.assertEqual(json.loads(e.target.ns.call_args[1]["input"])["servers"], [A1, "9.9.9.9", A2])
        self.assertEqual(got, {ONE: yes, "9.9.9.9": yes})
        e.target.ns.return_value = mock.Mock(stdout=json.dumps({A1: yes, A2: no}))
        with self.dns(**{"dns.one": "192.0.2.1 192.0.2.2"}):
            self.assertEqual(e.dns_probe([ONE], "doh"), {ONE: yes})

    def test_the_silent_one_goes_last(self):
        net = Net()
        net.mode = {A1: "syn"}
        p = proxy(net, upstreams=[A1, A2], shown={A1: ONE, A2: ONE})

        async def go():
            first = (await ask(p, "a.example"))[0]
            await p.sstates[(False, A1, 0)].probe
            return first, [(await ask(p, f"n{i}.example"))[0] for i in range(3)], p._times_view(), p._last_view()
        first, rest, times, last = run(go)
        self.assertEqual([first, *rest], ["shared"] * 4)
        self.assertEqual(names_seen(net, A1), ["a.example."])
        self.assertEqual(([x[:2] for x in times], times[0][3], last), ([[ONE, 0]], False, []))       # сервер отвечает: строка одна и не «не отвечает»

    def test_both_silent(self):
        net = Net()
        net.mode = {A1: "rst", A2: "rst"}
        p = proxy(net, upstreams=[A1, "9.9.9.9", A2], shown={A1: ONE, A2: ONE}, encrypt="plain")

        async def go():
            for e in (A1, A2):
                p.sstates[(False, e, 0)] = dnsproxy.ServerState()
                p.sstates[(False, e, 0)].last, p.sstates[(False, e, 0)].checked = True, time.monotonic()
            return (await ask(p, "a.example"))[0], p._times_view(), p._last_view()
        got, times, last = run(go)
        self.assertEqual((got, [x[0] for x in times], times[0][3], times[1][3]), ("shared", [ONE, "9.9.9.9"], True, False))
        self.assertEqual([x[:3] for x in last], [[False, ONE, 0]])

    def test_the_watched_tab_asks_the_living_address(self):
        """Имён нет, вкладку смотрят: первый адрес молчит — спрашивается второй, а не «не отвечает»."""
        net = Net()
        net.mode = {A1: "rst"}
        p = proxy(net, upstreams=[A1, A2], shown={A1: ONE, A2: ONE})
        run(p._times_ask)
        self.assertEqual([(x[0], x[3]) for x in p._times_view()], [(ONE, False)])
        self.assertIsNotNone(p._times_view()[0][2])

    def test_a_spare_address_more_is_the_same_server(self):
        p = proxy(Net(), upstreams=[A1], shown={A1: ONE})
        run(lambda: ask(p, "a.example"))
        reload(p, upstreams=[A1, A2], shown={A1: ONE, A2: ONE})
        self.assertTrue(p.cache)


class DeadResolverTest(Names):
    """Ю2.04: DNS самого сервера молчит — сразу после перезагрузки."""

    def test_the_pass_waits_once(self):
        e = td.engine()
        e.trigger = mock.Mock()
        go = threading.Event()

        def f(h, *a, **k):
            go.wait(5)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.7", 0))]
        with mock.patch.object(dnsaddr.socket, "getaddrinfo", side_effect=f), mock.patch.object(dnsaddr, "LOOKUP_TIMEOUT", 0.4):
            t0 = time.monotonic()
            for i in range(8):                                  # восемь правил, у каждого свой DNS по имени
                self.assertEqual(e.dns_entries([f"tls://n{i}.test"]), [f"tls://n{i}.test"])
            self.assertLess(time.monotonic() - t0, 1.2)         # было 0,4 с на каждое
            t0 = time.monotonic()
            self.assertEqual(e.dns_lookup(["save.test"], fresh=True), {})       # сохранение в панели ждёт своё
            self.assertGreater(time.monotonic() - t0, 0.3)
            go.set()                                            # резолвер ожил: ответы пришли позже срока
            for _ in range(100):
                if e.trigger.call_count >= 9:
                    break
                time.sleep(0.02)
            self.assertEqual(e.dns_entries(["tls://n3.test"]), ["tls://n3.test#192.0.2.7"])     # и ждать следующей попытки (минуту) не надо

    def test_a_working_resolver_finds_all(self):
        with self.dns(**{f"n{i}.test": f"192.0.2.{i + 1}" for i in range(8)}):
            e = td.engine()
            self.assertEqual([e.dns_entries([f"tls://n{i}.test"])[0] for i in range(8)], [f"tls://n{i}.test#192.0.2.{i + 1}" for i in range(8)])


class RowsTest(unittest.TestCase):
    """Ю2.05, Ю2.08, Ю2.11: строки серверов на «Сервере»."""

    def test_two_addresses_by_hand_are_two_servers(self):
        net = Net()
        net.mode = {A2: "rst"}
        p = proxy(net, upstreams=[A1, A2], shown={})

        async def go():
            await ask(p, "a.example")
            await p._times_ask()
        run(go)
        self.assertEqual([(x[0], x[2] is not None, x[3]) for x in p._times_view()], [(A1, True, False), (A2, False, True)])

    def test_who_wrote_the_address(self):
        st = td.state("direct", servers=(ONE, "tls://two.test#192.0.2.5"))
        st["routing"]["rules"] = [{"lists": ["g"], "outbound": "direct", "dns": ["tls://own.test#192.0.2.6"]}]
        used = [A1, "tls://two.test#192.0.2.5", A2, "tls://own.test#192.0.2.6", "tls://found.test#192.0.2.7", "9.9.9.9"]
        self.assertEqual(td.engine().dns_shown(st, used), {A1: ONE, A2: ONE, "tls://found.test#192.0.2.7": "tls://found.test"})

    def test_no_word_from_the_panel_about_it(self):
        """Настройки, записанные до этой правки (поля shown нет): без адреса, как было."""
        self.assertEqual(dnsproxy.shown_as({}, A1), ONE)
        self.assertEqual(dnsproxy.shown_as({"shown": {}}, A1), A1)

    def test_the_way_of_a_switched_off_server_is_forgotten(self):
        """Ю2.08: выключили WireGuard с его выходом — его путём время больше не спрашивается."""
        ex = {"mark": EXIT, "tcp": False}
        cfg = {"client_nets": ["10.8.1.0/24", "10.8.2.0/24"], "default": None, "routes": {}, "dom": {},
               "nets": {"10.8.2.0/24": {"route": ex, "policy": "p_global"}}}
        net = Net()
        p = proxy(net, **cfg)
        run(p._times_ask)
        self.assertEqual({x[2] for x in net.seen}, {EXIT})
        with mock.patch.object(p, "_reset") as full:
            reload(p, client_nets=["10.8.1.0/24"], nets={})
        self.assertFalse(full.called)                           # перечитывание — лёгкое: соединения и кэш остальных целы
        self.assertEqual((p.ways, p.times), ({}, {}))
        net.seen.clear()
        run(p._times_ask)
        self.assertEqual(net.seen, [])

    def test_a_rule_with_its_own_dns_is_not_a_way(self):
        """Ю2.11, d12: правило со своим DNS к общим серверам не ходит — его выходом их и не спрашивать."""
        ex = {"mark": EXIT, "tcp": False}
        for dns, want in ((["8.8.8.8"], {}), ([], {"1.1.1.1": {(EXIT, False): 0}})):
            cfg = {"upstreams": ["1.1.1.1"], "default": None, "dom": {"policies": {"p_global": [[["l1"], ex, dns]]}}}
            self.assertEqual(dnsproxy.Proxy._plan_ways(cfg), want)

    def test_checks_and_second_attempts_are_not_a_time(self):
        """Ю2.11, d26."""
        for flag in (dnsproxy._CHECKING, dnsproxy._FRESH):
            p = proxy(Net())

            async def go(p=p, flag=flag):
                flag.set(True)
                q = dnsproxy.check_query()
                return await p._ask(q, dnsproxy.parse_query(q), 0, False, (), "1.1.1.1")
            self.assertIsNotNone(run(go))
            self.assertFalse(p.times.get(("1.1.1.1", 0)) and p.times[("1.1.1.1", 0)].last)

    def test_the_save_never_asks_a_name_unencrypted(self):
        """Ю2.11, d24."""
        asked = []

        async def udp(self, msg, server, mark):
            asked.append(server)

        async def enc(self, msg, server, mark, mode):
            raise ConnectionResetError
        with mock.patch.object(dnsproxy.Proxy, "_udp", udp), mock.patch.object(dnsproxy.Proxy, "_enc", enc):
            got = asyncio.run(dnsproxy.probe([A1, "9.9.9.9"], "doh"))
        self.assertEqual(asked, ["9.9.9.9"])
        self.assertEqual((got[A1]["plain"], got[A1]["enc"]), (False, False))


class HandshakeTest(unittest.TestCase):
    """Ю2.12: «131 мс» у первого и «43 мс» у второго — одинаковые серверы."""

    def pool(self, p, opened, delay=0.05):
        """Настоящий пул соединений: открыть — три дороги, спросить — одна."""
        class Conn:
            reusable, used = True, 0.0
            reader = types.SimpleNamespace(at_eof=lambda: False)

            def close(self):
                pass

        async def open_conn():
            opened.append(1)
            await asyncio.sleep(3 * delay)
            c = Conn()
            c.used = time.monotonic()
            return c
        pools = {}

        async def enc(msg, server, mark, mode):
            async def fn(c):
                await asyncio.sleep(delay)
                return a_reply(msg, [SHARED])
            return await pools.setdefault(server, dnsproxy.Pool(open_conn)).run(fn)
        p._enc = enc
        return pools

    def test_the_first_name_on_a_connection(self):
        p, opened = proxy(Net(), upstreams=["1.1.1.1"]), []

        async def go():
            pools = self.pool(p, opened)
            for i in range(4):
                await ask(p, f"n{i}.example")
                for c in pools["1.1.1.1"].idle:
                    c.used = -1e9                               # следующая страница — через минуту: соединение закрыто
            t = p.times[("1.1.1.1", 0)]
            alone = t.ms(), t.ok_at > t.fail_at
            await p._times_ask()                                # вкладку смотрят: времени нет — программа спросит сама
            return alone, t.ms()
        with mock.patch.object(dnsproxy, "ENC_TIMEOUT", 5):
            alone, ms = asyncio.run(go())
        self.assertEqual((alone, len(opened)), ((None, True), 5))
        self.assertLess(ms, 100)                                # одна дорога, а не четыре
        self.assertGreater(ms, 40)

    def test_a_connection_that_broke(self):
        """Старое соединение сервер уже закрыл: вопрос повторён на новом — и это не время ответа."""
        p, opened = proxy(Net(), upstreams=["1.1.1.1"]), []

        async def go():
            pools = self.pool(p, opened)
            await ask(p, "a.example")
            c = pools["1.1.1.1"].idle[0]
            real, broke = dnsproxy.Pool._use, []

            async def use(pool, fn):
                async def once(conn):
                    if conn is c and not broke:
                        broke.append(1)
                        raise ConnectionResetError
                    return await fn(conn)
                return await real(pool, once)
            with mock.patch.object(dnsproxy.Pool, "_use", use):
                self.assertEqual((await ask(p, "b.example"))[0], "shared")
            return p.times[("1.1.1.1", 0)].ms()
        with mock.patch.object(dnsproxy, "ENC_TIMEOUT", 5):
            self.assertIsNone(asyncio.run(go()))
        self.assertEqual(len(opened), 2)


class SeatsTest(unittest.TestCase):
    """Ю2.07: без шифрования, первый сервер замолчал, 200 имён в секунду."""

    def test_the_silent_server_does_not_hold_every_seat(self):
        self.assertLess(dnsproxy.PLAIN_SEATS * 2, dnsproxy.MAX_INFLIGHT)
        net = Net()
        net.mode = {"1.1.1.1": "drop"}
        p = proxy(net, upstreams=["1.1.1.1", "9.9.9.9"], encrypt="plain", client_nets=["10.8.1.0/24"])

        async def go():
            tasks = []
            for i in range(700):                                # больше, чем MAX_INFLIGHT, от сорока клиентов
                tasks.append(asyncio.ensure_future(ask(p, f"n{i}.example", f"10.8.1.{i % 40 + 20}")))
                if i % 25 == 24:
                    await asyncio.sleep(0.02)
            return [w for w, _ in await asyncio.gather(*tasks)]
        with mock.patch("test_v125_p31.UDP", 1.5), mock.patch.object(dnsproxy, "QUEUE_WAIT", 0.1):
            got = asyncio.run(go())
        self.assertEqual(got.count("shared"), 700)


class RefusedTest(unittest.TestCase):
    """Ю2.09: первым — DNS провайдера, он служит только своей сети."""

    P, Q = "77.88.8.8", "9.9.9.9"

    def go(self, net, names, ip="10.8.1.7", **cfg):
        p = proxy(net, upstreams=[self.P, self.Q], encrypt="plain", **cfg)

        async def f():
            return [(await ask(p, n, ip))[0] for n in names]
        return p, run(f)

    def test_refuses_everything(self):
        net = refusing(Net(), self.P)
        p, got = self.go(net, ["a.example", "b.example", "c.example"])
        self.assertEqual(got, ["shared"] * 3)                   # и у самого первого имени
        self.assertEqual(names_seen(net, self.P), ["a.example."])
        self.assertEqual(p._order(EXIT, ()), [self.Q, self.P])
        self.assertEqual(p._order(0, ()), [self.P, self.Q])     # путь «напрямую» — своей сети — он обслуживает
        self.assertEqual([[*x[:3], *x[4:]] for x in p._last_view()], [[False, self.P, EXIT, True]])

    def test_a_filter_keeps_its_ban(self):
        """Фильтр рекламы отказывает имени, а на остальное отвечает: запрет не обходить."""
        net = refusing(Net(), self.P, names=("ads.example.",))
        p, got = self.go(net, ["ads.example", "ads.example", "a.example", "ads.example", "b.example"])
        self.assertEqual(got, ["rc5", "rc5", "shared", "rc5", "shared"])
        self.assertEqual(names_seen(net, self.Q), [])
        self.assertEqual(len(net.checks(self.P)), 1)            # спросили контрольным один раз — и помним
        self.assertEqual(p._order(EXIT, ()), [self.P, self.Q])

    def test_names_were_answered_a_minute_ago(self):
        """Отвечал именам и начал отказывать и контрольному («. NS» некоторые запрещают нарочно): служит."""
        net = refusing(Net(), self.P, names=(".", "ads.example."))
        _, got = self.go(net, ["a.example", "ads.example", "b.example"])
        self.assertEqual(got, ["shared", "rc5", "shared"])
        self.assertEqual((net.checks(self.P), names_seen(net, self.Q)), ([], []))

    def test_it_serves_again(self):
        net = refusing(Net(), self.P)
        p, _ = self.go(net, ["a.example"])
        st = p.sstates[(False, self.P, EXIT)]

        async def later(n):
            st.checked = -1e9
            await ask(p, n, "10.8.1.7")
            await st.probe
            return st.last, st.refuses
        self.assertEqual(run(lambda: later("b.example")), (True, True))         # отказывает по-прежнему — на месте в конце
        clean = Net()
        p._udp = clean.udp
        self.assertEqual(run(lambda: later("c.example")), (False, False))
        self.assertEqual(p._order(EXIT, ()), [self.P, self.Q])

    def test_it_falls_silent(self):
        net = refusing(Net(), self.P)
        p, _ = self.go(net, ["a.example"])
        net.mode = {self.P: "drop"}
        st = p.sstates[(False, self.P, EXIT)]

        async def later():
            st.checked = -1e9
            await ask(p, "b.example", "10.8.1.7")
            await st.probe
        run(later)
        self.assertEqual((st.last, st.refuses), (True, False))  # «отказывает» → «не отвечает»

    def test_the_only_or_all_of_them(self):
        net = refusing(Net(), self.P, self.Q)
        _, got = self.go(net, ["a.example", "b.example"])
        self.assertEqual(got, ["rc5", "rc5"])                   # отказ, а не «сбой»
        net = refusing(Net(), self.P)
        net.mode = {self.Q: "drop"}
        self.assertEqual(self.go(net, ["a.example"])[1], ["rc5"])       # следующий молчит — тоже отказ: он хотя бы ответ
        net = refusing(Net(), "1.1.1.1")
        p = proxy(net, encrypt="plain")
        self.assertEqual(run(lambda: ask(p, "a.example"))[0], "rc5")
        self.assertEqual(net.checks(), [])                      # следующего нет — и проверять незачем

    def test_own_dns_of_a_rule_too(self):
        net = refusing(Net(), self.P)
        net.answer = {self.Q: FB}
        dom = lambda p: {"lists": p, "policies": {"p_global": [[["l1"], {"mark": EXIT, "tcp": False}, [self.P, self.Q]]]}, "clients": {}}  # noqa: E731
        p = proxy(net, encrypt="plain")
        reload(p, dom=dom(p.cfg["dom"]["lists"]))
        self.assertEqual(run(lambda: ask(p, "youtube.com"))[0], "fb")

    def test_the_row_says_so(self):
        net = refusing(Net(), "1.1.1.1")
        p = proxy(net, upstreams=["1.1.1.1", self.Q], encrypt="plain")
        run(lambda: ask(p, "a.example"))
        self.assertEqual(p._times_view()[0][3:], [True, True])
        e = td.engine()
        rows, down = e._dns_times(p._times_view())
        self.assertEqual((rows[0], down), ({"server": "1.1.1.1", "down": True, "refuses": True}, {("1.1.1.1", 0)}))
        e.store = mock.Mock(snapshot=lambda: {"upstreams": [{"num": 1, "name": "NL"}]})
        old = time.time() - 100
        last = e._dns_last([[False, "1.1.1.1", 0x2001, old, True], [False, "1.1.1.1", 0, old]])
        self.assertEqual(last, [{"own": False, "server": "1.1.1.1", "refuses": True, "paths": [{"via": "exit", "name": "NL"}]},
                                {"own": False, "server": "1.1.1.1", "paths": [{"via": "direct"}]}])
        with open(os.path.join(APP, "static", "i18n.js"), encoding="utf-8") as f:
            js = f.read()
        for k in ("srv.dns_refuses", "srv.pdns_last_no"):
            self.assertEqual(len(re.findall(rf'"{re.escape(k)}": "', js)), 4)
        with open(os.path.join(APP, "static", "js", "server.js"), encoding="utf-8") as f:
            self.assertIn('x.refuses ? t("srv.dns_refuses") : x.down', f.read())


if __name__ == "__main__":
    unittest.main()

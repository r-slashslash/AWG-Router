"""1.25.0, исправления по независимой проверке П31 (коды находок — Д): застрявший номер дескриптора (Д10), одинаковые
запросы в пути (Д1) и пробелы тестов П31, которые нашла проверка (её поломки M41, M34, M39). «Фильтр по DNS» (Д2) и запасной
DNS для «Напрямую» (Д6–Д8, M8, M38) убраны в 1.27.0 (этап 2.3, часть 2) — их тесты ушли вместе с ними.
Подделки сети — Net из test_v125_p31; Д10 — настоящий TLS и настоящий пул соединений.
python3 -m unittest tests.test_v125_p31d"""
import asyncio
import json
import os
import socket
import ssl
import struct
import sys
import tempfile
import time
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from app import dnsproxy  # noqa: E402
from tests.test_v115 import a_reply, q_msg  # noqa: E402
from tests.test_v125_p31 import (AM, EXIT, FB, FB2, LONG, SHARED, Net, ask, proxy, run,  # noqa: E402
                                 settle, who)


def conf_proxy(**cfg) -> dnsproxy.Proxy:
    """Proxy с настоящими _enc, _udp и пулами (без подделок сети)."""
    d = tempfile.mkdtemp()
    conf = os.path.join(d, "dns.json")
    base = {"listen": "10.8.1.1", "port": 53, "clients": "10.8.1.0/24", "upstreams": ["1.1.1.1"], "encrypt": "dot",
            "default": {"mark": 0, "tcp": False}, "routes": {}}
    base.update(cfg)
    with open(conf, "w") as f:
        json.dump(base, f)
    return dnsproxy.Proxy(conf)


def reload(p, **cfg):
    """SIGHUP с новыми настройками."""
    with open(p.conf_path, "w") as f:
        json.dump(dict(p.cfg, **cfg), f)
    p.load()


class DelayNet(Net):
    """Net, где у имени свой срок ответа (delay, с) и свой адрес в ответе (ips) — у всех серверов."""

    def __init__(self):
        super().__init__()
        self.delay, self.ips = {}, {}

    async def enc(self, msg, server, mark, mode):
        name = dnsproxy.read_name(msg, 12)
        if name in self.delay:
            self.seen.append((mode, server, mark, name))
            await asyncio.sleep(self.delay[name])
            return a_reply(msg, [self.ips.get(name, self.answer.get(server, SHARED))])
        if name in self.ips and self.mode.get(server, "ok") == "ok":
            self.seen.append((mode, server, mark, name))
            return a_reply(msg, [self.ips[name]])
        return await super().enc(msg, server, mark, mode)


# ------------------------------------------------------------------ Д10
class StuckDescriptorTest(unittest.TestCase):
    """Д10: отмена соединения DoT/DoH сразу после рукопожатия TLS (срок запроса или отмена лишних запросов проверки
    пришлись на тот же оборот цикла). Сокет, отданный asyncio, закрывает только транспорт: раньше open_conn закрывал его
    сам, номер дескриптора освобождался, а транспорт ещё до 30 с вежливо закрывал TLS — и новый сокет с тем же номером
    не открывался («File descriptor N is used by transport»), проверка пути ложно не проходила. Способ отмены — как
    fdrace.py проверки: в _on_handshake_complete. Linux даёт новому сокету наименьший свободный номер: свободные номера
    ниже заняты на время теста, чтобы новый сокет получил именно его (как бывает под нагрузкой)."""

    @classmethod
    def setUpClass(cls):
        from tests.test_doh_http import cert
        cls.d = tempfile.mkdtemp()
        cls.crt, cls.key = cert(cls.d, "dns.test", ips=("127.0.0.1",))

    def test_new_connection_and_check_after_a_cancel(self):
        from asyncio import sslproto
        if not hasattr(sslproto.SSLProtocol, "_on_handshake_complete"):
            self.skipTest("другой asyncio")

        async def go():
            sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            sctx.load_cert_chain(self.crt, self.key)

            async def handler(r, w):
                try:
                    while True:
                        q = await r.readexactly(struct.unpack("!H", await r.readexactly(2))[0])
                        body = a_reply(q, ["203.0.113.9"])
                        w.write(struct.pack("!H", len(body)) + body)
                        await w.drain()
                except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
                    pass
                w.close()
            srv = await asyncio.start_server(handler, "127.0.0.1", 0, ssl=sctx)
            port = srv.sockets[0].getsockname()[1]
            p = conf_proxy(upstreams=["127.0.0.1"], upstream_port=port, ca_file=self.crt)
            fds = []
            make = p._sock

            def sock(kind, mark):
                s = make(kind, mark)
                fds.append(s.fileno())
                return s
            p._sock = sock
            target = {}
            orig = sslproto.SSLProtocol._on_handshake_complete

            def hooked(proto, exc):
                orig(proto, exc)
                t = target.pop("task", None)
                if t is not None:
                    t.cancel()
            with mock.patch.object(sslproto.SSLProtocol, "_on_handshake_complete", hooked):
                task = asyncio.ensure_future(p._enc(q_msg("a.example"), "127.0.0.1", 0, "dot"))
                target["task"] = task
                with self.assertRaises(asyncio.CancelledError):
                    await task
            self.assertEqual(target, {})                          # отмена правда пришлась на конец рукопожатия
            holders = []
            try:
                while True:                                       # номера ниже отменённого — заняты
                    t = socket.socket()
                    if t.fileno() >= fds[0]:
                        t.close()
                        break
                    holders.append(t)
                t0 = time.monotonic()
                ok = await p._check(0, False)
                reply = await p._enc(q_msg("b.example"), "127.0.0.1", 0, "dot")
                dt = time.monotonic() - t0
            finally:
                for h in holders:
                    h.close()
                for pl in p.pools.values():
                    pl.close()
                srv.close()
            await asyncio.sleep(0.2)                              # вежливое закрытие TLS доходит до конца
            return ok, reply, dt
        ok, reply, dt = asyncio.run(go())
        self.assertTrue(ok)                                       # проверка пути на новом соединении прошла
        self.assertIn(socket.inet_aton("203.0.113.9"), reply)
        self.assertLess(dt, 3.0)                                  # а не 30 с ожидания чужого транспорта

    def test_source_closes_only_an_unconnected_socket(self):
        """В open_conn сокет закрывается вручную только до open_connection (не подключился); после — через транспорт
        (Conn.close). Тест по тексту: настоящая гонка выше ловит то же поведение, этот — место в коде."""
        import inspect
        src = inspect.getsource(dnsproxy.Proxy._enc)
        before, after = src.split("asyncio.open_connection(", 1)
        self.assertIn("s.close()", before)
        self.assertNotIn("s.close()", after)


# ------------------------------------------------------------------ Д1
def do_query(name: str, qid: int = 0x1234) -> bytes:
    """Запрос с EDNS и флагом DO (подписи DNSSEC)."""
    m = q_msg(name, qid=qid, edns=1232)
    return m[:-6] + struct.pack("!I", 0x8000) + m[-2:]


async def resolve(p, m, ip="10.8.1.5"):
    return await p.resolve(m, dnsproxy.parse_query(m), ip)


class SameQueryTest(unittest.TestCase):
    """Д1: одинаковый запрос, который уже в пути, не уходит к серверу снова — ждёт ответа первого. Каждому клиенту — его
    ID и регистр букв вопроса; разные пути, правило без пути и запросы с другими флагами не смешиваются."""

    def test_five_same_queries_one_to_the_server(self):
        net = DelayNet()
        net.delay["same.example."] = 0.1
        p = proxy(net)
        qs = [q_msg("SaMe.Example" if i % 2 else "same.example", qid=100 + i) for i in range(5)]

        async def go():
            return await asyncio.gather(*[resolve(p, m) for m in qs])
        outs = run(go)
        self.assertEqual(len([x for x in net.seen if x[3] == "same.example."]), 1)
        self.assertEqual(p.stats.get("joined"), 4)
        for m, r in zip(qs, outs):
            q = dnsproxy.parse_query(m)
            self.assertEqual(r[:2], m[:2])                                    # свой ID
            self.assertEqual(r[12:q["qend"]], m[12:q["qend"]])                # свой регистр букв
            self.assertEqual(who(r), "shared")

    def test_followers_take_no_client_place(self):
        net = DelayNet()
        net.delay["same.example."] = 0.1
        p = proxy(net)

        async def go():
            with mock.patch.object(dnsproxy, "MAX_INFLIGHT", 1):
                return await asyncio.gather(*[resolve(p, q_msg("same.example", qid=i)) for i in range(5)])
        self.assertEqual([who(r) for r in run(go)], ["shared"] * 5)

    def test_paths_rules_and_flags_apart(self):
        """Через выход и напрямую; с флагом DO и CD и без — каждый к серверу сам. Имя правила без пути и то же имя у
        клиента без этого правила — одним запросом: путь и серверы те же (до 1.27.0 их разводил запасной DNS: ему имя
        правила не отдавалось)."""
        net = DelayNet()
        for n in ("e.example.", "www.youtube.com.", "f.example."):
            net.delay[n] = 0.1
        p = proxy(net)
        p.dom["clients"] = {"10.8.1.8": "p_other"}                # у этого клиента правила youtube.com нет
        cd = q_msg("f.example", qid=3)
        cd = cd[:2] + struct.pack("!H", 0x0110) + cd[4:]

        async def go():
            return await asyncio.gather(resolve(p, q_msg("e.example", qid=1)), resolve(p, q_msg("e.example", qid=2),
                                                                                      "10.8.1.7"),
                                        resolve(p, q_msg("www.youtube.com", qid=3)),
                                        resolve(p, q_msg("www.youtube.com", qid=4), "10.8.1.8"),
                                        resolve(p, q_msg("f.example", qid=1)), resolve(p, do_query("f.example", 2)),
                                        resolve(p, cd))
        run(go)
        seen = [(x[2], x[3]) for x in net.seen]
        self.assertEqual(sorted(seen.count((m, "e.example.")) for m in (0, EXIT)), [1, 1])
        self.assertEqual(seen.count((0, "www.youtube.com.")), 1)
        self.assertEqual(seen.count((0, "f.example.")), 3)
        self.assertEqual(p.stats.get("joined"), 1)

    def test_a_follower_gets_its_own_servfail(self):
        net = Net()
        net.mode["1.1.1.1"] = "rst"
        p = proxy(net)

        async def go():
            return await asyncio.gather(*[resolve(p, q_msg("x.example", qid=50 + i)) for i in range(3)])
        outs = run(go)
        self.assertEqual([who(r) for r in outs], ["SF"] * 3)
        self.assertEqual([r[:2] for r in outs], [struct.pack("!H", 50 + i) for i in range(3)])
        self.assertEqual(p.stats["errors"], 3)

    def test_first_client_gone_others_answered(self):
        net = DelayNet()
        net.delay["same.example."] = 0.15
        p = proxy(net)

        async def go():
            t1 = asyncio.ensure_future(resolve(p, q_msg("same.example", qid=1)))
            await asyncio.sleep(0.02)
            t2 = asyncio.ensure_future(resolve(p, q_msg("same.example", qid=2)))
            await asyncio.sleep(0.02)
            t1.cancel()                                           # первый клиент ушёл (соединение TCP закрылось)
            return await t2
        self.assertEqual(who(run(go)), "shared")

    def test_repeated_dead_name_one_query_one_check(self):
        """«Мёртвое» имя повторяют 10 раз, пока первый запрос ждёт: к серверу — один запрос, проверка пути — одна."""
        net = Net()
        net.slow["1.1.1.1"] = {"dead.example."}
        p = proxy(net)

        async def go():
            tasks = []
            for i in range(10):
                tasks.append(asyncio.ensure_future(resolve(p, q_msg("dead.example", qid=i), f"10.8.1.{10 + i % 3}")))
                await asyncio.sleep(0.02)
            outs = await asyncio.gather(*tasks)
            await settle(p)
            return outs
        outs = run(go)
        self.assertEqual([who(r) for r in outs], ["SF"] * 10)
        self.assertEqual(len([x for x in net.seen if x[3] == "dead.example."]), 1)
        self.assertEqual(p.stats.get("checks"), 1)

    def test_no_joining_across_a_sighup(self):
        """Запрос, начатый до SIGHUP с новыми серверами, отвечает своим клиентам, а такой же запрос после SIGHUP идёт к
        новым серверам, а не ждёт ответа прежних."""
        net = DelayNet()
        net.delay["same.example."] = 0.2
        net.answer["9.9.9.9"] = FB2
        p = proxy(net)

        async def go():
            first = asyncio.ensure_future(resolve(p, q_msg("same.example", qid=1)))
            await asyncio.sleep(0.05)
            reload(p, upstreams=["9.9.9.9"])
            second = await resolve(p, q_msg("same.example", qid=2))
            return await first, second
        first, second = run(go)
        self.assertEqual(who(first), "shared")                   # прежний сервер
        self.assertEqual(who(second), "fb2")                     # новый: 9.9.9.9 отвечает адресом FB2
        self.assertEqual([x[1] for x in net.seen if x[3] == "same.example."], ["1.1.1.1", "9.9.9.9"])

    def test_dead_name_does_not_hold_the_pool(self):
        """Настоящий пул соединений (на 4 соединения — меньше повторов, чтобы тест видел очередь; с 1.27.0 их 16):
        «мёртвое» имя повторяют 6 раз — оно занимает одно соединение, и новое имя отвечается сразу. Раньше 4 повтора
        занимали все соединения, и новое имя ждало очереди до их срока."""
        p = conf_proxy()

        class C:
            reusable, used = True, 0.0

            def __init__(self):
                self.reader = type("R", (), {"at_eof": lambda s: False})()

            def close(self):
                pass

        async def open_conn():
            return C()
        with mock.patch.object(dnsproxy, "POOL_SIZE", 4):
            pool = dnsproxy.Pool(open_conn)
        pool.host, pool.path = "cloudflare-dns.com", "/dns-query"
        p.pools[("dot", 0, "1.1.1.1")] = pool

        async def dot(conn, msg):
            if dnsproxy.read_name(msg, 12) == "dead.example.":
                await asyncio.sleep(LONG)
            return a_reply(msg, [SHARED])

        async def go():
            tasks = []
            for i in range(6):
                tasks.append(asyncio.ensure_future(resolve(p, q_msg("dead.example", qid=i))))
                await asyncio.sleep(0.01)
            t0 = time.monotonic()
            r = await resolve(p, q_msg("new.example"))
            dt = time.monotonic() - t0
            await asyncio.gather(*tasks)
            return r, dt
        with mock.patch.object(dnsproxy, "dot_query", dot), mock.patch.object(dnsproxy, "UDP_TIMEOUT", 0.05):
            r, dt = run(go)
        self.assertEqual(who(r), "shared")
        self.assertLess(dt, 0.1)


class CacheFlagsTest(unittest.TestCase):
    """Кэш различает флаги запроса (рекурсия, без проверки DNSSEC — CD, EDNS, подписи DNSSEC — DO): устройство, которое
    само проверяет DNSSEC, получало из кэша ответ без подписей, если имя первым спросил телефон без них (найдено при
    исправлениях по проверке П31, было с первых выпусков). Те же флаги — из кэша, как раньше."""

    def test_flags_apart_same_flags_cached(self):
        net = Net()
        p = proxy(net)
        seen = []

        async def enc(msg, server, mark, mode):
            q = dnsproxy.parse_query(msg)
            cd = bool(struct.unpack("!H", msg[2:4])[0] & 0x0010)
            seen.append((q["name"], q["do"], cd))
            return a_reply(msg, [FB if q["do"] else FB2 if cd else SHARED])     # «подписанный» ответ — другой
        p._enc = enc
        cd = q_msg("sig.example", qid=5)
        cd = cd[:2] + struct.pack("!H", 0x0110) + cd[4:]

        async def go():
            out = []
            for m in (q_msg("sig.example", qid=1), do_query("sig.example", 2), cd,
                      q_msg("SIG.example", qid=3), do_query("sig.example", 4)):
                out.append(await resolve(p, m))
            return out
        plain, signed, nocheck, plain2, signed2 = run(go)
        self.assertEqual([who(r) for r in (plain, signed, nocheck, plain2, signed2)],
                         ["shared", "fb", "fb2", "shared", "fb"])
        self.assertEqual(len(seen), 3)                                 # повторы с теми же флагами — из кэша
        self.assertEqual(p.stats["cached"], 2)
        self.assertEqual(plain2[:2], struct.pack("!H", 3))             # из кэша — свой ID


# ------------------------------------------------------------------ Д2
class NameOnAddressPathTest(unittest.TestCase):
    """А11: имя шифрованного сервиса DNS на пути «Напрямую — адрес» ищется этим путём (с этого адреса), а не панелью с
    адреса системы."""

    def test_path_lookup_first(self):
        """Общие этим путём отвечают — адрес имени ищется ими, с этого адреса."""
        net = Net()
        p = proxy(net, encrypt="plain")
        net.ips = {}

        async def udp(msg, server, mark):
            net.seen.append(("udp", server, mark, dnsproxy.read_name(msg, 12)))
            if dnsproxy.read_name(msg, 12) == "dns.test.":
                return a_reply(msg, ["198.51.100.53"])
            return None
        p._udp = udp

        async def go():
            return await p._name_addr("dns.test", AM, False)
        self.assertEqual(run(go), "198.51.100.53")
        self.assertEqual({x[2] for x in net.seen}, {AM})


# ------------------------------------------------------------------ пробелы тестов П31 (раздел 7 отчёта)
class CheckOnAFreshConnectionTest(unittest.TestCase):
    """M41: проверка пути не берёт простаивающее соединение пула: его сервер или NAT могли тихо закрыть («замёрзло»), и
    проверка на нём сочла бы живой сервер молчащим."""

    def test_frozen_idle_connection_skipped(self):
        p = conf_proxy()

        class C:
            reusable = True

            def __init__(self, frozen=False):
                self.frozen, self.used = frozen, time.monotonic()
                self.reader = type("R", (), {"at_eof": lambda s: False})()

            def close(self):
                pass

        async def open_conn():
            return C()
        pool = dnsproxy.Pool(open_conn)
        pool.host, pool.path = "cloudflare-dns.com", "/dns-query"
        pool.idle.append(C(frozen=True))
        p.pools[("dot", 0, "1.1.1.1")] = pool

        async def dot(conn, msg):
            if conn.frozen:
                await asyncio.sleep(LONG)
            return a_reply(msg, [SHARED])
        with mock.patch.object(dnsproxy, "dot_query", dot), mock.patch.object(dnsproxy, "POOL_IDLE", 3600):
            self.assertTrue(run(lambda: p._check(0, False)))
        self.assertEqual(len(pool.idle), 1)                       # простаивающее осталось нетронутым


class OneCheckTest(unittest.TestCase):
    """M34: серверы молчат — после неудачной проверки следующие имена без ответа не начинают новых проверок до
    DIRECT_RETRY (только продлевают «не отвечают» для «Сервера»)."""

    def test_twenty_names_one_check(self):
        net = Net()
        net.mode["1.1.1.1"] = "rst"
        p = proxy(net)

        async def go():
            for i in range(20):
                await ask(p, f"n{i}.example")
                await settle(p)
        run(go)
        self.assertEqual(len(net.checks("1.1.1.1")), 1)
        self.assertEqual(p.stats.get("checks"), 1)
        self.assertGreater(p.direct_fail_at, p.direct_ok_at)


class RuleNameStartsTheCheckTest(unittest.TestCase):
    """M39: имя правила без пути осталось без ответа — проверка пути всё равно идёт и ставит «не отвечают»."""

    def test_rule_name_is_said_too(self):
        net = Net()
        net.mode["1.1.1.1"] = "freeze"
        p = proxy(net)

        async def go():
            rule = await ask(p, "www.youtube.com")
            await settle(p)
            return rule
        self.assertEqual(run(go)[0], "SF")
        self.assertGreater(p.direct_fail_at, p.direct_ok_at)


if __name__ == "__main__":
    unittest.main()

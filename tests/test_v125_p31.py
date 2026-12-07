"""1.25.0, П31 полной проверки: «Серверы DNS не отвечают напрямую» решает проверка пути, а не одно медленное имя или один
потерянный пакет. С 1.27.0 (этап 2.3, часть 2) запасного DNS для «Напрямую» нет — проверка пути кормит только строку на
вкладке «Сервер», а имя без ответа получает SERVFAIL, как через выход. Подделки _enc, _udp и _h3 (как DirectFallbackTest в
test_v122 и DnsProxyEntriesTest в test_v125), сроки уменьшены; настоящие сокеты (HTTP/2, DoT, HTTP/3) — SlowNameRealTest в
tests/test_doh_http.py, сеть с правилами nftables — tests/netns_e2e.py (dns_check).
python3 -m unittest tests.test_v125_p31"""
import asyncio
import json
import os
import socket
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

SHARED, FB, FB2 = "198.51.100.1", "203.0.113.7", "203.0.113.8"     # кто ответил — по адресу в ответе
AM = 0x2101                     # метка адреса 1 («Напрямую — адрес»)
EXIT = 0x2001                   # метка выхода
ENC, UDP = 0.2, 0.1             # с: ENC_TIMEOUT и «срок UDP» подделки (вместо 5 и 2)
LONG = 3.0                      # с: медленное имя — дольше любого срока


class Net:
    """Поддельная сеть: что делает каждый сервер (общий 1.1.1.1 и др. или запись своего DNS правила). Режимы: ok; rst — сброс
    соединения; syn — соединение не устанавливается (ждём срок); hello — TLS (QUIC) не проходит (ждём срок); freeze —
    рукопожатие прошло, ответа нет; drop — UDP не доходит. slow[сервер] — имена, которые сервер разбирает дольше срока
    («*» — любой сервер: у имени молчат его серверы имён, так у любого резолвера); lost[сервер] — имена, у которых
    теряется первый пакет UDP. check_delay — с, через сколько отвечает «. NS» (контрольный запрос проверки пути)."""

    def __init__(self):
        self.mode = {}
        self.slow, self.lost, self.lost_done = {}, {}, set()
        self.check_delay = 0.0
        self.seen = []                       # (вид, сервер, метка, имя)
        self.answer = {}                     # сервер → адрес в ответе

    def is_slow(self, server, name):
        return name in self.slow.get(server, ()) or name in self.slow.get("*", ())

    async def enc(self, msg, server, mark, mode):
        name = dnsproxy.read_name(msg, 12)
        self.seen.append((mode, server, mark, name))
        how = self.mode.get(server, "ok")
        if how == "rst":
            raise ConnectionResetError("reset")
        if how in ("syn", "hello", "freeze"):
            await asyncio.sleep(LONG)                    # срок ответа (wait_for в forward) прервёт
        if name == ".":
            await asyncio.sleep(self.check_delay)
        elif self.is_slow(server, name):
            await asyncio.sleep(LONG)
        return a_reply(msg, [self.answer.get(server, SHARED)])

    async def h3(self, msg, server, mark):
        return await self.enc(msg, server, mark, "doh3")

    async def udp(self, msg, server, mark):
        name = dnsproxy.read_name(msg, 12)
        self.seen.append(("udp", server, mark, name))
        if self.mode.get(server) == "drop" or self.is_slow(server, name):
            await asyncio.sleep(UDP)
            return None
        if name in self.lost.get(server, ()) and (server, name) not in self.lost_done:
            self.lost_done.add((server, name))
            await asyncio.sleep(UDP)
            return None
        if name == ".":
            await asyncio.sleep(self.check_delay)
        return a_reply(msg, [self.answer.get(server, SHARED)])

    def checks(self, server=None):
        return [x for x in self.seen if x[3] == "." and (server is None or x[1] == server)]


def proxy(net: Net, **cfg) -> dnsproxy.Proxy:
    d = tempfile.mkdtemp()
    conf = os.path.join(d, "dns.json")
    lst = os.path.join(d, "l1.txt")
    with open(lst, "w") as f:
        f.write("youtube.com\n")
    base = {"listen": "10.8.1.1", "port": 53, "clients": "10.8.1.0/24", "upstreams": ["1.1.1.1"], "encrypt": "doh",
            "default": {"mark": 0, "tcp": False}, "addr_marks": [0x2101, 0x2110],
            "routes": {"10.8.1.6": {"mark": AM, "tcp": False}, "10.8.1.7": {"mark": EXIT, "tcp": False}},
            "stats": os.path.join(d, "stats.json"),
            # правило по доменам youtube.com без пути (выход подключается, лежит или «блок»)
            "dom": {"lists": {"l1": lst}, "policies": {"p_global": [[["l1"], None]]}, "clients": {}}}
    base.update(cfg)
    with open(conf, "w") as f:
        json.dump(base, f)
    p = dnsproxy.Proxy(conf)

    async def enc(msg, server, mark, mode):
        if mode == "doh3":                               # как настоящий _enc: HTTP/3 — через _h3
            return await p._h3(msg, server, mark)
        return await net.enc(msg, server, mark, mode)
    p._enc, p._udp, p._h3 = enc, net.udp, net.h3
    return p


def who(reply: bytes) -> str:
    if reply[3] & 0xF == dnsproxy.RC_SERVFAIL:
        return "SF"
    for name, ip in (("shared", SHARED), ("fb", FB), ("fb2", FB2)):
        if socket.inet_aton(ip) in reply:
            return name
    return f"rc{reply[3] & 0xF}"


async def ask(p, name, ip="10.8.1.5"):
    """→ (кто ответил, секунды)."""
    q = q_msg(name)
    t0 = time.monotonic()
    r = await p.resolve(q, dnsproxy.parse_query(q), ip)
    return who(r), time.monotonic() - t0


async def settle(p, *marks):
    """Дождаться идущих проверок путей."""
    for m in marks or (0,):
        t = p._dp(m).probe
        if t is not None and not t.done():
            await t


def warns(p, mark=0) -> bool:
    """«Серверы DNS не отвечают напрямую» у пути: последняя проверка не прошла (dns_view смотрит то же)."""
    dp = p._dp(mark)
    return dp.fail_at > dp.ok_at


def run(coro_fn, *a):
    # create=True: тот же тест на коде до исправления (6a8c54f) падает на поведении, а не на имени
    with mock.patch.object(dnsproxy, "ENC_TIMEOUT", ENC), mock.patch.object(dnsproxy, "CHECK_TIMEOUT", ENC, create=True):
        return asyncio.run(coro_fn(*a))


def busy(task) -> bool:
    return task is not None and not task.done()


class SlowNameTest(unittest.TestCase):
    """а) и б): одно медленное имя или один потерянный пакет — проверка пути проходит, «Серверы DNS не отвечают
    напрямую» не появляется, следующее имя — у общего сервера."""

    def _one(self, encrypt, event, where="1.1.1.1"):
        net = Net()
        p = proxy(net, encrypt=encrypt)
        name = "slow.example." if event == "slow" else "lost.example."
        (net.slow if event == "slow" else net.lost)[where] = {name}

        async def go():
            self.assertEqual((await ask(p, "a.example"))[0], "shared")
            first = await ask(p, name)
            await settle(p)
            nxt = [await ask(p, f"n{i}.example") for i in range(3)]
            return first, nxt
        first, nxt = run(go)
        self.assertEqual(first[0], "SF", (encrypt, event))                  # само это имя — без ответа, как через выход
        self.assertEqual([w for w, _ in nxt], ["shared"] * 3, (encrypt, event))
        self.assertEqual(p._dp(0).fail_at, 0.0)                            # «не отвечают» не было вовсе
        self.assertFalse(warns(p))
        self.assertEqual(len(net.checks("1.1.1.1")), 1)                    # одна проверка тем же серверам
        self.assertEqual(p.stats.get("checks_ok"), 1)
        return p

    def test_one_slow_name_doh_dot(self):
        for encrypt in ("doh", "dot"):
            self._one(encrypt, "slow")

    def test_one_slow_name_plain(self):
        self._one("plain", "slow")

    def test_one_lost_packet_plain(self):
        self._one("plain", "lost")

    def test_slow_everywhere(self):
        """Как бывает на деле: у имени молчат его серверы имён — оно медленное у любого резолвера."""
        for encrypt in ("doh", "dot", "plain"):
            self._one(encrypt, "slow", "*")

    def test_slow_name_does_not_warn_a_block_does(self):
        """Одно медленное имя не включает «Серверы DNS не отвечают напрямую» (fail_at не пишется), а настоящая
        блокировка — включает (проверка не прошла)."""
        net = Net()
        p = proxy(net)
        net.slow["1.1.1.1"] = {"slow.example."}

        async def go():
            await ask(p, "slow.example")
            await settle(p)
        run(go)
        self.assertEqual(p.direct_fail_at, 0.0)
        net.mode["1.1.1.1"] = "rst"
        run(go)
        self.assertTrue(warns(p))

    def test_dns_view_shows_no_alarm(self):
        """Состояние для «Сервера» (dns_view) после медленного имени — без «не отвечают»; после настоящей блокировки —
        с ним. Файл stats пишет сам dnsproxy (stats_loop)."""
        import types
        from app import config
        from app.engine import Engine
        from app.engine import dns as edns
        net = Net()
        p = proxy(net)
        net.slow["1.1.1.1"] = {"slow.example."}
        e = Engine.__new__(Engine)
        e.dns_state = {"state": "on", "listen": "10.8.1.1", "encrypt": "doh"}
        e.dns = types.SimpleNamespace(proc=types.SimpleNamespace(pid=os.getpid()))

        async def go(name):
            await ask(p, name)
            await settle(p)
            p.stats_loop()

        def view():
            with mock.patch.object(edns, "DNS_STATS", p.cfg["stats"]), mock.patch.object(config, "DRY_RUN", False):
                return e.dns_view()
        run(go, "slow.example")
        self.assertNotIn("direct_down", view())
        net.mode["1.1.1.1"] = "freeze"
        run(go, "b.example")
        self.assertTrue(view().get("direct_down"))
        self.assertNotIn("fallback", view())


class RealBlockTest(unittest.TestCase):
    """г) Настоящая блокировка в любом виде — имя ждёт не дольше прежнего (один срок ответа) и получает SERVFAIL, проверка
    решает «не отвечают»; имена без ответа потом её не повторяют до DIRECT_RETRY; блокировку сняли — первое имя с ответом
    убирает строку."""

    CASES = (("doh", "syn"), ("doh", "rst"), ("doh", "hello"), ("doh", "freeze"), ("dot", "syn"), ("dot", "freeze"),
             ("plain", "drop"))

    def test_each_kind_is_said(self):
        for encrypt, how in self.CASES:
            net = Net()
            net.mode["1.1.1.1"] = how
            p = proxy(net, encrypt=encrypt)

            async def go():
                first = await ask(p, "a.example")
                await settle(p)
                later = await ask(p, "later.example")
                await settle(p)
                return first, later
            first, later = run(go)
            limit = {"syn": ENC * 2, "hello": ENC * 2, "freeze": ENC * 2, "rst": 0.05, "drop": UDP}[how]
            self.assertEqual(first[0], "SF", (encrypt, how))
            self.assertLess(first[1], limit + 0.1, (encrypt, how))               # как раньше: один срок ответа
            self.assertTrue(warns(p), (encrypt, how))                            # проверка не прошла — «не отвечают»
            self.assertEqual(later[0], "SF", (encrypt, how))
            self.assertEqual(p.stats.get("checks"), 1, (encrypt, how))          # второе имя без ответа — без проверки
            self.assertEqual({x[1] for x in net.seen}, {"1.1.1.1"}, (encrypt, how))     # и никого больше

    def test_lifted_block_clears_it(self):
        """Блокировку сняли: имена всё время идут к серверам DNS, и первое с ответом убирает «не отвечают» — даже если
        перед ним было медленное имя (оно только продлевает «не отвечают», новой проверки не начинает)."""
        net = Net()
        net.mode["1.1.1.1"] = "rst"
        p = proxy(net)
        net.slow["1.1.1.1"] = {"slow.example."}

        async def go():
            await ask(p, "a.example")
            await settle(p)
            self.assertTrue(warns(p))
            net.mode["1.1.1.1"] = "ok"
            slow = await ask(p, "slow.example")
            self.assertTrue(warns(p))
            return slow, await ask(p, "b.example")
        slow, b = run(go)
        self.assertEqual(slow[0], "SF")
        self.assertEqual(b[0], "shared")
        self.assertFalse(warns(p))
        self.assertEqual(len(net.checks("1.1.1.1")), 1)

    def test_name_answered_meanwhile_wins(self):
        """Пока шла проверка, общий сервер ответил на другое имя (правило без пути спрашивает его и во время проверки) —
        путь работает, даже если сама проверка не успела."""
        net = Net()
        p = proxy(net)
        net.slow["1.1.1.1"] = {"slow.example."}
        net.check_delay = LONG                                                  # контрольный запрос не успевает

        async def go():
            await ask(p, "slow.example")
            self.assertEqual((await ask(p, "www.youtube.com"))[0], "shared")     # ответ во время проверки
            await settle(p)
        run(go)
        self.assertEqual(p.direct_fail_at, 0.0)


class PathsTest(unittest.TestCase):
    """д) У каждого пути своя проверка: медленное имя на «Напрямую — адрес» не трогает адрес системы, и наоборот; проверка
    — с того же адреса (та же метка)."""

    def test_slow_name_on_one_path_only(self):
        net = Net()
        p = proxy(net)
        net.slow["1.1.1.1"] = {"slow.example."}
        net.check_delay = 0.1

        async def go():
            await ask(p, "slow.example", "10.8.1.6")             # «Напрямую — адрес»
            self.assertTrue(busy(p._dp(AM).probe))
            sys_path = await ask(p, "a.example")                 # адрес системы: проверки нет — к общему серверу
            await settle(p, AM, 0)
            return sys_path, await ask(p, "b.example", "10.8.1.6")
        sys_path, addr_path = run(go)
        self.assertEqual(sys_path[0], "shared")
        self.assertEqual(addr_path[0], "shared")
        self.assertEqual([c[2] for c in net.checks()], [AM])     # проверка — только этого пути и с его меткой
        self.assertFalse(warns(p, AM))
        self.assertFalse(warns(p))

    def test_real_block_on_one_path_only(self):
        net = Net()
        p = proxy(net)

        async def go():
            net.mode["1.1.1.1"] = "freeze"
            await ask(p, "a.example", "10.8.1.6")
            await settle(p, AM)
            net.mode["1.1.1.1"] = "ok"                           # с адреса системы общие отвечают
            return await ask(p, "b.example")
        sys_path = run(go)
        self.assertTrue(warns(p, AM))
        self.assertFalse(warns(p))
        self.assertEqual(sys_path[0], "shared")
        self.assertEqual({c[2] for c in net.checks()}, {AM})     # проверка — с того же адреса


class ExitNamesTest(unittest.TestCase):
    """е) Имена клиентов через выход и имена правил без пути идут к общим серверам своим путём и проверку пути «напрямую»
    не начинают — и во время неё ничего не меняется."""

    def test_during_the_check(self):
        net = Net()
        p = proxy(net)
        net.slow["1.1.1.1"] = {"slow.example."}
        net.check_delay = 0.3                                    # проверка идёт, пока спрашиваются имена ниже

        async def go():
            await ask(p, "slow.example")
            self.assertTrue(busy(p._direct_probe))
            out = {"exit": await ask(p, "e.example", "10.8.1.7"), "rule": await ask(p, "www.youtube.com"),
                   "direct": await ask(p, "d.example")}
            self.assertTrue(busy(p._direct_probe))
            await settle(p)
            return out
        out = run(go)
        self.assertEqual({k: v[0] for k, v in out.items()}, {"exit": "shared", "rule": "shared", "direct": "shared"})
        self.assertIn(("doh", "1.1.1.1", EXIT, "e.example."), net.seen)      # через выход — с меткой выхода

    def test_exit_block_starts_no_check(self):
        net = Net()
        net.mode["1.1.1.1"] = "rst"
        p = proxy(net)

        async def go():
            r = await ask(p, "e.example", "10.8.1.7")
            await asyncio.sleep(0.05)
            return r
        self.assertEqual(run(go)[0], "SF")
        self.assertEqual(net.checks(), [])
        self.assertNotIn(EXIT, p.dpaths)
        self.assertFalse(warns(p))


class ManyNamesTest(unittest.TestCase):
    """ж) 50 имён сразу в момент медленного имени — одна проверка; проверка не занимает мест клиентов (MAX_INFLIGHT)."""

    def test_one_check_for_fifty(self):
        net = Net()
        p = proxy(net)
        net.slow["1.1.1.1"] = {f"slow{i}.example." for i in range(50)}
        net.check_delay = 0.1                                     # проверка ещё идёт, когда не ответили остальные

        async def go():
            return await asyncio.gather(*[ask(p, f"slow{i}.example") for i in range(50)])
        with mock.patch.object(dnsproxy, "MAX_INFLIGHT", 60):
            run(go)
        self.assertEqual(len(net.checks()), 1)
        self.assertEqual(p.stats.get("checks"), 1)

    def test_fifty_names_while_it_does_not_answer_no_new_check(self):
        """Путь «не отвечает»: имена без ответа продлевают строку, а не начинают проверку на каждое имя."""
        net = Net()
        net.mode["1.1.1.1"] = "rst"
        p = proxy(net)

        async def go():
            await ask(p, "a.example")
            await settle(p)
            await asyncio.gather(*[ask(p, f"x{i}.example") for i in range(50)])
            await settle(p)
        with mock.patch.object(dnsproxy, "MAX_INFLIGHT", 60):
            run(go)
        self.assertEqual(len(net.checks()), 1)
        self.assertTrue(warns(p))

    def test_check_takes_no_client_place(self):
        net = Net()
        p = proxy(net)
        net.slow["1.1.1.1"] = {"slow.example."}
        net.check_delay = 0.5

        async def go():
            await ask(p, "slow.example")
            await asyncio.sleep(0.05)                                 # проверка правда идёт и ждёт ответа (0,5 с)
            self.assertTrue(busy(p._direct_probe))
            self.assertEqual(p.inflight, 0)
            with mock.patch.object(dnsproxy, "MAX_INFLIGHT", 1):
                r = await ask(p, "a.example")                         # единственное место — клиенту
            await settle(p)
            return r
        self.assertEqual(run(go)[0], "shared")


class CheckDetailsTest(unittest.TestCase):
    """Сама проверка пути: что считается ответом, кого и как долго она спрашивает, что после себя оставляет."""

    def test_servfail_to_check_is_an_answer(self):
        net = Net()
        p = proxy(net)
        net.slow["1.1.1.1"] = {"slow.example."}
        orig = net.enc

        async def enc(msg, server, mark, mode):
            r = await orig(msg, server, mark, mode)
            if dnsproxy.read_name(msg, 12) == ".":
                r = r[:3] + bytes([(r[3] & 0xF0) | dnsproxy.RC_SERVFAIL]) + r[4:]       # сервер на связи, корень сломан
            return r
        net.enc = enc

        async def go():
            await ask(p, "slow.example")
            await settle(p)
        run(go)
        self.assertEqual(p.direct_fail_at, 0.0)

    def test_truncated_answer_to_check_is_an_answer(self):
        """Обычный DNS: «. NS» пришёл обрезанным (TC), а TCP 53 режут — сервер ответил, путь в порядке."""
        net = Net()
        p = proxy(net, encrypt="plain")
        net.slow["1.1.1.1"] = {"slow.example."}
        orig = net.udp

        async def udp(msg, server, mark):
            r = await orig(msg, server, mark)
            if r is not None and dnsproxy.read_name(msg, 12) == ".":
                r = r[:2] + bytes([r[2] | 0x02]) + r[3:]
            return r

        async def tcp(msg, server, mark):
            raise OSError("reset")
        p._udp, p._tcp = udp, tcp

        async def go():
            await ask(p, "slow.example")
            await settle(p)
        run(go)
        self.assertEqual(p.direct_fail_at, 0.0)

    def test_every_server_at_once(self):
        """Два общих сервера: первый замёрз, у второго медленное имя. Проверка спрашивает обоих сразу — второй отвечает,
        путь в порядке (по очереди или только первого — «не отвечают»)."""
        net = Net()
        p = proxy(net, upstreams=["1.1.1.1", "9.9.9.9"])
        net.mode["1.1.1.1"] = "freeze"
        net.slow["9.9.9.9"] = {"slow.example."}

        async def go():
            await ask(p, "slow.example")
            await settle(p)
        run(go)
        self.assertEqual(p.direct_fail_at, 0.0)
        self.assertEqual(len(net.checks("9.9.9.9")), 1)

    def test_not_longer_than_check_timeout(self):
        net = Net()
        net.mode["1.1.1.1"] = "freeze"
        p = proxy(net)

        async def go():
            await ask(p, "a.example")
            t0 = time.monotonic()
            await settle(p)
            return time.monotonic() - t0
        dt = run(go)
        self.assertTrue(warns(p))
        self.assertLess(dt, ENC + 0.1)                        # CHECK_TIMEOUT, а не срок ответа имени (ENC × 2)

    def test_leaves_no_tasks(self):
        """Один сервер ответил — запросы проверки к остальным отменены, а не висят до своего срока."""
        net = Net()
        p = proxy(net, upstreams=["9.9.9.9", "1.1.1.1"])
        net.mode["1.1.1.1"] = "freeze"
        net.slow["9.9.9.9"] = {"slow.example."}

        async def go():
            await ask(p, "slow.example")
            await settle(p)
            await asyncio.sleep(0)
            return len(asyncio.all_tasks())
        self.assertEqual(run(go), 1)


class FreshConnectionTest(unittest.TestCase):
    """Проверка — на своём новом соединении, мимо очереди пула: все соединения пула могут ждать медленные имена (П31).
    Настоящий _enc и _h3, подменены только пулы. Проверка записей h3:// (servers у _check) до 1.27.0 шла у запасного DNS;
    он убран (этап 2.3, часть 2), а проверка записей остаётся для пути по каждому серверу DNS (часть 2в, #65)."""

    def _proxy(self, **cfg):
        d = tempfile.mkdtemp()
        conf = os.path.join(d, "dns.json")
        with open(conf, "w") as f:
            json.dump({"listen": "10.8.1.1", "port": 53, "clients": "10.8.1.0/24", "upstreams": ["1.1.1.1"],
                       "encrypt": "doh", "default": {"mark": 0, "tcp": False}, "routes": {}, **cfg}, f)
        return dnsproxy.Proxy(conf)

    def test_doh_and_dot_check_goes_past_a_busy_pool(self):
        for mode in ("doh", "dot"):
            p = self._proxy(encrypt=mode)
            used = []

            class BusyPool:
                host, path = "cloudflare-dns.com", "/dns-query"

                async def run(self, fn):                   # все соединения заняты медленными именами
                    used.append("run")
                    await asyncio.sleep(LONG)

                async def once(self, fn):
                    used.append("once")

                    class C:
                        pass
                    return "ok"
            p.pools[(mode, 0, "1.1.1.1")] = BusyPool()

            async def answer(conn, msg, *a):
                return a_reply(msg, [SHARED])
            with mock.patch.object(dnsproxy, "dot_query", answer), mock.patch.object(dnsproxy, "doh_query", answer):
                orig_once = BusyPool.once

                async def once(self, fn):
                    await orig_once(self, fn)
                    return await fn(object())
                BusyPool.once = once
                ok = run(lambda: p._check(0, False))
            self.assertTrue(ok, mode)
            self.assertEqual(used, ["once"], mode)

    def test_h3_check_goes_past_a_busy_pool(self):
        from app import dohttp
        entry = "h3://dns.example/dns-query#77.88.8.8"
        p = self._proxy()

        class BusyH3:
            host, path = "dns.example", "/dns-query"

            def query(self, msg, host, path, timeout):     # 8 потоков пула заняты медленными именами
                time.sleep(LONG)

            def once(self, msg, host, path, timeout):
                return a_reply(msg, [FB])
        p.h3pools[(0, entry)] = BusyH3()
        t0 = time.monotonic()
        self.assertTrue(run(lambda: p._check(0, False, (entry,))))
        self.assertLess(time.monotonic() - t0, 0.15)
        self.assertIsNotNone(dohttp._CHECK_EXEC)

    def test_h3_checks_do_not_wait_for_frozen_threads(self):
        """Две записи h3: одна замёрзла (её поток занят до срока и после конца проверки), другая живая. Проверки на
        нескольких путях сразу не ждут друг друга: с 4 потоками часть из них ложно не проходила."""
        from app import dohttp
        fb = ("h3://192.0.2.1/dns-query", "h3://192.0.2.2/dns-query")   # адрес в записи — и на «Напрямую — адрес»
        p = self._proxy(addr_marks=[0x2101, 0x2110])

        def once(self, msg, host, path, timeout):
            if self.ip == "192.0.2.1":
                time.sleep(timeout)
                raise TimeoutError("HTTP/3: timeout")
            time.sleep(0.02)
            return a_reply(msg, [FB])

        async def go():
            return await asyncio.gather(*[p._check(m, False, fb) for m in [0] + list(range(0x2101, 0x2109))])
        old = dohttp._CHECK_EXEC
        dohttp._CHECK_EXEC = None                         # потоки проверки — заново, своего размера
        try:
            with mock.patch.object(dohttp.H3Pool, "once", once), mock.patch.object(dohttp, "h3_supported", lambda: True):
                res = run(go)
        finally:
            dohttp._CHECK_EXEC = old
        self.assertEqual(res, [True] * 9)

    def test_once_closes_its_connection(self):
        closed = []

        class C:
            def close(self):
                closed.append(self)

        async def open_conn():
            return C()

        async def fn(conn):
            return "ok"

        async def bad(conn):
            raise OSError("reset")
        pool = dnsproxy.Pool(open_conn)
        self.assertEqual(asyncio.run(pool.once(fn)), "ok")
        with self.assertRaises(OSError):
            asyncio.run(pool.once(bad))
        self.assertEqual(len(closed), 2)
        self.assertEqual(pool.idle, [])

    def test_h3_once_closes_its_connection(self):
        from app import dohttp
        made = []

        class Conn:
            def __init__(self, *a):
                self.closed = False
                made.append(self)

            def query(self, *a):
                return b"ok"

            def close(self):
                self.closed = True
        with mock.patch.object(dohttp, "H3Conn", Conn):
            pool = dohttp.H3Pool(lambda: None, "127.0.0.1", 443, "dns.test", 2, 50)
            self.assertEqual(pool.once(b"q", "dns.test", "/dns-query", 1.0), b"ok")
        self.assertTrue(made[0].closed)
        self.assertEqual(pool.free, [])

    def test_pool_closes_a_connection_cancelled_from_outside(self):
        """Срок ответа в forward отменяет Pool.run: соединение закрывается, а не бросается (проверка исправления П31: на
        пути медленного имени — ResourceWarning «unclosed StreamWriter»)."""
        closed = []

        class C:
            reusable, used = True, 0.0

            def __init__(self):
                self.reader = type("R", (), {"at_eof": lambda s: False})()

            def close(self):
                closed.append(self)

        async def open_conn():
            return C()

        async def hang(conn):
            await asyncio.sleep(LONG)

        async def go(pool):
            with self.assertRaises(asyncio.TimeoutError):
                await asyncio.wait_for(pool.run(hang), 0.05)
        pool = dnsproxy.Pool(open_conn)
        asyncio.run(go(pool))                             # новое соединение
        self.assertEqual(len(closed), 1)
        old = C()
        old.used = time.monotonic()
        pool.idle.append(old)                             # простаивавшее: не ответило — повтор на новом, его отменили
        with mock.patch.object(dnsproxy, "POOL_IDLE", 3600):
            async def go2():
                async def fail_then_hang(conn):
                    if conn is old:
                        raise OSError("closed by the server")
                    await asyncio.sleep(LONG)
                with self.assertRaises(asyncio.TimeoutError):
                    await asyncio.wait_for(pool.run(fail_then_hang), 0.05)
            asyncio.run(go2())
        self.assertEqual(len(closed), 3)


class SighupTest(unittest.TestCase):
    """Проверка, начатая до SIGHUP с новыми серверами, пишет своё решение в прежнее состояние пути, а не в новое (новые
    серверы начинают с чистого листа, как и раньше)."""

    def test_check_result_stays_with_old_servers(self):
        net = Net()
        net.mode["1.1.1.1"] = "freeze"
        p = proxy(net)

        async def go():
            await ask(p, "a.example")                                 # имя без ответа — проверка старых серверов пошла
            old = p._direct_probe
            self.assertTrue(busy(old))
            net.mode["9.9.9.9"] = "freeze"
            cfg = dict(p.cfg, upstreams=["9.9.9.9"])
            with open(p.conf_path, "w") as f:
                json.dump(cfg, f)
            p.load()                                                  # SIGHUP: новые серверы
            await old                                                 # старая проверка: не ответили
        run(go)
        self.assertEqual(p.direct_fail_at, 0.0)


if __name__ == "__main__":
    unittest.main()

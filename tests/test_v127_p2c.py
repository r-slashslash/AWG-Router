"""1.27.0, этап 2.3, часть 2в — путь у каждого сервера DNS (дорогой вариант #65). У клиента, чей путь DNS решают правила
(«По умолчанию — Блокировать»), панель даёт dnsproxy.py «each»: серверы, которые спрашивать, и у каждого свой путь (метка,
TCP). Каждый сервер спрашивается только своим путём, по порядку; кэш и объединение запросов — по этому набору путей;
состояние пути «напрямую» (П31) — у тех путей, чьи серверы спрашивали; вторая попытка (Ж1) — теми же путями. Пути считает
панель — tests/test_v127_dns.py (PerServerTest); сеть с метками — tests/netns_e2e.py (dns_block).
python3 -m unittest tests.test_v127_p2c"""
import asyncio
import json
import os
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from app import dnsproxy  # noqa: E402
from tests.test_v115 import a_reply, free_port, q_msg  # noqa: E402
from tests.test_v125_p31 import AM, EXIT, FB, FB2, Net, ask, proxy, run, settle  # noqa: E402
from tests.test_v125_p31zh import LossyNet, hedge, with_patches  # noqa: E402

YA, GG, CF = "77.88.8.8", "8.8.8.8", "1.1.1.1"
UPS = [CF, YA, GG]                          # общие серверы протокола; CF — первый, но «each» его не называет


def each(*legs):
    """Путь клиента с сервером на каждого: (сервер, метка[, tcp])."""
    legs = [(s, m, *(t or (False,))) for s, m, *t in legs]
    return {"mark": legs[0][1], "tcp": legs[0][2], "each": [list(x) for x in legs]} if legs else \
        {"mark": 0, "tcp": False, "each": []}


def per_server(net, *legs, encrypt="plain", **cfg):
    """Прокси, где у клиента 10.8.1.5 путь у каждого сервера."""
    net.answer.update({YA: FB, GG: FB2})
    return proxy(net, encrypt=encrypt, upstreams=UPS, routes={"10.8.1.5": each(*legs)}, **cfg)


def asked(net, name):
    """(сервер, метка) запросов имени к серверам, по порядку."""
    return [(s, m) for _k, s, m, n in net.seen if n == name]


def who(reply_who):
    return {"shared": CF, "fb": YA, "fb2": GG}.get(reply_who, reply_who)


class LegsOfTest(unittest.TestCase):
    """Разбор «each» из настроек: только серверы со своим путём; испорченная запись пропускается — сервер не спрашивается."""

    def test_no_each_is_one_path(self):
        self.assertIsNone(dnsproxy.legs_of({"mark": 5, "tcp": False}))
        self.assertIsNone(dnsproxy.legs_of(None))

    def test_parsed(self):
        self.assertEqual(dnsproxy.legs_of(each((YA, 0), (GG, EXIT, True))), ((YA, 0, False), (GG, EXIT, True)))

    def test_bad_entries_skipped(self):
        r = {"mark": 0, "tcp": False, "each": [[YA, 0, False], ["", 0, False], [GG], 5, [CF, "x", False], [1, 0, 0]]}
        self.assertEqual(dnsproxy.legs_of(r), ((YA, 0, False),))
        self.assertEqual(dnsproxy.legs_of({"each": "nope"}), ())


class EachServerItsPathTest(unittest.TestCase):
    """Каждый сервер — своим путём; следующий — только если не ответил предыдущий; серверы не из «each» — никогда."""

    def test_first_silent_second_by_its_path(self):
        net = Net()
        net.mode[YA] = "drop"
        p = per_server(net, (YA, 0), (GG, EXIT))
        got = run(lambda: ask(p, "a.example"))
        self.assertEqual(who(got[0]), GG)
        self.assertEqual(asked(net, "a.example."), [(YA, 0), (GG, EXIT)])
        # имя клиента — ни к одному серверу не из «each» (CF спрашивает только проверка пути 0 — «. NS»: YA молчал)
        self.assertNotIn(CF, [s for _k, s, _m, n in net.seen if n != "."])

    def test_first_answers(self):
        net = Net()
        p = per_server(net, (GG, EXIT), (YA, 0))
        self.assertEqual(who(run(lambda: ask(p, "a.example"))[0]), GG)
        self.assertEqual(asked(net, "a.example."), [(GG, EXIT)])

    def test_encrypted_each_by_its_path(self):
        for enc in ("doh", "dot"):
            net = Net()
            net.mode[GG] = "rst"
            p = per_server(net, (GG, EXIT), (YA, AM), encrypt=enc)
            self.assertEqual(who(run(lambda: ask(p, "a.example"))[0]), YA, enc)
            self.assertEqual([(k, s, m) for k, s, m, n in net.seen if n == "a.example."],
                             [(enc, GG, EXIT), (enc, YA, AM)], enc)

    def test_tcp_leg(self):
        # путь через SOCKS5 — по TCP у этого сервера, у другого — UDP
        net = Net()
        net.mode[YA] = "drop"
        p = per_server(net, (YA, 0), (GG, EXIT, True))
        tcp = []

        async def by_tcp(msg, server, mark):
            tcp.append((server, mark))
            return a_reply(msg, [FB2])
        p._tcp = by_tcp
        self.assertEqual(who(run(lambda: ask(p, "a.example"))[0]), GG)
        self.assertEqual(tcp, [(GG, EXIT)])
        self.assertEqual(asked(net, "a.example."), [(YA, 0)])            # UDP — только первому

    def test_empty_each_asks_nobody(self):
        net = Net()
        p = per_server(net)
        self.assertEqual(run(lambda: ask(p, "a.example"))[0], "SF")
        self.assertEqual(net.seen, [])

    def test_one_path_client_unchanged(self):
        # клиент без «each» — все общие серверы его путём, как раньше
        net = Net()
        net.mode[CF] = "drop"
        p = per_server(net, (YA, 0))
        p.cfg["routes"]["10.8.1.7"] = {"mark": EXIT, "tcp": False}
        self.assertEqual(who(run(lambda: ask(p, "a.example", "10.8.1.7"))[0]), YA)
        self.assertEqual(asked(net, "a.example."), [(CF, EXIT), (YA, EXIT)])

    def test_domain_rule_with_a_path_keeps_its_path(self):
        # имя правила по доменам с путём — путём правила (у всех общих серверов), а не путями серверов клиента
        net = Net()
        p = per_server(net, (YA, 0), dom={"lists": {}, "policies": {"p_global": [[["l1"], {"mark": EXIT, "tcp": False}]]},
                                          "clients": {}})
        p.dom_lists = {"l1": {"youtube.com"}}
        run(lambda: ask(p, "www.youtube.com"))
        self.assertEqual(asked(net, "www.youtube.com."), [(CF, EXIT)])

    def test_domain_rule_without_a_path_goes_the_clients_paths(self):
        # правило без пути (выход лежит) — путём клиента: у этого клиента — путями его серверов
        net = Net()
        p = per_server(net, (YA, 0))
        self.assertEqual(who(run(lambda: ask(p, "www.youtube.com"))[0]), YA)
        self.assertEqual(asked(net, "www.youtube.com."), [(YA, 0)])

    def test_servfail_then_next(self):
        net = Net()
        orig = net.udp

        async def udp(msg, server, mark):
            if server == YA:
                net.seen.append(("udp", server, mark, dnsproxy.read_name(msg, 12)))
                return a_reply(msg, [], rcode=dnsproxy.RC_SERVFAIL)
            return await orig(msg, server, mark)
        p = per_server(net, (YA, 0), (GG, EXIT))
        p._udp = udp
        self.assertEqual(who(run(lambda: ask(p, "a.example"))[0]), GG)
        net.mode[GG] = "drop"
        self.assertEqual(run(lambda: ask(p, "b.example"))[0], "SF")      # все — SERVFAIL или молчат: SERVFAIL


class CacheAndJoinTest(unittest.TestCase):
    """Кэш и объединение запросов — по набору путей: тот же набор — один запрос и общий кэш, другой путь — свой."""

    def test_cache_by_paths(self):
        net = Net()
        p = per_server(net, (YA, 0), (GG, EXIT))
        p.cfg["routes"]["10.8.1.8"] = each((YA, 0), (GG, EXIT))         # другой клиент с теми же путями
        p.cfg["routes"]["10.8.1.9"] = each((YA, 0))                     # тот же первый сервер, но другой набор
        p.cfg["default"] = {"mark": 0, "tcp": False}

        async def go():
            for ip in ("10.8.1.5", "10.8.1.8", "10.8.1.9", "10.8.1.20"):
                await ask(p, "a.example", ip)
        run(go)
        # 10.8.1.8 — из кэша 10.8.1.5; 10.8.1.9 — свой запрос; 10.8.1.20 (один путь, метка 0 у всех) — свой
        self.assertEqual(asked(net, "a.example."), [(YA, 0), (YA, 0), (CF, 0)])
        self.assertEqual(p.stats["cached"], 1)

    def test_join_same_paths_only(self):
        net = Net()
        p = per_server(net, (YA, 0), (GG, EXIT))
        p.cfg["routes"]["10.8.1.8"] = each((YA, 0), (GG, EXIT))
        p.cfg["routes"]["10.8.1.9"] = each((YA, AM), (GG, EXIT))

        orig = net.udp

        async def udp(msg, server, mark):
            await asyncio.sleep(0.05)
            return await orig(msg, server, mark)
        p._udp = udp

        async def go():
            return await asyncio.gather(*(ask(p, "a.example", ip) for ip in ("10.8.1.5", "10.8.1.8", "10.8.1.9")))
        got = run(go)
        self.assertEqual([who(w) for w, _ in got], [YA, YA, YA])
        self.assertEqual(asked(net, "a.example."), [(YA, 0), (YA, AM)])   # тот же набор — один запрос
        self.assertEqual(p.stats.get("joined"), 1)
        self.assertEqual((p.inflight, p.followers, p.asking), (0, 0, {}))


class DirectStateTest(unittest.TestCase):
    """П31 у путей серверов: состояние «напрямую» — у тех путей, чьи серверы спрашивали; не ответил ни один сервер пути —
    проверка этого пути (всеми общими серверами, как всегда); путь через выход своего состояния не имеет."""

    def test_silent_direct_leg_checks_its_path(self):
        net = Net()
        net.mode[YA] = "drop"
        p = per_server(net, (YA, 0), (GG, EXIT))

        async def go():
            r = await ask(p, "a.example")
            await settle(p, 0)
            return r
        self.assertEqual(who(run(go)[0]), GG)
        self.assertEqual(p.stats.get("checks"), 1)
        self.assertEqual({s for _k, s, _m, _n in net.checks()}, set(UPS))     # все общие серверы, путь 0
        self.assertEqual({m for _k, _s, m, _n in net.checks()}, {0})
        self.assertNotIn(EXIT, p.dpaths)

    def test_answering_direct_leg_marks_it(self):
        net = Net()
        p = per_server(net, (GG, EXIT), (YA, AM))
        net.mode[GG] = "drop"
        self.assertEqual(who(run(lambda: ask(p, "a.example"))[0]), YA)
        self.assertGreater(p._dp(AM).ok_at, 0)
        self.assertEqual(p._dp(0).ok_at, 0.0)                     # путь 0 не спрашивали — ничего о нём
        self.assertFalse(p.stats.get("checks"))

    def test_direct_leg_not_asked_untouched(self):
        net = Net()
        p = per_server(net, (GG, EXIT), (YA, 0))
        run(lambda: ask(p, "a.example"))
        self.assertEqual((p._dp(0).ok_at, p._dp(0).fail_at, p._dp(0).probe), (0.0, 0.0, None))

    def test_silent_exit_leg_no_check(self):
        net = Net()
        net.mode[GG] = "drop"
        p = per_server(net, (GG, EXIT))
        self.assertEqual(run(lambda: ask(p, "a.example"))[0], "SF")
        self.assertFalse(p.stats.get("checks"))
        self.assertNotIn(EXIT, p.dpaths)

    def test_two_direct_paths_each_its_own(self):
        # путь 0 молчит, «Напрямую — адрес» отвечает: проверка — только пути 0, путь адреса — отвечает
        net = Net()
        p = per_server(net, (YA, 0), (GG, AM))
        orig = net.udp

        async def udp(msg, server, mark):
            if mark == 0 and dnsproxy.read_name(msg, 12) != ".":
                net.seen.append(("udp", server, mark, dnsproxy.read_name(msg, 12)))
                await asyncio.sleep(0.1)
                return None
            return await orig(msg, server, mark)
        p._udp = udp

        async def go():
            r = await ask(p, "a.example")
            await settle(p, 0, AM)
            return r
        self.assertEqual(who(run(go)[0]), GG)
        self.assertGreater(p._dp(AM).ok_at, 0)
        self.assertIsNone(p._dp(AM).probe)
        self.assertEqual({m for _k, _s, m, _n in net.checks()}, {0})


class SecondAttemptTest(unittest.TestCase):
    """Ж1 у пути с сервером на каждого: вторая попытка — теми же серверами их путями; предел на путь — у набора путей."""

    def test_second_attempt_by_the_legs(self):
        net = LossyNet()
        net.lose["x.example."] = 1
        p = per_server(net, (GG, EXIT), (YA, 0), encrypt="doh")
        net.answer[GG] = FB2

        async def go():
            first = asyncio.ensure_future(ask(p, "x.example"))
            await asyncio.sleep(0.15)
            again = await ask(p, "x.example", "10.8.1.5")
            return await first, again
        first, again = with_patches(hedge(), go)
        self.assertEqual((who(first[0]), who(again[0])), (GG, GG))
        self.assertEqual(net.attempts("x.example."), [False, True])     # вторая — на новом соединении
        self.assertEqual([(s, m) for _k, s, m, n in net.seen if n == "x.example."], [(GG, EXIT), (GG, EXIT)])
        self.assertEqual((p.stats.get("hedges"), p.stats.get("hedge_won")), (1, 1))
        self.assertEqual((p.hedging, p.inflight, p.followers, p.joins), ({}, 0, 0, {}))

    def test_second_attempt_marks_its_direct_path(self):
        net = LossyNet()
        net.lose["x.example."] = 1
        p = per_server(net, (YA, AM), encrypt="doh")

        async def go():
            first = asyncio.ensure_future(ask(p, "x.example"))
            await asyncio.sleep(0.15)
            await ask(p, "x.example")
            await first
        with_patches(hedge(), go)
        self.assertGreater(p._dp(AM).ok_at, 0)
        self.assertFalse(p.stats.get("checks"))

    def test_limit_per_set_of_paths(self):
        net = LossyNet()
        for n in ("x.example.", "y.example."):
            net.lose[n] = 1
        p = per_server(net, (GG, EXIT), encrypt="doh")

        async def go():
            firsts = [asyncio.ensure_future(ask(p, n)) for n in ("x.example", "y.example")]
            await asyncio.sleep(0.15)
            await asyncio.gather(*(ask(p, n) for n in ("x.example", "y.example")))
            await asyncio.gather(*firsts)
        with_patches(hedge(most=1), go)
        self.assertEqual((p.stats.get("hedges"), p.stats.get("hedge_full")), (1, 1))
        self.assertEqual(p.hedging, {})


class ProcessTest(unittest.TestCase):
    """Настоящий dnsproxy.py: «each» из dns.json — спрашиваются только эти серверы и по порядку; SIGHUP без «each» —
    снова все общие серверы. Серверы — на разных адресах 127.0.0.x одного порта (метки — tests/netns_e2e.py)."""

    @classmethod
    def setUpClass(cls):
        cls.up_port = free_port()
        cls.count = {}
        cls.servers = []
        for ip, answer in (("127.0.0.3", "203.0.113.3"), ("127.0.0.4", "203.0.113.4")):
            def handler(ip=ip, answer=answer):
                class U(socketserver.BaseRequestHandler):
                    def handle(self):
                        data, sock = self.request
                        cls.count[ip] = cls.count.get(ip, 0) + 1
                        sock.sendto(a_reply(data, [answer], ttl=300), self.client_address)
                return U
            s = socketserver.ThreadingUDPServer((ip, cls.up_port), handler())
            threading.Thread(target=s.serve_forever, daemon=True).start()
            cls.servers.append(s)
        cls.dir = tempfile.mkdtemp()
        cls.conf = os.path.join(cls.dir, "dns.json")
        cls.port = free_port()
        # 127.0.0.4 — первый общий сервер, но «each» его не называет; 127.0.0.2 — никто не слушает (отказ сразу)
        cls.cfg = {"listen": "127.0.0.1", "port": cls.port, "clients": "127.0.0.0/8", "encrypt": "plain",
                   "stats": os.path.join(cls.dir, "stats.json"), "upstreams": ["127.0.0.4", "127.0.0.2", "127.0.0.3"],
                   "upstream_port": cls.up_port,
                   "default": {"mark": 0, "tcp": False, "each": [["127.0.0.2", 0, False], ["127.0.0.3", 0, False]]},
                   "routes": {}}
        cls.write(cls.cfg)
        cls.proc = subprocess.Popen([sys.executable, "-I", dnsproxy.__file__, cls.conf],
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        for _ in range(50):
            try:
                with socket.create_connection(("127.0.0.1", cls.port), 0.2):
                    break
            except OSError:
                time.sleep(0.1)

    @classmethod
    def write(cls, cfg):
        with open(cls.conf + ".tmp", "w") as f:
            json.dump(cfg, f)
        os.replace(cls.conf + ".tmp", cls.conf)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(5)
        cls.proc.stdout.close()
        for s in cls.servers:
            s.shutdown()
            s.server_close()

    def udp(self, name):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(8)
            s.sendto(q_msg(name), ("127.0.0.1", self.port))
            return s.recv(65535)

    def test_each_then_sighup(self):
        r = self.udp("one.example")
        self.assertIn(socket.inet_aton("203.0.113.3"), r)
        self.assertEqual(self.count, {"127.0.0.3": 1})
        self.write({**self.cfg, "default": {"mark": 0, "tcp": False}})
        self.proc.send_signal(signal.SIGHUP)
        time.sleep(0.5)
        r = self.udp("two.example")
        self.assertIn(socket.inet_aton("203.0.113.4"), r)
        self.assertEqual(self.count, {"127.0.0.3": 1, "127.0.0.4": 1})


if __name__ == "__main__":
    unittest.main()

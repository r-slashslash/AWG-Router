"""1.27.0, этап 2.4, часть 5в2: исправления по находкам стенда настоящих клиентов SOCKS5 (часть 5в; журнал заметок
2026-12-12, ответ владельца 08:15 — «да» всем четырём).

Н17 — «перестановка» связок UDP одного логина: программа «на всё устройство» (hev, sing-box, Xray) открывает связку на каждый
поток UDP, а первые датаграммы потоков приходят не в том порядке (мобильная сеть) — поток B получал сокет связки A и умирал
вместе с ней. Теперь связки «с любого порта» одного логина с одного адреса — одна группа: кончилась связка — уходит
сопоставление, которое дольше всех без дела; кончилась последняя — все.
Н18 — ответ на UDP уходил с адреса, который выберет ядро, а не с того, на который слал клиент (у сервера несколько адресов):
hev, sing-box и Xray такой ответ отбрасывают. Теперь — с адреса назначения его датаграммы (IP_PKTINFO / IPV6_PKTINFO).
Н19 — облако с NAT 1:1: в ответе на UDP ASSOCIATE клиенту из интернета были нули (hev, sing-box и Telegram шлют тогда сами
себе). Теперь — публичный адрес сервера того же вида: его даёт панель (входящие адреса SOCKS5, имя — разобранное ею).
Н20 — наплыв «пустых» соединений из одной сети IPv6 /48 занимал весь общий предел до логина. Теперь — предел /48 рядом с /64,
а при полном общем пределе новое соединение вытесняет самое старое ждущее у сети, где ждущих больше всех.

Настоящие сокеты — сервер входа из test_v127_socks (адреса 127.0.x.x: вся 127/8 — петля). Каждая защита — тестом, который
краснеет при её поломке (проверено ломкой: скрипт вне репозитория)."""
import json
import os
import shutil
import socket
import struct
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

from app import awgserver, socksbox  # noqa: E402
from app import socksinput as si  # noqa: E402

import test_v127_socks as ts  # noqa: E402

ANNA, ANNA_PW = "anna", "pw-anna-1234567890ab"
BOT, BOT_PW = "bot", "pw-bot-1234567890abcd"


def pkt(port, data):
    return ts.udp_pkt(ts.SITE, port, data)


# ===================================================================================== Н17: связки одного логина — группа
class GroupTest(ts.Base):
    def setUp(self):
        super().setUp()
        # с части 6в2 (Н26) кончившаяся связка отдаёт сопоставление, которое помолчит ASSOC_QUIET: здесь — 0,2 с, а не 5 —
        # эти тесты о том, какое уходит (молчащее дольше 0,2 с уходит сразу); ожидание — test_v127_socks9
        p = mock.patch.object(si, "ASSOC_QUIET", 0.2)
        p.start()
        self.addCleanup(p.stop)

    def assoc(self, login=ANNA, pw=ANNA_PW, src="127.0.0.70", cport=0, host=ts.LO, port=None):
        c, m, st = ts.hello(port or self.port, login, pw, src, host=host)
        self.assertEqual(st, b"\x01\x00")
        rep, bnd = ts.request(c, 3, "0.0.0.0", cport, atyp=1)
        self.assertEqual(rep, 0)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind((src, cport))
        u.settimeout(3)
        self.addCleanup(u.close)
        self.addCleanup(c.close)
        return c, u, bnd

    def ask(self, u, bnd, data, timeout=3.0):
        u.settimeout(timeout)
        u.sendto(pkt(self.echo.port, data), bnd)
        try:
            d, _ = u.recvfrom(2048)
        except socket.timeout:
            return None
        return d[10:]

    def counts(self):
        return self.box.call(lambda: (len(self.box.srv.binds), sum(len(w) for w in self.box.srv.waiting.values()),
                                      len(self.box.srv.groups)))

    def test_swapped_first_datagrams_keep_the_long_flow(self):
        """Две связки одного логина с одного адреса: первая датаграмма потока B пришла раньше, чем потока A (B забрал сокет
        связки A). Поток A кончился, клиент закрыл связку A — поток B живёт (до 5в2 он умирал вместе с ней)."""
        ca, ua, bnd = self.assoc()
        cb, ub, _ = self.assoc()
        self.assertEqual(self.ask(ub, bnd, b"B1"), b"B1")
        self.assertEqual(self.ask(ua, bnd, b"A1"), b"A1")
        time.sleep(0.3)
        self.assertEqual(self.ask(ub, bnd, b"B2"), b"B2")       # поток B идёт, поток A молчит
        ca.close()
        time.sleep(0.3)
        self.assertEqual(self.ask(ub, bnd, b"B3"), b"B3")
        self.assertEqual(self.counts(), (1, 0, 1))
        left = self.box.call(lambda: [b.caddr[1] for b in self.box.srv.binds.values()])
        self.assertEqual(left, [ub.getsockname()[1]])            # ушло сопоставление умолкшего потока A
        self.assertEqual(set(self.echo.udp_from), {ts.A1})

    def test_sending_only_flow_counts_as_alive(self):
        """Поток, который только шлёт (ответов нет), — живой: «без дела» — по датаграммам в обе стороны, и клиента тоже."""
        sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sink.bind((ts.SITE, 0))
        self.addCleanup(sink.close)
        ca, ua, bnd = self.assoc()
        cb, ub, _ = self.assoc()
        ub.sendto(ts.udp_pkt(ts.SITE, sink.getsockname()[1], b"up0"), bnd)     # поток B — раньше A, дальше только шлёт
        time.sleep(0.1)
        self.assertEqual(self.ask(ua, bnd, b"A1"), b"A1")
        for i in range(1, 5):
            time.sleep(0.1)
            ub.sendto(ts.udp_pkt(ts.SITE, sink.getsockname()[1], b"up%d" % i), bnd)
        time.sleep(0.1)
        ca.close()
        time.sleep(0.3)
        left = self.box.call(lambda: [b.caddr[1] for b in self.box.srv.binds.values()])
        self.assertEqual(left, [ub.getsockname()[1]])

    def test_receiving_only_flow_counts_as_alive(self):
        """Поток, который только принимает (одна датаграмма давно, потом поток ответов: видео, звонок на приём), — живой."""
        st = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        st.bind((ts.SITE, 0))
        st.settimeout(3)
        self.addCleanup(st.close)

        def stream():
            try:
                d, a = st.recvfrom(2048)
                for _ in range(12):
                    st.sendto(b"frame", a)
                    time.sleep(0.1)
            except OSError:
                pass
        threading.Thread(target=stream, daemon=True).start()
        ca, ua, bnd = self.assoc()
        cb, ub, _ = self.assoc()
        ub.sendto(ts.udp_pkt(ts.SITE, st.getsockname()[1], b"play"), bnd)      # поток B: одна датаграмма — и приём
        time.sleep(0.1)
        self.assertEqual(self.ask(ua, bnd, b"A1"), b"A1")                   # поток A: позже, потом тишина
        time.sleep(0.6)
        ca.close()
        time.sleep(0.2)
        left = self.box.call(lambda: [b.caddr[1] for b in self.box.srv.binds.values()])
        self.assertEqual(left, [ub.getsockname()[1]])

    def test_last_association_takes_every_mapping(self):
        ca, ua, bnd = self.assoc()
        cb, ub, _ = self.assoc()
        self.assertEqual(self.ask(ua, bnd, b"a"), b"a")
        self.assertEqual(self.ask(ub, bnd, b"b"), b"b")
        ca.close()
        cb.close()
        time.sleep(0.3)
        self.assertEqual(self.counts(), (0, 0, 0))
        self.assertIsNone(self.ask(ub, bnd, b"late", timeout=0.6))

    def test_unused_association_takes_nothing(self):
        """Связка, по которой датаграмм не было (её сокет не забран), кончилась — сопоставления остальных на месте, и через
        ASSOC_QUIET тоже. Её сокет — запасной у соседней (решения Ч, часть 5; test_v127_ch5.SwapTest)."""
        ca, ua, bnd = self.assoc()
        cb, ub, _ = self.assoc()
        self.assertEqual(self.ask(ua, bnd, b"a"), b"a")
        cb.close()
        time.sleep(0.3)
        self.assertEqual(self.counts(), (1, 1, 1))
        self.assertEqual(self.ask(ua, bnd, b"a2"), b"a2")
        ca.close()
        time.sleep(0.2)
        self.assertEqual(self.counts(), (0, 0, 0))

    def test_mappings_never_outnumber_associations(self):
        """Шесть потоков, четыре связки кончились: сопоставлений два — у потоков, по которым шли датаграммы последними
        (сокетов столько же, сколько связок с датаграммами, — как до 5в2)."""
        flows = [self.assoc() for _ in range(6)]
        bnd = flows[0][2]
        for _, u, _ in flows:
            self.assertEqual(self.ask(u, bnd, b"x"), b"x")
        time.sleep(0.3)
        for _, u, _ in flows[4:]:
            self.assertEqual(self.ask(u, bnd, b"y"), b"y")
        for c, _, _ in reversed(flows[:4]):
            c.close()
        time.sleep(0.3)
        self.assertEqual(self.counts(), (2, 0, 1))
        for _, u, _ in flows[4:]:
            self.assertEqual(self.ask(u, bnd, b"z"), b"z")

    def test_groups_are_per_login(self):
        """Два логина с одного адреса — две группы: конец связки одного не уносит сопоставлений другого, а последняя связка
        логина уносит его сопоставления и только их."""
        ca, ua, bnd = self.assoc(src="127.0.0.71")
        self.assertEqual(self.ask(ua, bnd, b"a"), b"a")
        cb, ub, _ = self.assoc(BOT, BOT_PW, src="127.0.0.71")
        self.assertEqual(self.ask(ub, bnd, b"b"), b"b")
        ca2, ua2, _ = self.assoc(src="127.0.0.71")
        self.assertEqual(self.ask(ua2, bnd, b"a2"), b"a2")
        cb.close()
        time.sleep(0.3)
        self.assertEqual(self.counts(), (2, 0, 1))
        self.assertEqual(self.ask(ua, bnd, b"a3"), b"a3")
        self.assertEqual(self.ask(ua2, bnd, b"a4"), b"a4")
        self.assertIsNone(self.ask(ub, bnd, b"b2", timeout=0.6))
        self.assertEqual(self.echo.udp_from.count(ts.A2), 1)

    def test_explicit_port_ends_alone(self):
        """Связка с портом из запроса — не в группе: её конец уносит её сопоставление, группа того же логина на месте."""
        p1 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        p1.bind(("127.0.0.72", 0))
        port1 = p1.getsockname()[1]
        p1.close()
        ca, ua, bnd = self.assoc(src="127.0.0.72")
        self.assertEqual(self.ask(ua, bnd, b"a"), b"a")
        ce, ue, _ = self.assoc(src="127.0.0.72", cport=port1)
        self.assertEqual(self.ask(ue, bnd, b"e"), b"e")
        ce.close()
        time.sleep(0.3)
        self.assertEqual(self.counts(), (1, 0, 1))
        self.assertEqual(self.ask(ua, bnd, b"a2"), b"a2")
        self.assertIsNone(self.ask(ue, bnd, b"e2", timeout=0.6))

    def test_new_dns_servers_forget_names_of_mappings(self):
        """Настройки перечитаны (тот же пароль): сопоставление живо и знает нового пользователя — другие серверы DNS, имя
        спрашивается заново (а не из кэша прежнего)."""
        c, u, bnd = self.assoc()
        u.sendto(ts.udp_pkt("site.test", self.echo.port, b"n1"), bnd)
        self.assertTrue(u.recvfrom(2048)[0].endswith(b"n1"))
        self.box.write(self.cfg(dns=["127.0.0.53", "127.0.0.53"]))
        u.sendto(ts.udp_pkt("site.test", self.echo.port, b"n2"), bnd)
        self.assertTrue(u.recvfrom(2048)[0].endswith(b"n2"))
        self.assertEqual(len(self.dns.asked), 2)


# ===================================================================================== Н18: ответ — с того адреса
class ReplyFromTest(ts.Base):
    """Порт слушает все адреса (0.0.0.0, как у панели): клиент шлёт на 127.0.0.5 — ответ должен прийти с 127.0.0.5, а не с
    адреса, который ядро выбрало бы само (127.0.0.1). Сокет UDP клиента «подключён» к адресу из ответа — как у hev и
    sing-box: ответ с другого адреса он не принимает."""

    def setUp(self):
        super().setUp()
        for _ in range(50):
            t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            t.bind(("0.0.0.0", 0))
            port = t.getsockname()[1]
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                u.bind(("0.0.0.0", port))
            except OSError:
                t.close()
                u.close()
                continue
            t.listen(64)
            break
        self.box.call(self.box.srv.set_listeners, [t, u])
        self.port = port

    def assoc_to(self, host, src="127.0.0.1"):
        c, m, st = ts.hello(self.port, ANNA, ANNA_PW, src, host=host)
        self.addCleanup(c.close)
        self.assertEqual(st, b"\x01\x00")
        rep, bnd = ts.request(c, 3, "0.0.0.0", 0, atyp=1)
        self.assertEqual((rep, bnd), (0, (host, self.port)))
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(u.close)
        u.bind((src, 0))
        u.connect(bnd)
        u.settimeout(2)
        return c, u

    def test_reply_from_the_address_the_client_sent_to(self):
        c, u = self.assoc_to("127.0.0.5")
        u.send(pkt(self.echo.port, b"ping"))
        self.assertTrue(u.recv(2048).endswith(b"ping"))

    def test_two_addresses_at_once(self):
        c5, u5 = self.assoc_to("127.0.0.5", "127.0.0.75")
        c6, u6 = self.assoc_to("127.0.0.6", "127.0.0.76")
        for _ in range(3):
            u6.send(pkt(self.echo.port, b"six"))
            u5.send(pkt(self.echo.port, b"five"))
            self.assertTrue(u5.recv(2048).endswith(b"five"))
            self.assertTrue(u6.recv(2048).endswith(b"six"))

    def test_handed_udp_socket_reports_destinations(self):
        on = self.box.call(lambda: [s.getsockopt(socket.IPPROTO_IP, si.IP_PKTINFO) for s in self.box.srv.udp])
        self.assertEqual(on, [1])


class ReplyAncTest(unittest.TestCase):
    """Адрес назначения датаграммы (ancillary приёма) → ancillary ответа: IPv4 — in_pktinfo с адресом в ipi_spec_dst,
    IPv6 (и IPv4 на двойном сокете — ::ffff:a.b.c.d) — in6_pktinfo; интерфейс — только у fe80::/10."""

    def v4sock(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(s.close)
        return s

    def test_ipv4(self):
        data = struct.pack("=i4s4s", 3, socket.inet_aton("192.0.2.1"), socket.inet_aton("192.0.2.100"))
        self.assertEqual(si._reply_anc(self.v4sock(), [(socket.IPPROTO_IP, si.IP_PKTINFO, data)]),
                         [(socket.IPPROTO_IP, si.IP_PKTINFO,
                           struct.pack("=i4s4s", 0, socket.inet_aton("192.0.2.100"), bytes(4)))])

    def test_ipv6_global_and_mapped(self):
        for a in ("2001:db8:e2e::100", "::ffff:192.0.2.100"):
            dst = socket.inet_pton(socket.AF_INET6, a)
            got = si._reply_anc(self.v4sock(), [(socket.IPPROTO_IPV6, si.IPV6_PKTINFO, dst + struct.pack("=i", 7))])
            self.assertEqual(got, [(socket.IPPROTO_IPV6, si.IPV6_PKTINFO, dst + struct.pack("=i", 0))], a)

    def test_ipv6_link_local_keeps_the_interface(self):
        dst = socket.inet_pton(socket.AF_INET6, "fe80::1")
        got = si._reply_anc(self.v4sock(), [(socket.IPPROTO_IPV6, si.IPV6_PKTINFO, dst + struct.pack("=i", 7))])
        self.assertEqual(got[0][2], dst + struct.pack("=i", 7))

    def test_nothing_known(self):
        self.assertEqual(si._reply_anc(self.v4sock(), []), [])
        self.assertEqual(si._reply_anc(self.v4sock(), [(socket.IPPROTO_IP, si.IP_PKTINFO, b"short")]), [])


# ===================================================================================== Н19: облако с NAT 1:1
class PublicBndTest(unittest.TestCase):
    def test_private_address_and_a_client_from_the_internet(self):
        own = frozenset({"10.0.0.5"})
        self.assertEqual(si.bnd_for("10.0.0.5", "198.51.100.1", own, ("203.0.113.9",)), "203.0.113.9")
        # того же вида: IPv6 — IPv6, IPv4 — IPv4 (сервер без IPv4 — тоже)
        self.assertEqual(si.bnd_for("fd00::5", "2001:db8::1", own, ("203.0.113.9", "2001:db8:ffff::9")),
                         "2001:db8:ffff::9")
        self.assertEqual(si.bnd_for("10.0.0.5", "198.51.100.1", own, ("2001:db8:ffff::9", "203.0.113.9")),
                         "203.0.113.9")
        # частный адрес в списке — не ему (из интернета недостижим); того же вида нет — нули, как до 5в2
        self.assertEqual(si.bnd_for("10.0.0.5", "198.51.100.1", own, ("192.168.1.10", "203.0.113.9")), "203.0.113.9")
        self.assertEqual(si.bnd_for("10.0.0.5", "198.51.100.1", own, ("2001:db8:ffff::9",)), "0.0.0.0")
        self.assertEqual(si.bnd_for("fd00::5", "2001:db8::1", own, ("203.0.113.9",)), "::")
        self.assertEqual(si.bnd_for("10.0.0.5", "198.51.100.1", own), "0.0.0.0")

    def test_otherwise_the_address_it_connected_to(self):
        pub = ("203.0.113.9",)
        self.assertEqual(si.bnd_for("10.0.0.5", "10.0.0.9", public=pub), "10.0.0.5")          # клиент в локальной сети
        self.assertEqual(si.bnd_for("203.0.113.5", "198.51.100.1", public=pub), "203.0.113.5")  # публичный на интерфейсе
        self.assertEqual(si.bnd_for("127.0.0.1", "127.0.0.1", public=pub), "127.0.0.1")

    def test_settings_file(self):
        cfg = si.build_config([], "10.8.3.0/24", public=["203.0.113.9", "2001:db8::9"])
        self.assertEqual(cfg["public"], ["203.0.113.9", "2001:db8::9"])
        self.assertNotIn("public", si.build_config([], "10.8.3.0/24"))      # нет — файл как до 5в2
        self.assertEqual(si.Conf(dict(cfg, public=["203.0.113.9", "203.0.113.9", "2001:db8::9"])).public,
                         ("203.0.113.9", "2001:db8::9"))
        self.assertEqual(si.Conf(si.build_config([], "10.8.3.0/24")).public, ())
        with self.assertRaises(ValueError):
            si.Conf(dict(cfg, public=["vpn.example.com"]))


class PublicLiveTest(ts.Base):
    """Настоящий ответ на UDP ASSOCIATE: адрес, на который подключился клиент, — «частный» (127.0.0.1 в этом тесте), клиент
    — «из интернета» (127.0.0.20): в ответе — публичный адрес из настроек, а не нули."""

    def test_public_address_in_the_answer(self):
        with mock.patch.object(si, "LOCAL_NETS", (si.ipaddress.ip_network("127.0.0.1/32"),)):
            self.assertTrue(self.box.write(self.cfg(public=["127.0.0.9"]))["ok"])
            c, m, st = ts.hello(self.port, ANNA, ANNA_PW, "127.0.0.20")
            self.addCleanup(c.close)
            rep, bnd = ts.request(c, 3, "0.0.0.0", 0, atyp=1)
            self.assertEqual((rep, bnd), (0, ("127.0.0.9", self.port)))
            self.assertTrue(self.box.write(self.cfg())["ok"])               # публичного нет — нули, как до 5в2
            c2, m, st = ts.hello(self.port, ANNA, ANNA_PW, "127.0.0.20")
            self.addCleanup(c2.close)
            self.assertEqual(ts.request(c2, 3, "0.0.0.0", 0, atyp=1), (0, ("0.0.0.0", self.port)))


class PublicAddrsTest(unittest.TestCase):
    """Панель: публичные адреса для программы — входящие адреса SOCKS5; имя разбирается в своём потоке, не чаще раза в
    PUBLIC_EVERY, проход его не ждёт."""

    def setUp(self):
        socksbox._public.clear()
        socksbox._public_busy.clear()
        self.addCleanup(socksbox._public.clear)
        self.calls = []
        self.answer = ["2001:db8::7", "198.51.100.7", "198.51.100.3"]
        self.gate = threading.Event()

    def lookup(self, name):
        self.calls.append(name)
        self.gate.wait(3)
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer

    def wait(self):
        for _ in range(100):
            if not socksbox._public_busy:
                return
            time.sleep(0.02)
        self.fail("the lookup did not finish")

    def test_addresses_as_they_are(self):
        self.assertEqual(socksbox.public_addrs(["203.0.113.5", "[2001:db8::5]", "", None, "203.0.113.5"]),
                         ["203.0.113.5", "2001:db8::5"])

    def test_name_in_the_background(self):
        t0 = time.monotonic()
        got = socksbox.public_addrs(["vpn.example", "203.0.113.5"], self.lookup)
        self.assertLess(time.monotonic() - t0, 0.5)             # проход не ждёт DNS (разбор ждёт ворот до 3 с)
        self.assertEqual(got, ["203.0.113.5"])                  # имени ещё нет
        self.gate.set()
        self.wait()
        got = socksbox.public_addrs(["vpn.example", "203.0.113.5"], self.lookup)
        self.assertEqual(got, ["198.51.100.3", "198.51.100.7", "2001:db8::7", "203.0.113.5"])    # по возрастанию, IPv4 первым
        socksbox.public_addrs(["vpn.example"], self.lookup)
        self.assertEqual(self.calls, ["vpn.example"])           # не чаще раза в PUBLIC_EVERY

    def test_again_after_a_while_and_a_failure_keeps_the_old(self):
        self.gate.set()
        socksbox.public_addrs(["vpn.example"], self.lookup)
        self.wait()
        with socksbox._public_lock:
            socksbox._public["vpn.example"] = (socksbox._public["vpn.example"][0], 0.0)    # срок вышел
        self.answer = OSError("no answer")
        self.assertEqual(socksbox.public_addrs(["vpn.example"], self.lookup),
                         ["198.51.100.3", "198.51.100.7", "2001:db8::7"])
        self.wait()
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(socksbox.public_addrs(["vpn.example"], self.lookup), ["198.51.100.3", "198.51.100.7", "2001:db8::7"])
        until = socksbox._public["vpn.example"][1] - time.monotonic()
        self.assertTrue(0 < until <= socksbox.PUBLIC_RETRY + 1, until)

    def test_one_lookup_at_a_time(self):
        socksbox.public_addrs(["vpn.example"], self.lookup)
        socksbox.public_addrs(["vpn.example"], self.lookup)
        self.gate.set()
        self.wait()
        self.assertEqual(self.calls, ["vpn.example"])


class PanelPublicTest(unittest.TestCase):
    """Проход пишет в файл программы входящие адреса SOCKS5 (выбранный — первым), а пользователи через API
    (apply_users) их сохраняют."""

    @classmethod
    def setUpClass(cls):
        from app import panel
        cls.e = panel.engine

    def test_pass_gives_the_incoming_addresses(self):
        st = {"settings": {"public_host": "203.0.113.5",
                           "socks": {"client_host": "198.51.100.20", "extra_hosts": ["2001:db8::20"]}}}
        with mock.patch.object(socksbox, "program_config", return_value={}) as pc, \
                mock.patch.object(socksbox, "own_addrs", return_value=[]), \
                mock.patch.object(socksbox, "dns_for", return_value=[]):
            self.e._socks_program(mock.Mock(kind="router", link=None), st, "/nonexistent", awgserver.ServerConf())
        self.assertEqual(pc.call_args.kwargs["public"], ["198.51.100.20", "203.0.113.5", "2001:db8::20"])

    def test_users_through_the_api_keep_them(self):
        hd = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, hd)
        sconf = "[Interface]\nAddress = 10.8.3.1/24\nListenPort = 4777\n"
        sc = awgserver.parse(sconf)
        socksbox.sync_program(hd, socksbox.program_config(hd, sc, ["10.8.3.1"], None, ["203.0.113.5"],
                                                          public=["203.0.113.9"]))
        socksbox.add_user(sc)
        with mock.patch.object(socksbox, "control", return_value={"ok": True}):
            self.assertTrue(socksbox.apply_users(hd, sc))
        with open(os.path.join(socksbox.run_dir(hd), socksbox.INPUT_CONF)) as f:
            f = json.load(f)
        self.assertEqual((len(f["users"]), f["public"]), (1, ["203.0.113.9"]))


# ===================================================================================== Н20: предел до логина
class FakeListener:
    """Слушающий сокет, который отдаёт настоящие соединения с подставленным адресом клиента (в песочнице нет IPv6)."""

    def __init__(self, test):
        self.t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.t.bind((ts.LO, 0))
        self.t.listen(64)
        self.t.settimeout(3)
        test.addCleanup(self.t.close)
        self.addrs = []
        self.test = test

    def connect(self, ip):
        c = socket.create_connection(self.t.getsockname(), timeout=5)
        self.test.addCleanup(c.close)
        self.addrs.append((ip, 40000 + len(self.addrs), 0, 0) if ":" in ip else (ip, 40000 + len(self.addrs)))
        return c

    def accept(self):
        if not self.addrs:
            raise BlockingIOError()
        c, _ = self.t.accept()
        return c, self.addrs.pop(0)


class PreLoginNetTest(ts.Base):
    def come(self, ips):
        fl = FakeListener(self)
        cs = [fl.connect(ip) for ip in ips]
        self.box.call(self.box.srv.on_accept, fl)
        return cs

    def counts(self):
        def go():
            srv = self.box.srv
            return srv.pre_total, sum(srv.pre.values()), sum(len(d) for d in srv.pre_net.values())
        return self.box.call(go)

    def test_keys(self):
        self.assertEqual(si.pre_keys("192.0.2.1"), ("192.0.2.1", "192.0.2.1"))
        self.assertEqual(si.pre_keys("2001:db8:1:2::5"), ("2001:db8:1:2::/64", "net:2001:db8:1::/48"))

    def test_limit_per_48(self):
        """С одной сети /48 (из разных /64) — не больше PRE_PER_NET сразу; другая /48 входит."""
        with mock.patch.object(si, "PRE_PER_NET", 4):
            cs = self.come([f"2001:db8:1:{i}::5" for i in range(1, 6)] + ["2001:db8:2::5"])
            time.sleep(0.2)
            self.assertEqual([ts.closed_soon(c, 0.3) for c in cs], [False] * 4 + [True, False])
            self.assertEqual(self.counts(), (5, 5, 5))
            self.assertEqual(self.box.call(lambda: self.box.srv.st["evicted"]), 0)

    def test_full_evicts_the_oldest_of_the_biggest_net(self):
        """Всего полно: новое соединение вытесняет самое старое ждущее у сети, у которой ждущих больше всех (/48 из трёх
        /64), а не отказ всем — и пользователь с другого адреса входит."""
        with mock.patch.object(si, "PRE_TOTAL", 5):
            cs = self.come(["127.0.0.80", "2001:db8:1:1::5", "2001:db8:1:2::5", "2001:db8:1:3::5", "2001:db8:2::5"])
            time.sleep(0.2)
            new = self.come(["127.0.0.81"])[0]
            time.sleep(0.2)
            self.assertEqual([ts.closed_soon(c, 0.3) for c in cs], [False, True, False, False, False])
            self.assertEqual(self.counts(), (5, 5, 5))
            self.assertEqual(self.box.call(lambda: self.box.srv.st["evicted"]), 1)
            new.sendall(b"\x05\x01\x02")
            self.assertEqual(ts.recvn(new, 2), b"\x05\x02")       # вошедший — обычное соединение до логина

    def test_refused_by_its_own_limit_evicts_nobody(self):
        with mock.patch.object(si, "PRE_TOTAL", 3), mock.patch.object(si, "PRE_PER_KEY", 2):
            cs = self.come(["127.0.0.82", "127.0.0.82", "127.0.0.83"])
            time.sleep(0.2)
            extra = self.come(["127.0.0.82"])[0]
            self.assertTrue(ts.closed_soon(extra, 1))
            self.assertEqual([ts.closed_soon(c, 0.3) for c in cs], [False] * 3)
            self.assertEqual(self.box.call(lambda: self.box.srv.st["evicted"]), 0)

    def test_place_is_free_at_once(self):
        """Закрытое до логина соединение освобождает место сразу (а не когда его задача дойдёт до конца)."""
        cs = self.come(["2001:db8:1:1::5", "2001:db8:1:2::5"])
        time.sleep(0.2)
        self.assertEqual(self.counts(), (2, 2, 2))

        def close_one():
            s = next(iter(next(iter(self.box.srv.pre_net.values()))))
            s.close()
            return self.box.srv.pre_total, dict((k, len(v)) for k, v in self.box.srv.pre_net.items())
        self.assertEqual(self.box.call(close_one), (1, {"net:2001:db8:1::/48": 1}))
        for c in cs:
            c.close()
        time.sleep(0.3)
        self.assertEqual(self.counts(), (0, 0, 0))
        self.assertEqual(self.box.call(lambda: (dict(self.box.srv.pre), dict(self.box.srv.pre_net))), ({}, {}))


if __name__ == "__main__":
    unittest.main()

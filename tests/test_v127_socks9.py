"""1.27.0, этап 2.4, часть 6в2: исправления по находкам замера на тестовом VPS (часть 6в; журнал заметок 2026-12-12 «Н26»–«Н29»,
ответ владельца 2026-12-13 02:01 «как лучше делай» — все четыре, Н26 и Н27 — вариант Б).

Н26 — короткая связка UDP того же логина с того же адреса (вопрос — ответ — конец) уносила сопоставление живого потока рядом:
кончившаяся связка отдавала «самое тихое», а самым свежим было её собственное (только что ответ). Теперь кончившаяся связка
отдаёт то, что первым помолчит ASSOC_QUIET (5 с): живой поток не трогается никогда, сокетов на эти секунды на один больше.
Н27 — каналы ядра для os.splice держало каждое открытое соединение: от своего пользователя (без возможностей ядра) после ~512
соединений новые получали каналы по 8 КБ — процессора на байт в 2,5–6 раз больше. Теперь канал берётся из общего запаса при
чтении и отдаётся пустым: молчащие соединения каналов не держат.
Н28 — проверка назначения датаграммы («нельзя ли туда») на каждую датаграмму стоила больше всего остального пути. Теперь —
запомнена у сопоставления; перечитанные настройки её забывают.
Н29 — выключатель SOCKS5 в режиме хоста менял список «свои адреса» программы DNS (адрес кабеля — только у включённого входа):
перечитывание целиком, соединения с серверами DNS заново. Теперь в списке — без адресов, на которых программа слушает (она
добавляет их сама): выключатель — лёгкое перечитывание.

Настоящие сокеты — сервер входа из test_v127_socks (адреса 127.0.x.x: вся 127/8 — петля). Каждая защита — тестом, который
краснеет при её поломке (проверено ломкой: скрипт вне репозитория)."""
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

from app import awgserver, dnsproxy, socksbox, system  # noqa: E402
from app import socksinput as si  # noqa: E402
from app.engine import dns as dns_mod  # noqa: E402

import test_v127_dnsaddr as da  # noqa: E402
import test_v127_router as tr  # noqa: E402
import test_v127_socks as ts  # noqa: E402

ANNA, ANNA_PW = "anna", "pw-anna-1234567890ab"
QUIET = 0.5                       # ASSOC_QUIET в тестах Н26 (у людей — 5 с)


def pkt(port, data, host=ts.SITE):
    return ts.udp_pkt(host, port, data)


class Flow(threading.Thread):
    """Живой поток UDP через связку (звонок): датаграмма с номером раз в every секунд, ответы эха собираются. Потерянные —
    номера без ответа, кроме последних 0,3 с (ещё в пути)."""

    def __init__(self, u, bnd, port, every=0.01):
        super().__init__(daemon=True)
        self.u, self.bnd, self.port, self.every = u, bnd, port, every
        self.sent, self.got = {}, set()
        self.halted = threading.Event()
        self.end = None

    def run(self):
        i = 0
        while not self.halted.is_set():
            try:
                self.u.sendto(pkt(self.port, b"L%07d" % i), self.bnd)
            except OSError:
                return
            self.sent[i] = time.monotonic()
            i += 1
            until = time.monotonic() + self.every
            while True:
                left = until - time.monotonic()
                if left <= 0:
                    break
                self.u.settimeout(left)
                try:
                    d, _ = self.u.recvfrom(2048)
                except socket.timeout:
                    break
                except OSError:
                    return
                if d[-8:-7] == b"L":
                    self.got.add(int(d[-7:]))

    def halt(self):
        self.end = time.monotonic()
        time.sleep(0.3)
        self.halted.set()
        self.join(3)

    def lost(self):
        return [i for i, t in self.sent.items() if i not in self.got and t < self.end - 0.3]


class GroupBase(ts.Base):
    def setUp(self):
        super().setUp()
        p = mock.patch.object(si, "ASSOC_QUIET", QUIET)
        p.start()
        self.addCleanup(p.stop)

    def assoc(self, src="127.0.0.80"):
        c, m, st = ts.hello(self.port, ANNA, ANNA_PW, src)
        self.assertEqual(st, b"\x01\x00")
        rep, bnd = ts.request(c, 3, "0.0.0.0", 0, atyp=1)
        self.assertEqual(rep, 0)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind((src, 0))
        u.settimeout(3)
        self.addCleanup(u.close)
        self.addCleanup(c.close)
        return c, u, bnd

    def ask(self, u, bnd, data, timeout=3.0, host=ts.SITE, port=None):
        u.settimeout(timeout)
        u.sendto(pkt(port or self.echo.port, data, host), bnd)
        try:
            d, _ = u.recvfrom(2048)
        except socket.timeout:
            return None
        return d[-len(data):]

    def counts(self):
        s = self.box.srv
        return self.box.call(lambda: (len(s.binds), sum(len(w) for w in s.waiting.values()), len(s.groups)))

    def ports_left(self):
        return self.box.call(lambda: sorted(b.caddr[1] for b in self.box.srv.binds.values()))


# ================================================================================= Н26: короткая связка рядом с живым потоком
class ShortAssocTest(GroupBase):
    def test_short_associations_leave_the_live_flow(self):
        """Сценарий assoc2 стенда замера: живой поток раз в 10 мс и три короткие связки того же логина с того же адреса
        (вопрос — ответ — конец): поток не теряет ни одной датаграммы, сопоставления коротких уходят, когда помолчат."""
        cl, ul, bnd = self.assoc()
        f = Flow(ul, bnd, self.echo.port)
        f.start()
        time.sleep(0.2)
        for i in range(3):
            cs, us, _ = self.assoc()
            self.assertEqual(self.ask(us, bnd, b"Q%d" % i), b"Q%d" % i)
            cs.close()
            time.sleep(0.1)
        time.sleep(QUIET + 0.4)
        f.halt()
        self.assertGreater(len(f.got), 50)
        self.assertEqual(f.lost(), [])
        self.assertEqual(self.counts(), (1, 0, 1))
        self.assertEqual(self.ports_left(), [ul.getsockname()[1]])

    def test_debt_is_paid_when_a_mapping_goes_quiet(self):
        """Кончилась связка — её сопоставление уходит не сразу (ещё не тихое), а когда помолчит ASSOC_QUIET; живое — нет."""
        cl, ul, bnd = self.assoc()
        f = Flow(ul, bnd, self.echo.port)
        f.start()
        cs, us, _ = self.assoc()
        self.assertEqual(self.ask(us, bnd, b"q"), b"q")
        cs.close()
        time.sleep(0.1)
        self.assertEqual(self.counts()[0], 2)                   # долг ещё не отдан: тихих нет
        time.sleep(QUIET + 0.3)
        self.assertEqual(self.counts(), (1, 0, 1))              # помолчало — отдано
        self.assertEqual(self.ports_left(), [ul.getsockname()[1]])
        f.halt()
        self.assertEqual(f.lost(), [])

    def test_already_quiet_goes_at_once(self):
        """hev и sing-box закрывают связку после тишины её потока: её сопоставление уже тихое — уходит сразу, без ожидания."""
        ca, ua, bnd = self.assoc()
        self.assertEqual(self.ask(ua, bnd, b"a"), b"a")
        cb, ub, _ = self.assoc()
        f = Flow(ub, bnd, self.echo.port)
        f.start()
        time.sleep(QUIET + 0.3)                                 # поток A молчит дольше ASSOC_QUIET
        ca.close()
        time.sleep(0.12)
        self.assertEqual(self.counts(), (1, 0, 1))
        self.assertEqual(self.ports_left(), [ub.getsockname()[1]])
        f.halt()
        self.assertEqual(f.lost(), [])

    def test_two_ended_two_go(self):
        """Две короткие связки кончились — группа должна два сопоставления и отдаёт оба тихих; живое остаётся."""
        cl, ul, bnd = self.assoc()
        f = Flow(ul, bnd, self.echo.port)
        f.start()
        shorts = [self.assoc() for _ in range(2)]
        for i, (_c, u, _) in enumerate(shorts):
            self.assertEqual(self.ask(u, bnd, b"s%d" % i), b"s%d" % i)
        for c, _, _ in shorts:
            c.close()
        time.sleep(0.1)
        self.assertEqual(self.box.call(lambda: next(iter(self.box.srv.groups.values())).owed), 2)
        time.sleep(QUIET + 0.3)
        self.assertEqual(self.counts(), (1, 0, 1))
        f.halt()
        self.assertEqual(f.lost(), [])

    def test_last_association_takes_all_and_forgets_the_debt(self):
        """Кончилась последняя связка — уходят все сопоставления, долга и ожидания больше нет."""
        cl, ul, bnd = self.assoc()
        self.assertEqual(self.ask(ul, bnd, b"l"), b"l")
        cs, us, _ = self.assoc()
        self.assertEqual(self.ask(us, bnd, b"s"), b"s")
        cs.close()
        time.sleep(0.1)
        g = self.box.call(lambda: next(iter(self.box.srv.groups.values())))
        self.assertEqual(self.box.call(lambda: (g.owed, g.timer is not None)), (1, True))
        cl.close()
        time.sleep(0.15)
        self.assertEqual(self.counts(), (0, 0, 0))
        self.assertEqual(self.box.call(lambda: (g.owed, g.timer)), (0, None))


class ConstTest(unittest.TestCase):
    def test_quiet_is_a_few_seconds(self):
        """Живой поток (звонок, игра — датаграммы раз в 10–50 мс, паузы до секунды) тихим не становится, а сопоставление
        кончившейся связки уходит через секунды, а не минуты (связок у телефона с hev — по одной на запрос имени)."""
        self.assertTrue(2.0 <= si.ASSOC_QUIET <= 10.0, si.ASSOC_QUIET)


# ================================================================================= Н28: проверка назначения запомнена
class DestCheckTest(GroupBase):
    def setUp(self):
        super().setUp()
        self.calls = []
        orig = si.Conf.denied

        def counted(conf, ip):
            self.calls.append(ip)
            return orig(conf, ip)
        p = mock.patch.object(si.Conf, "denied", counted)
        p.start()
        self.addCleanup(p.stop)

    def test_checked_once_per_destination(self):
        c, u, bnd = self.assoc()
        for i in range(10):
            self.assertEqual(self.ask(u, bnd, b"v%d" % i), b"v%d" % i)
        self.assertEqual(self.calls.count(ts.SITE), 1)
        for i in range(10):
            self.assertEqual(self.ask(u, bnd, b"n%d" % i, host="site.test"), b"n%d" % i)
        # имя: один раз при разборе, один — у сопоставления; дальше — запомнено
        self.assertLessEqual(self.calls.count(ts.SITE), 3)

    def test_refused_destination_is_never_sent(self):
        """Отказ не запоминается как «можно»: каждая датаграмма в подсеть пользователей отброшена."""
        trap = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        trap.bind((ts.A2, 0))
        trap.settimeout(0.3)
        self.addCleanup(trap.close)
        c, u, bnd = self.assoc()
        drops = self.box.call(lambda: self.box.srv.st["udp_drop"])
        tp = trap.getsockname()[1]
        lit = b"\x00\x00\x00\x03" + bytes([len(ts.A2)]) + ts.A2.encode() + tp.to_bytes(2, "big")
        for i in range(3):
            u.sendto(pkt(tp, b"x%d" % i, ts.A2), bnd)          # адрес IPv4
            u.sendto(lit + b"y%d" % i, bnd)                     # тот же адрес строкой (вид «имя»)
            time.sleep(0.05)
        with self.assertRaises(socket.timeout):
            trap.recvfrom(2048)
        self.assertEqual(self.box.call(lambda: self.box.srv.st["udp_drop"]) - drops, 6)
        self.assertEqual(self.ask(u, bnd, b"ok"), b"ok")       # сопоставление живо

    def test_reload_forgets_checked_destinations(self):
        """Настройки перечитаны с подсетью, в которую попал адрес «сайта» (пользователи те же — связка жива): датаграммы
        туда больше не уходят, хотя проверка была запомнена; к другому адресу — уходят."""
        far = ts.Echo("127.1.0.2")
        self.addCleanup(far.close)
        c, u, bnd = self.assoc()
        self.assertEqual(self.ask(u, bnd, b"before"), b"before")
        r = self.box.write(self.cfg(subnet="127.0.0.0/16"))
        self.assertEqual((r["ok"], r["dropped"]), (True, 0))
        self.assertIsNone(self.ask(u, bnd, b"after", timeout=0.6))
        self.assertEqual(self.ask(u, bnd, b"far", host="127.1.0.2", port=far.port), b"far")


# ================================================================================= Н27: каналы ядра только на время передачи
def pipe_fds():
    n = 0
    for fd in os.listdir("/proc/self/fd"):
        try:
            n += os.readlink(f"/proc/self/fd/{fd}").startswith("pipe:")
        except OSError:
            pass
    return n


class PipesLiveTest(ts.Base):
    def pool(self):
        p = self.box.srv.pipes
        return self.box.call(lambda: (p.made, len(p.free)))

    def test_idle_connections_hold_no_pipes(self):
        """Двадцать открытых соединений после обмена молчат — ни одно не держит канал; каналов в процессе — только запас."""
        before = pipe_fds()
        conns = []
        for i in range(20):
            c, rep = ts.connect(self.port, ANNA, ANNA_PW, ts.SITE, self.echo.port)
            self.addCleanup(c.close)
            self.assertEqual(rep, 0)
            self.assertEqual(self.roundtrip(c, b"r%d" % i), b"r%d" % i)
            conns.append(c)
        time.sleep(0.1)
        made, free = self.pool()
        self.assertEqual(made, free)                            # у соединений — ни одного
        self.assertLessEqual(made, 4)
        self.assertEqual(pipe_fds() - before, 2 * made)
        st = self.box.call(self.box.srv.stats)
        self.assertEqual((st["pipes"], st["pipes_free"]), (made, free))
        self.box.call(self.box.srv.close)                       # программа останавливается — запас закрыт
        self.assertEqual(pipe_fds(), before)

    def test_slow_reader_gets_every_byte(self):
        """Получатель медленный: недошедшие байты остаются в канале соединения (канал не отдаётся, пока не пуст) — дошло всё
        и по порядку."""
        c, m, st = ts.hello(self.port, ANNA, ANNA_PW)
        c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        rep, _ = ts.request(c, 1, ts.SITE, self.echo.port)
        self.assertEqual(rep, 0)
        self.addCleanup(c.close)
        data = os.urandom(3 << 20)
        threading.Thread(target=lambda: c.sendall(data), daemon=True).start()
        got = bytearray()
        c.settimeout(10)
        while len(got) < len(data):
            d = c.recv(16384)
            if not d:
                break
            got += d
            if len(got) % (128 << 10) < 16384:
                time.sleep(0.01)                                # получатель отстаёт: канал соединения не пуст
        self.assertEqual(len(got), len(data))
        self.assertTrue(got == data)
        time.sleep(0.1)
        made, free = self.pool()
        self.assertEqual(made, free)

    def test_cut_connection_leaves_no_bytes_to_the_next(self):
        """Соединение оборвано, пока в его канале лежали недошедшие байты: такой канал не идёт в запас — следующее
        соединение (другого пользователя) получает только свои байты."""
        c, m, st = ts.hello(self.port, ANNA, ANNA_PW)
        c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        rep, _ = ts.request(c, 1, ts.SITE, self.echo.port)
        self.assertEqual(rep, 0)
        c.setblocking(False)
        # ждём события (путь встал и в канале есть байты), а не срок: 60 с — только чтобы не висеть вечно; с 10 с тест под
        # нагрузкой падал сам (решения Ч, часть 5)
        end, stuck, held = time.monotonic() + 60, None, []
        while time.monotonic() < end:                           # эхо шлёт назад, а этот клиент не читает: путь встаёт
            try:
                c.send(b"S" * 65536)
                stuck = None
                continue
            except BlockingIOError:
                stuck = stuck or time.monotonic()
            held = self.box.call(lambda: [p.n for s in self.box.srv.sessions for p in s.pumps])
            if any(held) and time.monotonic() - stuck > 0.3:
                break
            time.sleep(0.05)
        self.assertTrue(any(held), held)                        # в канале соединения есть недошедшие байты
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
        c.close()                                               # обрыв (RST)
        time.sleep(0.3)
        c2, rep = ts.connect(self.port, "bot", "pw-bot-1234567890abcd", ts.SITE, self.echo.port)
        self.addCleanup(c2.close)
        for i in range(5):
            self.assertEqual(self.roundtrip(c2, b"clean%d" % i), b"clean%d" % i)

    def test_pipes_are_reused(self):
        """Обмен за обменом на одном соединении — те же каналы из запаса, а не новые каждый раз."""
        made = []
        orig = si.os.pipe2

        def counted(*a):
            made.append(1)
            return orig(*a)
        c, rep = ts.connect(self.port, ANNA, ANNA_PW, ts.SITE, self.echo.port)
        self.addCleanup(c.close)
        with mock.patch.object(si.os, "pipe2", counted):
            for i in range(30):
                self.assertEqual(self.roundtrip(c, b"x%d" % i), b"x%d" % i)
        self.assertLessEqual(len(made), 2)


class PipesTest(unittest.TestCase):
    """Запас каналов: пустой обычной ёмкости — назад в запас; с байтами, меньше обычного и сверх PIPES_FREE — закрыть."""

    @staticmethod
    def is_open(fd):
        try:
            os.fstat(fd)
            return True
        except OSError:
            return False

    def test_give_and_take(self):
        p = si.Pipes()
        a = p.take()
        self.assertGreater(a[2], 0)
        self.assertEqual((p.made, p.full), (1, a[2]))
        p.give(a, True)
        self.assertEqual(p.free, [a])
        self.assertIs(p.take(), a)                              # из запаса, а не новый
        p.give(a, False)                                        # с недошедшими байтами — не в запас
        self.assertEqual((p.free, p.made), ([], 0))
        self.assertFalse(self.is_open(a[0]) or self.is_open(a[1]))

    def test_small_pipe_is_not_kept(self):
        p = si.Pipes()
        a = p.take()
        small = (*os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC), a[2] // 8)
        p.made += 1
        p.give(small, True)
        self.assertEqual(p.free, [])
        self.assertFalse(self.is_open(small[0]))
        p.give(a, True)
        self.assertEqual(p.free, [a])
        p.close()
        self.assertEqual((p.free, p.made), ([], 0))
        self.assertFalse(self.is_open(a[0]))

    def test_spare_limit(self):
        p = si.Pipes()
        got = [p.take() for _ in range(si.PIPES_FREE + 3)]
        for x in got:
            p.give(x, True)
        self.assertEqual((len(p.free), p.made), (si.PIPES_FREE, si.PIPES_FREE))
        p.close()


# ================================================================================= Н29: «свои адреса» программы DNS
NET = "10.8.3.0/24"
CAB = socksbox.cable_layout("10.255.255.240/28")
HOST_END = CAB["router"]


class DnsSelfsTest(da.LiveData):
    """Режим хоста: выключатель SOCKS5 меняет у программы DNS только набор адресов — список «свои адреса» тот же
    (лёгкое перечитывание: соединения с серверами DNS остаются), а адрес кабеля, пока вход включён, программа считает своим."""

    def setUp(self):
        super().setUp()
        self.e = da.eng()
        self.procs = []
        for p in (mock.patch.object(dns_mod, "_trim_log"), mock.patch.object(dns_mod.time, "sleep"),
                  mock.patch("app.wginput.read_conf", return_value=awgserver.parse(da.WG_CONF))):
            p.start()
            self.addCleanup(p.stop)

        def popen(cmd, **kw):
            pr = mock.Mock(pid=2000 + len(self.procs))
            pr.poll.return_value = None
            self.procs.append(pr)
            return pr
        po = mock.patch.object(dns_mod.subprocess, "Popen", side_effect=popen)
        po.start()
        self.addCleanup(po.stop)

    @staticmethod
    def target(socks, **kw):
        h = da.host(**kw)
        if socks:
            h.socks_net, h.socks_lay = NET, CAB
        return h

    def cfg(self, t):
        self.e._sync_dns(t, tr.st(panel_dns=True))
        with open(dns_mod.DNS_CONF) as f:
            return json.load(f)

    def test_selfs_do_not_follow_the_socks_switch(self):
        on, off = self.target(True), self.target(False)
        p_on, p_off = self.e.dns_plan(on), self.e.dns_plan(off)
        self.assertIn(HOST_END, p_on["listen"])
        self.assertNotIn(HOST_END, p_off["listen"])
        self.assertEqual(self.e.dns_selfs(on, p_on), self.e.dns_selfs(off, p_off))
        self.assertEqual(self.e.dns_selfs(on, p_on), ["10.8.1.1", "10.8.2.1"])
        # и выключатели AmneziaWG и WireGuard при включённом SOCKS5 — тот же список
        for kw in ({"awg_off": True}, {"wg_net": None}):
            t = self.target(True, **kw)
            self.assertEqual(self.e.dns_selfs(t, self.e.dns_plan(t)), ["10.8.1.1", "10.8.2.1"], kw)

    def test_socks_switch_is_a_light_reload(self):
        c_on = self.cfg(self.target(True))
        c_off = self.cfg(self.target(False))
        self.assertEqual(len(self.procs), 1)                    # та же программа
        self.assertNotEqual(c_on["listen"], c_off["listen"])
        self.assertTrue(dnsproxy.listen_only(c_on, c_off))
        self.assertTrue(dnsproxy.listen_only(c_off, c_on))

    def test_program_counts_its_listen_addresses_as_its_own(self):
        """Адрес кабеля в списке «свои» не передаётся, но программа, которая на нём слушает, сама его не спрашивает."""
        c_on = self.cfg(self.target(True))
        self.assertNotIn(HOST_END, c_on["self"])
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        path = os.path.join(d, "dns.json")
        with open(path, "w") as f:
            json.dump({**c_on, "stats": os.path.join(d, "s.json")}, f)
        p = dnsproxy.Proxy(path)
        self.assertTrue({HOST_END, "10.8.1.1", "10.8.2.1"} <= p.self_addrs)

    def test_container_mode_as_before(self):
        """Режим контейнера: адрес маршрутизатора — программа слушает его (свой); адреса серверов в VPN — в списке."""
        t = mock.Mock(kind="router", link=dict(tr.LAY))
        self.e._vpn_addr = lambda tg, pr: {"awg": "10.8.1.0", "wg": "10.8.2.1"}.get(pr)
        with mock.patch.object(system, "client_groups", return_value=[("awg", "net", "10.8.1.0/24"),
                                                                      ("wg", "net", "10.8.2.0/24"),
                                                                      ("socks", "net", NET)]):
            on = self.e.dns_plan(t)
        with mock.patch.object(system, "client_groups", return_value=[("awg", "net", "10.8.1.0/24"),
                                                                      ("wg", "net", "10.8.2.0/24")]):
            off = self.e.dns_plan(t)
        self.assertEqual(self.e.dns_selfs(t, on), ["10.8.1.0", "10.8.2.1"])
        self.assertEqual(self.e.dns_selfs(t, on), self.e.dns_selfs(t, off))


if __name__ == "__main__":
    unittest.main()

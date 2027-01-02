"""Исправления проверки Я, чат 4г — свой прокси SOCKS5: сторожа раньше правок (Я13б.23, Я7.12), потом Я7.01 и Я2а.21 (место брошенного
соединения), Я7.02 (`socks5h://`), Я7.03 и Я4б.04 (15 минут), Я7.05 (BBR), Я7.10 (слова под галочкой). Каждый тест красный без своего
исправления или без защиты, которую сторожит."""
import os
import resource
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from app import awgserver, sniproxy, socksbox, socksinput as si, socksout as so  # noqa: E402
import test_v127_ch5 as c5  # noqa: E402
import test_v127_s31e as e31  # noqa: E402
import test_v127_s31g as g31  # noqa: E402
import test_v127_sh2 as sh2  # noqa: E402
import test_v127_socks as ts  # noqa: E402

ANNA, ANNA_PW, BOT, BOT_PW, SRC, wait = c5.ANNA, c5.ANNA_PW, c5.BOT, c5.BOT_PW, sh2.SRC, c5.wait
QUARTER, MINUTES = 15 * 60, 4 * 60        # сколько молчит пропавший клиент и пропавший сайт, прежде чем ядро закроет соединение


def waits(s) -> int:
    """Сколько секунд ядро ждёт молчащую другую сторону этого сокета, и спрашивает ли оно её не реже, чем раз в две минуты."""
    assert s.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE) == 1
    idle, every, tries = (s.getsockopt(socket.IPPROTO_TCP, o) for o in (socket.TCP_KEEPIDLE, socket.TCP_KEEPINTVL, socket.TCP_KEEPCNT))
    assert idle <= 120 and every <= 120, "a router on the way forgets a silent connection sooner"
    return idle + every * tries


def cc_of(s) -> bytes:
    return s.getsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, 16).split(b"\0")[0]


def another_cc() -> bytes:
    """Управление скоростью, которое ядро разрешает и не root'у, но не обычное: в песочнице обычное — и есть bbr."""
    with open("/proc/sys/net/ipv4/tcp_congestion_control") as f:
        usual = f.read().strip()
    with open("/proc/sys/net/ipv4/tcp_allowed_congestion_control") as f:
        return next(x for x in f.read().split() if x != usual).encode()


def leave(c) -> None:
    """Приложение закрыло соединение обычным концом, и его ядро забудет о нём через секунду, а не через минуту."""
    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_LINGER2, 1)
    c.close()


# ==================================================================================== сторожа
class NeighboursTest(sh2.Two):
    """Двое за одним роутером (Я13б.23): датаграммы одного никогда не уходят с адреса другого — по чужим правилам."""

    def test_the_minute_cleaning_keeps_whose_port_it_is(self):
        """Раз в минуту программа забывает старое — но не то, чей сейчас порт: второму логину адреса — по-прежнему свой."""
        _, pa = self.open(ANNA)
        self.box.call(self.box.srv.prune)
        _, pb = self.open(BOT)
        self.assertNotEqual(pa[1], pb[1])
        self.assertEqual(self.echo_udp(self.udp(SRC), pb, b"bot"), b"bot")
        self.assertEqual(self.echo_udp(self.udp(SRC), pa, b"anna"), b"anna")
        self.assertEqual(self.echo.udp_from, [ts.A2, ts.A1])

    def test_and_after_the_association_ended(self):
        """Связка anna кончилась только что — порт ещё её (PORT_KEEP), и уборка этого не отменяет."""
        c, pa = self.open(ANNA)
        c.close()
        self.assertTrue(wait(lambda: self.st("assocs") == 0))
        self.box.call(self.box.srv.prune)
        self.assertNotEqual(self.open(BOT)[1][1], pa[1])


class OnePortTest(c5.Base):
    """У хостинга открыт один порт прокси: запасных нет, оба логина адреса — на нём, по очереди."""

    def test_a_flow_without_an_association_never_takes_the_neighbours(self):
        """Программа anna шлёт с порта, которого вход ещё не видел, а связок у неё уже нет. Потом связался bot: датаграммы anna его связку
        не занимают и с его адреса не уходят."""
        c = self.ask_assoc(ANNA, ANNA_PW, SRC)
        place = self.answered(c, 3)
        c.close()
        self.assertTrue(wait(lambda: self.st("assocs") == 0))
        ua, ub = self.udp(SRC), self.udp(SRC)
        ua.settimeout(0.3)
        self.assertIsNone(self.echo_udp(ua, place, b"anna"))
        self.assertEqual(self.answered(self.ask_assoc(BOT, BOT_PW, SRC), 3), place)
        self.assertIsNone(self.echo_udp(ua, place, b"anna"))
        self.assertEqual(self.echo.udp_from, [])
        self.assertEqual(self.echo_udp(ub, place, b"bot"), b"bot")
        self.assertEqual(self.echo.udp_from, [ts.A2])


class PortSocketsTest(unittest.TestCase):
    """Сокеты порта прокси: их открывает панель (Я7.12)."""

    def setUp(self):
        self.port = sh2.window()

    def listen(self, **kw):
        out = si.listen_sockets(self.port, **kw)
        for s in out:
            self.addCleanup(s.close)
        return out

    def test_a_server_without_ipv6(self):
        """Ядро IPv6 не умеет — порт открыт на IPv4: весь, и запасные тоже."""
        real = socket.socket

        def old(family=socket.AF_INET, *a, **kw):
            if family == socket.AF_INET6:
                raise OSError(97, "Address family not supported by protocol")
            return real(family, *a, **kw)
        with mock.patch.object(si.socket, "socket", old):
            got = self.listen(extra=[self.port + 1])
        self.assertEqual([(s.family, s.type, s.getsockname()) for s in got],
                         [(socket.AF_INET, socket.SOCK_STREAM, ("0.0.0.0", self.port)), (socket.AF_INET, socket.SOCK_DGRAM, ("0.0.0.0", self.port)),
                          (socket.AF_INET, socket.SOCK_DGRAM, ("0.0.0.0", self.port + 1))])

    def test_udp_taken_by_another_program(self):
        """UDP этого порта держит другая программа, и делиться согласна (SO_REUSEADDR) — порт всё равно занят: иначе «работает», а
        датаграммы уходили бы ей."""
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(u.close)
        u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        u.bind(("0.0.0.0", self.port))
        with self.assertRaises(OSError):
            self.listen(host="0.0.0.0")

    def test_a_busy_spare_port_changes_nothing_else(self):
        """Занят один из запасных — без него, остальные те же и по-прежнему двойные (и IPv6)."""
        real, hosts = si._listener, []

        def busy(typ, host, port):
            hosts.append(host)
            if port == self.port + 1:
                raise OSError(98, "Address already in use")
            return real(typ, "0.0.0.0", port)
        with mock.patch.object(si, "_listener", busy):
            got = self.listen(extra=[self.port + 1, self.port + 2])
        self.assertEqual([s.getsockname()[1] for s in got], [self.port, self.port, self.port + 2])
        self.assertEqual(set(hosts), {"::"})

    def test_open_again_right_after_the_program_ended(self):
        """Программа закрылась первой — её прежние соединения ещё доживают в ядре, а порт открывается снова сразу."""
        ls = self.listen(host="0.0.0.0")[0]
        c = socket.create_connection((ts.LO, self.port), timeout=5)
        s, _ = ls.accept()
        s.close()                                            # первой закрыла программа: соединение доживает на её стороне
        self.assertEqual(c.recv(1), b"")
        c.close()
        ls.close()
        time.sleep(0.05)
        self.assertEqual(len(self.listen(host="0.0.0.0", have={("udp", self.port)})), 1)


class ProgramTest(unittest.TestCase):
    """Программа входа отдельным процессом — как у людей."""

    def start(self, **kw):
        d = tempfile.mkdtemp()
        conf, self.ctl = os.path.join(d, "input.json"), os.path.join(d, "ctl.sock")
        si.write_config(conf, ts.users_cfg(ts.Base.USERS))
        if kw.pop("stale", False):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.bind(self.ctl)
        p = subprocess.Popen([sys.executable, "-m", "app.socksinput", "--conf", conf, "--ctl", self.ctl, "--log", os.path.join(d, "log")],
                             cwd=ROOT, **kw)
        self.addCleanup(p.wait, 10)
        self.addCleanup(p.terminate)
        return p

    def says(self):
        try:
            return si.control(self.ctl, {"op": "stats"}).get("ok")
        except (OSError, ValueError):
            return False

    def test_open_files_up_to_the_hard_limit(self):
        """Обычный предел открытых файлов — 1024, а нужно до шести на соединение: программа поднимает его до наибольшего дозволенного."""
        p = self.start(preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (256, 900)))
        self.assertTrue(wait(self.says, 20))
        self.assertEqual(resource.prlimit(p.pid, resource.RLIMIT_NOFILE), (900, 900))

    def test_starts_over_the_file_of_a_killed_one(self):
        """Прежнюю программу убили — её ctl.sock остался на диске: новая запускается поверх него."""
        self.start(stale=True)
        self.assertTrue(wait(self.says, 20))


class SpareDescriptorsTest(unittest.TestCase):
    """Дескрипторы кончились, и место, которое освобождает каждый вопрос панели, хотели бы занять новые соединения."""
    LIMIT = 60
    setUp, stop, fill = (getattr(c5.NoDescriptorsTest, x) for x in ("setUp", "stop", "fill"))

    def spare(self):
        d = f"/proc/{self.proc.pid}/fd"
        n = 0
        for x in os.listdir(d):
            try:
                n += os.readlink(f"{d}/{x}") == "/dev/null"
            except OSError:
                pass
        return n

    def test_they_come_back_after_every_message(self):
        usual = self.spare()
        self.assertGreaterEqual(usual, si.CTL_SPARE)
        self.fill()
        for _ in range(5):
            c = socket.create_connection((ts.LO, self.port), timeout=5)
            self.addCleanup(c.close)
        for _ in range(3):
            self.assertTrue(si.control(self.ctl, {"op": "stats"}, timeout=3)["ok"])
            time.sleep(2 * si.ACCEPT_PAUSE + 0.1)
            self.assertEqual(self.spare(), usual)


class SmallThingsTest(c5.Base):
    def connect(self, login=ANNA, pw=ANNA_PW, src=None):
        c, rep = ts.connect(self.port, login, pw, ts.SITE, self.echo.port, src)
        self.addCleanup(c.close)
        self.assertEqual(rep, 0)
        return c

    def test_the_minute_look_leaves_the_living_alone(self):
        c = self.connect()
        self.box.call(self.box.srv.look)
        self.assertEqual(self.roundtrip(c), b"hello")
        self.assertEqual(self.st("sessions"), 1)

    def test_the_look_works_by_itself(self):
        """Взгляд — каждые PRUNE_EVERY, а не только по вызову из теста."""
        self.box.call(self.box.srv.close)
        self.patch(PRUNE_EVERY=0.05)
        seen = []
        with mock.patch.object(si.Server, "look", lambda s: seen.append(1)):
            box = ts.Box(self.cfg(), listen=False)
            self.addCleanup(box.close)
            self.assertTrue(wait(lambda: len(seen) > 2))

    def test_small_portions_go_at_once(self):
        """Мелкие сообщения (удалённый стол, игры) не ждут подтверждения прежних: ни к клиенту, ни к сайту."""
        self.connect()
        got = self.box.call(lambda: [x.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY) for s in self.box.srv.sessions for x in s.socks])
        self.assertEqual(got, [1, 1])

    def test_the_places_before_the_login_come_back(self):
        """Соединения, которые вошли, не вошли и бросили на полуслове, мест «до логина» больше не занимают."""
        self.connect(src="127.0.0.20")
        ts.hello(self.port, ANNA, "wrong", "127.0.0.20")[0].close()
        socket.create_connection((ts.LO, self.port), source_address=("127.0.0.20", 0)).close()
        srv = self.box.srv
        self.assertTrue(wait(lambda: self.box.call(lambda: (srv.pre_total, dict(srv.pre), dict(srv.pre_net))) == (0, {}, {})))

    def test_memory_of_names_and_addresses_is_limited(self):
        u = si.User("x", "00", "0" * 64, ts.A1)
        self.patch(DNS_CACHE_MAX=3, DSTS_MAX=2)
        for i in range(5):
            si.Server._cache(u, f"n{i}", ((ts.SITE,), 0.0, 0))
        self.assertEqual(list(u.cache), ["n2", "n3", "n4"])
        c = self.ask_assoc(ANNA, ANNA_PW, SRC)
        place, us = self.answered(c, 3), self.udp(SRC)
        for i in range(2, 7):
            us.sendto(ts.udp_pkt(f"127.0.0.{i}", 9, b"x"), place)
        self.assertEqual(self.echo_udp(us, place), b"x")
        self.assertEqual([len(b.dsts) for b in self.box.call(lambda: list(self.box.srv.binds.values()))], [2])

    def test_a_new_subnet_never_gives_the_servers_own_address(self):
        """Подсеть прокси меньше прежней: номер человека в ней не помещается или достаётся самому серверу — человеку другой."""
        sc = awgserver.parse("[Interface]\nAddress = 10.8.3.1/24\nListenPort = 1\n" + "".join(
            f"[Peer]\nPublicKey = p{n}\nAllowedIPs = 10.8.3.{n}/32\n" for n in (1, 255, 9)))
        socksbox.renumber(sc, "10.9.0.0/24")
        self.assertEqual([p.ip for p in sc.peers], ["10.9.0.2", "10.9.0.3", "10.9.0.9"])


# ==================================================================================== исправления
class Site:
    """Сайт, который принимает соединение и своего конца не шлёт никогда."""

    def __init__(self, test, host=ts.SITE):
        self.t = socket.create_server((host, 0), backlog=50)
        test.addCleanup(self.close)
        self.port = self.t.getsockname()[1]
        self.conns = []

    def take(self):
        self.t.settimeout(5)
        self.conns.append(self.t.accept()[0])
        return self.conns[-1]

    def close(self):
        for s in (self.t, *self.conns):
            s.close()


class ForgottenTest(c5.Base):
    """Я7.01: клиент соединение закрыл, а сайт своё — нет."""

    def setUp(self):
        self.patch(KEEPIDLE=1, KEEPINTVL=1)             # настоящее ядро, только спрашивает каждую секунду
        super().setUp()
        self.site = Site(self)

    def open(self):
        c, rep = ts.connect(self.port, ANNA, ANNA_PW, ts.SITE, self.site.port)
        self.addCleanup(c.close)
        self.assertEqual(rep, 0)
        return c, self.site.take()

    def look(self):
        self.box.call(self.box.srv.look)
        return self.st("sessions")

    def test_its_place_comes_back(self):
        """Клиента давно нет — соединение закрыто и у сайта, место свободно. Раньше — навсегда, а после 2048 таких прокси у человека не
        открывал ничего."""
        c, s = self.open()
        c.sendall(b"hi")
        self.assertEqual(ts.recvn(s, 2), b"hi")
        leave(c)
        self.assertEqual(s.recv(1), b"")
        self.assertTrue(wait(lambda: self.look() == 0, 15))
        s.settimeout(3)
        with self.assertRaises(OSError):                    # и сайту ответить больше некому
            for _ in range(20):
                s.sendall(b"x")
                time.sleep(0.05)

    def test_a_paused_download_is_alive_both_ways(self):
        """Приложение загрузку не читает (видео на паузе), но соединение живо: после взгляда от него к сайту байты идут, как шли."""
        c, s = self.open()
        s.setblocking(False)
        sent = 0
        end = time.monotonic() + 5
        while time.monotonic() < end and not self.box.call(lambda: [p.blocked for x in self.box.srv.sessions for p in x.pumps])[1]:
            try:
                sent += s.send(bytes(65536))
            except BlockingIOError:
                time.sleep(0.01)
        self.assertEqual(self.look(), 1)
        c.sendall(b"still here")
        s.settimeout(5)
        self.assertEqual(ts.recvn(s, 10), b"still here")
        self.assertEqual(len(ts.recvn(c, sent, 10)), sent)

    def test_who_only_finished_sending_is_alive(self):
        """Приложение закончило слать и ждёт ответа (`nc -N`, загрузка на сайт): взгляд его не трогает, ответ доходит."""
        c, s = self.open()
        c.sendall(b"question")
        c.shutdown(socket.SHUT_WR)
        self.assertEqual(ts.recvn(s, 9), b"question")
        for _ in range(5):
            time.sleep(0.7)
            self.assertEqual(self.look(), 1)
        s.sendall(b"answer")
        s.close()
        self.assertEqual(ts.recvn(c, 7), b"answer")
        self.assertTrue(wait(lambda: self.st("sessions") == 0))


class ForgottenExitTest(e31.Case):
    """Я2а.21: то же у выходов SOCKS5 — прокси своего конца не шлёт."""

    def start(self, site):
        for k in ("KEEPIDLE", "KEEPINTVL", "HALF_IDLE"):
            p = mock.patch.object(so, k, 1)
            p.start()
            self.addCleanup(p.stop)
        p = self.proxy(site=site)
        return self.box(p)

    def look(self, b):
        b.prog._look.cancel()
        b.do(b.prog.look)
        return b.stat()["tcp"]

    def test_its_place_comes_back(self):
        def site(c, _to):
            e31.Proxy.hello(c)
            while c.recv(100):
                pass
            time.sleep(30)
        b = self.start(site)
        c = self.conn(b)
        c.sendall(b"hi")
        e31.until(lambda: b.stat()["tcp"] == 1)
        time.sleep(0.2)
        leave(c)
        e31.until(lambda: self.look(b) == 0, 15)

    def test_who_only_finished_sending_is_alive(self):
        def site(c, _to):
            e31.Proxy.hello(c)
            while c.recv(100):
                pass
            time.sleep(3.5)
            c.sendall(b"answer")
            c.shutdown(socket.SHUT_WR)
        b = self.start(site)
        c = self.conn(b)
        c.sendall(b"question")
        c.shutdown(socket.SHUT_WR)
        for _ in range(4):
            time.sleep(0.7)
            self.assertEqual(self.look(b), 1)
        self.assertEqual(e31.recvn(c, 7), b"answer")

    def test_who_finished_sending_is_asked_within_a_minute(self):
        """Ядро сервера помнит соединение, где одна сторона закончила, минуту (nf_conntrack close_wait). Вопрос позже до клиента не дошёл
        бы — место брошенного держалось бы все 15 минут, а ответ сайта после минуты тишины пропадал."""
        def site(c, _to):
            e31.Proxy.hello(c)
            first = c.recv(100)
            if first == b"finish":
                c.shutdown(socket.SHUT_WR)
            c.recv(100)
            time.sleep(5)
        b = self.box(self.proxy(site=site))
        idle = lambda: [x.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE) for s in b.prog.exits["e1"].sessions for x in s.socks]
        c = self.conn(b)
        c.sendall(b"question")
        e31.until(lambda: idle() == [120, 120])
        c.shutdown(socket.SHUT_WR)
        e31.until(lambda: idle() == [30, 120])
        leave(c)
        b.do(lambda: [s.abort() for s in [*b.prog.exits["e1"].sessions]])
        c = self.conn(b)                                    # первым закончил сайт: клиента спрашиваем как обычно
        c.sendall(b"finish")
        self.assertEqual(c.recv(10), b"")
        self.assertEqual(idle(), [120, 120])


class QuarterOfAnHourTest(c5.Base):
    """Я7.03 и Я4б.04: закрытый ноутбук, телефон без сети — пропавшего клиента ждём 15 минут, у всех трёх программ одинаково."""

    def test_the_proxy(self):
        c, rep = ts.connect(self.port, ANNA, ANNA_PW, ts.SITE, self.echo.port)
        self.addCleanup(c.close)
        self.assertEqual(self.box.call(lambda: [waits(x) for s in self.box.srv.sessions for x in s.socks]), [QUARTER, MINUTES])

    def test_the_domain_handler(self):
        a, b = socket.create_server((ts.LO, 0)), socket.create_server((ts.LO, 0))
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        sniproxy.tune(a, client=True)
        sniproxy.tune(b)
        self.assertEqual((waits(a), waits(b)), (QUARTER, MINUTES))
        self.assertEqual(sniproxy.IDLE_TIMEOUT, QUARTER)            # дольше молчащее соединение он всё равно не держит


class HandlerClientTest(g31.Case):
    def test_which_side_is_whose(self):
        """Соединение, которое посредник ведёт сам: 15 минут — стороне клиента, а не сайта."""
        site = socket.create_server((ts.LO, 0))
        self.addCleanup(site.close)
        opened, kept = [], []

        async def direct(ip, port, mark):
            s = socket.create_connection(site.getsockname())
            s.setblocking(False)
            opened.append(s)
            return s

        class Relay(sniproxy.Relay):
            __slots__ = ()

            def __init__(self, cli, out, *a):
                kept.append((waits(cli), waits(out), out is opened[0]))
                super().__init__(cli, out, *a)
        with mock.patch.object(sniproxy, "direct_socket", direct), mock.patch.object(sniproxy, "Relay", Relay):
            c = self.app(self.desk(), g31.OTHER)
            far = site.accept()[0]
            self.addCleanup(far.close)
            self.assertEqual(e31.recvn(far, len(g31.OTHER)), g31.OTHER)
            e31.until(lambda: kept, what="a relay")
            c.close()
        self.assertEqual(kept, [(QUARTER, MINUTES, True)])


    def test_the_one_it_hands_over(self):
        """И соединение, которое он отдал программе выходов."""
        _, b, d = self.both()
        self.got(self.app(d), g31.HELLO)
        self.assertEqual([waits(x) for s in b.do(lambda: [*b.prog.exits["e1"].sessions]) for x in s.socks], [QUARTER, MINUTES])


class PausedExitTest(e31.Case):
    def flood(self, c, _to):
        e31.Proxy.hello(c)
        try:
            for i in range(40_000):
                c.sendall(b"%8d" % i * 128)
            c.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def test_both_sides(self):
        b = self.box(self.proxy())
        self.says(self.conn(b))
        s = next(iter(b.prog.exits["e1"].sessions))
        self.assertEqual([waits(x) for x in s.socks], [QUARTER, MINUTES])

    def test_a_paused_download_goes_on(self):
        """Загрузку поставили на паузу дольше срока, за который прокси должен подтвердить отправленное, — она идёт дальше и целая (Я4б.04)."""
        with mock.patch.object(so, "GONE_MS", 500):
            b = self.box(self.proxy(site=self.flood))
            c = b.connect()
            self.addCleanup(c.close)
            self.assertEqual(e31.recvn(c, 8), b"       0")
            e31.until(lambda: b.ask(op="stats")["held"] > 0, what="a pause")
            time.sleep(4)
            want = 40_000 * 1024 - 8
            got = e31.recvn(c, want, 15)
        self.assertEqual((len(got), got[-8:]), (want, b"   39999"))


class HereOrGoneTest(c5.Base):
    """«В сети» у прокси: пропавшего ждём 15 минут, но «в сети» он — пока отвечает, как у VPN (isOnline на странице — те же 180 с)."""

    def setUp(self):
        super().setUp()
        self.silent = {}                                    # порт клиента → сколько секунд от него ничего нет

    def hush(self):
        def quiet(s):
            try:
                return self.silent.get(s.getpeername()[1], 0.0)
            except OSError:                                 # соединение как раз кончилось
                return 0.0
        self.patch(_quiet=quiet)

    def connect(self, silent=0.0):
        c, _ = ts.connect(self.port, ANNA, ANNA_PW, ts.SITE, self.echo.port)
        self.addCleanup(c.close)
        self.silent[c.getsockname()[1]] = silent
        return c

    def seen(self):
        return si.control(self.box.ctl, {"op": "seen", "users": [ts.A1]})["seen"].get(ts.A1)

    def test_the_kernel_knows(self):
        """Сколько молчит другая сторона — у настоящего соединения: ни данных, ни подтверждений."""
        c = self.connect()
        quiet = lambda: self.box.call(lambda: [si._quiet(s.cli) for s in self.box.srv.sessions])[0]      # noqa: E731
        time.sleep(1.2)
        was = quiet()
        self.assertGreater(was, 1.1)
        self.assertLess(was, 60)
        self.assertEqual(self.roundtrip(c), b"hello")
        self.assertLess(quiet(), was)
        with socket.socket(socket.AF_UNIX) as s:
            self.assertEqual(si._quiet(s), 0.0)                                 # не узнать — считаем, что здесь
        self.assertGreater(si.AWAY, si.KEEPIDLE + si.KEEPINTVL)                 # живой молчит не дольше, и одна проба может пропасть
        self.assertEqual(si.AWAY, 180)

    def test_silence_is_not_presence(self):
        self.hush()
        c = self.connect(silent=si.AWAY)
        self.assertEqual((self.seen(), self.st("online")), (0, 1))
        self.silent[c.getsockname()[1]] = 400
        self.assertEqual((self.seen(), self.st("online", "sessions")), (400, (0, 1)))

    def test_one_living_connection_is_enough(self):
        self.hush()
        for q in (400, 0, 700):
            self.connect(silent=q)
        self.assertEqual((self.seen(), self.st("online")), (0, 1))

    def test_the_latest_of_the_silent(self):
        self.hush()
        for q in (700, 400, 900):
            self.connect(silent=q)
        self.assertEqual(self.seen(), 400)

    def test_the_end_of_a_silent_one_is_not_a_visit(self):
        """Ядро дождалось срока и закрыло пропавшего: «был в сети» — когда от него последний раз что-то пришло, а не сейчас."""
        self.hush()
        self.connect(silent=700)
        self.box.call(lambda: [s.abort() for s in list(self.box.srv.sessions)])
        self.assertEqual(self.st("sessions"), 0)
        self.assertIn(self.seen(), range(700, 720))

    def test_and_does_not_hide_a_later_visit(self):
        self.hush()
        self.connect(silent=700)
        self.connect().close()
        self.assertTrue(wait(lambda: self.st("sessions") == 1))
        self.assertIn(self.seen(), range(20))               # молчит первое, а второе кончилось только что
        self.box.call(lambda: [s.abort() for s in list(self.box.srv.sessions)])
        self.assertIn(self.seen(), range(20))


class SpeedToTheClientTest(c5.Base):
    """Я7.05: BBR — на порту прокси, его ставит панель; принятые соединения наследуют, настройки сервера прежние."""

    def port_with(self, cc):
        self.patch(CC=cc)
        port = sh2.window()
        socks = si.listen_sockets(port, "0.0.0.0")
        self.box.call(self.box.srv.set_listeners, socks)
        self.port = port
        c, rep = ts.connect(port, ANNA, ANNA_PW, ts.SITE, self.echo.port)
        self.addCleanup(c.close)
        self.assertEqual((rep, self.roundtrip(c)), (0, b"hello"))
        return self.box.call(lambda: [cc_of(x) for s in self.box.srv.sessions for x in s.socks])

    def usual(self):
        with open("/proc/sys/net/ipv4/tcp_congestion_control") as f:
            return f.read().strip().encode()

    def test_every_connection_to_a_client(self):
        self.assertEqual(si.CC, b"bbr")
        cc = another_cc()
        self.assertEqual(self.port_with(cc), [cc, self.usual()])

    def test_a_kernel_without_it(self):
        """Ядро не умеет или нельзя (LXC) — прокси работает как обычно."""
        self.assertEqual(self.port_with(b"nosuchcc"), [self.usual()] * 2)


if __name__ == "__main__":
    unittest.main()

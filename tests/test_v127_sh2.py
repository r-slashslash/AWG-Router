"""1.27.0, решения проверки Ш, часть 2: прокси SOCKS5. Свой порт UDP второму логину с того же адреса (Ш2.01, Ш2.02, Ш2.12); у
предела дескрипторов порт не теряется, а открытые соединения работают (Ш2.03, Ш2.04); датаграммы к именам — предел на логин
(Ш2.05); суточный счётчик неверных паролей не просматривается целиком (Ш2.10); файрвол порта — сторона панели (Ш2.07–Ш2.09);
защиты, которых не сторожил ни один тест (Ш2.13). Каждая — тестом, который краснеет при её поломке (проверено ломкой)."""
import collections
import errno
import os
import select
import socket
import struct
import sys
import tempfile
import time
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from app import socksinput as si  # noqa: E402
import test_v127_ch5 as c5  # noqa: E402
import test_v127_socks as ts  # noqa: E402

ANNA, ANNA_PW, BOT, BOT_PW, wait = c5.ANNA, c5.ANNA_PW, c5.BOT, c5.BOT_PW, c5.wait
SRC = "127.0.0.40"                        # общий внешний адрес двоих (роутер дома, мобильная сеть)


def udp(port, host="0.0.0.0"):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind((host, port))
    return u


def tcp(port, host="0.0.0.0"):
    t = socket.socket()
    t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    t.bind((host, port))
    t.listen(1)
    return t


def window(n=20):
    """Порт, за которым ещё n свободны и для TCP, и для UDP: тесты меняют порт прокси внутри этого окна."""
    first = 21_000 + os.getpid() * 97 % 11_000              # два прогона рядом — не одно и то же окно; выше 32 768 — порты клиентов
    for base in (*range(first, 32_000, 97), *range(21_000, first, 97)):
        try:
            for p in range(base, base + n):
                for s in (tcp(p), udp(p)):
                    s.close()
            return base
        except OSError:
            continue
    raise RuntimeError("no free window of ports")


def udp_socks(n, host=ts.LO):
    out = []
    for _ in range(n):
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind((host, 0))
        out.append(u)
    return out


class Two(c5.Base):
    """Порт прокси и EXTRA запасных портов UDP (номера любые: программа различает их по порту TCP)."""
    EXTRA = 2

    def setUp(self):
        super().setUp()
        srv = self.box.srv
        more = udp_socks(self.EXTRA)
        self.box.call(srv.set_listeners, more, {"tcp": [self.port], "udp": [self.port]})
        self.assertEqual(srv.main, self.port)
        self.assertEqual(len(srv.extra), self.EXTRA)

    def open(self, login, src=SRC, cport=0, timeout=3):
        """Связка → (управляющее соединение, адрес для датаграмм из ответа)."""
        c = self.ask_assoc(login, {ANNA: ANNA_PW, BOT: BOT_PW}.get(login, "pw-" + login), src, cport)
        return c, self.answered(c, timeout)

    def told(self, tag, secs=0.3):
        """С каких адресов пользователей сайт получил датаграмму с этими байтами."""
        wait(lambda: any(d == tag for d, _ in self.seen), secs)
        return [a for d, a in self.seen if d == tag]

    def cfg_many(self, n):
        """Ещё n пользователей u0…"""
        us = {ANNA: (ANNA_PW, ts.A1), BOT: (BOT_PW, ts.A2), **{f"u{i}": (f"pw-u{i}", f"127.0.3.{50 + i}") for i in range(n)}}
        self.assertTrue(self.box.write(self.cfg(us))["ok"])


# ------------------------------------------------------------------------- Ш2.01, Ш2.02, Ш2.12: свой порт второму логину
class OwnPortTest(Two):
    def test_both_at_once_without_a_queue(self):
        """Связки двоих открыты вместе, ни одна ещё не дождалась датаграммы: обоим отвечено сразу, у каждого свой порт, и
        каждая датаграмма ушла с адреса своего пользователя — в каком бы порядке они ни пришли. TCP у обоих — на порту прокси."""
        _, pa = self.open(ANNA)
        t = time.monotonic()
        _, pb = self.open(BOT)
        self.assertLess(time.monotonic() - t, 1)
        self.assertEqual(pa[1], self.port)
        self.assertEqual(pb[1], self.box.srv.extra[0])
        ua, ub = self.udp(SRC), self.udp(SRC)
        self.assertEqual(self.echo_udp(ub, pb, b"bot"), b"bot")
        self.assertEqual(self.echo_udp(ua, pa, b"anna"), b"anna")
        self.assertEqual(self.echo.udp_from, [ts.A2, ts.A1])
        self.assertEqual(self.st("turned", "udp_ambiguous", "own_port"), (0, 0, 1))
        c, rep = ts.connect(self.port, BOT, BOT_PW, ts.SITE, self.echo.port)
        self.addCleanup(c.close)
        self.assertEqual(rep, 0)

    def test_one_login_keeps_the_proxy_port(self):
        """Один логин за адресом — все его связки на порту прокси: у хостинга открыт он один — всё как прежде. Другой адрес —
        тоже порт прокси: запасные только для второго логина того же адреса."""
        self.assertEqual([self.open(ANNA)[1][1] for _ in range(5)], [self.port] * 5)
        self.assertEqual(self.open(BOT, "127.0.0.41")[1][1], self.port)
        self.assertEqual(self.st("own_port"), 0)

    def test_late_datagrams_of_a_closed_association(self):
        """Связка anna закрыта (удалили, закрыла программа), а её датаграмма — первая, порта клиента вход ещё не видел — пришла,
        когда ждёт bot: никому, с чужого адреса не ушла. И дальше, сколько бы ни шла: sing-box конца связки не замечает."""
        c, pa = self.open(ANNA)
        c.close()
        self.assertTrue(wait(lambda: self.st("assocs") == 0))
        _, pb = self.open(BOT)
        self.assertNotEqual(pa[1], pb[1])
        ua, ub = self.udp(SRC), self.udp(SRC)
        ua.settimeout(0.3)
        for i in range(3):
            self.assertIsNone(self.echo_udp(ua, pa, b"late%d" % i))
        self.assertEqual(self.echo_udp(ub, pb, b"bot"), b"bot")
        self.assertEqual(self.echo.udp_from, [ts.A2])

    def test_the_router_gives_the_same_port_to_both(self):
        """Роутер отдал порт молчащего потока anna потоку bot (Ш2.02): датаграммы различает наш порт, и ответы — каждому с
        того порта, на который он слал."""
        _, pa = self.open(ANNA)
        u = self.udp(SRC)
        self.assertEqual(self.echo_udp(u, pa, b"anna"), b"anna")
        _, pb = self.open(BOT)
        u.sendto(ts.udp_pkt(ts.SITE, self.echo.port, b"bot"), pb)
        d, a = u.recvfrom(2048)
        self.assertEqual((d[-3:], a[1]), (b"bot", pb[1]))
        u.sendto(ts.udp_pkt(ts.SITE, self.echo.port, b"anna2"), pa)
        d, a = u.recvfrom(2048)
        self.assertEqual((d[-5:], a[1]), (b"anna2", pa[1]))
        self.assertEqual(self.echo.udp_from, [ts.A1, ts.A2, ts.A1])

    def test_the_port_stays_with_its_login(self):
        """Порт — за логином адреса и после его последней связки (PORT_KEEP), и пока на него идут бесхозные датаграммы; потом —
        ничей. Второй, раз получив запасной, остаётся на нём: порт прокси ему не нужен."""
        self.patch(PORT_KEEP=0.6)
        c, pa = self.open(ANNA)
        c.close()
        b1, pb = self.open(BOT)
        self.assertNotEqual(pb[1], pa[1])
        u = self.udp(SRC)
        self.assertTrue(wait(lambda: self.st("assocs") == 1))
        for _ in range(4):                                  # датаграммы anna идут — порт её, хотя связок нет дольше срока
            time.sleep(0.3)
            u.sendto(ts.udp_pkt(ts.SITE, self.echo.port, b"x"), pa)
        self.cfg_many(1)
        c3, p3 = self.open("u0")
        self.assertNotIn(p3[1], (pa[1], pb[1]))
        time.sleep(0.8)                                     # молчат — порт прокси ничей
        self.assertEqual(self.open(BOT)[1][1], pb[1])
        self.box.call(self.box.srv.prune)
        self.assertNotIn((SRC, self.port), self.box.call(lambda: dict(self.box.srv.places)))
        c3.close()
        time.sleep(0.8)
        self.assertEqual(self.open("u0")[1][1], self.port)

    def test_the_port_is_held_by_any_open_association(self):
        """Одна связка anna кончилась, другая открыта и молчит дольше PORT_KEEP — порт прокси по-прежнему её."""
        self.patch(PORT_KEEP=0.3)
        a, _ = self.open(ANNA)
        self.open(ANNA)
        a.close()
        self.assertTrue(wait(lambda: self.st("assocs") == 1))
        time.sleep(0.5)
        self.assertNotEqual(self.open(BOT)[1][1], self.port)

    def test_named_port_on_its_own_socket(self):
        """Порт клиента назван в запросе — и он ждёт на своём нашем порту."""
        _, pa = self.open(ANNA)
        u = self.udp(SRC)
        _, pb = self.open(BOT, cport=u.getsockname()[1])
        self.assertEqual(pb[1], self.box.srv.extra[0])
        u.settimeout(0.5)
        self.assertEqual(self.echo_udp(u, pa, b"anna"), b"anna")
        self.assertEqual(self.echo_udp(u, pb, b"bot"), b"bot")
        self.assertEqual(self.echo.udp_from, [ts.A1, ts.A2])

    def test_named_ones_in_use_are_not_silent(self):
        self.patch(ASSOC_TURN=0.2)
        self.open(ANNA)
        for _ in range(si.SILENT_MAX + 1):
            u = self.udp(SRC)
            c, p = self.open(BOT, cport=u.getsockname()[1])
            self.assertEqual(self.echo_udp(u, p), b"x")
        time.sleep(0.4)
        self.assertEqual(self.st("deaf"), 0)
        self.assertFalse(ts.closed_soon(c, 0.05))

    def test_ports_ran_out(self):
        """Логинов на адресе больше, чем портов: последнему — порт прокси, по очереди (Ч6.09), остальные не ждут никого."""
        self.cfg_many(2)
        ps = [self.open(x)[1] for x in (ANNA, BOT, "u0")]
        self.assertEqual([p[1] for p in ps], [self.port, *self.box.srv.extra])
        late = self.ask_assoc("u1", "pw-u1", SRC)
        self.assertIsNone(self.answered(late, 0.4))
        self.assertEqual(self.echo_udp(self.udp(SRC), ps[2], b"u0"), b"u0")
        self.assertIsNone(self.answered(late, 0.3))         # ждёт связку anna, а не чужую на другом порту
        self.assertEqual(self.echo_udp(self.udp(SRC), ps[0], b"anna"), b"anna")
        p = self.answered(late, 2)
        self.assertEqual(p[1], self.port)
        self.assertEqual(self.echo_udp(self.udp(SRC), p, b"u1"), b"u1")
        self.assertEqual(self.echo.udp_from, ["127.0.3.50", ts.A1, "127.0.3.51"])

    def test_groups_are_apart(self):
        """Связка bot кончилась — сопоставление отдаёт его группа на его порту, а не anna."""
        self.patch(ASSOC_QUIET=0.1)
        _, pa = self.open(ANNA)
        b1, pb = self.open(BOT)
        self.open(BOT)
        ua, ub, ub2 = self.udp(SRC), self.udp(SRC), self.udp(SRC)
        self.echo_udp(ua, pa)
        self.echo_udp(ub, pb)
        self.echo_udp(ub2, pb)
        b1.close()
        self.assertTrue(wait(lambda: self.st("binds") == 2))
        self.assertEqual(self.echo_udp(ua, pa, b"live"), b"live")


class SilentPortTest(Two):
    """До запасного порта ничего не доходит (у хостинга открыт один порт прокси)."""

    def test_back_to_the_queue(self):
        """За ASSOC_TURN на запасной порт не пришло ничего: связка закрыта (её программа откроет новую), и дальше bot — на
        порту прокси, по очереди, как до Ш2.01; следующие логины адреса запасной не пробуют."""
        self.patch(ASSOC_TURN=0.5)
        self.cfg_many(1)
        _, pa = self.open(ANNA)
        b, pb = self.open(BOT)
        self.assertNotEqual(pb[1], self.port)
        self.assertTrue(ts.closed_soon(b, 2))
        self.assertEqual(self.echo_udp(self.udp(SRC), pa, b"anna"), b"anna")
        _, pb = self.open(BOT)
        self.assertEqual(pb[1], self.port)
        self.assertEqual(self.echo_udp(self.udp(SRC), pb, b"bot"), b"bot")
        self.assertEqual(self.open("u0")[1][1], self.port)
        self.assertEqual(self.echo.udp_from, [ts.A1, ts.A2])
        self.assertEqual(self.st("deaf", "own_port"), (1, 1))

    def test_tried_again_later(self):
        """Порты открыли: через DEAF_SECS пробуем снова. Датаграмма дошла раньше — снова сразу."""
        self.patch(ASSOC_TURN=0.3, DEAF_SECS=1.0)
        self.echo_udp(self.udp(SRC), self.open(ANNA)[1])
        b, pb = self.open(BOT)
        self.assertTrue(ts.closed_soon(b, 2))
        self.assertEqual(self.open(BOT, timeout=2)[1][1], self.port)
        time.sleep(1.0)
        b, p2 = self.open(BOT)
        self.assertEqual(p2, pb)
        self.assertEqual(self.open(BOT, timeout=2)[1][1], self.port)        # пробует одна связка, остальные не ждут
        self.assertTrue(ts.closed_soon(b, 2))
        self.assertEqual(self.st("deaf"), 2)
        self.udp(SRC).sendto(ts.udp_pkt(ts.SITE, self.echo.port, b"late"), pb)      # sing-box: та же связка, повтор
        self.assertTrue(wait(lambda: not self.box.call(lambda: dict(self.box.srv.deaf))))
        self.assertEqual(self.open(BOT)[1], pb)

    def test_a_working_port_is_not_left_for_one_loss(self):
        """Порт работал: связка, чья первая датаграмма потерялась, живёт дальше, и её поток дойдёт с повтором; порт прежний.
        Прежние датаграммы пошли снова — счёт молчащих заново."""
        self.patch(ASSOC_TURN=0.2)
        self.open(ANNA)
        _, pb = self.open(BOT)
        u = self.udp(SRC)
        self.assertEqual(self.echo_udp(u, pb), b"x")
        for _ in range(3):
            lost = [self.open(BOT) for _ in range(si.SILENT_MAX - 1)]
            time.sleep(0.4)
            self.assertEqual({p for _, p in lost}, {pb})
            self.assertFalse(ts.closed_soon(lost[0][0], 0.05))
            _, p = self.open(BOT)
            self.assertEqual(self.echo_udp(u, p), b"x")     # датаграмма прежнего потока позже открытия связки: порт доходит
            time.sleep(0.4)
        self.assertEqual(self.st("deaf"), 0)
        self.assertEqual(self.echo_udp(self.udp(SRC), pb, b"retry"), b"retry")
        self.assertEqual(set(self.echo.udp_from), {ts.A2})

    def test_a_port_that_stopped_working(self):
        """Порт работал и перестал (закрыли в файрволе хостинга): SILENT_MAX молчащих подряд — порт прокси."""
        self.patch(ASSOC_TURN=0.2)
        self.open(ANNA)
        c, pb = self.open(BOT)
        self.assertEqual(self.echo_udp(self.udp(SRC), pb), b"x")
        dead = [self.open(BOT)[0] for _ in range(si.SILENT_MAX)]
        self.assertTrue(all(ts.closed_soon(x, 2) for x in dead))
        self.assertFalse(ts.closed_soon(c, 0.1))            # связку, чей поток был, не трогаем
        self.assertEqual(self.st("deaf"), 1)
        self.assertEqual(self.box.call(self.box.srv._port_for, SRC, BOT), self.port)

    def test_the_neighbour_whose_port_works_stays(self):
        """У bot запасной работает, у u0 — следующий — нет: в очередь идёт только u0."""
        self.patch(ASSOC_TURN=0.4)
        self.cfg_many(1)
        self.open(ANNA)
        _, pb = self.open(BOT)
        self.assertEqual(self.echo_udp(self.udp(SRC), pb), b"x")
        c, p = self.open("u0")
        self.assertEqual(p[1], self.box.srv.extra[1])
        self.assertTrue(ts.closed_soon(c, 2))
        self.assertEqual(self.open(BOT)[1], pb)
        self.assertEqual(self.echo_udp(self.udp(SRC), pb), b"x")            # порт bot работает — о порте u0 это не говорит ничего
        self.assertEqual(self.box.call(self.box.srv._port_for, SRC, "u0"), self.port)

    def test_the_proxy_port_is_never_left(self):
        """Порт прокси молчит сколько угодно: один логин за адресом связки не теряет."""
        self.patch(ASSOC_TURN=0.2)
        cs = [self.open(ANNA)[0] for _ in range(si.SILENT_MAX + 2)]
        time.sleep(0.5)
        self.assertFalse(any(ts.closed_soon(c, 0.02) for c in cs))
        self.assertEqual(self.st("deaf"), 0)


class StrayTest(Two):
    """Датаграммы потока, чья связка кончилась: программа шлёт дальше с того же порта минутами (sing-box, 5 минут)."""

    def test_the_mark_lasts_while_they_come(self):
        """Порт клиента остаётся за anna не GONE_SECS от конца связки, а пока его датаграммы идут: bot на том же нашем порту
        (запасных нет) его не получит."""
        self.box.call(self.box.srv.release, self.box.srv.extra)
        self.patch(GONE_SECS=0.5)
        a, pa = self.open(ANNA)
        u = self.udp(SRC)
        self.assertEqual(self.echo_udp(u, pa), b"x")
        a.close()
        self.assertTrue(wait(lambda: self.st("binds") == 0))
        self.open(BOT)
        self.assertEqual(self.echo_udp(self.udp(SRC), pa), b"x")        # и bot здесь уже живёт — место его
        for _ in range(3):
            time.sleep(0.3)
            u.sendto(ts.udp_pkt(ts.SITE, self.echo.port, b"stray"), pa)
        self.open(BOT)
        u.settimeout(0.4)
        self.assertIsNone(self.echo_udp(u, pa, b"stray"))
        self.assertEqual(self.echo.udp_from, [ts.A1, ts.A2])

    def test_after_a_restart(self):
        """Программа только что запущена, хозяев портов не знает, а поток прежней связки anna шлёт на порт прокси. Первым
        связался bot — порт его, но поток anna его связку не займёт, раз с этого адреса известна и она."""
        u = self.udp(SRC)
        for _ in range(2):
            u.sendto(ts.udp_pkt(ts.SITE, self.echo.port, b"stray"), (ts.LO, self.port))
        self.assertTrue(wait(lambda: self.st("udp_drop") == 2))
        _, pa = self.open(ANNA, "127.0.0.44")               # другой адрес — не в счёт
        _, pb = self.open(BOT)
        self.assertEqual(pb[1], self.port)
        self.open(ANNA)
        u.settimeout(0.4)
        self.assertIsNone(self.echo_udp(u, pb, b"stray"))
        self.assertEqual(self.echo_udp(self.udp(SRC), pb, b"bot"), b"bot")
        self.assertEqual(self.echo.udp_from, [ts.A2])

    def test_alone_it_is_the_same_program(self):
        """То же, но с этого адреса логин один: программа связалась заново и шлёт с того же порта — работает."""
        u = self.udp(SRC)
        u.sendto(ts.udp_pkt(ts.SITE, self.echo.port, b"x"), (ts.LO, self.port))
        self.assertTrue(wait(lambda: self.st("udp_drop") == 1))
        self.assertEqual(self.echo_udp(u, self.open(ANNA)[1], b"again"), b"again")

    def test_unknown_senders_are_not_kept(self):
        """Датаграммы неизвестно от кого (подделать адрес может любой) помнятся только в первые минуты после запуска, и
        список не растёт без предела."""
        srv = self.box.srv
        self.patch(GONE_MAX=5)
        self.box.call(lambda: [srv._stray((f"198.51.100.{i}", 1, self.port), 100.0 + srv.born) for i in range(20)])
        self.assertEqual(len(srv.gone), 5)
        self.box.call(srv.gone.clear)
        self.box.call(srv._stray, ("198.51.100.1", 1, self.port), srv.born + si.PORT_KEEP + 1)
        self.assertEqual(srv.gone, {})

    def test_a_shared_port_marks_nobody(self):
        """На порту прокси двое (запасных нет): чей поток, чью связку успел занять сосед, неизвестно — повтор его датаграммы
        связку своего логина займёт."""
        self.box.call(self.box.srv.release, self.box.srv.extra)
        a, pa = self.open(ANNA)
        self.assertEqual(self.echo_udp(self.udp(SRC), pa), b"x")
        b, _ = self.open(BOT)
        self.assertEqual(self.echo_udp(self.udp(SRC), pa), b"x")
        u = self.udp(SRC)
        u.settimeout(0.3)
        self.assertIsNone(self.echo_udp(u, pa, b"nobody waits"))
        self.open(BOT)
        self.assertEqual(self.echo_udp(u, pa, b"retry"), b"retry")
        self.assertEqual(self.echo.udp_from[-1], ts.A2)

    def test_places_are_bounded(self):
        """Вошедший с тысяч адресов (у IPv6 их сколько угодно): места помнятся не больше PLACES_MAX, живые — всегда."""
        self.patch(PLACES_MAX=10)
        srv = self.box.srv
        self.open(ANNA)

        def run():
            for i in range(50):
                srv._claim((f"198.51.100.{i}", self.port), "x")
                srv._unclaim((f"198.51.100.{i}", self.port), "x")
        self.box.call(run)
        self.assertLessEqual(len(srv.places), 10)
        self.assertIn((SRC, self.port), srv.places)
        self.assertIn(("198.51.100.49", self.port), srv.places)

    def test_the_oldest_place_goes_first(self):
        self.patch(PLACES_MAX=10)
        srv, ks = self.box.srv, [(f"198.51.100.{i}", self.port) for i in range(12)]

        def use(k):
            srv._claim(k, "x")
            srv._unclaim(k, "x")
        self.box.call(lambda: [use(k) for k in (*ks[:10], ks[0], ks[10])])
        self.assertEqual([k in srv.places for k in (ks[0], ks[1], ks[9], ks[10])], [True, False, True, True])


# ------------------------------------------------------------------------- сокеты порта: передать, оставить, отдать
class ListenersTest(Two):
    def ctl(self, msg, socks=()):
        return si.control(self.box.ctl, msg, [s.fileno() for s in socks])

    def keep(self, udp=None):
        return {"op": "listen", "keep": {"tcp": [self.port], "udp": [self.port, *(self.box.srv.extra if udp is None else udp)]}}

    def test_what_is_named_stays(self):
        """Недостающий запасной порт передан один: названные порты, их связки и соединения не тронуты."""
        _, pa = self.open(ANNA)
        _, pb = self.open(BOT)
        ua, ub = self.udp(SRC), self.udp(SRC)
        self.echo_udp(ua, pa)
        self.echo_udp(ub, pb)
        (u,) = udp_socks(1)
        with u:
            r = self.ctl(self.keep(), [u])
            self.assertEqual(r["udp"], sorted([self.port, *self.box.srv.extra]))
            self.assertIn(u.getsockname()[1], r["udp"])
        self.assertEqual((r["ok"], r["tcp"], len(r["udp"])), (True, [self.port], 4))
        self.assertEqual(self.echo_udp(ua, pa, b"a2"), b"a2")
        self.assertEqual(self.echo_udp(ub, pb, b"b2"), b"b2")

    def test_release(self):
        """Запасной порт понадобился серверу VPN: отдан сразу, связка на нём кончилась, порт свободен; остальное работает,
        порт прокси не отдаётся никогда."""
        _, pa = self.open(ANNA)
        b, pb = self.open(BOT)
        r = self.ctl({"op": "release", "udp": [pb[1], self.port]})
        self.assertEqual((r["ok"], r["udp"]), (True, sorted([self.port, self.box.srv.extra[0]])))
        self.assertTrue(ts.closed_soon(b, 1))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.bind((ts.LO, pb[1]))
        self.assertEqual(self.echo_udp(self.udp(SRC), pa), b"x")
        self.assertNotIn(pb[1], [k[1] for k in self.box.srv.places])

    def test_a_reserve_becomes_the_proxy_port(self):
        """Порт прокси сменили на один из запасных: связка на нём живёт, связка на прежнем порту кончилась, TCP прежнего порта
        живёт; первый логин нового адреса — на новом порту."""
        new = self.box.srv.extra[0]
        a, pa = self.open(ANNA)
        _, pb = self.open(BOT)
        self.assertEqual(pb[1], new)
        ub = self.udp(SRC)
        self.echo_udp(ub, pb)
        t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        t.bind((ts.LO, new))
        t.listen(5)
        with t:
            r = self.ctl({"op": "listen", "keep": {"udp": self.box.srv.extra}}, [t])
        self.assertEqual((r["tcp"], r["udp"]), ([new], sorted([new, *self.box.srv.extra])))
        self.assertEqual(self.box.srv.main, new)
        self.assertTrue(ts.closed_soon(a, 1))
        self.assertEqual(self.echo_udp(ub, pb, b"still"), b"still")
        self.port = new
        self.assertEqual(self.open(ANNA, "127.0.0.46")[1][1], new)

    def test_the_queue_moves_to_the_new_port(self):
        """Порт сменили, а двое ждут очереди на прежнем: оба получают ответ — с новым портом."""
        self.box.call(self.box.srv.release, self.box.srv.extra)
        self.open(ANNA)
        late = self.ask_assoc(BOT, BOT_PW, SRC)
        self.assertIsNone(self.answered(late, 0.2))
        t, u, new = ts.same_port_pair()
        with t, u:
            self.assertEqual(self.ctl({"op": "listen"}, [t, u])["udp"], [new])
        p = self.answered(late, 2)
        self.assertEqual(p[1], new)
        self.assertEqual(self.echo_udp(self.udp(SRC), p, b"bot"), b"bot")
        self.assertEqual(self.box.srv.turns, {})

    def test_sockets_that_did_not_arrive(self):
        """Ш2.03: сообщение «слушать» без сокетов или с недошедшими — отказ, прежние порты работают."""
        was = self.box.srv.ports(self.box.srv.udp)
        for msg in ({"op": "listen"}, {"op": "listen", "keep": {"tcp": [self.port], "udp": []}}, {"op": "listen", "keep": 5}):
            self.assertFalse(self.ctl(msg)["ok"])
        t, u, new = ts.same_port_pair()
        with t, u:
            r = self.box.call(self.box.srv._ctl_do, {"op": "listen"}, [os.dup(t.fileno())], True)
        self.assertFalse(r["ok"])
        self.assertEqual((self.box.srv.ports(self.box.srv.tcp), self.box.srv.ports(self.box.srv.udp)), ([self.port], was))
        self.log_in(ANNA, ANNA_PW).close()

    def test_cut_on_the_way(self):
        """Ядро отбросило часть сокетов и сказало об этом флагом (MSG_CTRUNC): отказ, прежние порты работают."""
        real = socket.recv_fds

        def cut(*a):
            msg, fds, flags, addr = real(*a)
            return msg, fds, flags | socket.MSG_CTRUNC, addr
        t, u, _ = ts.same_port_pair()
        with t, u, mock.patch.object(socket, "recv_fds", cut):
            self.assertFalse(self.ctl({"op": "listen"}, [t])["ok"])
            self.assertTrue(self.ctl({"op": "stats"})["ok"])
        self.assertEqual(self.box.srv.ports(self.box.srv.tcp), [self.port])

    def test_the_spare_ones_come_back_between_the_parts(self):
        """Сообщение панели пришло частями: пока программа ждёт остальное, запас на месте — его не займут новые соединения."""
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(c.close)
        c.connect(self.box.ctl)
        c.sendall(b'{"op": ')
        time.sleep(0.2)
        self.assertEqual(len(self.box.srv._spare), si.CTL_SPARE)
        c.sendall(b'"stats"}\n')
        c.settimeout(3)
        self.assertIn(b'"ok": true', c.recv(65536))

    def test_listen_sockets(self):
        """Что открывает панель: TCP и UDP порта и свободные запасные; занятый — пропущен, то, что у программы уже есть, —
        не открывается; занят сам порт — ошибка, и ни одного сокета не осталось."""
        p = window()
        self.assertEqual(si.extra_ports(p), list(range(p + 1, p + 9)))
        self.assertEqual(si.extra_ports(65530), list(range(65531, 65536)))
        self.assertEqual(si.extra_ports(65535), [])

        def got(socks):
            r = [("tcp" if s.type == socket.SOCK_STREAM else "udp", s.getsockname()[1]) for s in socks]
            for s in socks:
                s.close()
            return r
        free = si.extra_ports(p)
        with udp(free[0]):
            self.assertEqual(got(si.listen_sockets(p, "::", free)), [("tcp", p), ("udp", p), *(("udp", x) for x in free[1:])])
            self.assertEqual(got(si.listen_sockets(p, "0.0.0.0", free[1:], {("tcp", p), ("udp", free[1])})),
                             [("udp", p), *(("udp", x) for x in free[2:])])
            before = len(os.listdir("/proc/self/fd"))
            with self.assertRaises(OSError) as e:
                si.listen_sockets(free[0], "::", free[1:])
            self.assertEqual((e.exception.errno, len(os.listdir("/proc/self/fd"))), (errno.EADDRINUSE, before))


class HandAtTheLimitTest(c5.NoDescriptorsTest):
    """Настоящий процесс у предела дескрипторов: порт сменить можно (Ш2.03)."""

    test_idle_processor_and_the_panel_is_heard = test_open_connections_work_without_a_pipe = None       # test_v127_ch5

    def test_the_port_changes_at_the_limit(self):
        """Десять сокетов (порт и восемь запасных) доходят и у предела, запас для панели возвращается."""
        self.fill()
        for _ in range(2):
            t, u, new = ts.same_port_pair()
            more = udp_socks(si.UDP_EXTRA)
            for s in (t, u, *more):
                self.addCleanup(s.close)
            r = si.control(self.ctl, {"op": "listen"}, [t.fileno(), u.fileno(), *(s.fileno() for s in more)], timeout=3)
            self.assertEqual((r["ok"], r["tcp"], len(r["udp"])), (True, [new], 1 + si.UDP_EXTRA))
            for s in (t, u, *more):
                s.close()
            time.sleep(2 * si.ACCEPT_PAUSE)
        self.assertEqual(si.control(self.ctl, {"op": "stats"}, timeout=3)["tcp"], [new])
        for c in self.conns[:8]:
            c.close()
        c, _, st = ts.hello(new, BOT, BOT_PW)
        self.addCleanup(c.close)
        self.assertEqual(st, b"\x01\x00")


# ------------------------------------------------------------------------- Ш2.04: канала ядра нет
class NoPipeTest(c5.Base):
    """Каналов ядра не дают вовсе (дескрипторы кончились): соединение работает через буфер программы."""

    def setUp(self):
        super().setUp()
        p = mock.patch.object(si.Pipes, "take", side_effect=OSError(errno.EMFILE, "x"))
        p.start()
        self.addCleanup(p.stop)
        self.ls = socket.socket()
        self.ls.bind((ts.SITE, 0))
        self.ls.listen(5)
        self.addCleanup(self.ls.close)

    def pair(self):
        """→ (приложение, сайт)."""
        c, rep = ts.connect(self.port, ANNA, ANNA_PW, ts.SITE, self.ls.getsockname()[1])
        self.assertEqual(rep, 0)
        x, _ = self.ls.accept()
        for s in (c, x):
            s.settimeout(5)
            self.addCleanup(s.close)
        return c, x

    @staticmethod
    def read_all(s, slow=0.0):
        out = []
        while d := s.recv(100_000):
            out.append(d)
            if slow:
                time.sleep(slow)
        return b"".join(out)

    def test_every_byte_both_ways(self):
        """Мегабайты в обе стороны, получатель медленный: до байта и по порядку, обычный конец — обычным концом."""
        import threading
        c, x = self.pair()
        up, down = os.urandom(3_000_000), os.urandom(5_000_000)

        def send(s, d):
            s.sendall(d)
            s.shutdown(socket.SHUT_WR)
        th = [threading.Thread(target=send, args=a, daemon=True) for a in ((c, up), (x, down))]
        for t in th:
            t.start()
        self.assertEqual(self.read_all(c, 0.002), down)
        self.assertEqual(self.read_all(x), up)
        self.assertTrue(wait(lambda: self.st("sessions") == 0))
        self.assertEqual(self.st("pipes"), 0)

    def test_a_stopped_app_costs_nothing(self):
        """Приложение не читает: программа ждёт, процессор и память свободны, соседу это не мешает; прочло — всё дошло."""
        c, x = self.pair()
        x.setblocking(False)
        sent = 0
        while sent < 60_000_000:
            try:
                sent += x.send(b"z" * 100_000)
            except BlockingIOError:
                time.sleep(0.05)
                try:
                    sent += x.send(b"z" * 100_000)
                except BlockingIOError:
                    break
        t0, t = time.process_time(), time.monotonic()
        c2, x2 = self.pair()
        x2.sendall(b"hi")
        self.assertEqual(ts.recvn(c2, 2), b"hi")
        time.sleep(0.5)
        self.assertLess(time.process_time() - t0, 0.5 * (time.monotonic() - t))
        x.setblocking(True)
        x.shutdown(socket.SHUT_WR)
        self.assertEqual(len(self.read_all(c)), sent)

    def test_a_break_after_the_rest(self):
        """Сайт оборвал: приложение получает всё, что пришло раньше, и сброс — как и с каналом (владелец 2026-12-18)."""
        c, x = self.pair()
        # больше прокси у себя не держит (tcpmem, LOWAT): остальное ждало бы у сайта, и сайт выбросил бы его сам
        x.sendall(b"d" * 200_000)
        time.sleep(0.2)
        x.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        x.close()
        got = 0
        with self.assertRaises(ConnectionResetError):
            while True:
                d = c.recv(65536)
                self.assertTrue(d)
                got += len(d)
        self.assertEqual(got, 200_000)

    def test_the_app_is_gone(self):
        """Приложение оборвало, а сайт шлёт: соединение закрыто с обеих сторон."""
        c, x = self.pair()
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        c.close()
        self.assertTrue(wait(lambda: self.st("sessions") == 0))
        self.assertTrue(ts.closed_soon(x, 2))

    def test_the_app_is_gone_after_its_end(self):
        """Приложение закончило отправку, а потом оборвало соединение: сайт шлёт в никуда — закрыто сразу, процессор свободен."""
        c, x = self.pair()
        c.shutdown(socket.SHUT_WR)
        self.assertEqual(ts.recvn(x, 1, 2), b"")
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        c.close()
        time.sleep(0.1)
        x.sendall(b"anybody?")
        self.assertTrue(wait(lambda: self.st("sessions") == 0, 2))

    def test_pipes_again(self):
        """Дескрипторы появились — снова канал ядра."""
        c, x = self.pair()
        x.sendall(b"one")
        self.assertEqual(ts.recvn(c, 3), b"one")
        mock.patch.stopall()
        x.sendall(b"two")
        self.assertEqual(ts.recvn(c, 3), b"two")
        self.assertEqual(self.st("pipes"), 1)


# ------------------------------------------------------------------------- Ш2.05, Ш2.10
class UserHeldTest(c5.NamesLimitTest):
    """Датаграммы, которые ждут разбора имён: предел и на логин — сопоставлений у него тысячи."""
    test_names_of_one_user = test_the_same_name_is_not_refused = test_bytes_that_wait_for_a_name = None

    def test_all_the_flows_of_one_login(self):
        self.patch(USER_HELD_MAX=10_000)
        self.dns.silent = True
        us, held = [], lambda: self.box.call(lambda: [self.box.srv.users[x].held for x in (ANNA, BOT)])
        for login, pw in [(ANNA, ANNA_PW)] * 5 + [(BOT, BOT_PW)]:
            src = "127.0.0.47" if login == ANNA else "127.0.0.48"
            c = self.ask_assoc(login, pw, src)
            bnd, u = self.answered(c, 3), self.udp(src)
            u.sendto(ts.udp_pkt("site.test", self.echo.port, b"y" * 3000), bnd)
            us.append((c, u))
            self.assertTrue(wait(lambda: len(self.box.srv.binds) == len(us)))
        one = 3000 + si.HELD_COST
        self.assertTrue(wait(lambda: self.st("udp_drop") == 2))
        self.assertEqual(held(), [3 * one, one])            # сосед не при чём
        us[0][0].close()                                    # связка кончилась — её датаграммы больше не ждут…
        self.assertTrue(wait(lambda: held() == [3 * one, one], 1))      # …группа отдаёт сопоставление позже (Н26)
        self.assertTrue(self.box.write(self.cfg({ANNA: (ANNA_PW, ts.A1), BOT: (BOT_PW, ts.A2)}))["ok"])
        self.assertEqual(held(), [3 * one, one])            # настройки перечитаны — счёт тот же
        self.dns.silent = False
        self.assertTrue(wait(lambda: held() == [0, 0], 8))

    def test_dropped_flows_give_it_back(self):
        self.dns.silent = True
        c = self.ask_assoc(ANNA, ANNA_PW, "127.0.0.47")
        self.udp("127.0.0.47").sendto(ts.udp_pkt("site.test", self.echo.port, b"y" * 3000), self.answered(c, 3))
        u = self.box.srv.users[ANNA]
        self.assertTrue(wait(lambda: u.held))
        c.close()
        self.assertTrue(wait(lambda: not self.box.srv.binds))
        self.assertEqual(u.held, 0)
        time.sleep(0.1)
        self.assertEqual(u.held, 0)

    def test_small_datagrams_count_too(self):
        """Датаграмма в один байт занимает в памяти сотню: считается и она."""
        self.patch(UDP_HELD_MAX=10 * (si.HELD_COST + 1))
        self.dns.silent = True
        c = self.ask_assoc(ANNA, ANNA_PW, "127.0.0.47")
        bnd, u = self.answered(c, 3), self.udp("127.0.0.47")
        for _ in range(15):
            u.sendto(ts.udp_pkt("site.test", self.echo.port, b"1"), bnd)
        self.assertTrue(wait(lambda: self.st("udp_drop") == 5))

    def test_numbers(self):
        self.assertTrue(2 << 20 <= si.USER_HELD_MAX <= 4 << 20)
        self.assertGreaterEqual(si.USER_HELD_MAX, 8 * si.UDP_HELD_MAX)


class DayListTest(unittest.TestCase):
    def test_old_ones_go_from_the_front(self):
        """Список адресов за сутки — по времени: неверный пароль убирает старые с начала, а не просматривает все."""
        class Counted(collections.OrderedDict):
            looked = 0

            def items(self):
                raise AssertionError("the whole list is read")

            def __getitem__(self, k):
                Counted.looked += 1
                return super().__getitem__(k)
        srv = si.Server.__new__(si.Server)
        srv.fail_hours, srv.fail_addrs = [], Counted()
        for i in range(1000):
            srv._day_note(f"a{i}", 1_000_000.0 + i)
        Counted.looked = 0
        srv._day_note("a0", 1_000_000.0 + si.DAY + 10)      # a0 — снова свежий; a1…a10 — старше суток
        self.assertEqual(len(srv.fail_addrs), 990)
        self.assertLess(Counted.looked, 15)
        self.assertNotIn("a10", srv.fail_addrs)
        self.assertIn("a11", srv.fail_addrs)
        srv._day_prune(1_000_000.0 + 3 * si.DAY)
        self.assertEqual(len(srv.fail_addrs), 0)


# ------------------------------------------------------------------------- Ш2.13: защиты без теста
class UnwatchedTest(Two):
    def test_both_sides_are_gone(self):
        """Сайт отдал и оборвал, остаток ждёт приложение, а оно тоже оборвало: досылать некому — закрыто сразу, а не через
        RST_WAIT. Остаток — и в очереди сокета (программа уже всё отправила), и в канале программы: об обрыве сайта она тогда
        узнаёт, когда приложение шлёт ему ещё."""
        for size in (60_000, 64 << 20):              # неотправленного в сокете — до LOWAT (64 КБ), дальше — канал
            ls = socket.socket()
            ls.bind((ts.SITE, 0))
            ls.listen(1)
            self.addCleanup(ls.close)
            c, _, _ = ts.hello(self.port, ANNA, ANNA_PW)
            c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            self.assertEqual(ts.request(c, 1, ts.SITE, ls.getsockname()[1])[0], 0)
            x, _ = ls.accept()
            x.setblocking(False)
            left = size
            while left > 0 and select.select([], [x], [], 0.5)[1]:       # 0,5 с не берут — полны и очередь приложения, и канал
                try:
                    left -= x.send(b"r" * min(left, 100_000))
                except BlockingIOError:
                    pass
            time.sleep(0.2)
            x.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            x.close()
            time.sleep(0.2)
            self.assertEqual(self.st("sessions"), 1, size)
            c.sendall(b"more")
            lost = lambda: self.box.call(lambda: [x.lost.n for x in self.box.srv.sessions if x.lost is not None])  # noqa: E731
            self.assertTrue(wait(lost, 2), size)
            self.assertEqual(lost()[0] > 0, size > 1_000_000, size)
            c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            c.close()
            self.assertTrue(wait(lambda: self.st("sessions") == 0, 4 * si.RST_POLL), size)

    def test_one_password_over_many_logins(self):
        """Подбор одного пароля по разным логинам: каждая пара — новая ошибка, восьмая закрывает адрес (Ч6.04)."""
        for i in range(si.FAIL_MAX):
            c, _, st = ts.hello(self.port, f"guess{i}", "the-same-password", src="127.0.0.49")
            c.close()
            self.assertEqual(st, b"\x01\x01")
        c, _, st = ts.hello(self.port, ANNA, ANNA_PW, src="127.0.0.49")
        c.close()
        self.assertEqual((st, self.st("auth_fail", "auth_blocked")), (b"\x01\x01", (si.FAIL_MAX + 1, 1)))

    def test_the_oldest_taken_one_is_not_the_one(self):
        """Связка закрыта, не дождавшись; заняты две соседние: место ждёт у самой новой — её поток мог ещё не начаться."""
        a1, p = self.open(ANNA)
        self.echo_udp(self.udp(SRC), p)
        time.sleep(0.02)
        a2, _ = self.open(ANNA)
        self.echo_udp(self.udp(SRC), p)
        a3, _ = self.open(ANNA)
        a3.close()
        self.assertTrue(wait(lambda: self.st("assocs") == 2))
        w = self.box.call(lambda: list(self.box.srv.waiting[SRC, self.port]))
        newest = max((a for a in self.box.srv.users[ANNA].assocs), key=lambda a: a.at)
        self.assertEqual((len(w), w[0] is newest, w[0].spare), (1, True, True))

    def test_a_datagram_to_the_other_port(self):
        """Тот же порт клиента шлёт на другой наш порт (порт сменили): это не прежний поток — ответа с прежнего порта нет."""
        _, pa = self.open(ANNA)
        u = self.udp(SRC)
        self.assertEqual(self.echo_udp(u, pa), b"x")
        u.settimeout(0.3)
        self.assertIsNone(self.echo_udp(u, (ts.LO, self.box.srv.extra[0]), b"other"))
        self.assertEqual(len(self.echo.udp_from), 1)


if __name__ == "__main__":
    unittest.main()

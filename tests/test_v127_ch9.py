"""Исправления по проверке Ч 1.27.0, часть 9 («Решения Ч»): последние тесты и документы. Четыре мелкие защиты без теста
(Ч5.11): права записи выключателя, общий PSK контейнера не панелью, адрес другого протокола у нового клиента, новые подписи
меню бота; README нового человека (Ч5.04): сервер надо включить, портов установщик не пишет; закрытые ответы HTTP с ошибкой
(Ч0.01); сайт оборвал соединение через SOCKS5 — приложение видит обрыв. Каждая защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне репозитория)."""
import fcntl
import io
import os
import re
import shutil
import socket
import stat
import struct
import sys
import tempfile
import termios
import threading
import time
import unittest
import urllib.error
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import notify, panel, srcnet, system, tgbot, tlsmgr, updates  # noqa: E402
from app.api import clients  # noqa: E402
from app import socksinput as si  # noqa: E402
from app.web import HTTPError  # noqa: E402
from tests.test_v19 import CHAT, cfg  # noqa: E402

import test_v122 as t122  # noqa: E402
import test_v127_awgoff as ta  # noqa: E402
import test_v127_socks as ts  # noqa: E402

PSK = "kP0Iu8y3hYv4mN1r2Q5s6T7u8V9w0X1y2Z3a4B5c6dE="
OWN = "aB3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R9s0T1u2vA="


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


# ======================================================================================== мелкие защиты (Ч5.11)
class SwitchRecordTest(ta.TmpData):
    def test_only_root_reads_it(self):
        """В записи выключателя — последний рабочий конфиг с закрытым ключом сервера: 0600 с первого байта, и поверх файла,
        который кто-то открыл всем."""
        old = os.umask(0)
        self.addCleanup(os.umask, old)
        real, seen = os.open, []

        def spy(path, flags, mode=0o777, **kw):
            fd = real(path, flags, mode, **kw)
            if str(path).startswith(system.AWG_OFF):
                seen.append(stat.S_IMODE(os.fstat(fd).st_mode))
            return fd
        with mock.patch.object(system.os, "open", spy):
            system.awg_off_save({"mode": "container", "last": "[Interface]\nPrivateKey = x\n"})
        self.assertEqual(seen, [0o600])
        self.assertEqual(stat.S_IMODE(os.stat(system.AWG_OFF).st_mode), 0o600)
        os.chmod(system.AWG_OFF, 0o644)
        system.awg_off_save({"mode": "container"})
        self.assertEqual(stat.S_IMODE(os.stat(system.AWG_OFF).st_mode), 0o600)


class OffPskTest(unittest.TestCase):
    """PSK клиента, добавленного выключенному серверу: у контейнера, поставленного не панелью, он общий на всех и лежит в его
    файле — тот же, что дал бы работающий сервер."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.object(system, "local_awg", return_value=OWN)
        p.start()
        self.addCleanup(p.stop)

    def psk(self, base_kind="container", text=None):
        t = ta.off_files(self.tmp, base_kind)
        path = os.path.join(self.tmp, "srv", "wireguard_psk.key")
        if text is not None:
            with open(path, "w") as f:
                f.write(text)
        return t.psk_for_new_client()

    def test_shared_one_from_the_file(self):
        self.assertEqual(self.psk(text=PSK + "\n"), PSK)
        self.assertEqual(self.psk(base_kind="host", text=PSK + "\n"), OWN)        # сервер на хосте — свой у каждого

    def test_no_file_or_garbage(self):
        self.assertEqual(self.psk(), OWN)
        self.assertEqual(self.psk(text="not a key\n"), OWN)


class NewClientHostTest(unittest.TestCase):
    """POST /api/users: адрес сервера — только из списка протокола клиента (в окне панели другого и нет, но есть API)."""

    def setUp(self):
        st0 = panel.store.snapshot()
        self.addCleanup(lambda: panel.store.mutate(lambda s: s.update(settings=st0["settings"], chost=st0.get("chost", {}))))
        panel.store.mutate(lambda s: s["settings"].update(extra_hosts=["198.51.100.1"], wg={
            "client_host": "203.0.113.6", "extra_hosts": ["198.51.100.2"]}))
        panel.engine.reconcile()

    def test_host_of_another_protocol(self):
        with mock.patch.object(panel.engine.srv, "add_client") as add:
            for body in ({"host": "198.51.100.2"}, {"host": "198.51.100.1", "proto": "wg"}):
                with self.assertRaises(HTTPError, msg=body) as c:
                    clients.add_user(t122.Req({"name": "x", **body}))
                self.assertEqual((c.exception.code, c.exception.field), (400, "host"))
            with self.assertRaises(HTTPError):                                    # адреса нет ни у кого
                clients.add_user(t122.Req({"name": "x", "host": "198.51.100.9"}))
            add.assert_not_called()                                              # отказ — без клиента
        pk = clients.add_user(t122.Req({"name": "ok", "host": "198.51.100.1"}))["public_key"]
        self.assertEqual(panel.store.snapshot()["chost"].get(pk), "198.51.100.1")


class BotMenuTest(unittest.TestCase):
    def test_new_words_reach_the_menu(self):
        """Подписи команд поменялись в выпуске — меню в чате панели ставится заново; те же — ни одного лишнего запроса."""
        t122.bot_setup(self)
        c = cfg(control=True)
        sets = lambda: self.tg.methods().count("setMyCommands")
        self.bot._set_commands(c)
        self.bot._set_commands(c)
        self.assertEqual(sets(), 1)
        real = tgbot.tr

        def tr(lang, key, *a, **kw):
            return "Other words" if key == "cmd_" + tgbot.COMMANDS[0] else real(lang, key, *a, **kw)
        with mock.patch.object(tgbot, "tr", tr):
            self.bot._set_commands(c)
            self.assertEqual(sets(), 2)
            p = self.tg.last("setMyCommands")
            self.assertEqual(p["commands"][0]["description"], "Other words")
            self.assertEqual(p["scope"]["chat_id"], int(CHAT))
            self.bot._set_commands(c)
        self.assertEqual(sets(), 2)


# ======================================================================================== ответ с ошибкой закрыт (Ч0.01)
class ErrorBodyClosedTest(unittest.TestCase):
    """HTTPError — тоже открытый ответ: незакрытый держит соединение, пока до него не дойдёт сборка мусора."""

    def err(self, code, body=b'{"ok":false}'):
        e = urllib.error.HTTPError("https://example.invalid/", code, "x", {}, io.BytesIO(body))
        self.addCleanup(e.close)
        return e

    def test_telegram(self):
        e = self.err(401)
        with mock.patch.object(notify.urllib.request, "urlopen", side_effect=e):
            self.assertEqual(notify._post_direct("https://example.invalid/", b"", "application/json", 1), (401, b'{"ok":false}'))
        self.assertTrue(e.closed)

    def test_cloudflare(self):
        e = self.err(403)
        with mock.patch.object(srcnet, "urlopen", side_effect=e):
            self.assertEqual(tlsmgr._cf_get("/zones", "t"), (403, {"ok": False}))
        self.assertTrue(e.closed)

    def test_release_check(self):
        for code, want in ((404, updates.NoRelease), (500, urllib.error.HTTPError)):
            e = self.err(code)
            with mock.patch.object(srcnet, "urlopen", side_effect=e), self.assertRaises(want):
                updates.api_release_version()
            self.assertTrue(e.closed, code)


# ======================================================================================== README нового человека (Ч5.04)
class FirstStepsTest(unittest.TestCase):
    """После новой установки серверы выключены: README на каждом языке говорит, где включить, — раньше шага «клиенты», — и не
    обещает портов, которых установщик не напишет."""

    FILES = {"en": "README.md", "ru": "README.ru.md", "zh": "README.zh.md", "fa": "README.fa.md"}
    HEAD = {"en": "## First steps", "ru": "## Первые шаги", "zh": "## 入门步骤", "fa": "## گام‌های نخست"}
    PORTS = {"en": "prints them at the end", "ru": "напишет их в конце", "zh": "会在最后列出", "fa": "در پایان آن‌ها را می‌نویسد"}

    @classmethod
    def setUpClass(cls):
        src = read("app", "static", "i18n.js")
        words = lambda k: re.findall(rf'"{re.escape(k)}": "([^"]*)"', src)
        # порядок словарей в i18n.js: ru, en, zh, fa
        cls.on = dict(zip(("ru", "en", "zh", "fa"), words("srv.on_of")))
        cls.save = dict(zip(("ru", "en", "zh", "fa"), words("btn.save")))

    def test_switch_on_before_clients(self):
        self.assertEqual((len(self.on), len(self.save)), (4, 4))
        for lang, name in self.FILES.items():
            steps = read(name).split("\n" + self.HEAD[lang] + "\n", 1)[1].split("\n## ", 1)[0]
            nums = re.findall(r"(?m)^(\d)\. ", steps)
            self.assertEqual(nums, ["1", "2", "3", "4", "5"], name)
            step = next(s for s in steps.split("\n") if s.startswith("2. "))
            # слова — те же, что на вкладке «Сервер»: выключатель и «Сохранить»
            self.assertIn(self.on[lang].replace("{proto}", "AmneziaWG"), step, name)
            self.assertIn(self.save[lang], step, name)

    def test_no_promise_of_ports(self):
        for lang, name in self.FILES.items():
            text = read(name)
            self.assertNotIn(self.PORTS[lang], text, name)
            self.assertIn("install.sh", text)

    def test_links_inside_the_file(self):
        """Ссылки на разделы: якорь GitHub — заголовок строчными, без знаков препинания, пробелы — дефисами. Полупробел (U+200C) в
        нём остаётся: сверено со страницей на GitHub 2026-12-26 — без него ссылки персидского README не вели никуда."""
        for name in self.FILES.values():
            text = re.sub(r"(?s)```.*?```", "", read(name))
            anchors = set()
            for h in re.findall(r"(?m)^#{1,6} (.+)$", text):
                h = re.sub(r"[^\w\- \u200c]", "", re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", h).strip().lower())
                anchors.add(h.replace(" ", "-"))
            for link in re.findall(r"\]\(#([^)]+)\)", text):
                self.assertIn(link, anchors, name)


class Site:
    """«Сайт», который ведёт себя по сценарию: act(сокет) — в своём потоке; сброс — hard(сокет)."""

    def __init__(self, act):
        self.s = socket.create_server((ts.SITE, 0))
        self.port = self.s.getsockname()[1]
        self.act, self.out = act, None
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        try:
            c, _ = self.s.accept()
        except OSError:
            return
        with c:
            c.settimeout(20)
            self.out = self.act(c)

    def close(self):
        self.s.close()


def unacked(c) -> int:
    return struct.unpack("i", fcntl.ioctl(c.fileno(), termios.TIOCOUTQ, b"\0" * 4))[0]


def delivered(c, secs=10.0) -> None:
    """Всё отправленное принято той стороной (подтверждено)."""
    end = time.monotonic() + secs
    while unacked(c) and time.monotonic() < end:
        time.sleep(0.01)


def hard(c) -> None:
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    c.close()


def read_all(c, pause=0.0, secs=20.0):
    """→ (что пришло, чем кончилось: «конец», «обрыв» или «молчит»)."""
    c.settimeout(secs)
    got = bytearray()
    while True:
        try:
            d = c.recv(16384)
        except ConnectionResetError:
            return bytes(got), "обрыв"
        except socket.timeout:
            return bytes(got), "молчит"
        if not d:
            return bytes(got), "конец"
        got += d
        if pause:
            time.sleep(pause)


class SiteResetTest(ts.Base):
    """SOCKS5: сайт оборвал соединение сбросом — приложение видит обрыв, как через VPN, а не обычный конец (файл без указанной
    длины выглядел докачанным; ваш ответ 2026-12-18). Пришедшее до обрыва доходит всё — и к медленному приложению."""

    def through(self, act, rcvbuf=0):
        site = Site(act)
        self.addCleanup(site.close)
        c, _, _ = ts.hello(self.port, "anna", "pw-anna-1234567890ab")
        self.addCleanup(c.close)
        if rcvbuf:
            c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        rep, _ = ts.request(c, 1, ts.SITE, site.port)
        self.assertEqual(rep, 0)
        return c, site

    def gone(self, secs=5.0) -> bool:
        end = time.monotonic() + secs
        while time.monotonic() < end:
            if not self.box.call(lambda: len(self.box.srv.sessions)):
                return True
            time.sleep(0.02)
        return False

    def test_reset_is_a_reset(self):
        def act(c):
            c.sendall(b"x" * 1000)
            delivered(c)
            time.sleep(0.1)
            hard(c)
        c, _ = self.through(act)
        got, how = read_all(c)
        self.assertEqual((len(got), how), (1000, "обрыв"))
        self.assertTrue(self.gone())

    def test_normal_end_stays_normal(self):
        c, _ = self.through(lambda c: (c.sendall(b"x" * 200_000), c.shutdown(socket.SHUT_RDWR)))
        got, how = read_all(c)
        self.assertEqual((len(got), how), (200_000, "конец"))

    def test_slow_app_gets_everything_before_the_reset(self):
        """Сайт отдал всё и оборвал, а приложение медленное: хвост ждёт в программе — он доходит до последнего байта."""
        data = os.urandom(400_000)

        def act(c):
            c.sendall(data)
            delivered(c)
            hard(c)
        c, _ = self.through(act, rcvbuf=4096)
        time.sleep(1.0)
        got, how = read_all(c, pause=0.002)
        self.assertEqual((len(got), how), (len(data), "обрыв"))
        self.assertTrue(got == data)

    def test_answer_before_the_reset_while_uploading(self):
        """Сайт отказал посреди отправки файла («слишком большой») и оборвал: ответ доходит, потом — обрыв."""
        def act(c):
            c.recv(1000)
            c.sendall(b"413 too large")
            delivered(c)
            hard(c)
        c, _ = self.through(act)
        stop, seen = threading.Event(), []

        def up():
            c2 = c.dup()
            try:
                while not stop.is_set():
                    c2.sendall(b"u" * 65536)
            except OSError as e:
                seen.append(type(e).__name__)
            finally:
                c2.close()
        th = threading.Thread(target=up, daemon=True)
        th.start()
        got, how = read_all(c)
        stop.set()
        th.join(5)
        self.assertEqual(got, b"413 too large")
        # ошибку сокета ядро отдаёт один раз — тому, кто первым к нему обратился: чтению или отправке
        self.assertIn("обрыв" if how == "обрыв" else "ConnectionResetError", [how, *seen])

    def test_reset_noticed_by_the_sending_side(self):
        """Сброс первой заметила отправка (данные приложения и сброс пришли вместе): ответ сайта, который ещё в сокете, доходит."""
        go, cut = threading.Event(), threading.Event()

        def act(c):
            c.recv(1000)
            go.wait(10)
            c.sendall(b"413 too large")
            delivered(c)
            hard(c)
            cut.set()
        c, _ = self.through(act)
        c.sendall(b"first")
        time.sleep(0.2)

        def together():                     # цикл программы стоит: сброс и новые данные ждут его вместе, отправка — первой
            s = next(iter(self.box.srv.sessions))
            go.set()
            cut.wait(10)
            c.sendall(b"second")
            time.sleep(0.1)
            s.pumps[0].on_read()
        self.box.call(together)
        self.assertEqual(read_all(c), (b"413 too large", "обрыв"))
        self.assertTrue(self.gone())

    def test_after_half_close(self):
        """Приложение закончило отправку, сайт ответил и оборвал — обрыв."""
        def act(c):
            while c.recv(1000):
                pass
            c.sendall(b"part")
            delivered(c)
            time.sleep(0.1)
            hard(c)
        c, _ = self.through(act)
        c.sendall(b"question")
        c.shutdown(socket.SHUT_WR)
        self.assertEqual(read_all(c), (b"part", "обрыв"))
        self.assertTrue(self.gone())

    def test_end_then_reset_stays_an_end(self):
        """Сайт закончил как обычно, а сбросил уже потом (приложение послало ещё): всё отдано — для приложения это конец."""
        def act(c):
            c.sendall(b"whole")
            c.shutdown(socket.SHUT_WR)
            c.recv(4)
            hard(c)
        c, _ = self.through(act)
        c.sendall(b"more")
        time.sleep(0.2)
        c.sendall(b"more")                  # сюда сайт уже ответил сбросом
        self.assertTrue(self.gone())
        time.sleep(0.1)
        self.assertEqual(c.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR), 0)       # сброса не было и после конца
        self.assertEqual(read_all(c), (b"whole", "конец"))

    def test_app_reset_reaches_the_site(self):
        """В другую сторону так же: приложение оборвало отправку — сайт не примет половину файла за целый."""
        c, site = self.through(lambda c: read_all(c))
        c.sendall(b"half")
        delivered(c)
        time.sleep(0.2)
        hard(c)
        end = time.monotonic() + 5
        while site.out is None and time.monotonic() < end:
            time.sleep(0.02)
        self.assertEqual(site.out, (b"half", "обрыв"))
        self.assertTrue(self.gone())

    def test_silent_app_does_not_hold_it(self):
        """Приложение перестало читать: остаток ждёт его не вечно — столько, сколько ничего не доходит (RST_WAIT)."""
        # до LOWAT — всё уже в сокете приложения; больше — остаток у нас, обрыв видит look. Сколько поместится в сокеты, решало ядро: 150 000
        # иногда уходили в них целиком (раз на ~70), и обрыв был виден сразу (Щ0.01). Поэтому размеры очередей задаёт тест, а сайт
        # начинает, когда они заданы: приложению уходит не больше ~160 КБ, остальное помещается в приём от сайта, и он дописывает всё
        for size in (50_000, 300_000):
            start = threading.Event()

            def act(c, size=size, start=start):
                start.wait(10)
                c.sendall(b"z" * size)
                delivered(c)
                hard(c)

            def queues():
                for s in self.box.srv.sessions:
                    for p in s.pumps:
                        p.dst.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16_384)
                        p.src.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 212_992)
            with mock.patch.object(si, "RST_WAIT", 0.5):
                self.through(act, rcvbuf=4096)
                self.box.call(queues)
                start.set()
                time.sleep(0.4)
                self.assertFalse(self.gone(0.1))
                if size > si.LOWAT:
                    self.assertFalse(self.gone(1))
                    with mock.patch.object(si, "PRUNE_EVERY", 0.1):       # раз в минуту — здесь сразу
                        self.box.call(lambda: self.box.srv._spawn(self.box.srv._prune_loop()))
                        time.sleep(0.3)
                self.assertTrue(self.gone(4), size)

    def test_removed_user_is_cut_while_waiting(self):
        """Пользователя убрали, пока остаток ждёт медленное приложение, — обрыв сразу, остаток не досылается."""
        def act(c):
            c.sendall(b"z" * 400_000)
            delivered(c)
            hard(c)
        self.through(act, rcvbuf=4096)
        time.sleep(0.6)
        self.assertEqual(self.box.call(lambda: len(self.box.srv.sessions)), 1)
        s = self.box.call(lambda: next(iter(self.box.srv.sessions)))
        self.box.call(s.abort)
        self.assertTrue(self.gone(0.3))
        self.assertIsNone(s.timer)          # ожидание снято: номер дескриптора мог достаться другому соединению


if __name__ == "__main__":
    unittest.main()

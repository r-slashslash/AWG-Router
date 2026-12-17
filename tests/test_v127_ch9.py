"""Исправления по проверке Ч 1.27.0, часть 9 («Решения Ч»): последние тесты и документы. Четыре мелкие защиты без теста
(Ч5.11): права записи выключателя, общий PSK контейнера не панелью, адрес другого протокола у нового клиента, новые подписи
меню бота; README нового человека (Ч5.04): сервер надо включить, портов установщик не пишет; закрытые ответы HTTP с ошибкой
(Ч0.01). Каждая защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне репозитория)."""
import io
import os
import re
import shutil
import stat
import sys
import tempfile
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
from app.web import HTTPError  # noqa: E402
from tests.test_v19 import CHAT, cfg  # noqa: E402

import test_v122 as t122  # noqa: E402
import test_v127_awgoff as ta  # noqa: E402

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
        """Ссылки на разделы: якорь GitHub — заголовок строчными, без знаков препинания, пробелы — дефисами (полупробел в нём
        пропадает)."""
        for name in self.FILES.values():
            text = re.sub(r"(?s)```.*?```", "", read(name))
            anchors = set()
            for h in re.findall(r"(?m)^#{1,6} (.+)$", text):
                h = re.sub(r"[^\w\- ]", "", re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", h).strip().lower())
                anchors.add(h.replace(" ", "-"))
            for link in re.findall(r"\]\(#([^)]+)\)", text):
                self.assertIn(link, anchors, name)


if __name__ == "__main__":
    unittest.main()

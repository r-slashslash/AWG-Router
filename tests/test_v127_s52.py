"""Тексты 1.27.0 (этап 5.2) — описание выпуска (`release-notes/v1.27.0.md`) и README ×4: четыре языка говорят одно и то же и в одном
порядке, а дорога по вкладкам названа словами самой панели. До выпуска тексты ещё правят исправления полной проверки — пункт,
добавленный в один язык, или переименованная вкладка здесь краснеют."""
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LANGS = ("en", "ru", "zh", "fa")
STR = r'"((?:[^"\\]|\\.)*)"'
NAMES = {"SOCKS5", "WireGuard"}         # кнопки протоколов на «Сервере»: имя одно на всех языках
READMES = {"en": "README.md", "ru": "README.ru.md", "zh": "README.zh.md", "fa": "README.fa.md"}
MARKS = "«»「」\u200e\u200f\u2066\u2069 "


def read(*path) -> str:
    with open(os.path.join(ROOT, *path), encoding="utf-8") as f:
        return f.read()


class ReleaseTextTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        text = read("release-notes", "v1.27.0.md")
        cut = [0] + [text.index(f'<a id="{lang}">') for lang in LANGS[1:]] + [len(text)]
        cls.part = {lang: text[a:b] for lang, a, b in zip(LANGS, cut, cut[1:])}
        # слова панели и бота: значения словарей, у бота — без картинки в начале
        src = read("app", "static", "i18n.js") + read("app", "tgbot.py")
        cls.words = {re.sub(r"^[^\w«»]+", "", w) for w in re.findall(STR, src)}

    @staticmethod
    def items(part: str) -> list[str]:
        """Пункты вместе с вложенными."""
        return re.findall(r"(?ms)^- .*?(?=^- |^#|^</|^\*\*|\Z)", part)

    def test_the_same_in_four_languages(self):
        signs = {lang: [(x.count("\n  - "), sorted(re.findall(r"`([^`]+)`", x)), sorted(re.findall(r"#\d+", x)), sorted(re.findall(r"@\w+", x)))
                        for x in self.items(self.part[lang])] for lang in LANGS}
        self.assertGreater(len(signs["en"]), 40)            # и «что изменилось», и «возврат на 1.26.0»
        for lang in LANGS[1:]:
            self.assertEqual(len(signs[lang]), len(signs["en"]), lang)
            for n, (a, b) in enumerate(zip(signs[lang], signs["en"]), 1):
                self.assertEqual(a, b, f"{lang}, item {n}")

    def test_menu_paths_are_the_panel_words(self):
        for lang in LANGS:
            paths = [p for p in re.findall(r"\*\*([^*\n]+)\*\*", self.part[lang]) if re.search(" [→←] ", p)]
            self.assertGreater(len(paths), 8, lang)
            for p in paths:
                for w in re.split(" [→←] ", p):
                    w = w.strip("«»\u200e\u200f ")
                    self.assertTrue(w in NAMES or w in self.words, f"{lang}: {w!r} in {p!r}")

    def test_what_a_rollback_takes_is_said(self):
        """«Возврат» — одним местом и целиком: и в описании выпуска, и в CHANGELOG."""
        for lang in LANGS:
            back = self.part[lang].rsplit("v1.26.0/awg-router.tar.gz", 1)[1]
            self.assertEqual(len(self.items(back)), 9, lang)
            for w in ("WireGuard", "SOCKS5", "AmneziaWG", "DNS", "`1.0.0.1`"):
                self.assertIn(w, back, lang)
        log = read("CHANGELOG.md").split("\n## 1.27.0 — ", 1)[1].split("\n## ", 1)[0]
        self.assertEqual(log.count("\n### Going back to 1.26.0\n"), 1)


class ReadmeTest(unittest.TestCase):
    """README ×4: те же разделы и пункты на всех языках, тот же код в них, дорога по вкладкам — словами панели, а числа — те, что в
    коде."""
    # меню чужих программ (Cloudflare, OpenWrt) и слово «правило» в середине дороги — не слова панели
    FOREIGN = {"Zone", "Read", "DNS", "Edit", "My Profile", "API Tokens", "Create Token", "Network", "Interfaces", "Add new interface",
               "rule", "правило", "规则", "قانون"}

    @classmethod
    def setUpClass(cls):
        cls.text = {lang: re.sub(r"(?s)```.*?```", "", read(name)) for lang, name in READMES.items()}
        src = read("app", "static", "i18n.js") + read("app", "tgbot.py")
        words = {w.strip(MARKS) for w in re.findall(STR, src)}
        words |= {re.sub(r"^[^\w«»]+", "", w) for w in words}
        cls.words = {w.replace("{proto}", p) for w in words for p in ("AmneziaWG", "WireGuard", "SOCKS5")}

    @staticmethod
    def sections(text: str) -> list[tuple]:
        """(уровень заголовка, строки пунктов и таблиц) — после первого заголовка: пример в начале у fa списком, а не рисунком."""
        parts = re.split(r"(?m)^(#{2,4}) .+$", text)
        return [(len(a), re.findall(r"(?m)^\s*(?:- |\d\. |\|).*$", b)) for a, b in zip(parts[1::2], parts[2::2])]

    @staticmethod
    def code(line: str) -> set[str]:
        """Код без мест, которые переводят: «<адрес>», PORT, примеры списков."""
        return {c for c in re.findall(r"`([^`]+)`", line) if c.isascii() and not re.search(r"[<@]|PORT|login:|\(\d|\+\d", c)}

    def test_the_same_in_four_languages(self):
        parts = {lang: self.sections(t) for lang, t in self.text.items()}
        self.assertGreater(len(parts["en"]), 25)
        for lang in LANGS[1:]:
            self.assertEqual([(a, len(b)) for a, b in parts[lang]], [(a, len(b)) for a, b in parts["en"]], lang)
            for n, ((_, mine), (_, en)) in enumerate(zip(parts[lang], parts["en"]), 1):
                for a, b in zip(mine, en):
                    if ".ir" not in a + b:              # примеры зон — свои для языка
                        self.assertEqual(self.code(a), self.code(b), f"{lang}, section {n}: {b[:80]}")

    def test_menu_paths_are_the_panel_words(self):
        for lang, text in self.text.items():
            paths = [p for p in re.findall(r"\*\*([^*\n]+)\*\*", text) if re.search(" [→←] ", p)]
            self.assertGreater(len(paths), 30, lang)
            for p in paths:
                for w in re.split(" [→←] ", p):
                    w = w.strip(MARKS)
                    self.assertTrue(w in NAMES or w in self.FOREIGN or w in self.words, f"{lang}: {w!r} in {p!r}")

    def test_persian_code_keeps_its_order(self):
        """GitHub выбрасывает <bdi> (сверено 2026-12-26: на странице их нет ни одного), и «/opt/…» посреди персидской строки читалось
        «opt/…/». Держит порядок только dir у <span>: в нём — всякий код, у которого крайний знак не буква и не цифра."""
        tail = lambda *path: read(*path).split('<a id="fa">', 1)[1]
        for name, text in (("README.fa.md", self.text["fa"]), ("v1.27.0.md", tail("release-notes", "v1.27.0.md")), ("SECURITY.md", tail("SECURITY.md"))):
            self.assertNotIn("<bdi", text, name)
            bare = re.sub(r'<span dir="(?:ltr|auto)">.*?</span>', "", text).replace("\u2066", "").replace("\u2069", "")
            for c in re.findall(r"`([^`\n]+)`", bare):
                self.assertTrue(re.search(r"[\u0600-\u06ff]", c) or c[0].isalnum() and c[-1].isalnum(), f"{name}: {c}")

    def test_pictures_are_the_same(self):
        """Снимки — те же файлы в том же порядке на всех языках, у каждого — своя подпись на языке README."""
        pics = {lang: re.findall(r'<img src="docs/screenshots/([^"]+)" alt="([^"]*)"', t) for lang, t in self.text.items()}
        for lang in LANGS:
            self.assertEqual([a for a, _ in pics[lang]], [a for a, _ in pics["en"]], lang)
            self.assertEqual(self.text[lang].count("docs/screenshots/"), len(pics[lang]), lang)
        for same in zip(*pics.values()):
            self.assertTrue(os.path.isfile(os.path.join(ROOT, "docs", "screenshots", same[0][0])), same[0][0])
            self.assertEqual(len({alt for _, alt in same} - {""}), len(LANGS), same[0][0])

    def test_numbers_are_those_of_the_code(self):
        """README ×4 называет числа словами и цифрами: восемь неверных паролей, десять минут, восемь портов UDP после порта прокси,
        до 32 устройств. Сменились в коде — сменить и там."""
        from app import groups, socksinput
        self.assertEqual((socksinput.FAIL_MAX, socksinput.FAIL_WINDOW, socksinput.UDP_EXTRA, groups.DEVICES_MAX), (8, 600.0, 8, 32))


class GifTest(unittest.TestCase):
    """Показ установки (tools/screenshots/gif.py): каждая строка «вывода» — слова нынешнего install.sh. Сменились там — GIF переснять."""
    VAR = re.compile(r"\$\{[^}]*\}|\$\([^)]*\)|\$\w+|%s|\{\w+\}")

    def test_output_is_what_the_installer_says(self):
        sys.path.insert(0, os.path.join(ROOT, "tools", "screenshots"))
        self.addCleanup(sys.path.remove, os.path.join(ROOT, "tools", "screenshots"))
        import gif
        said = set()
        for a, b in re.findall(r"\"((?:[^\"\\\n]|\\.)*)\"|'([^'\n]*)'", read("install.sh")):
            words = self.VAR.split((a or b).replace("\\n", "").strip())
            if len("".join(words)) > 3:
                said.add(re.compile(".*".join(map(re.escape, words))))
        lines = [re.sub(r"\[/?[bgc]?\]", "", text).strip() for text, _ in gif.INSTALL]
        lines = [re.sub(r"^(?:[✓▸]|\d\)) ", "", x) for x in lines if x and "═" not in x and x != gif.PROMPT.strip()]
        self.assertGreater(len(lines), 35)
        self.assertEqual([x for x in lines if x != gif.osname and not any(w.fullmatch(x) or w.fullmatch("  " + x) for w in said)], [])


if __name__ == "__main__":
    unittest.main()

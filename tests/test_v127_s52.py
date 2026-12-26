"""Текст выпуска 1.27.0 (`release-notes/v1.27.0.md`, этап 5.2): четыре языка говорят одно и то же и в одном порядке, а дорога по
вкладкам названа словами самой панели. До выпуска текст ещё правят исправления полной проверки — пункт, добавленный в один язык,
или переименованная вкладка здесь краснеют."""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LANGS = ("en", "ru", "zh", "fa")
STR = r'"((?:[^"\\]|\\.)*)"'
NAMES = {"SOCKS5", "WireGuard"}         # кнопки протоколов на «Сервере»: имя одно на всех языках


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


if __name__ == "__main__":
    unittest.main()

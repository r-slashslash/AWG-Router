"""Тексты панели: по умолчанию текста нет (владелец 2026-12-13; CLAUDE.md, правило 12 → «Тексты панели»; DEVELOPMENT.md,
«Rules» → «No text unless it is needed»). Остаётся только то, без чего не заработает: ограничение, которое проверяет сервер,
последствие, которого не видно, команда, почему недоступно — одной короткой фразой.

Сторож от разрастания (этап 2.5, часть 2 — после чистки всех текстов `i18n.js`): длина каждой строки, число и общий объём
подсказок, запрещённые фразы («нажмите», «перейдите на вкладку», «можно изменить потом», «не волнуйтесь» и их переводы),
примеры в полях. Пределы — по итогу чистки. Поднять предел — решение, а не правка «чтобы позеленело»: новая подсказка
только если без неё не заработает (и тогда — короче прежних)."""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LANGS = ("ru", "en", "zh", "fa")
STR = r'"((?:[^"\\]|\\.)*)"'

# самая длинная строка после чистки (ru — ls.domains_hint, 139): длиннее — уже не «одна короткая фраза»
MAX_LEN = {"ru": 140, "en": 145, "zh": 80, "fa": 165}
# подсказки, подзаголовки, пояснения и примеры в полях — по имени ключа
HINT_KEY = re.compile(r"(?:hint|_sub$|subtitle|_ph$|_note$|_how$|_why$|_text$|_text_main$)")
HINT_COUNT = 59                                                      # после чистки: было 133
HINT_CHARS = {"ru": 3020, "en": 3250, "zh": 1395, "fa": 3165}         # после чистки: ru 3004, en 3235, zh 1382, fa 3147
# пример в поле — только поиск в окне входящего адреса («Имя или адрес»: что ищется, а не пример)
PLACEHOLDER_KEYS = {"ra.find_ph"}
# что делает кнопка, дорога по вкладкам, «можно потом», успокаивания — на каждом языке
BANNED = {
    "ru": r"(?i)можно измен|нажмите|нажав|перейдите|на вкладк|во вкладк|не волнуйтесь|не беспокойтесь|подробности (?:—|в)",
    "en": r"(?i)\bcan be changed later|\bpress\b|\bclick|\bgo to\b|\bon the \w+ tab\b|don't worry|no need to worry|details (?:in|are in)",
    "zh": r"可以稍后|稍后可|点击|前往|标签页|选项卡|不用担心|别担心|详见|详情见",
    "fa": r"» را بزنید|بعداً می‌توان|بروید|در زبانه|زبانهٔ|نگران نباشید|جزئیات در",
}


def read(*path) -> str:
    with open(os.path.join(ROOT, *path), encoding="utf-8") as f:
        return f.read()


def dicts(js: str) -> dict[str, dict[str, str]]:
    """Строки словарей i18n.js как в файле: язык → {ключ: строка} (формы множественного числа не берутся)."""
    out = {lang: {} for lang in LANGS}
    main = js[js.index("const I18N = {"):]
    main = main[:main.index("\n};")]
    parts = re.split(r"\n  (ru|en|zh|fa): \{", main)
    blocks = list(zip(parts[1::2], parts[2::2]))
    for m in re.finditer(r"Object\.assign\(I18N\.(\w+), \{(.*?)\n\}\);", js, re.S):
        blocks.append((m.group(1), m.group(2)))
    for lang, body in blocks:
        for k, v in re.findall(rf'"([a-z][\w.]*)":\s*{STR}', body):
            out[lang][k] = v
    return out


def ui_code() -> str:
    """Разметка панели и личной страницы: app/static/js/*.js, share.js, index.html."""
    d = os.path.join(ROOT, "app", "static", "js")
    return "".join(read("app", "static", "js", n) for n in sorted(os.listdir(d)) if n.endswith(".js")) + \
        read("app", "static", "share.js") + read("app", "static", "index.html")


class NoTextUnlessNeededTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.js = read("app", "static", "i18n.js")
        cls.d = dicts(cls.js)

    def test_loader_sees_every_language(self):
        for lang in LANGS:
            self.assertGreater(len(self.d[lang]), 1000, lang)

    def test_every_text_is_short(self):
        for lang in LANGS:
            long = sorted((len(v), k) for k, v in self.d[lang].items() if len(v) > MAX_LEN[lang])
            self.assertEqual(long, [], f"{lang}: длиннее {MAX_LEN[lang]} знаков — одной короткой фразой")

    def test_hints_do_not_grow(self):
        for lang in LANGS:
            hints = {k: v for k, v in self.d[lang].items() if HINT_KEY.search(k)}
            self.assertLessEqual(len(hints), HINT_COUNT, f"{lang}: новая подсказка — только если без неё не заработает")
            self.assertLessEqual(sum(len(v) for v in hints.values()), HINT_CHARS[lang], lang)

    def test_banned_phrases(self):
        for lang in LANGS:
            bad = sorted(k for k, v in self.d[lang].items() if re.search(BANNED[lang], v))
            self.assertEqual(bad, [], f"{lang}: что делает кнопка, дорога по вкладкам, «можно потом», успокаивания")

    def test_no_examples_in_fields(self):
        keys = {k for k in self.d["en"] if k.endswith("_ph")}
        self.assertEqual(keys, PLACEHOLDER_KEYS)
        code = ui_code()
        # пример прямо в разметке: placeholder="203.0.113.10", ta.placeholder = "socks5://…"
        lit = re.findall(r'placeholder="([^"$]+)"', code) + re.findall(r'\.placeholder = "([^"]+)"', code)
        self.assertEqual(lit, [])


if __name__ == "__main__":
    unittest.main()

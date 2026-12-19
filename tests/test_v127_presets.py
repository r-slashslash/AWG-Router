"""1.27.0, этап 2.4, часть 2е: кнопок «Применить для России / Китая / Ирана» нет (владелец 2026-12-10 18:00) — ни в
«Обзоре», ни на «Маршрутизации», ни в одном из четырёх языков. С ними ушло всё, что было только для них: адрес API
`POST /api/country-preset`, данные `app/countries.py` и `S.country_presets` в /api/state, тексты `cp.*`, включение «DNS на
сервере» из браузера (`panelDnsOn`), стили `.cp-box`. Остаётся то, чем правила страны делаются теперь, — окно правила:
список страны и список доменов со своим DNS, как любые. Правила, которые кнопки сделали у людей раньше, — обычные правила:
их ничто не трогает. Каждый тест краснеет при поломке (проверено ломкой: скрипт вне репозитория)."""
import os
import sys
import tempfile
import unittest

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import panel  # noqa: E402
from app.api import state  # noqa: E402
from app.store import Store  # noqa: E402

import panel_js  # noqa: E402
import test_rules  # noqa: E402

# подписи прежних кнопок — как они были в каждом языке (до этапа 2.4, части 2е)
OLD = {"ru": ("Применить для", ),
       "en": ("Apply for Russia", "Apply for China", "Apply for Iran"),
       "zh": ("应用于俄罗斯", "应用于中国", "应用于伊朗"),
       "fa": ("اعمال برای",)}


def read(*p):
    with open(os.path.join(ROOT, *p), encoding="utf-8") as f:
        return f.read()


class NoButtonsTest(unittest.TestCase):
    def test_no_button_text_in_any_language(self):
        """Ни ключей `cp.*`, ни подписей прежних кнопок под другим ключом — ни в одном словаре."""
        d = test_rules.i18n()
        for lang in test_rules.LANGS:
            self.assertEqual([k for k in d[lang] if k.startswith("cp.")], [], lang)
            texts = [(k, v) for k, v in d[lang].items() if v and any(w in v for w in OLD[lang])]
            self.assertEqual(texts, [], lang)

    def test_no_buttons_in_the_tabs(self):
        """Ни «Обзор», ни «Маршрутизация» не рисуют кнопок стран и не шлют их запрос; «+ Добавить правило» — одна в
        своей строке."""
        js = panel_js.source()
        # код панели большой: проверка без него в сообщении об ошибке (assertIn напечатал бы весь)
        for s in ("data-cp=", "[data-cp]", "country-preset", "country_presets", "applyCountry", "COUNTRY_ORDER", "panelDnsOn",
                  't("cp.', '"cp.'):
            self.assertFalse(s in js, s)
        add = '<div class="add-row rules-add"><button class="btn primary" id="g-add">${esc(t("rw.add"))}</button></div>'
        self.assertTrue(add in js, add)
        ov = read("app", "static", "js", "overview.js")
        under = "${rulesSummary(S.routing.rules)}\n        ${defaultLines()}"      # под правилами — сразу «По умолчанию»
        self.assertTrue(under in ov, under)
        self.assertFalse("cp-" in read("app", "static", "app.css"))

    def test_no_api_and_no_data(self):
        """Адреса `/api/country-preset` нет, в /api/state нет `country_presets`, модуля `countries` нет."""
        routes = [(m, rx.pattern) for m, rx, _ in panel.app.routes]
        self.assertGreater(len(routes), 50)
        self.assertEqual([r for r in routes if "country" in r[1]], [])
        self.assertNotIn("country_presets", state.get_state(None))
        self.assertFalse(os.path.exists(os.path.join(ROOT, "app", "countries.py")))
        self.assertNotIn("countries", read("app", "api", "routing.py") + read("app", "api", "state.py"))

    def test_new_install_is_empty(self):
        """Новая установка — без правил и списков, «По умолчанию» — «Напрямую» (как с 1.22.0)."""
        st = Store(os.path.join(tempfile.mkdtemp(), "state.json")).snapshot()
        self.assertEqual((st["routing"]["rules"], st["lists"], st["routing"]["default"]), ([], [], "direct"))


class WhatStaysTest(unittest.TestCase):
    def test_rule_window_makes_country_rules(self):
        """Окно правила по-прежнему даёт всё, из чего кнопки собирали правила страны: новый список страны, новый список
        доменов и свой DNS у правила по доменам (без DNS на сервере — строка, что его надо включить)."""
        js = panel_js.source()
        for s in ('const LIST_KINDS = ["country", "asn", "url", "manual", "domains"];', 'if (kind === "country") {',
                  't(S.settings.panel_dns ? "re.dns_hint" : "re.dns_off")'):
            self.assertTrue(s in js, s)
        d = test_rules.i18n()
        for lang in test_rules.LANGS:
            self.assertTrue(d[lang]["re.dns_off"] and d[lang]["ls.new.country"], lang)


if __name__ == "__main__":
    unittest.main()

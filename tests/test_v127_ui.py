"""1.27.0, Р21 (решение владельца 2026-12-04): оранжевые строки «Клиентам понадобятся новые конфиги» и такие же — снова
оранжевые (их перекрашивал «.field .hint»), сразу под полем или галочкой, до подсказки, крупнее подсказки и полужирнее.
Каждый тест краснеет на коде до исправления (2d46a6d) — проверено ломкой; вид — в браузере (CLAUDE.md, «Готово =»)."""
import os
import re
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def read(*p):
    with open(os.path.join(ROOT, *p), encoding="utf-8") as f:
        return f.read()


# строки у полей: где стоят и чем отмечены
SERVER = ("w-mtu", "w-ka", "w-dns", "w-pdns")


class FieldWarnStyleTest(unittest.TestCase):
    def test_own_class_not_hint(self):
        # своя пометка, не «hint»: «.field .hint» серый и сильнее «.warn-text» — так строки и посерели
        css = read("app", "static", "app.css")
        rule = re.search(r"^\.field-warn, \.field \.field-warn \{([^}]*)\}", css, re.M)     # сильнее «.field > span»
        self.assertIsNotNone(rule)
        self.assertIn("color: var(--warn)", rule.group(1))
        self.assertIn("font-size: .9rem", rule.group(1))              # подсказка — .82rem
        self.assertIn("font-weight: 600", rule.group(1))             # подсказка у поля — 500 («.field > span»)
        js = "".join(read("app", "static", "js", f) for f in ("server.js", "addrs.js", "clients.js"))
        self.assertNotIn("hint warn-text", js)
        self.assertIn('function needConfigs(id, key = "srv.need_configs") {\n'
                      '  return `<span class="field-warn" id="${id}" hidden>${esc(t(key))}</span>`;',
                      read("app", "static", "js", "server.js"))
        # и такие же строки у полей: «Система» → «С какого адреса выходит сам сервер» — адрес не работает
        for wid in ("c-cps-warn", "sy-own-fell"):
            self.assertRegex(js, r'class="field-warn" id="' + wid + '"')

    def test_before_the_hint(self):
        # в своём поле строка — раньше подсказки: видно в момент нажатия, а не под длинным текстом
        for f, ids in (("server.js", SERVER),):
            js = read("app", "static", "js", f)
            for wid in ids:
                at = js.index(f'needConfigs("{wid}"')
                start = max(js.rfind('class="field"', 0, at), js.rfind('class="check"', 0, at))
                self.assertNotIn('class="hint"', js[start:at], wid)
        cl = read("app", "static", "js", "clients.js")
        for wid in ("c-cps-warn",):
            at = cl.index(f'id="{wid}"')
            start = cl.rfind('class="field"', 0, at)
            self.assertNotIn('class="hint"', cl[start:at], wid)
        # маскировка: под заголовком, до пояснения
        srv = read("app", "static", "js", "server.js")
        self.assertIn('<h2>${esc(t("srv.obf_title"))}</h2>${needConfigs("w-params")}</div>', srv)

    def test_not_where_it_is_seen_anyway(self):
        # порт, подсеть, входящий адрес — видно и так (владелец 2026-12-24 14:16): ни строк у полей, ни в окне входящего адреса
        js = "".join(read("app", "static", "js", f) for f in ("server.js", "addrs.js", "clients.js", "devices.js"))
        for wid in ("w-port", "w-addr", "w-in", "c-host-warn", "ra-note", "d-proto-warn"):
            self.assertNotIn(wid, js)


if __name__ == "__main__":
    unittest.main()

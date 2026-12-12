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
SERVER = ("w-port", "w-addr", "w-mtu", "w-ka", "w-dns", "w-pdns")
ADDRS = ("w-in",)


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
        for wid in ("c-host-warn", "c-cps-warn", "ra-note", "sy-own-fell"):
            self.assertRegex(js, r'class="field-warn" id="' + wid + '"')

    def test_before_the_hint(self):
        # в своём поле строка — раньше подсказки: видно в момент нажатия, а не под длинным текстом
        for f, ids in (("server.js", SERVER), ("addrs.js", ADDRS)):
            js = read("app", "static", "js", f)
            for wid in ids:
                at = js.index(f'needConfigs("{wid}"')            # и с ключом своей строки (SOCKS5: srv.need_links, часть 4б)
                start = max(js.rfind('class="field"', 0, at), js.rfind('class="check"', 0, at))
                self.assertNotIn('class="hint"', js[start:at], wid)
        cl = read("app", "static", "js", "clients.js")
        for wid in ("c-host-warn", "c-cps-warn"):
            at = cl.index(f'id="{wid}"')
            start = cl.rfind('class="field"', 0, at)
            self.assertNotIn('class="hint"', cl[start:at], wid)
        # маскировка: под заголовком, до пояснения
        srv = read("app", "static", "js", "server.js")
        self.assertIn('<h2>${esc(t("srv.obf_title"))}</h2>${needConfigs("w-params")}<p class="muted small">', srv)

    def test_under_each_ticked_client(self):
        # окно входящего адреса: строка сразу под галочкой клиента, чей адрес меняется
        js = read("app", "static", "js", "addrs.js").split("function openAddrIn", 1)[1].split("\nfunction ", 1)[0]
        self.assertIn('<span class="field-warn" hidden>${esc(t("cl.need_config"))}</span></span></label>', js)
        self.assertIn('i.closest(".addr-row").querySelector(".field-warn").hidden = i.checked === i.defaultChecked;', js)


if __name__ == "__main__":
    unittest.main()

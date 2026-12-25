"""1.27.0, этап 3.2, часть 6: очевидных подсказок нет (мерка владельца 2026-12-24 — остаётся то, о чём не догадается пользователь среднего
уровня), несколько сайтов в одной строке списка и «Не разобрано» о том, чего панель не поняла, свои логин и пароль прокси в окне устройства.
Окна — в node на маленькой странице (node_page.py). Каждая защита — тестом, который краснеет при её поломке.
python3 -m unittest tests.test_v127_s32i"""
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import checks, domains, engine, lists, panel, store  # noqa: E402
from app.api import exits, routing  # noqa: E402
from app.store import Store  # noqa: E402
from app.web import HTTPError  # noqa: E402

import test_v127_s31c as s31c  # noqa: E402
import test_v127_s32c as s32c  # noqa: E402
import test_v127_s32e as s32e  # noqa: E402
import test_v127_s32h as s32h  # noqa: E402
import test_v127_texts as texts  # noqa: E402
from node_page import page, share  # noqa: E402

Req, st, row, ivan, TEXT, CFG = s32c.Req, s32e.st, s32e.row, s32e.ivan, s32e.TEXT, s32h.CFG
C = s32e.C


# ============================================================================================ разбор строк
class SeveralInALineTest(unittest.TestCase):
    def test_commas_spaces_semicolons(self):
        for line, want in (("netflix.com, hulu.com", ["netflix.com", "hulu.com"]), ("netflix.com hulu.com", ["netflix.com", "hulu.com"]),
                           ("netflix.com;hulu.com;", ["netflix.com", "hulu.com"]), ("a.com,b.com , c.com;d.com", ["a.com", "b.com", "c.com", "d.com"]),
                           ("*.netflix.com\t.ru, сайт.рф", ["netflix.com", "ru", "xn--80aswg.xn--p1ai"]), ("a.com, b.com # c.com", ["a.com", "b.com"]),
                           ("netflix.com,", ["netflix.com"]), ("netflix.com;", ["netflix.com"])):
            self.assertEqual(domains.parse(line), want, line)
            self.assertEqual(domains.unread(line), (0, ""), line)

    def test_only_when_all_of_them_are_sites(self):
        """Слово без точки — не зона: «GEOSITE,cn» увёл бы по правилу все сайты Китая, а «мои сайты» — зоны, которых человек не вписывал."""
        for line in ("GEOSITE,cn,DIRECT", "мои сайты netflix.com", "netflix.com, hulu.com и ещё", "1.2.3.4, netflix.com", "ru su", "a.com CNAME b.com"):
            self.assertEqual(domains.several(line), [], line)
        self.assertEqual(domains.parse("GEOSITE,cn,DIRECT\nru su"), ["geosite"])           # как до 1.27.0

    def test_known_formats_read_as_before(self):
        for line, want in (("0.0.0.0 ads.com tracker.com", ["ads.com", "tracker.com"]), ("server=/a.com/b.com/1.1.1.1", ["a.com", "b.com"]),
                           ("||ads.com^", ["ads.com"]), ("DOMAIN-SUFFIX,a.com,Proxy", ["a.com"]), ("domain:a.com", ["a.com"]),
                           (";a.com b.com", []), ("# a.com, b.com", []), ("! a.com b.com", []), ("//a.com b.com", []), ("a.com,Proxy", ["a.com"])):
            self.assertEqual(domains.parse(line), want, line)

    def test_links_among_sites(self):
        url = ["https://a.example/l.txt", "https://b.example/l.txt"]
        for text in (", ".join(url), ",".join(url), ";".join(url) + ";", " ".join(url), "\n".join(url), url[0] + ",\n" + url[1]):
            self.assertEqual(domains.split_source(text), (url, ""), text)
            self.assertEqual(domains.links(text), url, text)
        self.assertEqual(domains.split_source("netflix.com, https://a.example/l.txt\nhulu.com"), (url[:1], "netflix.com\nhulu.com"))
        # заметка в конце строки — не запись, и строка-заметка — тоже
        self.assertEqual(domains.split_source("netflix.com, https://a.example/l.txt # hulu.com, мой"), (url[:1], "netflix.com"))
        self.assertEqual(domains.split_source(";netflix.com https://a.example/l.txt")[0], [])
        # запятая внутри ссылки — её часть
        self.assertEqual(domains.split_source("https://a.example/l?ids=1,2;x"), (["https://a.example/l?ids=1,2;x"], ""))
        # ссылка с пометкой — сайт, как до 1.27.0: иначе страница сайта скачивалась бы как список, а сам он ушёл бы из правила
        self.assertEqual(domains.split_source("https://site.example/ # мой")[0], [])
        self.assertEqual(domains.parse("https://site.example/ # мой"), ["site.example"])

    def test_kept_one_per_line(self):
        """Хранится по одной в строке: иначе 1.26.0, где такая строка пропадает, отказала бы во всей копии (и терялись бы сайты после возврата)."""
        text = "# кино\nnetflix.com, hulu.com # заметка\nмои сайты\n0.0.0.0 a.com b.com\nhttps://a.example/1;https://b.example/2\n  c.com "
        want = "# кино\n# заметка\nnetflix.com\nhulu.com\nмои сайты\n0.0.0.0 a.com b.com\nhttps://a.example/1\nhttps://b.example/2\n  c.com "
        self.assertEqual(domains.one_per_line(text), want)
        self.assertEqual(domains.one_per_line(want), want)
        self.assertEqual(domains.one_per_line("https://a.example/1,"), "https://a.example/1")        # запятая в конце — не часть ссылки
        self.assertEqual((domains.parse(domains.split_source(want)[1]), domains.split_source(want)[0]), (domains.parse(domains.split_source(text)[1]), domains.split_source(text)[0]))
        self.assertEqual(checks.list_fields({"kind": "domains", "source": "netflix.com, hulu.com"}), {"kind": "domains", "source": "netflix.com\nhulu.com", "name": "netflix.com"})

    def test_a_file_of_one_long_line(self):
        """Скачанный файл бывает одной строкой в мегабайты: разбор кончается на первой непонятной записи."""
        big = json.dumps([f"site{i}.com" for i in range(400_000)], separators=(",", ":"))
        t0 = time.process_time()
        self.assertEqual(domains.parse(big), [])
        self.assertLess(time.process_time() - t0, 0.5)

    def test_unread_lines(self):
        text = "netflix.com\n\n# заметка\nregexp:.*x\nмои сайты\nhulu.com,Proxy\n127.0.0.1 localhost\n0.0.0.0 0.0.0.0"
        self.assertEqual(domains.unread(text), (4, "regexp:.*x"))
        self.assertEqual(domains.unread("a.com\n" + "я" * 500), (1, "я" * domains.UNREAD_LINE))

    def test_addresses(self):
        for line, n in (("1.2.3.0/24, 5.6.7.8", 0), ("1.2.3.0/24 ; SBL123", 0), ("1.2.3.0/24; 5.6.7.0/24", 1), ("1.2.3.4-1.2.3.9", 1), ("example.com", 1),
                        ("2001:db8::/32", 0), ("1.2.3.4 # дом", 0), ("1.2.3.4/33", 1), ("1.2.3.0/255.255.255.0", 0), ("[2001:db8::1]", 0), ("", 0)):
            self.assertEqual(lists.unread(line)[0], n, line)
        # маска и опечатка: до 1.27.0 «/255.255.255.0» читалось как /25, а «/123» — как /12
        self.assertEqual(list(lists.parse_cidrs("1.2.3.0/255.255.255.0\n10.0.0.0/123").cidrs()), ["1.2.3.0/24"])


class ListsTest(unittest.TestCase):
    """Списки через API: что собралось и что сказано."""

    def setUp(self):
        self.ids = []
        self.addCleanup(self.drop)
        rules = panel.store.snapshot()["routing"]["rules"]              # чужие тесты оставляют правила со списками, которых уже нет
        panel.store.mutate(lambda s: s["routing"].update(rules=[]))
        self.addCleanup(lambda: panel.store.mutate(lambda s: s["routing"].update(rules=rules)))

    def drop(self):
        panel.store.mutate(lambda s: s.update(lists=[x for x in s["lists"] if x["id"] not in self.ids]))
        for i in self.ids:
            lists.delete_cidrs(i)

    def add(self, kind, source):
        got = routing.add_list(Req({"kind": kind, "source": source, "name": "x"}))
        self.ids.append(got["id"])
        return got

    def test_sites(self):
        got = self.add("domains", "netflix.com, hulu.com\nмои сайты")
        self.assertEqual((got["count"], got["unread"], got["unread_line"]), (2, 1, "мои сайты"))
        self.assertEqual(domains.load(got["id"]), ["netflix.com", "hulu.com"])
        got = routing.edit_list(Req({"source": "netflix.com, hulu.com"}), got["id"])
        self.assertEqual((got["unread"], got["unread_line"]), (0, ""))
        self.assertEqual(self.add("manual", "1.2.3.0/24; 5.6.7.0/24")["unread"], 1)

    def test_a_downloaded_list_is_not_judged(self):
        """Чужой файл — чужие форматы: о нём не говорят; о вписанном рядом — да."""
        with mock.patch.object(lists, "_fetch", return_value="a.com\nregexp:x\n@@||b.com^\n"):
            got = lists.refresh({"id": "lq1", "kind": "domains", "source": "https://x.example/l.txt\nчто-то своё"})
            url = lists.refresh({"id": "lq1", "kind": "domains", "source": "https://x.example/l.txt"})
        lists.delete_cidrs("lq1")
        self.assertEqual((got["unread"], got["unread_line"], url["unread"]), (1, "что-то своё", 0))

    def test_links_of_an_address_list(self):
        """«По одной в строке» больше не написано: запятая тоже делит, а 1.26.0 получает их по одной."""
        self.assertEqual(checks.list_fields({"kind": "url", "name": "n", "source": "https://a.example/1, https://b.example/2;"})["source"],
                         "https://a.example/1\nhttps://b.example/2")
        with self.assertRaises(HTTPError):
            checks.list_fields({"kind": "url", "name": "n", "source": "https://a.example/1, сайт"})
        asked = []
        with mock.patch.object(lists, "_fetch", side_effect=lambda u, **kw: asked.append(u) or "1.2.3.0/24\n"):
            lists.fetch_list({"kind": "url", "source": "https://a.example/1,https://b.example/2"})
        self.assertEqual(asked, ["https://a.example/1", "https://b.example/2"])

    def test_an_exits_own_sites(self):
        """«Сайты через этот выход»: ответ говорит о непонятной строке, и когда сайты меняли, и у нового выхода; не меняли — молчит."""
        got = exits.add_upstream(Req({"name": "Seller", "config": "socks5://198.51.100.9:1080", "routing": {"domains": "netflix.com, hulu.com\nмои сайты"}}))
        uid = got["id"]
        try:
            self.assertEqual((got["unread"], got["unread_line"]), (1, "мои сайты"))
            own = Store.upstream(panel.store.snapshot(), uid)["own_list"]
            self.assertEqual(domains.load(own), ["netflix.com", "hulu.com"])
            self.assertNotIn("unread", exits.edit_upstream(Req({"name": "Seller2"}), uid))
            got = exits.edit_upstream(Req({"name": "Seller2", "routing": {"domains": "netflix.com, hulu.com\nещё одно"}}), uid)
            self.assertEqual((got["unread"], got["unread_line"]), (1, "ещё одно"))
            self.assertNotIn("unread", exits.edit_upstream(Req({"name": "Seller2", "routing": {"domains": "netflix.com hulu.com"}}), uid))
        finally:
            exits.del_upstream(Req({"replace": "direct"}), uid)

    def test_lists_made_before_are_read_again_once(self):
        """Обновились с 1.26.0: строка «netflix.com, hulu.com» в сохранённом списке начинает действовать сама — и ровно один раз."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        s = store.Store(os.path.join(d, "state.json"))
        s.mutate(lambda x: x["lists"].extend([
            {"id": "lo1", "name": "a", "kind": "domains", "source": "netflix.com, hulu.com\nтретий", "updated": 1, "count": 1},
            {"id": "lo2", "name": "b", "kind": "manual", "source": "198.51.100.0/24", "updated": 1, "count": 1},
            {"id": "lo3", "name": "c", "kind": "domains", "source": "b.test\nhttps://x.example/l", "updated": 1, "count": 1}]))
        e = engine.Engine(s)
        with mock.patch.object(lists, "LISTS_DIR", d), mock.patch.object(domains, "LISTS_DIR", d):
            for i, text in (("lo1", "третий\n"), ("lo3", "b.test\n")):
                with open(domains.path_for(i), "w") as f:
                    f.write(text)
            with open(lists.path_for("lo2"), "w") as f:
                f.write("198.51.100.0/24\n")
            with mock.patch.object(e, "trigger"), mock.patch.object(lists, "_fetch", side_effect=AssertionError("в сеть не ходим")):
                e._rebuild_empty_texts()
                self.assertEqual(domains.load("lo1"), ["netflix.com", "hulu.com"] + domains.parse("третий"))
                self.assertEqual({x["id"]: x.get("unread") for x in s.snapshot()["lists"] if x["id"].startswith("lo")}, {"lo1": 0, "lo2": 0, "lo3": None})
                with mock.patch.object(e, "refresh_lists") as again:
                    e._rebuild_empty_texts()
                again.assert_not_called()


# ============================================================================================ окна
def with_list(**kw):
    s = ivan()
    s["lists"] = [{"id": "l1", "name": "Кино", "kind": "domains", "count": 2, "updated": s["now"], "source": None, "busy": False, **kw}]
    s["routing"]["rules"] = [s31c.rule("r1", "direct", lists=["l1"])]
    return s


class UnreadInThePanelTest(unittest.TestCase):
    def test_in_the_rule(self):
        """Окно правила: под списком — оранжевая строка, пока не исправят. Сохранили список — строка тут же, на экране: сообщением второй раз не
        говорим (и об IPv6)."""
        see = TEXT + 'const see = () => $$("#rw-rows .unread").map((x) => [x.textContent, x.classList.contains("warn-text")]);\n'
        srv = ('if (u === "lists/l1") { if (m === "GET") return { source: "a.com" }; Object.assign(STATE.lists[0], { unread: 1, unread_line: "<b>x</b> y", skipped_v6: 2 });'
               'return { id: "l1", count: 2, unread: 1, unread_line: "<b>x</b> y", skipped_v6: 2 }; } return {};')
        got = page(see + '''const out = []; ruleWindow(S.routing.rules[0], { title: "x", okLabel: "ok", ok: async () => {} }); await wait(5); out.push(see());
          await press('[data-edit="l1"]'); await wait(5); await press("#lf-save"); await wait(20); out.push(see()); return [out, TOASTS(), text($("#rw-rows"))];''',
                   with_list(unread=3, unread_line="<i>мои</i> сайты"), srv=srv, tab="routing")
        self.assertEqual(got[0], [[["Не разобрано строк: 3 — «<i>мои</i> сайты»", True]], [["Не разобрано строк: 1 — «<b>x</b> y»", True]]])
        self.assertEqual(got[1], ["«Кино»: 2 домена"])
        self.assertIn("Пропущено IPv6-строк: 2", got[2])
        self.assertEqual(page(see + 'ruleWindow(S.routing.rules[0], { title: "x", okLabel: "ok", ok: async () => {} }); await wait(5); return see();', with_list(unread=0, unread_line="")), [])

    def test_in_the_exit(self):
        """Окно выхода: строка под «Сайты через этот выход» и сообщение после «Сохранить»."""
        s = with_list(unread=1, unread_line="мои сайты")
        s["upstreams"][0]["own_list"] = "l1"
        srv = ('if (u.endsWith("/config")) return { config: "x" }; if (u === "lists/l1") return { source: "a.com\\nмои сайты" };\n'
               'if (m === "PUT") return { ok: true, unread: 2, unread_line: "ещё" }; return {};')
        got = page('''await editUpstream(S.upstreams[0].id); const was = $$("#u-route .unread").map((x) => x.textContent);
          set("#u-doms", "ещё"); await press("#u-save"); await wait(20); return [was, TOASTS()];''', s, srv=srv, tab="exits")
        self.assertEqual(got[0], ["Не разобрано строк: 1 — «мои сайты»"])
        self.assertIn("Не разобрано строк: 2 — «ещё»", got[1])


class NoObviousWordsTest(unittest.TestCase):
    """Окна и вкладки: где видно и так, что нужен новый конфиг или ссылка, — ни слова; где не видно — оранжевая строка на месте."""
    SRV = s32h.WindowTest.SRV

    def test_the_servers_address_of_a_client(self):
        s = ivan()
        for p in ("awg", "wg", "socks"):
            s["hosts"]["by_proto"][p]["choices"] = ["203.0.113.5", "198.51.100.8"]
        srv = 'if (u.startsWith("hosts/")) return { host: body.host }; ' + self.SRV
        for pk in ("Ka", "Kc"):
            got = page(TEXT + f'''qrImage = () => ""; editClient("{pk}", "connect", "{pk}"); await wait(20); set("#c-host", "198.51.100.8"); await wait(20);
              return [text($("#c-host-box")), $$("#c-host-box .field-warn").length, TOASTS(), LOG.filter((x) => x[0] === "PUT").length, LOG.filter((x) => x[1].endsWith("/config")).length];''',
                       s, srv=srv)
            self.assertNotRegex(got[0], "нов|понадоб")
            self.assertEqual(got[1:], [0, ["Настройки сохранены"], 1, 2], pk)            # QR-код и конфиг — уже с новым адресом

    def test_masking_still_says_it(self):
        srv = 'if (u === "cps" && m === "GET") return { presets: [{ id: "dns", values: {} }], server: {}, server_match: null }; if (u.startsWith("cps/")) return { cps: { preset: "dns", values: {} } }; ' + self.SRV
        got = page(TEXT + '''qrImage = () => ""; editClient("Ka", "connect", "Ka"); await wait(20); const out = [$("#c-cps-warn").hidden]; set("#c-cps", "dns"); await wait(20);
          return [...out, $("#c-cps-warn").hidden, text($("#c-cps-warn")), TOASTS()];''', ivan(), srv=srv)
        self.assertEqual(got, [True, False, "Клиенту понадобится новый конфиг.", ["Настройки сохранены"]])

    def test_the_incoming_address_window(self):
        got = page(TEXT + '''openAddrIn("203.0.113.5", true); const m = $("#modal"), box = $("#ra-rows input[data-pk]"); box.checked = !box.checked; box.fire("change");
          const out = [text(m), $$(".field-warn", m).length]; await press("#ra-ok"); return [...out, TOASTS(), LOG];''', ivan(), srv='return { moved: ["Иван"] };', tab="routing")
        self.assertNotRegex(got[0], "нов|галочк|вернётся")
        self.assertEqual((got[1], got[2], got[3][0][:2]), (0, ["Настройки сохранены"], ["PUT", "addr-in"]))

    def test_the_personal_page_has_no_numbered_step(self):
        d = {"name": "x", "enabled": True, "limits": {}, "traffic": {}, "devices": [], "has_config": True, "proto": "socks", "config": CFG}
        got = share('const all = (s) => [...document.querySelectorAll(s)]; return [all("li").length, all(".share-step").map((x) => x.textContent)];', f"return {json.dumps(d)};")
        self.assertEqual(got, [0, ["Для Telegram — отсканируйте QR-код камерой телефона или откройте ссылку."]])

    def test_short_code(self):
        """Подсказки «6 цифр» у входа нет; короткий код в окне 2FA — по-прежнему словами у поля."""
        self.assertNotIn("hint", texts.read("app", "static", "index.html").split('id="login-code"')[1].split("</label>")[0])
        got = page('''openModal("x", codeField("totp-code", "Код"), `<button id="totp-ok">ok</button>`); modalAction("totp-ok", "totp-code", async () => { throw new Error("отправлено"); });
          $("#totp-code").value = "123"; await press("#totp-ok"); return [TOASTS(), $("#totp-code").classList.contains("invalid")];''', ivan(), tab="system")
        self.assertEqual(got, [["Код — 6 цифр"], True])


# ============================================================================================ свои логин и пароль прокси
class AccessWindowTest(unittest.TestCase):
    """Окно устройства: «Логин» (нынешний) и «Новый пароль» — только у прокси; одним запросом."""
    SRV = (f"globalThis.CFG ??= {json.dumps(CFG)};\n"
           'if (u === "cps") return { presets: [], server: {} }; if (u.endsWith("/config")) { if (globalThis.WAIT) await WAIT; return structuredClone(CFG); }\n'
           'if (u.startsWith("socks-login/")) { if (globalThis.NO) { const e = new Error("нельзя"); e.field = globalThis.NO; throw e; }\n'
           '  CFG.login = body.login; if (body.password) CFG.password = body.password; CFG.link = "tg://" + CFG.login + ":" + CFG.password; return CFG; }\nreturn {};')
    PRE = TEXT + '''const QR = []; qrImage = (x) => { QR.push(x); return "<i class=qr></i>"; };
      const open = async (pk = "Ks", i = 0, view = "manage") => { editClient(pk, view); await wait(20); if (view !== "manage") await press('#c-view [data-v="manage"]'); await press(`#c-devlist [data-dv="${i}"]`); await wait(20); };
      const puts = () => LOG.filter((x) => x[0] !== "GET");\n'''

    def one(self):
        return st([row("Ks", "Анна", "socks", has_config=True), row("Kn", "Пётр")])

    def run_(self, code, s=None):
        return page(self.PRE + code, s or self.one(), srv=self.SRV)

    def test_the_fields(self):
        got = self.run_('''await open(); const f = $$("#d-access .field").map((x) => text($("span", x))); return [f, $("#d-login").value, $("#d-pass").value, $("#d-login").disabled || $("#d-pass").disabled,
          $$("#modal2 .field-warn, #d-access .hint").length, $("#modal2").innerHTML.includes("Zp7RkT3vWq9LmXc2Hs8D")];''')
        self.assertEqual(got, [["Логин", "Новый пароль"], "k4m9x2qa", "", False, 0, False])       # ни подсказок, ни оранжевых строк, ни нынешнего пароля
        self.assertEqual(self.run_('await open("Kn"); return [!!$("#d-login"), LOG.filter((x) => x[1].endsWith("/config")).length];'), [False, 0])        # у VPN — ни полей, ни запроса

    def test_nothing_typed_nothing_sent(self):
        got = self.run_('await open(); await press("#d-save"); await wait(20); return [puts(), $("#modal2").open, TOASTS()];')
        self.assertEqual(got, [[], False, ["Настройки сохранены"]])

    def test_both_in_one_request(self):
        got = self.run_('await open(); set("#d-login", " anna "); set("#d-pass", "Secret-pass#1 "); await press("#d-save"); await wait(20); return [puts(), $("#modal2").open, $("#modal").open];')
        self.assertEqual(got, [[["PUT", "socks-login/Ks", {"login": "anna", "password": "Secret-pass#1"}]], False, True])
        got = self.run_('await open(); set("#d-login", "anna"); await press("#d-save"); await wait(20); return puts();')
        self.assertEqual(got, [["PUT", "socks-login/Ks", {"login": "anna"}]])
        got = self.run_('await open(); set("#d-pass", "Secret-pass#1"); await press("#d-save"); await wait(20); return puts();')
        self.assertEqual(got, [["PUT", "socks-login/Ks", {"login": "k4m9x2qa", "password": "Secret-pass#1"}]])

    def test_connection_shows_the_new_link(self):
        """«Подключение» открыто раньше — после сохранения QR-код и строки в нём уже новые, а не прежние."""
        got = self.run_('''await open("Ks", 0, "connect"); set("#d-login", "anna"); await press("#d-save"); await wait(30);
          return [QR, $$("#c-conn .sx-rows bdi").map((x) => x.textContent)[1]];''')
        self.assertEqual(got, [[CFG["link"], "tg://anna:" + CFG["password"]], "anna"])
        got = self.run_('await open("Ks", 0, "connect"); await press("#d-save"); await wait(30); return QR.length;')
        self.assertEqual(got, 1)                                                                   # не меняли — не перерисовываем

    def test_refused(self):
        """Отказ — у своего поля, окно на месте, имя устройства не сменилось молча."""
        s = ivan()
        s["clients"][3].update(proto="socks", has_config=True)
        for f, el in (("login", "d-login"), ("password", "d-pass")):
            got = self.run_(f'''globalThis.NO = "{f}"; await open("{C}", 2); set("#d-name", "ТВ"); set("#d-login", "a b"); set("#d-pass", "x"); await press("#d-save"); await wait(20);
              return [$$("#modal2 .invalid").map((e) => e.id), $("#modal2").open, $("#d-save").disabled, puts().map((x) => x[1]), TOASTS()];''', s)
            self.assertEqual(got, [[el], True, False, ["socks-login/Kc"], ["нельзя"]])

    def test_another_protocol_has_no_login(self):
        """Выбрали другой протокол — полей нет, и набранное в них не уходит; вернули — набранное на месте."""
        got = self.run_('''await open(); set("#d-login", "anna"); set("#d-proto", "awg"); const h = [$("#d-access").hidden]; set("#d-proto", "socks"); h.push($("#d-access").hidden, $("#d-login").value);
          set("#d-proto", "awg"); await press("#d-save"); await wait(20); return [h, puts().map((x) => x[1])];''')
        self.assertEqual(got, [[True, False, "anna"], ["device-proto/Ks"]])

    def test_until_the_login_is_known(self):
        """Нынешний логин ещё не пришёл: поля закрыты, «Сохранить» его не стирает."""
        got = self.run_('''globalThis.WAIT = new Promise(() => {}); await open(); const d = [$("#d-login").disabled, $("#d-pass").disabled]; await press("#d-save"); await wait(20); return [d, puts()];''')
        self.assertEqual(got, [[True, True], []])


if __name__ == "__main__":
    unittest.main()

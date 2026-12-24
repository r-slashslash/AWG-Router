"""1.27.0, этап 3.2, часть 6а: «👥 Клиенты» бота — один список с фильтрами и пометками протоколов (владелец 2026-12-10, вариант Б), люди, а не
ключи (#88): карточка и «Какое устройство?» клиента из нескольких устройств — у владельца и у самого клиента; «Новый клиент» — сначала «какой
протокол?»; выключенный сервер и сторона B — на карточке. Серверы — настоящие файлы трёх протоколов (test_v127_s32c.Server), Telegram подменён.
Каждая защита — тестом, который краснеет при её поломке. python3 -m unittest tests.test_v127_s32j"""
import json
import os
import sys
import tempfile
import time
import unicodedata
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import groups, panel, protos, tgbot, tgcard  # noqa: E402
from app.api import clients as api, telegram  # noqa: E402

import test_v122 as v122  # noqa: E402
import test_v127_s32c as s32c  # noqa: E402
from node_page import share  # noqa: E402
from test_v19 import button, msg  # noqa: E402

Req, ME = s32c.Req, "5005"


class Base(s32c.Server):
    """Владелец в своём чате и клиент в своём; демо-клиентов AmneziaWG в списке нет — только те, кого завёл тест."""

    def setUp(self):
        super().setUp()
        v122.bot_setup(self, clients=True, lang="ru")
        self.old = {c["public_key"] for c in self.e.clients}
        self.live: dict[str, float] = {}                    # ключ → сколько секунд назад был в сети
        self.off: set[str] = set()                          # чьи серверы выключены
        self.n = 0
        p = mock.patch.object(telegram.bot_ops, "clients", self.rows)
        p.start()
        self.addCleanup(p.stop)
        self.switch("awg", "wg", "socks")

    def switch(self, *ps):
        panel.store.mutate(lambda st: [protos.edit(st, p).update({protos.switch_key(p): p in ps}) for p in protos.PROTOS])
        self.off = set(protos.PROTOS) - set(ps)

    def rows(self):
        out = []
        for c in self.e.srv.list_clients(self.e.target):
            if c["public_key"] in self.old:
                continue
            ago = self.live.get(c["public_key"])
            c = {**c, "live": {"handshake": time.time() - ago} if ago is not None and c["proto"] not in self.off else None}
            out.append({**c, "srv_off": True} if c["proto"] in self.off and c["proto"] != "awg" else c)
        self.e.clients = out
        return out

    def feed(self, *ups):
        self.tg.updates = list(ups)
        self.bot.poll_once(self.c, timeout=0)

    def press(self, data):
        self.n += 1
        n = len(self.tg.screens())
        self.feed(button(data, uid=self.n))
        return self.tg.screen() if len(self.tg.screens()) > n else None         # отказ — только всплывающей подсказкой

    def say(self, text, **kw):
        self.n += 1
        self.feed(msg(text, uid=self.n, **kw))
        return self.tg.screen()

    def toast(self):
        return self.tg.last("answerCallbackQuery").get("text") or ""

    @staticmethod
    def kb(p):
        return [[(b["callback_data"], b["text"]) for b in r] for r in p["reply_markup"]["inline_keyboard"]]

    def flat(self, p):
        return dict(b for r in self.kb(p) for b in r)

    def names(self, p):
        """Кнопки клиентов по порядку — только надписи."""
        return [t for r in self.kb(p) for d, t in r if d.startswith("c:")]

    def ivan(self, out=None):
        cid, pks = super().ivan(out)
        self.rows()
        return cid, pks

    def one(self, name, proto="awg"):
        pk = api.add_user(Req({"name": name, "proto": proto}))["public_key"]
        self.rows()
        return pk


# ============================================================================================ люди
class PeopleTest(Base):
    def test_one_line_a_person(self):
        cid, (a, w, s) = self.ivan()
        k = self.one("Анна")
        by = {x["id"]: x for x in groups.people(self.st(), self.rows())}
        self.assertEqual(set(by), {cid, k})
        self.assertEqual([(d["public_key"], d["device"]) for d in by[cid]["devs"]], [(a, "Телефон"), (w, "Роутер"), (s, "Браузер")])
        self.assertEqual((by[cid]["name"], by[cid]["ps"], by[cid]["group"], by[k]["ps"], by[k]["group"]),
                         ("Иван", ["awg", "wg", "socks"], True, ["awg"], False))

    def test_the_state_says_whose_the_key_is(self):
        """Строки движка — от прошлого опроса: ключ уже стал устройством, а в строке этого ещё нет."""
        a, w = self.one("Иван"), self.one("Роутер", "wg")
        old = self.rows()
        api.add_device(Req({"from": w}), a)
        x, = groups.people(self.st(), old)
        self.assertEqual((x["name"], [d["public_key"] for d in x["devs"]], [d["device"] for d in x["devs"]]), ("Иван", [a, w], ["Иван", "Роутер"]))

    def test_new_device_is_not_switched_off(self):
        """Новое устройство клиента со своим выходом ждёт правил отключённым (wait) — в боте это не «выключен»."""
        cid, (a, *_) = self.ivan("up:uz1")
        new = api.add_device(Req({"name": "ТВ", "proto": "awg"}), cid)["public_key"]
        look = lambda: {d["public_key"]: d["enabled"] for d in next(x for x in groups.people(self.st(), self.rows()) if x["id"] == cid)["devs"]}
        self.assertEqual((self.on(new), self.st()["devices"][new].get("wait"), look()[new]), ([False], True, True))
        api.edit_user(Req({"enabled": False}), a)
        self.assertEqual((look()[a], look()[new]), (False, True))

    def test_menu_and_status_count_people(self):
        cid, (a, w, s) = self.ivan()
        self.one("Анна")
        self.live = {a: 5, w: 5}
        i = self.bot._menu_info()
        self.assertEqual((i["clients"], i["online"]), (2, 1))
        seen = []
        real = tgcard.status
        servers = {p: {"state": "on"} for p in protos.PROTOS}
        with mock.patch.object(telegram.bot_ops, "host_info", lambda: {"servers": servers, "uptime": 1, "memory": None}), \
                mock.patch.object(tgcard, "status", lambda tx, L, d, *r: seen.append(d) or real(tx, L, d, *r)):
            self.press("st")
        self.assertEqual((seen[0]["online"], seen[0]["total"]), (1, 2))
        self.assertEqual(seen[0]["online_by"], {"awg": (1, 2), "wg": (1, 1), "socks": (0, 1)})
        with mock.patch.object(telegram.bot_ops, "host_info", lambda: {"servers": servers, "uptime": 1, "memory": None}), \
                mock.patch.object(tgcard, "status", side_effect=tgcard.CardError("test")):
            self.assertIn("Онлайн WireGuard: 1 из 1", self.press("st")["text"])


# ============================================================================================ список
class ListTest(Base):
    def test_one_protocol_as_before(self):
        """Клиенты одного протокола — ни пометок, ни фильтров, вместо пометки — трафик; и у клиента из двух устройств."""
        k = self.one("Борис")
        r = self.add("Анна", ("Телефон", "awg"), ("ТВ", "awg"))
        self.spend(k, 3 * tgbot.GB)
        for d in r["devices"]:
            self.spend(d["public_key"], tgbot.GB)
        p = self.press("cl:0")
        self.assertEqual(p["text"], "<b>👥 Клиенты</b> · 2")
        self.assertEqual(self.kb(p), [[("add", "➕ Новый клиент")], [("c:" + r["client"], "⚪ Анна · 2 ГБ")], [("c:" + k, "⚪ Борис · 3 ГБ")], [("m", "‹ Меню")]])

    def test_every_protocol_in_one_list(self):
        """Все AWG, потом WG, потом SOCKS, внутри — по имени; клиент из нескольких устройств — один раз, с пометками всех."""
        s, w, b, a = self.one("Аист", "socks"), self.one("Вера", "wg"), self.one("борис"), self.one("Анна")
        cid, pks = self.ivan()
        self.live = {b: 5, pks[1]: 5}
        api.edit_user(Req({"enabled": False}), w)
        p = self.press("cl:0")
        self.assertEqual(p["text"], "<b>👥 Клиенты</b> · 5")
        self.assertEqual(self.kb(p), [
            [("add", "➕ Новый клиент")],
            [("cl:0", "✓ Все · 5"), ("cl:awg:0", "AWG · 3"), ("cl:wg:0", "WG · 2"), ("cl:socks:0", "SOCKS · 2")],
            [("c:" + a, "⚪ Анна · AWG")], [("c:" + b, "🟢 борис · AWG")], [("c:" + cid, "🟢 Иван · AWG, WG, SOCKS")],
            [("c:" + w, "⏸ Вера · WG")], [("c:" + s, "⚪ Аист · SOCKS")], [("m", "‹ Меню")]])

    def test_filter(self):
        self.one("Вера", "wg"), self.one("Анна")
        cid, _ = self.ivan()
        p = self.press("cl:wg:0")
        self.assertEqual(p["text"], "<b>👥 Клиенты</b> · WireGuard · 2 из 3")
        self.assertEqual(self.kb(p)[1], [("cl:0", "Все · 3"), ("cl:awg:0", "AWG · 2"), ("cl:wg:0", "✓ WG · 2"), ("cl:socks:0", "SOCKS · 1")])
        self.assertEqual(self.names(p), ["⚪ Иван", "⚪ Вера"])

    def test_only_protocols_somebody_has(self):
        self.one("Вера", "wg"), self.one("Аист", "socks")
        p = self.press("cl:0")
        self.assertEqual([d for d, _ in self.kb(p)[1]], ["cl:0", "cl:wg:0", "cl:socks:0"])
        self.assertEqual(self.names(self.press("cl:awg:0")), ["⚪ Вера · WG", "⚪ Аист · SOCKS"])       # фильтр из прежнего сообщения — все

    def test_pages_over_the_filtered(self):
        for i in range(tgbot.PAGE + 1):
            self.one(f"w{i}", "wg")
        self.one("Анна")
        p = self.press("cl:wg:0")
        self.assertEqual((len(self.names(p)), self.kb(p)[-2]), (tgbot.PAGE, [("cl:wg:0", "1/2"), ("cl:wg:1", "›")]))
        p = self.press("cl:wg:1")
        self.assertEqual((self.names(p), self.kb(p)[-2]), ([f"⚪ w{tgbot.PAGE}"], [("cl:wg:0", "‹"), ("cl:wg:1", "2/2")]))
        self.assertEqual(self.kb(self.press("cl:wg:7"))[-2][-1][0], "cl:wg:1")          # страниц стало меньше
        for bad in ("cl:", "cl:x", "cl:wg:-1", "cl:нет:0", "cl:wg:²"):
            self.assertIsNotNone(self.press(bad), bad)
            self.assertNotIn("Не получилось", self.toast(), bad)

    def test_back_to_where_it_was(self):
        """«‹ Клиенты», удаление и «Отмена» возвращают в тот же фильтр и на ту же страницу."""
        for i in range(tgbot.PAGE + 2):
            self.one(f"w{i}", "wg")
        self.one("Анна")
        last = self.kb(self.press("cl:wg:1"))[2:4]
        self.assertIn("cl:wg:1", self.flat(self.press(last[0][0][0])))
        p = self.press("dlgo:" + last[0][0][0][2:])
        self.assertEqual((p["text"], len(self.names(p))), (f"<b>👥 Клиенты</b> · WireGuard · {tgbot.PAGE + 1} из {tgbot.PAGE + 2}", 1))
        self.press("add")
        self.assertIn("WireGuard ·", self.press("nx")["text"])
        self.assertIn("cl:0", self.flat(self.press("m") and self.press("cl:0")))
        self.assertIn("cl:0", self.flat(self.press(last[1][0][0])))

    def test_the_last_one_of_the_filter_is_gone(self):
        w = self.one("Вера", "wg")
        self.one("Анна")
        self.press("cl:wg:0")
        self.assertEqual(self.press("dlgo:" + w)["text"], "<b>👥 Клиенты</b> · 1")

    def test_fa_keeps_the_number_in_its_place(self):
        """В fa «WireGuard · 2» без изоляции сложилось бы в один кусок слева направо, и «из 3» встало бы за именем протокола."""
        self.c["lang"] = "fa"
        self.one("Вера", "wg"), self.one("Анна")
        self.assertIn("· \u2068WireGuard\u2069 · 1 از 2", self.press("cl:wg:0")["text"])

    def test_fa_lines_start_from_the_right(self):
        """Сторону строки Telegram берёт по первой букве: «QR را…», «AmneziaWG ← …» (стрелка — к протоколу) и имя латиницей ставили бы её слева."""
        for k in ("cfg_caption_me", "cfg_caption_wg", "np_ask", "np_awg", "mk_now_p", "cd_ip_p", "cd_srv_off", "cd_dial", "dev_ask"):
            t = tgbot.tr("fa", k, name="Anna", proto="WireGuard", out="Germany", ip="10.8.1.2", to="home.example.org:1").replace("<b>", "")
            self.assertIn(next(unicodedata.bidirectional(c) for c in t if unicodedata.bidirectional(c) in ("L", "R", "AL")), ("R", "AL"), (k, t))


# ============================================================================================ карточка
class CardTest(Base):
    def test_devices_on_the_card(self):
        cid, (a, w, s) = self.ivan()
        self.live = {w: 5}
        api.edit_user(Req({"enabled": False}), a)
        p = self.press("c:" + cid)
        ip = {c["public_key"]: c["ip"] for c in self.rows()}
        lines = p["text"].split("\n")
        self.assertEqual(lines[:4], ["<b>Иван</b>", f"⏸ Телефон · AWG · {ip[a]}", f"🟢 Роутер · WG · {ip[w]}", "⚪ Браузер · SOCKS"])
        self.assertNotIn("адрес в туннеле", p["text"].lower())
        self.live = {w: 7200, s: 4000}
        self.assertEqual(self.press("c:" + cid)["text"].split("\n")[1], "⚪ Был в сети 1 ч назад")
        self.assertEqual([[d.split(":")[0] for d, _ in r] for r in self.kb(p)], [["cfg", "sh"], ["co"], ["off", "dl"], ["cl", "m"]])
        self.assertEqual({d.split(":", 1)[1] for r in self.kb(p)[:-1] for d, _ in r}, {cid})

    def test_one_device_as_before(self):
        k = self.one("Анна")
        self.live = {k: 5}
        self.assertIn("<b>Анна</b>\n🟢 В сети\n", self.press("c:" + k)["text"])
        ip = self.rows()[0]["ip"]
        self.assertIn(f"\nАдрес в туннеле: {ip}\n", self.press("c:" + k)["text"])
        w, s = self.one("Вера", "wg"), self.one("Аист", "socks")          # протоколов у клиентов больше одного — чей он
        self.assertIn(f"\nAmneziaWG · адрес в туннеле: {ip}\n", self.press("c:" + k)["text"])
        self.assertIn("\nWireGuard · адрес в туннеле: ", self.press("c:" + w)["text"])
        self.assertIn("\nSOCKS5\n", self.press("c:" + s)["text"])

    def test_names_are_escaped(self):
        r = self.add("<b>", ("<i>", "awg"), ("&", "awg"))
        t = self.press("c:" + r["client"])["text"]
        self.assertIn("<b>&lt;b&gt;</b>", t)
        self.assertIn("&lt;i&gt; · 10.", t)

    def test_traffic_and_limit_are_the_clients(self):
        cid, (a, w, _) = self.ivan()
        api.put_limits(Req({"quota_gb": 5}), cid)
        self.spend(a, tgbot.GB), self.spend(w, tgbot.GB)
        p = self.press("c:" + cid)
        self.assertIn("📊 Трафик: 2 ГБ за месяц, 2 ГБ всего", p["text"])
        self.assertIn("📦 Лимит: 2 ГБ из 5 ГБ за месяц", p["text"])
        self.press("g10:" + cid)
        self.assertIn("«Иван»: лимит 15 ГБ", self.toast())
        self.assertEqual(self.st()["limits"][cid]["quota"], 15 * tgbot.GB)

    def test_a_key_opens_its_owner(self):
        """Уведомление «подключился впервые» знает ключ, а не номер."""
        cid, (_, w, _) = self.ivan()
        self.assertIn("off:" + cid, self.flat(self.press("c:" + w)))

    def test_a_number_that_is_gone(self):
        cid, (a, w, s) = self.ivan()
        api.delete_user(a), api.delete_user(s)
        self.assertIsNone(self.press("c:" + cid))
        self.assertIn("Кнопка устарела", self.toast())
        self.assertIn("off:" + w, self.flat(self.press("c:" + w)))

    def test_the_server_is_off(self):
        """Сервер выключен — сказано там, где дают конфиг и ссылку; «ещё не подключался» о нём неправда."""
        w = self.one("Вера", "wg")
        self.switch("awg", "socks")
        t = self.press("c:" + w)["text"]
        self.assertIn("<b>Вера</b>\n⏸ Сервер WireGuard выключен\n", t)
        self.assertNotIn("не подключался", t)
        api.edit_user(Req({"enabled": False}), w)
        self.assertIn("<b>Вера</b>\n⏸ Выключен\n⏸ Сервер WireGuard выключен\n", self.press("c:" + w)["text"])
        api.edit_user(Req({"enabled": True}), w)
        self.press("cfg:" + w)                                                      # конфиг выдаётся, под файлами — та же строка
        self.assertIn("sendDocument", self.tg.methods())
        self.assertIn("Сервер WireGuard выключен", self.tg.screen()["text"])
        self.assertIn("Сервер WireGuard выключен", self.press("sh:" + w)["text"])

    def test_one_of_its_servers_is_off(self):
        cid, (a, _, _) = self.ivan()
        self.live = {a: 5}
        self.switch("awg", "socks")
        self.assertIn("<b>Иван</b>\n⏸ Сервер WireGuard выключен\n🟢 Телефон", self.press("c:" + cid)["text"])
        self.live = {}
        self.assertIn("⚪ Ещё не подключался\n⏸ Сервер WireGuard выключен\n", self.press("c:" + cid)["text"])
        self.switch("wg")
        self.assertNotIn("AmneziaWG выключен", self.press("c:" + self.one("Вера", "wg"))["text"])

    def test_amneziawg_is_off(self):
        k = self.one("Анна")
        self.switch("wg")
        self.assertIn("⏸ Сервер AmneziaWG выключен", self.press("c:" + k)["text"])

    def test_the_server_calls_him(self):
        """Сторона B: пометка и куда звонит; снятая галочка — её нет."""
        k = self.one("Анна")
        cid, (a, w, _) = self.ivan()
        with mock.patch.object(self.e.srv, "sync_dials"):
            for x in (k, w):
                api.put_dial(Req({"dial": "203.0.113.7:51820"}), x)
        self.assertIn("↩️ Сервер сам подключается: 203.0.113.7:51820", self.press("c:" + k)["text"])
        lines = self.press("c:" + cid)["text"].split("\n")
        i = lines.index("↩️ Сервер сам подключается: 203.0.113.7:51820")
        self.assertTrue(lines[i - 1].startswith("⚪ Роутер · WG"), lines)
        panel.store.mutate(lambda st: st["dial"].update({k: ""}))
        self.assertNotIn("подключается", self.press("c:" + k)["text"])

    def test_different_exits_by_default(self):
        """«По умолчанию» у протоколов разные: у клиента видны оба выхода, и на «Сменить выход» тоже."""
        cid, _ = self.ivan()
        panel.store.mutate(lambda st: (st["routing"].update(default="direct", rules=[]), st["routing"].pop("balance", None), protos.set_route(st, "wg", "up:uz1")))
        with mock.patch.object(self.bot, "_exit_state", lambda u: "up"):
            self.assertIn("Выход: напрямую, 🟢 Z1 (как у всех)", self.press("c:" + cid)["text"])
            p = self.press("co:" + cid)
            self.assertIn("Сейчас: как у всех → напрямую, 🟢 Z1", p["text"])
            self.assertEqual(self.flat(p)["cs:inherit:" + cid], "Как у всех · напрямую, 🟢 Z1 ⭐")
            k = self.one("Анна")
            self.assertIn("Сейчас: как у всех клиентов AmneziaWG → напрямую", self.press("co:" + k)["text"])

    def test_the_exit_is_the_clients(self):
        cid, pks = self.ivan()
        p = self.press("cs:up:uz1:" + cid)
        self.assertEqual(self.st()["clients"][cid]["outbound"], "up:uz1")
        self.assertFalse(set(pks) & set(self.st()["clients"]))
        self.assertIn("(свой)", p["text"])
        self.assertIn("Иван → ", self.toast())


# ============================================================================================ действия — о том, кто на кнопке
class ActionsTest(Base):
    def test_whole_client(self):
        cid, pks = self.ivan()
        p = self.press("off:" + cid)
        self.assertEqual(self.on(*pks), [False] * 3)
        self.assertIn("«Иван» выключен", self.toast())
        self.assertIn("on:" + cid, self.flat(p))
        self.press("on:" + cid)
        self.assertEqual(self.on(*pks), [True] * 3)

    def test_delete(self):
        cid, pks = self.ivan()
        p = self.press("dl:" + cid)
        self.assertEqual(p["text"], "Удалить клиента <b>Иван</b> и все его устройства навсегда?")
        self.assertEqual([d for d, _ in self.kb(p)[0]], ["dlgo:" + cid, "c:" + cid])
        self.assertEqual(self.on(*pks), [True] * 3)
        self.press("dlgo:" + cid)
        self.assertEqual([self.dev(k) for k in pks], [None] * 3)
        self.assertIn("«Иван» удалён", self.toast())
        k = self.one("Анна")
        self.assertEqual(self.press("dl:" + k)["text"], "Удалить клиента <b>Анна</b> навсегда?")

    def test_an_old_button_is_not_about_the_new_owner(self):
        """Карточка «Роутера» осталась в чате, а он стал устройством Ивана: «Да, удалить» под ней не удаляет Ивана, и остальное тоже."""
        a, w = self.one("Иван"), self.one("Роутер", "wg")
        api.put_limits(Req({"quota_gb": 5, "expires": int(time.time()) + 9 * 86400}), a)
        cid = api.add_device(Req({"from": w}), a)["client"]
        self.rows()
        was = json.dumps([self.st()[k] for k in ("limits", "clients", "devices")])
        for data in ("dlgo:", "dl:", "off:", "on:", "d30:", "g10:", "cs:up:uz1:", "cs:direct:"):
            self.assertIsNone(self.press(data + w), data)
            self.assertIn("Кнопка устарела", self.toast(), data)
        self.assertEqual(self.on(a, w), [True, True])
        self.assertEqual(json.dumps([self.st()[k] for k in ("limits", "clients", "devices")]), was)
        self.assertIn("off:" + cid, self.flat(self.press("c:" + w)))

    def test_buttons_fit(self):
        """Предел Telegram — 64 байта: ключ устройства — 44, id выхода из копии — до 24 знаков."""
        long = "u" * 24
        panel.store.mutate(lambda st: st["upstreams"].append({**next(u for u in st["upstreams"] if u["id"] == "uz1"), "id": long, "name": "Long", "num": 88}))
        cid, pks = self.ivan()
        for d in ("cl:socks:0", "c:" + cid, "cfg:" + cid, "co:" + cid, "dl:" + cid, "co:" + self.one("Анна"), "add"):
            for data in self.flat(self.press(d)):
                self.assertLessEqual(len(data.encode()), 64, data)


# ============================================================================================ «Какое устройство?» у владельца
class ConfigTest(Base):
    def sent(self, n):
        """Что ушло в чат владельца после n-го вызова: фото и файлы, [(вид, подпись)]."""
        return [(m, p.get("caption")) for m, p in self.tg.calls[n:] if m in ("sendPhoto", "sendDocument") and "photo" not in p]

    def give(self, data):
        n = len(self.tg.calls)
        with mock.patch.object(tgbot.qr, "png", side_effect=lambda t: t.encode()) as png:
            self.press(data)
        return self.sent(n), [c.args[0] for c in png.call_args_list if not str(c.args[0]).startswith("img")]

    def test_which_device(self):
        cid, (a, w, s) = self.ivan()
        self.live = {a: 5}
        self.assertEqual(self.flat(self.press("c:" + cid))["cfg:" + cid], "📱 Конфиг")
        p = self.press("cfg:" + cid)
        self.assertEqual(p["text"], "📱 Какое устройство?")
        self.assertEqual(self.kb(p), [[("cfg:" + a, "🟢 Телефон · AWG")], [("cfg:" + w, "⚪ Роутер · WG")], [("cfg:" + s, "⚪ Браузер · SOCKS")],
                                      [("c:" + cid, "‹ Иван")]])
        self.assertNotIn("sendDocument", self.tg.methods())                         # первое нажатие только спрашивает

    def test_the_chosen_one_and_its_name(self):
        """Уходит конфиг выбранного, и на QR — чей он: присланные подряд иначе не различить. Имени клиента там нет: это пересылают ему."""
        cid, (a, w, s) = self.ivan()
        got, codes = self.give("cfg:" + w)
        self.assertEqual(codes, [self.e.srv.client_config(w)["conf"]])
        self.assertEqual(got[0], ("sendPhoto", "<b>Роутер</b>\n📲 Отсканируйте QR в WireGuard или импортируйте файл."))
        p = self.tg.screen()
        self.assertTrue(p["text"].startswith("<b>Иван</b>") and p["text"].endswith("📱 Конфиг отправлен."), p["text"])
        got, codes = self.give("cfg:" + s)
        self.assertEqual(codes, [self.e.srv.client_config(s)["link"]])
        self.assertTrue(got[0][1].startswith("<b>Браузер</b>\n"), got)
        self.assertTrue(self.tg.screen()["text"].endswith("📱 Подключение отправлено."))
        self.assertFalse([1 for _, c in got if "Иван" in (c or "")])

    def test_a_device_with_the_clients_name(self):
        r = self.add("Иван", ("Иван", "awg"), ("Роутер", "wg"))
        got, _ = self.give("cfg:" + r["devices"][0]["public_key"])
        self.assertTrue(got[0][1].startswith("<b>AmneziaWG</b>\n"), got)
        self.assertIn("🟢 Иван" if self.live else "⚪ Иван", self.names(self.press("cl:0"))[0])

    def test_one_device_at_once(self):
        k = self.one("Анна")
        got, codes = self.give("cfg:" + k)
        self.assertEqual((codes, got[0][1]), ([self.e.srv.client_config(k)["conf"]], "📲 Отсканируйте QR в AmneziaWG или AmneziaVPN или импортируйте файл."))
        got, _ = self.give("cfg:" + self.one("Вера", "wg"))
        self.assertEqual(got[0][1], "📲 Отсканируйте QR в WireGuard или импортируйте файл.")

    def test_too_big_for_a_code(self):
        r = self.add("Иван", ("Телефон", "awg"), ("ТВ", "awg"))
        n = len(self.tg.calls)
        with mock.patch.object(tgbot.qr, "png", side_effect=tgbot.qr.QRTooBig()):
            self.press("cfg:" + r["devices"][1]["public_key"])
        self.assertIn(("sendDocument", "<b>ТВ</b>\nКонфиг не помещается в QR-код."), self.sent(n))

    def test_made_outside_the_panel(self):
        """Конфиг есть только на устройстве: в выборе оно видно, нажатие говорит почему; ни у одного нет — нет и кнопки."""
        r = self.add("Иван", ("Телефон", "awg"), ("Роутер", "wg"))
        a, w = (d["public_key"] for d in r["devices"])
        panel.store.mutate(lambda st: st["keys"].pop(a))
        self.assertIn("cfg:" + r["client"], self.flat(self.press("c:" + r["client"])))
        self.assertIn("cfg:" + a, self.flat(self.press("cfg:" + r["client"])))
        self.assertIsNone(self.press("cfg:" + a))
        self.assertIn("Создан не в панели", self.toast())
        self.assertNotIn("sendDocument", self.tg.methods())
        panel.store.mutate(lambda st: st["keys"].pop(w))
        p = self.press("c:" + r["client"])
        self.assertIn("Создан не в панели", p["text"])
        self.assertNotIn("cfg:" + r["client"], self.flat(p))
        self.assertIn("sh:" + r["client"], self.flat(p))

    def test_only_proxies(self):
        r = self.add("Иван", ("Браузер", "socks"), ("Телеграм", "socks"))
        self.assertEqual(self.flat(self.press("c:" + r["client"]))["cfg:" + r["client"]], "📱 Подключение")
        self.assertEqual(self.names(self.press("cl:0")), ["⚪ Иван · 0 МБ"])
        self.assertEqual([t for _, t in (x[0] for x in self.kb(self.press("cfg:" + r["client"]))[:-1])], ["⚪ Браузер", "⚪ Телеграм"])   # протокол один


# ============================================================================================ «Новый клиент»
class NewClientTest(Base):
    def named(self, name):
        return next((c for c in self.rows() if c["name"] == name), None)

    def asked(self):
        """Вопрос об имени, который ждёт ответа: его номер."""
        p = self.tg.last("sendMessage")
        self.assertTrue(p["reply_markup"].get("force_reply"), p)
        self.assertEqual(p["text"], "Имя нового клиента:")
        return self.tg.next_id

    def test_which_protocol(self):
        p = self.press("add")
        self.assertEqual(p["text"], "➕ <b>Новый клиент</b> — какой протокол?\n\n<b>AmneziaWG</b> — с маскировкой. Для приложений AmneziaWG и AmneziaVPN.")
        self.assertEqual(self.kb(p), [[("np:awg", "AmneziaWG"), ("np:wg", "WireGuard"), ("np:socks", "SOCKS5")], [("nx", "Отмена")]])
        self.assertIsNone(self.bot._ask)

    def test_only_the_ones_that_are_on(self):
        self.switch("wg", "socks")
        p = self.press("add")
        self.assertEqual([d for d, _ in self.kb(p)[0]], ["np:wg", "np:socks"])
        self.assertNotIn("AmneziaWG", p["text"])
        self.assertIsNone(self.press("np:awg"))                                     # выключили, пока экран открыт — или кнопка не наша
        self.assertIn("Кнопка устарела", self.toast())
        self.assertIsNone(self.press("np:ikev2"))
        self.assertIsNone(self.bot._ask)

    def test_then_the_name(self):
        for p in protos.PROTOS:
            self.press("add")
            self.press("np:" + p)
            self.say("new " + p, reply_to_message={"message_id": self.asked()})
            self.assertEqual(self.named("new " + p)["proto"], p)
            self.assertIn(f"✅ Клиент <b>new {p}</b> создан.", self.tg.screen()["text"])
        got = [p.get("caption") for m, p in self.tg.calls if m == "sendPhoto" and p.get("caption")]
        self.assertEqual([c.split()[1:4] for c in got], [["Отсканируйте", "QR", "в"]] * 2 + [["Отсканируйте", "QR-код", "камерой"]])
        self.assertEqual([c.split()[4] for c in got], ["AmneziaWG", "WireGuard", "телефона"])

    def test_one_protocol_the_name_at_once(self):
        """Включён один — вопроса о протоколе нет, и клиент — его, а не всегда AmneziaWG."""
        self.switch("wg")
        self.press("add")
        self.asked()
        self.say("Вера")
        self.assertEqual(self.named("Вера")["proto"], "wg")
        self.say("/add Глеб")
        self.assertEqual(self.named("Глеб")["proto"], "wg")

    def test_every_protocol_is_off(self):
        """Выключено всё — как и было: клиент AmneziaWG — в файл сервера; карточка говорит, что сервер выключен."""
        self.switch()
        self.say("/add Анна")
        self.assertEqual(self.named("Анна")["proto"], "awg")
        self.assertIn("Сервер AmneziaWG выключен", self.tg.screen()["text"])

    def test_the_name_is_given_with_the_command(self):
        p = self.say("/add Анна & Ко")
        self.assertIn("➕ <b>Анна &amp; Ко</b> — какой протокол?", p["text"])
        self.assertIsNone(self.named("Анна & Ко"))
        self.press("np:socks")
        self.assertEqual(self.named("Анна & Ко")["proto"], "socks")
        self.press("np:wg")                             # второе нажатие — уже новый клиент: имя спросит, а не заведёт ту же Анну снова
        self.asked()
        self.assertEqual([c["name"] for c in self.rows()], ["Анна & Ко"])

    def test_an_old_name_is_not_kept(self):
        self.say("/add Анна")
        self.press("add")
        self.press("np:wg")
        self.asked()
        self.press("nx")
        self.say("/add Анна")
        with mock.patch.object(tgbot.time, "time", return_value=time.time() + tgbot.ASK_TTL + 1):
            self.press("np:wg")
        self.asked()
        self.assertEqual(self.rows(), [])

    def test_another_protocol_after_all(self):
        """Имя уже спросили, а нажали другой протокол: прежний вопрос уходит, ответ — о новом."""
        self.press("add")
        self.press("np:awg")
        first = self.asked()
        self.press("np:wg")
        self.assertIn(first, [p["message_id"] for m, p in self.tg.calls if m == "deleteMessage"])
        self.say("Вера")
        self.assertEqual(self.named("Вера")["proto"], "wg")

    def test_cancel(self):
        """«Отмена» — и вопрос об имени больше не ждёт ответа: следующее сообщение в чате не станет клиентом."""
        self.press("add")
        self.press("np:wg")
        ask = self.asked()
        self.assertIn("Клиентов нет", self.press("nx")["text"])
        self.assertIn(ask, [p["message_id"] for m, p in self.tg.calls if m == "deleteMessage"])
        self.say("просто слова")
        self.say("/add Анна")
        self.press("nx")
        self.press("np:wg")
        self.asked()
        self.assertEqual(self.rows(), [])

    def test_a_refusal_is_said(self):
        with mock.patch.object(self.e.srv, "add_client", side_effect=RuntimeError("порт занят")):
            self.press("add")
            self.press("np:wg")
            self.assertIn("порт занят", self.say("Вера")["text"])
            self.say("/add Вера")
            self.press("np:wg")
        self.assertIn("порт занят", self.tg.texts()[-1])


# ============================================================================================ чат самого клиента
class ClientChatTest(Base):
    def join(self, cid):
        self.rows()
        self.tok = next(t for t, s in self.st()["shares"].items() if s["pk"] == cid)
        return self.me(text="/start " + self.tok)

    def me(self, data=None, text=None):
        """Нажатие или сообщение клиента (паузы между ними нет). → что ему пришло."""
        self.bot._client_t.clear()
        self.n += 1
        u = button(data, chat=ME, uid=self.n, mid=70) if data else msg(text, chat=ME, uid=self.n)
        (u["callback_query"] if data else u["message"])["from"] = {"id": int(ME), "language_code": "ru"}
        if data:
            u["callback_query"]["message"]["chat"]["type"] = "private"
        n = len(self.tg.calls)
        with mock.patch.object(tgbot.qr, "png", side_effect=lambda t: t.encode()) as png:
            self.feed(u)
        self.codes = [c.args[0] for c in png.call_args_list]
        return [(m, p) for m, p in self.tg.calls[n:] if m in ("sendMessage", "editMessageText", "sendPhoto", "sendDocument")]

    def test_which_device(self):
        cid, (a, w, s) = self.ivan()
        self.live = {w: 5}
        got = self.join(cid)
        self.assertEqual(self.flat(got[-1][1]), {"me:r": "🔄 Обновить", "me:c": "📱 Конфиг"})
        (m, p), = self.me("me:c")
        self.assertEqual((m, p["text"]), ("editMessageText", "📱 Какое устройство?"))
        self.assertEqual(self.kb(p), [[("me:d:" + a, "⚪ Телефон")], [("me:d:" + w, "🟢 Роутер")], [("me:d:" + s, "⚪ Браузер")], [("me:r", "Отмена")]])
        self.assertEqual(self.codes, [])
        self.assertTrue(all(len(d.encode()) <= 64 for d in self.flat(p)))
        got = self.me("me:d:" + w)
        self.assertEqual(self.codes, [self.e.srv.client_config(w)["conf"]])
        self.assertEqual(got[0][1]["caption"], "<b>Роутер</b>\n📲 Отсканируйте QR в WireGuard или импортируйте файл.")
        self.assertIn("me:c", self.flat(got[-1][1]))                                # под файлами — снова карточка
        got = self.me("me:d:" + s)                                                  # другое устройство — сразу, без «подождите полминуты»
        self.assertEqual(self.codes, [self.e.srv.client_config(s)["link"]])
        self.assertTrue(got[0][1]["caption"].startswith("<b>Браузер</b>\n"))
        self.assertIn("подождите", self.me("me:d:" + s)[0][1]["text"])              # то же самое — не чаще раза в полминуты
        self.assertEqual(self.codes, [])

    def test_no_name_of_the_client(self):
        r = self.add("Иван Петров", ("Иван Петров", "awg"), ("Роутер", "wg"))
        self.rows()
        got = self.join(r["client"]) + self.me("me:c") + self.me("me:d:" + r["devices"][0]["public_key"])
        self.assertNotIn("Петров", json.dumps(got, ensure_ascii=False))
        self.assertIn("<b>AmneziaWG</b>\n", got[-4][1]["caption"])

    def test_not_somebody_elses(self):
        """Ключ чужого клиента, удалённого устройства или выдумка — никогда не конфиг, ни чужой, ни первого попавшегося своего."""
        cid, (a, w, s) = self.ivan()
        other = self.one("Анна")
        self.join(cid)
        for x in (other, "nope", cid, ""):
            (_, p), = self.me("me:d:" + x)
            self.assertEqual((p["text"], self.codes), ("📱 Какое устройство?", []), x)
        api.delete_user(w), api.delete_user(s)
        self.rows()
        (_, p), = self.me("me:d:" + w)                                              # осталось одно, а нажали другое
        self.assertEqual((self.codes, "Ваш доступ" in p["text"]), ([], True))
        self.me("me:c")
        self.assertEqual(self.codes, [self.e.srv.client_config(a)["conf"]])

    def test_deleted_at_that_very_moment(self):
        cid, (a, w, _) = self.ivan()
        self.join(cid)
        d = self.bot.ops.share_info(self.tok, True, a)
        with mock.patch.object(self.bot.ops, "share_info", return_value=d), mock.patch.object(tgbot.qr, "png") as png:
            self.bot.client_config({**self.c, "via": "direct"}, ME, "ru", self.tok, {"id": w, "name": "Роутер"})
        png.assert_not_called()

    def test_switched_off_one_by_one(self):
        cid, (a, w, _) = self.ivan()
        api.edit_user(Req({"enabled": False}), w)
        panel.store.mutate(lambda st: st["keys"].pop(a))
        self.join(cid)
        (_, p), = self.me("me:c")
        self.assertEqual(self.flat(p)["me:d:" + w], "⏸ Роутер")
        (_, p), = self.me("me:d:" + w)
        self.assertEqual((p["text"], self.codes), ("📱 Какое устройство?\n\n<b>Роутер</b>\n⏸ Выключен", []))
        (_, p), = self.me("me:d:" + a)
        self.assertIn("<b>Телефон</b>\n📱 Создан не в панели", p["text"])
        self.assertEqual(self.codes, [])

    def test_one_device_at_once(self):
        k = self.one("Анна")
        self.join(k)
        got = self.me("me:c")
        self.assertEqual((self.codes, got[0][1]["caption"]), ([self.e.srv.client_config(k)["conf"]],
                                                             "📲 Отсканируйте QR в AmneziaWG или AmneziaVPN или импортируйте файл."))
        self.assertIn("подождите", self.me("me:c")[0][1]["text"])

    def test_nothing_to_give(self):
        cid, (a, w, s) = self.ivan()
        for x in (a, w, s):
            api.edit_user(Req({"enabled": False}), x)
        panel.store.mutate(lambda st: st["devices"][s].pop("off", None))
        self.assertIn("me:c", self.flat(self.join(cid)[-1][1]))                     # осталось что выдать хоть у одного
        for second, word in (("socks", "📱 Подключение"), ("awg", "📱 Конфиг")):
            r = self.add("Пётр", ("Браузер", "socks"), ("Телефон", second))
            self.assertEqual(self.flat(self.join(r["client"])[-1][1])["me:c"], word)

    def test_every_language(self):
        cid, _ = self.ivan()
        for L in ("ru", "en", "zh", "fa"):
            self.c["lang"] = L
            for d in ("cl:0", "cl:wg:0", "c:" + cid, "cfg:" + cid, "co:" + cid, "dl:" + cid, "add"):
                p = self.press(d)
                self.assertNotRegex(p["text"] + json.dumps(self.kb(p)), r"\{\w+\}", (L, d))


# ============================================================================================ личная страница: шаги — о том приложении
class StepsTest(unittest.TestCase):
    def steps(self, cfg, lang="ru"):
        return share('return [...document.querySelectorAll(".share-steps li")].map((x) => x.textContent);',
                     f"return {{ enabled: true, now: 1, traffic: {{}}, limits: {{}}, has_config: true, config: {json.dumps(cfg)} }};", lang)

    def test_wireguard(self):
        """Клиенту обычного WireGuard — его приложение; ссылки vpn:// на странице нет — нет и слов о ней."""
        wg = {"conf": "c", "link": None, "filename": "1", "proto": "wg"}
        self.assertEqual(self.steps(wg), ["Установите приложение WireGuard.", "Отсканируйте QR-код в приложении или откройте файл .conf."])
        for lang in ("en", "zh", "fa"):
            t = " ".join(self.steps(wg, lang))
            self.assertIn("WireGuard", t)
            self.assertNotRegex(t, "Amnezia|vpn:")

    def test_amneziawg(self):
        awg = {"conf": "c", "link": "vpn://1", "filename": "1"}
        self.assertEqual(self.steps(awg), ["Установите приложение AmneziaVPN или AmneziaWG.", "Отсканируйте QR-код в приложении, откройте файл .conf или вставьте ссылку vpn://."])
        self.assertEqual(self.steps({**awg, "link": None})[1], "Отсканируйте QR-код в приложении или откройте файл .conf.")      # сервер звонит сам


if __name__ == "__main__":
    unittest.main()

"""1.27.0, этап 3.2, часть 2 — бот: «Выходы» с пометками и «По умолчанию» по протоколам, «Вернуть балансировку», «Сменить выход» клиента
(доработка PR #77), обратный выход, «Состояние» по протоколам; панель: карточка обратного выхода. Telegram подменён (FakeTG).

python3 -m unittest discover tests
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import checks, groups, notify, panel, protos, tgbot, tgcard  # noqa: E402
from app.api import clients as api_clients, exits as api_exits, routing as api_routing, telegram  # noqa: E402
from app.engine import common  # noqa: E402
from app.store import Store  # noqa: E402
from app.web import HTTPError  # noqa: E402
import test_v127_s31c as c31  # noqa: E402
from test_v19 import FakeTG, button, cfg  # noqa: E402

LANGS = tgcard.LANGS
K1, K2 = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw="
MASK = "Jc = 4\nJmin = 40\nJmax = 70\nS1 = 60\nS2 = 90\nH1 = 11\nH2 = 12\nH3 = 13\nH4 = 14\n"


def conf(n, mask="", reverse=0):
    return (f"[Interface]\nAddress = 10.9.7.{n}/32\nPrivateKey = {K1}\n" + (f"ListenPort = {reverse}\n" if reverse else "") + mask +
            f"\n[Peer]\nPublicKey = {K2}\nAllowedIPs = 0.0.0.0/0\n" + ("" if reverse else f"Endpoint = 198.51.100.{n}:51820\n"))


class Req:
    def __init__(self, body=None):
        self.body = body or {}

    def json(self, limit=None):
        return self.body


class Base(unittest.TestCase):
    """Три выхода — в «неправильном» порядке: SOCKS5, WireGuard, AmneziaWG; включены AmneziaWG и WireGuard; всё «Напрямую»."""
    LANG = "en"

    def setUp(self):
        self.e = panel.engine
        self.e.reconcile()
        self.st0 = panel.store.snapshot()
        with mock.patch("app.api.exits.engine.probe", return_value={}):
            self.socks, self.wg, self.awg = (api_exits.add_upstream(Req({"name": n, "config": t}))["id"] for n, t in (
                ("Sox", "socks5://198.51.100.61:1080"), ("Wga", conf(62)), ("Awg", conf(63, MASK))))
        self.ids = [self.awg, self.wg, self.socks]          # порядок бота
        self.on("awg", "wg")
        panel.store.mutate(lambda st: (st["routing"].update(default="direct", rules=[]), st["routing"].pop("balance", None),
                                       [protos.drop_route(st, p) for p in ("wg", "socks")]))
        self.pk = self.e.clients[0]["public_key"]
        self.tg = FakeTG()
        for p in (mock.patch.object(notify, "_post", self.tg), mock.patch.object(tgbot, "STATE", os.path.join(tempfile.mkdtemp(), "tgbot.json"))):
            p.start()
            self.addCleanup(p.stop)
        self.bot = tgbot.Bot(panel.store, telegram.bot_ops)
        self.c = cfg(lang=self.LANG)
        self.n = 1

    def tearDown(self):
        panel.store.mutate(lambda st: st.update({k: self.st0[k] for k in ("routing", "clients", "settings", "upstreams", "lists")}))
        self.e.reconcile()

    def on(self, *ps):
        panel.store.mutate(lambda st: [protos.edit(st, p).update({protos.switch_key(p): p in ps}) for p in protos.PROTOS])

    def press(self, data):
        self.n += 1
        self.tg.updates = [button(data, uid=self.n)]
        self.bot.poll_once(self.c, timeout=0)
        return self.tg.screen() if self.tg.screens() else None       # отказ — только всплывающей подсказкой

    @staticmethod
    def buttons(p):
        return {b["callback_data"]: b["text"] for row in p["reply_markup"]["inline_keyboard"] for b in row if "callback_data" in b}

    def toast(self):
        return self.tg.last("answerCallbackQuery").get("text") or ""

    def route(self, p):
        r = protos.route(panel.store.snapshot(), p)
        return r["default"], r.get("balance")

    def own(self, p):
        return protos.own_route(panel.store.snapshot(), p)

    def journal(self):
        return [(e["msg"].key, e["msg"].p) for e in self.e.events if e["msg"].key.startswith("tg.")]

    def picture(self, name, data):
        """Что бот отдал рисовать картинке name."""
        seen = []
        real = getattr(tgcard, name)
        with mock.patch.object(tgcard, name, lambda tx, L, d, *a: seen.append(d) or real(tx, L, d, *a)):
            p = self.press(data)
        self.assertEqual(len(seen), 1)
        return seen[0], p


# ================================================================================ «Выходы»
class ExitsTest(Base):
    def test_order_numbers_and_tags(self):
        """AWG, WG, SOCKS — и на картинке, и на кнопках, с одними номерами; внутри вида — как на вкладке «Выходы»."""
        d, p = self.picture("exits", "ex")
        self.assertEqual([(r[0], r[2], r[4]) for r in d["rows"][1:]], [(1, "Awg", "AWG"), (2, "Wga", "WG"), (3, "Sox", "SOCKS")])
        b = self.buttons(p)
        self.assertEqual([k for k in b if k.startswith("eo:")], ["eo:direct"] + ["eo:" + i for i in self.ids])
        self.assertEqual([b["eo:" + i] for i in self.ids], ["1. Awg · AWG", "2. Wga · WG", "3. Sox · SOCKS"])
        self.assertEqual(b["eo:direct"], "🏠 Direct ⭐")

    def test_unreadable_config_goes_last_without_a_tag(self):
        def fn(st):
            st["upstreams"].insert(0, {**st["upstreams"][-1], "id": "ubroken", "num": 77, "name": "Old", "config": "[Interface]\n"})
        panel.store.mutate(fn)
        self.assertEqual(list(self.buttons(self.press("ex")).items())[4], ("eo:ubroken", "4. Old"))

    def test_star_by_protocol(self):
        """⭐ — у выхода, который «По умолчанию» хотя бы у одного включённого протокола; выключенный не считается."""
        panel.store.mutate(lambda st: (protos.set_route(st, "wg", "up:" + self.wg), protos.set_route(st, "socks", "up:" + self.socks)))
        b = self.buttons(self.press("ex"))
        self.assertEqual([k for k, t in b.items() if "⭐" in t], ["eo:direct", "eo:" + self.wg])
        self.assertIn("⭐ Default of WireGuard clients", self.press("eo:" + self.wg)["text"])
        self.assertNotIn("Default of", self.press("eo:" + self.socks)["text"])

    def test_text_instead_of_the_picture(self):
        with mock.patch.object(tgcard, "exits", side_effect=tgcard.CardError("no atlas")):
            p = self.press("ex")
        self.assertIn("AmneziaWG → direct\nWireGuard → direct", p["text"])
        self.assertRegex(self.buttons(p)["eo:" + self.awg], r"^1\. [🟢🟡🔴⚪] Awg · AWG$")

    def test_reverse_exit(self):
        """Обратный выход: пометка и «последний звонок» на картинке и на его экране; ещё не звонил — только пометка."""
        with mock.patch("app.api.exits.engine.probe", return_value={}):
            uid = api_exits.add_upstream(Req({"name": "Back", "config": conf(64, MASK, 51999)}))["id"]
        for age, words, call in ((41.7, "Reverse, last call: 41 s ago", 41.7), (None, "↩️ Reverse", True)):
            with mock.patch.dict(self.e.health, {uid: {"healthy": age is not None, "state": "up", "handshake_age": age}}):
                d, _ = self.picture("exits", "ex")
                self.assertEqual([r[5] for r in d["rows"] if r[2] == "Back"], [call])
                self.assertEqual([r[5] for r in d["rows"][1:] if r[2] != "Back"], [None] * 3)
                t = self.press("eo:" + uid)["text"]
                self.assertIn(words, t)
        self.assertNotIn("last call", t)
        self.assertNotIn("Reverse", self.press("eo:" + self.awg)["text"])

    def test_picture_draws_every_kind(self):
        rows = [(None, None, None, True), (1, "up", "Finland", True, "AWG", 41), (2, "down", "Office", False, "WG", True), (3, "quota", None, False, "SOCKS", None),
                (4, "off", "Plain", False, None, 7200), (5, "wait", "W" * 60, True, "SOCKS", 86400 * 3)]
        for L in LANGS:
            for bal in ({}, {"balance": True}, {"balance": True, "balance_for": ["WireGuard", "SOCKS5"]}):
                self.assertEqual(tgcard.exits(tgbot.TEXTS[L], L, {"rows": rows, "balance": False, **bal})[:4], b"\x89PNG")


# ================================================================================ «Сделать по умолчанию»
class DefaultTest(Base):
    def test_first_press_changes_nothing(self):
        """Первое нажатие — вопрос «Для каких клиентов?» с тем, что сейчас; меняет только второе."""
        was = panel.store.snapshot()["routing"], self.own("wg")
        p = self.press("eo:" + self.awg)
        self.assertEqual(self.buttons(p)["mk:" + self.awg], "⭐ Make default")
        p = self.press("mk:" + self.awg)
        self.assertEqual((panel.store.snapshot()["routing"], self.own("wg")), was)
        for s in ("For which clients?", "AmneziaWG → direct", "WireGuard → direct"):
            self.assertIn(s, p["text"])
        b = self.buttons(p)
        self.assertEqual(list(b), [f"mg:awg:{self.awg}", f"mg:wg:{self.awg}", f"mg:all:{self.awg}", "eo:" + self.awg])
        self.assertEqual(list(b.values())[:3], ["AmneziaWG", "WireGuard", "For all"])

    def test_one_protocol_only(self):
        p = self.press("mg:wg:" + self.awg)
        self.assertEqual((self.route("awg")[0], self.route("wg")[0]), ("direct", "up:" + self.awg))
        self.assertIn("⭐ Default of WireGuard clients", p["text"])
        self.assertIn("WireGuard → ", self.toast())
        self.assertEqual(self.journal()[-1], ("tg.act_default_p", {"name": "Awg", "protos": "WireGuard"}))
        # у кого этот выход уже по умолчанию — кнопки нет
        b = self.buttons(self.press("mk:" + self.awg))
        self.assertNotIn("mg:wg:" + self.awg, b)
        self.assertIn("mg:awg:" + self.awg, b)
        # второй протокол — первый остаётся при этом выходе, а не уходит «Напрямую»
        self.press("mg:awg:" + self.awg)
        self.assertEqual((self.route("awg")[0], self.route("wg")[0]), ("up:" + self.awg,) * 2)
        self.assertNotIn("mk:" + self.awg, self.buttons(self.tg.screen()))                # по умолчанию у всех — делать нечего

    def test_awg_alone_leaves_its_followers(self):
        """WireGuard своей записи не имеет — идёт туда же, куда AmneziaWG: смена у одного AmneziaWG его не уводит."""
        self.assertIsNone(self.own("wg"))
        self.press("mg:awg:" + self.awg)
        self.assertEqual((self.route("awg")[0], self.route("wg")[0]), ("up:" + self.awg, "direct"))

    def test_for_all_and_the_switched_off_one(self):
        """«Для всех» — включённых: своя запись выключенного SOCKS5 остаётся, какой была."""
        panel.store.mutate(lambda st: (protos.set_route(st, "wg", "up:" + self.wg), protos.set_route(st, "socks", "up:" + self.socks)))
        self.press("mg:all:" + self.awg)
        self.assertEqual([self.route(p)[0] for p in protos.PROTOS], ["up:" + self.awg, "up:" + self.awg, "up:" + self.socks])
        self.assertEqual(self.journal()[-1], ("tg.act_default_p", {"name": "Awg", "protos": "AmneziaWG, WireGuard"}))
        self.press("mg:all:direct")
        self.assertEqual([self.route(p)[0] for p in protos.PROTOS], ["direct", "direct", "up:" + self.socks])
        self.assertEqual(self.journal()[-1], ("tg.act_default_direct_p", {"protos": "AmneziaWG, WireGuard"}))

    def test_single_protocol_has_no_protocol_words(self):
        self.on("awg")
        p = self.press("mk:" + self.awg)
        self.assertNotIn("AmneziaWG", p["text"])
        self.assertNotIn("For which", p["text"])
        self.assertEqual([t for k, t in self.buttons(p).items() if k.startswith("mg:")], ["✅ Yes, make default"])
        self.press("mg:awg:" + self.awg)
        self.assertEqual(self.route("awg")[0], "up:" + self.awg)
        self.assertEqual(self.route("wg")[0], "up:" + self.awg)       # своей записи нет — идёт за AmneziaWG, как из панели
        self.assertEqual(self.journal()[-1], ("tg.act_default", {"name": "Awg"}))

    def test_old_button_changes_nothing(self):
        """Кнопка «Сделать основным» 1.26.0 из старого сообщения открывает экран выхода — и только."""
        was = panel.store.snapshot()["routing"], self.own("wg")
        for data, to in (("df:up:" + self.awg, self.awg), ("df:direct", "direct")):
            p = self.press(data)
            self.assertEqual((panel.store.snapshot()["routing"], self.own("wg")), was)
            self.assertIn("pr:" + to, self.buttons(p))

    def test_forged_and_stale_buttons(self):
        was = json.dumps(panel.store.snapshot(), sort_keys=True)
        for data, words in (("mg:socks:" + self.awg, "out of date"), ("mg:x:" + self.awg, "out of date"), ("mg:all:uNONE", "no longer exists"),
                            ("mg::" + self.awg, "out of date"), ("mg:all:block", "no longer exists"), ("mg:all:direct@system", "no longer exists"),
                            ("mk:uNONE", "no longer exists"), ("bb:wg", "out of date"), ("bb:", "out of date"), ("bb:x", "out of date")):
            self.press(data)
            self.assertIn(words, self.toast(), data)
            self.assertEqual(json.dumps(panel.store.snapshot(), sort_keys=True), was, data)
        with self.assertRaises(HTTPError):
            telegram.set_default_outbound("direct", ["socks"])        # и сама панель выключенный протокол не меняет
        with self.assertRaises(HTTPError):
            telegram.balance_back("wg")

    def test_only_what_was_done_is_said(self):
        """Сменился ли у кого-то путь, подсказка не говорит (владелец 2026-12-27, решение 6)."""
        said = set()
        for changed in (True, False):
            with mock.patch.object(self.bot.ops, "set_default", return_value=changed):
                self.press("mg:wg:" + self.awg)
            said.add(self.toast())
        self.assertEqual(len(said), 1, said)


# ================================================================================ «Вернуть балансировку»
class BalanceBackTest(Base):
    def balance(self, p="wg", fb="block", skip=()):
        panel.store.mutate(lambda st: protos.set_route(st, p, fb, {"on": True, "skip": list(skip)}))

    def test_there_and_back(self):
        """Выбрали выход вместо балансировки — её можно вернуть: те же выходы и то же «Если все выходы недоступны». Резерв нового выхода
        («Напрямую») ей не достаётся: мимо выходов вернувшаяся балансировка не поведёт."""
        self.balance(fb="block", skip=[self.wg])
        self.assertIn("Load balancing of WireGuard clients goes off", self.press("mk:" + self.awg)["text"])
        self.press("mg:wg:" + self.awg)
        self.assertEqual(self.route("wg"), ("up:" + self.awg, {"on": False, "skip": [self.wg], "fb": "block"}))
        b = self.buttons(self.press("ex"))
        self.assertEqual({k: v for k, v in b.items() if k.startswith("bb:")}, {"bb:wg": "⚖️ Balancing back · WireGuard"})
        d, p = self.picture("exits", "bb:wg")
        self.assertEqual(self.route("wg"), ("block", {"on": True, "skip": [self.wg]}))
        self.assertEqual(self.route("awg")[0], "direct")
        self.assertEqual((d["balance"], d["balance_for"]), (True, ["WireGuard"]))
        self.assertNotIn("bb:wg", self.buttons(p))
        self.assertIn("Load balancing is on", self.toast())
        self.assertEqual(self.journal()[-1], ("tg.act_bal_back_p", {"protos": "WireGuard"}))
        self.press("bb:wg")                                         # нажали ещё раз на старом экране
        self.assertIn("out of date", self.toast())

    def test_another_exit_in_between_keeps_the_first_fallback(self):
        self.balance(fb="block")
        for x in (self.awg, self.socks, "direct"):
            self.press("mg:wg:" + x)
        self.assertEqual(self.route("wg"), ("direct", {"on": False, "skip": [], "fb": "block"}))
        self.press("bb:wg")
        self.assertEqual(self.route("wg"), ("block", {"on": True, "skip": []}))

    def test_switched_off_in_the_panel(self):
        """Выключили на вкладке «Маршрутизация» и выбрали другой выход — вернуть можно и это; страница о fb не знает."""
        put = lambda **b: api_routing.put_routing(Req({"default": panel.store.snapshot()["routing"]["default"], "rules": [], **b}))
        put(default="block", balance={"on": True, "skip": [self.socks]}, protos={"wg": {"default": "up:" + self.awg, "balance": {"on": True, "skip": []}}})
        put(default="direct", balance={"on": False, "skip": [self.socks]}, protos={"wg": {"default": "direct", "balance": {"on": False, "skip": []}}})
        self.assertEqual((self.route("awg")[1]["fb"], self.route("wg")[1]["fb"]), ("block", "up:" + self.awg))
        put(balance={"on": False, "skip": []})                        # следующее сохранение пометки не теряет
        self.assertEqual(self.route("awg")[1]["fb"], "block")
        self.press("bb:awg")
        self.assertEqual((self.route("awg")[0], self.route("wg")[0]), ("block", "direct"))
        put(default="up:" + self.wg, balance={"on": True, "skip": []})       # включили в панели — пометка ни к чему
        self.assertNotIn("fb", self.route("awg")[1])

    def test_followers_stay(self):
        """Балансировка была общей записью AmneziaWG; вернули её одному AmneziaWG — WireGuard остаётся, где был."""
        self.balance("awg", "block")
        self.press("mg:all:" + self.awg)
        self.assertIsNone(self.own("wg"))
        self.press("bb:awg")
        self.assertEqual(self.route("awg"), ("block", {"on": True, "skip": []}))
        self.assertEqual(self.route("wg")[0], "up:" + self.awg)

    def test_no_button_without_its_exits(self):
        """Все выходы той балансировки удалили — возвращать нечего; резерва нет — «Блокировать», а не «Напрямую»."""
        self.balance(fb="up:" + self.socks, skip=[self.awg])
        self.press("mg:wg:" + self.awg)
        api_exits.del_upstream(Req({"replace": "direct"}), self.socks)
        self.assertIn("bb:wg", self.buttons(self.press("ex")))
        with mock.patch.object(self.e, "trigger"):
            self.press("bb:wg")
        self.assertEqual(self.route("wg"), ("block", {"on": True, "skip": [self.awg]}))
        self.press("mg:wg:" + self.awg)
        api_exits.del_upstream(Req({"replace": "direct"}), self.wg)
        self.assertNotIn("bb:wg", self.buttons(self.press("ex")))
        self.press("bb:wg")
        self.assertIn("out of date", self.toast())
        self.assertFalse(self.route("wg")[1]["on"])

    def test_not_offered_when_it_never_was_on(self):
        panel.store.mutate(lambda st: protos.set_route(st, "wg", "direct", {"on": False, "skip": []}))     # выключена ещё в 1.26.0
        self.assertNotIn("bb:wg", self.buttons(self.press("ex")))

    def test_switched_off_protocol_has_no_button(self):
        self.balance("socks")
        self.on("awg", "wg", "socks")
        self.press("mg:socks:" + self.awg)
        self.assertIn("bb:socks", self.buttons(self.press("ex")))
        self.on("awg", "wg")
        self.assertNotIn("bb:socks", self.buttons(self.press("ex")))
        self.press("bb:socks")
        self.assertFalse(self.route("socks")[1]["on"])

    def test_check_of_the_field(self):
        """Поле fb в запросе и в копии: у включённой его нет, негодное — «Блокировать»."""
        st = panel.store.snapshot()
        b = lambda **kw: checks.balance(st, {"skip": [], **kw})
        self.assertEqual(b(on=False, fb="direct"), {"on": False, "skip": [], "fb": "direct"})
        self.assertEqual(b(on=True, fb="direct"), {"on": True, "skip": []})
        self.assertEqual(b(on=False), {"on": False, "skip": []})
        for bad in ("up:uNONE", "inherit", 5, None, "direct@192.0.2.77", ""):
            self.assertEqual(b(on=False, fb=bad)["fb"], "block", bad)


# ================================================================================ «Сменить выход» клиента
class ClientOutTest(Base):
    def test_card_rows(self):
        """Ряды карточки — решение владельца 2026-12-10: подключение, выход, выключить и удалить; «+30 дней», «+10 ГБ» — когда есть чему."""
        ops = [[b["callback_data"].split(":")[0] for b in row] for row in self.press("c:" + self.pk)["reply_markup"]["inline_keyboard"]]
        self.assertEqual(ops[-3:], [["co"], ["off"] + ["dl"], ["cl", "m"]])
        self.assertIn("sh", ops[0])
        self.e.reconcile()
        api_clients.apply_limits(self.pk, int(time.time()) + 86400, 10 ** 10, "month")
        self.addCleanup(api_clients.apply_limits, self.pk, None, None, "month")
        ops = [[b["callback_data"].split(":")[0] for b in row] for row in self.press("c:" + self.pk)["reply_markup"]["inline_keyboard"]]
        self.assertEqual(ops[-4:], [["co"], ["d30", "g10"], ["off", "dl"], ["cl", "m"]])

    def test_picker(self):
        b = self.buttons(self.press("co:" + self.pk))
        self.assertEqual([k for k in b if k.startswith("cs:")],
                         [f"cs:inherit:{self.pk}", f"cs:direct:{self.pk}"] + [f"cs:up:{i}:{self.pk}" for i in self.ids])
        self.assertEqual(b[f"cs:inherit:{self.pk}"], "As everyone · direct ⭐")
        self.assertRegex(b[f"cs:up:{self.wg}:{self.pk}"], r"^2\. [🟢🟡🔴⚪] Wga · WG$")

    def test_choice_leaves_the_balance(self):
        """Клиент из балансировки, сменив выход, выходит из неё; «Как у всех» возвращает."""
        panel.store.mutate(lambda st: st["routing"].update(balance={"on": True, "skip": []}))
        self.assertTrue(self.e.policy_for(panel.store.snapshot(), self.pk)["balanced"])
        self.assertIn("Load balancing", self.buttons(self.press("co:" + self.pk))[f"cs:inherit:{self.pk}"])
        self.press(f"cs:up:{self.wg}:{self.pk}")
        st = panel.store.snapshot()
        self.assertFalse(self.e.policy_for(st, self.pk)["balanced"])
        self.assertEqual(self.e.default_out(st, self.pk), "up:" + self.wg)
        self.press(f"cs:inherit:{self.pk}")
        self.assertTrue(self.e.policy_for(panel.store.snapshot(), self.pk)["balanced"])

    def test_long_exit_id_fits_the_button(self):
        """id выхода из копии бывает до 24 знаков: с ключом клиента кнопка была бы длиннее 64 байт — и Telegram отказал бы всему экрану."""
        long, twin = "u" + "a" * 23, "u" + "a" * 22 + "b"

        def fn(st):
            for i, u in zip((long, twin), st["upstreams"][-2:]):
                u["id"] = i
        panel.store.mutate(fn)
        b = [k for k in self.buttons(self.press("co:" + self.pk)) if k.startswith("cs:up:")]
        self.assertEqual(len(set(b)), 3)
        self.assertLessEqual(max(len(k.encode()) for k in self.buttons(self.tg.screen())), 64)
        for i in (long, twin):
            self.press(f"cs:up:{tgbot.oid(i)}:{self.pk}")
            self.assertEqual(panel.store.snapshot()["clients"][self.pk]["outbound"], "up:" + i)
        for data in ("ex", "eo:" + long, "mk:" + long):              # и остальные экраны
            self.assertLessEqual(max(len(k.encode()) for k in self.buttons(self.press(data))), 64, data)

    def test_forged_exit(self):
        for v in ("block", "direct@system", "up:", "up:uNONE", "", "inherit2", "strict"):
            self.press(f"cs:{v}:{self.pk}")
            self.assertRegex(self.toast(), "out of date|no longer exists", v)
            self.assertFalse(panel.store.snapshot()["clients"].get(self.pk), v)

    def test_own_rules_stay_and_are_named(self):
        rules = [{"id": "r_1", "lists": ["l_1"], "outbound": "direct", "enabled": True, "comment": ""}]
        panel.store.mutate(lambda s: s["clients"].update({self.pk: {"outbound": "direct@192.0.2.5", "rules_mode": "custom", "rules": rules, "note": "", "name": "X"}}))
        p = self.press("co:" + self.pk)
        self.assertIn("own rules (1) don't change", p["text"])
        cur = [(k, t) for k, t in self.buttons(p).items() if "⭐" in t]
        self.assertEqual([k for k, _ in cur], ["co:" + self.pk])       # «Напрямую — с адреса» видно, выбрать нельзя — уйти с него можно
        self.assertIn("192.0.2.5", cur[0][1])
        self.press(f"cs:up:{self.awg}:{self.pk}")
        rec = panel.store.snapshot()["clients"][self.pk]
        self.assertEqual((rec["outbound"], rec["rules"], rec["rules_mode"]), ("up:" + self.awg, rules, "custom"))

    def test_a_client_of_another_protocol(self):
        """«Как у всех» — по протоколу самого клиента."""
        panel.store.mutate(lambda st: protos.set_route(st, "wg", "up:" + self.wg))
        x = {**self.e.clients[0], "proto": "wg"}
        with mock.patch.object(self.e, "clients", [x] + self.e.clients[1:]):
            b = self.buttons(self.press("co:" + self.pk))
        self.assertIn("Wga", b[f"cs:inherit:{self.pk}"])


# ================================================================================ «Состояние»
class StatusTest(Base):
    def info(self, states, **sv):
        dns = {"state": "on", "listen": "172.29.172.2", "addrs": {"awg": "10.8.1.1", "wg": "10.8.2.1", "socks": None}, "encrypt": "doh"}
        view = {"version": "3.1", "port": 47823, "wg": {"port": 51830}, "socks": {"port": 1080, "online": 3}, "addrs": {}, **sv}
        with mock.patch.object(self.e, "server_states", return_value=states), mock.patch.object(self.e.srv, "server_view", return_value=view), \
                mock.patch.object(self.e, "link_engine", side_effect={"awg": "kernel", "wg": "go"}.get), mock.patch.object(self.e, "dns_view", return_value=dns):
            return telegram._bot_host_info()

    def lines(self, info, L="ru"):
        return [tgbot.Bot._srv_line(L, p, v) for p, v in info["servers"].items()]

    def test_every_protocol_says_its_own(self):
        panel.store.mutate(lambda st: protos.edit(st, "socks").update(internet=True, local=False))
        ps = lambda **kw: self.lines(self.info(kw))
        accept = protos.socks_accept(panel.store.snapshot())
        on = ps(awg="on", wg="on", socks="on")
        self.assertEqual(on[0], "🛡 AmneziaWG: 3.1 · модуль ядра · порт 47823")
        self.assertIn("WireGuard: amneziawg-go", on[1])
        self.assertIn("51830", on[1])
        self.assertIn("1080", on[2])
        self.assertTrue(accept["internet"] or accept["local"])
        off = ps(awg="hand", wg="off", socks="down")
        self.assertIn("AmneziaWG: остановлен командой Docker", off[0])
        self.assertIn("WireGuard: выключен", off[1])
        self.assertIn("SOCKS5: ", off[2])
        for s in off:
            for word in ("3.1", "47823", "51830", "1080", "модуль"):              # у стоящего сервера — только почему он стоит
                self.assertNotIn(word, s)

    def test_dns_addresses_are_the_clients_ones(self):
        """Строка DNS — адреса, которые стоят в конфигах клиентов включённых серверов, а не адрес маршрутизатора в связи."""
        for states, names in ((dict(awg="on", wg="on", socks="on"), ["10.8.1.1", "10.8.2.1"]), (dict(awg="off", wg="on", socks="off"), ["10.8.2.1"]),
                              (dict(awg="down", wg="off", socks="on"), ["10.8.1.1"]), (dict(awg="off", wg="off", socks="on"), [])):
            info = self.info(states)
            self.assertEqual(info["dns"]["names"], names, states)
            for L in LANGS:
                t = "\n".join(tgbot.Bot._dns_lines(L, info["dns"]))
                self.assertNotIn("172.29", t)
                self.assertEqual([a for a in ("10.8.1.1", "10.8.2.1") if a in t], names)

    def test_no_target_yet(self):
        self.on("awg")
        self.assertEqual({p: v["state"] for p, v in self.info({})["servers"].items()}, {"awg": "down", "wg": "off", "socks": "off"})

    def test_just_restarted_is_not_down(self):
        """Лёг меньше PROBLEM_AFTER назад — «работает», как и у шапки панели: перезапуск при сохранении — не поломка."""
        with mock.patch.object(self.e, "servers", {"awg": "down", "wg": "hand", "socks": "off"}, create=True), \
                mock.patch.object(self.e, "_down_since", {"awg": 100.0, "wg": 50.0}, create=True):
            self.assertEqual(self.e.server_states(now=110.0), {"awg": "on", "wg": "hand", "socks": "off"})
            self.assertEqual(self.e.server_states(now=100.0 + 60)["awg"], "down")

    def test_online_by_protocol(self):
        """У каждого протокола — по его клиентам (этап 3.2, часть 5: у SOCKS5 тоже — когда был подключён, говорит программа входа); протокол
        один — одна строка без имени."""
        now = time.time()
        c = [{"proto": p, "enabled": True, "live": {"handshake": h}} for p, h in (("awg", now), ("awg", 0), ("wg", now))] + [
            {"proto": "socks", "enabled": True, "live": h} for h in [None] + [{"handshake": now - 60}] * 3]
        c = groups.people({}, [{**x, "public_key": f"K{i}"} for i, x in enumerate(c)])
        by = lambda **st: self.bot._online_by_proto(c, {p: {"state": s} for p, s in st.items()}, now)
        self.assertEqual(by(awg="on", wg="down", socks="on"), {"awg": (1, 2), "wg": (1, 1), "socks": (3, 4)})
        self.assertEqual(by(awg="on", wg="off", socks="off"), {})

    def test_pictures_and_text_in_every_language(self):
        """Каждое слово каждого состояния нарисовано заранее (атлас) — иначе картинки нет вовсе."""
        base = dict(ok=True, version="1.27.0", v4="203.0.113.5", v4_state="ok", v6=None, uptime=90, memory=None, cores=2, load="0.1 · 0.1 · 0.1",
                    online=3, total=9, month=("44.5", "u_gb"))
        for L in LANGS:
            for s in ("on", "off", "hand", "down", None):
                for a, eng, port in ((dict(internet=True, local=True), "kernel", 47823), (dict(internet=True), "go", None), (dict(local=True), None, 65535)):
                    servers = {"awg": {"state": s, "version": "3.1", "engine": eng, "port": port}, "wg": {"state": s, "engine": eng, "port": port},
                               "socks": {"state": s, "accept": a, "port": port}}
                    for by in ({}, {"awg": (1, 2), "wg": (0, 0), "socks": (3, 4)}):
                        for dns in (None, {"state": "on", "names": [], "encrypt": "plain"},
                                    {"state": "on", "names": ["10.8.1.1", "10.8.2.1"], "encrypt": "dot", "queries": 5, "cached": 1, "upstream_error": "x"}):
                            self.assertEqual(tgcard.status(tgbot.TEXTS[L], L, {**base, "servers": servers, "online_by": by, "dns": dns})[:4], b"\x89PNG")
                    for p, v in servers.items():
                        self.assertNotIn("{", tgbot.Bot._srv_line(L, p, v))

    def test_engine_by_the_interface(self):
        self.assertEqual(common.link_kind("9: awg0: <UP>\n    link/none\n    amneziawg addrgenmode none"), "kernel")
        self.assertEqual(common.link_kind("9: wg0: <UP>\n    link/none\n    wireguard numtxqueues 1"), "kernel")
        self.assertEqual(common.link_kind("9: awg0: <UP>\n    link/none\n    tun type tun pi off"), "go")
        self.assertIsNone(common.link_kind("9: wireguard: <UP>\n    link/ether"))
        self.assertIsNone(common.link_kind(""))

    def test_dns_address_is_never_the_listen_one(self):
        """Пройти весь путь: экран — без адреса маршрутизатора."""
        info = self.info(dict(awg="on", wg="off", socks="off"))
        with mock.patch.object(self.bot.ops, "host_info", return_value=info), mock.patch.object(tgcard, "status", side_effect=tgcard.CardError("x")):
            t = self.press("st")["text"]
        self.assertIn("10.8.1.1", t)
        self.assertNotIn("172.29", t)


# ================================================================================ прежняя версия и копия
class DowngradeTest(unittest.TestCase):
    """Поле balance.fb и настоящий 1.26.0 (AWGR_PREV_SRC, как PrevReleaseTest): файл читает, балансировку включает и выключает — возврат не
    предлагает вернуть то, чего не было."""

    DRIVER = """
import json, sys
sys.path.insert(0, sys.argv[1])
from app import panel
from app.api import routing
R = lambda b: type("R", (), {"json": lambda s, *a: b})()
st = panel.store.snapshot()
was = st["routing"]["balance"]
if sys.argv[2] == "on":
    routing.put_routing(R({"default": "up:u1", "rules": [], "balance": {"on": True, "skip": []}}))
elif sys.argv[2] == "save":
    routing.put_routing(R({"default": "up:u1", "rules": []}))
print(json.dumps([was, panel.store.snapshot()["routing"]]))
"""

    def run_prev(self, how):
        src = os.environ.get("AWGR_PREV_SRC")
        if not src:
            if os.environ.get("AWGR_TEST_PREV") == "1":
                self.fail("AWGR_PREV_SRC is not set: the previous release's code is needed")
            self.skipTest("AWGR_PREV_SRC: the previous release's code (git archive v<previous>)")
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "state.json")

        def fn(st):
            st["upstreams"] = [{"id": f"u{n}", "num": n, "name": f"x{n}", "enabled": True, "fallback": "direct", "config": f"socks5://198.51.100.{n}:1080"} for n in (1, 2)]
            st["routing"].update(default="up:u1", rules=[], balance={"on": False, "skip": [], "fb": "block"})
        Store(p).mutate(fn)
        r = subprocess.run([sys.executable, "-c", self.DRIVER, os.path.abspath(src), how], capture_output=True, text=True, cwd=d, timeout=120,
                           env={**os.environ, "DATA_DIR": d, "DRY_RUN": "1", "PANEL_PASSWORD": "prev-test", "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertEqual(r.returncode, 0, r.stderr[-3000:])
        was, _ = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertFalse(was["on"])
        return Store(p).snapshot()

    def test_untouched_there(self):
        self.assertTrue(api_routing.can_balance_back(self.run_prev("no"), "awg"))

    def test_saved_there(self):
        st = self.run_prev("save")
        b = protos.route(st, "awg")["balance"]
        self.assertFalse(b["on"])
        self.assertIn(b.get("fb", "block"), ("block",))              # осталось прежним — или пропало вместе с кнопкой

    def test_switched_on_there(self):
        st = self.run_prev("on")
        self.assertTrue(protos.route(st, "awg")["balance"]["on"])
        self.assertFalse(api_routing.can_balance_back(st, "awg"))


# ================================================================================ панель и тексты
class PanelTest(unittest.TestCase):
    def card(self, health, **u):
        s = c31.state(balance={"on": False, "skip": []}, members=[])
        s["upstreams"] = s["upstreams"][:1]
        s["upstreams"][0].update({"kind": "awg", "version": "3.1", "listen_port": 51999, "endpoint": "", "enabled": True, "health": health, **u})
        return c31.node("return viewExits();", s)

    def test_reverse_exit_card(self):
        up = self.card({"healthy": True, "state": "up", "handshake_age": 41})
        self.assertRegex(up, r'<span class="tag">AWG 3\.1</span> <span class="tag">обратный</span>')
        self.assertIn("работает · последний звонок ", up)
        self.assertNotIn("последний ответ", up)
        down = self.card({"healthy": False, "state": "down", "handshake_age": 400})
        self.assertIn(">последний звонок ", down)
        self.assertNotIn("последний ответ", down)

    def test_ordinary_exit_card(self):
        t = self.card({"healthy": True, "state": "up", "handshake_age": 41}, listen_port=None, endpoint="198.51.100.7:51820")
        self.assertIn("работает · последний ответ ", t)
        self.assertNotIn("обратный", t)


class TextsTest(unittest.TestCase):
    def test_journal_keys(self):
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "app", "static", "i18n.js"), encoding="utf-8") as f:
            src = f.read()
        for key in ("tg.act_default", "tg.act_default_direct", "tg.act_default_p", "tg.act_default_direct_p", "tg.act_bal_back", "tg.act_bal_back_p",
                    "ex.reverse", "ex.working_rev", "ex.last_call"):
            self.assertEqual(src.count(f'"{key}":'), 4, key)

    def test_same_places_in_every_language(self):
        for k, en in tgbot.TEXTS["en"].items():
            if isinstance(en, str):
                for L in LANGS:
                    self.assertEqual(sorted(re.findall(r"\{\w+\}", tgbot.TEXTS[L][k])), sorted(re.findall(r"\{\w+\}", en)), (L, k))


if __name__ == "__main__":
    unittest.main()

"""1.27.0: смена выхода клиента из Telegram (кнопка «Сменить выход» на карточке клиента).

Серверная часть — та же, что за «Сохранить» окна клиента в панели: запись st["clients"][pk],
правило уборки (наследование без своих правил и заметки — записи нет), сброс соединений
при смене пути (routing.mutate_paths). Бот — экран выбора и кнопка на карточке; Telegram
подменён (FakeTG), панель в демо-режиме (DRY_RUN).

python3 -m unittest discover tests
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import notify, tgbot  # noqa: E402
from app import panel  # noqa: E402
from app import web  # noqa: E402
from app.api import clients, exits, routing, telegram  # noqa: E402
from tests.test_v19 import FakeTG, cfg, button  # noqa: E402

UP = ("[Interface]\nAddress = 10.9.0.{n}/32\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n\n"
      "[Peer]\nPublicKey = HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\nAllowedIPs = 0.0.0.0/0\n"
      "Endpoint = 198.51.100.{n}:51820\n")


class Req:
    def __init__(self, body=None):
        self.body = body or {}

    def json(self, limit=None):
        return self.body


def balance_on(t):
    """Балансировка — без правил: состояние прогона общее, и другие тесты оставляют в нём правила со списками, которых уже нет."""
    st = panel.store.snapshot()
    t.addCleanup(lambda: panel.store.mutate(lambda s: s.update(routing=st["routing"], lists=st["lists"])))
    routing.put_routing(Req({"default": "direct", "rules": [], "balance": {"on": True}}))


# ------------------------------------------------------------------- серверная часть
class SetClientOutTest(unittest.TestCase):
    """clients.set_client_out: запись клиента, правило уборки, проверки, балансировка."""

    def setUp(self):
        panel.engine.reconcile()
        self.pk = panel.engine.clients[0]["public_key"]
        self.old = panel.store.snapshot()["clients"].get(self.pk)

    def tearDown(self):
        panel.store.mutate(lambda s: s["clients"].pop(self.pk, None)
                           if self.old is None else s["clients"].update({self.pk: self.old}))

    def rec(self):
        return panel.store.snapshot()["clients"].get(self.pk)

    def test_creates_and_updates_record(self):
        name = next(c.get("name") for c in panel.engine.clients if c["public_key"] == self.pk)
        self.assertFalse(self.rec())                       # записи нет: выход «как у всех»
        clients.set_client_out(self.pk, "block")
        self.assertEqual(self.rec(), {"outbound": "block", "rules_mode": "inherit",
                                      "rules": [], "note": "", "name": name})
        clients.set_client_out(self.pk, "direct")
        self.assertEqual(self.rec()["outbound"], "direct")

    def test_inherit_removes_empty_record(self):
        clients.set_client_out(self.pk, "block")
        self.assertTrue(self.rec())
        clients.set_client_out(self.pk, "inherit")
        self.assertFalse(self.rec())                      # правило уборки, как у put_client

    def test_inherit_keeps_note(self):
        clients.put_client(Req({"outbound": "block", "note": "vip"}), self.pk)
        clients.set_client_out(self.pk, "inherit")
        rec = self.rec()
        self.assertEqual((rec["outbound"], rec["note"]), ("inherit", "vip"))

    def test_custom_rules_untouched(self):
        rules = [{"id": "r_1", "lists": ["l_1"], "outbound": "direct", "enabled": True, "comment": ""}]
        panel.store.mutate(lambda s: s["clients"].update({self.pk: {
            "outbound": "direct", "rules_mode": "custom", "rules": rules, "note": "n", "name": "X"}}))
        clients.set_client_out(self.pk, "block")
        rec = self.rec()
        self.assertEqual(rec["rules"], rules)             # свои правила не перепроверяются и не меняются
        self.assertEqual(rec["rules_mode"], "custom")
        clients.set_client_out(self.pk, "inherit")        # свои правила держат запись
        self.assertEqual(self.rec()["outbound"], "inherit")

    def test_unknown_exit(self):
        with self.assertRaises(web.HTTPError) as cm:
            clients.set_client_out(self.pk, "up:uZZZZZZ")
        self.assertEqual((cm.exception.code, getattr(cm.exception.detail, "key", cm.exception.detail)),
                         (400, "err.unknown_outbound"))
        self.assertFalse(self.rec())                      # отказ — состояние не тронуто

    def test_no_client(self):
        with self.assertRaises(web.HTTPError) as cm:
            clients.set_client_out("Z" * 43 + "=", "direct")
        self.assertEqual((cm.exception.code, getattr(cm.exception.detail, "key", cm.exception.detail)),
                         (404, "err.not_found"))

    def test_changed_flag(self):
        pk = next((c["public_key"] for c in panel.engine.clients if c.get("ip")), None)
        if not pk:
            self.skipTest("в демо нет подключённых клиентов")
        ip = next(c["ip"] for c in panel.engine.clients if c["public_key"] == pk)
        drops = panel.engine.__dict__.setdefault("_drops", {})
        drops.clear()
        self.assertFalse(clients.set_client_out(pk, "direct"))     # тот же путь (по умолчанию direct)
        self.assertNotIn(ip, drops)
        self.assertTrue(clients.set_client_out(pk, "block"))       # путь сменился — соединения закроются
        self.assertIn(ip, panel.engine._drops)                     # и правда: очередь обрыва ждёт прохода (Я13б.15)
        self.assertFalse(clients.set_client_out(pk, "block"))      # тот же выход — ничего не меняется

    def test_own_exit_not_balanced(self):
        balance_on(self)
        clients.set_client_out(self.pk, "block")
        st = panel.store.snapshot()
        self.assertFalse(panel.engine.policy_for(st, self.pk)["balanced"])
        self.assertEqual(panel.engine.default_out(st, self.pk), "block")


# ------------------------------------------------------------------- бот
class BotOutTest(unittest.TestCase):
    """Кнопка «Сменить выход» на карточке, экран выбора и действие: Telegram подменён."""

    @classmethod
    def setUpClass(cls):
        panel.engine.reconcile()
        cls.pk = panel.engine.clients[0]["public_key"]
        cls.uid = exits.add_upstream(Req({"name": "E21", "config": UP.format(n=21)}))["id"]
        panel.engine.reconcile()

    @classmethod
    def tearDownClass(cls):
        exits.del_upstream(Req({"replace": "direct"}), cls.uid)
        panel.engine.reconcile()

    def setUp(self):
        self.tg = FakeTG()
        p = mock.patch.object(notify, "_post", self.tg)
        p.start()
        self.addCleanup(p.stop)
        tgbot.STATE = os.path.join(tempfile.mkdtemp(), "tgbot.json")
        self.bot = tgbot.Bot(panel.store, telegram.bot_ops)
        self.c = cfg()
        old = panel.store.snapshot()["clients"].get(self.pk)
        self.addCleanup(lambda: panel.store.mutate(
            lambda s: s["clients"].pop(self.pk, None) if old is None else s["clients"].update({self.pk: old})))

    def run_updates(self, *ups):
        self.tg.updates = list(ups)
        self.bot.poll_once(self.c, timeout=0)

    def cbs(self):
        return [b["callback_data"] for row in self.tg.screen()["reply_markup"]["inline_keyboard"] for b in row]

    def rec(self):
        return panel.store.snapshot()["clients"].get(self.pk)

    def test_picker_screen(self):
        self.run_updates(button("co:" + self.pk))
        text = self.tg.screen()["text"]
        self.assertIn("Exit for", text)
        self.assertIn("Now:", text)
        for want in (f"cs:inherit:{self.pk}", f"cs:direct:{self.pk}", f"cs:up:{self.uid}:{self.pk}", f"c:{self.pk}"):
            self.assertIn(want, self.cbs())
        self.assertNotIn(f"cs:block:{self.pk}", self.cbs())                  # «Блокировать» — только в панели (решение 2026-12-10)
        self.assertTrue(all(len(d.encode()) <= 64 for d in self.cbs()))      # предел Telegram

    def test_star_on_raw_record_under_balance(self):
        """⭐ — по записи в state, а не по фактическому выходу: под балансировкой фактический —
        выбор балансировщика, а ⭐ стоит на «Как у всех» (иначе она бы съехала на выход)."""
        balance_on(self)
        panel.engine.bal[self.pk] = self.uid          # кого выбрала балансировка
        self.addCleanup(lambda: panel.engine.bal.pop(self.pk, None))
        self.run_updates(button("co:" + self.pk))
        rows = self.tg.screen()["reply_markup"]["inline_keyboard"]
        inherit = next(b for row in rows for b in row if b["callback_data"] == f"cs:inherit:{self.pk}")
        chosen = next(b for row in rows for b in row if b["callback_data"] == f"cs:up:{self.uid}:{self.pk}")
        self.assertTrue(inherit["text"].endswith("⭐"))
        self.assertNotIn("⭐", chosen["text"])
        self.assertIn("load balancing", self.tg.screen()["text"])       # строка «Сейчас:» — выбор балансировщика

    def test_block_stays_panel_only(self):
        """«Блокировать» — выбор панели: бот его не предлагает, кнопка с таким значением не проходит, а выбранное в панели
        видно текущим выбором и меняется."""
        self.run_updates(button(f"cs:block:{self.pk}"))
        self.assertIn("out of date", self.tg.last("answerCallbackQuery")["text"])
        self.assertFalse(self.rec())
        clients.set_client_out(self.pk, "block")
        self.run_updates(button("co:" + self.pk, uid=60))
        cur = [b for row in self.tg.screen()["reply_markup"]["inline_keyboard"] for b in row if "⭐" in b["text"]]
        self.assertEqual([b["callback_data"] for b in cur], ["co:" + self.pk])      # нажатие ничего не меняет
        self.run_updates(button("co:" + self.pk, uid=61))
        self.assertEqual(self.rec()["outbound"], "block")
        self.run_updates(button(f"cs:direct:{self.pk}", uid=62))
        self.assertEqual(self.rec()["outbound"], "direct")

    def test_set_inherit(self):
        clients.set_client_out(self.pk, "block")
        self.run_updates(button(f"cs:inherit:{self.pk}"))
        self.assertFalse(self.rec())
        self.assertTrue(any(e["msg"].key == "tg.act_client_out_inherit" for e in panel.engine.events))

    def test_set_exit(self):
        self.run_updates(button(f"cs:up:{self.uid}:{self.pk}"))
        self.assertEqual(self.rec()["outbound"], "up:" + self.uid)
        ev = [e for e in panel.engine.events if e["msg"].key == "tg.act_client_out"][-1]       # журнал общий на прогон — последнее
        self.assertEqual(ev["msg"].p["out"], "E21")

    def test_gone_exit(self):
        self.run_updates(button(f"cs:up:uZZZZZZ:{self.pk}"))
        self.assertIn("no longer exists", self.tg.last("answerCallbackQuery")["text"])
        self.assertFalse(self.rec())

    def test_gone_client(self):
        self.run_updates(button("cs:block:" + "Z" * 43 + "="))
        self.assertIn("no longer exists", self.tg.last("answerCallbackQuery")["text"])

    def test_gone_client_opens_picker(self):
        """Клиента удалили, пока экран выбора открыт: кнопка «Сменить выход» на карточке — «клиента нет»."""
        self.run_updates(button("co:" + "Z" * 43 + "="))
        self.assertIn("no longer exists", self.tg.last("answerCallbackQuery")["text"])

    def test_direct_at_stays_panel_only(self):
        """«Напрямую — адрес» — выбор панели: кнопка бота с таким значением не проходит."""
        self.run_updates(button(f"cs:direct@system:{self.pk}"))
        self.assertIn("out of date", self.tg.last("answerCallbackQuery")["text"])
        self.assertFalse(self.rec())


class I18nKeysTest(unittest.TestCase):
    def test_journal_keys(self):
        """Новые ключи журнала есть на всех четырёх языках i18n.js."""
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "app", "static", "i18n.js"),
                  encoding="utf-8") as f:
            src = f.read()
        for key in ("tg.act_client_out", "tg.act_client_out_inherit", "tg.act_client_out_direct"):
            self.assertEqual(src.count(f'"{key}":'), 4, key)


if __name__ == "__main__":
    unittest.main()

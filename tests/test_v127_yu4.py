"""1.27.0, «Решения Ю», часть 2: бот, личная страница, окна и списки. Окно клиента, которого уже отдали другому, не меняет другого
(Ю3.02); личная страница узнаёт новый конфиг (Ю3.03), а окно прокси — новую ссылку (Ю3.04); выбор устройства сразу за «Конфиг» не
пропадает (Ю3.05); запятые персидской и китайской раскладок разделяют сайты (Ю3.06); старые кнопки бота не удаляют не того (Ю3.07) и не
ставят снятый лимит (Ю3.10); личная страница в миг, когда добавляют устройство, — не 500 (Ю3.09). И охрана, которой не было (Ю1.13,
Ю3.11). Каждая защита проверена ломкой (скрипт вне репозитория)."""
import json
import os
import re
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_v122 as v122  # noqa: E402
import test_v127_s32c as c  # noqa: E402
import test_v127_s32i as ti  # noqa: E402
import test_v127_s32j as j  # noqa: E402
from app import domains, groups, lists, panel, tgbot, tgcard, users  # noqa: E402
from app.api import clients as api  # noqa: E402
from app.api import telegram  # noqa: E402
from node_page import page, share  # noqa: E402

Req, GB = c.Req, tgbot.GB
STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "app", "static")


class MovedClientTest(c.Server):
    """Ю3.02: в первой вкладке открыто окно «Роутера», во второй его перенесли к Ивану («Блокировать», лимит 5 ГБ)."""

    LIM = {"expires": None, "quota_gb": 50, "period": "month"}
    WAY = {"outbound": "direct", "rules_mode": "inherit"}

    def test_the_window_of_a_moved_client(self):
        r = self.add("Роутер", ("Роутер", "wg"))["public_key"]
        cid, pks = self.ivan("block")
        api.apply_limits(cid, None, 5 * GB, "month")
        api.add_device(Req({"from": r}), cid)
        for f, body in ((api.put_limits, self.LIM), (api.put_client, self.WAY)):
            self.assertEqual(self.key(f, Req({**body, "who": r}), r)[0], "err.client_moved")
        st = self.st()
        self.assertEqual((st["clients"][cid]["outbound"], st["limits"][cid]["quota"]), ("block", 5 * GB))
        api.put_limits(Req({**self.LIM, "who": cid}), cid)      # своё окно Ивана — как было
        api.put_client(Req(self.WAY), pks[0])                   # и запрос без «для кого»: ключ любого устройства — это клиент
        self.assertEqual((self.st()["clients"].get(cid, {}).get("outbound", "direct"), self.st()["limits"][cid]["quota"]), ("direct", 50 * GB))

    def test_the_same_client_with_a_second_device(self):
        """Клиенту в другой вкладке добавили устройство: окно — всё ещё его."""
        a = self.add("Анна")["public_key"]
        cid = api.add_device(Req({"name": "ТВ", "proto": "wg"}), a)["client"]
        api.put_client(Req({"outbound": "block", "rules_mode": "inherit", "who": a}), a)
        api.put_limits(Req({**self.LIM, "who": a}), a)
        self.assertEqual((self.st()["clients"][cid]["outbound"], self.st()["limits"][cid]["quota"]), ("block", 50 * GB))

    def test_every_window_says_who(self):
        """Все «Сохранить» клиента в браузере шлют, для кого открыты."""
        n = 0
        for f in os.listdir(os.path.join(STATIC, "js")):
            with open(os.path.join(STATIC, "js", f), encoding="utf-8") as h:
                for m in re.finditer(r'api\("PUT", "(?:clients|limits)/" \+ encodeURIComponent\((c\.id)\), \{\s*([^\n]{0,20})', h.read()):
                    self.assertTrue(m.group(2).startswith("who: c.id,"), (f, m.group()))
                    n += 1
        self.assertEqual(n, 3)
        with open(os.path.join(STATIC, "i18n.js"), encoding="utf-8") as h:
            self.assertEqual(len(re.findall(r'"err\.client_moved": "[^"]*\{name\}', h.read())), 4)


class PersonalPageTest(unittest.TestCase):
    """Ю3.03: страница открыта, а протокол или пароль сменили."""

    def test_the_new_config_is_drawn(self):
        d = {"enabled": True, "now": 1, "traffic": {}, "limits": {}, "has_config": True}
        a = {**d, "config": {"conf": "PrivateKey = A", "link": "vpn://a", "filename": "1", "proto": "awg"}}
        b = {**d, "config": {"conf": "PrivateKey = B", "link": None, "filename": "1", "proto": "wg"}}
        got = share('''const steps = () => document.querySelectorAll(".share-steps li")[0].textContent;
          const one = steps(); await load(false); const same = steps(); globalThis.NEXT = 1; await load(false); return [one, same, steps()];''',
                    f"return globalThis.NEXT ? {json.dumps(b)} : {json.dumps(a)};")
        self.assertEqual(got[0], got[1])
        self.assertIn("WireGuard", got[2])
        self.assertNotIn("WireGuard", got[1])


class AccessWindowTest(unittest.TestCase):
    """Ю3.04: новый пароль записан, на названии связь оборвалась, «Сохранить» ещё раз — «Подключение» с новой ссылкой."""

    def test_the_second_save(self):
        s = ti.ivan()
        s["clients"][3].update(proto="socks", has_config=True)
        srv = 'if (m === "PUT" && u.startsWith("users/") && !globalThis.UP) { globalThis.UP = 1; throw new Error("нет связи"); }\n' + ti.AccessWindowTest.SRV
        got = page(ti.AccessWindowTest.PRE + f'''editClient("{ti.C}", "connect", "Kc"); await wait(20); const was = QR.length;
          await press('#c-view [data-v="manage"]'); await press('#c-devlist [data-dv="2"]'); await wait(20);
          set("#d-login", "anna"); set("#d-pass", "Secret-pass#1"); set("#d-name", "ТВ"); await press("#d-save"); await wait(20);
          const open1 = $("#modal2").open; await press("#d-save"); await wait(30);
          return [open1, $("#modal2").open, QR.length > was, QR.at(-1), puts().map((x) => x[1])];''', s, srv=srv)
        self.assertEqual(got[:2], [True, False])
        self.assertEqual(got[4], ["socks-login/Kc", "users/Kc", "users/Kc"])
        self.assertTrue(got[2])
        self.assertEqual(got[3], "tg://anna:Secret-pass#1")


class BotTest(j.Base):
    def join(self, chat, who):
        self.n += 1
        self.bot._client_t.clear()
        self.feed(v122.msg("/start " + api.ensure_share(who).rsplit("/", 1)[1], chat=chat, uid=self.n))

    def tap(self, data, chat=5001):
        self.n += 1
        k = len(self.tg.calls)
        self.feed({"update_id": self.n, "callback_query": {"id": "q", "data": data, "from": {"id": chat},
                                                           "message": {"message_id": 100, "chat": {"id": chat, "type": "private"}}}})
        return [x for x, _ in self.tg.calls[k:] if x != "getUpdates"]

    def ask(self, data, **m):
        self.n += 1
        self.feed({"update_id": self.n, "callback_query": {"id": "q", "data": data, "from": {"id": int(self.c["chat_id"])},
                                                           "message": {"message_id": 100, "chat": {"id": int(self.c["chat_id"]), "type": "private"}, **m}}})

    def test_the_tap_right_after_the_list(self):
        """Ю3.05: «Конфиг», список устройств, и сразу своё."""
        cid, (a, w, s) = self.ivan()
        self.join("5001", cid)
        now = [time.time() + 1000]
        with mock.patch.object(tgbot.time, "time", lambda: now[0]):
            self.tap("me:c")
            now[0] += 0.3
            got = self.tap("me:d:" + w)
            self.assertTrue([x for x in got if x != "answerCallbackQuery"], got)        # конфиг ушёл
            now[0] += 0.3
            self.assertEqual(self.tap("me:c"), ["answerCallbackQuery"])     # а чаще раза в секунду — по-прежнему нет

    def test_an_old_question_about_deleting(self):
        """Ю3.07: спросили про «Роутер», его перенесли к Ивану, остальные устройства Ивана удалили — старая «Да, удалить»."""
        r, ph = self.one("Роутер", "wg"), self.one("Иван")
        api.add_device(Req({"from": r}), ph)
        api.del_user(Req({}), ph)
        self.rows()
        now = int(time.time())
        for m in ({"date": now - 3700}, {"date": 0}, {"date": now - 90000, "edit_date": now - 3700}):
            self.ask("dlgo:" + r, **m)
            self.assertIsNotNone(self.dev(r), m)
            self.assertEqual(self.toast(), tgbot.tr("ru", "stale", False))
        self.ask("dlgo:" + r, date=now - 90000, edit_date=now - 60)         # спросили минуту назад — правкой старого сообщения
        self.assertIsNone(self.dev(r))

    def test_the_limit_is_gone_the_button_is_not(self):
        """Ю3.10."""
        a = self.one("Иван")
        self.spend(a, 50 * GB)
        for d in ("g10:", "d30:"):
            self.press(d + a)
            self.assertEqual(self.toast(), tgbot.tr("ru", "stale", False))
        self.assertFalse(self.st()["limits"].get(a))
        api.apply_limits(a, int(time.time()) + 86400, 40 * GB, "month")
        self.rows()
        self.press("g10:" + a)
        self.press("d30:" + a)
        L = self.st()["limits"][a]
        self.assertEqual(L["quota"], 50 * GB)
        self.assertGreater(L["expires"], time.time() + 30 * 86400)

    def test_the_page_while_a_device_is_added(self):
        """Ю3.09: в состоянии устройств уже два, а строки списка — от прошлого опроса."""
        a, w = self.one("Иван"), self.one("Роутер", "wg")
        tok = api.ensure_share(a).rsplit("/", 1)[1]
        old = [{k: v for k, v in x.items() if k not in ("device", "client", "client_name")} for x in self.rows()]
        api.add_device(Req({"from": w}), a)
        self.e.clients = old
        d = api.share_info(tok, False)
        self.assertEqual([(x["name"], x["proto"]) for x in d["devices"]], [("AmneziaWG", "awg"), ("WireGuard", "wg")])
        self.rows()
        self.assertEqual([x["name"] for x in api.share_info(tok, False)["devices"]], ["AmneziaWG", "Роутер"])

    def test_the_name_under_the_code(self):
        """Ю3.11, b11: название с «<» и «&» — иначе Telegram откажет и QR-код не придёт."""
        self.assertEqual(tgbot.whose("ТВ <зал> & ко"), "<b>ТВ &lt;зал&gt; &amp; ко</b>\n")
        self.assertEqual(tgbot.whose(""), "")

    def test_a_reminder_goes_to_its_client_only(self):
        """Ю3.11, b14."""
        a, b = self.one("Иван"), self.one("Анна")
        self.join("5001", a)
        self.join("5002", b)
        self.rows()
        k = len(self.tg.calls)
        self.bot._reminders.append(["rm_quota_reset", a, time.time(), set()])
        with mock.patch.object(tgbot, "clients_on", lambda cfg: True):
            self.bot.remind_flush(now=time.time())
        self.assertEqual([p.get("chat_id") for x, p in self.tg.calls[k:] if x == "sendMessage"], ["5001"])

    def test_online_counts_people(self):
        """Ю3.11, t01: у человека два устройства одного протокола в сети — он один."""
        r = self.add("Анна", ("Телефон", "awg"), ("ТВ", "awg"))
        self.one("Борис", "wg")
        for d in r["devices"]:
            self.live[d["public_key"]] = 5
        seen, real = [], tgcard.status
        with mock.patch.object(telegram.bot_ops, "host_info", lambda: {"servers": {p: {"state": "on"} for p in ("awg", "wg", "socks")}, "uptime": 1, "memory": None}), \
                mock.patch.object(tgcard, "status", lambda tx, L, d, *a: seen.append(d) or real(tx, L, d, *a)):
            self.press("st")
        self.assertEqual((seen[0]["online_by"]["awg"], seen[0]["online"], seen[0]["total"]), ((1, 1), 1, 2))


class ListWordsTest(unittest.TestCase):
    """Ю3.06."""

    def test_commas_of_other_keyboards(self):
        for t in ("netflix.com، hulu.com", "netflix.com、hulu.com", "netflix.com，hulu.com", "netflix.com؛hulu.com", "netflix.com； hulu.com"):
            self.assertEqual((domains.parse(t), domains.unread(t)), (["netflix.com", "hulu.com"], (0, "")), t)
            self.assertEqual(domains.one_per_line(t), "netflix.com\nhulu.com")              # 1.26.0 таких знаков не понимает
        self.assertEqual(domains.one_per_line("netflix.com،"), "netflix.com,")
        self.assertEqual(domains.one_per_line("netflix.com # раз، два"), "netflix.com # раз، два")      # заметка — её текст
        self.assertEqual(domains.split_source("https://a.test/x.txt، hulu.com"), (["https://a.test/x.txt"], "hulu.com"))

    def test_what_is_not_read_is_said(self):
        for t, got in (("domain:netflix.com, domain:hulu.com", ["netflix.com"]), ("full:a.com;b.com", None), ("['netflix.com','hulu.com']", []),
                       ('["netflix.com"]', [])):
            self.assertEqual(domains.unread(t), (1, t), t)
            if got is not None:
                self.assertEqual(domains.parse(t), got)
        for t in ("[Adblock Plus 2.0]", "domain:a.com", "full:a.com:@cn", "DOMAIN-SUFFIX,a.com,Proxy", "! заметка، ещё"):
            self.assertEqual(domains.unread(t), (0, ""), t)


class GuardsTest(c.Server):
    """Ю1.13."""

    def test_the_limit_of_a_rule_of_a_detached_device(self):
        """Своё правило с исчерпанным за месяц лимитом: у отделённого его трафик — с нуля, и отметок нет."""
        cid, pks = self.ivan()
        rule = {"id": "r1", "lists": ["x"], "outbound": "direct", "enabled": True, "quota": 5, "quota_action": "block",
                "quota_hit": "2026-12", "quota_warned": "2026-12"}
        panel.store.mutate(lambda st: st["clients"].update({cid: {"outbound": "inherit", "rules_mode": "custom", "rules": [rule], "note": "", "name": "Иван"}}))
        api.detach_device(Req({}), pks[1])
        mine, his = (self.st()["clients"][k]["rules"][0] for k in (pks[1], cid))
        self.assertEqual((mine["quota"], "quota_hit" in mine, "quota_warned" in mine), (5, False, False))
        self.assertEqual((his["quota_hit"], his["quota_warned"]), ("2026-12", "2026-12"))

    def test_a_pass_that_did_not_read_the_clients(self):
        """Файл сервера не прочитался: устройства с прошлым списком не сверяются — только что включённое стало бы «отключённым»."""
        cid, pks = self.ivan()
        api.set_client_enabled(pks[1], False)
        self.e.clients = self.e.srv.list_clients(self.e.target)
        api.set_client_enabled(pks[1], True)
        self.e.clients = [{**x, "enabled": x["public_key"] != pks[1]} for x in self.e.srv.list_clients(self.e.target)]     # список — прошлый
        with mock.patch.object(self.e.srv, "list_clients", side_effect=users.UserError("err.not_found")), \
                mock.patch.object(lists, "_fetch", side_effect=OSError("offline")):
            self.e.reconcile()
        self.assertFalse(self.st()["devices"][pks[1]].get("off"))
        self.assertEqual(groups.members(self.st(), cid), pks)


if __name__ == "__main__":
    unittest.main()

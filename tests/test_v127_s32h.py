"""1.27.0, этап 3.2, часть 5: клиент SOCKS5 — окно («Подключение»: QR и ссылка tg://socks, сервер, логин, пароль точками, одной строкой, «Новый
пароль», «Адрес в ссылке»), личная страница и бот; «в сети» и последнее подключение — от самой программы входа. Пароль открытым видом — только
владельцу и самому клиенту. Окна — в node на маленькой странице (node_page.py), программа входа — настоящая. Каждая защита — тестом, который
краснеет при её поломке. python3 -m unittest tests.test_v127_s32h"""
import json
import os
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

from app import checks, limits, panel, protos, socksbox, socksinput as si, tgbot  # noqa: E402
from app.api import backup, clients as api, state as api_state, telegram  # noqa: E402
from app.web import HTTPError  # noqa: E402

import test_v122 as v122  # noqa: E402
import test_v127_s32c as s32c  # noqa: E402
import test_v127_s32e as s32e  # noqa: E402
import test_v127_socks as ts  # noqa: E402
import test_v127_socks2 as s2  # noqa: E402
from node_page import page, share  # noqa: E402
from test_v19 import button  # noqa: E402

Req, st, row, ivan, TEXT, NOW = s32c.Req, s32e.st, s32e.row, s32e.ivan, s32e.TEXT, s32e.NOW
LOCAL = ["127.0.0.1", "192.168.1.10", "10.0.0.5"]


# ============================================================================================ программа входа: кто подключён
class SeenTest(ts.Base):
    PW = "pw-anna-1234567890ab"

    def seen(self, *addrs):
        r = si.control(self.box.ctl, {"op": "seen", "users": list(addrs or (ts.A1, ts.A2))})
        self.assertTrue(r["ok"])
        return r["seen"]

    def gone(self):
        end = time.monotonic() + 5
        while si.control(self.box.ctl, {"op": "stats"})["online"]:
            self.assertLess(time.monotonic(), end)
            time.sleep(0.02)

    def test_now_and_later(self):
        """Соединение открыто — 0; закрылось — сколько секунд назад; кто не входил — того нет."""
        self.assertEqual(self.seen(), {})
        c, _ = ts.connect(self.port, "anna", self.PW, ts.SITE, self.echo.port)
        self.assertEqual(self.seen(), {ts.A1: 0})
        self.box.srv.users["anna"].seen = time.monotonic() - 500        # прежнее соединение — давно, это — сейчас
        self.assertEqual(self.seen(), {ts.A1: 0})
        self.assertEqual(self.seen(ts.A2), {})                          # только о ком спросили
        c.close()
        self.gone()
        self.assertEqual(self.seen(), {ts.A1: 0})
        self.box.srv.users["anna"].seen -= 90
        self.assertIn(self.seen()[ts.A1], (90, 91))

    def test_a_wrong_password_is_not_a_visit(self):
        c, _, st_ = ts.hello(self.port, "anna", "wrong-password-123")
        self.assertEqual(st_, b"\x01\x01")
        c.close()
        self.assertEqual(self.seen(), {})

    def test_kept_over_a_reload(self):
        """Файл перечитан, пароль новый — тот же человек; пользователь с другим логином на том же адресе — другой."""
        c, _ = ts.connect(self.port, "anna", self.PW, ts.SITE, self.echo.port)
        c.close()
        self.gone()
        self.box.srv.users["anna"].seen -= 90
        self.box.write(self.cfg())
        self.assertIn(self.seen()[ts.A1], (90, 91))
        self.box.write(self.cfg({**self.USERS, "anna": ("new-pw-anna-123456789", ts.A1)}))
        self.assertIn(self.seen()[ts.A1], (90, 91))
        self.box.write(self.cfg({"olga": ("pw-olga-1234567890ab", ts.A1), "bot": self.USERS["bot"]}))
        self.assertEqual(self.seen(), {})

    def test_cut_by_a_new_password_was_here_just_now(self):
        c, _ = ts.connect(self.port, "anna", self.PW, ts.SITE, self.echo.port)
        self.box.write(self.cfg({**self.USERS, "anna": ("new-pw-anna-123456789", ts.A1)}))
        self.assertEqual(self.seen(), {ts.A1: 0})
        c.close()

    def test_the_panels_side(self):
        """Спрашивает частями; программа прежнего образа сообщения не знает — пусто, а не ошибка."""
        ask = []
        with mock.patch.object(socksbox, "control", lambda hd, m, fds=(), timeout=None: ask.append((len(m["users"]), timeout)) or {"ok": True, "seen": {m["users"][0]: 5}}):
            self.assertEqual(socksbox.seen("/x", [f"a{i}" for i in range(2 * socksbox.PART + 1)]), {"a0": 5, "a1000": 5, "a2000": 5})
        self.assertEqual(ask, [(1000, 2), (1000, 2), (1, 2)])
        with mock.patch.object(socksbox, "control", return_value={"ok": False, "error": "unknown op 'seen'"}):
            self.assertEqual(socksbox.seen("/x", ["a"]), {})


# ============================================================================================ панель
class Panel(s32c.Server):
    def socks(self, name="Анна", **kw):
        pk = api.add_user(Req({"name": name, "proto": "socks", **kw}))["public_key"]
        self.look()
        return pk

    def look(self):
        self.e.clients = self.e.srv.list_clients(self.e.target)

    def cl(self, pk):
        return next(c for c in self.e.clients if c["public_key"] == pk)

    def tell(self, **ago):
        """Программа отвечает: {ключ: секунд назад}."""
        by = {self.cl(pk)["ip"]: s for pk, s in ago.items()}
        with mock.patch.object(socksbox, "seen", side_effect=lambda hd, u: {a: s for a, s in by.items() if a in u}) as m:
            self.e._socks_ask_seen(self.hd)
        return m

    def setUp(self):
        super().setUp()
        self.addCleanup(self.e.__dict__.pop, "socks_seen", None)
        self.e.socks_seen = {}

    def accept(self, internet, local=True):
        panel.store.mutate(lambda s: protos.edit(s, "socks").update(accept={"internet": internet, "local": local}))

    def err(self, fn):
        with self.assertRaises(HTTPError) as e:
            fn()
        return e.exception.code, getattr(e.exception.detail, "key", None), e.exception.field


class ActivityTest(Panel):
    def test_online_at_once_and_in_the_list(self):
        pk, now = self.socks(), int(time.time())
        self.assertIsNone(self.cl(pk)["live"])
        self.tell(**{pk: 0})
        self.assertAlmostEqual(self.cl(pk)["live"]["handshake"], now, delta=2)     # сразу, не со следующим проходом
        self.look()
        self.assertAlmostEqual(self.cl(pk)["live"]["handshake"], now, delta=2)
        self.assertEqual(set(self.cl(pk)["live"]), {"handshake"})
        api.edit_user(Req({"enabled": False}), pk)
        self.look()
        self.assertIsNone(self.cl(pk)["live"])

    def test_moves_once_a_minute(self):
        """У подключённого время не новое каждый проход: иначе у браузера новое состояние каждые несколько секунд."""
        pk = self.socks()
        self.e.socks_seen = {pk: int(time.time()) - 40}
        was = dict(self.e.socks_seen)
        self.tell(**{pk: 0})
        self.assertEqual(self.e.socks_seen, was)
        self.e.socks_seen = {pk: int(time.time()) - 61}
        self.tell(**{pk: 0})
        self.assertAlmostEqual(self.e.socks_seen[pk], time.time(), delta=2)

    def test_the_clock_went_back(self):
        """Часы сервера перевели назад: запомненное время в будущем — не «в сети», пока часы его не догонят."""
        pk = self.socks()
        self.e.socks_seen = {pk: int(time.time()) + 7200}
        self.tell(**{pk: 1800})
        self.assertAlmostEqual(self.e.socks_seen[pk], time.time() - 1800, delta=2)

    def test_what_was_known_stays(self):
        """Программа не ответила, перезапустилась, пользователь отключён — «был подключён» прежнее; удалённый — забыт."""
        a, b = self.socks("А"), self.socks("Б")
        t = int(time.time()) - 900
        self.e.socks_seen = {a: t, b: t, "gone": t}
        with mock.patch.object(socksbox, "seen", side_effect=ConnectionRefusedError(111, "refused")):
            self.e._socks_ask_seen(self.hd)
        self.assertEqual(self.e.socks_seen, {a: t, b: t, "gone": t})
        api.edit_user(Req({"enabled": False}), b)
        self.look()
        m = self.tell()
        self.assertEqual(m.call_args.args[1], [self.cl(a)["ip"]])          # об отключённом не спрашивают
        self.assertEqual(self.e.socks_seen, {a: t, b: t})

    def test_asked_only_of_our_file(self):
        """У программы в силе другой файл — адрес в нём может быть ещё прежнего пользователя: не спрашивать, а перечитать."""
        pk = self.socks()
        e, t = self.e, mock.Mock(kind="router", socks=mock.Mock(key="k", hd=self.hd), socks_net=s2.NET)
        ops = []

        def ctl(hd, m, fds=(), timeout=None):
            ops.append(m["op"])
            return {"ok": True, "tcp": [4777], "udp": [4777], "conf": force[0], "seen": {self.cl(pk)["ip"]: 0}}
        force = [None]
        for conf, want in (("other", ["stats", "reload"]), (socksbox.conf_sum(self.hd), ["stats", "seen"])):
            force[0] = conf
            ops.clear()
            with mock.patch.multiple(e, _socks_guarded="k", _socks_fw_ok=False, _socks_prog_ports={4777}, ruleset=s2.NET, create=True), \
                    mock.patch.object(socksbox, "control", ctl):
                e._sync_socks_port(t)
            self.assertEqual(ops, want)
        self.assertIn(pk, e.socks_seen)

    def test_a_switched_off_server(self):
        """Клиентов выключенного сервера не спрашивают (адрес может совпасть с чужим), и «в сети» их нет."""
        pk = self.socks()
        self.e.clients = [{**c, "srv_off": True} if c["public_key"] == pk else c for c in self.e.clients]
        self.assertFalse(self.tell(**{pk: 0}).called)
        self.assertEqual(self.e.socks_seen, {})

    def test_no_counter_no_traffic(self):
        """Живые данные без счётчиков учёта не касаются: трафик пользователя — из таблиц учёта, второй раз его никто не считает."""
        pk = self.socks()
        self.tell(**{pk: 0})
        self.e.traffic.update(self.e.clients)
        self.assertNotIn(pk, self.e.traffic.data)

    def test_connected_for_the_first_time(self):
        pk = self.socks()
        self.assertIn(pk, self.st()["await_first"])
        limits.first_seen(self.e)
        self.assertIn(pk, self.st()["await_first"])
        self.tell(**{pk: 0})
        limits.first_seen(self.e)
        self.assertNotIn(pk, self.st()["await_first"])
        self.assertEqual([(m.key, m.p["name"]) for m in self.events if m.key == "ev.client_first"], [("ev.client_first", "Анна")])


class ConfigTest(Panel):
    def test_there_is_something_to_give(self):
        pk = self.socks()
        self.assertTrue(self.cl(pk)["has_config"])
        self.assertNotIn(pk, self.st().get("keys", {}))
        sc = socksbox.read_conf(self.hd)
        sc.peer(pk).extra = [(k, v) for k, v in sc.peer(pk).extra if k.lower() != "password"]       # строку пароля стёрли руками
        socksbox._write(os.path.join(self.hd, socksbox.CONF_NAME), sc.render(), 0o600)
        self.look()
        self.assertFalse(self.cl(pk)["has_config"])

    def test_server_and_port_in_one_piece(self):
        """Адрес IPv6 — в скобках, одной функцией со ссылкой socks5://."""
        pk = self.socks()
        for host, at in (("2001:db8::7", "[2001:db8::7]:4777"), ("vpn.example", "vpn.example:4777")):
            with mock.patch.object(self.e.srv, "client_host", return_value=host):
                cfg = api.user_config(Req({}), pk)
            self.assertEqual(cfg["at"], at)
            self.assertTrue(cfg["url"].endswith("@" + at))

    def test_the_password_is_not_in_the_polled_state(self):
        pk = self.socks()
        pw = api.user_config(Req({}), pk)["password"]
        with mock.patch.object(telegram.bot, "username", return_value="b"):
            self.assertNotIn(pw, json.dumps(api_state._state_view(), default=str))

    # ---------------------------------------------------------------- «Адрес в ссылке»
    def test_address_in_the_link(self):
        """Одна «Из локальной сети»: 127.0.0.1, пока не выбран другой адрес сервера; из интернета — входящий адрес, выбор не мешает."""
        pk = self.socks()
        with mock.patch.object(socksbox, "local_hosts", return_value=list(LOCAL)):
            self.accept(False)
            self.assertEqual(api.user_config(Req({}), pk)["at"], "127.0.0.1:4777")
            self.assertEqual(api.socks_host(Req({"host": "192.168.1.10"}), pk), {"ok": True, "host": "192.168.1.10"})
            cfg = api.user_config(Req({}), pk)
            self.assertEqual((cfg["server"], cfg["at"], cfg["local_hosts"], cfg["warn_host"]), ("192.168.1.10", "192.168.1.10:4777", LOCAL, False))
            self.assertIn("server=192.168.1.10&", cfg["link"])
            self.assertTrue(cfg["url"].endswith("@192.168.1.10:4777"))
            self.accept(True)
            with mock.patch.object(self.e.srv, "client_host", return_value="203.0.113.5"):
                cfg = api.user_config(Req({}), pk)
            self.assertEqual((cfg["server"], cfg["local_hosts"]), ("203.0.113.5", []))
            self.accept(False)
            self.assertEqual(self.st()["lhost"], {pk: "192.168.1.10"})
            api.socks_host(Req({"host": "127.0.0.1"}), pk)
            self.assertNotIn("lhost", self.st())                              # как у всех — записи нет вовсе

    def test_the_address_is_gone(self):
        pk = self.socks()
        self.accept(False)
        panel.store.mutate(lambda s: s.update(lhost={pk: "192.168.1.10"}))
        with mock.patch.object(socksbox, "local_hosts", return_value=["127.0.0.1", "192.168.1.77"]):
            self.assertEqual(api.user_config(Req({}), pk)["server"], "127.0.0.1")

    def test_only_its_own_addresses(self):
        """Чужой адрес, публичный, мусор — отказ у поля; клиенту VPN — «не найден»; состояние не тронуто."""
        pk, vpn = self.socks(), self.add("Пётр")["public_key"]
        self.look()
        with mock.patch.object(socksbox, "local_hosts", return_value=[*LOCAL, "203.0.113.5"]):
            for v in ("192.168.1.99", "203.0.113.5", "", None, 7, ["127.0.0.1"]):
                self.assertEqual(self.err(lambda v=v: api.socks_host(Req({"host": v}), pk)), (400, "err.bad_value", "host"), v)
            self.assertEqual(self.err(lambda: api.socks_host(Req([]), pk))[:2], (400, "err.bad_value"))
            self.assertEqual(self.err(lambda: api.socks_host(Req({"host": "10.0.0.5"}), vpn))[:2], (404, "err.not_found"))
        self.assertNotIn("lhost", self.st())

    def test_goes_with_the_client(self):
        a, b = self.socks("А"), self.socks("Б")
        with mock.patch.object(socksbox, "local_hosts", return_value=list(LOCAL)):
            for pk in (a, b):
                api.socks_host(Req({"host": "10.0.0.5"}), pk)
        api.del_user(Req({}), a)
        self.assertEqual(self.st()["lhost"], {b: "10.0.0.5"})

    def test_in_a_backup(self):
        """Копия несёт выбор и проверяет его тем же правилом; прежним копиям и состоянию без него ничего нового."""
        pk = self.socks()
        # своё маленькое состояние: в общем прогоне от других тестов остаются списки, которых копия не берёт
        s = {"version": 1, "lists": [], "upstreams": [], "routing": {"default": "direct", "rules": []}, "settings": {}}
        self.assertNotIn("lhost", backup.clean_backup_state(json.loads(json.dumps(s))))
        s["lhost"] = {pk: "192.168.1.10"}
        self.assertEqual(backup.clean_backup_state(json.loads(json.dumps(s)))["lhost"], {pk: "192.168.1.10"})
        for bad in ({pk: "203.0.113.5"}, {pk: "fe80::1%a\nPostUp = x"}, {"x": "10.0.0.5"}, {pk: 5}, []):
            s["lhost"] = bad
            with self.assertRaises(HTTPError, msg=bad) as e:
                backup.clean_backup_state(json.loads(json.dumps(s)))
            self.assertIn("lhost", json.dumps(e.exception.detail.p))

    def test_one_check(self):
        self.assertEqual(checks.link_host("10.0.0.5"), "10.0.0.5")
        self.assertEqual(checks.link_host("fd00::5"), "fd00::5")
        with self.assertRaises(HTTPError):
            checks.link_host("10.0.0.5", ["127.0.0.1"])


class PersonalPageTest(Panel):
    def tok(self, who):
        return next(t for t, s in self.st()["shares"].items() if s["pk"] == who)

    def test_everything_to_connect_and_nothing_else(self):
        """Пароль — клиенту по его ссылке; имени, что дал владелец, и адресов сервера в локальной сети там нет."""
        pk = self.socks("Имя-от-владельца")
        self.accept(False)
        with mock.patch.object(socksbox, "local_hosts", return_value=list(LOCAL)):
            d = api.share_info(self.tok(pk))
            mine = api.user_config(Req({}), pk)
        self.assertEqual((d["has_config"], d["proto"]), (True, "socks"))
        self.assertEqual(d["config"], {k: mine[k] for k in ("proto", "conf", "filename", "server", "port", "at", "login", "password", "link", "url")})
        text = json.dumps(d, ensure_ascii=False)
        self.assertNotIn("Имя-от-владельца", text)
        self.assertNotIn("192.168.1.10", text)

    def test_the_card_has_no_password(self):
        """Без конфига (карточка в боте) — только что он есть."""
        d = api.share_info(self.tok(self.socks()), config=False)
        self.assertEqual((d["has_config"], d["config"]), (True, None))

    def test_renewed_link(self):
        pk = self.socks()
        old = self.tok(pk)
        api.renew_share(Req({}), pk)
        self.assertIsNone(api.share_info(old))
        self.assertEqual(api.share_info(self.tok(pk))["config"]["login"], api.user_config(Req({}), pk)["login"])

    def test_a_new_password_is_shown(self):
        pk = self.socks()
        new = api.socks_password(Req({}), pk)["password"]
        self.assertEqual(api.share_info(self.tok(pk))["config"]["password"], new)

    def test_one_of_several_devices(self):
        cid, pks = self.ivan()
        self.look()
        self.assertEqual(api.share_info(self.tok(cid), device=pks[2])["config"]["proto"], "socks")
        api.edit_user(Req({"enabled": False}), pks[2])
        self.look()
        d = api.share_info(self.tok(cid), device=pks[2])                       # отключённое отдельно — без логина и пароля
        self.assertEqual((d["config"], d["has_config"]), (None, False))

    def test_the_first_that_can_be_given(self):
        """Первое устройство создано не в панели (ключа нет) — показать то, которому есть что выдать, и SOCKS5 тоже."""
        cid, pks = self.ivan()
        panel.store.mutate(lambda s: [s["keys"].pop(pk) for pk in pks[:2]])
        self.look()
        self.assertEqual(api.share_info(self.tok(cid))["device"], pks[2])

    def test_a_vpn_client_is_told_apart(self):
        d = api.share_info(self.tok(self.add("Пётр")["public_key"]))
        self.assertEqual((d["proto"], bool(d["config"]["conf"])), ("awg", True))


# ============================================================================================ бот
class BotTest(Panel):
    def setUp(self):
        super().setUp()
        self.pk = self.socks()
        self.cfg = api.user_config(Req({}), self.pk)
        v122.bot_setup(self, clients=True, lang="ru")

    def calls(self, chat):
        return [(m, p) for m, p in self.tg.calls if m in ("sendMessage", "editMessageText", "sendPhoto", "sendDocument") and str(p.get("chat_id")) == chat]

    @staticmethod
    def buttons(p):
        return {b["callback_data"]: b["text"] for r in p["reply_markup"]["inline_keyboard"] for b in r if "callback_data" in b}

    def check(self, got):
        """QR ссылки и сообщение: ссылка, сервер, логин, пароль, одной строкой; файла конфига нет."""
        self.assertEqual([m for m, _ in got[:2]], ["sendPhoto", "sendMessage"])
        self.assertIn("камерой телефона", got[0][1]["caption"])
        text = got[1][1]["text"]
        self.assertTrue(text.startswith(self.cfg["link"].replace("&", "&amp;")), text)
        for k in ("at", "login", "password", "url"):
            self.assertIn(f"<code>{self.cfg[k]}</code>", text)
        self.assertFalse([1 for m, _ in got if m == "sendDocument"])

    def test_from_the_owners_card(self):
        self.tg.updates = [button("c:" + self.pk, uid=1)]
        self.bot.poll_once(self.c, timeout=0)
        me = str(self.c["chat_id"])
        self.assertEqual(self.buttons(self.calls(me)[-1][1])["cfg:" + self.pk], "📱 Подключение")
        n = len(self.calls(me))
        with mock.patch.object(tgbot.qr, "png", side_effect=lambda t: t.encode()) as png:
            self.tg.updates = [button("cfg:" + self.pk, uid=2)]
            self.bot.poll_once(self.c, timeout=0)
        png.assert_called_once_with(self.cfg["link"])
        got = self.calls(me)[n:]
        self.check(got)
        self.assertIn("📱 Подключение отправлено.", got[-1][1]["text"])

    def test_the_client_itself(self):
        """Клиент по приглашению: кнопка «Подключение» и то же, что на его странице."""
        tok = next(t for t, s in self.st()["shares"].items() if s["pk"] == self.pk)
        start = v122.msg("/start " + tok, chat="5005")
        start["message"]["from"]["language_code"] = "ru"
        self.tg.updates = [start]
        self.bot.poll_once(self.c, timeout=0)
        self.assertEqual(self.buttons(self.calls("5005")[-1][1])["me:c"], "📱 Подключение")
        self.assertNotIn(self.cfg["password"], json.dumps(self.calls("5005"), default=str))
        n = len(self.calls("5005"))
        self.bot.client_config({**self.c, "via": "direct"}, "5005", "ru", tok)
        self.check(self.calls("5005")[n:])

    def test_a_vpn_client_as_before(self):
        pk = self.add("Пётр")["public_key"]
        self.look()
        self.assertEqual(self.bot.send_config(self.c, pk), "cfg_done")
        self.assertIn("sendDocument", [m for m, _ in self.calls(str(self.c["chat_id"]))])

    def test_online_is_one_number(self):
        """«Состояние» и меню считают по одним и тем же клиентам."""
        self.tell(**{self.pk: 0})
        servers = {p: {"state": "on"} for p in protos.PROTOS}
        cs, now = self.e.clients, time.time()
        by = self.bot._online_by_proto(cs, servers, now)
        self.assertEqual(by["socks"], (1, 1))
        self.assertEqual(sum(n for n, _ in by.values()), sum(1 for x in cs if self.bot._online(x, now)))

    def test_words_in_every_language(self):
        for L in ("ru", "en", "zh", "fa"):
            text = tgbot.tr(L, "sx_text", **{k: f"<{k}>" for k in ("link", "at", "login", "password", "url")})
            for k in ("link", "at", "login", "password", "url"):
                self.assertIn(f"&lt;{k}&gt;", text, L)
            self.assertNotEqual(tgbot.tr(L, "b_conn"), tgbot.tr(L, "b_config"))


# ============================================================================================ окно клиента
CFG = {"name": "Анна", "proto": "socks", "conf": None, "filename": None, "server": "203.0.113.5", "port": 4777, "at": "203.0.113.5:4777", "login": "k4m9x2qa",
       "password": "Zp7RkT3vWq9LmXc2Hs8D", "link": "tg://socks?server=203.0.113.5&port=4777&user=k4m9x2qa&pass=Zp7RkT3vWq9LmXc2Hs8D",
       "url": "socks5://k4m9x2qa:Zp7RkT3vWq9LmXc2Hs8D@203.0.113.5:4777", "warn_host": False, "local_hosts": []}


class WindowTest(unittest.TestCase):
    SRV = ('globalThis.CFG ??= ' + json.dumps(CFG) + ';\nif (u === "cps") return { presets: [], server: {} };\nif (u.endsWith("/config")) return u === "users/Ks/config" ? structuredClone(CFG) : { conf: "conf " + u, link: "vpn://1", filename: "1.conf" };\n'
           'if (u.startsWith("socks-password/")) { CFG.password = "NewPassword-1234"; CFG.url = CFG.url.replace("Zp7RkT3vWq9LmXc2Hs8D", "NewPassword-1234"); CFG.link = CFG.link.replace("Zp7RkT3vWq9LmXc2Hs8D", "NewPassword-1234"); return {}; }\n'
           'if (u.startsWith("socks-host/")) { if (globalThis.NO) throw new Error("нет такого"); CFG.server = body.host; CFG.at = body.host + ":4777"; return { ok: true }; }\nreturn {};')
    PRE = TEXT + '''const COPIED = []; copyText = (x) => COPIED.push(x); const QR = []; qrImage = (x) => { QR.push(x); return "<i class=qr></i>"; };
      const see = () => $$("#c-conn .sx-rows > div").map((x) => [text($("span span", x)), $("bdi", x).textContent]);
      const open = async (pk = "Ks") => { editClient(pk, "connect", pk); await wait(20); };\n'''

    def one(self, **kw):
        return st([row("Ks", "Анна", "socks", has_config=True), row("Kn", "Пётр")], **kw)

    def local(self, **kw):
        s = self.one(**kw)
        s["settings"] = {**s.get("settings", {}), "socks": {"accept": {"internet": False, "local": True}}}
        return s

    def run_(self, code, state=None, cfg=None, **kw):
        srv = (f"globalThis.CFG ??= {json.dumps({**CFG, **cfg})};\n" if cfg else "") + self.SRV
        return page(self.PRE + code, state or self.one(), srv=srv, **kw)

    def test_what_the_window_shows(self):
        """QR и ссылка для Telegram, четыре строки; пароля на странице нет — ни строкой, ни внутри socks5://."""
        got = self.run_('await open(); return [see(), QR, $("#modal").innerHTML, !!$("#c-dl"), !!$("#c-dial-on"), $("#c-cps-box").innerHTML, $("#c-host-box").innerHTML, $("#c-save").hidden];')
        self.assertEqual(got[0], [["Сервер и порт", "203.0.113.5:4777"], ["Логин", "k4m9x2qa"], ["Пароль", "•" * 20],
                                  ["Одной строкой", "socks5://k4m9x2qa:••••@203.0.113.5:4777"]])
        self.assertEqual(got[1], [CFG["link"]])
        self.assertNotIn(CFG["password"], got[2])
        self.assertEqual(got[3:], [False, False, "", "", True])                # ни .conf, ни звонка, ни маскировки

    def test_copy_takes_the_real_thing(self):
        got = self.run_('await open(); await press("#c-link"); for (const b of $$("#c-conn [data-sx]")) await press(b); return COPIED;')
        self.assertEqual(got, [CFG["link"], CFG["at"], CFG["login"], CFG["password"], CFG["url"]])

    def test_signs_in_the_password_stay_hidden(self):
        """Свой пароль со знаками — в socks5:// он в кодировке адреса; логин с «%» — тоже: точки встают на место пароля."""
        got = self.run_('await open(); return see()[3][1];', cfg={"password": "p:@/w%", "url": "socks5://u%40:p%3A%40%2Fw%25@[2001:db8::7]:4777"})
        self.assertEqual(got, "socks5://u%40:••••@[2001:db8::7]:4777")

    def test_new_password(self):
        """Сначала вопрос; «да» — новый пароль, ссылка и QR уже с ним; «отмена» — ничего."""
        yes = '''await open(); const p = press("#c-pass"); await wait(10); const q = text($(".ask-text")); await press('[data-ask="1"]'); await p; await wait(30);
          await press($$("#c-conn [data-sx]")[2]); return [q, LOG.filter((x) => x[0] === "POST").map((x) => x[1]), COPIED, QR.length, TOASTS()];'''
        q, posts, copied, n, toasts = self.run_(yes)
        self.assertEqual(q, "Сменить пароль? Соединения оборвутся, прежняя ссылка перестанет работать.")
        self.assertEqual((posts, copied, n), (["socks-password/Ks"], ["NewPassword-1234"], 2))
        self.assertIn("Клиенту понадобится новая ссылка.", toasts)

    def test_new_password_cancelled(self):
        got = self.run_('''await open(); $("#c-pass").click(); await wait(10); askDone(false); await wait(20); return [LOG.filter((x) => x[0] === "POST").length, QR.length, $("#c-pass").disabled];''')
        self.assertEqual(got, [0, 1, False])

    def test_the_server_address_is_not_set(self):
        got = self.run_('await open(); return text($("#c-conn .notice.warn"));', cfg={"warn_host": True})
        self.assertEqual(got, "Входящий адрес сервера не задан — подключиться не получится.")

    def test_address_in_the_link(self):
        """Одна «Из локальной сети»: выбор адреса; выбрали — сохранено сразу, QR и строки — с ним, оранжевая строка."""
        got = self.run_('''await open(); const sel = $("#c-lhost"), out = [$$("option", sel).map((o) => o.value), sel.value, $("#c-host-warn").hidden, text($("#c-host-box span"))];
          sel.value = "192.168.1.10"; sel.fire("change"); await wait(30);
          out.push(LOG.filter((x) => x[0] === "PUT"), $("#c-lhost").value, $("#c-host-warn").hidden, text($("#c-host-warn")), see()[0][1], $("#c-lhost").disabled); return out;''',
                        self.local(), {"server": "127.0.0.1", "at": "127.0.0.1:4777", "local_hosts": LOCAL})
        self.assertEqual(got, [LOCAL, "127.0.0.1", True, "Адрес в ссылке", [["PUT", "socks-host/Ks", {"host": "192.168.1.10"}]], "192.168.1.10", False,
                               "Клиенту понадобится новая ссылка.", "192.168.1.10:4777", False])

    def test_refused_address_goes_back(self):
        got = self.run_('''globalThis.NO = 1; await open(); $("#c-lhost").value = "10.0.0.5"; $("#c-lhost").fire("change"); await wait(30); return [$("#c-lhost").value, $("#c-host-warn").hidden, TOASTS()];''',
                        self.local(), {"server": "127.0.0.1", "local_hosts": LOCAL})
        self.assertEqual(got, ["127.0.0.1", True, ["нет такого"]])

    def test_one_address_no_choice(self):
        got = self.run_('await open(); return $("#c-host-box").innerHTML;', self.local(), {"server": "127.0.0.1", "local_hosts": ["127.0.0.1"]})
        self.assertEqual(got, "")

    def hosts(self, s):
        s["hosts"]["by_proto"]["socks"] = {"default": "203.0.113.5", "choices": ["203.0.113.5", "vpn2.example"]}
        return s

    def test_several_incoming_addresses(self):
        """Из интернета — входящие адреса, слова — о ссылке, а не о конфиге; при одной локальной сети их не предлагают, и новому клиенту тоже."""
        code = '''await open(); const a = $("#c-host") ? [text($("#c-host-box span")), text($("#c-host-warn"))] : null; closeModal(); addClient(); set("#n-p0", "socks"); await wait(5); return [a, !!$("#n-host")];'''
        self.assertEqual(self.run_(code, self.hosts(self.one())), [["Адрес в ссылке", "Клиенту понадобится новая ссылка."], True])
        self.assertEqual(self.run_(code, self.hosts(self.local())), [None, False])
        self.assertEqual(self.run_('await open("Kn"); return !!$("#c-dl");', self.hosts(self.one())), True)

    def test_an_answer_about_another_device(self):
        """Пока шёл ответ о прокси, выбрали другое устройство — на экране его конфиг, а не чужие логин и QR."""
        s = ivan()
        s["clients"].append(row("Ks", "Иван · Браузер", "socks", of="c_iv", dev="Браузер", has_config=True))
        s["groups"]["c_iv"]["devices"].append("Ks")
        got = page(self.PRE + '''editClient("c_iv", "connect", "Ks"); await wait(5); await press('#c-devs [data-dv="0"]'); await wait(60); const a = [see().length, !!$("#c-dl")];
          await press('#c-devs [data-dv="3"]'); await wait(60); return [a, see().length, !!$("#c-dl")];''', s,
                   srv='if (u === "users/Ks/config") await new Promise((r) => setTimeout(r, 30));\n' + self.SRV)
        self.assertEqual(got, [[0, True], 4, False])

    def test_the_activity_of_a_proxy_client(self):
        s = st([row("Ks", "Анна", "socks", ago=30, has_config=True), row("Kt", "Борис", "socks", ago=7200, has_config=True)])
        got = page(TEXT + "return rows();", s)
        self.assertIn("в сети", got[0])
        self.assertIn("2 ч назад", got[1])


# ============================================================================================ личная страница
class SharePageTest(unittest.TestCase):
    SRV = "globalThis.PW ??= 'Zp7RkT3vWq9LmXc2Hs8D'; const cfg = " + json.dumps(CFG) + """; cfg.password = PW; cfg.url = `socks5://k4m9x2qa:${PW}@203.0.113.5:4777`; cfg.link = cfg.link.replace(/pass=.*/, 'pass=' + PW);
      return { enabled: true, now: 1000, handshake: 990, traffic: {}, limits: {}, has_config: true, proto: 'socks', config: cfg };"""
    PRE = '''const $$ = (s) => [...document.querySelectorAll(s)]; const COPIED = []; copyText = (x) => COPIED.push(x);
      const see = () => $$(".sx-rows bdi").map((x) => x.textContent);\n'''

    def test_everything_is_open_to_the_client(self):
        got = share(self.PRE + '''for (const b of [$("#s-link"), ...$$("[data-sx]")]) b.click();
          return [see(), COPIED, $("#s-tg").getAttribute("href"), !!$("#s-dl"), $(".qr-box").classList.contains("share-pc"), $(".share-steps").classList.contains("share-pc"), $$(".share-steps li").map((x) => x.textContent)];''', self.SRV)
        vals = [CFG["at"], CFG["login"], CFG["password"], CFG["url"]]
        self.assertEqual(got[:4], [vals, [CFG["link"], *vals], CFG["link"], False])
        self.assertEqual(got[4:6], [True, True])
        self.assertEqual(got[6], ["Для Telegram — отсканируйте QR-код камерой телефона или откройте ссылку.", "Для других программ — сервер, порт, логин и пароль ниже."])

    def test_a_new_password_reaches_an_open_page(self):
        """Страница открыта, владелец сменил пароль: через минуту на ней новый; ничего не менялось — не перерисовывается."""
        got = share(self.PRE + '''$("#s-tg").textContent = "то же"; await load(false); const a = $("#s-tg").textContent; globalThis.PW = "NewPassword-1234"; await load(false); return [a, see()[2]];''', self.SRV)
        self.assertEqual(got, ["то же", "NewPassword-1234"])

    def test_the_code_by_a_button_on_a_phone(self):
        """«Показать QR-код» (владелец 2026-12-24): код — на месте кнопки, один на странице, и новый пароль его не прячет; строки и кнопки — те же."""
        got = share(self.PRE + '''const at = () => [$$(".qr-box").map((x) => [x.classList.contains("share-pc"), x.parentNode.className]), !!$("#s-qr"), see()[2]];
          globalThis.qrcode = Object.assign(() => ({ addData() {}, make() {} }), { stringToBytesFuncs: {} });
          const a = at(), b = $("#s-qr"), was = [b.className, b.textContent]; let shown = 0;
          b.click(); const im = $("img.qr"); if (im) { im.scrollIntoView = () => { shown++; }; im.fire("load"); im.fire("load"); }
          $("#s-link").click(); const c = at(); globalThis.PW = "NewPassword-1234"; await load(false); return [a, was, c, shown, COPIED, at()];''', self.SRV)
        self.assertEqual(got[0], [[[True, "connect"]], True, CFG["password"]])
        self.assertEqual(got[1], ["btn share-phone", "Показать QR-код"])
        self.assertEqual(got[2], [[[False, "connect-actions"]], False, CFG["password"]])
        self.assertEqual(got[3:5], [1, [CFG["link"]]])       # к коду страница подъезжает один раз
        self.assertEqual(got[5], [[[False, "connect-actions"]], False, "NewPassword-1234"])

    def test_only_tg_links(self):
        """Ссылка — tg://, а не https://t.me/socks: логин и пароль ушли бы серверу Telegram в адресе."""
        root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "app")
        for f in ("socksbox.py", "users.py", "tgbot.py", "static/share.js", "static/js/clients.js"):
            with open(os.path.join(root, f), encoding="utf-8") as h:
                self.assertNotRegex(h.read(), r"t\.me/socks", f)
        self.assertTrue(socksbox.tg_link("h", 1, "u", "p").startswith("tg://socks?"))

    def test_no_code_on_the_phones_own_screen(self):
        """QR-код и шаги прячутся на телефоне — узком экране или без мыши; «Открыть в Telegram» остаётся, а «Показать QR-код» — только там."""
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "app", "static", "app.css"), encoding="utf-8") as f:
            css = f.read()
        self.assertRegex(css, r"@media \(max-width: 560px\), \(hover: none\) and \(pointer: coarse\) \{ \.share-pc \{ display: none; \} \.btn\.share-phone \{ display: inline-flex; \} \}")
        self.assertGreater(css.index(".share-pc { display: none"), css.index(".share-steps {"))      # сильнее «display: grid» — стоит ниже
        self.assertRegex(css, r"(?m)^\.btn\.share-phone \{ display: none; \}$")
        self.assertGreater(css.index(".btn.share-phone { display: inline-flex"), css.index(".btn.share-phone { display: none"))


class WordsTest(unittest.TestCase):
    def test_accepted_words(self):
        """Принятые слова ×4 (владелец 2026-12-23 12:11)."""
        for lang, want in (("ru", ["Копировать ссылку для Telegram", "Сервер и порт", "Одной строкой", "Новый пароль", "Адрес в ссылке", "Открыть в Telegram", "Показать QR-код"]),
                           ("en", ["Copy the Telegram link", "Server and port", "As one line", "New password", "Address in the link", "Open in Telegram", "Show the QR code"]),
                           ("zh", ["复制 Telegram 链接", "服务器和端口", "单行形式", "新密码", "链接中的地址", "在 Telegram 中打开", "显示二维码"]),
                           ("fa", ["کپی لینک تلگرام", "سرور و درگاه", "در یک خط", "رمز جدید", "آدرس در لینک", "باز کردن در تلگرام", "نمایش کد QR"])):
            self.assertEqual(page('return ["cl.copy_tg", "cl.sx_server", "cl.sx_url", "cl.sx_new", "cl.link_host", "share.open_tg", "share.show_qr"].map((k) => t(k));', ivan(), lang=lang), want)


if __name__ == "__main__":
    unittest.main()

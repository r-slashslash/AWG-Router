"""Исправления проверки Я, чат 3в — окно и сроки клиента, скорость в списке (Я1а.05, 06, 13, Я6б.04, 05, 09, 10, Я0.01, Я11а.35) и сторожа
(Я13б.20, таблица «отметка, срок, лимит» из Я6б.16). Окно шлёт только то, что в нём поменяли, а панель остальное берёт, каким оно стало сейчас:
пока окно открыто, выход, «Блокировать» и срок меняют и с телефона, и ботом. Каждый тест красный без своего исправления."""
import copy
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import checks, limits, panel, system  # noqa: E402
from app.api import clients as api, routing as api_routing  # noqa: E402
from app.engine import tunnels  # noqa: E402
from app.traffic import Traffic  # noqa: E402
from app.web import HTTPError  # noqa: E402

import test_v127_router as tr  # noqa: E402
import test_v127_s31c as s31c  # noqa: E402
import test_v127_s32c as s32c  # noqa: E402
import test_v127_s32e as s32e  # noqa: E402
from node_page import page  # noqa: E402

Req, MK, GB, DAY = s32c.Req, s32c.MK, limits.GB, 86400
OFF = {"on": False, "skip": []}


class Server(s32c.Server):
    """Демо-панель с тремя серверами; правил и записей клиентов — только свои."""

    def setUp(self):
        super().setUp()

        def fn(st):
            st["routing"] = {"default": "direct", "rules": []}
            st["lists"] = [{"id": f"n{n}", "kind": "custom", "name": f"n{n}", "source": "192.0.2.0/24"} for n in (1, 2, 3)]
            st["clients"], st["limits"], st["groups"], st["devices"], st["await_first"] = {}, {}, {}, {}, {}
        panel.store.mutate(fn)
        p = mock.patch.object(api_routing, "forget_lists")
        p.start()
        self.addCleanup(p.stop)

    def poll(self):
        self.e.clients = self.e.srv.list_clients(self.e.target)

    def limit(self, who):
        return self.st()["limits"].get(who)

    def rules(self, *rules, **kw):
        panel.store.mutate(lambda st: st["routing"].update(rules=[copy.deepcopy(r) for r in rules], **kw))


# ================================================================================================ сторожа: Я13б.20
class KeysStayTest(Server):
    def test_a_second_device_leaves_the_links_of_others(self):
        """Второе устройство одного клиента — личные ссылки остальных по-прежнему их: по ссылке скачивают ключи (groups.rekey)."""
        a, b = (self.add(n)["public_key"] for n in ("Анна", "Борис"))
        link = {pk: next(t for t, s in self.st()["shares"].items() if s["pk"] == pk) for pk in (a, b)}
        api.put_client(Req({"note": "Борис"}), b)
        api.put_limits(Req({"quota_gb": 7}), b)
        cid = api.add_device(Req({"name": "ТВ", "proto": "awg"}), a)["client"]
        st = self.st()
        self.assertEqual({t: st["shares"][t]["pk"] for t in link.values()}, {link[a]: cid, link[b]: b})
        self.assertEqual((st["clients"][b]["note"], st["limits"][b]["quota"]), ("Борис", 7 * GB))
        self.assertEqual({who: api.share_info(t)["config"]["conf"] for who, t in link.items()},
                         {pk: self.e.srv.client_config(pk)["conf"] for pk in (a, b)})


class UsedTest(unittest.TestCase):
    """Сколько потрачено — число и тогда, когда трафика ещё не было: иначе каждый проход падал бы, и правила не менялись ни у кого."""

    def test_exit_and_rule(self):
        t = Traffic(os.path.join(tempfile.mkdtemp(), "traffic.json"))
        self.assertEqual((t.out_used("u1"), t.rule_used("r1")), (0, 0))
        t.outs["u1"] = {"total": [50, 60], "months": {MK: [3, 4], "2000-01": [47, 56]}}
        t.rules["r1"] = {"total": [50, 60], "months": {MK: [5, 6], "2000-01": [45, 54]}}
        t.rules["r2"] = {"total": [9, 9], "months": {"2000-01": [9, 9]}}            # начался месяц
        self.assertEqual((t.out_used("u1"), t.rule_used("r1"), t.rule_used("r2")), (7, 11, 0))


# =================================================================================== «отметка, срок, лимит, включён ли → что будет»
class LimitTableTest(Server):
    """Лимит клиента 1 ГБ, потрачено 2: кого включает «Сохранить», а кого нет."""

    def client(self, mark, on=False, spent=2, **kw):
        pk = self.add("Анна")["public_key"]
        self.spend(pk, spent * GB)
        if not on:
            self.e.srv.update_client(pk, enabled=False)
        self.poll()
        panel.store.mutate(lambda st: st["limits"].update({pk: {"expires": None, "quota": GB, "period": "month", "auto_off": mark, **kw}}))
        return pk

    def test_save(self):
        soon, past, q = int(time.time()) + DAY, int(time.time()) - DAY, "quota:" + MK
        for mark, was, save, want in (
                # кончился лимит
                (q, {}, {"quota_gb": 5}, (True, None)), (q, {}, {"quota_gb": None}, (True, None)), (q, {}, {"quota_gb": 1.5}, (False, q)), (q, {}, {"rate_down": 5}, (False, q)),
                (q, {}, {"quota_gb": 5, "period": "total"}, (True, None)), ("quota:total", {"period": "total"}, {"quota_gb": 5}, (True, None)),
                # кончился срок
                ("exp", {"expires": past, "quota": None}, {"expires": soon}, (True, None)), ("exp", {"expires": past, "quota": None}, {"expires": None}, (True, None)),
                ("exp", {"expires": past, "quota": None}, {"expires": past + 60}, (False, "exp")), ("exp", {"expires": past, "quota": None}, {"quota_gb": 50}, (False, "exp")),
                # включён (руками, а отметку проход ещё не снял) — включать нечего
                (q, {"on": True}, {"quota_gb": 5}, (True, q)), ("exp", {"on": True, "expires": past}, {"expires": soon}, (True, "exp")),
                # отключили руками — панель не включает никогда
                (None, {}, {"quota_gb": 5}, (False, None)), (None, {"expires": past}, {"expires": soon, "quota_gb": None}, (False, None))):
            with self.subTest(mark=mark, was=was, save=save):
                pk = self.client(mark, **was)
                on = api.put_limits(Req(save), pk)["enabled"]
                self.assertEqual((on or bool(was.get("on")), self.on(pk)[0], (self.limit(pk) or {}).get("auto_off")), (want[0], want[0], want[1]))
                self.assertFalse(on and was.get("on"))                      # «клиент снова включён» не говорится

    def test_what_is_saved(self):
        """Каждое поле — само по себе; пустая запись не остаётся."""
        soon = int(time.time()) + DAY
        pk = self.client(None, on=True, spent=0, quota_done=MK, quota_warned=MK)
        for body, want in (({"rate_up": 5}, {"quota": GB, "period": "month", "rate_up": 5.0, "quota_done": MK}), ({"period": "total"}, {"quota": GB, "period": "total", "quota_done": None}),
                           ({"expires": soon}, {"expires": soon, "period": "total", "rate_up": 5.0}), ({"quota_gb": ""}, {"quota": None, "expires": soon})):
            api.put_limits(Req(body), pk)
            L = self.limit(pk)
            self.assertEqual({k: L.get(k) for k in want}, want, body)
        api.put_limits(Req({"expires": None}), pk)
        self.assertEqual(self.limit(pk)["rate_up"], 5.0)
        api.put_limits(Req({"rate_up": None}), pk)
        self.assertIsNone(self.limit(pk))

    def test_the_pass(self):
        """limits.enforce: то же по своим отметкам. now — в этом месяце или в следующем (трафик там с нуля)."""
        now, q = time.time(), "quota:" + MK
        later = now + 32 * DAY
        for on, spent, L, at, want in (
                (True, 2, {"auto_off": q, "quota_done": MK}, now, (True, None)), (True, 2, {}, now, (False, q)), (True, 0, {}, now, (True, None)), (True, 2, {"quota_done": MK}, now, (True, None)),          # включили руками сверх лимита
                (True, 0, {"expires": now - 5}, now, (False, "exp")), (False, 2, {}, now, (False, None)),                                   # отключённый руками — не наш
                (False, 0, {"expires": now - 5}, now, (False, None)), (False, 2, {"auto_off": q, "quota_done": MK}, now, (False, q)),
                (False, 2, {"auto_off": q, "quota_done": MK}, later, (True, None)), (False, 2, {"auto_off": q, "expires": later - 5}, later, (False, q)),    # новый месяц, а срок кончился
                (False, 2, {"quota_done": MK}, later, (False, None)), (False, 0, {"auto_off": q}, now, (True, None)), (False, 2, {"auto_off": q, "quota": None}, now, (True, None)),
                (False, 0, {"auto_off": "exp", "expires": now + 5}, now, (True, None)), (False, 0, {"auto_off": "exp", "expires": now - 5}, now, (False, "exp"))):
            with self.subTest(on=on, spent=spent, L=L, later=at > now):
                pk = self.client(None, on=on, spent=spent, **L)
                with mock.patch.object(self.e.traffic, "used", lambda k, period, _s=spent, _a=at: 0 if _a > now else _s * GB):
                    limits.enforce(self.e, now=at)
                self.assertEqual((self.on(pk)[0], self.limit(pk).get("auto_off")), want)
                panel.store.mutate(lambda st, _k=pk: st["limits"].pop(_k))


# ================================================================================================ Я6б.04: сервер отказал посередине
class RefusedTest(Server):
    """Лимит подняли в миг, когда сервер перезапускается: он записан, а включит клиента проход."""

    def refuse(self, proto="awg"):
        """Сервер протокола отказывает на «Включить» — один раз."""
        t = self.e.target if proto == "awg" else self.wg
        real, left = type(t).sync, [1]

        def sync(me, sc):
            if me is t and left[0]:
                left[0] = 0
                raise system.SysError("Unable to retrieve current interface configuration")
            return real(me, sc)
        return mock.patch.object(type(t), "sync", sync)

    def passed(self):
        self.poll()
        limits.enforce(self.e)
        self.poll()
        self.e.srv.sync_devices()
        self.poll()

    def out(self, who, pk, body=None, **L):
        """Клиента отключил лимит (или то, что в L)."""
        api.put_limits(Req(body or {"quota_gb": 1}), who)
        self.spend(pk, 2 * GB)
        self.passed()
        panel.store.mutate(lambda st: st["limits"][who].update(L))

    def raised(self, who, body, proto="awg"):
        self.e.trigger.reset_mock()
        with self.refuse(proto):
            with self.assertRaises(HTTPError):
                api.put_limits(Req(body), who)
        self.e.trigger.assert_called()                                      # проход — сразу, а не через 10 с

    def test_one_device(self):
        for proto in ("awg", "wg"):
            pk = self.add("Анна", ("Анна", proto))["public_key"]
            self.out(pk, pk)
            self.assertEqual(self.on(pk), [False])
            self.raised(pk, {"quota_gb": 5}, proto)
            self.assertEqual((self.on(pk), self.limit(pk)["quota"], self.limit(pk)["auto_off"]), ([False], 5 * GB, "quota:" + MK))
            self.passed()
            self.assertEqual((self.on(pk), self.limit(pk)["auto_off"]), ([True], None), proto)

    def test_two_devices_on_one_server(self):
        """Отказал единственный сервер клиента: отметки «догнать» (late) нет ни у одного устройства."""
        r = self.add("Иван", ("Телефон", "awg"), ("Ноутбук", "awg"))
        cid, pks = r["client"], [d["public_key"] for d in r["devices"]]
        self.out(cid, pks[0])
        self.raised(cid, {"quota_gb": 5})
        self.assertEqual(self.on(*pks), [False] * 2)
        self.passed()
        self.assertEqual((self.on(*pks), self.limit(cid)["auto_off"]), ([True] * 2, None))

    def test_save_again_helps(self):
        pk = self.add("Анна")["public_key"]
        self.out(pk, pk)
        self.raised(pk, {"quota_gb": 5})
        self.assertTrue(api.put_limits(Req({"quota_gb": 5}), pk)["enabled"])
        self.assertEqual((self.on(pk), self.limit(pk)["auto_off"]), ([True], None))

    def test_expiry(self):
        pk = self.add("Анна")["public_key"]
        api.put_limits(Req({"expires": time.time() - 5}), pk)
        self.passed()
        self.assertEqual((self.on(pk), self.limit(pk)["auto_off"]), ([False], "exp"))
        self.raised(pk, {"expires": None})
        self.assertEqual(self.limit(pk)["auto_off"], "exp")
        self.passed()
        self.assertEqual((self.on(pk), self.limit(pk)["auto_off"]), ([True], None))

    def test_the_limit_is_counted_another_way(self):
        """Вместе с лимитом сменили и «за месяц» на «за всё время»: отметка — о новом счёте, по ней проход и включает."""
        for body, L in (({"period": "total", "quota_gb": 5}, {}), ({"period": "month", "quota_gb": 5}, {"period": "total", "auto_off": "quota:total"}), ({"quota_gb": None}, {})):
            pk = self.add("Анна")["public_key"]
            self.out(pk, pk, **L)
            self.raised(pk, body)
            self.events.clear()
            self.passed()
            self.assertEqual((self.on(pk), self.limit(pk)["auto_off"]), ([True], None), body)
            self.assertNotIn("ev.client_quota_reset", [m.key for m in self.events])        # «начался новый месяц» — неправда

    def test_switched_off_by_hand_stays_off(self):
        """Отказ, а потом отключили руками — проход не включает: отметка ушла."""
        pk = self.add("Анна")["public_key"]
        self.out(pk, pk)
        self.raised(pk, {"quota_gb": 5})
        api.set_client_enabled(pk, False)
        self.passed()
        self.assertEqual((self.on(pk), self.limit(pk)["auto_off"]), ([False], None))


# ================================================================================================ «поля нет — как было» у сервера
class PartOfItTest(Server):
    def test_limits(self):
        """Я6б.09: одна скорость — срок и лимит на месте, и лимит до байта."""
        soon, pk = int(time.time()) + 5 * DAY + 7, self.add("Анна")["public_key"]
        panel.store.mutate(lambda st: st["limits"].update({pk: {"expires": soon, "quota": 1234567891, "period": "total", "rate_up": 3.0, "auto_off": None, "quota_warned": "total"}}))
        api.put_limits(Req({"rate_down": 20}), pk)
        self.assertEqual({k: v for k, v in self.limit(pk).items() if v is not None},
                         {"expires": soon, "quota": 1234567891, "period": "total", "rate_up": 3.0, "rate_down": 20.0, "quota_warned": "total"})
        cid = api.add_device(Req({"name": "ТВ", "proto": "awg"}), pk)["client"]
        api.put_limits(Req({"rate_up": None}), pk)                          # ключ устройства — лимит клиента
        self.assertEqual((self.limit(cid)["expires"], self.limit(cid)["quota"], self.limit(cid).get("rate_up")), (soon, 1234567891, None))

    def test_true_is_not_a_number(self):
        pk = self.add("Анна")["public_key"]
        for k, key in (("rate_down", "err.rate"), ("rate_up", "err.rate"), ("quota_gb", "err.quota")):
            self.assertEqual(self.key(api.put_limits, Req({k: True}), pk), (key, k))
        self.assertIsNone(self.limit(pk))
        self.assertEqual([checks.rate(v) for v in (None, "", 0, "0.5", 7)], [None, None, None, 0.5, 7.0])

    def test_routing(self):
        """Я1а.06: одно «По умолчанию» — правила на месте; одни правила — «По умолчанию», балансировка и «блокировать» прежние."""
        r1, r2 = s32c.rule("r1", "n1", "block"), s32c.rule("r2", "n2", "up:uz1")
        bal = {"on": True, "skip": []}
        self.rules(r1, default="up:uz1", balance=bal, strict=True)
        with mock.patch.object(checks, "rules", side_effect=AssertionError("прежние правила не перепроверяются")):
            api_routing.put_routing(Req({"default": "block"}))
        r = self.st()["routing"]
        self.assertEqual((r["default"], r["rules"], r["balance"]["on"], r["strict"]), ("block", [r1], True, True))
        self.assertEqual([x["id"] for x in self.st()["lists"]], ["n1", "n2", "n3"])       # списки правил — тоже
        api_routing.put_routing(Req({"rules": [r1, r2]}))
        r = self.st()["routing"]
        self.assertEqual((r["default"], r["rules"], r["balance"]["on"], r["strict"]), ("block", [r1, r2], True, True))
        api_routing.put_routing(Req({"strict": False}))
        r = self.st()["routing"]
        self.assertEqual((r["default"], r["rules"], r["balance"]["on"], "strict" in r), ("block", [r1, r2], True, False))
        api_routing.put_routing(Req({"rules": []}))                         # пусто прислали — пусто и стало, и списки ушли
        self.assertEqual((self.st()["routing"]["rules"], [x["id"] for x in self.st()["lists"]]), ([], ["n3"]))
        self.assertEqual(self.key(api_routing.put_routing, Req({"default": None}))[0], "err.bad_outbound")

    def way(self, who):
        c = self.st()["clients"].get(who) or {}
        return {k: c.get(k) for k in ("outbound", "balance", "balance_fb", "rules_mode", "note") if c.get(k) is not None}, [r["id"] for r in c.get("rules") or []]

    def test_client(self):
        """Я1а.05: заметка, правила и выход клиента — каждое само по себе."""
        pk, own = self.add("Анна")["public_key"], [s32c.rule("r1", "n1", "up:uz1")]
        self.rules(s32c.rule("g1", "n1", "block"))                          # список — и в общем правиле: из правил клиента он уходит, а не удаляется
        api.put_client(Req({"note": "а"}), pk)
        self.assertEqual(self.way(pk), ({"outbound": "inherit", "rules_mode": "inherit", "note": "а"}, []))
        api.put_client(Req({"outbound": "block"}), pk)
        api.put_client(Req({"note": "б"}), pk)
        self.assertEqual(self.way(pk), ({"outbound": "block", "rules_mode": "inherit", "note": "б"}, []))
        api.put_client(Req({"rules_mode": "custom", "rules": own}), pk)
        with mock.patch.object(checks, "rules", side_effect=AssertionError("прежние правила не перепроверяются")):
            api.put_client(Req({"note": "в"}), pk)
        self.assertEqual(self.way(pk), ({"outbound": "block", "rules_mode": "custom", "note": "в"}, ["r1"]))
        api.put_client(Req({"balance": ["uz1"], "balance_fb": "direct"}), pk)
        bal = {"outbound": "up:uz1", "balance": ["uz1"], "balance_fb": "direct", "rules_mode": "custom", "note": "в"}
        self.assertEqual(self.way(pk), (bal, ["r1"]))
        api.put_client(Req({"note": ""}), pk)
        self.assertEqual(self.way(pk), ({**bal, "note": ""}, ["r1"]))
        api.put_client(Req({"balance_fb": "block"}), pk)
        self.assertEqual(self.way(pk)[0]["balance_fb"], "block")
        api.put_client(Req({"rules": []}), pk)
        self.assertEqual(self.way(pk), ({**bal, "note": "", "balance_fb": "block"}, []))
        api.put_client(Req({"outbound": "direct"}), pk)                     # выбрали один выход — балансировки больше нет
        self.assertEqual(self.way(pk), ({"outbound": "direct", "rules_mode": "custom", "note": ""}, []))
        api.put_client(Req({"rules": own, "note": "г"}), pk)
        api.put_client(Req({"rules_mode": "inherit"}), pk)                  # «как у всех» — свои правила не хранятся
        self.assertEqual(self.way(pk), ({"outbound": "direct", "rules_mode": "inherit", "note": "г"}, []))
        api.put_client(Req({"rules": own}), pk)                             # одни правила без «своих» — не о чем
        self.assertEqual(self.way(pk), ({"outbound": "direct", "rules_mode": "inherit", "note": "г"}, []))
        api.put_client(Req({"rules_mode": "custom", "outbound": "inherit", "note": ""}), pk)
        self.assertIn(pk, self.st()["clients"])                             # свои правила держат запись
        api.put_client(Req({"rules_mode": "inherit"}), pk)
        self.assertNotIn(pk, self.st()["clients"])
        self.assertEqual(self.key(api.put_client, Req({"rules_mode": None}), pk)[0], "err.bad_value")

    def test_the_old_way_is_not_checked_again(self):
        """Адреса, с которого шёл клиент, на сервере уже нет: заметка сохраняется, а не отвечает ошибкой о выходе."""
        pk = self.add("Анна")["public_key"]
        panel.store.mutate(lambda st: st["clients"].update({pk: {"outbound": "direct@198.51.100.77", "rules_mode": "inherit", "rules": [], "note": "", "name": "Анна"}}))
        api.put_client(Req({"note": "н"}), pk)
        self.assertEqual(self.way(pk), ({"outbound": "direct@198.51.100.77", "rules_mode": "inherit", "note": "н"}, []))

    def test_a_copy_says_everything(self):
        """В копии «поля нет» — «как у всех», как и прежде: прежней записи у неё нет."""
        self.assertEqual(checks.client_policy(self.st(), {"note": "n"}), {"outbound": "inherit", "rules_mode": "inherit", "rules": [], "note": "n"})

    def test_a_script_with_everything_as_before(self):
        pk = self.add("Анна")["public_key"]
        body = {"outbound": "up:uz1", "rules_mode": "custom", "rules": [s32c.rule("r1", "n1", "block")], "note": "n"}
        api.put_client(Req(body), pk)
        self.assertEqual({k: self.st()["clients"][pk][k] for k in body}, body)
        self.assertEqual(self.key(api.put_client, Req({"rules": [{"lists": []}]}), pk)[0], "err.rule_no_lists")


class MarksTest(Server):
    """Я1а.13: отметки «лимит исчерпан» — из состояния, а не из окна, открытого раньше."""

    def test_shared_and_own(self):
        r = {**s32c.rule("r1", "n1", "up:uz1"), "quota": GB, "quota_action": "block"}
        hit = {"quota_hit": MK, "quota_warned": MK}
        pk = self.add("Анна")["public_key"]

        def shared(new):
            api_routing.put_routing(Req({"rules": [new]}))
            return self.st()["routing"]["rules"][0]

        def own(new):
            api.put_client(Req({"rules_mode": "custom", "rules": [new]}), pk)
            return self.st()["clients"][pk]["rules"][0]
        old = {"quota_hit": "2000-01"}
        for save, place in ((shared, lambda st: st["routing"]["rules"]), (own, lambda st: st["clients"][pk]["rules"])):
            for was, sent, want in ((hit, r, hit),                                          # лимит кончился под открытым окном
                                    (hit, {**r, "comment": "x", "rate_down": 5}, hit), ({}, {**r, **old}, {}),        # новый месяц: отметка уже снята
                                    (hit, {**r, "quota": 2 * GB, **hit}, {}), (hit, {**r, "quota_action": "direct", **hit}, {}),      # лимит или действие другие — заново
                                    ({"quota_warned": MK}, {**r, **hit}, {"quota_warned": MK})):
                with self.subTest(save=save.__name__, was=was, sent=sent):
                    save(r)
                    panel.store.mutate(lambda st, _p=place, _w=was: (_p(st)[0].pop("quota_hit", None), _p(st)[0].pop("quota_warned", None), _p(st)[0].update(_w)))
                    self.assertEqual({k: v for k, v in save(sent).items() if k in hit}, want)
        # новое правило с чужой отметкой (копия общего) — без неё
        self.assertFalse(hit.keys() & own({**r, "id": "r9", **hit}).keys())


# ================================================================================================ Я6б.10
class FirstTimeTest(Server):
    def seen(self, pk):
        self.poll()
        for c in self.e.clients:
            if c["public_key"] == pk:
                c["live"] = {"handshake": time.time()}
        limits.first_seen(self.e)
        return [m.key for m in self.events if m.key == "ev.client_first"]

    def test_another_protocol_is_the_same_client(self):
        pk = self.add("Анна")["public_key"]
        self.assertEqual(len(self.seen(pk)), 1)
        self.assertEqual(len(self.seen(api.device_proto(Req({"proto": "wg"}), pk)["public_key"])), 1)

    def test_changed_before_the_first_time(self):
        """Сменили протокол, пока он ещё не подключался: известие — по новому ключу."""
        pk = self.add("Анна")["public_key"]
        new = api.device_proto(Req({"proto": "wg"}), pk)["public_key"]
        self.assertEqual(self.st()["await_first"].keys(), {new})
        self.assertEqual(len(self.seen(new)), 1)

    def test_a_new_device_is_told(self):
        pk = self.add("Анна")["public_key"]
        self.seen(pk)
        self.assertEqual(len(self.seen(api.add_device(Req({"name": "ТВ", "proto": "wg"}), pk)["public_key"])), 2)


# ================================================================================================ Я0.01, Я11а.35
class Srv(system.Target):
    """Сервер VPN, чьи счётчики растут на step байт за замер."""

    def __init__(self, key, step=1000):
        system.Target.__init__(self, key, 1, "x0", "/x", "1")
        self.pk, self.step, self.n, self.asked = key, step, 0, 0

    server = property(lambda self: self)

    def dump(self):
        self.asked += 1
        if self.step is None:
            raise system.SysError("no such device")
        self.n += self.step
        return {self.pk: {"rx": self.n, "tx": 2 * self.n}}


class SpeedTest(unittest.TestCase):
    def setUp(self):
        self.e, self.clock = tr.eng(), [1000.0]
        self.awg, self.wg = Srv("A"), Srv("W")
        self.awg.wg = self.wg
        self.e.target = self.awg
        p = mock.patch.object(tunnels.time, "time", lambda: self.clock[0])
        p.start()
        self.addCleanup(p.stop)

    def ask(self, secs=2.5):
        self.clock[0] += secs
        got = self.e.client_speeds()
        for _ in range(500):
            if not any(s["busy"] for s in self.e._cspeed.values()):
                break
            tunnels.time.sleep(0.01)
        return got

    def test_both_servers(self):
        self.assertEqual(self.ask(), {})
        self.assertEqual(self.ask(), {"A": [800, 400], "W": [800, 400]})
        self.ask(1)
        self.assertEqual((self.awg.asked, self.wg.asked), (2, 2))            # чаще CLIENT_SPEED_EVERY не спрашивается ни один

    def test_one_refuses_the_other_stays(self):
        for bad, good in ((self.awg, "W"), (self.wg, "A")):
            self.ask(), self.ask()
            bad.step, was = None, bad.step
            self.assertEqual(self.ask(), {good: [800, 400]})
            self.assertEqual(self.ask().keys(), {good})
            bad.step = was
            self.ask(30)
            self.ask()
            self.assertEqual(self.ask().keys(), {"A", "W"})

    def test_one_hangs(self):
        """Один завис — ответ ждёт его не дольше CLIENT_SPEED_WAIT, а скорость клиентов другого есть и дальше меряется."""
        self.ask(), self.ask()
        go, real, calls = threading.Event(), self.awg.dump, []
        self.addCleanup(go.set)
        self.awg.dump = lambda: calls.append(1) or go.wait(20) and real()
        with mock.patch.object(tunnels, "CLIENT_SPEED_WAIT", 0.2):
            t0 = time.monotonic()
            for _ in range(3):
                self.clock[0] += 2.5
                got = self.e.client_speeds()
                for _ in range(200):
                    if not self.e._cspeed["wg"]["busy"]:
                        break
                    tunnels.time.sleep(0.01)
            self.assertLess(time.monotonic() - t0, 5)
        self.assertEqual((got["W"], self.wg.asked, len(calls)), ([800, 400], 5, 1))       # зависшего второй раз не спрашивают

    def test_switched_off(self):
        self.ask(), self.ask()
        self.awg.wg = None                                                  # WireGuard выключили
        self.assertEqual(self.ask(), {"A": [800, 400]})
        self.awg.wg = self.wg
        for gone in (None, self.awg):                                       # сервера не стало совсем
            self.e.target, self.awg.exists = self.awg, True
            self.ask(), self.ask()
            self.assertEqual(self.ask().keys(), {"A", "W"})
            self.e.target, n = gone, self.awg.asked
            self.awg.exists = False
            self.assertEqual((self.ask(), self.awg.asked), ({}, n))

    def test_another_server_starts_over(self):
        """Счётчики другого сервера (контейнер сделан заново) с прежними не сравниваются."""
        self.ask()
        self.awg.wg = Srv("W", 5000)
        self.awg.wg.pid = 77
        self.assertEqual(self.ask(), {"A": [800, 400]})


class SpeedPlaceTest(unittest.TestCase):
    def test_every_vpn_device_has_its_speed(self):
        """Список: у клиента из устройств — сумма AmneziaWG и WireGuard."""
        s = s32e.ivan()
        s["speeds"] = {"Ka": [1_000_000, 0], "Kc": [2_000_000, 125_000]}
        got = page(s32e.TEXT + "fillSpeeds(); return $$('#cl-rows [data-speed]').map((e) => text(e));", s)
        self.assertIn("24", got[0])
        self.assertIn("1", got[0])


# ================================================================================================ окна: шлют только изменённое
def st(**kw):
    s = s31c.state(**kw)
    s.update(now=s32e.NOW, engine={}, target={"exists": True}, tag="1", version={"current": "1.27.0"}, panel={"access": "public"}, phase="ok", servers={}, speeds={})
    s["hosts"] = {"default": "203.0.113.5", "choices": [], "by_proto": {p: {"default": "203.0.113.5", "choices": []} for p in s31c.ALL}}
    return s


PUTS = 'LOG.filter((x) => x[0] === "PUT").map((x) => [x[1], x[2]])'


class RoutingTabTest(unittest.TestCase):
    """Я1а.05: «По умолчанию» сменили с телефона, пока на компьютере открыто окно правила или сама вкладка."""

    def run_(self, code, s, **kw):
        return page(s32e.TEXT + code, s, tab="routing", srv='if (m === "PUT" && u === "routing") { const { protos, ...top } = b; Object.assign(STATE.routing, top); for (const p in protos || {}) STATE.routing.protos[p] = protos[p]; STATE.tag += "+"; } return {};'.replace("b;", "body;"), **kw)

    def phone(self, change):
        return f"STATE.{change}; STATE.tag += 'p'; await refresh(true);"

    def test_rule_window(self):
        """Окно правила открыто, с телефона — «Германия»: «Сохранить» правило её не трогает, и вкладка показывает её, без «несохранённых изменений»."""
        s = st(default="direct", rules=[s31c.rule("r1", "block")])
        got = self.run_('openRoutingRule(0); ' + self.phone('routing.default = "up:u2"') + f'''set("#rw-name", "сайты"); await press("#rw-ok"); await wait(10);
          return [{PUTS}, STATE.routing.default, $("#g-default-awg").value, $("#savebar").hidden];''', s)
        self.assertEqual([[u, list(b)] for u, b in got[0]], [["routing", ["rules"]]])
        self.assertEqual(got[0][0][1]["rules"][0]["comment"], "сайты")
        self.assertEqual(got[1:], ["up:u2", "up:u2", True])

    def test_the_limit_to_the_byte(self):
        """Лимит правила вписан не круглым: другое поле окна его не округляет — иначе он «новый», и «исчерпан» пришло бы второй раз (Я1а.13)."""
        r = {**s31c.rule("r1", "block"), "quota": 1234567891, "quota_action": "block"}
        for code, want in (('set("#rw-name", "x");', {"quota": 1234567891}), ('set("#rw-quota", "2");', {"quota_gb": "2"}), ('set("#rw-quota", "");', {"quota_gb": None})):
            got = self.run_(f'openRoutingRule(0); {code} await press("#rw-ok"); return {PUTS}[0][1].rules[0];', st(default="direct", rules=[r]))
            self.assertEqual({k: got[k] for k in ("quota", "quota_gb") if k in got}, want)

    def test_only_what_was_touched(self):
        """«Сохранить» вкладки: сменили «блокировать» — «По умолчанию» с телефона остаётся; правил не шлёт — добавленное там не пропадёт."""
        s = st(default="direct", rules=[s31c.rule("r1", "block")])
        s["lists"][0]["kind"] = "domains"
        got = self.run_(self.phone('routing.default = "up:u2"') + f'''const c = $("#g-strict"); c.checked = true; c.fire("change"); const bar = $("#savebar").hidden; await press("#g-save"); await wait(10);
          return [bar, {PUTS}, STATE.routing.default, $("#savebar").hidden];''', s)
        self.assertEqual(got, [False, [["routing", {"strict": True}]], "up:u2", True])

    def test_the_tick_from_the_phone(self):
        """«Блокировать, если правила по сайтам не работают» поставили с телефона, а здесь сменили строку: галочка не снимается."""
        s = st(default="direct", rules=[s31c.rule("r1", "block")])
        s["lists"][0]["kind"] = "domains"
        got = self.run_(self.phone("routing.strict = true") + f'set("#g-default-awg", "up:u1"); await press("#g-save"); return {PUTS};', s)
        self.assertEqual(got, [["routing", {"default": "up:u1", "balance": OFF, "protos": {p: {"default": "direct", "balance": OFF} for p in ("wg", "socks")}}]])

    def test_rows(self):
        """Сменили строку WireGuard — запись AmneziaWG не шлётся; сменили AmneziaWG — WireGuard, шедший за ним, остаётся при своём."""
        s = st(default="direct", on=("awg", "wg"))
        for row, body in (("wg", {"protos": {"wg": {"default": "up:u1", "balance": OFF}}}),
                          ("awg", {"default": "up:u1", "balance": OFF, "protos": {"wg": {"default": "direct", "balance": OFF}}})):
            got = self.run_(f'set("#g-default-{row}", "up:u1"); await press("#g-save"); return {PUTS};', s)
            self.assertEqual(got, [["routing", body]])
        got = self.run_(self.phone('routing.default = "up:u2"') + f'set("#g-default-wg", "up:u1"); await press("#g-save"); return [{PUTS}, STATE.routing.default];', s)
        self.assertEqual(got, [[["routing", {"protos": {"wg": {"default": "up:u1", "balance": OFF}}}]], "up:u2"])

    def test_typed_row_survives_a_rule(self):
        """Строку сменили, но не сохранили, потом сохранили правило: строка — по-прежнему в черновике."""
        s = st(default="direct", rules=[s31c.rule("r1", "block")])
        got = self.run_(f'set("#g-default-awg", "up:u3"); await saveRules([]); await wait(10); return [{PUTS}, $("#g-default-awg").value, $("#savebar").hidden, routingDirty()];', s)
        self.assertEqual(got, [[["routing", {"rules": []}]], "up:u3", False, True])
        got = self.run_('set("#g-default-awg", "up:u3"); set("#g-default-awg", "direct"); return [$("#savebar").hidden, routingDirty()];', s)
        self.assertEqual(got, [True, False])


class ClientWindowTest(unittest.TestCase):
    WAY = {"outbound": "up:u1", "rules_mode": "custom", "rules": [s31c.rule("r1", "block")], "note": "n"}

    def save(self, code, policy=None, lim=None, tz=None, **kw):
        s = s32e.st([s32e.row("Ka", "Анна", policy=policy, limits=lim)], **kw)
        with mock.patch.dict(os.environ, {"TZ": tz or "UTC"}):
            return page(f'editClient("Ka", "manage"); {code}\nawait press("#c-save"); await wait(10); return {PUTS};', s, srv=s32e.CONF + "return {};")

    def test_only_the_changed(self):
        """Пока окно открыто, клиенту с телефона поставили «Блокировать»: имя, заметка, скорость и лимит окна его не трогают (Я1а.05)."""
        lim = {"expires": 1_801_000_123, "quota": 1234567891, "period": "month", "rate_down": 7}
        for code, want in (('set("#c-name", "Пётр");', [["users/Ka", {"name": "Пётр"}]]), ('set("#c-note", "з");', [["clients/Ka", {"who": "Ka", "note": "з"}]]),
                           ('set("#c-rd", "10");', [["limits/Ka", {"who": "Ka", "rate_down": "10"}]]), ('set("#c-ru", "3"); set("#c-rd", "");', [["limits/Ka", {"who": "Ka", "rate_down": None, "rate_up": "3"}]]),
                           ('set("#c-quota", "");', [["limits/Ka", {"who": "Ka", "quota_gb": None}]]), ('set("#c-period", "total");', [["limits/Ka", {"who": "Ka", "period": "total"}]]),
                           ('set("#c-out", "block");', [["clients/Ka", {"who": "Ka", "outbound": "block"}]]),
                           ('await press(\'#c-mode [data-v="inherit"]\');', [["clients/Ka", {"who": "Ka", "rules_mode": "inherit", "rules": []}]]), ("", [])):
            with self.subTest(code):
                self.assertEqual(self.save(code, self.WAY, lim), want)

    def test_own_rules(self):
        got = self.save('await press(\'#c-mode [data-v="custom"]\');')
        self.assertEqual(got, [["clients/Ka", {"who": "Ka", "rules_mode": "custom", "rules": []}]])
        got = self.save("""ruleWindow = (r, o) => o.ok({ id: "r9", lists: ["n1"], outbound: "block", enabled: true, comment: "" }, []); await press("#c-rule-add");""", self.WAY)
        self.assertEqual([(u, list(b), [r["id"] for r in b["rules"]]) for u, b in got], [("clients/Ka", ["who", "rules_mode", "rules"], ["r1", "r9"])])
        # переключили и вернули — ничего не поменяли
        self.assertEqual(self.save('await press(\'#c-mode [data-v="custom"]\'); await press(\'#c-mode [data-v="inherit"]\');'), [])

    def test_balancing(self):
        bal = {"outbound": "up:u2", "balance": ["u2", "u1"], "balance_fb": "direct"}
        self.assertEqual(self.save('set("#c-note", "з");', bal), [["clients/Ka", {"who": "Ka", "note": "з"}]])
        self.assertEqual(self.save('set("#c-bal-fb", "block");', bal), [["clients/Ka", {"who": "Ka", "outbound": "up:u1", "balance": ["u1", "u2"], "balance_fb": "block"}]])

    def test_expiry_set_by_the_bot(self):
        """Я6б.05: срок с точностью до секунды; другое поле — срок прежний, другой день — конец того дня по часам этого компьютера."""
        for tz, end in (("UTC", 0), ("Asia/Singapore", -8 * 3600), ("America/New_York", 5 * 3600)):
            lim = {"expires": 1_801_000_123}                                # 2027-01-26 23:22 UTC
            self.assertEqual(self.save('set("#c-rd", "10");', lim=lim, tz=tz), [["limits/Ka", {"who": "Ka", "rate_down": "10"}]])
            self.assertEqual(self.save('set("#c-exp", "2027-02-10");', lim=lim, tz=tz), [["limits/Ka", {"who": "Ka", "expires": 1_802_303_999 + end}]])
            self.assertEqual(self.save('set("#c-exp", "");', lim=lim, tz=tz), [["limits/Ka", {"who": "Ka", "expires": None}]])

    def test_expired_today_is_not_switched_on(self):
        """Срок кончился сегодня, клиента отключила панель, а владелец поправил ему скорость: до полуночи он не включается."""
        s = Server()
        s.setUp()
        self.addCleanup(s.doCleanups)
        pk = s.add("Анна")["public_key"]
        api.put_limits(Req({"expires": time.time() - 5}), pk)
        limits.enforce(s.e)
        s.poll()
        body = self.save('set("#c-rd", "10");', lim=limits.view(s.limit(pk)))[0][1]
        self.assertFalse(api.put_limits(Req({**body, "who": pk}), pk)["enabled"])
        self.assertEqual((s.on(pk), s.limit(pk)["auto_off"], s.limit(pk)["rate_down"]), ([False], "exp", 10.0))

    def test_a_list_made_and_not_used(self):
        """Список сделали в окне правила, а правило из черновика убрали: сохранили одну заметку — лишний список удаляется, как при закрытии."""
        code = """ruleWindow = (r, o) => (o.del ? o.del.fn() : o.ok({ id: "r9", lists: ["n9"], outbound: "block", enabled: true, comment: "" }, ["n9"]));
          editClient("Ka", "route"); set("#c-note", "з"); await press('#c-mode [data-v="custom"]'); await press("#c-rule-add");%s
          await press("#c-save"); await wait(20); return LOG.filter((x) => x[0] !== "GET").map((x) => [x[0], x[1], x[2] && (x[2].rules || []).length]);"""
        s = s32e.st([s32e.row("Ka", "Анна")])
        s["lists"].append({"id": "n9", "kind": "manual", "name": "n9", "count": 1})
        self.assertEqual(page(code % ' await press(\'#c-mode [data-v="inherit"]\');', s, srv=s32e.CONF + "return {};"), [["PUT", "clients/Ka", 0], ["DELETE", "lists/n9", None]])
        self.assertEqual(page(code % "", s, srv=s32e.CONF + "return {};"), [["PUT", "clients/Ka", 1]])


class ClientRulesTest(unittest.TestCase):
    OWN = {"rules_mode": "custom", "rules": [s31c.rule("r1", "direct"), s31c.rule("r2", "block")], "outbound": "up:u1", "note": "n"}

    def run_(self, code, policy=None):
        return page(s32e.TEXT + code + f"\nreturn {PUTS};", s32e.st([s32e.row("Ka", "Анна", policy=policy or self.OWN)]), srv="return {};", tab="routing")

    def test_only_the_rules_or_only_the_exit(self):
        """«Правила клиентов»: правка правила не возвращает клиенту выход, каким он был при открытии, и наоборот (Я1а.05)."""
        r1, r2 = self.OWN["rules"]
        self.assertEqual(self.run_("await saveClientRules(customClients()[0], { rules: customClients()[0].policy.rules.slice(1) });"),
                         [["clients/Ka", {"who": "Ka", "rules_mode": "custom", "rules": [r2]}]])
        self.assertEqual(self.run_('set("[data-cr-out]", "block"); await wait(5);'), [["clients/Ka", {"who": "Ka", "outbound": "block"}]])
        self.assertEqual(self.run_('const p = press("[data-cr-reset]"); await wait(5); await press(\'[data-ask="1"]\'); await p;'),
                         [["clients/Ka", {"who": "Ka", "rules_mode": "inherit", "rules": []}]])
        self.assertEqual(r1["id"], "r1")


class OtherPanelTest(unittest.TestCase):
    """Страница спала, а панель под ней вернули на прежний выпуск (или обновили): 1.26.0 поле, которого нет в запросе, стирает — страницу загрузить заново."""

    def run_(self, code, version="1.27.0"):
        s = st()
        s["version"] = {"current": version}
        return page('let n = 0; location.reload = () => { n++; }; ' + code + " return n;", s)

    def test_reloads_once(self):
        go = 'STATE.version = { current: "1.26.0" }; STATE.tag = "2"; await refresh(true);'
        self.assertEqual(self.run_("await refresh(true); STATE.tag = '1b'; await refresh(true);"), 0)
        self.assertEqual(self.run_(go), 1)
        self.assertEqual(self.run_(go + " STATE.tag = '3'; await refresh(true);"), 1)         # остались на странице — не спрашивать каждые 5 секунд
        self.assertEqual(self.run_('openModal("x", "<p>x</p>"); ' + go), 1)                  # и под открытым окном: «Сохранить» — в нём
        # обновляет сама панель — страницу ведёт followUpdate: со своим «обновлено до …»
        self.assertEqual(self.run_('setUpdating("1.28.0"); ' + go.replace("1.26.0", "1.28.0") + ' if (sessionStorage.getItem("awgr.updated") !== "1.28.0") n = -1;'), 1)


if __name__ == "__main__":
    unittest.main()

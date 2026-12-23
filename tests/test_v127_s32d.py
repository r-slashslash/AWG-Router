"""1.27.0, этап 3.2, часть 3б: клиент из нескольких устройств (#88) в движке — один выход балансировки и одна скорость на все устройства,
«кто больше всех» по правилу — по людям; своя балансировка клиента (#93, app/clbal.py): выходы и «Если все выходы недоступны» вместо
одного выхода, прежний выпуск — одним из них, не мимо. Каждая защита — тестом, который краснеет при её поломке."""
import copy
import json
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_v127_s32c as sc  # noqa: E402  — DATA_DIR и панель в демо
from app import balance, checks, clbal, config, nftgen, panel, shaping, srcaddr, store, tcread, tgbot  # noqa: E402
from app.api import addrs as api_addrs, backup, clients as api, exits as api_exits, routing as api_routing, state as api_state, telegram as api_tg  # noqa: E402
from app.engine import routes, share, spare, split  # noqa: E402
from app.traffic import Traffic, month_key  # noqa: E402
from app.web import HTTPError  # noqa: E402

import test_v127_backup as tb  # noqa: E402
import test_v127_p3 as p3  # noqa: E402
import test_v127_s31b as sb  # noqa: E402

ROOT = sc.ROOT
Req, CID, K = sb.Req, sc.CID, sc.K
ON = {"on": True, "skip": []}
MB = 125_000
MK = month_key()


class Engines(unittest.TestCase):
    """Настоящий Engine без цели; Иван — телефон a5 (AmneziaWG), роутер w5 (WireGuard), браузер s5 (SOCKS5)."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.file = os.path.join(d.name, "balance.json")
        p = mock.patch.object(routes, "BALANCE_FILE", self.file)
        p.start()
        self.addCleanup(p.stop)

    def state(self, devs=("a5", "w5", "s5"), cp=None, **kw):
        st = sb.state(kw.pop("default", "direct"), **kw)
        if devs:
            st["groups"], st["devices"] = {CID: {"name": "Иван"}}, {k: {"of": CID} for k in devs}
            if cp:
                st["clients"][CID] = cp
        return st

    def engine(self, **states):
        e = sb.engine()
        for uid, s in states.items():
            e.health[uid] = {"healthy": s == "up", "state": s}
        return e

    def saved(self):
        with open(self.file, encoding="utf-8") as f:
            return json.load(f)

    def own(self, *ids, fb="block", **kw):
        return {"outbound": "up:" + ids[0], "balance": list(ids), "balance_fb": fb, "rules_mode": "inherit", "rules": [], "note": "", **kw}


# ============================================================================================ один выход на клиента
class OneExitTest(Engines):
    def test_all_devices_by_one_exit(self):
        """a5, w5 и s5 — один человек: один выход, а не «каждому свой, лишь бы поровну»."""
        e, st = self.engine(), self.state(bal=ON, rules=[sb.rule("rb", "n1", "up:u1", balance=["u1", "u2", "u3"], balance_fb="block")])
        e._balance(st)
        for got in (e.bal, e.rbal_plan["rb"]):
            self.assertEqual(sorted(got), ["a5", "a6", "s5", "w5", "w6"])
            self.assertEqual(len({got[k] for k in ("a5", "w5", "s5")}), 1)
            self.assertEqual(len(set(got.values())), 3)                 # трое людей — на трёх выходах
        self.assertEqual({e.default_out(st, k) for k in ("a5", "w5", "s5")}, {"up:" + e.bal["a5"]})
        self.assertEqual({e.rule_out(st, st["routing"]["rules"][0], k)[0] for k in ("a5", "w5", "s5")}, {"up:" + e.rbal_plan["rb"]["a5"]})
        self.assertEqual(sorted(e.balancer.assign), sorted(["a6", CID, "w6"]))

    def test_the_traffic_of_the_devices_together(self):
        e, st = self.engine(), self.state(bal=ON)
        self.assertEqual(e.by_client(st, {("u1", "a5"): [1, 2], ("u1", "w5"): [10, 20], ("u2", "w5"): [5, 5], ("u1", "a6"): [7, 7], ("u1", None): [3, 3]}),
                         {("u1", CID): [11, 22], ("u2", CID): [5, 5], ("u1", "a6"): [7, 7], ("u1", None): [3, 3]})
        same = {("u1", "a5"): [1, 2]}
        self.assertIs(e.by_client(self.state(()), same), same)          # таких клиентов нет — ничего не пересчитывать

    def test_the_pass_feeds_by_client(self):
        with mock.patch.object(panel.engine, "by_client", return_value={}) as by, mock.patch.object(panel.engine.traffic, "take_recent", return_value={"x": 1}):
            panel.engine.reconcile()
        self.assertEqual([c.args[1] for c in by.call_args_list if c.args[1] == {"x": 1}], [{"x": 1}])

    def test_rule_speed_is_the_clients(self):
        """Правило: скорость клиента — сумма его устройств; по ней решается, кого переносить."""
        e, st = self.engine(), self.state(bal=None, rules=[sb.rule("rb", "n1", "up:u1", balance=["u1", "u2"], balance_fb="block")])
        with mock.patch.object(routes, "clock", return_value=100.0):
            e._balance(st)
        uid = e.rbal_plan["rb"]["a5"]
        e.traffic.take_recent_rules = lambda: {("rb", "a5"): [0, 1000], ("rb", "s5"): [0, 3000], ("zz", "a5"): [0, 9]}
        with mock.patch.object(routes, "clock", return_value=110.0):
            e._balance(st)
        self.assertEqual(list(e.rbal["rb"].client_avg), [(CID, uid)])
        self.assertAlmostEqual(e.rbal["rb"].client_avg[(CID, uid)][1], 400 * (1 - 2.718281828 ** (-10 / 300)), 2)

    def test_second_device_keeps_the_exit(self):
        """Был один телефон — добавили роутер: сайты видят прежний адрес, а не новый."""
        one = self.state((), bal=ON)
        for uid in ("u1", "u2", "u3"):
            e = self.engine()
            e._balance(one)
            e.balancer.assign["a5"] = uid
            e._balance(one)
            e._balance(self.state(bal=ON))
            self.assertEqual({e.bal[k] for k in ("a5", "w5", "s5")}, {uid})

    def test_the_first_device_decides(self):
        """«Из клиентов»: роутер w5 был отдельным клиентом на другом выходе — становится устройством Ивана, а не наоборот, в каком бы
        порядке серверы ни отдавали список."""
        for order in (("a5", "w5"), ("w5", "a5")):
            e, one = self.engine(), self.state((), bal=ON)
            e._balance(one)
            e.balancer.assign.update(a5="u1", w5="u3")
            e._balance(one)
            e.clients = sorted(e.clients, key=lambda c: (c["public_key"] not in order, order.index(c["public_key"]) if c["public_key"] in order else 0))
            e._balance(self.state(("a5", "w5"), bal=ON))
            self.assertEqual({e.bal[k] for k in ("a5", "w5")}, {"u1"})

    def test_left_with_one_or_detached(self):
        """Осталось одно устройство — выход прежний; отделённое — на том же, где было."""
        for left in ((), ("w5", "s5")):
            e = self.engine()
            e._balance(self.state(bal=ON))
            e.balancer.assign[CID] = "u3"
            e._balance(self.state(bal=ON))
            e._balance(self.state(left, bal=ON))
            self.assertEqual({e.bal[k] for k in ("a5", "w5", "s5")}, {"u3"}, left)

    def test_over_a_restart_of_the_panel(self):
        """Кто на каком выходе, записано по устройствам: пока панели не было, клиент мог стать другим (копия, прежний выпуск)."""
        r = sb.rule("own", "n1", "up:u1", balance=["u1", "u2", "u3"], balance_fb="block")
        cp = {"outbound": "inherit", "rules_mode": "custom", "rules": [r]}
        e, st = self.engine(), self.state(cp=cp, bal=ON)
        e._balance(st)
        e.balancer.assign[CID], e.rbal[f"{CID}|own"].assign[CID] = "u3", "u2"
        e._balance(st)
        self.assertEqual({k: self.saved()["default"][k] for k in ("a5", "w5", "s5")}, dict.fromkeys(("a5", "w5", "s5"), "u3"))
        self.assertEqual(self.saved()["rules"], {f"{k}|own": {k: "u2"} for k in ("a5", "w5", "s5")})
        self.assertNotIn(CID, json.dumps(self.saved()))
        self.assertNotIn("own", self.saved())                           # своих балансировок нет — файл, как был
        for devs in (("a5", "w5", "s5"), ("a5", "s5"), ()):
            n, st = self.engine(), self.state(devs, cp=cp, bal=ON)
            if not devs:
                st["clients"]["a5"] = cp
            n._balance(st)
            self.assertEqual(n.bal["a5"], "u3", devs)
            self.assertEqual(n.rbal_plan[f"{CID}|own" if devs else "a5|own"]["a5"], "u2", devs)

    def test_own_rule_keeps_its_exit_with_a_second_device(self):
        r = sb.rule("own", "n1", "up:u1", balance=["u1", "u2", "u3"], balance_fb="block")
        cp = {"outbound": "inherit", "rules_mode": "custom", "rules": [r]}
        for uid in ("u1", "u2", "u3"):
            e, one = self.engine(), self.state(())
            one["clients"]["a5"] = cp
            e._balance(one)
            e.rbal["a5|own"].assign["a5"] = uid
            e._balance(one)
            e._balance(self.state(cp=cp))
            self.assertEqual(set(e.rbal_plan[f"{CID}|own"].values()), {uid})

    def test_waiting_for_the_exit_and_a_new_device(self):
        """Панель перезапущена, ответил один выход; в эту секунду добавили устройство: клиент вернётся на свой."""
        e, one = self.engine(), self.state((), bal=ON)
        e._balance(one)
        e.balancer.assign["a5"] = "u3"
        e._balance(one)
        n = self.engine(u1="up", u2="connecting", u3="connecting")
        n._balance(one)
        n._balance(self.state(bal=ON))
        self.assertEqual({n.bal[k] for k in ("a5", "w5", "s5")}, {"u1"})
        for uid in ("u2", "u3"):
            n.health[uid] = {"healthy": True, "state": "up"}
        n._balance(self.state(bal=ON))
        self.assertEqual({n.bal[k] for k in ("a5", "w5", "s5")}, {"u3"})

    def test_averages_go_with_the_client(self):
        b = balance.Balancer()
        b.client_avg = {("a5", "u1"): [1.0, 5.0], (CID, "u1"): [2.0, 3.0], ("a6", "u1"): [9.0, 9.0]}
        b.moved = {"a5": 50.0, CID: 20.0}
        b.rename({"a5": CID, "w5": CID})
        self.assertEqual((b.client_avg, b.moved), ({(CID, "u1"): [3.0, 8.0], ("a6", "u1"): [9.0, 9.0]}, {CID: 50.0}))
        e, one, many = self.engine(), self.state((), bal=ON), self.state(bal=ON)
        e._balance(one)
        e.balancer.client_avg = {("a5", "u1"): [0.0, 7.0]}
        e._balance(many)
        self.assertEqual(e.balancer.client_avg, {(CID, "u1"): [0.0, 7.0]})
        e.clients = [c for c in e.clients if c["public_key"] != "a5"]   # телефон удалили, потом браузер — остался роутер
        e._balance(self.state(("w5", "s5"), bal=ON))
        e._balance(one)
        self.assertEqual(e.balancer.client_avg, {("w5", "u1"): [0.0, 7.0]})

    def test_the_first_device_is_gone(self):
        """Телефон — первое устройство — удалили, остался один роутер: среднее клиента — за роутером, а не за тем, кого нет."""
        e = self.engine()
        e._balance(self.state(("a5", "w5"), bal=ON))
        e.balancer.client_avg = {(CID, "u1"): [0.0, 7.0]}
        e.clients = [c for c in e.clients if c["public_key"] != "a5"]
        e._balance(self.state((), bal=ON))
        self.assertEqual(e.balancer.client_avg, {("w5", "u1"): [0.0, 7.0]})

    def test_every_balancing_knows_the_new_name(self):
        """Перенесённого только что не переносить снова и в правиле, и в балансировке другого протокола — хоть у него и появилось
        второе устройство."""
        r = [sb.rule("rb", "n1", "up:u1", balance=["u1", "u2"], balance_fb="block")]
        e, one = self.engine(), self.state((), wg=("block", ON), rules=r)
        e._balance(one)
        e.rbal["rb"].moved["w5"] = e._bals["wg"].moved["w5"] = 77.0
        e.rbal["rb"].client_avg = {("w5", "u1"): [0.0, 7e5]}
        e._balance(self.state(("w5", "s5"), wg=("block", ON), rules=r))
        self.assertEqual((e.rbal["rb"].moved, e._bals["wg"].moved, list(e.rbal["rb"].client_avg)), ({CID: 77.0}, {CID: 77.0}, [(CID, "u1")]))

    def test_only_who_goes_by_the_rule(self):
        """Свои правила клиента — копия общих с теми же id: его трафик по ним — не общего правила."""
        r = sb.rule("rb", "n1", "up:u1", balance=["u1", "u2"], balance_fb="block")
        e, st = self.engine(), self.state((), rules=[r])
        st["clients"]["a6"] = {"outbound": "inherit", "rules_mode": "custom", "rules": [copy.deepcopy(r)]}
        with mock.patch.object(routes, "clock", return_value=100.0):
            e._balance(st)
        e.traffic.take_recent_rules = lambda: {("rb", "a5"): [0, 1000], ("rb", "a6"): [0, 3000]}
        with mock.patch.object(routes, "clock", return_value=110.0):
            e._balance(st)
        self.assertEqual([k for k, _ in e.rbal["rb"].client_avg], ["a5"])
        self.assertEqual([k for k, _ in e.rbal["a6|rb"].client_avg], ["a6"])

    def test_move_is_said_by_the_name_of_the_client(self):
        e, st = self.engine(), self.state(bal=ON)
        e._balance(st)
        e.balancer.last_move = {"pk": CID, "from": "u1", "to": "u2"}
        e.event.reset_mock()
        e._balance(st)
        self.assertEqual(e.event.call_args.args[1].p["client"], "Иван")


class LeadTest(Engines):
    """У WireGuard своя балансировка: устройства клиента — под разными записями, а выход всё равно один."""

    def test_one_exit_when_both_have_it(self):
        for uid in ("u1", "u2", "u3"):
            e, st = self.engine(), self.state(bal=ON, wg=("direct", ON))
            e._balance(st)
            e.balancer.assign[CID] = uid
            e._balance(st)
            self.assertEqual({e.bal[k] for k in ("a5", "s5", "w5")}, {uid})
            self.assertNotIn(CID, e._bals["wg"].assign)                 # решает одна: вторая его не переносит и не считает ещё раз
            self.assertEqual(self.saved()["default"]["w5"], uid)

    def test_its_exit_is_not_there(self):
        e, st = self.engine(), self.state(bal={"on": True, "skip": ["u2", "u3"]}, wg=("direct", {"on": True, "skip": ["u1"]}))
        e._balance(st)
        self.assertEqual((e.bal["a5"], e.bal["w5"] in ("u2", "u3")), ("u1", True))

    def test_a_dead_exit_there(self):
        """Выход лёг у обеих — обе уводят одинаково; лёг весь набор AmneziaWG — роутер решает за себя."""
        e, st = self.engine(), self.state(bal=ON, wg=("direct", ON))
        e._balance(st)
        e.balancer.assign[CID] = "u1"
        e._balance(st)
        e.health["u1"] = {"healthy": False, "state": "stale"}
        e._balance(st)
        self.assertEqual(len({e.bal[k] for k in ("a5", "s5", "w5")}), 1)
        self.assertNotEqual(e.bal["a5"], "u1")
        e, st = self.engine(u1="stale"), self.state(bal={"on": True, "skip": ["u2", "u3"]}, wg=("direct", ON))
        e._balance(st)
        self.assertNotIn("a5", e.bal)
        self.assertIn(e.bal["w5"], ("u2", "u3"))

    def test_home_of_the_leader(self):
        """Панель перезапущена, ответил один: и у роутера записан выход, которого ждёт клиент."""
        e, st = self.engine(), self.state(bal=ON, wg=("direct", ON))
        e._balance(st)
        e.balancer.assign[CID] = "u3"
        e._balance(st)
        n = self.engine(u1="up", u2="connecting", u3="connecting")
        n._balance(st)
        self.assertEqual({n.bal[k] for k in ("a5", "w5")}, {"u1"})
        self.assertEqual({self.saved()["default"][k] for k in ("a5", "w5", "s5")}, {"u3"})


class CountTest(sc.Server):
    def test_people_not_devices(self):
        cid, (a, w, s) = self.ivan()
        b = self.add("Анна")["public_key"]
        st = self.st()
        self.assertEqual(api_state._counts(st, {a: "u1", w: "u1", s: "u1", b: "u1"}), {"u1": 2})
        self.assertEqual(api_state._counts(st, {a: "u1", w: "u2", b: "u2"}), {"u1": 1, "u2": 2})
        with mock.patch.object(self.e, "bal", {a: "uz1", w: "uz1", s: "uz1", b: "uz1"}), mock.patch.object(self.e, "rbal_plan", {"r": {a: "uz1", s: "uz1"}}):
            v = api_state._state_view()
        self.assertEqual(next(u for u in v["upstreams"] if u["id"] == "uz1")["bal_clients"], 2)
        self.assertEqual({p: x["clients"] for p, x in v["balance"]["protos"].items()}, {"awg": {"uz1": 2}, "wg": {"uz1": 1}, "socks": {"uz1": 1}})
        self.assertEqual(v["rule_balance"], {"r": {"uz1": 1}})

    def test_the_exit_of_a_rule_only_for_one_protocol(self):
        """Правило «только WireGuard»: выход клиента в нём видно и из окна, открытого по телефону."""
        cid, (a, w, s) = self.ivan()
        with mock.patch.object(self.e, "rbal_plan", {"r": {w: "uz1"}, "q": {a: "uz1"}, f"{cid}|z": {a: "uz1"}, "n": {}}):
            for who in (cid, a, s):
                self.assertEqual(api.rule_traffic(Req({}), who)["assign"], {"r": "uz1", "q": "uz1"})

    def test_top_of_a_rule_by_people(self):
        cid, (a, w, s) = self.ivan()
        b, c = self.add("Анна")["public_key"], self.add("Пётр")["public_key"]
        rows = {a: 40, w: 30, s: 5, cid: 20, b: 60, c: 500, "gone": 900}        # под номером — то, что потратило удалённое
        self.e.traffic.data = {k: {"total": [0, 0], "months": {}, "last": None, "by_rule": {MK: {"rx": [n, 1]}}} for k, n in rows.items()}
        panel.store.mutate(lambda st: st["clients"].__setitem__(c, {"outbound": "inherit", "rules_mode": "custom", "rules": []}))
        self.assertEqual(api_routing.rule_top(Req({}), "rx")["top"], [{"pk": cid, "name": "Иван", "rx": 95, "tx": 4}, {"pk": b, "name": "Анна", "rx": 60, "tx": 1}])

    def test_five_people_whoever_else_spent(self):
        """Свои правила — не общие: их хозяева не занимают мест в пятёрке."""
        t = Traffic(os.path.join(self.d, "t.json"))
        t.data = {f"k{i}": {"by_rule": {MK: {"rx": [100 - i, 0]}}} for i in range(12)}
        self.assertEqual([k for k, _ in t.rule_top("rx", of=lambda pk: None if int(pk[1:]) < 4 else pk)], ["k4", "k5", "k6", "k7", "k8"])
        self.assertEqual([k for k, _ in t.rule_top("rx")], ["k0", "k1", "k2", "k3", "k4"])


# ============================================================================================ своя балансировка клиента (#93)
class OwnBalanceTest(Engines):
    def st1(self, cp=None, **kw):
        st = self.state((), **kw)
        st["clients"]["a5"] = cp or self.own("u1", "u2")
        return st

    def test_the_exit_is_chosen(self):
        e, st = self.engine(), self.st1(cp=self.own("u3", "u2"))
        e._balance(st)
        self.assertIn(e.own_bal["a5"], ("u2", "u3"))
        self.assertEqual(e.bal, {})                                     # общая выключена — её клиентов нет
        self.assertEqual(e.default_out(st, "a5"), "up:" + e.own_bal["a5"])
        num = int(e.own_bal["a5"][1])
        gp, cps = e._policies(st)
        self.assertEqual(cps[sb.IPS["a5"]]["default"], nftgen.Sticky(num))
        self.assertIsInstance(cps[sb.IPS["a5"]]["default"], nftgen.Sticky)      # открытые соединения не переезжают
        self.assertEqual(e.sticky_nums(), {2, 3})
        self.assertEqual(e.default_out(st, "a6"), "direct")

    def test_not_one_of_the_general_balancing(self):
        e, st = self.engine(), self.st1(cp=self.own("u3"), bal=ON)
        e._balance(st)
        self.assertEqual((e.own_bal, "a5" in e.bal, e.default_out(st, "a5")), ({"a5": "u3"}, False, "up:u3"))
        self.assertNotIn("a5", e.balancer.assign)

    def test_the_settings_changed_before_the_pass(self):
        """Назначение прошлого прохода — не по новым настройкам: ни через выход, который убрали из балансировки, ни через удалённый."""
        e, st = self.engine(), self.st1(cp=self.own("u3"))
        e._balance(st)
        self.assertEqual(e.default_out(st, "a5"), "up:u3")
        st["clients"]["a5"] = self.own("u1", "u2")
        self.assertEqual(e.default_out(st, "a5"), "block")
        st["clients"]["a5"], st["upstreams"] = self.own("u3", "u2"), [u for u in st["upstreams"] if u["id"] != "u3"]
        self.assertEqual(e.default_out(st, "a5"), "block")

    def test_move_is_said(self):
        e, st = self.engine(), self.st1()
        e._balance(st)
        e._own_bals["a5"].last_move = {"pk": "a5", "from": "u1", "to": "u2"}
        e.event.reset_mock()
        e._balance(st)
        self.assertEqual([c.args[1].key for c in e.event.call_args_list], ["ev.balance_move"])

    def test_spread_among_people(self):
        """Два человека со своей балансировкой по одним и тем же выходам видят выбор друг друга."""
        e, st = self.engine(), self.st1()
        st["clients"]["a6"] = self.own("u1", "u2")
        e._balance(st)
        self.assertEqual(set(e.own_bal.values()), {"u1", "u2"})
        self.assertIs(e._own_bals["a5"].exits, e.balancer.exits)
        self.assertIs(e._own_bals["a5"].client_avg, e.balancer.client_avg)

    def test_one_for_all_devices(self):
        e, st = self.engine(), self.state(cp=self.own("u1", "u2", "u3"), wg="up:u3")
        e._balance(st)
        self.assertEqual((sorted(e.own_bal), len(set(e.own_bal.values()))), (["a5", "s5", "w5"], 1))
        gp, cps = e._policies(st)
        self.assertEqual(len({int(cps[sb.IPS[k]]["default"]) for k in ("a5", "w5", "s5")}), 1)

    def test_down_and_connecting(self):
        """Не работает ни один — её «Если все выходы недоступны»; пока хоть один подключается — блок, а не «Напрямую»."""
        for fb, eff in (("block", "block"), ("direct", "direct"), ("up:u3", 3)):
            st = self.st1(cp=self.own("u1", "u2", fb=fb))
            e = self.engine(u1="stale", u2="stale")
            e._balance(st)
            self.assertEqual((e.default_out(st, "a5"), e._policies(st)[1][sb.IPS["a5"]]["default"]), (fb, eff))
            e = self.engine(u1="stale", u2="connecting")
            e._balance(st)
            self.assertEqual(e.default_out(st, "a5"), "block")
            self.assertEqual(e.bal_wait(st), {2})                       # открытые соединения ждут свой выход

    def test_before_the_first_spread(self):
        """Правила до туннелей: распределения ещё нет — не «Напрямую»."""
        e, st = self.engine(), self.st1(cp=self.own("u1", fb="direct"))
        e.health.clear()
        self.assertEqual(e.default_out(st, "a5"), "block")

    def test_names_go_the_same_way(self):
        """DNS: выход закрыт сейчас — отказ, а не «Напрямую», как у клиента с «Блокировать» по настройке."""
        st = self.st1(cp=self.own("u1", "u2"))
        for e, want in ((self.engine(u1="stale"), {"mark": sb.M(2), "tcp": False}), (self.engine(u1="stale", u2="stale"), None),
                        (self.engine(u1="connecting", u2="stale"), None)):
            e._balance(st)
            self.assertEqual(e.dns_routes(st)[1].get(sb.IPS["a5"], "general"), want)
        st["clients"]["a5"] = {"outbound": "block"}                     # а так — его имена спрашиваются с сервера
        e = self.engine()
        e._balance(st)
        self.assertEqual(e.dns_routes(st)[1].get(sb.IPS["a5"], "general"), "general")

    def test_domain_rule_with_a_closed_exit_stays(self):
        """Клиент со своей балансировкой — не «По умолчанию — Блокировать»: лишнее правило по сайтам убирается, как у всех."""
        e = self.engine(u1="stale", u2="stale")
        st = self.st1(cp=self.own("u1", "u2"), rules=[sb.rule("d", "d1", "up:u1")])
        e._balance(st)
        self.assertEqual(e._policies(st)[1][sb.IPS["a5"]]["domain"], [])

    def test_over_a_restart(self):
        e, st = self.engine(), self.state(cp=self.own("u1", "u2", "u3"))
        e._balance(st)
        e._own_bals[CID].assign[CID] = "u2"
        e._balance(st)
        self.assertEqual(self.saved()["own"], dict.fromkeys(("a5", "s5", "w5"), "u2"))
        n = self.engine(u1="up", u2="connecting", u3="up")
        n._balance(st)
        self.assertNotEqual(set(n.own_bal.values()), {"u2"})
        self.assertEqual(set(self.saved()["own"].values()), {"u2"})
        n.health["u2"] = {"healthy": True, "state": "up"}
        n._balance(st)
        self.assertEqual(set(n.own_bal.values()), {"u2"})
        one = self.state(())
        one["clients"]["a5"] = self.own("u1", "u2", "u3")
        m = self.engine()
        m._balance(one)
        self.assertEqual(m.own_bal, {"a5": "u2"})                       # остался один телефон — выход прежний

    def test_the_way_changes_only_by_hand(self):
        e, st = self.engine(), self.st1()
        e.trigger = mock.Mock()
        e._balance(st)
        e.own_bal["a5"] = "u2"                                          # перенесла балансировка
        self.assertFalse(e.note_change(st, copy.deepcopy(st)))
        for cp in (self.own("u1"), self.own("u1", "u2", fb="direct"), {"outbound": "up:u1"}, {"outbound": "inherit"}):
            new = copy.deepcopy(st)
            new["clients"]["a5"] = cp
            e._drops = {}
            self.assertTrue(e.note_change(st, new), cp)
            self.assertEqual(list(e._drops), [sb.IPS["a5"]])
        paths = e.paths(st)[sb.IPS["a5"]]["default"]
        self.assertEqual(paths, "bal:u1,u2|block")

    def test_monthly_limit_of_an_exit(self):
        """Кончился лимит выхода: соединения через него закрываются по самому выходу — кто на нём, в настройках не видно."""
        e, st = self.engine(), self.st1()
        e.trigger = mock.Mock()
        e.limit_reached(st, exits={"u1": "block"})
        self.assertIn("up:u1", e._drops)

    def test_an_exit_fell(self):
        """Выход лёг, клиента увела балансировка: дорога — «через балансировку», и открытые соединения через лёгший закрываются."""
        e, st = self.engine(), self.st1()
        e._balance(st)
        ways, _ = e._roads_now(st)
        self.assertTrue(e._client_roads(st, e.clients[0], ways)["default"].startswith("bal"))
        e.sox_runs = lambda: {}
        e._queue_drops = mock.Mock()
        e._handler_drops(st, {sb.M(1)}, set())
        self.assertEqual(e._queue_drops.call_args.args[2], ["u1"])
        e._queue_drops.reset_mock()
        e._handler_drops(st, {sb.M(3)}, set())                          # u3 ни в одной балансировке
        e._queue_drops.assert_not_called()

    def test_route_check(self):
        for states, key in (({}, "tr.balance"), ({"u1": "stale", "u2": "stale"}, "tr.balance_down")):
            e, st = self.engine(**states), self.st1()
            e._balance(st)
            e.store = mock.Mock(snapshot=lambda st=st: st)
            r = e.trace("a5", "8.8.8.8")
            self.assertEqual((r["steps"][-1].key, r["result"]), (key, "up:" + e.own_bal["a5"] if e.own_bal else "block"))

    def test_nobody_has_it(self):
        e = self.engine()
        e._balance(self.state(()))
        self.assertEqual((e.own_bal, e.own_nums, e._own_bals), ({}, set(), {}))
        self.assertFalse(os.path.exists(self.file))


class OwnBalanceStateTest(unittest.TestCase):
    """Поля в записи клиента: проверка, ссылки на выход, адреса, диск и прежний выпуск."""

    def st(self, *ids, fb="block", **ups):
        st = sc.two()
        st["upstreams"].append({"id": "u3", "num": 3, "name": "x3", "enabled": True, "fallback": "block", "config": "socks5://198.51.100.3:1080"})
        for u in st["upstreams"]:
            u.update(ups.get(u["id"], {}))
        st["clients"][K[2]] = {"outbound": "up:" + ids[0], "balance": list(ids), "balance_fb": fb, "rules_mode": "inherit", "rules": [], "note": "", "name": "Анна"}
        return st

    def test_one_check(self):
        st = self.st("u1")
        got = checks.client_policy(st, {"outbound": "inherit", "balance": ["u2", "u1", "u2"], "balance_fb": "direct"})
        self.assertEqual({k: got[k] for k in ("outbound", "balance", "balance_fb")}, {"outbound": "up:u2", "balance": ["u2", "u1"], "balance_fb": "direct"})
        self.assertEqual(checks.client_policy(st, {"outbound": "up:u1", "balance": ["u1"]})["balance_fb"], "block")
        for empty in (None, [], ""):
            self.assertEqual(checks.client_policy(st, {"outbound": "up:u1", "balance": empty, "balance_fb": "direct"}),
                             {"outbound": "up:u1", "rules_mode": "inherit", "rules": [], "note": ""})
        for body, f in (({"balance": ["gone"]}, "balance"), ({"balance": "u1"}, "balance"), ({"balance": [5]}, "balance"),
                        ({"balance": ["u1"], "balance_fb": "up:gone"}, "balance_fb"), ({"balance": ["u1"], "balance_fb": "inherit"}, "balance_fb"),
                        ({"balance": ["u1"] * (config.MAX_UPSTREAMS + 1)}, "balance")):
            with self.assertRaises(HTTPError) as c:
                checks.client_policy(st, body)
            self.assertEqual(c.exception.field, f)

    def test_rules_as_before(self):
        st = self.st("u1")
        r = checks.rules(st, [{"id": "r1", "lists": ["n1"], "outbound": "direct", "balance": ["u2", "u1"], "balance_fb": "direct"}])[0]
        self.assertEqual((r["outbound"], r["balance"], r["balance_fb"]), ("up:u2", ["u2", "u1"], "direct"))
        with self.assertRaises(HTTPError) as c:
            checks.rules(st, [{"lists": ["n1"], "outbound": "direct"}, {"lists": ["n1"], "outbound": "direct", "balance": ["u1"], "balance_fb": "x"}])
        self.assertEqual(c.exception.field, "rule_balance_fb_1")

    def test_references(self):
        st = self.st("u1", "u2", fb="up:u3")
        refs = lambda uid: [m.p["client"] for m in store.Store.outbound_refs(st, "up:" + uid) if m.key == "ref.client"]  # noqa: E731
        self.assertEqual([refs(u) for u in ("u1", "u2", "u3")], [["Иван", "Анна"], ["Анна"], ["Анна"]])
        for target, new, want in (("up:u1", "up:u3", (["u3", "u2"], "up:u3", "up:u3")), ("up:u1", "direct", (["u2"], "up:u2", "up:u3")),
                                  ("up:u2", "up:u1", (["u1"], "up:u1", "up:u3")), ("up:u3", "block", (["u1", "u2"], "up:u1", "block"))):
            s = copy.deepcopy(st)
            store.Store.replace_outbound(s, target, new)
            c = s["clients"][K[2]]
            self.assertEqual((c["balance"], c["outbound"], c["balance_fb"]), want, (target, new))
        s = self.st("u1")
        store.Store.replace_outbound(s, "up:u1", "block")
        self.assertEqual(clbal.drop(s["clients"][K[2]]), s["clients"][K[2]])       # выходов не осталось — просто выход, который выбрали
        self.assertEqual(s["clients"][K[2]]["outbound"], "block")

    def test_direct_address_of_the_fallback(self):
        st = self.st("u1", fb="direct@198.51.100.7")
        st["settings"]["out_hosts"] = ["198.51.100.7"]
        self.assertIn(("client_fb:" + K[2], "ra.p_client_fb"), [(k, m.key) for k, _, _, m in srcaddr.places(st)])
        self.assertEqual(srcaddr.place_protos(st, "client_fb:" + K[2], {K[2]: "wg"}.get), ["wg"])
        self.assertEqual(srcaddr.place_protos(st, "client:" + K[2], lambda pk: "wg"), ["wg"])
        d = sc.disk(st)["clients"][K[2]]
        self.assertEqual((d["balance_fb"], d["balance_fb_src"]), ("direct", "198.51.100.7"))
        self.assertEqual(sc.back(sc.disk(st)), st)
        st["settings"]["out_hosts"] = []                                # адрес убрали — основной
        srcaddr.normalize(st)
        self.assertEqual(st["clients"][K[2]]["balance_fb"], "direct")

    REV = "[Interface]\nPrivateKey = " + "a" * 42 + "A=\nAddress = 10.98.6.2/32\nListenPort = 51936\n\n[Peer]\nPublicKey = " + "b" * 42 + "E=\nAllowedIPs = 0.0.0.0/0\n"

    def test_the_exit_for_the_previous_release(self):
        """1.26.0 ведёт одним выходом: включённым и таким, чей собственный резерв не уведёт «Напрямую»."""
        for ids, fb, ups, want in ((("u1", "u2"), "block", {}, "up:u1"),
                                   (("u1", "u2"), "block", {"u1": {"enabled": False}}, "up:u2"),
                                   (("u1", "u2"), "block", {"u1": {"fallback": "direct"}}, "up:u2"),
                                   (("u1", "u2"), "block", {"u1": {"fallback": "up:u3"}, "u3": {"fallback": "direct"}}, "up:u2"),
                                   (("u1", "u2"), "block", {"u1": {"fallback": "up:u3"}, "u3": {"fallback": "up:u1"}}, "up:u1"),
                                   (("u1", "u2"), "direct", {"u1": {"fallback": "direct"}}, "up:u1"),
                                   (("u1", "u2"), "block", {"u1": {"fallback": "direct"}, "u2": {"fallback": "direct"}}, "up:u1"),
                                   (("u1", "u2"), "block", {"u1": {"config": self.REV}}, "up:u2"),
                                   (("u1",), "block", {"u1": {"config": self.REV}}, "up:u1"),
                                   (("u1", "u2"), "up:u3", {"u1": {"enabled": False}, "u2": {"enabled": False}}, "up:u3")):
            st = self.st(*ids, fb=fb, **ups)
            d = sc.disk(st)
            self.assertEqual(d["clients"][K[2]]["outbound"], want, (ids, fb, ups))
            self.assertEqual(sc.back(d), st, (ids, fb, ups))

    def test_nothing_new_without_it(self):
        st = sc.two()
        self.assertIs(clbal.to_disk(st), st)
        self.assertFalse(clbal.marked(st))
        st = self.st("u1", "u2")
        self.assertIs(clbal.to_disk(st), st)                            # первый и годится — переписывать нечего
        self.assertTrue(clbal.marked(st))

    def test_deleted_there(self):
        """В 1.26.0 удалили выход: из балансировки уходит он один, замена — на его месте, ссылок в никуда нет."""
        def gone(uid, out=None, *ids, fb="block"):
            d = sc.disk(self.st(*(ids or ("u1", "u2")), fb=fb))
            d["upstreams"] = [u for u in d["upstreams"] if u["id"] not in uid.split()]
            if out:
                d["clients"][K[2]]["outbound"] = out
            c = sc.back(d)["clients"][K[2]]
            return c["outbound"], c.get("balance"), c.get("balance_fb")
        self.assertEqual(gone("u1", "up:u3"), ("up:u3", ["u3", "u2"], "block"))
        self.assertEqual(gone("u1", "up:u2"), ("up:u2", ["u2"], "block"))
        self.assertEqual(gone("u1 u2", "up:u3"), ("up:u3", ["u3"], "block"))        # удалили оба, замена одна — и в списке она одна
        self.assertEqual(gone("u1", "direct"), ("up:u2", ["u2"], "block"))
        self.assertEqual(gone("u2"), ("up:u1", ["u1"], "block"))
        self.assertEqual(gone("u1", "direct", "u1"), ("direct", None, None))        # не осталось — то, что выбрали там
        self.assertEqual(gone("u1", "block", "u1"), ("block", None, None))
        self.assertEqual(gone("u3", None, fb="up:u3"), ("up:u1", ["u1", "u2"], "block"))
        self.assertEqual(gone("u1", "up:u3", fb="up:u3"), ("up:u2", ["u2"], "up:u3"))      # выходы стояли на резерве — это не замена

    def test_broken_by_hand(self):
        st = self.st("u1", "u2")
        for v in (5, "u1", {"u1": 1}, [5]):
            d = sc.disk(st)
            d["clients"][K[2]]["balance"] = v
            c = sc.back(d)["clients"][K[2]]
            self.assertIsNone(clbal.ids(c))
            self.assertEqual(c["outbound"], "up:u1")                    # выход — один из её же
        d = sc.disk(st)
        d["clients"][K[2]].pop("balance_fb")
        self.assertEqual(sc.back(d)["clients"][K[2]]["balance_fb"], "block")

    def test_client_of_devices(self):
        """И в общей записи клиента из устройств: удалённый там выход уходит, а клиент остаётся целым."""
        st = self.st("u1")
        st["clients"][CID] = {**self.st("u1", "u2", "u3")["clients"][K[2]], "name": "Иван"}
        d = sc.disk(st)
        self.assertEqual({d["clients"][k]["outbound"] for k in K[:2]}, {"up:u1"})
        self.assertEqual(sc.back(d), st)
        d["upstreams"] = [u for u in d["upstreams"] if u["id"] != "u2"]
        got = sc.back(d)
        self.assertEqual((sorted(got["devices"]), got["clients"][CID]["balance"]), (sorted(K[:2]), ["u1", "u3"]))
        st["upstreams"][0]["enabled"] = False                           # на диске — не первый: клиент всё равно не распадается
        d = sc.disk(st)
        self.assertEqual({d["clients"][k]["outbound"] for k in K[:2]}, {"up:u2"})
        self.assertEqual(sc.back(d), st)


class OwnBalancePrevTest(tb.Base):
    """Настоящий 1.26.0 (AWGR_PREV_SRC): файл, удалённый там выход, копия — туда и обратно."""

    DRIVER = """
import json, sys
sys.path.insert(0, sys.argv[1])
from unittest import mock
from app import lists, panel
from app.api import backup, clients, exits
R = lambda b: type("R", (), {"json": lambda s, *a: b})()
A, B, C = sys.argv[2:5]
with mock.patch.object(lists, "_fetch", side_effect=OSError("offline")):
    st = panel.store.snapshot()
    ways = {k: panel.engine.policy_for(st, k)["default"] for k in (A, B, C)}
    exits.del_upstream(R({"replace": "up:u3"}), "u1")
    clients.put_client(R({"outbound": "up:u2", "rules_mode": "inherit"}), C)
    print(json.dumps({"ways": ways, "backup": backup.make_backup()}))
"""

    def src(self):
        src = os.environ.get("AWGR_PREV_SRC")
        if not src:
            if os.environ.get("AWGR_TEST_PREV") == "1":
                self.fail("AWGR_PREV_SRC is not set: the previous release's code is needed")
            self.skipTest("AWGR_PREV_SRC: the previous release's code (git archive v<previous>)")
        return os.path.abspath(src)

    def test_forward_back_and_forward(self):
        src, d = self.src(), tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        st = sc.two()
        for k in ("groups", "devices"):
            st.pop(k)
        st["lists"], st["limits"], st["shares"] = [], {}, {}
        st["upstreams"] = [{"id": f"u{n}", "num": n, "name": f"x{n}", "enabled": n != 1, "fallback": "direct" if n == 1 else "block",
                            "config": f"socks5://198.51.100.{n}:1080"} for n in (1, 2, 3)]
        own = lambda *ids: {"outbound": "up:" + ids[0], "balance": list(ids), "balance_fb": "block", "rules_mode": "inherit", "rules": [], "note": "", "name": "x"}  # noqa: E731
        st["clients"] = {K[0]: own("u1", "u2"), K[1]: own("u1"), K[2]: own("u3", "u2")}
        p = os.path.join(d, "state.json")
        store.Store(p).mutate(lambda s: (s.clear(), s.update(copy.deepcopy(st))))
        r = subprocess.run([sys.executable, "-c", self.DRIVER, src, *K[:3]], capture_output=True, text=True, cwd=d, timeout=120,
                           env={**os.environ, "DATA_DIR": d, "DRY_RUN": "1", "PANEL_PASSWORD": "prev-test", "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertEqual(r.returncode, 0, r.stderr[-3000:])
        out = json.loads(r.stdout.strip().splitlines()[-1])
        # u1 выключен, его резерв «Напрямую» — там клиент идёт рабочим u2; включённых нет — резервом балансировки
        self.assertEqual(out["ways"], {K[0]: "up:u2", K[1]: "block", K[2]: "up:u3"})
        got = store.Store(p).snapshot()["clients"]
        want = {K[0]: ("up:u2", ["u2"]), K[1]: ("block", None), K[2]: ("up:u2", None)}
        self.assertEqual({k: (got[k]["outbound"], got[k].get("balance")) for k in K[:3]}, want)
        # копия, снятая там: удалённого выхода в ней нет, а балансировка — ещё с ним; восстановиться она должна
        cl = backup.clean_backup_state(out["backup"]["state"])["clients"]
        self.assertEqual({k: (cl[k]["outbound"], cl[k].get("balance")) for k in K[:3]}, want)

    def test_backup_carries_and_checks(self):
        st = OwnBalanceStateTest().st("u2", "u1", fb="direct")
        st["upstreams"][1]["enabled"] = False
        st["lists"], st["clients"][CID]["rules_mode"], st["clients"][CID]["rules"] = [], "inherit", []
        b = {"state": sc.disk(st)}
        self.assertEqual(b["state"]["clients"][K[2]]["outbound"], "up:u1")
        c = backup.clean_backup_state(b["state"])["clients"][K[2]]
        self.assertEqual((c["outbound"], c["balance"], c["balance_fb"]), ("up:u2", ["u2", "u1"], "direct"))
        for k, v in (("balance", 5), ("balance", [7]), ("balance_fb", "nowhere")):
            bad = copy.deepcopy(b["state"])
            bad["clients"][K[2]][k] = v
            with self.assertRaises(HTTPError) as e:
                backup.clean_backup_state(bad)
            self.assertEqual(e.exception.detail.key, "err.backup_field")


class OwnBalanceApiTest(sc.Server):
    def setUp(self):
        super().setUp()
        panel.store.mutate(lambda st: st["upstreams"].append({"id": "uz2", "num": store.Store.free_num(st), "name": "Z2", "enabled": True, "fallback": "block",
                                                              "config": "socks5://198.51.100.2:1080"}))

    def put(self, who, **body):
        return api.put_client(Req({"outbound": "inherit", **body}), who)

    def test_saved_shown_and_cleared(self):
        cid, (a, w, s) = self.ivan()
        r = self.put(w, balance=["uz2", "uz1"], balance_fb="direct")
        self.assertTrue(r["reconnect"])
        want = {"outbound": "up:uz2", "balance": ["uz2", "uz1"], "balance_fb": "direct"}
        self.assertEqual({k: self.st()["clients"][cid][k] for k in want}, want)
        rows = {c["public_key"]: c["policy"] for c in api_state._state_view()["clients"]}
        for pk in (a, w, s):
            self.assertEqual({k: rows[pk][k] for k in want}, want)
        self.assertEqual(self.put(a, balance=["uz1", "uz2"], balance_fb="direct"), {"ok": True, "reconnect": True})
        self.put(a, outbound="up:uz1")
        self.assertEqual(clbal.ids(self.st()["clients"][cid]), None)
        self.assertNotIn("balance_fb", self.st()["clients"][cid])
        b = self.add("Анна")["public_key"]
        self.assertNotIn("balance", next(c["policy"] for c in api_state._state_view()["clients"] if c["public_key"] == b))

    def test_new_device_waits_for_its_rules(self):
        """Своя балансировка — свой выход: новое устройство до правил шло бы по «По умолчанию» протокола."""
        cid, _ = self.ivan()
        self.put(cid, balance=["uz1", "uz2"])
        pk = api.add_device(Req({"name": "ТВ", "proto": "awg"}), cid)["public_key"]
        self.assertTrue(self.st()["devices"][pk]["wait"])
        self.assertEqual(self.on(pk), [False])

    def test_detached_takes_a_copy(self):
        cid, (a, w, s) = self.ivan()
        self.put(cid, balance=["uz1", "uz2"], balance_fb="up:uz1")
        api.detach_device(Req({}), w)
        self.assertEqual({k: self.st()["clients"][w][k] for k in clbal.KEYS}, {"balance": ["uz1", "uz2"], "balance_fb": "up:uz1"})

    def test_exit_deleted(self):
        cid, (a, w, s) = self.ivan()
        self.put(cid, balance=["uz1", "uz2"])
        with self.assertRaises(HTTPError) as c:
            api_exits.del_upstream(Req({}), "uz2")
        self.assertEqual(c.exception.detail.key, "err.upstream_in_use")
        api_exits.del_upstream(Req({"replace": "block"}), "uz2")
        self.assertEqual(self.st()["clients"][cid]["balance"], ["uz1"])

    def test_window_of_an_address(self):
        """«Адреса сервера»: «Напрямую» резерва — отдельное место, и с галочкой оно уходит с этого адреса."""
        pk = self.add("Анна")["public_key"]
        self.put(pk, balance=["uz1"], balance_fb="direct")
        panel.store.mutate(lambda st: st["settings"].update(out_hosts=["198.51.100.7"]))
        key = "client_fb:" + pk
        self.assertIn(key, [x["key"] for x in api_addrs.addr_places(Req({}))["direct"]])
        api_addrs.put_addr_out(Req({"addr": "198.51.100.7", "direct": [key], "exits": []}))
        self.assertEqual(self.st()["clients"][pk]["balance_fb"], "direct@198.51.100.7")

    def test_the_bot(self):
        """Карточка — «балансировка»; звёздочка — у неё, а не у первого из её выходов; другой выход из бота её выключает."""
        pk = self.add("Анна")["public_key"]
        self.put(pk, balance=["uz1", "uz2"])
        ops = api_tg.bot_ops
        with mock.patch.object(self.e, "own_bal", {pk: "uz2"}):
            self.assertTrue(ops.balanced(pk))
            b = tgbot.Bot.__new__(tgbot.Bot)
            b.ops, shown = ops, []
            b._client = lambda k: next(c for c in self.e.srv.list_clients(self.e.target) if c["public_key"] == k)
            b._show = lambda c, text, kb, msg: shown.append((text, json.dumps(kb, ensure_ascii=False)))
            b._exit_state = lambda u: "up"
            b._back = lambda c: []
            for lang in ("ru", "en", "zh", "fa"):
                b.show_client_out({"lang": lang}, pk, None)
                b.show_client({"lang": lang}, pk, None)
        for text, kb in shown[::2]:
            stars = [x for x in re.findall(r'"text": "([^"]*)"', kb) if "⭐" in x]
            self.assertEqual(len(stars), 1, kb)
            self.assertTrue(stars[0].startswith("⚖️"), stars)
            self.assertIn("Z2", text)
        self.assertIn("Z2 (балансировка)", shown[1][0])
        self.assertFalse(ops.balanced(self.add("Пётр")["public_key"]))
        ops.set_client_out(pk, "up:uz1")
        self.assertEqual(self.st()["clients"][pk], {"outbound": "up:uz1", "rules_mode": "inherit", "rules": [], "note": "", "name": "Анна"})


# ============================================================================================ скорость — одна на клиента
def way(cmds, ip):
    """Класс, в который фильтр ведёт адрес."""
    return [c.rsplit(":", 1)[1] for c in cmds if f" {ip}/32 " in c]


class TreeTest(unittest.TestCase):
    CL = {"10.8.1.2": {"down": 10, "of": CID}, "10.8.1.3": {"down": 7}, "10.8.1.9": {"down": 10, "of": CID}}

    def plan(self, router, total=None, wg=None, **on):
        a = {ip: {**c, "on": on.get("a", True)} if "of" in c else c for ip, c in self.CL.items()}
        gs = [{"dev": "awl" if router else "awg0", "ifb": "awgq0", "no": 0, "net": "10.8.1.0/24" if router else None, "total": total, "clients": a}]
        if wg is not None:
            gs.append({"dev": "awl" if router else "awgw0", "ifb": "awgq0" if router else "awgqw0", "no": 1, "net": "10.8.2.0/24" if router else None,
                       "total": wg, "clients": {"10.8.2.4": {"down": 10, "up": 3, "of": CID, "on": on.get("w", True)}}})
        return shaping.plan_groups(gs, [])

    def test_one_class_for_the_devices(self):
        for total in (None, {"down": 100}):
            cmds = self.plan(False, total)["roots"]["awg0"]
            self.assertEqual((way(cmds, "10.8.1.2"), way(cmds, "10.8.1.9")), (["100"], ["100"]), total)
            self.assertEqual(way(cmds, "10.8.1.3"), ["101"])
            self.assertEqual(len([c for c in cmds if c.startswith("class add") and "ceil 10000kbit" in c]), 1)
            self.assertEqual(len([c for c in cmds if "fq_codel" in c]), 3)
        share_ = [c for c in cmds if "classid 7a77:100 " in c][0]
        self.assertIn("rate 10000kbit ceil 10000kbit", share_)          # 100 на троих — двух клиентов и «остальных», а не на четверых
        cmds = self.plan(True, None, {})["roots"]["awl"]
        self.assertEqual((way(cmds, "10.8.1.2"), way(cmds, "10.8.1.9"), way(cmds, "10.8.2.4")), (["100"], ["100"], ["102"]))

    def test_who_is_shared(self):
        self.assertNotIn("split", self.plan(False))                     # все на одном протоколе: очередь одна, делить нечего
        for router in (False, True):
            rate, qs = self.plan(router, {"down": 40}, {"down": 8})["split"][CID, "down"]
            self.assertEqual((rate, [(q.dev, q.minor, q.ceil) for q in qs]),
                             (10, [("awl" if router else "awg0", 0x100, 10), ("awl" if router else "awgw0", 0x102 if router else 0x100, 8)]))
            self.assertEqual({q.parent for q in qs}, {"7a77:10", "7a77:11"} if router else {"7a77:1"})
        self.assertNotIn((CID, "up"), self.plan(True, None, {})["split"])       # отдача задана на одном — предел и так один
        self.assertNotIn("split", self.plan(True, None, {}, w=False))   # роутер отключён — его очередь пуста

    def test_without_such_clients_nothing_new(self):
        self.assertEqual(sorted(shaping.plan("awg0", {"down": 5}, {"10.8.1.2": {"down": 1}}, [])), ["ingress", "roots"])

    def test_change(self):
        q = shaping.Queue("awg0", "7a77:1", 0x100, 4.0, 10.0)
        self.assertEqual(shaping.change(q, 2.5).split(" burst")[0], "class change dev awg0 parent 7a77:1 classid 7a77:100 htb rate 2500kbit ceil 2500kbit")
        self.assertIn("rate 4000kbit ceil 7500kbit", shaping.change(q, 7.5))
        self.assertEqual(shaping.CLASS + q.minor, 0x7a770100)


class ShareTest(unittest.TestCase):
    """Доли: модель очередей — сколько прошло, не больше своей доли; ждут, когда хотелось больше."""

    def q(self, n, *tops):
        return [shaping.Queue(f"d{i}", "7a77:1", 0x100, 5.0, tops[i] if tops else 100.0) for i in range(n)]

    def run_(self, s, *asks):
        """asks — по взгляду: сколько хочет каждая (в долях предела). → [(прошло, доли)]"""
        out = []
        for ask in asks:
            use = [min(a, p) for a, p in zip(ask, s.part)]
            s.part = s.step(use, [a > p for a, p in zip(ask, s.part)], [q.ceil / s.rate for q in s.queues])
            out.append((use, s.part))
        return out

    def test_one_downloads_all_of_it(self):
        got = self.run_(split.Split(100, self.q(2)), *[(9, 0)] * 4)
        self.assertEqual(got[-1], ([1.0, 0.0], [1.0, share.FLOOR]))
        self.assertGreater(got[0][1][0], 0.8)                           # и уже через секунду — почти весь

    def test_the_second_one_gets_its_half(self):
        s = split.Split(100, self.q(2))
        self.run_(s, *[(9, 0)] * 4)
        got = self.run_(s, *[(9, 9)] * 3)
        self.assertEqual([round(x, 2) for x in got[1][1]], [0.5, 0.5])      # половина — через две секунды
        self.assertEqual([round(x, 2) for x in self.run_(s, *[(9, 0)] * 4)[-1][1]], [1.0, 0.04])

    def test_a_little_is_enough_for_one(self):
        got = self.run_(split.Split(100, self.q(2)), *[(9, 0.1)] * 8)
        self.assertEqual([round(x, 2) for x in got[-1][1]], [0.85, 0.15])
        self.assertEqual(got[-1], got[-2])                              # и доля не дёргается

    def test_three(self):
        got = self.run_(split.Split(100, self.q(3)), *[(9, 9, 9)] * 3, *[(9, 9, 0)] * 5)
        self.assertEqual([round(x, 2) for x in got[2][1]], [0.33] * 3)
        self.assertEqual([round(x, 2) for x in got[-1][1]], [0.5, 0.5, 0.04])

    def test_no_more_than_its_protocol_gives(self):
        """Общий предел WireGuard — 20 Мбит/с из ста: остальное — телефону, а не в запас."""
        got = self.run_(split.Split(100, self.q(2, 100.0, 20.0)), *[(9, 9)] * 5)
        self.assertEqual([round(x, 2) for x in got[-1][1]], [0.8, 0.2])
        s = split.Split(5, [q._replace(ceil=c) for q, c in zip(self.q(2), (5.0, 1.0))])       # и когда это меньше, чем оставляют молчащей
        self.assertEqual([round(x, 2) for x in self.run_(s, *[(9, 9)] * 5)[-1][1]], [0.8, 0.2])

    def test_never_over_the_limit(self):
        r = random.Random(7)
        for n in (2, 3):
            s, top = split.Split(100, self.q(n)), 1 + (n - 1) * share.FLOOR
            ask = [0] * n
            for i in range(4000):
                if i % 7 == 0:
                    ask = [r.choice((0, 0, .02, .1, .3, .6, 9)) for _ in range(n)]
                (use, part), = self.run_(s, ask)
                self.assertLessEqual(sum(part), top + 1e-9)
                self.assertTrue(all(share.FLOOR - 1e-9 <= p <= 1 for p in part), part)

    def test_a_pause_of_a_second(self):
        """Загрузка споткнулась на секунду — не начинать с крошек."""
        s = split.Split(100, self.q(2))
        self.run_(s, *[(9, 9)] * 3)
        self.assertGreater(self.run_(s, (9, 0))[-1][1][1], 0.1)
        self.assertEqual([round(x, 2) for x in self.run_(s, (9, 9))[-1][1]], [0.5, 0.5])

    def test_a_drop_is_not_a_queue(self):
        """В миг взгляда в очереди пакет, а через неё почти не идёт: держит не предел."""
        s = split.Split(100, self.q(2))
        self.assertEqual(s.step([0.5, 0.01], [True, True], [1, 1])[1], 0.125)

    def test_grows_step_by_step(self):
        """Начавший отбирает у качающего не половину сразу: вчетверо больше, чем было, — может, столько ему и хватит."""
        s = split.Split(100, self.q(2))
        s.part = [1.0, share.FLOOR]
        self.assertEqual([round(x, 2) for x in s.step([1.0, share.FLOOR], [True, True], [1, 1])], [0.84, 0.16])

    def test_a_small_limit(self):
        """Предел невелик: молчащей остаётся не крошка (LOW) — начавшее загрузку устройство ядро держало бы секундами за каждый склеенный
        пакет. То, что через неё идёт, вычитается у качающего: вместе — не больше предела."""
        for rate, low in ((1000, share.FLOOR), (20, 0.1), (5, 0.4), (1, 0.5)):
            s = split.Split(rate, [q._replace(ceil=float(rate)) for q in self.q(2)])
            self.assertEqual([round(x, 9) for x in self.run_(s, *[(9, 0)] * 6)[-1][1]], [1.0, low], rate)
            use, part = self.run_(s, *[(9, 0.09)] * 6)[-1]
            self.assertLessEqual(sum(use), 1.0 + 1e-9, rate)
            self.assertGreaterEqual(part[1], low, rate)
            self.assertEqual([round(x, 2) for x in self.run_(s, *[(9, 9)] * 2)[-1][1]], [0.5, 0.5], rate)
        self.assertEqual(split.Split(1, self.q(3)).low, 1 / 3)

    def test_what_nobody_takes(self):
        """Первый стих, второй начал: свободное — ему сразу; у кого общий предел протокола меньше — остаток другому."""
        s = split.Split(100, self.q(2))
        s.part = [1.0, share.FLOOR]
        self.assertEqual([round(x, 2) for x in s.step([0, share.FLOOR], [False, True], [1, 1])], [0.25, 0.75])
        s = split.Split(100, self.q(3))
        s.part = [share.FLOOR, share.FLOOR, 1.0]
        self.assertEqual([round(x, 2) for x in s.step([share.FLOOR] * 2 + [0], [True, True, False], [1, 0.2, 1])], [0.55, 0.2, 0.25])

    def test_a_trifle_is_not_a_change(self):
        s = split.Split(100, self.q(2))
        s.part = [0.86, 0.14]
        self.assertIs(s.step([0.86, 0.1], [True, False], [1, 1]), s.part)

    def test_silence_is_in_a_row(self):
        """Молчание считается подряд: после него первый же, кто качает, получает своё."""
        s = split.Split(100, self.q(2))
        self.run_(s, *[(0, 0)] * 3)
        self.assertGreater(self.run_(s, (9, 0))[-1][1][0], 0.8)

    def test_silence(self):
        s = split.Split(100, self.q(2))
        self.run_(s, *[(9, 0)] * 4)
        self.run_(s, *[(0, 0)] * (share.REST - 1))
        self.assertEqual(s.part, [1.0, share.FLOOR])
        self.run_(s, (0, 0))
        self.assertEqual(s.part, [0.5, 0.5])

    def test_look(self):
        s = split.Split(80, self.q(2))                                   # 80 Мбит/с — десять миллионов байт в секунду
        s.look(100.0, [(5, 0, 0), (7, 0, 0)])
        self.assertEqual(s.part, [0.5, 0.5])                            # сравнивать ещё не с чем
        s.look(101.0, [(5_000_005, 0, 1), (7, 0, 0)])                     # выбросили пакет — тоже «мало»
        self.assertEqual(s.part, [0.875, 0.125])
        s.look(102.0, [(10, 9, 9), (0, 9, 9)])                          # очередь сделана заново: счёт с нуля
        self.assertEqual(s.part, [0.875, 0.125])
        s.look(102.1, [(9_000_000, 9, 9), (0, 9, 9)])                     # два взгляда подряд
        self.assertEqual(s.part, [0.875, 0.125])

    def test_what_little_means(self):
        """Доли мало: занята вся — или пакеты ждут, или их выбросили. Нет ничего из этого — достаточно."""
        for a, b, grows in (((0, 0, 0), (3_000_000, 1, 0), True), ((0, 0, 0), (3_000_000, 0, 1), True), ((0, 0, 5), (4_900_000, 0, 5), True),
                            ((0, 0, 5), (3_000_000, 0, 5), False)):
            s = split.Split(80, self.q(2))
            s.look(100.0, [a, (0, 0, 0)])
            s.look(101.0, [b, (0, 0, 0)])
            self.assertEqual(s.part[0] > 0.5, grows, b)

    def test_one_queue_is_new(self):
        """Дерево одного протокола поставлено заново — счёт там с нуля: этот взгляд не сравнивать, а не «через первую не идёт»."""
        s = split.Split(80, self.q(2))
        s.look(100.0, [(9_000_000, 0, 0), (0, 0, 0)])
        s.look(101.0, [(4_000_000, 9, 0), (4_900_000, 9, 0)])
        self.assertEqual(s.part, [0.5, 0.5])
        s.look(102.0, [(4_000_000, 0, 0), (9_900_000, 9, 0)])
        self.assertEqual(s.part, [0.125, 0.875])

    def test_blind(self):
        """Ядро не отвечает: пополам — предел держится и так."""
        s = split.Split(100, self.q(2))
        self.run_(s, *[(9, 0)] * 4)
        for i in range(share.MISSES):
            self.assertEqual(s.part, [1.0, share.FLOOR])
            s.look(float(i), [(1, 0, 0), None])
        self.assertEqual(s.part, [0.5, 0.5])

    def test_the_same_queues_keep_their_shares(self):
        s = split.Split(100, self.q(2))
        self.run_(s, *[(9, 0)] * 4)
        s.seen = (1.0, [(1, 0, 0), (1, 0, 0)])
        n = split.Split(200, self.q(2), s)                               # предел сменили, очереди те же
        self.assertEqual((n.part, n.seen), ([1.0, share.FLOOR], s.seen))
        n = split.Split(100, self.q(3), s)                               # появился третий протокол: качающему половину не резать
        self.assertEqual((n.part, n.seen), ([1.0, share.FLOOR, share.FLOOR], None))
        self.assertEqual(split.Split(100, [shaping.Queue("x", "y", 1, 1, 1)] * 2, s).part, [0.5, 0.5])

    def test_ceil(self):
        s = split.Split(100, self.q(2, 100.0, 20.0))
        self.assertEqual([s.ceil(0), s.ceil(1)], [50.0, 20.0])


class RouterTc(p3.FakeHost):
    """Маршрутизатор: клиенты обоих протоколов — с одной связи; tc и ip отвечают, как ядро."""
    kind, key, iface, pid = "router", "r1", "eth1", 7

    def __init__(self):
        super().__init__(links=("eth1", "eth0"))

    def client_net(self):
        return p3.AN


class SpeedEngineTest(unittest.TestCase):
    """Проход и присмотр: что уходит в tc."""

    def setUp(self):
        self.e = p3.eng([{**c, "enabled": True} for c in p3.CLIENTS])
        self.addCleanup(setattr, config, "DRY_RUN", config.DRY_RUN)
        config.DRY_RUN = False
        self.t = RouterTc()
        self.batches = []
        real = self.e._tc_batch
        self.e._tc_batch = lambda t, name, cmds: self.batches.append((name, cmds)) or (None if name == "split" else real(t, name, cmds))
        self.rows = {}
        self.e._split_reader = lambda t: mock.Mock(stat=lambda dev, cid: self.rows.get((dev, cid)))

    def st(self, devs=("A1", "W1"), **L):
        st = p3.st(None, None, {CID if devs else "A1": {"rate_down": 100, **L}})
        if devs:
            st.update(groups={CID: {"name": "Иван"}}, devices={k: {"of": CID} for k in devs})
        return st

    def shares(self):
        return [re.search(r"classid 7a77:(\w+) .* ceil (\d+)kbit", c).groups() for n, cs in self.batches for c in cs if n == "split"]

    def look(self, now, a, w):
        dev = self.t.iface
        self.rows = {(dev, shaping.CLASS + 0x100): (a, 9, 0), (dev, shaping.CLASS + 0x101): (w, 0, 0)}
        with mock.patch.object(split.time, "monotonic", return_value=now):
            self.e._split_tick(self.t)

    def test_the_pass_and_the_watch(self):
        e = self.e
        e._sync_shaping(self.t, self.st())
        self.assertEqual(e.shape_state, {"state": "on"})
        self.assertEqual(self.shares(), [("100", "50000"), ("101", "50000")])     # ни мига с двумя полными пределами после прохода
        self.batches.clear()
        self.look(100, 0, 0)
        self.look(101, 50 * MB, 0)
        self.assertEqual(self.shares(), [("101", "12500"), ("100", "87500")])     # сперва убавить, потом прибавить
        self.batches.clear()
        e._sync_shaping(self.t, self.st())                              # тот же проход снова: ни деревьев, ни долей
        self.assertEqual(self.batches, [])
        self.look(102, 140 * MB, 0)
        self.assertEqual(self.shares(), [("101", "4000"), ("100", "100000")])     # взгляд прошлой секунды проход не стёр
        self.batches.clear()
        self.look(103, 240 * MB, 0)
        self.assertEqual(self.batches, [])                              # менять нечего — программа не запускается

    def test_a_new_tree_starts_whole(self):
        e = self.e
        e._sync_shaping(self.t, self.st())
        self.look(100, 0, 0), self.look(101, 50 * MB, 0)
        self.batches.clear()
        e._sync_shaping(self.t, self.st(rate_down=200))                  # предел сменили: дерево заново, доли прежние
        self.assertEqual([n for n, _ in self.batches], [self.t.iface, "split"])
        self.assertEqual(sorted(self.shares()), [("100", "175000"), ("101", "25000")])

    def test_a_neighbour_changed(self):
        """Дерево заново из-за предела соседа: в новом дереве классы — с полным пределом, доли ставятся ещё раз, хоть они и те же."""
        e, st = self.e, self.st()
        e._sync_shaping(self.t, st)
        self.batches.clear()
        st["limits"]["A2"] = {"rate_down": 3}
        self.assertIn("A2", [c["public_key"] for c in e.clients])
        e._sync_shaping(self.t, st)
        self.assertEqual([n for n, _ in self.batches], [self.t.iface, "split"])
        self.assertEqual({c for _, c in self.shares()}, {"50000"})
        self.assertEqual(len(self.shares()), 2)

    def test_the_server_is_not_running(self):
        e = self.e
        e._sync_shaping(self.t, self.st())
        self.batches.clear()
        del e._split_reader
        e._split_tick(None)
        self.assertEqual(self.batches, [])
        self.assertTrue(split.MU.acquire(blocking=False))
        split.MU.release()

    def test_nobody_to_share_with(self):
        """Устройство отключили — предел оставшегося снова целиком; клиент один — делить нечего."""
        e = self.e
        e._sync_shaping(self.t, self.st())
        self.batches.clear()
        next(c for c in e.clients if c["public_key"] == "W1")["enabled"] = False
        e._sync_shaping(self.t, self.st())
        self.assertEqual(self.shares(), [("100", "100000"), ("101", "100000")])
        self.assertEqual((e._splits, e._split_now), ({}, {}))
        self.batches.clear()
        self.look(100, 0, 0)
        e._sync_shaping(self.t, self.st())
        self.assertEqual(self.batches, [])
        e._sync_shaping(self.t, self.st(()))
        self.assertFalse([1 for n, _ in self.batches if n == "split"])

    def test_the_limit_is_gone(self):
        e = self.e
        e._sync_shaping(self.t, self.st())
        self.batches.clear()
        e._sync_shaping(self.t, self.st(rate_down=None))
        self.assertEqual((self.shares(), e._splits, e._split_now, e._shape), ([], {}, {}, {}))

    def test_the_tree_did_not_stand(self):
        """Очередь не встала — её классы не трогать."""
        e, real = self.e, self.e._tc_batch
        e._tc_batch = lambda t, name, cmds: "boom" if name == self.t.iface else real(t, name, cmds)
        e._sync_shaping(self.t, self.st())
        self.assertEqual((e.shape_state["state"], self.batches), ("error", []))
        self.look(100, 0, 0)
        self.assertEqual(self.batches, [])

    def test_refused(self):
        """tc отказал — доля не записана как стоящая, в журнал — один раз, следующий взгляд пробует снова."""
        e = self.e
        e._sync_shaping(self.t, self.st())
        now = dict(e._split_now)
        e._tc_batch = mock.Mock(return_value="no such class")
        with self.assertLogs("awgr.engine", "WARNING") as log:
            self.look(100, 0, 0), self.look(101, 50 * MB, 0), self.look(102, 50 * MB, 0)
        self.assertEqual((len(log.output), e._split_now, e._tc_batch.call_count), (1, now, 2))

    def test_cleared(self):
        e = self.e
        e._sync_shaping(self.t, self.st())
        e._clear_shaping(self.t)
        self.assertEqual((e._splits, e._split_now), ({}, {}))

    def test_the_watch_waits_for_the_pass(self):
        """Пока проход ставит очереди, доли не меняются; и наоборот."""
        e, st = self.e, self.st()
        e._sync_shaping(self.t, st)
        e._split_apply = mock.Mock()
        free, done = threading.Event(), threading.Event()

        def busy():
            with split.MU:
                done.set()
                free.wait(5)
        th = threading.Thread(target=busy)
        th.start()
        done.wait(5)
        self.look(100, 0, 0)
        e._split_apply.assert_not_called()
        free.set()
        th.join()
        self.look(101, 0, 0)
        e._split_apply.assert_called_once()
        for fn in (e._sync_shaping, e._clear_shaping):
            self.assertTrue(hasattr(fn, "__wrapped__"))

    def test_the_loop(self):
        """Раз в секунду — и когда правил с общим пределом нет; ошибка не останавливает присмотр."""
        e = self.e
        e._splits, e._share_full, e.target = {1: 1}, {}, self.t
        e.stop_ev = mock.Mock(wait=mock.Mock(side_effect=[False, False, True]))
        with mock.patch.object(e, "_split_tick", side_effect=[ValueError("x"), None]) as tick, self.assertLogs("awgr.engine", "ERROR"):
            e._watch_share()
        self.assertEqual(tick.call_count, 2)
        e.stop_ev.wait.side_effect, e._splits = [False, True], {}
        with mock.patch.object(e, "_split_tick") as tick:
            e._watch_share()
        tick.assert_not_called()
        e.stop_ev.wait.side_effect, e._splits, config.DRY_RUN = [False, True], {1: 1}, True     # демо: tc не запускать
        with mock.patch.object(e, "_split_tick") as tick:
            e._watch_share()
        tick.assert_not_called()

    def test_reader(self):
        e = self.e
        del e._split_reader
        a, b = mock.Mock(), mock.Mock()
        with mock.patch("app.engine.spare.sock_in", side_effect=[a, None, b]) as s, mock.patch.object(split.time, "monotonic", return_value=5.0) as now:
            r1 = e._split_reader(self.t)
            self.assertIs(e._split_reader(self.t), r1)
            other = RouterTc()
            other.key, other.pid = "new", 8                             # сеть сервера новая — и сокет новый
            self.assertIsNone(e._split_reader(other))
            a.close.assert_called_once()
            self.assertIsNone(e._split_reader(other))                   # не дали — не каждую секунду
            self.assertEqual(s.call_count, 2)
            now.return_value = 5.0 + share.AGAIN
            self.assertIsNotNone(e._split_reader(other))
        self.assertEqual(s.call_args_list[0].args, (7, split.socket.SOCK_RAW, 0, 0, split.socket.AF_NETLINK))


KERNEL = r'''
import fcntl, json, socket, struct, sys, threading, time
sys.path.insert(0, sys.argv[1])
from app import tcread
from app.nftread import _attr as A
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0); s.bind((0, 0)); s.settimeout(3)
def ask(kind, flags, body):
    s.send(struct.pack("=IHHII", 16 + len(body), kind, 5 | flags, 7, 0) + body)
    e = -struct.unpack_from("=i", s.recv(65536), 16)[0]
    if e: raise OSError(e, kind)
ifi = bytes(16); H = 0x7a770000
def pair(): ask(16, 0x600, ifi + A(3, b"d0\0") + A(18, A(1, b"veth") + A(2, A(1, ifi + A(3, b"d1\0")))))
def tcm(h, p): return struct.pack("=BxxxiIII", 0, socket.if_nametoindex("d0"), h, p, 0)
def cls(minor, mbit, flags):
    r = int(mbit * 125000); spec = struct.pack("=BBHhHI", 0, 1, 0, 0, 0, r); b = int(65536 / r * 1e9 / 64)
    ask(40, flags, tcm(H + minor, H) + A(1, b"htb\0") + A(2, A(1, spec + spec + struct.pack("=IIIII", b, b, 1514, 0, 0))))
def tree():
    ask(36, 0x600, tcm(H, 0xFFFFFFFF) + A(1, b"htb\0") + A(2, A(2, struct.pack("=IIIII", 3, 10, 2, 0, 0)))); cls(2, 8, 0x600); cls(3, 8, 0x600)
    c = socket.socket()
    fcntl.ioctl(c, 0x8916, struct.pack("16sH2s4s8s", b"d0", 2, b"\0\0", socket.inet_aton("10.1.1.1"), b""))
    for d in (b"d1", b"d0"): fcntl.ioctl(c, 0x8914, struct.pack("16sH14s", d, 0xC1, b""))
    c.close()
pair(); tree()
rd = tcread.Reader(socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0))
out = {"none": [rd.stat("d0", H + 9), rd.stat("nope", H + 2)], "idle": rd.stat("d0", H + 3)}
stop = []
def pump():
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.setblocking(False)
    while not stop:
        try: u.sendto(b"x" * 1200, ("10.1.1.9", 9))
        except OSError: time.sleep(.001)
threading.Thread(target=pump, daemon=True).start()
def rate():
    a, t = rd.stat("d0", H + 2), time.monotonic(); time.sleep(1); b = rd.stat("d0", H + 2)
    return (b[0] - a[0]) * 8 / (time.monotonic() - t) / 1e6
time.sleep(.3); out["was"] = rate(); out["waits"] = rd.stat("d0", H + 2)[1] > 0; cls(2, 2, 0); time.sleep(.2); out["now"] = rate()
stop.append(1); time.sleep(.1); ask(17, 0, ifi[:4] + struct.pack("=i", socket.if_nametoindex("d0")) + ifi[8:]); pair(); tree()
out["again"] = rd.stat("d0", H + 3)
print(json.dumps(out))
'''


@unittest.skipUnless(os.geteuid() == 0 and shutil.which("unshare"), "своя сеть — от root")
class KernelTest(unittest.TestCase):
    def test_counters_of_a_class(self):
        """Настоящий HTB: счётчики одного класса, другая скорость на ходу, интерфейс сделан заново."""
        r = subprocess.run(["unshare", "-n", sys.executable, "-c", KERNEL, os.path.abspath(ROOT)], capture_output=True, text=True, timeout=60)
        if r.returncode and "[Errno 95]" in r.stderr:
            self.skipTest("ядро без HTB или veth")
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        out = json.loads(r.stdout)
        self.assertEqual((out["none"], out["idle"], out["waits"], out["again"]), ([None, None], [0, 0, 0], True, [0, 0, 0]))
        self.assertAlmostEqual(out["was"], 8, delta=0.8)
        self.assertAlmostEqual(out["now"], 2, delta=0.4)


class ReaderTest(unittest.TestCase):
    def test_late_answer_is_not_taken(self):
        sk = mock.Mock()
        rd = tcread.Reader(sk)
        msg = lambda seq, kind, body: struct.pack("=IHHII", 16 + len(body), kind, 0, seq, 0) + body  # noqa: E731
        sk.recv.side_effect = [msg(7, 16, b"\1" * 16), msg(1, 16, b"\2" * 16)]
        self.assertEqual(rd._ask(18, 0, b""), b"\2" * 16)
        sk.recv.side_effect = TimeoutError
        self.assertIsNone(rd.stat("d0", 1))
        sk.recv.side_effect = [bytes(16)]                               # не разобрать — не читать его без конца
        with self.assertRaises(OSError):
            rd._ask(18, 0, b"")

    def test_a_socket_in_the_network_of_the_server(self):
        with mock.patch.object(spare.os, "setns", create=True) as ns:
            sk = spare.sock_in(os.getpid(), split.socket.SOCK_RAW, tcread.NETLINK_ROUTE, 0, split.socket.AF_NETLINK)
        self.addCleanup(sk.close)
        self.assertEqual((sk.family, ns.call_count), (split.socket.AF_NETLINK, 1))


if __name__ == "__main__":
    unittest.main()

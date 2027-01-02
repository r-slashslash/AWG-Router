"""Этап 3.1, часть 2б (#89, решения владельца 2026-12-16 и 2026-12-19): балансировка выходов.

- После запуска панели, перезагрузки и обрыва связи клиенты не собираются на выходе, который ответил первым, и возвращаются
  каждый на свой — выход помнит файл data/balance.json;
- «Ширина канала» выхода — загрузка и отдача, только для балансировки: поле, проверка, копия, вкладки;
- перенос — только когда каналу тесно (больше половины несколько минут), назначение — вместе с трафиком клиента;
- балансировки (основная, протоколов, в правилах) видят назначения друг друга сразу."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_api  # noqa: E402  — DATA_DIR и панель в демо
import test_v119  # noqa: E402
from app import balance, checks, panel  # noqa: E402
from app.api import backup, exits as api_exits, state as api_state  # noqa: E402
from app.engine import routes  # noqa: E402
from app.store import Store  # noqa: E402
from app.web import HTTPError  # noqa: E402

import test_v127_s31b as b31  # noqa: E402
import test_v127_s31c as c31  # noqa: E402

Req = test_v119.Req
MB = 1_000_000 / 8
KS = [f"k{i:02d}" for i in range(30)]


def ms(*ids, **w):
    """Рабочие выходы; w — ширина: число (обе стороны) или свои поля."""
    out = []
    for i in ids:
        x = w.get(i)
        out.append({"id": i, "up": None, "down": None, **(x if isinstance(x, dict) else {"width_down": x, "width_up": x} if x else {})})
    return out


def rates(bal, **exits):
    """Установившиеся скорости: выход={клиент: Мбит/с загрузки}."""
    bal.client_avg = {(k, e): [0.0, v * MB] for e, cl in exits.items() for k, v in cl.items()}
    bal.exits.avg = {e: [0.0, sum(cl.values()) * MB] for e, cl in exits.items()}
    bal.exits.extra.clear()


# ============================================================================================ расчёт
class StartTest(unittest.TestCase):
    """Выходы отвечают по одному."""

    def test_spread_again_as_exits_answer(self):
        """Стенд audit-tmp-31d: было 30–0–0 после перезагрузки и 15–15–0 после перезапуска панели."""
        b = balance.Balancer()
        self.assertEqual(Counter(b.plan(ms("a"), KS, 0, {"b", "c"}).values()), {"a": 30})        # без связи не сидят
        self.assertEqual(Counter(b.plan(ms("a", "b"), KS, 1, {"c"}).values()), {"a": 15, "b": 15})
        self.assertEqual(Counter(b.plan(ms("a", "b", "c"), KS, 2).values()), {"a": 10, "b": 10, "c": 10})
        self.assertEqual((b.wait, b._lent), ({}, {}))
        self.assertEqual(b.assign, balance.Balancer().plan(ms("a", "b", "c"), KS, 0))       # та же раскладка, что сразу на трёх

    def test_switched_on_is_not_temporary(self):
        """Балансировку включили, выходы работают: назначения сразу настоящие — перезапуск панели через минуту их не потеряет (стенд
        audit-tmp-31d: первые две минуты в файл не писалось ничего)."""
        b = balance.Balancer()
        b.plan([], [], 0)                                                   # выключена: ни выходов, ни клиентов
        got = b.plan(ms("a", "b", "c"), KS, 10)
        self.assertEqual((b.home(), b.wait), (got, {}))

    def test_first_exit_is_not_written_as_home(self):
        """Файла нет, ответил один: перезапустят в эту секунду — все на нём не останутся."""
        b = balance.Balancer()
        b.plan(ms("a"), KS, 0, {"b", "c"})
        self.assertEqual(b.home(), {})

    def home(self):
        """Раскладка, которой балансировщик сам не сделал бы."""
        return {k: "abc"[(i // 3) % 3] for i, k in enumerate(KS)}

    def test_everyone_back_to_his_exit(self):
        home = self.home()
        b = balance.Balancer()
        b.assign = dict(home)
        self.assertEqual(b.plan([], KS, 0, {"a", "b", "c"}), {})
        self.assertEqual(b.home(), home)                                   # записать в файл и в эту секунду — верно
        one = b.plan(ms("b"), KS, 0.5, {"a", "c"})
        self.assertEqual(set(one.values()), {"b"})
        self.assertEqual(b.home(), home)
        two = b.plan(ms("a", "b"), KS, 1, {"c"})
        self.assertEqual({k: two[k] for k in KS if home[k] != "c"}, {k: u for k, u in home.items() if u != "c"})
        self.assertEqual(Counter(two.values()), {"a": 15, "b": 15})        # ждущие «c» — поровну, а не все на первом
        self.assertEqual(b.plan(ms("a", "b", "c"), KS, 2), home)
        self.assertEqual((b.wait, b.moved), ({}, {}))

    def test_exit_that_never_answers(self):
        home = self.home()
        b = balance.Balancer()
        b.assign = dict(home)
        b.plan(ms("a", "b"), KS, 0, {"c"})
        got = b.plan(ms("a", "b"), KS, 31)                                  # 30 с прошли: выход лежит
        self.assertEqual({k for k in KS if got[k] != home[k]}, {k for k in KS if home[k] == "c"})
        self.assertEqual((Counter(got.values()), b.wait), ({"a": 15, "b": 15}, {}))
        self.assertEqual(b.plan(ms("a", "b", "c"), KS, 600), got)           # ожил — насильно не возвращать (#89)

    def test_restarted_exit_gets_its_clients_back(self):
        """Правка конфига выхода: туннель перезапущен, доли секунды «подключается»."""
        b = balance.Balancer()
        was = b.plan(ms("a", "b", "c"), KS, 0)
        rates(b, a={KS[0]: 8}, b={KS[1]: 8}, c={KS[2]: 8})
        for x in (*b.client_avg.values(), *b.exits.avg.values()):
            x[0] = 3 * MB                                                   # и отдача
        mid = b.plan(ms("a", "c"), KS, 1, {"b"})
        self.assertNotIn("b", mid.values())
        self.assertEqual(b.plan(ms("a", "b", "c"), KS, 1.5), was)
        for i in "abc":                                                     # временный трафик ни за кем не остался
            self.assertEqual([round(x / MB, 3) for x in b.exits.load(i)], [3, 8])

    def test_waiting_client_is_placed_by_his_own_traffic(self):
        """Перезапущены два выхода из трёх, один ответил: ждущего второй — по трафику через него (10 Мбит/с), а не по самому большому
        из его трафика (200 мимо балансировки)."""
        b = balance.Balancer()
        b.assign = {"k": "c"}
        rates(b, c={"k": 10}, direct={"k": 200}, b={"p": 300})
        m = ms("x", "a", "b", "c", x=10, a=100, b=1000, c=100)
        b.plan(m[:1], ["k"], 0, {"a", "b", "c"})
        self.assertEqual(b.plan(m[:3], ["k"], 1, {"c"})["k"], "a")

    def test_fall_while_another_connects(self):
        """Человек включил новый выход, он ещё подключается, и в ту же секунду упал работавший: когда тот оживёт, клиенты назад не
        возвращаются — выход не «подключался», а лежал."""
        b = balance.Balancer()
        was = b.plan(ms("a", "b"), KS, 0)
        got = b.plan(ms("a"), KS, 10, {"new"})
        self.assertEqual(set(got.values()), {"a"})
        self.assertEqual({b.wait[k] for k in KS if was[k] == "b"}, {None})

    def test_link_lost_to_everyone(self):
        """У сервера пропал интернет: лежат все выходы, встают по одному (уже не «подключается», а «снова работает»)."""
        b = balance.Balancer()
        b.assign = self.home()
        home = b.plan(ms("a", "b", "c"), KS, 0)
        self.assertEqual(b.plan([], KS, 200), {})
        b.plan([], KS, 210)
        b.plan(ms("c"), KS, 300)
        b.plan(ms("a", "c"), KS, 310)
        self.assertEqual(b.plan(ms("a", "b", "c"), KS, 320), home)

    def test_link_back_but_one_exit_stays_down(self):
        b = balance.Balancer()
        home = b.plan(ms("a", "b", "c"), KS, 0)
        b.plan([], KS, 200)
        b.plan(ms("a", "b"), KS, 300)
        got = b.plan(ms("a", "b"), KS, 300 + balance.SETTLE)
        self.assertEqual((b.wait, Counter(got.values())), ({}, {"a": 15, "b": 15}))
        later = b.plan(ms("a", "b", "c"), KS, 310 + balance.SETTLE)
        self.assertEqual(later, got)
        self.assertTrue(all(got[k] == home[k] for k in KS if home[k] != "c"))

    def test_failed_exit_of_a_working_set(self):
        """Выход упал, остальные работают: клиенты — по другим сразу и насовсем, остальных не трогать."""
        b = balance.Balancer()
        was = b.plan(ms("a", "b", "c"), KS, 0)
        got = b.plan(ms("a", "c"), KS, 200)
        self.assertEqual(Counter(got.values()), {"a": 15, "c": 15})
        self.assertTrue(all(got[k] == was[k] for k in KS if was[k] != "b"))
        self.assertEqual(b.plan(ms("a", "b", "c"), KS, 400), got)

    def test_client_of_a_failed_exit_is_not_moved_again_at_once(self):
        b = balance.Balancer()
        b.assign = {"p": "x", "q": "x"}
        rates(b, x={"p": 30, "q": 30}, b={"z": 70})
        m = ms("a", "b", a=100, b=100)
        self.assertEqual(b.plan(m, ["p", "q"], 0), {"p": "a", "q": "a"})
        for t in range(10, balance.CLIENT_PAUSE, 10):                       # «b» освободился, «a» тесно — но их только что перенесли
            rates(b, a={"p": 30, "q": 30})
            b.plan(m, ["p", "q"], float(t))
        self.assertIsNone(b.last_move)
        rates(b, a={"p": 30, "q": 30})
        b.plan(m, ["p", "q"], float(balance.CLIENT_PAUSE))
        rates(b, a={"p": 30, "q": 30})
        b.plan(m, ["p", "q"], float(balance.CLIENT_PAUSE + balance.HOLD))
        self.assertIsNotNone(b.last_move)

    def test_gone_client_is_forgotten(self):
        b = balance.Balancer()
        b.assign = {"x": "b", "y": "a"}
        b.plan(ms("a"), ["x", "y"], 0, {"b"})
        self.assertEqual(b.plan(ms("a"), ["y"], 1, {"b"}), {"y": "a"})
        self.assertEqual((b.wait, b._lent, b.home()), ({}, {}, {"y": "a"}))


class AssignTest(unittest.TestCase):
    def test_load_with_the_clients_own_traffic(self):
        """Пример из #89: 100 Мбит/с занят на 20 %, 1000 — на 30 %; клиенту нужно 80 — ему на второй."""
        b = balance.Balancer()
        m = ms("a", "b", "x", a=100, b=1000, x=100)
        b.assign = {"k": "x"}
        rates(b, a={"p": 20}, b={"q": 300}, x={"k": 80})
        self.assertEqual(b.plan(m[:2], ["k"], 0)["k"], "b")

    def test_heavy_first(self):
        """Выход упал: тяжёлый клиент — на свободный широкий, а не туда, куда осталось после лёгких."""
        b = balance.Balancer()
        b.assign = {"a1": "x", "a2": "x", "z": "x"}
        rates(b, x={"a1": 20, "a2": 20, "z": 90})
        got = b.plan(ms("a", "b", a=100, b=120), ["a1", "a2", "z"], 0)
        self.assertEqual(got, {"z": "b", "a1": "a", "a2": "a"})

    def test_five_minute_average(self):
        """200 МБ за 20 с — не «тяжёлый клиент на 39 Мбит/с», а около 5; постоянный трафик среднее догоняет."""
        b = balance.Balancer()
        b.feed({}, 0)
        for t in (10, 20):
            b.feed({("a", "k"): [0, 100_000_000]}, t)
        self.assertAlmostEqual(b.client_avg[("k", "a")][1] / MB, 5.2, delta=0.3)
        self.assertGreater(b.rate("a")[1] / MB, 30)                         # «Скорость сейчас» — по-прежнему сразу
        for t in range(30, 1830, 10):
            b.feed({("a", "k"): [0, 100_000_000]}, t)
        self.assertAlmostEqual(b.client_avg[("k", "a")][1] / MB, 80, delta=1)

    def test_assigned_traffic_counts_at_once_and_once(self):
        """Назначенный клиент виден в загрузке сразу, а когда его трафик дошёл до учёта, дважды не считается."""
        b = balance.Balancer()
        b.assign = {"k": "x"}
        rates(b, x={"k": 40})
        b.plan(ms("a"), ["k"], 0)
        seen = [b.exits.load("a")[1] / MB]
        b.feed({}, 0)
        for t in range(10, 910, 10):
            b.feed({("a", "k"): [0, int(40 * MB * 10)]}, t)
            seen.append(b.exits.load("a")[1] / MB)
        self.assertTrue(all(abs(x - 40) < 0.5 for x in seen), (min(seen), max(seen)))

    def test_balancers_see_each_other(self):
        """Три правила одного клиента в одном проходе: три выхода, а не один и тот же."""
        e = balance.Exits()
        bs = [balance.Balancer(e) for _ in range(3)]
        self.assertEqual([b.plan(ms("a", "b", "c"), ["k"], 0)["k"] for b in bs], ["a", "b", "c"])
        # и трафик: первое правило увело 60 Мбит/с на свободный выход — второму там уже не место
        e = balance.Exits()
        x, y = balance.Balancer(e), balance.Balancer(e)
        for b in (x, y):
            b.assign, b.client_avg = {"k": "z"}, {("k", "z"): [0, 60 * MB]}
        e.avg = {"a": [0, 0.0], "b": [0, 30 * MB]}
        self.assertEqual((x.plan(ms("a", "b"), ["k"], 0)["k"], y.plan(ms("a", "b"), ["k"], 0)["k"]), ("a", "b"))

    def test_removed_rule_leaves_no_seats(self):
        e = balance.Exits()
        x = balance.Balancer(e)
        x.plan(ms("a", "b"), KS, 0)
        self.assertEqual(len(e.seats), 1)
        del x
        self.assertEqual(len(e.seats), 0)


class WidthTest(unittest.TestCase):
    def cap(self, *members):
        return {k: tuple(round(x / MB, 3) for x in v) for k, v in balance.Balancer.capacities(list(members)).items()}

    def m(self, uid="a", **kw):
        return {"id": uid, "up": None, "down": None, **kw}

    def test_capacities(self):
        c = lambda **kw: self.cap(self.m(**kw))["a"]  # noqa: E731  — (отдача, загрузка)
        self.assertEqual(c(), (100, 100))                                   # не известно ни у кого — NOMINAL
        self.assertEqual(c(width_down=300, width_up=50), (50, 300))
        self.assertEqual(c(width_down=300), (300, 300))                     # вписана одна сторона — и другая такая же
        self.assertEqual(c(width_up=50), (50, 50))
        self.assertEqual(c(width_down=300, width_up=300, down=80), (300, 80))        # ограничение уже — оно и предел
        self.assertEqual(c(width_down=300, width_up=300, down=900, up=20), (20, 300))
        self.assertEqual(c(up=20, down=80), (20, 80))                       # ограничение — тоже ширина

    def test_unknown_is_as_the_widest(self):
        got = self.cap(self.m("a", width_down=100, width_up=40), self.m("b", width_down=300, width_up=20), self.m("c"),
                       self.m("d", down=500))
        self.assertEqual(got, {"a": (40, 100), "b": (20, 300), "c": (40, 500), "d": (40, 500)})

    def run_for(self, b, m, secs, t0=0.0, clients=KS):
        for t in range(0, int(secs) + 1, 10):
            b.plan(m, clients, t0 + t)

    def test_no_move_until_tight(self):
        """Канал 1000 занят на 45 %, другой свободен — раньше клиента перенесли бы ради ровных чисел."""
        b = balance.Balancer()
        b.assign = {k: "a" for k in KS[:9]}
        rates(b, a={k: 50 for k in KS[:9]})
        self.run_for(b, ms("a", "b", a=1000, b=1000), 3600, clients=KS[:9])
        self.assertIsNone(b.last_move)

    def test_tight_for_minutes(self):
        b = balance.Balancer()
        b.assign = {k: "a" for k in KS[:4]}
        rates(b, a={k: 150 for k in KS[:4]})                                # 600 из 1000
        m = ms("a", "b", a=1000, b=1000)
        self.run_for(b, m, balance.HOLD - 10, clients=KS[:4])
        self.assertIsNone(b.last_move)
        b.plan(m, KS[:4], balance.HOLD)
        self.assertEqual((b.last_move["from"], b.last_move["to"]), ("a", "b"))
        self.assertEqual(b.counts(), {"a": 3, "b": 1})
        self.assertEqual(round(b.exits.load("b")[1] / MB), 150)             # в расчёт он там уже идёт, хотя трафик ещё не пришёл

    def test_idle_clients_are_not_moved(self):
        """Канал забит чужим трафиком (правила, начатые закачки), а клиенты балансировки на нём молчат: переносить некого."""
        b = balance.Balancer()
        b.assign = {k: "a" for k in KS}
        rates(b, a={**{k: 0.05 for k in KS}, "other": 95})
        self.run_for(b, ms("a", "b", a=100, b=100), 1200)
        self.assertIsNone(b.last_move)

    def test_many_small_clients_on_a_full_channel(self):
        """Двадцать клиентов по 5 %: каждый даёт меньше 15 %, и раньше с забитого выхода на пустой не уходил никто. Уходят по
        одному, пока другой намного свободнее, — и не больше."""
        b = balance.Balancer()
        ks = KS[:20]
        b.assign = {k: "a" for k in ks}
        m = ms("a", "b", a=100, b=100)
        for t in range(0, 7200, 10):
            on = {u: {k: 5 for k in ks if b.assign[k] == u} for u in "ab"}
            rates(b, **{u: cl for u, cl in on.items() if cl})
            b.plan(m, ks, float(t))
        self.assertEqual(b.counts(), {"a": 16, "b": 4})                     # забит меньше чем на 80 % — дальше не дробить

    def test_one_heavy_client_stays(self):
        """Канал забил один клиент: на другом выходе он займёт столько же."""
        b = balance.Balancer()
        b.assign = {"k": "a"}
        rates(b, a={"k": 95})
        self.run_for(b, ms("a", "b", a=100, b=100), 1200, clients=["k"])
        self.assertIsNone(b.last_move)

    def test_short_peak_is_not_tight(self):
        b = balance.Balancer()
        b.assign = {k: "a" for k in KS[:4]}
        m = ms("a", "b", a=1000, b=1000)
        for i in range(20):                                                 # полторы минуты тесно, полторы — нет
            rates(b, a={k: 150 if i % 2 else 10 for k in KS[:4]})
            self.run_for(b, m, 80, i * 90.0, KS[:4])
        self.assertIsNone(b.last_move)

    def test_nobody_knows_the_width(self):
        """Ширина не вписана ни у кого: канал — 100 Мбит/с, переносить с 50 (раньше — с 2)."""
        for per, moved in ((11, False), (13, True)):
            b = balance.Balancer()
            b.assign = {k: "a" for k in KS[:4]}
            rates(b, a={k: per for k in KS[:4]})
            self.run_for(b, ms("a", "b"), 600, clients=KS[:4])
            self.assertEqual(b.last_move is not None, moved, per)

    def test_upload_side_too(self):
        b = balance.Balancer()
        b.assign = {"p": "a", "q": "a"}
        b.client_avg = {("p", "a"): [20 * MB, 0], ("q", "a"): [20 * MB, 0]}
        b.exits.avg = {"a": [40 * MB, 0]}
        wide = {"width_down": 1000, "width_up": 50}
        self.run_for(b, ms("a", "b", a=wide, b=wide), 300, clients=["p", "q"])
        self.assertIsNotNone(b.last_move)

    def test_one_move_from_an_exit_at_a_time(self):
        """Тесно каналу, на котором клиенты трёх балансировок: за STEP уходит один клиент, а не по одному от каждой."""
        e = balance.Exits()
        bs = [balance.Balancer(e) for _ in range(3)]
        e.avg = {"a": [0, 90 * MB]}
        for i, b in enumerate(bs):
            b.assign = {f"k{i}{j}": "a" for j in range(3)}
            b.client_avg = {(k, "a"): [0, 10 * MB] for k in b.assign}
        m = ms("a", "b", a=100, b=100)
        for t in range(0, balance.HOLD + balance.STEP, 10):
            for b in bs:
                b.plan(m, list(b.assign), float(t))
        self.assertEqual(sum(b.counts().get("b", 0) for b in bs), 1)
        for b in bs:
            b.plan(m, list(b.assign), float(balance.HOLD + balance.STEP))
        self.assertEqual(sum(b.counts().get("b", 0) for b in bs), 2)


# ============================================================================================ движок
class EngineTest(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.file = os.path.join(d.name, "balance.json")
        p = mock.patch.object(routes, "BALANCE_FILE", self.file)
        p.start()
        self.addCleanup(p.stop)
        self.st = b31.state("direct", bal={"on": True, "skip": []},
                            rules=[b31.rule("rb", "n1", "up:u1", balance=["u1", "u2", "u3"], balance_fb="block")])

    def engine(self, **states):
        e = b31.engine()
        for uid, s in states.items():
            e.health[uid] = {"healthy": s == "up", "state": s}
        return e

    def saved(self):
        with open(self.file, encoding="utf-8") as f:
            return json.load(f)

    def test_restart_keeps_everyone(self):
        e = self.engine()
        e.balancer.assign = {"a5": "u3", "a6": "u3", "w5": "u1", "w6": "u1", "s5": "u2"}     # сам он так не сделал бы
        e._balance(self.st)
        bal, rule = dict(e.bal), dict(e.rbal_plan["rb"])
        self.assertEqual(bal["a6"], "u3")
        self.assertEqual(self.saved(), {"default": bal, "rules": {"rb": rule}})
        n = self.engine(u1="up", u2="connecting", u3="connecting")          # новая панель: ответил один
        n._balance(self.st)
        self.assertEqual((set(n.bal.values()), set(n.rbal_plan["rb"].values())), ({"u1"}, {"u1"}))
        self.assertEqual(self.saved(), {"default": bal, "rules": {"rb": rule}})      # перезапустят и сейчас — не потерять
        for uid in ("u2", "u3"):
            n.health[uid] = {"healthy": True, "state": "up"}
        n._balance(self.st)
        self.assertEqual((n.bal, n.rbal_plan["rb"]), (bal, rule))

    def test_spread_without_a_file(self):
        """Первый запуск этой версии: файла нет — клиенты раздаются заново, когда ответил каждый следующий."""
        e = self.engine(u1="up", u2="connecting", u3="connecting")
        e._balance(self.st)
        for uid in ("u2", "u3"):
            e.health[uid] = {"healthy": True, "state": "up"}
            e._balance(self.st)
        self.assertEqual(sorted(Counter(e.bal.values()).values()), [1, 2, 2])
        self.assertEqual(sorted(Counter(e.rbal_plan["rb"].values()).values()), [1, 2, 2])

    def test_clients_not_read_yet(self):
        """Первый проход, клиенты ещё не прочитаны: «никого нет» не стирает, кто где был."""
        e = self.engine()
        e._balance(self.st)
        e.balancer.assign.update(dict.fromkeys(e.bal, "u3"))
        e.rbal["rb"].assign.update(dict.fromkeys(e.bal, "u2"))
        e._balance(self.st)
        was = self.saved()
        self.assertEqual((set(was["default"].values()), set(was["rules"]["rb"].values())), ({"u3"}, {"u2"}))
        n = self.engine()
        n.clients, people = [], n.clients
        n._balance(self.st)
        self.assertEqual(self.saved(), was)
        n.clients = people
        n._balance(self.st)
        self.assertEqual((n.bal, n.rbal_plan["rb"]), (was["default"], was["rules"]["rb"]))

    def test_broken_file_and_full_disk(self):
        for text in ("", "[]", '{"default": 5, "rules": {}}', '{"default": {}, "rules": {"rb": 7}}', "{"):
            with open(self.file, "w") as f:
                f.write(text)
            e = self.engine()
            e._balance(self.st)
            self.assertEqual(len(e.bal), 5, text)
        os.remove(self.file)
        e = self.engine()
        with mock.patch.object(routes.os, "replace", side_effect=OSError("full")) as w:
            e._balance(self.st)
        w.assert_called_once()
        self.assertEqual(len(e.bal), 5)

    def test_unknown_exit_in_the_file(self):
        with open(self.file, "w") as f:
            json.dump({"default": {"a5": "gone"}, "rules": {"rb": {"a5": "gone"}}}, f)
        e = self.engine()
        e._balance(self.st)
        self.assertIn(e.bal["a5"], ("u1", "u2", "u3"))
        self.assertIn(e.rbal_plan["rb"]["a5"], ("u1", "u2", "u3"))

    def test_written_only_when_changed(self):
        e = self.engine()
        e._balance(b31.state("direct"))
        self.assertFalse(os.path.exists(self.file))                         # балансировки нет — и файла нет
        e._balance(self.st)
        self.assertEqual(self.saved(), {"default": e.bal, "rules": e.rbal_plan})        # включили — записано сразу
        with mock.patch.object(routes.os, "replace") as w:
            e._balance(self.st)
        w.assert_not_called()

    def test_error_in_rules_keeps_the_file(self):
        e = self.engine()
        e._balance(self.st)
        was = self.saved()
        with mock.patch.object(e, "rule_members", side_effect=RuntimeError), self.assertLogs("awgr.engine", "ERROR"):
            e._balance(self.st)
        self.assertEqual(self.saved(), was)

    def test_width_reaches_the_balancer(self):
        st = self.st
        for u, w in zip(st["upstreams"], (1000, 10, 10)):
            u.update(width_down=w, width_up=w)
        e = self.engine()
        got = {m["id"]: (m["width_down"], m["width_up"]) for m in e.balance_members(st)}
        self.assertEqual(got, {"u1": (1000, 1000), "u2": (10, 10), "u3": (10, 10)})
        self.assertEqual(e.rule_members(st, st["routing"]["rules"][0]), e.balance_members(st))
        e._balance(st)
        self.assertEqual(set(e.bal.values()), {"u1"})                       # в сто раз шире — все на нём

    def test_protocol_with_its_own_balancing(self):
        """У WireGuard своя запись: его клиенты — тоже в файле, и переносят их по их трафику."""
        st = b31.state("direct", wg=("direct", {"on": True, "skip": []}), bal={"on": True, "skip": []})
        e = self.engine()
        e._balance(st)
        e._bals["wg"].assign.update(w5="u1", w6="u1")
        e._balance(st)
        self.assertEqual({k: self.saved()["default"][k] for k in ("w5", "w6")}, {"w5": "u1", "w6": "u1"})
        self.assertIs(e._bals["wg"].client_avg, e.balancer.client_avg)
        n = self.engine()
        n._balance(st)
        self.assertEqual((n.bal["w5"], n.bal["w6"]), ("u1", "u1"))

    def test_pass_feeds_by_the_steady_clock(self):
        """Часы сервера перевели назад — счёт минут не сбивается (Ш3.04)."""
        e = panel.engine
        with mock.patch("app.engine.clock", return_value=12345.0):
            e.reconcile()
        self.addCleanup(setattr, e.balancer, "_last", None)
        self.assertEqual(e.balancer._last, 12345.0)

    def test_rules_and_default_share_the_exits(self):
        e = self.engine()
        e._balance(b31.state("direct", wg=("direct", {"on": True, "skip": []}), bal={"on": True, "skip": []}, rules=self.st["routing"]["rules"]))
        self.assertIs(e.rbal["rb"].exits, e.balancer.exits)
        self.assertIs(e._bals["wg"].exits, e.balancer.exits)
        self.assertEqual(len(e.balancer.exits.seats), 3)

    def test_move_is_said_once(self):
        e = self.engine()
        e._balance(self.st)
        e.balancer.last_move = {"pk": "a5", "from": "u1", "to": "u2"}
        e.rbal["rb"].last_move = {"pk": "w5", "from": "u2", "to": "u3"}
        e.event.reset_mock()
        e._balance(self.st)
        e._balance(self.st)
        self.assertEqual(sorted(c.args[1].key for c in e.event.call_args_list), ["ev.balance_move", "ev.rule_balance_move"])

    def test_open_connections_wait_for_their_exit(self):
        """Панель перезапущена, ответил один выход: соединения, открытые через другой, ждут его. Через ответивший сайт увидел бы их с
        чужого адреса и оборвал — так на стенде рвалась закачка (audit-tmp-31d, режим хоста)."""
        e = self.engine(u1="up", u2="connecting", u3="stale")
        e._balance(self.st)
        self.assertEqual(e.bal_wait(self.st), {2})
        gp, cps = e._policies(self.st)
        gen = lambda **kw: b31.nftgen.generate("rt0", {"n1": ["1.2.3.0/24"]}, [{"num": 1, "snat": "10.9.0.2", "mtu": 1280}], gp, cps, None,  # noqa: E731
                                               balance=e.sticky_nums(), groups=b31.groups(), **kw)
        self.assertEqual(b31.chain(gen(bal_wait={2}), "ob_u1"),
                         ["ct mark { 0x2001 } meta mark set ct mark accept", "ct mark { 0x2002 } goto o_block",
                          "meta mark set 0x2001 ct mark set 0x2001 accept"])
        self.assertEqual(gen(bal_wait={1}), gen())                          # рабочий не ждут; ждать некого — текст прежний
        for uid in ("u2", "u3"):
            e.health[uid] = {"healthy": True, "state": "up"}
        self.assertEqual(e.bal_wait(self.st), set())

    def test_ruleset_is_told_who_to_wait_for(self):
        e = self.engine(u1="up", u2="connecting", u3="stale")
        e._sniff_slots = {}
        e._balance(self.st)
        with mock.patch.object(b31.nftgen, "generate", return_value="") as gen:
            e.build_ruleset(panel.engine.target, self.st)
            self.assertEqual(set(gen.call_args.kwargs["bal_wait"]), {2})
            e.build_ruleset(panel.engine.target, self.st, hold=True)                   # «до панели» туннелей нет: все выходы — в блок
            self.assertFalse(gen.call_args.kwargs["bal_wait"])

    def test_who_is_waited_for(self):
        st = b31.state("direct", wg=("direct", {"on": True, "skip": ["u1", "u3"]}))
        e = self.engine(u1="connecting", u2="connecting", u3="connecting")
        self.assertEqual(e.bal_wait(st), {2})                               # балансировка одного WireGuard
        self.assertEqual(e.bal_wait(b31.state("up:u1")), set())
        st = b31.state("up:u1", clients={"a5": {"outbound": "inherit", "rules_mode": "custom", "rules": [
            b31.rule("c", "n1", "up:u3", balance=["u3"], balance_fb="block")]}})
        self.assertEqual(e.bal_wait(st), {3})                               # и правило самого клиента

    @unittest.skipUnless(shutil.which("nft") and os.geteuid() == 0, "nft от root")
    def test_kernel_accepts_waiting(self):
        S = b31.nftgen.Sticky
        text = b31.nftgen.generate("awg0", {}, [{"num": 1, "snat": "10.9.0.2", "mtu": 1280}], {"rules": [], "default": S(1)}, {},
                                   balance={1}, bal_wait={2, 3}, quic=True)
        p = subprocess.run(["nft", "-c", "-f", "-"], input=text, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_pending_exits(self):
        e = self.engine(u2="connecting", u3="stale")
        e.health.pop("u1")
        st = self.st
        self.assertEqual(e.pending_exits(st, ["u1", "u2", "u3"]), {"u1", "u2"})
        st["upstreams"][0]["enabled"] = False
        self.assertEqual(e.pending_exits(st, ["u1", "u2"]), {"u2"})
        self.assertEqual(e.pending_exits(st, ["u3"]), set())


# ============================================================================================ поле: API, состояние, копия
class FieldTest(unittest.TestCase):
    def setUp(self):
        self.id = api_exits.add_upstream(Req({"name": "Wide", "config": test_v119.UP.format(n=77), "width_down": "300", "width_up": 50}))["id"]
        self.addCleanup(lambda: api_exits.del_upstream(Req({"replace": "direct"}), self.id))

    def up(self):
        u = Store.upstream(panel.store.snapshot(), self.id)
        return u.get("width_down"), u.get("width_up")

    def test_saved_shown_and_cleared(self):
        self.assertEqual(self.up(), (300.0, 50.0))
        v = next(u for u in api_state._state_view()["upstreams"] if u["id"] == self.id)
        self.assertEqual((v["width_down"], v["width_up"], v["rate_down"]), (300.0, 50.0, None))
        api_exits.edit_upstream(Req({"name": "Wide"}), self.id)             # поля нет в запросе — как было
        self.assertEqual(self.up(), (300.0, 50.0))
        api_exits.edit_upstream(Req({"width_down": None, "width_up": 70}), self.id)
        self.assertEqual(self.up(), (None, 70.0))

    def test_not_a_speed_limit(self):
        """Ширина канала ничего не режет: ни очередей tc, ни предела у посредника."""
        u = Store.upstream(panel.store.snapshot(), self.id)
        self.assertNotIn("rate_down", u)
        with open(os.path.join(os.path.dirname(__file__), "..", "app", "engine", "speed.py"), encoding="utf-8") as f:
            self.assertNotIn("width", f.read())

    def test_bad_value_names_its_field(self):
        for k in ("width_down", "width_up"):
            for v in ("wide", -1, 10 ** 7):
                with self.assertRaises(HTTPError) as c:
                    api_exits.edit_upstream(Req({k: v}), self.id)
                self.assertEqual(c.exception.field, k)

    def test_backup_carries_and_checks(self):
        b = json.loads(json.dumps(test_api.good_state()))
        b["upstreams"][0].update(width_down=300, width_up=50)
        u = backup.clean_backup_state(b)["upstreams"][0]
        self.assertEqual((u["width_down"], u["width_up"]), (300.0, 50.0))
        b["upstreams"][0]["width_up"] = "x"
        with self.assertRaises(HTTPError) as c:
            backup.clean_backup_state(b)
        self.assertIn("width_up", json.dumps(c.exception.detail, default=str))

    def test_one_list_of_fields(self):
        self.assertEqual(checks.EXIT_RATES, ("rate_down", "rate_up", "width_down", "width_up"))


# ============================================================================================ вкладки
class TabsTest(unittest.TestCase):
    def ups(self, *widths):
        s = c31.state(balance={"on": True, "skip": []}, members=["u1", "u3"])
        for u, w in zip(s["upstreams"], widths):
            u.update(w)
        return s

    def line(self, *widths, code="return noWidthText(S.upstreams);"):
        return c31.node(code, self.ups(*widths))

    def test_line_only_when_some_are_known(self):
        w, r = {"width_down": 300, "width_up": 300}, {"rate_down": 80}
        self.assertEqual(self.line({}, {}, {}), "")
        self.assertEqual(self.line(w, w, w), "")
        self.assertEqual(self.line(w, {}, w), "Ширина канала не указана: DE")
        self.assertEqual(self.line(w, {}, {}), "Ширина канала не указана: DE, US")
        self.assertEqual(self.line(w, r, {"width_up": 40}), "")             # ограничение и одна сторона — тоже ширина
        self.assertEqual(self.line(r, {"rate_up": 5}, w), "Ширина канала не указана: DE")
        self.assertEqual(self.line(w, {"enabled": False}, w), "")           # выключенный в расчёт не идёт

    def test_line_follows_the_ticks(self):
        """Строка стоит в блоке балансировки, в окне правила — по отмеченным выходам."""
        w = {"width_down": 300}
        box = 'return [balBox(defOf("awg"), "awg"), balBox({ ...defOf("awg"), balance: { on: true, skip: ["u2"] } }, "awg")];'
        a, b = self.line(w, {}, w, code=box)
        self.assertIn(">Ширина канала не указана: DE</span>", a)
        self.assertRegex(b, r'data-no-width hidden></span>')

    def test_line_changes_with_a_tick(self):
        w = {"width_down": 300}
        code = """const tick = (id) => ({ dataset: { bal: id }, checked: false, closest: () => ({ dataset: { balOf: "awg" } }) });
          LISTS["[data-bal]"] = [tick("u2")]; bind.routing(); LISTS["[data-bal]"][0].onchange();
          const a = [EL["[data-no-width]"].textContent, EL["[data-no-width]"].hidden];
          LISTS["[data-bal]"][0].checked = true; LISTS["[data-bal]"][0].onchange();
          return [a, [EL["[data-no-width]"].textContent, EL["[data-no-width]"].hidden]];"""
        self.assertEqual(self.line(w, {}, w, code=code), [["", True], ["Ширина канала не указана: DE", False]])

    def test_line_in_the_rule_window(self):
        code = """let body = "";
          const tick = (id, on) => ({ dataset: { rbal: id }, checked: on });
          openModal2 = (t_, b) => { body = b; LISTS["[data-rbal]"] = [tick("u1", true), tick("u2", true), tick("u3", false)];
            for (const id of ["#rw-top", "#rw-quota", "#rw-rd"]) EL[id] = null; };
          ruleWindow({ id: "r", lists: ["n1"], outbound: "up:u1", balance: ["u1", "u2"], balance_fb: "block", enabled: true, comment: "" },
            { title: "", okLabel: "", at: 0, ok: async () => {} });
          const line = () => [EL["[data-no-width]"].textContent, EL["[data-no-width]"].hidden], ticks = LISTS["[data-rbal]"];
          ticks[1].checked = false; ticks[1].onchange(); const a = line();
          ticks[2].checked = true; ticks[2].onchange(); return [body, a, line()];"""
        body, a, b = self.line({"width_up": 300}, {}, {}, code=code)
        self.assertIn(">Ширина канала не указана: DE</span>", body)
        self.assertEqual((a, b), (["", True], ["Ширина канала не указана: US", False]))

    def test_exit_window_sends_both(self):
        code = '''$("#modal"); await editUpstream("u1");
          const html = $("#modal .modal-body").innerHTML + JSON.stringify(EL["#modal"]);
          $("#u-wd").value = " 300 "; $("#u-wu").value = "";
          await $("#u-save").onclick();
          return LOG.api.filter((x) => x[0] === "PUT")[0][2];'''
        body = c31.node(code, self.ups({}, {}, {}))
        self.assertEqual(body, {"width_down": "300"})                   # вторую не трогали — её в запросе нет (Я4а.01)
        new = code.replace('editUpstream("u1")', "editUpstream(null)").replace('"PUT"', '"POST"')
        body = c31.node(new, self.ups({}, {}, {}))
        self.assertEqual((body["width_down"], body["width_up"]), ("300", None))

    def test_card_shows_the_width(self):
        html = self.line({"width_down": 300, "width_up": 50}, {}, {}, code="return viewExits();")
        self.assertEqual(html.count("Ширина канала"), 1)
        self.assertRegex(html, r"Ширина канала</span><b><span[^>]*>↓ <bdi[^>]*>300</bdi> Мбит/с</span> <span[^>]*>↑ <bdi[^>]*>50</bdi> Мбит/с</span>")


if __name__ == "__main__":
    unittest.main()

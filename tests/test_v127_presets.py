"""1.27.0, этап 5.1, часть 2: «Готовые правила» (владелец 2026-12-26; прежние кнопки «Применить для …» были убраны этапом 2.4, частью 2е).
Кнопка — на «Маршрутизации» всегда, в «Обзоре» — пока правил нет. В окне: правила страны для каскада и отдельно — «Блокировать сайты
проверки IP». Здесь же — чтение списков v2fly целиком (пометки «@cn», строки «include:…») и «Блокировать» у только что включённой
балансировки. Каждая защита — тестом, который краснеет при её поломке."""
import copy
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import checks, config, countries, domains, lists, panel  # noqa: E402
from app.api import routing, state  # noqa: E402
from app.store import Store  # noqa: E402
from app.users import UserError  # noqa: E402
from app.web import HTTPError  # noqa: E402

import test_rules  # noqa: E402
import test_v127_s31c as s31c  # noqa: E402
import test_v127_s32c as s32c  # noqa: E402
import test_v127_s32e as s32e  # noqa: E402
from node_page import page  # noqa: E402

Req = s32c.Req
URL = countries.IPCHECK_URL
BASE = "https://raw.example/data/"


# ============================================================================================ списки v2fly целиком
class MarksTest(unittest.TestCase):
    def test_marks_after_a_site(self):
        """«ip.cn @cn» пропадала молча (так и в 1.26.0): пометки отбрасываются, сайт берётся — с «domain:», «full:» и без."""
        for line, want in (("ip.cn @cn", ["ip.cn"]), ("full:ip.taobao.com @cn", ["ip.taobao.com"]), ("domain:a.com @ads @!cn", ["a.com"]),
                           ("example.com @ads", ["example.com"]), ("a.com\t@cn  @x-y", ["a.com"]), ("a.com @cn # заметка", ["a.com"]),
                           ("full:a.com @cn // заметка", ["a.com"]), ("a.com &group @cn", ["a.com"]), ("сайт.рф @cn", ["xn--80aswg.xn--p1ai"]),
                           ("domain:cn @cn", ["cn"]), ("*.a.com @cn", ["a.com"]), ("a.com:@cn", []), ("domain:a.com:@cn", ["a.com"])):
            self.assertEqual(domains.parse(line), want, line)
            if want:
                self.assertEqual(domains.unread(line), (0, ""), line)

    def test_what_only_looks_like_a_mark(self):
        """Слово с «@…» — не зона: «пишите @kanal» увело бы по правилу весь «.пишите»; адрес почты — не сайт с пометкой."""
        for line in ("пишите @kanal", "news @channel", "user @example.com", "site.com @example.com", "a.com @cn, b.com", "@cn", "a.com @", "regexp:^a @cn"):
            self.assertEqual(domains.parse(line), [], line)
            self.assertEqual(domains.unread(line)[0], 1, line)

    def test_kept_without_marks(self):
        """1.26.0 таких строк не понимает: список из одной «ip.cn @cn» стоил бы там отказа во всей копии."""
        text = "ip.cn @cn\nfull:a.com @ads @cn # заметка\nпишите @kanal\n# b.com @cn\nc.com"
        want = "ip.cn\n# заметка\nfull:a.com\nпишите @kanal\n# b.com @cn\nc.com"
        self.assertEqual(domains.one_per_line(text), want)
        self.assertEqual(domains.one_per_line(want), want)
        self.assertEqual(checks.list_fields({"kind": "domains", "source": "ip.cn @cn", "name": "x"})["source"], "ip.cn")

    def test_only_with_a_mark(self):
        text = "a.com @cn\nb.com @ads @cn\nc.com\n# d.com @cn"
        for need, no, want in (({"cn"}, (), ["a.com", "b.com"]), ({"cn", "ads"}, (), ["b.com"]), ((), {"ads"}, ["a.com", "c.com"]),
                               ({"cn"}, {"ads"}, ["a.com"]), ((), (), ["a.com", "b.com", "c.com"])):
            self.assertEqual(domains.parse(text, frozenset(need), frozenset(no)), want, (need, no))


class IncludeTest(unittest.TestCase):
    """«include:имя» — файл рядом: до 1.27.0 строка пропадала, и сайты этого файла молча шли не по правилу."""

    def setUp(self):
        self.files, self.asked = {}, []
        p = mock.patch.object(lists, "_fetch", side_effect=self.fetch)
        p.start()
        self.addCleanup(p.stop)

    def fetch(self, url, timeout=30, lines=True, limit=None):
        self.asked.append(url)
        if (name := url.removeprefix(BASE)) not in self.files:
            raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
        got = self.files[name]
        if isinstance(got, Exception):
            raise got
        return got

    def get(self, source=BASE + "top"):
        return lists.fetch_domains({"source": source})

    def test_files_beside(self):
        self.files = {"top": "include:one\ninclude:two-x!cn # заметка\na.com\n", "one": "include:deep\nb.com @cn\n", "two-x!cn": "full:c.com\n", "deep": "d.com"}
        self.assertEqual(self.get(), (["a.com", "b.com", "c.com", "d.com"], []))
        self.assertEqual(self.asked, [BASE + x for x in ("top", "one", "two-x!cn", "deep")])

    def test_a_list_of_includes_alone(self):
        """category-ads-all: в самом файле ни одного сайта — раньше «пустой ответ» и ошибка."""
        self.files = {"top": "# all\ninclude:one\n", "one": "a.com"}
        self.assertEqual(self.get(), (["a.com"], []))

    def test_only_marked_ones(self):
        """«include:x @cn» — только строки с пометкой, «@-cn» — только без неё; отбор — и для файлов, на которые ссылается сам x."""
        self.files = {"top": "include:one @cn @-ads", "one": "a.com @cn\nb.com\nc.com @cn @ads\ninclude:deep", "deep": "d.com @cn\ne.com"}
        self.assertEqual(self.get()[0], ["a.com", "d.com"])

    def test_same_file_with_and_without_marks(self):
        self.files = {"top": "include:one @cn\ninclude:two", "two": "include:one", "one": "a.com @cn\nb.com"}
        self.assertEqual(sorted(self.get()[0]), ["a.com", "b.com"])
        self.assertEqual(self.asked.count(BASE + "one"), 1)              # скачан один раз

    def test_round(self):
        self.files = {"top": "include:one\na.com", "one": "include:top\nb.com"}
        self.assertEqual(self.get(), (["a.com", "b.com"], []))

    def test_never_another_folder_or_site(self):
        self.files = {"top": "a.com\ninclude:../secret\ninclude:/etc/x\ninclude:https://b.example/x\ninclude:\ninclude:a b\ninclude:%2e%2e"}
        self.assertEqual(self.get(), (["a.com"], []))
        self.assertEqual(self.asked, [BASE + "top"])

    def test_answers_with_an_error_are_closed(self):
        """Ответ с ошибкой держит соединение: на список из сотен ссылок — сотни открытых."""
        left = []

        class Err(urllib.error.HTTPError):
            def close(self):
                left.remove(self)
                super().close()

        def fetch(url, **kw):
            if url.endswith("top"):
                return "include:one\ninclude:two\na.com"
            left.append(e := Err(url, 404 if url.endswith("one") else 503, "x", {}, None))
            raise e
        with mock.patch.object(lists, "_fetch", side_effect=fetch), mock.patch.object(lists.time, "sleep"):
            self.assertEqual(self.get()[0], ["a.com"])
        self.assertEqual(left, [])

    def test_same_query(self):
        """Ссылка «…/top?raw=true» — и файл рядом с тем же хвостом."""
        self.files = {"top?raw=true": "include:one", "one?raw=true": "a.com"}
        self.assertEqual(self.get(BASE + "top?raw=true"), (["a.com"], []))

    def test_no_such_file_beside(self):
        """Чужая копия одного файла: рядом ничего нет. Как до 1.27.0 — без него; ошибка навсегда держала бы список прежним."""
        self.files = {"top": "include:gone\na.com"}
        self.assertEqual(self.get(), (["a.com"], []))
        self.files["gone"] = RuntimeError("timed out; via exit: HTTP 404")
        self.assertEqual(self.get(), (["a.com"], []))

    def refresh(self):
        d = tempfile.mkdtemp()
        with mock.patch.object(domains, "LISTS_DIR", d):
            first = lists.refresh({"id": "lx", "kind": "domains", "source": BASE + "top"})
            was, self.files["one"] = domains.load("lx"), OSError("timed out")
            return first, was, lists.refresh({"id": "lx", "kind": "domains", "source": BASE + "top"}), domains.load("lx")

    def test_a_file_that_did_not_download(self):
        """Не скачался файл рядом: прежний список остаётся целиком, ошибка видна."""
        self.files = {"top": "include:one\na.com", "one": "b.com"}
        first, was, second, now = self.refresh()
        self.assertEqual((first["error"], first["count"], was), (None, 2, ["a.com", "b.com"]))
        self.assertIn("one: timed out", json.dumps(second["error"]))
        self.assertEqual(now, was)
        self.files = {"top": "include:one\na.com", "one": OSError("timed out")}       # первый раз — берётся, что есть, и ошибка видна
        self.assertEqual(self.get(), (["a.com"], ["raw.example: one: timed out"]))

    def test_limits(self):
        self.files = {"top": "\n".join(f"include:f{i}" for i in range(9)) + "\na.com", **{f"f{i}": f"s{i}.com" for i in range(9)}}
        with mock.patch.object(lists, "INCLUDE_MAX", 3):
            got, errors = self.get()
        self.assertEqual((len(got), len(self.asked), len(errors)), (4, 4, 1))
        self.assertIn("more than 3 files", errors[0])
        with mock.patch.object(lists, "DOMAINS_FETCH_MAX", 100), self.assertRaises(lists.ListError) as e:      # предел — на все вместе
            self.files = {"top": "include:f0\n" + "a" * 60, "f0": "b" * 60}
            self.get()
        self.assertEqual(e.exception.msg.key, "list.too_many_domains")

    def test_a_silent_site(self):
        """Сайт, который молчит: не по 30 секунд на каждый из сотен файлов, а срок на все вместе."""
        now = [0.0]

        def slow(url, **kw):
            now[0] += 200
            return self.files[url.removeprefix(BASE)]
        self.files = {"top": "\n".join(f"include:f{i}" for i in range(9)) + "\na.com", **{f"f{i}": f"s{i}.com" for i in range(9)}}
        with mock.patch.object(lists, "_fetch", side_effect=slow), mock.patch.object(lists.time, "monotonic", side_effect=lambda: now[0]):
            got, errors = self.get()
        self.assertEqual((got, len(errors)), (["a.com", "s0.com"], 1))
        self.assertIn("too slow", errors[0])


    def test_busy_site(self):
        """Стенд этапа 5.1: на три файла подряд GitHub ответил «503», через секунды — уже отдал. Повтор — только занятому сайту."""
        busy = urllib.error.HTTPError("u", 503, "Backend.max_conn reached", {}, None)
        self.addCleanup(busy.close)
        self.files = {"top": "include:one\na.com", "one": "b.com"}
        for left, exc, want, n in ((2, busy, (["a.com", "b.com"], []), 3), (3, busy, (["a.com"], ["raw.example: one: HTTP Error 503: Backend.max_conn reached"]), 3),
                                   (1, RuntimeError("timed out; via exit: HTTP 502"), (["a.com", "b.com"], []), 2),
                                   (1, OSError("timed out"), (["a.com"], ["raw.example: one: timed out"]), 1)):
            self.asked, fails = [], [exc] * left

            def fetch(url, fails=fails, **kw):
                self.asked.append(url)
                if url.endswith("one") and fails:
                    raise fails.pop()
                return self.files[url.removeprefix(BASE)]
            pause = mock.Mock()             # time — только у lists: чужой поток, оставшийся от другого теста, в счёт пауз не попадёт
            with mock.patch.object(lists, "_fetch", side_effect=fetch), mock.patch.object(lists, "time", mock.Mock(wraps=lists.time, sleep=pause)):
                self.assertEqual((self.get(), self.asked.count(BASE + "one"), pause.call_count), (want, n, n - 1), (left, exc))
        with mock.patch.object(lists, "_fetch", side_effect=busy) as f, mock.patch.object(lists.time, "sleep"), self.assertRaises(lists.ListError):
            self.get()                      # и самому списку
        self.assertEqual(f.call_count, 3)

    def test_through_an_exit_at_once(self):
        """GitHub на сервере закрыт (КНР, Иран): напрямую ждёт только первый файл, остальные — сразу через выход, где он открылся."""
        self.files = {"top": "include:f1\ninclude:f2\ninclude:no", "f1": "a.com", "f2": "b.com"}
        direct, alt = mock.Mock(side_effect=OSError("blocked")), mock.Mock()

        def via(url, limit):
            if (name := url.removeprefix(BASE)) not in self.files:
                raise OSError("HTTP 404")
            return self.files[name], True
        alt.side_effect = via
        mock.patch.stopall()
        with mock.patch.object(lists, "_fetch_direct", direct), mock.patch.object(lists, "alt_fetch", alt), mock.patch.dict(lists._alt_sites, clear=True):
            self.assertEqual(self.get(), (["a.com", "b.com"], []))
            self.assertEqual((direct.call_count, alt.call_count), (1, 4))
            alt.side_effect = OSError("down")                       # и выход не дошёл — снова напрямую
            for n in (1, 2):
                with self.assertRaisesRegex(RuntimeError, "blocked; via exit: down"):
                    lists._fetch(BASE + "top")
                self.assertEqual(direct.call_count, n)
            alt.side_effect = via
            lists._fetch(BASE + "top")
            now = lists.time.monotonic()
            with mock.patch.object(lists.time, "monotonic", return_value=now + lists.ALT_FOR + 1):
                lists._fetch(BASE + "top")                          # и через 10 минут — тоже: сайт мог открыться
            self.assertEqual(direct.call_count, 4)
            with mock.patch.object(lists, "alt_fetch", None), self.assertRaisesRegex(OSError, "blocked"):
                lists._fetch(BASE + "top")

    def test_several_at_once(self):
        """Файлы рядом качаются по четыре: через далёкий выход каждый — секунда-две, а их до 362."""
        now, most, lock = [0], [0], threading.Lock()

        def slow(url, **kw):
            with lock:
                now[0] += 1
                most[0] = max(most[0], now[0])
            time.sleep(0.02)
            with lock:
                now[0] -= 1
            return "\n".join(f"include:f{i}" for i in range(20)) if url.endswith("top") else url.rsplit("/", 1)[-1] + ".com"
        with mock.patch.object(lists, "_fetch", side_effect=slow):
            self.assertEqual(self.get(), ([f"f{i}.com" for i in range(20)], []))
        self.assertEqual(most[0], lists.INCLUDE_POOL)


# ============================================================================================ какие правила и куда
class RulesTest(unittest.TestCase):
    """routing._ready_rules на своём маленьком состоянии."""

    def setUp(self):
        self.texts = {}
        self.st = {"lists": [], "routing": {"rules": [], "default": "up:u1"}, "clients": {}, "settings": {},
                   "upstreams": [{"id": "u1", "name": "Germany", "num": 1, "config": ""}, {"id": "u2", "name": "Moscow", "num": 2, "config": ""}]}

    def lst(self, lid, text, kind="domains"):
        self.st["lists"].append({"id": lid, "kind": kind, "source": text, "name": lid})
        self.texts[lid] = text
        return lid

    def rule(self, *ls, out="direct", **kw):
        r = {"id": f"r{len(self.st['routing']['rules'])}", "lists": list(ls), "outbound": out, "enabled": True, "comment": "", **kw}
        self.st["routing"]["rules"].append(r)
        return r

    def press(self, what):
        made, gone = routing._ready_rules(self.st, what, "Сайты проверки IP", self.texts)
        for x in self.st["lists"]:
            self.texts.setdefault(x["id"], x["source"])
        return made, gone

    def rows(self):
        """[(название или код списка, выход)] по порядку"""
        by = {x["id"]: x["name"] or x["id"] for x in self.st["lists"]}
        return [("+".join(by[i] for i in r["lists"]), r["outbound"]) for r in self.st["routing"]["rules"]]

    IP, RU = ("Сайты проверки IP", "block"), [(".ru .su .рф", "direct"), ("ru", "direct")]
    CN = [(".cn .中国 .中國", "direct"), ("cn", "direct")]

    def test_country(self):
        """Два правила «Напрямую» в конец: зоны со своим DNS и адреса; сайтов проверки IP страна не добавляет."""
        self.lst("kino", "kinopoisk.ru")
        self.rule("kino", out="up:u1")
        made, gone = self.press("ru")
        self.assertEqual((self.rows(), len(made), gone), ([("kino", "up:u1"), *self.RU], 2, []))
        z, a = self.st["routing"]["rules"][1:]
        self.assertEqual((z["dns"], a.get("dns"), z["enabled"], a["enabled"], "protos" in z), (["77.88.8.8", "77.88.8.1"], None, True, True, False))

    def test_every_country(self):
        for cc, zones, dns in (("ru", ["ru", "su", "xn--p1ai"], ["77.88.8.8", "77.88.8.1"]),
                               ("cn", ["cn", "xn--fiqs8s", "xn--fiqz9s"], ["223.5.5.5", "223.6.6.6"]),
                               ("ir", ["ir", "xn--mgba3a4f16a"], ["178.22.122.100", "185.51.200.2"])):
            self.setUp()
            self.press(cc)
            z, a = self.st["routing"]["rules"]
            self.assertEqual((domains.parse(self.texts[z["lists"][0]]), z["dns"], a["lists"]), (zones, dns, [cc]), cc)
            self.assertEqual(self.st["lists"][1]["kind"], "country")

    def test_ip_checkers_first(self):
        """Первым: 2ip.ru — это и «.ru», и чужое правило выше открыло бы его."""
        self.press("ru")
        self.lst("kino", "kinopoisk.ru")
        self.st["routing"]["rules"].insert(0, {"id": "x", "lists": ["kino"], "outbound": "up:u1", "enabled": True, "comment": ""})
        made, _ = self.press("ip")
        self.assertEqual(self.rows(), [self.IP, ("kino", "up:u1"), *self.RU])
        self.assertEqual((self.texts[made[0]], len(made)), (URL, 1))
        self.assertNotIn("dns", self.st["routing"]["rules"][0])

    def test_again_changes_nothing(self):
        for what in ("ru", "ip", "cn"):
            self.press(what)
        want = [self.IP, *self.RU, *self.CN]
        self.assertEqual(self.rows(), want)
        was = copy.deepcopy(self.st)
        for what in ("ru", "ip", "cn", "ru"):
            self.assertEqual(self.press(what), ([], []))
        self.assertEqual(self.st, was)

    def test_back_to_the_end(self):
        """Правило страны, поставленное выше чужого, — снова в конец; правила других стран — не чужие."""
        self.press("ru")
        self.press("cn")
        self.lst("kino", "kinopoisk.ru")
        self.rule("kino", out="up:u1")
        self.press("ru")
        self.assertEqual(self.rows(), [*self.CN, ("kino", "up:u1"), *self.RU])

    def test_ip_checkers_stay_where_put(self):
        self.lst("kino", "kinopoisk.ru")
        self.rule("kino", out="up:u1")
        self.press("ip")
        rs = self.st["routing"]["rules"]
        rs.reverse()
        rs[1].update(enabled=False, outbound="up:u2")
        self.press("ip")
        self.assertEqual((self.rows(), self.st["routing"]["rules"][1]["enabled"]), ([("kino", "up:u1"), self.IP], True))

    def test_what_a_person_typed_stays(self):
        """Имя, месячный лимит с отметками и ограничение скорости — остаются; выход, DNS, включено — снова как у кнопки."""
        self.press("ru")
        own = {"comment": "Моё", "quota": 5 * 1024 ** 3, "quota_action": "block", "quota_hit": "2026-12", "quota_warned": "2026-12", "rate_down": 10.0, "rate_up": 5.0}
        z = self.st["routing"]["rules"][0]
        rid = z["id"]
        z.update(own, enabled=False, dns=["1.1.1.1"], outbound="up:u1", balance=["u1"], balance_fb="direct")
        self.press("ru")
        z = self.st["routing"]["rules"][0]
        self.assertEqual({k: z.get(k) for k in own}, own)
        self.assertEqual((z["id"], z["enabled"], z["dns"], z["outbound"], "balance" in z), (rid, True, ["77.88.8.8", "77.88.8.1"], "direct", False))

    def test_made_before_1_27(self):
        """Правила прежних кнопок и сделанные руками: те же списки — те же правила."""
        self.lst("lz", ".рф\nru\n*.su")          # другой порядок и запись тех же зон
        self.lst("ru", "ru", "country")
        self.rule("ru")
        self.rule("lz")
        made, gone = self.press("ru")
        self.assertEqual((made, gone, len(self.st["routing"]["rules"])), ([], [], 2))

    def test_order_of_zones(self):
        self.assertEqual(sorted(countries.zones("ru")), sorted(domains.parse(".рф\nru\n*.su")))

    def test_hand_made_ip_checkers(self):
        """Список с этой ссылкой, сделанный руками (её советовали в #98): ветка, зеркало и «refs/heads» — всякие."""
        for url in (URL, URL.replace("/master/", "/refs/heads/master/"), "https://cdn.jsdelivr.net/gh/v2fly/domain-list-community@master/data/category-ip-geo-detect",
                    URL + "?raw=true"):
            self.setUp()
            self.lst("mine", url)
            self.rule("mine", out="up:u1")
            self.assertEqual(self.press("ip"), ([], []), url)
            self.assertEqual(self.rows(), [("mine", "block")])
        for url in ("https://a.example/category-ip-geo-detect-2", "https://a.example/category-ip-geo-detect/x"):
            self.assertFalse(countries.is_ipcheck(url), url)

    def test_more_sites_of_ones_own(self):
        """В зоны дописали свой сайт: второго правила рядом нет. Свой список с проверкой IP и другими сайтами через выход — не трогать."""
        self.press("ru")
        lid = self.st["routing"]["rules"][0]["lists"][0]
        self.texts[lid] += "\nvk.com"
        self.assertEqual((self.press("ru"), len(self.st["routing"]["rules"])), (([], []), 2))
        for text in (URL + "\nopenai.com", URL + "\nhttps://a.example/other"):
            self.setUp()
            self.lst("mix", text)
            self.rule("mix", out="up:u1")
            self.press("ip")
            self.assertEqual(self.rows(), [self.IP, ("mix", "up:u1")], text)
            self.st["routing"]["rules"] = [{**self.st["routing"]["rules"][1], "outbound": "block"}]
            self.press("ip")
            self.assertEqual(self.rows(), [("mix", "block")], text)

    def test_a_rule_with_other_lists(self):
        """«Россия, Беларусь — Напрямую»: уже делает это — только включить; место, DNS и списки человека — его."""
        self.lst("ru", "ru", "country")
        self.lst("by", "by", "country")
        self.lst("kino", "kinopoisk.ru")
        self.rule("ru", "by", enabled=False, comment="Соседи")
        self.rule("kino", out="up:u1")
        self.press("ru")
        r = self.st["routing"]["rules"][0]
        self.assertEqual((r["lists"], r["enabled"], r["comment"]), (["ru", "by"], True, "Соседи"))
        self.assertEqual([x for x, _ in self.rows()], ["ru+by", "kino", ".ru .su .рф"])

    def test_own_dns_of_a_rule_with_other_lists(self):
        for dns, want in ((["9.9.9.9"], ["9.9.9.9"]), (None, ["77.88.8.8", "77.88.8.1"])):
            self.setUp()
            self.lst("lz", ".ru\n.su\n.рф")
            self.lst("bank", "bank.com")
            self.rule("lz", "bank", **({"dns": dns} if dns else {}))
            self.press("ru")
            self.assertEqual(self.st["routing"]["rules"][0]["dns"], want)

    def test_through_an_exit(self):
        """«Россия» через выход, сделанное раньше: «Применить» ведёт «Напрямую» (как в 1.26.0); второго «Россия» выше не остаётся."""
        self.lst("ru", "ru", "country")
        self.rule("ru", out="up:u2", comment="Moscow")
        self.rule("ru")
        self.press("ru")
        self.assertEqual([x for x in self.rows() if x[0] == "ru"], [("ru", "direct")])
        self.assertEqual(self.st["routing"]["rules"][-1]["comment"], "Moscow")

    def test_for_one_protocol(self):
        """«Россия через Москву» только для клиентов WireGuard — отдельное решение человека: остаётся выше, общее — рядом."""
        self.lst("ru", "ru", "country")
        self.lst("by", "by", "country")
        self.rule("ru", out="up:u2", protos=["wg"])
        self.rule("ru", "by", protos=["wg"], enabled=False)
        self.press("ru")
        self.assertEqual(self.rows()[:2], [("ru", "up:u2"), ("ru+by", "direct")])
        self.assertEqual([(r.get("protos"), r["enabled"]) for r in self.st["routing"]["rules"]], [(["wg"], True), (["wg"], False), (None, True), (None, True)])

    def test_direct_for_one_protocol_becomes_for_all(self):
        self.press("ru")
        self.st["routing"]["rules"][1]["protos"] = ["wg"]
        self.press("ru")
        self.assertEqual((self.rows(), [r.get("protos") for r in self.st["routing"]["rules"]]), (self.RU, [None, None]))

    def test_second_copy_goes_with_its_list(self):
        self.lst("a", ".ru\n.su\n.рф")
        self.lst("b", ".ru\n.su\n.рф")
        self.rule("a", out="up:u1")
        self.rule("b", out="up:u2")
        made, gone = self.press("ru")
        self.assertEqual((made, gone, [x for x, _ in self.rows()]), (["ru"], ["b"], ["a", "ru"]))

    def test_no_more_than_the_limit(self):
        self.lst("x", "a.com")
        for _ in range(config.MAX_RULES - 1):
            self.rule("x")
        with self.assertRaises(HTTPError):
            self.press("ru")


# ============================================================================================ запрос панели
class ApiTest(unittest.TestCase):
    """Обработчик целиком — на своём хранилище; «DNS на сервере» включает подделка ServerManager."""

    def setUp(self):
        self.store = Store(os.path.join(tempfile.mkdtemp(), "state.json"))
        self.asked, self.saved, self.fetched = [], [], []
        self.confirm = {}
        self.fail = None
        self.engine = mock.Mock()
        self.engine.note_change.return_value = True
        self.engine.srv.update_server.side_effect = self.update
        for k, v in {"store": self.store, "engine": self.engine, "refresh_now_or_bg": self.fetched.append, "forget_lists": lambda x: None}.items():
            p = mock.patch.object(routing, k, v)
            p.start()
            self.addCleanup(p.stop)

    def update(self, body, ask_only=False):
        if self.fail:
            raise self.fail
        if ask_only:
            self.asked.append(body)
            return {"confirm": self.confirm} if self.confirm and body.get("confirm") is False else {}
        self.saved.append((body, len(self.store.snapshot()["routing"]["rules"])))
        self.store.mutate(lambda st: st["settings"].update(panel_dns=True, panel_dns_enc="doh"))
        return {}

    def post(self, **b):
        return routing.country_preset(Req(b))

    def rules(self):
        return self.store.snapshot()["routing"]["rules"]

    def test_country_turns_dns_on(self):
        """Своему DNS страны нужен «DNS на сервере»: включается, и раньше правил."""
        self.assertEqual(self.post(cc="ru", name="x", confirm=False), {"ok": True, "dns_on": True, "reconnect": True})
        self.assertEqual((self.saved, len(self.rules()), len(self.fetched)), ([({"panel_dns": True}, 0)], 2, 2))
        self.assertEqual(self.post(cc="ru", confirm=False)["dns_on"], False)
        self.assertEqual((len(self.saved), len(self.asked)), (1, 1))                    # включён — не спрашивать и не включать снова

    def test_ip_checkers_leave_dns_alone(self):
        self.assertEqual(self.post(cc="ip", name="IP checkers", confirm=False)["dns_on"], False)
        self.assertEqual((self.saved, self.asked, self.store.snapshot()["lists"][0]["name"]), ([], [], "IP checkers"))
        self.assertNotIn("panel_dns", self.store.snapshot()["settings"])

    def test_silent_dns_servers_are_asked_about(self):
        """Серверы DNS молчат по DoH: до «Продолжить» не меняется ничего, после — без второго вопроса."""
        self.confirm = {"dns_enc": [{"server": "62.76.76.62", "mode": "doh", "cert": False}], "dns_rest": False}
        self.assertEqual(self.post(cc="ru", confirm=False), {"confirm": self.confirm})
        self.assertEqual((self.rules(), self.saved), ([], []))
        self.assertTrue(self.post(cc="ru", confirm=True)["ok"])
        self.assertEqual((len(self.rules()), len(self.asked)), (2, 1))

    def test_dns_refused_changes_nothing(self):
        self.fail = UserError("srv.dns_name")
        with self.assertRaises(HTTPError):
            self.post(cc="ru")
        self.assertEqual((self.rules(), self.store.snapshot()["lists"]), ([], []))

    def test_no_room_for_rules_leaves_dns_off(self):
        self.store.mutate(lambda st: (st["lists"].append({"id": "x", "kind": "domains", "source": "a.com", "name": "x"}), st["routing"].update(
            rules=[{"id": f"r{i}", "lists": ["x"], "outbound": "block", "enabled": True, "comment": ""} for i in range(config.MAX_RULES)])))
        with self.assertRaises(HTTPError):
            self.post(cc="ru")
        self.assertEqual(self.saved, [])

    def test_odd_requests(self):
        for cc in ("de", "", None, ["ru"], {"a": 1}, 5, "RU"):
            with self.assertRaises(HTTPError, msg=str(cc)):
                self.post(cc=cc)
        self.assertEqual((self.rules(), self.saved), ([], []))

    def test_page_opened_before_the_update(self):
        """Прежняя страница шлёт {cc, apply} без имени и вопроса: правила — те же."""
        self.assertTrue(self.post(cc="cn", apply=True)["ok"])
        self.assertEqual(len(self.rules()), 2)

    def test_real_panel(self):
        """Тот же обработчик на настоящих Store, ServerManager и движке демо-панели — через таблицу адресов."""
        mock.patch.stopall()
        fn = next(f for m, rx, f in panel.app.routes if m == "POST" and rx.match("/api/country-preset"))
        was = panel.store.snapshot()
        self.addCleanup(lambda: panel.store.mutate(lambda st: (st.clear(), st.update(was))))
        panel.store.mutate(lambda st: (st["routing"].update(rules=[], default="direct"), st.update(lists=[]), st["settings"].pop("panel_dns", None)))
        with mock.patch.object(lists, "_fetch", side_effect=OSError("offline")):
            panel.engine.reconcile()                    # демо-сервер найден
        with mock.patch.object(panel.engine, "refresh_lists_bg") as bg:
            for what in ("ru", "ip"):
                self.assertTrue(fn(Req({"cc": what, "name": "Сайты проверки IP", "confirm": False}))["ok"])
        st = panel.store.snapshot()
        self.assertEqual([r["outbound"] for r in st["routing"]["rules"]], ["block", "direct", "direct"])
        self.assertEqual((st["settings"]["panel_dns"], st["settings"]["panel_dns_enc"], bg.call_count), (True, "doh", 2))


class NewInstallTest(unittest.TestCase):
    def test_empty(self):
        """Новая установка — без правил и списков, «По умолчанию» — «Напрямую» (как с 1.22.0)."""
        st = Store(os.path.join(tempfile.mkdtemp(), "state.json")).snapshot()
        self.assertEqual((st["routing"]["rules"], st["lists"], st["routing"]["default"]), ([], [], "direct"))
        self.assertNotIn("country_presets", state.get_state(None))


# ============================================================================================ окно и вкладки
def st(rules=(), ls=(), **kw):
    s = s32e.st(on=("awg",), rules=list(rules), **kw)
    s["lists"] = [*s["lists"], *ls]
    return s


CHECK = {"id": "lc", "kind": "domains", "name": "Сайты проверки IP", "count": 1690, "source": None}
SEE = '''const see = () => ({ open: $("#modal2").open, buttons: $$("#modal2 [data-cc]").map((b) => [b.dataset.cc, b.textContent, b.disabled]),
  text: $$("#modal2 .ready h3, #modal2 .ready p").map((x) => x.textContent), toasts: TOASTS(), log: LOG.filter((x) => x[1] === "country-preset") });
'''


class WindowTest(unittest.TestCase):
    def open(self, code, lang="ru", srv='return { ok: true, dns_on: body.cc !== "ip", reconnect: true };', tab="routing", s=None):
        return page(SEE + 'await press("[data-ready]"); ' + code, s or st(), lang=lang, srv=srv, tab=tab)

    def test_two_parts(self):
        """Страны — под «Для каскада», проверка IP — отдельно ниже, у каждой — зачем это и какие правила; первой — страна языка."""
        for lang, order in (("ru", "ru cn ir"), ("en", "ru cn ir"), ("zh", "cn ru ir"), ("fa", "ir ru cn")):
            got = self.open("return see();", lang)
            d = test_rules.i18n()[lang]
            self.assertEqual([b[0] for b in got["buttons"]], [*order.split(), "ip"], lang)
            self.assertEqual([b[1] for b in got["buttons"]], [d["cp.apply_" + c] for c in order.split()] + [d["cp.ip_block"]], lang)
            self.assertEqual([x.replace("\u2066", "").replace("\u2069", "") for x in got["text"]],
                             [d[k].replace("\u2066", "").replace("\u2069", "") for k in ("cp.cascade", "cp.cascade_hint", "cp.ip", "cp.ip_hint")], lang)

    def test_press(self):
        """Правила сохранены, окно остаётся, у нажатой — галочка: «Обзор» после первых правил кнопки уже не показывает."""
        got = self.open('await press("#modal2 [data-cc=ru]"); await press("#modal2 [data-cc=ip]"); await press("#modal2 [data-cc=ip]"); return see();')
        self.assertTrue(got["open"])
        self.assertEqual(got["log"], [["POST", "country-preset", {"cc": c, "name": "Сайты проверки IP", "confirm": False}] for c in ("ru", "ip", "ip")])
        self.assertEqual([b[1:] for b in got["buttons"]], [["✓ Применить для России", False], ["Применить для Китая", False], ["Применить для Ирана", False],
                                                          ["✓ Блокировать сайты проверки IP", False]])
        self.assertEqual(got["toasts"].count("DNS на сервере включён"), 1)              # только когда его и правда включили

    def test_question_about_dns(self):
        srv = '''return body.confirm ? { ok: true, dns_on: true } : { confirm: { dns_enc: [{ server: "62.76.76.62", mode: "doh", cert: false }], dns_rest: false } };'''
        for yes in (True, False):
            got = self.open(f'''const p = $("#modal2 [data-cc=ru]").click(); await wait(5); const q = $("#modal2 .ask-text").textContent;
              await press('#modal2 [data-ask="{int(yes)}"]'); await wait(5); return {{ q, ...see() }};''', srv=srv)
            self.assertIn("62.76.76.62", got["q"])
            self.assertEqual([x[2]["confirm"] for x in got["log"]], [False, True] if yes else [False])
            self.assertEqual((got["buttons"][0][1:], got["open"]), ([("✓ " if yes else "") + "Применить для России", False], True))

    def test_refused(self):
        got = self.open('await press("#modal2 [data-cc=ru]"); return see();', srv='throw new Error("нельзя");')
        self.assertEqual((got["toasts"], got["buttons"][0][1:], got["open"]), (["нельзя"], ["Применить для России", False], True))

    def test_where_the_button_is(self):
        """«Маршрутизация» — всегда; «Обзор» — пока нет ни одного общего правила."""
        one = [s31c.rule("r1", "up:u1")]
        n = "return $$('[data-ready]').length;"
        self.assertEqual([page(n, st(r), tab=tab) for tab in ("routing", "overview") for r in ((), one)], [1, 1, 1, 0])
        got = self.open("return see();", tab="overview")
        self.assertTrue(got["open"])

    def test_name_of_the_list(self):
        """Имя — на языке панели, как у стран, и без «Домены» впереди; переименовали — своё имя, как у любого."""
        code = 'return [listName("lc"), listLabel("lc").replace(/<[^>]*>/g, "")];'
        self.assertEqual(page(code, st(ls=[CHECK]), "en", tab="routing"), ["IP checkers", "IP checkers (1,690)"])
        self.assertEqual(page(code, st(ls=[{**CHECK, "name": "IP 查询网站"}]), "ru", tab="routing")[0], "Сайты проверки IP")
        self.assertEqual(page(code, st(ls=[{**CHECK, "name": "Мои", "count": 5}]), "ru", tab="routing"), ["Мои", "Домены Мои (5)"])

    def test_words(self):
        """Ни в одном языке не «антидетект»: сайт, на который заходят через выход, адрес выхода видит сам (владелец 2026-12-26)."""
        for lang, d in test_rules.i18n().items():
            self.assertEqual([k for k, v in d.items() if v and ("антидетект" in v.lower() or "anti-detect" in v.lower() or "antidetect" in v.lower())], [], lang)


class BalancingTest(unittest.TestCase):
    """«Если все выходы недоступны» у только что включённой балансировки — «Блокировать» (владелец 2026-12-26): туда попадал прежний
    выбор «По умолчанию», на новой установке — «Напрямую», и с лёгшими выходами клиенты шли с адреса самого сервера."""

    CODE = '''set("#g-default-awg", "balance"); const a = $("#g-bal-fb-awg").value; set("#g-default-awg", "up:u2"); const b = $("#g-default-awg").value;
      set("#g-default-awg", "balance"); const c = $("#g-bal-fb-awg").value; await press("#g-save");
      return [a, b, c, (LOG.find((x) => x[0] === "PUT") || [0, 0, 0])[2]];'''

    def test_first_choice_is_block(self):
        for default in ("direct", "up:u1"):
            a, b, c, body = page(self.CODE, st(default=default), tab="routing")
            self.assertEqual((a, b, c, body["default"], body["balance"]["on"]), ("block", "up:u2", "block", "block", True), default)

    def test_saved_balancing_keeps_its_own(self):
        a, b, c, body = page(self.CODE, st(default="direct", balance={"on": True, "skip": []}), tab="routing")
        self.assertEqual((a, b, c), ("direct", "up:u2", "direct"))


if __name__ == "__main__":
    unittest.main()

"""1.27.0, этап 3.2, часть 3в: «Устройства» клиента (#88) и его балансировка (#93) в интерфейсе — список, «Новый клиент», окно клиента,
окно устройства, «Из клиентов», «Правила клиентов», личная страница, и то, что им понадобилось от сервера: другой протокол устройства,
трафик с переноса, выбор устройства по ссылке. Код вкладок — в node на маленькой странице (node_page.py, minidom.js), состояние — с
настоящего сервера демо-панели, где это важно. Каждая защита — тестом, который краснеет при её поломке.
python3 -m unittest tests.test_v127_s32e"""
import json
import os
import sys
import tempfile
import threading
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import groups, panel, users  # noqa: E402
from app.api import clients as api, state as api_state  # noqa: E402
from app.i18n import Msg  # noqa: E402
from app.web import HTTPError  # noqa: E402

import test_v127_s31c as s31c  # noqa: E402
import test_v127_s32c as s32c  # noqa: E402
from node_page import page, share  # noqa: E402

Req, MK = s32c.Req, s32c.MK
NOW = 1_000_000
C = "c_iv"


# ============================================================================================ сервер
class ProtoTest(s32c.Server):
    """Другой протокол устройства: новый ключ на месте прежнего."""

    def swap(self, pk, proto):
        return api.device_proto(Req({"proto": proto}), pk)

    def servers_have(self, pk):
        return [t for t in self.e.srv._servers() if self.e.srv.load(t)[0].peer(pk)]

    def test_a_device_of_several(self):
        cid, pks = self.ivan("up:uz1")
        api.put_limits(Req({"quota_gb": 5}), cid)
        self.e.srv.sync_devices()
        self.e.clients = self.e.srv.list_clients(self.e.target)
        self.spend(pks[0], 700)
        tok = next(t for t, s in self.st()["shares"].items() if s["pk"] == cid)
        self.events.clear()
        r = self.swap(pks[0], "wg")
        new, st = r["public_key"], self.st()
        self.assertEqual((r["client"], groups.members(st, cid)), (cid, [new, *pks[1:]]))        # место — прежнее
        self.assertEqual((self.dev(new)["proto"], self.dev(new)["name"], self.dev(new)["device"]), ("wg", "Иван · Телефон", "Телефон"))
        self.assertEqual(self.servers_have(pks[0]), [])                                        # прежний ключ не работает
        self.assertEqual((pks[0] in st["keys"], new in st["keys"]), (False, True))
        self.assertEqual((st["clients"][cid]["outbound"], st["limits"][cid]["quota"], st["shares"][tok]["pk"]), ("up:uz1", 5 * 2**30, cid))
        self.assertEqual(groups.used(st, self.e.traffic, cid, "month"), 700)                   # посчитанное — у клиента
        # у клиента свой выход: до правил с новым адресом — ни пакета
        self.assertEqual((self.on(new), st["devices"][new].get("wait")), ([False], True))
        self.assertEqual([(m.key, m.p) for m in self.events], [("ev.proto_changed", {"name": "Иван · Телефон", "proto": "WireGuard"})])

    def test_a_client_of_one_device(self):
        pk = self.add("Анна")["public_key"]
        api.put_client(Req({"outbound": "up:uz1", "note": "x"}), pk)
        api.put_limits(Req({"quota_gb": 5}), pk)
        self.spend(pk, 300)
        tok = next(t for t, s in self.st()["shares"].items() if s["pk"] == pk)
        new = self.swap(pk, "wg")["public_key"]
        # свой выход: до правил с новым адресом выключен, и запись «ждёт» не пропала вместе с прежним ключом — включить его есть кому
        self.assertEqual((self.on(new), self.st()["devices"][new]["wait"]), ([False], True))
        self.e.clients = self.e.srv.list_clients(self.e.target)
        self.e.srv.sync_devices()
        self.assertEqual(self.on(new), [True])
        st = self.st()
        self.assertFalse({"groups", "devices"} & st.keys())
        self.assertEqual((st["clients"][new]["outbound"], st["limits"][new]["quota"], st["shares"][tok]["pk"], self.dev(new)["name"]),
                         ("up:uz1", 5 * 2**30, new, "Анна"))
        self.assertFalse(pk in st["clients"] or pk in st["limits"] or self.dev(pk))
        self.assertEqual(self.e.traffic.used(new, "month"), 300)

    def test_the_last_one_still_waits(self):
        """Первое устройство удалили, пока второе ждало правил: второе включится, а не останется отключённым навсегда."""
        pk = self.add("Анна")["public_key"]
        api.put_client(Req({"outbound": "up:uz1"}), pk)
        new = api.add_device(Req({"name": "ТВ", "proto": "awg"}), pk)["public_key"]
        api.del_user(Req({}), pk)
        self.e.clients = self.e.srv.list_clients(self.e.target)
        self.e.srv.sync_devices()
        self.assertEqual((self.on(new), self.dev(new)["name"], self.st()["clients"][new]["outbound"]), ([True], "Анна", "up:uz1"))
        self.assertFalse({"groups", "devices"} & self.st().keys())

    def test_the_answer_waits_for_the_pass(self):
        """Ответ — когда устройство уже работает; проход не пришёл — ответ всё равно есть."""
        cid, pks = self.ivan("up:uz1")
        with mock.patch.object(api, "READY_SECS", 0.2):
            self.assertEqual(self.on(api.add_device(Req({"name": "ТВ 2", "proto": "awg"}), cid)["public_key"]), [False])

        def passed():
            self.e.clients = self.e.srv.list_clients(self.e.target)
            threading.Timer(0.3, end).start()

        def end():
            with self.e.lock:
                self.e.srv.sync_devices()
        with mock.patch.object(api, "READY_SECS", 5), mock.patch.object(self.e, "trigger", passed):
            new = api.add_device(Req({"name": "ТВ", "proto": "awg"}), cid)["public_key"]
            self.assertEqual(self.on(new), [True])
            self.e.clients = self.e.srv.list_clients(self.e.target)
            with mock.patch.object(api, "READY_SECS", 0):
                new = api.add_device(Req({"name": "ТВ 1", "proto": "awg"}), cid)["public_key"]
            api.detach_device(Req({}), new)                                                     # отделили сразу — уже включённым
            self.assertEqual(self.on(new), [True])

    def test_what_was_off_stays_off(self):
        cid, pks = self.ivan()
        api.edit_user(Req({"enabled": False}), pks[0])
        new = self.swap(pks[0], "wg")["public_key"]
        self.assertEqual((self.on(new), self.st()["devices"][new].get("off")), ([False], True))
        pk = self.add("Анна")["public_key"]
        api.edit_user(Req({"enabled": False}), pk)
        self.e.clients = self.e.srv.list_clients(self.e.target)
        self.assertEqual(self.on(self.swap(pk, "wg")["public_key"]), [False])

    def test_refused_nothing_changes(self):
        cid, pks = self.ivan()
        before = self.st()
        with mock.patch.object(self.wg, "sync", side_effect=OSError("no")):
            self.assertRaises(OSError, self.swap, pks[0], "wg")
        self.assertEqual(self.st(), before)
        real = users.ServerManager._delete

        def fails(srv, pk, *a, **kw):
            if pk == pks[0]:
                raise users.UserError(Msg("srv.no_server"))
            return real(srv, pk, *a, **kw)
        with mock.patch.object(users.ServerManager, "_delete", fails):
            self.assertRaises(HTTPError, self.swap, pks[0], "wg")
        self.assertEqual(groups.members(self.st(), cid), pks)                                  # прежнее не ушло — нового нет
        self.assertEqual(len([c for c in self.e.srv.list_clients(self.e.target) if c.get("client") == cid]), 3)

    def test_same_unknown_and_full(self):
        cid, pks = self.ivan()
        self.assertEqual(self.swap(pks[0], "awg")["public_key"], pks[0])
        for bad in ("x", None, 5):
            self.assertEqual(self.key(self.swap, pks[0], bad), ("err.bad_value", "proto"))
        self.assertEqual(self.key(self.swap, s32c.K[5], "wg")[0], "err.not_found")
        with mock.patch.object(groups, "DEVICES_MAX", 3):                                       # места хватает: новое — вместо прежнего
            self.assertNotEqual(self.swap(pks[0], "wg")["public_key"], pks[0])

    def test_the_servers_call_follows_the_device(self):
        cid, pks = self.ivan()
        with mock.patch.object(self.e.srv, "sync_dials"):
            api.put_dial(Req({"dial": "198.51.100.9:5000"}), pks[0])
            new = self.swap(pks[0], "wg")["public_key"]
            self.assertEqual(self.st()["dial"].get(new), "198.51.100.9:5000")
            last = self.swap(new, "socks")["public_key"]                                        # это не VPN — звонить некому
        self.assertFalse(self.st()["dial"].get(last))

    def test_the_address_of_the_request(self):
        """Новая функция не забрала адрес соседней: «PUT /api/device-proto/…» — эта, «POST /api/devices/…» — прежняя."""
        who = lambda m, path: next(fn for method, rx, fn in panel.app.routes if method == m and rx.match(path))  # noqa: E731
        k = "%2FK%2B=" + "A" * 36
        self.assertEqual([who("PUT", "/api/device-proto/" + k), who("POST", "/api/devices/" + k), who("POST", "/api/socks-password/" + k)],
                         [api.device_proto, api.add_device, api.socks_password])


class StateTest(s32c.Server):
    def row(self, pk):
        return next(c for c in api_state.get_state(None)["clients"] if c["public_key"] == pk)

    def test_traffic_of_a_moved_device_since_the_move(self):
        cid, pks = self.ivan()
        pk = self.add("ТВ")["public_key"]
        self.spend(pk, 1000)
        api.add_device(Req({"from": pk}), cid)
        self.spend(pk, 30)
        self.assertEqual((self.row(pk)["traffic"]["month_rx"], self.row(pk)["traffic"]["total_rx"]), (30, 30))
        # перенесли в прошлом месяце: за этот — всё
        panel.store.mutate(lambda st: st["devices"][pk]["base"].update(month="2000-01"))
        self.assertEqual((self.row(pk)["traffic"]["month_rx"], self.row(pk)["traffic"]["total_rx"]), (1030, 30))
        self.spend(pks[0], 5)
        self.assertEqual(self.row(pks[0])["traffic"]["month_rx"], 5)

    def test_a_new_device_waits_and_is_not_off(self):
        cid, pks = self.ivan("up:uz1")
        new = api.add_device(Req({"name": "ТВ", "proto": "awg"}), cid)["public_key"]
        self.assertEqual((self.row(new)["enabled"], self.row(new)["wait"]), (False, True))
        self.assertNotIn("wait", self.row(pks[0]))
        self.e.srv.sync_devices()
        self.e.clients = self.e.srv.list_clients(self.e.target)
        self.assertEqual((self.row(new)["enabled"], "wait" in self.row(new)), (True, False))


class ShareTest(s32c.Server):
    """Личная ссылка: одна на клиента, внутри — выбор устройства."""

    def info(self, cid, device=None, **kw):
        tok = next(t for t, s in self.st()["shares"].items() if s["pk"] == cid)
        r = Req({})
        r.headers = {"X-Device": device} if device else {}
        self.e.clients = self.e.srv.list_clients(self.e.target)
        return api.share_data(r, tok)

    def test_one_device_nothing_new(self):
        d = self.info(self.add("Анна")["public_key"])
        self.assertFalse({"device", "devices"} & d.keys())
        self.assertTrue(d["config"]["conf"])

    def test_the_chosen_one(self):
        cid, pks = self.ivan()
        d = self.info(cid)
        self.assertEqual((d["device"], [(x["id"], x["name"], x["proto"], x["off"]) for x in d["devices"]]),
                         (pks[0], [(pks[0], "Телефон", "awg", False), (pks[1], "Роутер", "wg", False), (pks[2], "Браузер", "socks", False)]))
        w = self.info(cid, pks[1])
        self.assertEqual((w["device"], w["config"]["link"]), (pks[1], None))
        self.assertNotEqual(w["config"]["conf"], d["config"]["conf"])
        self.assertIsNone(self.info(cid, pks[2])["config"])                 # окно пользователя SOCKS5 — часть 5

    def test_not_somebody_elses(self):
        cid, pks = self.ivan()
        other = self.add("Анна")["public_key"]
        for x in (other, "nope", cid):
            self.assertEqual(self.info(cid, x)["device"], pks[0])

    def test_switched_off_one_by_one_has_no_config(self):
        cid, pks = self.ivan()
        api.edit_user(Req({"enabled": False}), pks[1])
        d = self.info(cid, pks[1])
        self.assertEqual((d["enabled"], d["config"], [x["off"] for x in d["devices"]]), (True, None, [False, True, False]))
        self.assertEqual(self.info(cid)["device"], pks[0])
        api.edit_user(Req({"enabled": False}), cid)                         # и когда отключён весь клиент
        self.assertIsNone(self.info(cid, pks[1])["config"])

    def test_the_whole_client_is_off(self):
        """Срок кончился: доступ отключён, а конфиг страница показывает, как и у клиента с одним устройством."""
        cid, pks = self.ivan()
        api.edit_user(Req({"enabled": False}), cid)
        d = self.info(cid)
        self.assertEqual((d["enabled"], bool(d["config"]), [x["off"] for x in d["devices"]]), (False, True, [False] * 3))

    def test_the_clients_name_is_not_there(self):
        """1.22.0: имени клиента ему не показываем; первое устройство создаётся с этим именем — вместо него протокол."""
        r = self.add("Иван", ("Иван", "awg"), ("Роутер", "wg"))
        d = self.info(r["client"])
        self.assertEqual([x["name"] for x in d["devices"]], ["AmneziaWG", "Роутер"])
        self.assertNotIn("Иван", json.dumps(d, ensure_ascii=False))


# ============================================================================================ вкладки
def st(clients=(), groups_=None, on=("awg", "wg", "socks"), **kw):
    """Состояние вкладок: клиенты — строки row()."""
    s = s31c.state(on=on, clients=list(clients), **kw)
    s.update(now=NOW, engine={}, target={"exists": True}, tag="1", version={}, panel={"access": "public"}, phase="ok", servers={}, speeds={})
    s["hosts"] = {"default": "203.0.113.5", "choices": ["203.0.113.5"],
                  "by_proto": {p: {"default": "203.0.113.5", "choices": ["203.0.113.5"]} for p in s31c.ALL}}
    if groups_:
        s["groups"] = groups_
    return s


def row(pk, name, proto="awg", ago=None, on=True, ip=None, of=None, dev=None, month=0, policy=None, limits=None, **kw):
    return {"public_key": pk, "name": name, "ip": ip or f"10.8.1.{ord(pk[-1])}", "proto": proto, "enabled": on, "has_config": proto != "socks",
            "live": {"handshake": NOW - ago} if ago is not None else None, "traffic": {"month_rx": 0, "month_tx": month, "total_rx": 0, "total_tx": month},
            "policy": {"outbound": "inherit", "rules_mode": "inherit", "rules": [], "note": "", **(policy or {})}, "limits": limits or {},
            "default": "up:u1", "effective": 1, "balanced": False, "share_url": "https://x/s/1", **({"client": of, "client_name": "Иван", "device": dev} if of else {}), **kw}


def ivan(policy=None, limits=None, **kw):
    """Иван: телефон (AmneziaWG, в сети), ноутбук (отключён), роутер (WireGuard, в сети); Анна — одно устройство."""
    same = {"policy": policy, "limits": limits}
    cs = [row("Ka", "Иван · Телефон", ago=30, of=C, dev="Телефон", month=100, **same), row("Kn", "Анна", ago=7000, month=50),
          row("Kb", "Иван · Ноутбук", on=False, of=C, dev="Ноутбук", month=20, **same),
          row("Kc", "Иван · Роутер", "wg", ago=60, ip="10.9.1.2", of=C, dev="Роутер", month=300, **same)]
    g = {C: {"name": "Иван", "enabled": True, "devices": ["Ka", "Kb", "Kc"],
             "traffic": {"month_rx": 0, "month_tx": 450, "total_rx": 0, "total_tx": 900, "by_out": {}}}}
    return st(cs, g, **kw)


TEXT = 'const text = (e) => e.textContent.replace(/\\s+/g, " ").trim(); const rows = () => $$("#cl-rows tr").filter((r) => !r.hidden).map(text);\n'


class ListTest(unittest.TestCase):
    def test_a_client_is_one_row(self):
        got = page(TEXT + '''const before = rows();
          await press(`[data-pk="c_iv"] [data-exp]`);
          const open = rows(), was = $("#modal").open, exp = $("[data-exp]").getAttribute("aria-expanded");
          await refresh(true); const polled = rows().length;
          await press(`[data-pk="c_iv"] [data-exp]`);
          return [before, open, !!was, exp, polled, rows().length];''', ivan())
        self.assertEqual(got[0], ["Иван3 устройства 2 в сети За месяц: 450 Б NL", "АннаAWG 10.8.1.110 1 ч назад За месяц: 50 Б NL"])
        self.assertEqual(got[1], [got[0][0], "ТелефонAWG 10.8.1.97 в сети За месяц: 100 Б", "НоутбукAWGотключён 10.8.1.98 — За месяц: 20 Б",
                                  "РоутерWG 10.9.1.2 в сети За месяц: 300 Б", got[0][1]])
        self.assertEqual(got[2:], [False, "true", 5, 2])            # стрелка окна не открывает, опрос строк не сворачивает

    def test_one_protocol_as_before(self):
        """Протокол у всех клиентов один: ни пометок, ни кнопок."""
        s = st([row("Ka", "Анна", ago=30), row("Kb", "Пётр")])
        self.assertEqual(page(TEXT + 'return [rows(), $$("#cl-protos").length, $$("[data-exp]").length];', s),
                         [["Анна 10.8.1.97 в сети За месяц: 0 Б NL", "Пётр 10.8.1.98 никогда За месяц: 0 Б NL"], 0, 0])

    def test_filter_by_protocol(self):
        got = page(TEXT + '''const out = [$$("#cl-protos button").map((b) => $(".pp-long", b).textContent + b.childNodes[2].textContent)];
          openClients.add("c_iv"); render();
          await press('[data-pick-proto="wg"]'); out.push(rows().length, $$("#cl-protos button").map((b) => b.getAttribute("aria-pressed")));
          await refresh(true); STATE.now += 1; STATE.tag = "2"; await refresh(true); out.push(rows().length);
          goTab("overview"); goTab("clients"); out.push(rows().length);
          await press('[data-pick-proto="awg"]'); out.push(rows().length);
          STATE.clients = STATE.clients.filter((c) => !c.client); delete STATE.groups; await refresh(); out.push(rows().length, clientProto);
          return out;''', ivan())
        self.assertEqual(got[0], ["Все · 2", "AmneziaWG · 2", "WireGuard · 1"])
        self.assertEqual(got[1:5], [4, ["false", "false", "true"], 4, 4])   # Иван и его устройства; опрос и другая вкладка фильтр не сбрасывают
        self.assertEqual(got[5:], [5, 1, ""])                               # протокол остался один — фильтра нет, видны все

    def test_search_finds_a_device(self):
        got = page(TEXT + '''openClients.add("c_iv"); render(); const f = (q) => { set("#client-search", q); return rows().map((x) => x.slice(0, 7)); };
          return [f("роутер"), f("10.9.1.2"), f("анна"), f("")];''', ivan())
        ivan4 = ["Иван3 у", "Телефон", "Ноутбук", "РоутерW"]
        self.assertEqual(got, [ivan4, ivan4, ["АннаAWG"], [*ivan4, "АннаAWG"]])

    def test_different_exits(self):
        """«По умолчанию» у протоколов разные — у клиента видны оба выхода, у устройств — свой."""
        s = ivan()
        s["clients"][3].update(default="up:u2", effective=2)
        got = page(TEXT + 'openClients.add("c_iv"); render(); return $$("#cl-rows tr").map((r) => $$(".line", r).map(text));', s)
        self.assertEqual(got, [["NL", "DE"], ["NL"], ["NL"], ["DE"], ["NL"]])

    def test_own_balancing_is_not_instead_of(self):
        """Клиент со своей балансировкой сейчас на втором выходе: это не «DE вместо NL»."""
        s = st([row("Ka", "Анна", policy={"outbound": "up:u1", "balance": ["u1", "u2"], "balance_fb": "block"}, default="up:u2", effective=2, balanced=True),
                row("Kb", "Пётр", policy={"outbound": "up:u1"}, effective=2)])
        got = page('return $$("#cl-rows tr").map((r) => r.children[4].textContent);', s)
        self.assertEqual(got, ["DE⚖️ балансировка", "DE вместо NLназначен вручную"])

    def test_speed_sort_and_soon(self):
        lim = {"quota": 460, "period": "month"}
        got = page(TEXT + '''S.speeds = { Ka: [1e6, 2e6], Kc: [1e6, 0] }; fillSpeeds(); const out = [$(`[data-pk="c_iv"] .cl-speed`).textContent];
          for (const k of ["name", "traffic", "activity"]) { clientSort = k; render(); out.push(rows().map((x) => x.slice(0, 4))); }
          STATE.clients[1].live.handshake = S.now - 1; STATE.tag = "2"; await refresh(); out.push(rows()[0].slice(0, 4));
          await press("#client-soon"); out.push(rows().length);
          return out;''', ivan(limits=lim))
        self.assertEqual(got, ["↓ 16 ↑ 16 Мбит/с", ["Анна", "Иван"], ["Иван", "Анна"], ["Иван", "Анна"], "Анна", 1])

    def test_a_client_off_and_a_device_waiting(self):
        s = ivan()
        s["groups"][C]["enabled"] = False
        s["clients"][2].update(wait=True)
        got = page(TEXT + 'openClients.add("c_iv"); render(); return rows().slice(0, 3);', s)
        self.assertEqual(got[0], "Иван3 устройстваотключён — За месяц: 450 Б NL")
        self.assertNotIn("отключён", got[2])                                # ждёт правил доли секунды — не «отключён»
        got = page('openClients.add("c_iv"); render(); return $$("#cl-rows tr").map((r) => r.classList.contains("row-off"));', ivan())
        self.assertEqual(got, [False, False, True, False, False])           # отключённое — серым, остальные нет


class PeopleTest(unittest.TestCase):
    """Где панель считает клиентов — людей, а не ключи."""

    def test_header_overview_and_exits(self):
        s = ivan(policy={"outbound": "up:u1"})
        got = page('''const out = [$("#status").textContent.match(/\\d+ клиент\\S*, \\d+ в сети/)[0]];
          tab = "overview"; render(); out.push($$(".track-count").map((x) => x.textContent));
          out.push(throughHtml(S.upstreams[0]).match(/клиент \\S+/g));
          return out;''', s)
        self.assertEqual(got[0], "2 клиента, 1 в сети")
        self.assertEqual(got[1][0][0], "2")
        self.assertEqual(sum("Иван" in x for x in got[2]), 1)               # одна строка, а не три

    def test_own_balancing_on_the_exits_card(self):
        s = st([row("Ka", "Анна", policy={"outbound": "up:u1", "balance": ["u1", "u2"], "balance_fb": "up:u3"})], default="direct")
        got = page('return S.upstreams.map((u) => throughHtml(u).replace(/<[^>]*>/g, ""));', s)
        self.assertEqual(["Анна" in x for x in got], [True, True, True])
        self.assertIn("езерв клиента", got[2])
        self.assertNotIn("езерв", got[1])

    def test_addresses_are_devices_and_people_are_counted(self):
        s = ivan()
        got = page('tab = "routing"; render(); return $("[data-addr-in] .small.muted").textContent;', s)
        self.assertIn("2 клиент", got)


# ============================================================================================ «Новый клиент»
class NewClientTest(unittest.TestCase):
    OK = 'if (m === "POST") { const n = body.devices ? 2 : 1; return { public_key: "Knew" + n, client: "c_new" }; } return {};'

    def posted(self, code, s=None, **kw):
        return page(f'await press("#add-client"); {code}\nawait press("#n-save"); return [LOG.filter((x) => x[0] === "POST"), TOASTS()];',
                    s or ivan(), srv=self.OK, **kw)

    def test_one_device_is_the_client(self):
        got = self.posted('set("#n-name", " Борис "); if ($("#n-d0").value !== "Борис" || !$("#n-d0").disabled) throw new Error("название");')
        self.assertEqual(got[0], [["POST", "users", {"name": "Борис"}]])

    def test_one_device_of_another_protocol(self):
        got = self.posted('set("#n-name", "Борис"); set("#n-p0", "wg");')
        self.assertEqual(got[0][0][2], {"name": "Борис", "proto": "wg"})

    def test_several(self):
        got = self.posted('''set("#n-name", "Борис"); await press("#n-dev-add"); set("#n-d1", "Роутер"); set("#n-p1", "wg");
          await press("#n-dev-add"); set("#n-d2", "лишнее"); await press('[data-rm="2"]'); set("#n-name", "Борис Б.");''')
        self.assertEqual(got[0][0][2], {"name": "Борис Б.", "devices": [{"name": "Борис Б.", "proto": "awg"}, {"name": "Роутер", "proto": "wg"}]})

    def test_a_name_typed_by_hand_stays(self):
        got = self.posted('''set("#n-name", "Борис"); await press("#n-dev-add"); set("#n-d0", "Телефон"); set("#n-d1", "ТВ"); set("#n-name", "Боря");''')
        self.assertEqual([d["name"] for d in got[0][0][2]["devices"]], ["Телефон", "ТВ"])

    def test_back_to_one(self):
        got = self.posted('''set("#n-name", "Борис"); await press("#n-dev-add"); set("#n-d0", "Телефон"); set("#n-d1", "ТВ"); await press('[data-rm="0"]');
          if ($("#n-d0").value !== "Борис" || !$("#n-d0").disabled) throw new Error("одно устройство — снова сам клиент");''')
        self.assertEqual(got[0][0][2], {"name": "Борис"})

    def test_nothing_is_sent_without_names(self):
        self.assertEqual(self.posted(""), [[], ["Укажите имя клиента"]])
        self.assertEqual(self.posted('set("#n-name", "Борис"); await press("#n-dev-add");'), [[], ["Укажите название устройства"]])

    def test_the_first_protocol_that_is_on(self):
        """Выбор — все протоколы (выключенный — с «Включить …», часть 4: test_v127_s32g), сначала — первый включённый."""
        code = 'await press("#add-client"); return [$$("#n-p0 option").map((o) => o.value), $("#n-p0").value];'
        self.assertEqual(page(code, ivan(on=("awg", "wg"))), [["awg", "wg", "socks"], "awg"])
        self.assertEqual(page(code, ivan(on=("socks",)))[1], "socks")
        self.assertEqual(page(code, ivan(on=()))[1], "awg")                 # новая установка: выключены все
        got = self.posted('set("#n-name", "Б");', ivan(on=("wg",)))
        self.assertEqual(got[0][0][2], {"name": "Б", "proto": "wg"})        # включён один WireGuard — клиент его, а не AmneziaWG

    def test_the_servers_address(self):
        """Входящий адрес — из адресов своего протокола и пока устройство одно."""
        s = ivan()
        s["hosts"]["by_proto"]["wg"]["choices"].append("198.51.100.8")
        got = page('''await press("#add-client"); set("#n-name", "Б"); const out = [!!$("#n-host")]; set("#n-p0", "wg"); out.push(!!$("#n-host")); $("#n-host").value = "198.51.100.8";
          await press("#n-dev-add"); out.push(!!$("#n-host")); await press('[data-rm="1"]'); set("#n-host", "198.51.100.8"); await press("#n-save");
          return [out, LOG.find((x) => x[0] === "POST")[2]];''', s, srv=self.OK)
        self.assertEqual(got, [[False, True, False], {"name": "Б", "proto": "wg", "host": "198.51.100.8"}])

    def test_the_error_is_at_its_row(self):
        srv = 'if (m === "POST") { const e = new Error("Нет"); e.field = "device_proto_1"; throw e; } return {};'
        got = page('''await press("#add-client"); set("#n-name", "Б"); await press("#n-dev-add"); set("#n-d1", "ТВ"); await press("#n-save");
          return [$$("#modal .invalid").map((e) => e.id), $("#modal").open, $("#n-save").disabled, TOASTS()];''', ivan(), srv=srv)
        self.assertEqual(got, [["n-p1"], True, False, ["Нет"]])


# ============================================================================================ окно клиента
CONF = 'if (u.endsWith("/config")) return { conf: "conf of " + u, link: u.includes("Kc") ? null : "vpn://x", filename: "1.conf" }; if (u === "cps") return { presets: [], server: {}, server_match: null }; '


class ClientWindowTest(unittest.TestCase):
    BAL = {"outbound": "up:u1", "balance": ["u1", "u2"], "balance_fb": "direct", "note": "n"}

    def saved(self, code, s, **kw):
        return page(f'editClient("Ka", "route"); {code}\nawait press("#c-save"); return [LOG.filter((x) => x[0] === "PUT"), TOASTS()];', s, srv=CONF + "return {};", **kw)

    def test_save_keeps_own_balancing(self):
        """Часть 3б: окно этих полей не слало, и «Сохранить» убирало балансировку клиента."""
        s = st([row("Ka", "Анна", policy=self.BAL)])
        got = self.saved('set("#c-note", "другая");', s)
        self.assertEqual(got[0], [["PUT", "clients/Ka", {"outbound": "up:u1", "balance": ["u1", "u2"], "balance_fb": "direct", "rules_mode": "inherit",
                                                       "rules": [], "note": "другая"}]])
        self.assertEqual(page('editClient("Ka", "route"); return [$("#c-out").value, $("#c-bal").hidden, $("#c-bal-fb").value];', s), ["balance", False, "direct"])

    def test_choose_and_drop_balancing(self):
        s = st([row("Ka", "Анна")])
        got = self.saved('''set("#c-out", "balance"); if ($("#c-bal").hidden) throw new Error("скрыто");
          const t = $$("#c-bal [data-rbal]"); t[2].checked = true; t[0].checked = true; set("#c-bal-fb", "up:u2");''', s)
        self.assertEqual({k: got[0][0][2][k] for k in ("outbound", "balance", "balance_fb")}, {"outbound": "up:u1", "balance": ["u1", "u3"], "balance_fb": "up:u2"})
        got = self.saved('set("#c-out", "up:u3"); if (!$("#c-bal").hidden) throw new Error("видно");', st([row("Ka", "Анна", policy=self.BAL)]))
        self.assertEqual((got[0][0][2]["outbound"], "balance" in got[0][0][2]), ("up:u3", False))

    def test_balancing_without_exits_is_not_saved(self):
        got = self.saved('set("#c-out", "balance"); set("#c-name", "Другая");', st([row("Ka", "Анна")]))
        self.assertEqual(got, [[], ["Отметьте хотя бы один выход для балансировки"]])

    def test_default_is_named_as_it_is(self):
        """#93: «По умолчанию» — балансировка, а не имя её запасного выхода; у разных протоколов — всё, что есть."""
        code = 'editClient("Ka", "route"); return $(\'#c-out option[value="inherit"]\').textContent;'
        s = lambda **kw: st([row("Ka", "Анна")], **kw)  # noqa: E731
        self.assertEqual(page(code, s()), "По умолчанию «NL»")
        self.assertEqual(page(code, s(default="up:u2", balance={"on": True, "skip": []})), "По умолчанию «Балансировка»")
        self.assertEqual(page(code, ivan(wg="up:u3")), "По умолчанию «NL, US»")
        self.assertEqual(page(code, ivan()), "По умолчанию «NL»")

    def test_the_common_goes_to_the_client(self):
        """Из окна клиента с устройствами общее — под его номером, а не под ключом одного устройства."""
        got = page('''editClient("Kb", "manage"); set("#c-name", "Пётр"); set("#c-quota", "5"); await press("#c-save"); await wait(20);
          editClient("c_iv", "manage"); await press("#c-toggle"); await wait(20);
          editClient("c_iv", "manage"); const p = press("#c-delete"); await wait(5); const q = $("#modal .ask-text").textContent; await press('#modal [data-ask="1"]'); await p;
          return [LOG.filter((x) => x[0] !== "GET").map((x) => [x[0], x[1]]), q];''', ivan(), srv=CONF + "return {};")
        self.assertEqual(got[0], [["PUT", "users/c_iv"], ["PUT", "limits/c_iv"], ["PUT", "clients/c_iv"], ["PUT", "users/c_iv"], ["DELETE", "users/c_iv"]])
        self.assertIn("все его устройства", got[1])

    def test_one_device_as_before(self):
        got = page(TEXT + '''editClient("Kn"); await wait(20);
          return [text($("#c-sub")), $("#c-devs").innerHTML, text($("#c-conn")), $$("#c-devlist .dev-line").map(text)];''', ivan(), srv=CONF + "return {};")
        self.assertEqual(got[0], "AmneziaWG · 10.8.1.110 · ключ Kn…")       # протокол — у клиентов их два
        self.assertEqual(got[1], "")
        self.assertIn("conf of users/Kn/config", got[2])
        self.assertEqual(got[3], ["АннаAmneziaWG · 10.8.1.110 1 ч назад50 Б"])

    def test_the_shown_device(self):
        got = page(TEXT + '''editClient("c_iv"); await wait(20); const see = () => [$$("#c-devs [data-dv]").findIndex((b) => b.getAttribute("aria-pressed") === "true"),
            text($("#c-devs p")), !!$("#c-cps"), !!$("#c-link"), text($("#c-conn pre"))];
          const out = [see()]; await press('#c-devs [data-dv="2"]'); await wait(20); out.push(see()); await press('#c-devs [data-dv="1"]'); out.push(text($("#c-devs p")));
          closeModal(); openClients.add("c_iv"); render(); $('[data-pk="Kc"]').fire("click"); await wait(20); out.push(see()[0]);
          return out;''', ivan(), srv=CONF + "return {};")
        self.assertEqual(got[0], [0, "AmneziaWG · 10.8.1.97", True, True, "conf of users/Ka/config"])
        self.assertEqual(got[1], [2, "WireGuard · 10.9.1.2", False, False, "conf of users/Kc/config"])      # без маскировки и vpn://
        self.assertEqual(got[2:], ["AmneziaWG · 10.8.1.98 · отключён", 2])  # строка устройства открывает его

    def test_a_late_answer_is_not_drawn(self):
        """Конфиг первого пришёл, когда смотрят уже другое: на экране был бы чужой QR-код."""
        srv = 'if (u.endsWith("Ka/config")) { await new Promise((r) => setTimeout(r, 60)); } ' + CONF + "return {};"
        got = page('editClient("c_iv"); await wait(5); await press(\'#c-devs [data-dv="2"]\'); await wait(90); return $("#c-conn pre").textContent;', ivan(), srv=srv)
        self.assertEqual(got, "conf of users/Kc/config")

    def test_rules_of_all_his_protocols(self):
        """Общие правила в окне — действующие хоть на одно устройство; «только …» — с пометкой; копия «Своих» — из них же."""
        rules = [s31c.rule("r1", "direct", name="Все"), s31c.rule("r2", "block", "wg", name="Роутерам"), s31c.rule("r3", "block", "socks", name="Прокси")]
        got = page(TEXT + '''editClient("c_iv", "route"); const a = $$("#c-rules .rule-name").map(text); await press('#c-mode [data-v="custom"]'); await press("#c-save");
          editClient("Kn", "route"); return [a, $$("#c-rules .rule-name").map(text), LOG.find((x) => x[0] === "PUT")[2].rules.map((r) => [r.comment, "protos" in r])];''',
                   ivan(rules=rules), srv=CONF + "return {};")
        self.assertEqual(got, [["Все", "Роутерамтолько WireGuard"], ["Все"], [["Все", False], ["Роутерам", False]]])


class LoneTest(unittest.TestCase):
    def test_a_lone_device_with_a_number_is_a_plain_client(self):
        """Единственное устройство ждёт правил — номер у клиента ещё есть, а вид — как у клиента с одним устройством."""
        s = st([row("Ka", "Анна", of=C, dev="Анна", wait=True, on=False)], {C: {"name": "Анна", "enabled": True, "devices": ["Ka"], "traffic": {}}})
        got = page(TEXT + 'editClient("Ka", "manage"); return [rows(), $("#c-devs").innerHTML, text($("#c-sub")).slice(0, 9)];', s)
        self.assertEqual(got, [["Анна 10.8.1.97 никогда За месяц: 0 Б NL"], "", "10.8.1.97"])


class DevicesTest(unittest.TestCase):
    """«+ Добавить устройство», «Из клиентов», окно устройства — и окно клиента после них."""
    # сервер: добавили — у Анны (Kn) два устройства под номером; удалили или отделили — устройства нет
    SRV = CONF + '''if (m === "POST" && u === "devices/Kn") { const d = { ...STATE.clients[1], public_key: "Kz", client: "c_an", client_name: "Анна", device: body.name || "Пётр" };
        Object.assign(STATE.clients[1], { client: "c_an", client_name: "Анна", device: "Анна" }); STATE.clients.push(d);
        STATE.groups.c_an = { name: "Анна", enabled: true, devices: ["Kn", "Kz"], traffic: {} }; return { public_key: "Kz", client: "c_an" }; }
      if ((m === "POST" && u.startsWith("devices-detach/")) || (m === "DELETE" && u === "users/Kb")) { STATE.groups.c_iv.devices = STATE.groups.c_iv.devices.filter((x) => !u.endsWith(x));
        STATE.clients = STATE.clients.filter((c) => !u.endsWith(c.public_key)); return {}; }
      if (u.startsWith("device-proto/")) { STATE.groups.c_iv.devices[0] = "Kq"; STATE.clients[0] = { ...STATE.clients[0], public_key: "Kq", proto: "wg" }; return { public_key: "Kq", client: "c_iv" }; }
      return {};'''

    def run_(self, code, s=None, **kw):
        return page(TEXT + code, s or ivan(), srv=self.SRV, **kw)

    def test_typed_survives_a_new_device(self):
        """Клиент с одним устройством получил второе: набранное в окне остаётся, «Сохранить» — уже под его номером."""
        got = self.run_('''editClient("Kn", "manage"); set("#c-quota", "7"); set("#c-note", "з"); await press("#c-dev-add"); set("#a-name", "ТВ"); set("#a-proto", "wg"); await press("#a-ok"); await wait(20);
          const seen = [$("#c-quota").value, $("#modal2").open, $("#modal").open, $$("#c-devlist .dev-line").length, $$("#c-devs [data-dv]").findIndex((b) => b.getAttribute("aria-pressed") === "true")];
          await press("#c-save"); return [seen, LOG.filter((x) => ["POST", "PUT"].includes(x[0])).map((x) => [x[1], x[2]])];''')
        self.assertEqual(got[0], ["7", False, True, 2, 1])
        self.assertEqual(got[1][0], ["devices/Kn", {"name": "ТВ", "proto": "wg"}])
        self.assertEqual([x[0] for x in got[1][1:]], ["limits/c_an", "clients/c_an"])
        self.assertEqual(got[1][2][1]["note"], "з")

    def test_the_config_on_the_screen_follows(self):
        got = self.run_('''editClient("Kn"); await wait(20); const a = $("#c-conn pre").textContent; $("#c-conn").dataset.mine = "1"; $("#c-conn pre").textContent = "тот же";
          await press("#c-view [data-v=manage]"); await press("#c-dev-add"); set("#a-name", "ТВ"); await press("#a-ok"); await wait(20); return [a, $("#c-conn pre").textContent];''')
        self.assertEqual(got, ["conf of users/Kn/config", "conf of users/Kz/config"])
        # переименовали другое — показанное не перечитывается (в нём может быть набранная маскировка)
        got = self.run_('''editClient("c_iv"); await wait(20); $("#c-conn pre").textContent = "тот же"; await press("#c-view [data-v=manage]"); await press('#c-devlist [data-dv="2"]');
          set("#d-name", "Дом"); await press("#d-save"); await wait(20); return [$("#c-conn pre").textContent, LOG.filter((x) => x[0] === "PUT")];''')
        self.assertEqual(got, ["тот же", [["PUT", "users/Kc", {"name": "Дом"}]]])

    def test_name_is_needed(self):
        got = self.run_('''editClient("Kn", "manage"); await press("#c-dev-add"); await press("#a-ok"); const a = [TOASTS(), $("#modal2").open, $("#a-ok").disabled]; closeModal2();
          editClient("c_iv", "manage"); await press('#c-devlist [data-dv="0"]'); set("#d-name", " "); await press("#d-save"); return [a, TOASTS().length, LOG.filter((x) => x[0] !== "GET").length];''')
        self.assertEqual(got, [[["Укажите название устройства"], True, False], 2, 0])

    def test_from_clients(self):
        """Кого можно перенести; что пропадает — сказано, когда отметили; следующий — уже к номеру клиента."""
        s = ivan()
        s["clients"] += [row("Kp", "Пётр"), row("Kr", "Рома")]
        got = self.run_('''editClient("Kn", "manage"); await press("#c-dev-add"); const names = $$("#a-from .dev-main").map(text); await press('#a-mode [data-v="1"]');
          const a = [$("#a-ok").disabled, $("#a-warn").hidden, text($("#a-ok"))]; for (const x of $$("#a-from input[type=checkbox]")) { x.checked = true; x.fire("change"); }
          const b = [$("#a-ok").disabled, $("#a-warn").hidden, $("#a-warn").textContent.includes("«Анна»")]; await press("#a-ok"); await wait(20);
          return [names, a, b, LOG.filter((x) => x[0] === "POST"), $("#modal2").open];''', s)
        self.assertEqual(got[0], ["Пётр", "Рома"])                          # ни самой Анны, ни Ивана с тремя устройствами
        self.assertEqual(got[1:3], [[True, True, "Перенести"], [False, False, True]])
        self.assertEqual(got[3], [["POST", "devices/Kn", {"from": "Kp"}], ["POST", "devices/c_an", {"from": "Kr"}]])
        self.assertFalse(got[4])

    def test_nobody_to_move(self):
        s = ivan()
        s["clients"].pop(1)
        self.assertEqual(self.run_('editClient("c_iv", "manage"); await press("#c-dev-add"); return $$("#a-mode").length;', s), 0)

    def test_no_more_than_the_server_takes(self):
        s = ivan()
        s["groups"][C]["devices"] += [f"K{i}" for i in range(groups.DEVICES_MAX - 3)]
        code = 'editClient("c_iv", "manage"); return [DEVICES_MAX, $("#c-dev-add").hidden, !!$("#c-dev-plus")];'
        self.assertEqual(self.run_(code, s), [groups.DEVICES_MAX, True, False])
        self.assertEqual(self.run_(code)[1:], [False, True])

    def test_the_device_window(self):
        got = self.run_('''const go = async (i, f) => { editClient("c_iv", "manage"); await press(`#c-devlist [data-dv="${i}"]`); await f(); await wait(20); };
          const out = [];
          await go(1, async () => { out.push(text($("#d-toggle"))); await press("#d-toggle"); });
          await go(0, async () => { out.push(text($("#d-toggle"))); await press("#d-toggle"); });
          await go(2, async () => press("#d-apart")); out.push($$("#c-devlist .dev-line").length);
          await go(1, async () => { const p = press("#d-delete"); await wait(5); out.push($("#modal2 .ask-text").textContent); await press('#modal2 [data-ask="1"]'); await p; });
          return [out, LOG.filter((x) => x[0] !== "GET")];''')
        self.assertEqual(got[0], ["Включить", "Отключить", 2, "Удалить устройство «Ноутбук» навсегда? Его конфиг перестанет работать."])
        self.assertEqual(got[1], [["PUT", "users/Kb", {"enabled": True}], ["PUT", "users/Ka", {"enabled": False}], ["POST", "devices-detach/Kc", None], ["DELETE", "users/Kb", None]])

    def test_detached_the_first_of_two(self):
        """Осталось одно: окно — прежнего клиента (уже без номера), а не отделённого."""
        srv = CONF + '''if (u.startsWith("devices-detach/")) { delete STATE.groups; for (const c of STATE.clients) delete c.client;
          STATE.clients[0].name = "Иван · Телефон"; STATE.clients[2].name = "Иван"; } return {};'''
        s = ivan()
        s["clients"].pop(3)
        s["groups"][C]["devices"] = ["Ka", "Kb"]
        got = page('''editClient("c_iv", "manage"); await press('#c-devlist [data-dv="0"]'); await press("#d-apart"); await wait(20); set("#c-note", "x"); await press("#c-save");
          return LOG.filter((x) => x[0] === "PUT").map((x) => x[1]);''', s, srv=srv)
        self.assertEqual(got, ["clients/Kb"])

    def test_another_protocol(self):
        got = self.run_('''editClient("c_iv", "manage"); await press('#c-devlist [data-dv="0"]'); const w = [$("#d-proto-warn").hidden]; set("#d-proto", "wg"); w.push($("#d-proto-warn").hidden);
          set("#d-proto", "awg"); w.push($("#d-proto-warn").hidden); set("#d-proto", "wg"); await press("#d-save"); await wait(20);
          return [w, LOG.filter((x) => x[0] === "PUT"), text($("#c-devlist .dev-line"))];''')
        self.assertEqual(got[:2], [[True, False, True], [["PUT", "device-proto/Ka", {"proto": "wg"}]]])
        self.assertIn("WireGuard", got[2])

    def test_the_only_device_has_only_a_protocol(self):
        """У клиента с одним устройством остальное — это сам клиент. Протокол выбирают, и когда включён один (часть 4: выключенный — с
        «Включить …»)."""
        code = '''editClient("Kn", "manage"); await press('#c-devlist [data-dv="0"]');
          return ["#d-name", "#d-toggle", "#d-apart", "#d-delete", "#d-proto"].map((s) => !!$(s));'''
        self.assertEqual(self.run_(code), [False, False, False, False, True])
        self.assertEqual(self.run_(code, st([row("Kn", "Анна")], on=("awg",))), [False, False, False, False, True])

    def test_the_client_is_gone(self):
        """Последнее устройство удалили в другом месте: окно закрывается, а не падает."""
        got = self.run_('''editClient("c_iv", "manage"); await press('#c-devlist [data-dv="0"]'); STATE.clients = []; delete STATE.groups; await press("#d-toggle"); await wait(20);
          return [$("#modal").open, $("#modal2").open];''')
        self.assertEqual(got, [False, False])


class ClientRulesTest(unittest.TestCase):
    """«Маршрутизация» → «Правила клиентов»: клиент — одна карточка, правка правила его балансировку не трогает."""
    OWN = {"rules_mode": "custom", "rules": [s31c.rule("r1", "direct"), s31c.rule("r2", "block")]}

    def run_(self, code, s):
        return page(TEXT + code, s, srv="return {};", tab="routing")

    def test_a_card_per_client(self):
        got = self.run_('return [$$(".cr-card").map((c) => c.dataset.cr), text($(".cr-who")).slice(0, 17), openClientRule() || $$("#rw-pk option").map((o) => o.textContent)];',
                        ivan(policy=self.OWN))
        self.assertEqual(got[0], [C])
        self.assertEqual(got[1], "Иван 3 устройства")
        self.assertEqual(got[2][1:], ["Иван — 3 устройства", "Анна — 10.8.1.110"])

    def test_a_rule_change_keeps_balancing(self):
        own = {**self.OWN, "outbound": "up:u1", "balance": ["u1", "u2"], "balance_fb": "direct"}
        got = self.run_('''await saveClientRules(customClients()[0], { rules: [] }); await saveClientRules(customClients()[0], { outbound: "up:u3" });
          return LOG.map((x) => [x[1], x[2].outbound, x[2].balance, x[2].balance_fb]);''', ivan(policy=own))
        self.assertEqual(got, [["clients/c_iv", "up:u1", ["u1", "u2"], "direct"], ["clients/c_iv", "up:u3", None, None]])

    def test_balancing_is_chosen_in_the_window(self):
        own = {**self.OWN, "outbound": "up:u1", "balance": ["u1", "u2"], "balance_fb": "direct"}
        got = self.run_('''const v = $("[data-cr-out]").value; await press("[data-cr-bal]"); const a = [$("#modal").open, $("#c-out").value]; closeModal();
          return [v, text($("[data-cr-bal]")), a, LOG.filter((x) => x[0] === "PUT").length];''', ivan(policy=own))
        self.assertEqual(got, ["balance", "⚖ NL · DE", [True, "balance"], 0])
        got = self.run_('''set("[data-cr-out]", "balance"); await wait(5); return [$("[data-cr-out]").value, $("#modal").open, $("#c-out").value, $("#c-bal").hidden, LOG.filter((x) => x[0] === "PUT").length];''',
                        ivan(policy=self.OWN))
        self.assertEqual(got, ["inherit", True, "balance", False, 0])       # выходы ещё не выбраны — ничего не сохранено

    def test_traffic_of_a_rule_is_the_clients(self):
        s = ivan(policy=self.OWN)
        for c in s["clients"]:
            if c.get("client"):
                c["rule_traffic"] = {"r1": [1, 2048]}
        self.assertIn("2 КБ", self.run_('return text($(\'[data-rtr-c="r1"]\'));', s))


# ============================================================================================ личная страница
class SharePageTest(unittest.TestCase):
    SRV = '''const cfg = (k) => ({ conf: "conf " + k, link: k === "Kc" ? null : "vpn://" + k, filename: "1.conf" });
      const id = ["Ka", "Kb", "Kc"].includes(dev) ? dev : "Ka";
      return { enabled: true, now: 1000, handshake: 990, traffic: {}, limits: {}, has_config: true, config: id === "Kb" ? null : cfg(id), device: id,
        devices: [["Ka", "Телефон", 990], ["Kb", "Ноутбук", null], ["Kc", "Роутер", 100]].map(([i, name, handshake]) => ({ id: i, name, proto: "awg", off: i === "Kb", handshake })) };'''
    SEE = 'const see = () => [$$(".dev-chip").map((b) => [b.textContent, b.getAttribute("aria-pressed") === "true", !!$(".dot.ok", b)]), ($("pre") || $(".notice")).textContent, !!$("#s-link")];\n'

    def setUp(self):
        self.see = 'const $$ = (s) => [...document.querySelectorAll(s)];\n' + self.SEE

    def test_choose_a_device(self):
        got = share(self.see + '''const out = [see()]; const go = async (i) => { $$(".dev-chip")[i].click(); await wait(10); out.push(see()); }; await go(2); await go(1);
          return [out, LOG];''', self.SRV)
        self.assertEqual(got[0][0], [[["Телефон", True, True], ["Ноутбук", False, False], ["Роутер", False, False]], "conf Ka", True])
        self.assertEqual(got[0][1][1:], ["conf Kc", False])                 # WireGuard — без vpn://
        self.assertEqual(got[0][2][1:], ["Устройство отключено", False])
        self.assertEqual([x[1] for x in got[1]], [None, "Kc", "Kb"])         # ключ — заголовком, в адресе его нет
        self.assertFalse(any("K" in x[0].replace("TOKEN", "") for x in got[1]))

    def test_one_device_as_before(self):
        srv = 'return { enabled: true, now: 1000, handshake: 990, traffic: {}, limits: {}, has_config: true, config: { conf: "c", link: "vpn://1", filename: "1" } };'
        self.assertEqual(share(self.see + 'return [see(), $("#share-devs").innerHTML];', srv), [[[], "c", True], ""])

    def test_the_minutes_answer(self):
        """Раз в минуту меняются состояние и точки; страница заново — когда поменялись сами устройства."""
        got = share(self.see + '''$("pre").textContent = "открыто"; await load(false); const a = $("pre").textContent; SECOND = true; await load(false); return [a, $("pre").textContent, $$(".dev-chip").length];''',
                    "globalThis.SECOND ??= false; const d = await (async () => {" + self.SRV + "})(); if (globalThis.SECOND) d.devices.pop(); return d;")
        self.assertEqual(got, ["открыто", "conf Ka", 2])

    def test_a_late_answer(self):
        srv = 'if (dev === "Kc") await new Promise((r) => setTimeout(r, 40));\n' + self.SRV
        got = share(self.see + '''$$(".dev-chip")[2].click(); await wait(5); $$(".dev-chip")[0].click(); await wait(80); return see()[1];''', srv)
        self.assertEqual(got, "conf Ka")


if __name__ == "__main__":
    unittest.main()

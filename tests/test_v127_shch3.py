"""1.27.0, «Решения Щ», часть 3 (проверка Щ): откат и копии — ссылка на выход, которого нет, и испорченная запись «По умолчанию» —
«Блокировать» (Щ2.01, Щ4.11, Щ2.07), обратные выходы глазами 1.26.0 (Щ2.06, Щ2.09, Щ2.10), порты обратных выходов при восстановлении
(Щ2.02, Щ2.04, Щ2.18) и в файрволе (Щ4.09), звонок клиенту после копии без сервера (Щ2.16); панель: окно и карточка выхода, «Обзор»,
«Адреса сервера», журнал (Щ4.01 — Щ4.05).
python3 -m unittest tests.test_v127_shch3"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import awgconf, awgserver, config, engine, panel, protos, revexit, system, wginput  # noqa: E402
from app.api import addrs as api_addrs, backup, clients as api_clients, exits  # noqa: E402
from app.engine import tunnels  # noqa: E402
from app.engine.common import UpRT  # noqa: E402
from app.store import Store  # noqa: E402
from app.web import HTTPError  # noqa: E402
import test_v127_backup as tb  # noqa: E402
import test_v127_s31c as s31c  # noqa: E402
import test_v127_s31l as s31l  # noqa: E402

rev, up = s31l.rev, s31l.up
ORD = rev(endpoint="198.51.100.1:5").replace("ListenPort = 51936\n", "")
R = lambda body: type("R", (), {"json": lambda s, *a: body})()  # noqa: E731


def blank() -> None:
    """Состояние панели без остатков других тестов: копия с ними может не восстановиться."""
    panel.store.mutate(lambda st: st.update(upstreams=[], lists=[], clients={}, dial={}, chost={}, routing={"default": "direct", "rules": []}))


def rule(rid, ids, fb="direct"):
    return {"id": rid, "lists": ["n1"], "outbound": "up:" + ids[0], "enabled": True, "comment": "", "balance": ids, "balance_fb": fb}


def st_of(ups, rules=(), default="direct", balance=None, clients=None):
    r = {"default": default, "rules": list(rules)}
    if balance:
        r["balance"] = balance
    return {"upstreams": list(ups), "routing": r, "clients": clients or {}, "settings": {}}


# ======================================================================= Щ2.09, Щ2.10: на диске для 1.26.0
class ForThePreviousReleaseTest(unittest.TestCase):
    """Кого ведёт включённый обратный выход, в 1.26.0 ждут; кого он и здесь не вёл — идут как шли."""

    def fb(self, ups, ids, fb="direct"):
        st = st_of(ups, [rule("r1", ids, fb)])
        d = revexit.to_disk(st)
        self.assertEqual(revexit.from_disk(json.loads(json.dumps(d))), st)          # и обратно — всё как было
        return d["routing"]["rules"][0]["balance_fb"]

    def test_rule_with_balancing(self):
        on, off, other = up("ur", 1, rev()), up("ur", 1, rev(), enabled=False), up("uo", 2, ORD)
        self.assertEqual(self.fb([on], ["ur"]), "block")
        self.assertEqual(self.fb([on, {**other, "enabled": False}], ["ur", "uo"]), "block")       # сосед выключен
        self.assertEqual(self.fb([on, other], ["uo", "ur"]), "block")                             # сосед может лежать
        self.assertEqual(self.fb([off], ["ur"]), "direct")                                        # и здесь шли по резерву
        self.assertEqual(self.fb([off, other], ["ur", "uo"]), "direct")
        self.assertEqual(self.fb([on, other], ["uo"]), "direct")                                  # обратного в правиле нет

    def test_clients_own_rule(self):
        st = st_of([up("ur", 1, rev()), up("uo", 2, ORD, enabled=False)], clients={"pk": {"rules": [rule("c1", ["uo", "ur"], "up:uo")]}})
        d = revexit.to_disk(st)
        self.assertEqual(d["clients"]["pk"]["rules"][0]["balance_fb"], "block")
        self.assertEqual(revexit.from_disk(d), st)

    def test_default_with_balancing(self):
        def dflt(*ups, skip=()):
            st = st_of(ups, default="direct", balance={"on": True, "skip": list(skip)})
            d = revexit.to_disk(st)
            self.assertEqual(revexit.from_disk(json.loads(json.dumps(d))), st)
            return d["routing"]["default"]
        on, off, other = up("ur", 1, rev()), up("ur", 1, rev(), enabled=False), up("uo", 2, ORD)
        self.assertEqual(dflt(on), "block")
        self.assertEqual(dflt(on, other), "block")
        self.assertEqual(dflt(on, other, skip=["ur"]), "direct")
        self.assertEqual(dflt(off, other), "direct")
        st = st_of([on], default="direct", balance={"on": False, "skip": []})
        self.assertEqual(revexit.to_disk(st)["routing"]["default"], "direct")                    # балансировка выключена

    def test_its_own_fallback(self):
        d = revexit.to_disk(st_of([up("u1", 1, rev()), up("u2", 2, rev(51937), enabled=False, fallback="up:uo"), up("uo", 3, ORD)]))
        self.assertEqual([u["fallback"] for u in d["upstreams"]], ["block", "up:uo", "direct"])
        keep = d["settings"][revexit.KEEP]
        self.assertEqual((keep["up"], sorted(keep["cfg"])), ({"u1": "direct"}, ["u1", "u2"]))
        # конфиг выключенного 1.26.0 тоже должен разобрать: иначе он не восстановит копию целиком
        self.assertEqual(awgconf.parse_upstream(d["upstreams"][1]["config"]).endpoint, "127.0.0.1:51937")

    def test_choice_made_there_stays(self):
        """Выключенному в 1.26.0 выбрали «Блокировать» — это выбор человека, а не наша отметка."""
        d = revexit.to_disk(st_of([up("u2", 2, rev(51937), enabled=False)]))
        d["upstreams"][0]["fallback"] = "block"
        self.assertEqual(revexit.from_disk(d)["upstreams"][0]["fallback"], "block")


# ======================================================================= Щ4.11: резерв удалили в 1.26.0
class DeletedThereTest(unittest.TestCase):
    def back(self, st, gone="ux"):
        d = json.loads(json.dumps(revexit.to_disk(st)))
        d["upstreams"] = [u for u in d["upstreams"] if u["id"] != gone]
        return revexit.from_disk(d)

    def test_three_places(self):
        ups = [up("ux", 1, ORD), up("ur", 2, rev(), fallback="up:ux")]
        own = {"pk": {"rules": [rule("c1", ["ur"], "up:ux")]}}
        for gone, want in (("ux", "block"), ("", "up:ux")):
            st = self.back(st_of(ups, [rule("r1", ["ur"], "up:ux")], "up:ux", {"on": True, "skip": ["ux"]}, own), gone)
            self.assertEqual((st["upstreams"][-1]["fallback"], st["routing"]["rules"][0]["balance_fb"], st["routing"]["default"],
                              st["clients"]["pk"]["rules"][0]["balance_fb"]), (want,) * 4)

    def test_a_circle_is_block(self):
        """Там обратный выход поставили резервом его же резерва: круг в копии разорвали бы резервом «Напрямую»."""
        d = revexit.to_disk(st_of([up("ux", 1, ORD, fallback="block"), up("uy", 3, ORD, fallback="up:ux"), up("ur", 2, rev(), fallback="up:uy")]))
        d["upstreams"][0]["fallback"] = "up:ur"
        self.assertEqual([u["fallback"] for u in revexit.from_disk(d)["upstreams"]], ["up:ur", "up:ux", "block"])


# ======================================================================= Щ2.06: конфиг поправили в 1.26.0
class EditedThereTest(unittest.TestCase):
    def back(self, edit, port=51936):
        d = revexit.to_disk(st_of([up("ur", 1, rev(port))]))
        d["upstreams"][0]["config"] = edit(d["upstreams"][0]["config"])
        return revexit.from_disk(d)["upstreams"][0]["config"]

    def test_edit_stays_our_line_goes(self):
        got = self.back(lambda c: c.replace("0.0.0.0/0", "10.0.0.0/8"))
        self.assertNotIn("Endpoint", got)
        self.assertEqual(got, rev().replace("0.0.0.0/0", "10.0.0.0/8"))
        self.assertEqual(revexit.listen_port({"config": got}), 51936)

    def test_port_changed_there(self):
        got = self.back(lambda c: c.replace("ListenPort = 51936", "ListenPort = 52000"))
        self.assertEqual((revexit.listen_port({"config": got}), "127.0.0.1" in got), (52000, False))

    def test_any_form_of_the_line(self):
        for line in ("endpoint=127.0.0.1:51936", "  Endpoint =\t127.0.0.1:51936  "):
            got = self.back(lambda c, line=line: c.replace("Endpoint = 127.0.0.1:51936\n", "").rstrip("\n") + "\n" + line)
            self.assertEqual(revexit.listen_port({"config": got}), 51936, line)
        self.assertEqual(revexit.listen_port({"config": self.back(lambda c: c.replace("\n", "\r\n") + "# x")}), 51936)

    def test_not_a_reverse_exit_any_more(self):
        """Вписали настоящий адрес или убрали ListenPort — это выбор человека: как есть, а не конфиг, который не разобрать."""
        for edit in (lambda c: c.replace("127.0.0.1:51936", "203.0.113.4:51936"), lambda c: c.replace("ListenPort = 51936\n", ""),
                     lambda c: c.replace("127.0.0.1:51936", "127.0.0.1:5193")):
            d = revexit.to_disk(st_of([up("ur", 1, rev())]))
            want = d["upstreams"][0]["config"] = edit(d["upstreams"][0]["config"])
            self.assertEqual(revexit.from_disk(d)["upstreams"][0]["config"], want)


# ======================================================================= Щ2.07: запись испорчена в файле
class BrokenRecordTest(unittest.TestCase):
    def setUp(self):
        # с адресом панели запуск сам пишет в блоки протоколов (Store.split_hosts): испорченный блок он заменил бы пустым
        p = mock.patch.object(config, "PUBLIC_HOST", "203.0.113.5")
        p.start()
        self.addCleanup(p.stop)

    def load(self, wg=None, routing=None, ups=()):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "state.json")
        Store(p)
        with open(p) as f:
            st = json.load(f)
        st["upstreams"] = list(ups) or [up("u1", 1, ORD)]
        st["routing"] = routing or {"default": "direct", "rules": []}
        if wg is not None:
            st["settings"]["wg"] = wg
        with open(p, "w") as f:
            json.dump(st, f)
        s = Store(p)
        with open(p) as f:                                                  # и на диске
            disk = json.load(f)
        self.assertEqual((disk["settings"].get("wg"), disk["routing"]["default"]), (s.state["settings"].get("wg"), s.state["routing"]["default"]))
        return s.state

    def test_not_readable_is_block_not_amneziawg(self):
        for r in ("up:u1", 5, {}, [], {"default": 5}, {"balance": {"on": True}}, "", False):
            self.assertEqual(protos.route(self.load({"on": True, "route": r}), "wg"), {"default": "block"}, r)
            st = {"routing": {"default": "direct", "rules": []}, "settings": {"socks": {"on": True, "route": r}}, "upstreams": []}
            self.assertEqual((protos.fix_broken(st), protos.route(st, "socks")), (True, {"default": "block"}), r)      # и у прокси (Я13б.15)
        for sec in ("x", [], 5):
            st = self.load(sec)
            self.assertEqual(protos.route(st, "wg"), {"default": "block"}, sec)
            self.assertEqual(st["settings"]["wg"]["client_host"], "203.0.113.5")                   # остальное у протокола — как без блока

    def test_no_record_is_amneziawg(self):
        for wg in (None, {"on": True}, {"on": True, "route": None}):
            st = self.load(wg)
            self.assertIs(protos.route(st, "wg"), st["routing"])

    def test_balancing_of_a_wrong_kind(self):
        """Проход на ней падал; «Напрямую» рядом с ней — запасной путь балансировки, а не выбор «мимо выходов»."""
        for bad in (5, "on", [1], True):
            for dflt, want in (("up:u1", "up:u1"), ("direct", "block"), ("block", "block")):
                st = self.load({"route": {"default": dflt, "balance": bad}}, {"default": dflt, "rules": [], "balance": bad})
                for p in ("awg", "wg"):
                    r = protos.route(st, p)
                    self.assertEqual((r["default"], "balance" in r), (want, False), (p, bad, dflt))
        for empty in (False, 0, "", []):
            st = self.load(None, {"default": "direct", "rules": [], "balance": empty})
            self.assertEqual((st["routing"]["default"], "balance" in st["routing"]), ("direct", False), empty)

    def test_address_beside_direct(self):
        st = self.load(None, {"default": "direct", "default_src": "198.51.100.7", "rules": [], "balance": 5})
        self.assertEqual(st["routing"]["default"], "block")

    def test_skip_of_a_wrong_kind(self):
        for skip in (5, "u1", {"u1": 1}):
            rec = lambda: {"default": "up:u1", "balance": {"on": True, "skip": skip}}  # noqa: B023,E731
            st = self.load({"route": rec()}, {**rec(), "rules": []})
            for p in ("awg", "wg"):
                self.assertEqual(protos.route(st, p)["balance"], {"on": True, "skip": []}, (p, skip))
                self.assertEqual(panel.engine.balance_ids(st, p), ["u1"])
        st = self.load({"route": {"default": "up:u1", "balance": {"on": True}}})
        self.assertEqual(protos.route(st, "wg")["balance"], {"on": True})                          # списка нет — не порча

    def test_default_of_amneziawg(self):
        self.assertEqual(self.load(None, {"default": 5, "rules": []})["routing"]["default"], "block")

    def test_good_state_is_not_written_again(self):
        good = {"settings": {"wg": {"route": {"default": "direct", "balance": {"on": False, "skip": []}}}, "socks": {"on": False}},
                "routing": {"default": "direct", "rules": [], "balance": {"on": True, "skip": ["u1"]}}}
        was = json.loads(json.dumps(good))
        self.assertFalse(protos.fix_broken(good))
        self.assertEqual(good, was)


# ======================================================================= Щ2.01: копия из 1.26.0
class DeletedExitInACopyTest(unittest.TestCase):
    def clean(self, **proto):
        return backup.clean_backup_state({"upstreams": [up("u1", 1, ORD)], "routing": {"default": "direct", "rules": []}, "lists": [],
                                          "settings": {p: {"route": r} for p, r in proto.items()}})

    def test_block_and_restored(self):
        for p in ("wg", "socks"):
            self.assertEqual(protos.route(self.clean(**{p: {"default": "up:gone"}}), p), {"default": "block"})
            st = self.clean(**{p: {"default": "up:u1", "balance": {"on": True, "skip": ["gone", "u1"]}}})
            self.assertEqual(protos.route(st, p), {"default": "up:u1", "balance": {"on": True, "skip": ["u1"]}})

    def test_broken_is_still_refused(self):
        """Копию с записью, которую не разобрать, проверка отвергает и называет поле — молча «Блокировать» было бы хуже."""
        for r in ({"default": 5}, "up:u1", {"default": "up:u1", "balance": 5}):
            with self.assertRaises(HTTPError) as cm:
                self.clean(wg=r)
            self.assertEqual((cm.exception.detail.key, cm.exception.detail.p), ("err.backup_field", {"field": "settings.wg.route"}))
        with self.assertRaises(HTTPError):                                  # 1.26.0 своё «По умолчанию» знает: там такого не бывает
            backup.clean_backup_state({"upstreams": [], "routing": {"default": "up:gone", "rules": []}, "lists": [], "settings": {}})


# настоящий 1.26.0: удалить выход, снять копию
THERE = r"""
import json, os, sys
sys.path.insert(0, sys.argv[1])
from app import lists, panel
from app.api import backup, exits
R = lambda b: type("R", (), {"json": lambda s, *a: b})()
exits.engine.trigger = lambda *a: None
print(json.dumps(exits.del_upstream(R({}), "ux")))
u = next(u for u in panel.store.snapshot()["upstreams"] if u["id"] == "ur")
exits.edit_upstream(R({"config": u["config"].replace("0.0.0.0/0", "10.0.0.0/8")}), "ur")
json.dump(backup.make_backup(), open(sys.argv[2], "w"))
"""


class RealPreviousReleaseTest(tb.Base):
    """Настоящий код 1.26.0 (AWGR_PREV_SRC): там удалили выход, который стоял резервом обратного и в «По умолчанию» WireGuard, и
    поправили конфиг обратного. 1.27.0 на том же файле и из его копии: всё на месте, «Маршрутизация» сохраняется."""

    def test_there_and_back(self):
        src = os.environ.get("AWGR_PREV_SRC")
        if not src:
            if os.environ.get("AWGR_TEST_PREV") == "1":
                self.fail("AWGR_PREV_SRC is not set: the previous release's code is needed")
            self.skipTest("AWGR_PREV_SRC: the previous release's code (git archive v<previous>)")
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        s = Store(os.path.join(d, "state.json"))

        def fill(st):
            st["lists"] = [{"id": "n1", "kind": "manual", "name": "n", "source": "192.0.2.0/24"}]
            st["upstreams"] = [up("ux", 1, ORD, fallback="block", created=1.0), up("ur", 2, rev(), fallback="up:ux", created=1.0)]
            st["routing"] = {"default": "up:ux", "rules": [rule("r1", ["ur"], "up:ux")], "balance": {"on": True, "skip": ["ux"]}}
            protos.set_route(st, "wg", "up:ux")
        s.mutate(fill)
        b = os.path.join(d, "b.json")
        r = subprocess.run([sys.executable, "-I", "-c", THERE, src, b], capture_output=True, text=True, timeout=120, cwd=d,
                           env={**os.environ, "DATA_DIR": d, "DRY_RUN": "1", "PANEL_PASSWORD": "x-test-pass"})
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        self.assertTrue(json.loads(r.stdout.splitlines()[-1])["ok"])                # замены 1.26.0 не спросила
        with open(b) as f:
            copy = json.load(f)
        self.assertEqual(copy["panel_version"], "1.26.0")
        blank()
        with mock.patch.object(exits.engine, "trigger"):
            self.assertTrue(self.restore(copy, server_wg=False)["ok"])
            restored = panel.store.snapshot()
            for st in (Store(os.path.join(d, "state.json")).state, restored):
                self.assertEqual([(u["id"], u["fallback"]) for u in st["upstreams"]], [("ur", "block")])
                self.assertEqual((st["routing"]["default"], st["routing"]["rules"][0]["balance_fb"]), ("block", "block"))
                self.assertEqual(protos.route(st, "wg")["default"], "block")
                self.assertEqual(revexit.listen_port(st["upstreams"][0]), 51936)
                self.assertIn("10.0.0.0/8", st["upstreams"][0]["config"])
            from app.api import routing
            self.assertTrue(routing.put_routing(R({k: restored["routing"][k] for k in ("default", "rules", "balance")}))["ok"])
            self.assertTrue(self.restore(json.loads(json.dumps(backup.make_backup())), server_wg=False)["ok"])


# ======================================================================= порты: Щ2.02, Щ2.04, Щ2.18
class RestoreExitPortsTest(tb.Base):
    def setUp(self):
        super().setUp()
        self.addCleanup(setattr, wginput, "EXIT_PORTS", wginput.EXIT_PORTS)
        self.addCleanup(setattr, panel.engine, "rt", dict(panel.engine.rt))
        for p in (mock.patch.object(panel.engine, "trigger"), mock.patch.object(backup, "_port_moves", return_value=True)):
            p.start()
            self.addCleanup(p.stop)
        blank()
        panel.engine.exit_ports_known(panel.store.snapshot())
        self.port0 = self.awg_port()

    def awg_port(self):
        return awgserver.parse(self.t.read_file(self.t.conf_path)).port

    def set_port(self, n):
        sc = awgserver.parse(self.t.read_file(self.t.conf_path))
        sc.set("ListenPort", str(n))
        self.t.write_file(self.t.conf_path, sc.render())

    def exits(self, *ports, on=True, run=True):
        """Обратные выходы этого сервера; run — их туннели работают и держат порты хоста."""
        ups = [up(f"u{i}", i, rev(p), enabled=on, created=1.0) for i, p in enumerate(ports, 1)]
        panel.store.mutate(lambda st: st.update(upstreams=ups))
        panel.engine.exit_ports_known(panel.store.snapshot())
        panel.engine.rt = {}
        for i, p in enumerate(ports, 1) if run else ():
            r = panel.engine.rt[f"u{i}"] = UpRT(i, "h", self.t.key)
            r.rev, r.port = True, p
            self.used.add(p)

    def copy(self, *ups):
        b = json.loads(json.dumps(backup.make_backup()))
        b["state"]["upstreams"] = [{**u, "created": 1.0} for u in ups]
        return b

    def notes(self, b, **kw):
        kw = {"server": False, "server_wg": False, **kw}
        return [(m.key, m.p["name"], m.p["why"].key) for m in self.restore(b, **kw).get("notes") or ()]

    def test_its_own_copy_says_nothing(self):
        self.exits(51936, 51937)
        b = json.loads(json.dumps(backup.make_backup()))
        self.assertEqual(self.notes(b), [])
        self.assertEqual(sorted(panel.engine.rt), ["u1", "u2"])                 # тот же выход на том же порту — туннель не тронут
        self.assertEqual(self.notes(b, server=True), [])
        self.assertEqual(sorted(panel.engine.rt), ["u1", "u2"])

    def test_taken_ports_are_said(self):
        for port, why in ((self.port0, "sys.exit_port_busy"), (53, "srv.port_dns")):
            self.assertEqual(self.notes(self.copy(up("u1", 1, rev(port)))), [("ev.restored_exit_port", "u1", why)])
            self.assertEqual(revexit.listen_port(panel.store.snapshot()["upstreams"][0]), port)            # восстановлен всё равно
            self.assertEqual(wginput.EXIT_PORTS, {port})                        # и общая проверка портов о нём знает сразу
        self.assertEqual(self.notes(self.copy(up("u1", 1, rev()), up("u2", 2, rev()))), [("ev.restored_exit_port", "u2", "sys.exit_port_busy")])
        self.used = {51936}                                                     # чужая программа
        self.assertEqual(self.notes(self.copy(up("u1", 1, rev()), up("u2", 2, rev(51937)))), [("ev.restored_exit_port", "u1", "sys.exit_port_busy")])

    def test_port_of_an_exit_that_did_not_start_is_not_ours(self):
        """Выход и до копии не запускался: его порт держит чужая программа, а не его туннель, — занят и после."""
        self.exits(51936, run=False)
        self.used = {51936}
        self.assertEqual(len(self.notes(json.loads(json.dumps(backup.make_backup())))), 1)

    def test_moved_exits(self):
        """Порт держал один выход, в копии на нём другой: прежний уходит сразу, новый займёт его проходом."""
        self.exits(51936, 51937)
        b = self.copy(up("u1", 1, rev(51937)), up("u9", 3, rev(51936)))
        self.assertEqual(self.notes(b), [])
        self.assertEqual(panel.engine.rt, {})
        self.assertEqual(wginput.EXIT_PORTS, {51936, 51937})

    def test_switched_off_in_the_copy(self):
        self.exits(51936)
        self.assertEqual(self.notes(self.copy(up("u1", 1, rev(), enabled=False))), [])
        self.assertEqual(panel.engine.rt, {})

    def test_server_gets_the_port_of_an_exit_that_leaves(self):
        """Щ2.04: на прежнем порту сервера завели обратный выход, а в старой копии его нет — клиенты копии подключатся как были."""
        b = json.loads(json.dumps(backup.make_backup()))
        self.set_port(6001)
        self.exits(self.port0)
        order = []
        with mock.patch.object(panel.engine, "_stop_up", side_effect=lambda uid: (order.append(uid), panel.engine.rt.pop(uid), self.used.clear())), \
                mock.patch.object(type(self.t), "write_files", autospec=True, side_effect=lambda t, f: order.append("server")):
            r = self.restore(b, server=True, server_wg=False)
        self.assertEqual((order, r.get("ports"), r.get("notes")), (["u1", "server"], None, None))
        self.assertEqual(self.restore(b, server=True, server_wg=False).get("ports"), None)
        self.assertEqual(self.awg_port(), self.port0)

    def test_server_does_not_fall_on_an_exits_port(self):
        """Порт из копии занят, а нынешний — порт выхода из копии: ни тот, ни другой, а свободный."""
        b = self.copy(up("u1", 1, rev(6001)))
        self.set_port(6001)
        self.used = {self.port0}
        r = self.restore(b, server=True, server_wg=False)
        self.assertNotIn(self.awg_port(), (6001, self.port0))
        self.assertEqual(r["ports"], [{"proto": "awg", "backup": self.port0, "port": self.awg_port()}])
        self.assertEqual([m.key for m in r["notes"]], ["ev.restored_port"])

    def test_exit_takes_the_port_the_server_leaves(self):
        b = self.copy(up("u1", 1, rev(6001)))
        self.set_port(6001)
        self.used = {6001}
        self.assertEqual(self.notes(b, server=True), [])
        self.assertEqual(self.awg_port(), self.port0)

    def test_servers_port_comes_first(self):
        """Файл правили руками: порт сервера и выхода один. Сервер важнее, выход — строкой, а его туннель порт отдаёт."""
        self.exits(self.port0)
        b = self.copy(up("u1", 1, rev(self.port0)))
        self.set_port(6001)
        self.used = {6001, self.port0}
        self.assertEqual(self.notes(b, server=True), [("ev.restored_exit_port", "u1", "sys.exit_port_busy")])
        self.assertEqual((self.awg_port(), panel.engine.rt), (self.port0, {}))

    def test_wireguard_and_socks(self):
        """Те же правила у WireGuard и SOCKS5: порт уходящего выхода — их, порт выхода копии — не их."""
        conf = lambda port, net="10.8.2.1/24": awgserver.parse(tb.wg_conf(net, port))  # noqa: E731
        t = mock.Mock(kind="host", base_kind="host")
        with mock.patch.object(backup, "_awg_now", return_value=47000), mock.patch.object(backup, "_socks_port_now", return_value=None), \
                mock.patch.object(backup, "_wg_now", return_value=None), mock.patch.object(backup.socksbox, "tcp_ports_in_use", return_value=set()), \
                mock.patch.object(backup.socksbox, "port_free", return_value=False), mock.patch.object(backup.socksbox, "pick_port", return_value=7007), \
                mock.patch.object(wginput, "pick_port", return_value=7008) as pick:
            self.used = {51936}
            for freed, exits_, now, want in (({51936}, set(), 6002, 51936), (set(), set(), 6002, 6002), (set(), {6002}, 6002, None)):
                wg, sx = {"sc": conf(51936), "old": conf(now)}, {"sc": conf(51936), "old": conf(now)}
                backup._plan_ports(t, None, None, False, wg, None, freed, exits_)
                self.assertEqual(wg["sc"].port, want or 7008)
                backup._plan_ports(t, None, None, False, None, sx, freed, exits_)
                self.assertEqual(sx["sc"].port, want or 7007)
            self.assertIn(6002, pick.call_args[1]["avoid"])
            taken = backup._ports_after(t, conf(47001), conf(47000), False, {"sc": conf(47002)}, {"sc": conf(47003)})
            self.assertEqual(taken, {47001, 47002, 47003})
            with mock.patch.object(system, "awg_held_ports", return_value=[47009]):
                self.assertEqual(backup._ports_after(t, None, None, False, None, None), {47000, 47009})

    def test_a_tunnel_that_does_not_go(self):
        """`ip` не ответил на удаление туннеля: копия восстанавливается целиком, порт решит проход."""
        self.exits(51936)
        with mock.patch.object(panel.engine, "_stop_up", side_effect=subprocess.TimeoutExpired("ip", 10)):
            self.assertTrue(self.restore(self.copy(), server=True, server_wg=False)["ok"])


class RealPortsTest(tb.Base):
    """Щ2.18: порты серверов — из их настоящих файлов, и отказ — при добавлении и при правке выхода."""

    def setUp(self):
        super().setUp()
        self.addCleanup(setattr, wginput, "EXIT_PORTS", wginput.EXIT_PORTS)
        p = mock.patch.object(panel.engine, "trigger")
        p.start()
        self.addCleanup(p.stop)
        blank()
        self.t.kind = "router"
        self.put_wg(tb.wg_conf(port=5555))
        self.awg = awgserver.parse(self.t.read_file(self.t.conf_path)).port

    def busy(self, fn, *a):
        with self.assertRaises(HTTPError) as cm:
            fn(*a)
        return cm.exception.detail.key, cm.exception.detail.p["port"], cm.exception.field

    def test_proto_ports(self):
        from app.users import ServerManager
        with mock.patch.object(ServerManager, "_socks_port", return_value=4777), mock.patch.object(system, "awg_held_ports", return_value=[6001]):
            self.assertEqual(sorted(ServerManager(panel.engine).proto_ports()), sorted([self.awg, 5555, 4777, 6001]))

    def test_add_and_edit(self):
        got = exits.add_upstream(R({"name": "r1", "config": rev(51936)}))
        for port in (self.awg, 5555):
            self.assertEqual(self.busy(exits.add_upstream, R({"name": "r2", "config": rev(port)})), ("srv.port_busy", port, "config"))
            self.assertEqual(self.busy(exits.edit_upstream, R({"config": rev(port)}), got["id"]), ("srv.port_busy", port, "config"))
        self.assertEqual(self.busy(exits.edit_upstream, R({"config": rev(53)}), got["id"])[0], "srv.port_dns")
        # обычный выход с тем же ListenPort — порт не слушает; убрали Endpoint — стал обратным: проверка — тогда
        o = exits.add_upstream(R({"name": "o", "config": rev(5555, endpoint="198.51.100.1:5")}))
        self.assertEqual(self.busy(exits.edit_upstream, R({"config": rev(5555)}), o["id"])[1], 5555)
        self.assertEqual(wginput.EXIT_PORTS, {51936})
        exits.edit_upstream(R({"config": rev(51940)}), got["id"])
        self.assertEqual(wginput.EXIT_PORTS, {51940})                       # сразу, не через проход


# ======================================================================= Щ4.09: файрвол
class ClosedForAForeignProgramTest(unittest.TestCase):
    def eng(self, **kw):
        e = engine.Engine.__new__(engine.Engine)
        e._parsed, e.PARSED_MAX, e.rt, e._up_fail = {}, 100, {}, {}
        e.__dict__.update(kw)
        return e

    def ports(self, e, *ups):
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(revexit, "fw_sync", return_value=[]) as fw:
            e._sync_rexit_fw({"upstreams": list(ups)})
        return fw.call_args[0][0] if fw.called else None

    def test_who_is_open(self):
        a, b, dns = up("u1", 1, rev()), up("u2", 2, rev(51937)), up("u3", 3, rev(53))
        self.assertEqual(self.ports(self.eng(), a, b), (51936, 51937))                         # ещё не пробовали (ждут движка)
        self.assertEqual(self.ports(self.eng(_up_fail={"u1": {}}), a, b), (51937,))            # порт занят чужой программой
        self.assertEqual(self.ports(self.eng(rt={"u1": 1}, _up_fail={"u1": {}}), a, b), (51936, 51937))      # поднялся, счёт неудач ещё есть
        self.assertEqual(self.ports(self.eng(rt={"u3": 1}), a, dns), (51936,))                 # порт DNS — никогда
        self.assertIsNone(self.ports(self.eng(_up_fail={"u1": {}}), a))                        # открывать нечего — файрвол не тронут

    def test_failed_later_is_closed(self):
        e = self.eng(rt={"u1": 1})
        self.assertEqual(self.ports(e, up("u1", 1, rev())), (51936,))
        e.rt, e._up_fail = {}, {"u1": {}}
        self.assertEqual(self.ports(e, up("u1", 1, rev())), ())

    def test_the_tunnel_knows_its_port(self):
        b = s31l.BornTest("test_kernel_wireguard")
        b.setUp()
        self.addCleanup(b.doCleanups)
        b.start(rev(51944, masked=False), "wg")
        self.assertEqual((b.eng.rt["u1"].port, b.eng.exit_ports_held()), (51944, {51944}))


# ======================================================================= Щ2.16: звонок клиенту
class DialAfterACopyTest(tb.Base):
    def setUp(self):
        super().setUp()
        p = mock.patch.object(panel.engine, "trigger")
        p.start()
        self.addCleanup(p.stop)
        blank()
        self.pk = awgserver.parse(self.t.read_file(self.t.conf_path)).peers[0].public_key
        with mock.patch.object(panel.engine, "clients", [{"public_key": self.pk, "proto": "awg"}]):
            self.b = json.loads(json.dumps(backup.make_backup()))
            api_clients.put_dial(R({"dial": "198.51.100.9:4500"}), self.pk)
        self.assertEqual([k for k, _ in self.extra()], ["Endpoint", "PersistentKeepalive"])

    def extra(self):
        return awgserver.parse(self.t.read_file(self.t.conf_path)).peer(self.pk).extra

    def dial(self):
        return panel.store.snapshot()["dial"]

    def test_without_the_server(self):
        self.restore(self.b, server=False, server_wg=False)
        self.assertEqual(self.dial(), {self.pk: ""})
        panel.engine.srv.sync_dials(panel.store.snapshot())
        self.assertEqual((self.extra(), self.dial()), ([], {}))

    def test_still_called_in_the_copy(self):
        b = json.loads(json.dumps(backup.make_backup()))
        self.restore(b, server=False, server_wg=False)
        self.assertEqual(self.dial(), {self.pk: "198.51.100.9:4500"})

    def test_with_the_server_its_file_is_the_truth(self):
        self.restore(self.b, server=True, server_wg=False)
        self.assertEqual((self.dial(), self.extra()), ({}, []))

    def test_by_protocol(self):
        """Из копии — файлы WireGuard, а сервер AmneziaWG как был: строки снимаются у клиента AmneziaWG."""
        self.t.kind = "router"
        self.put_wg(tb.wg_conf(), tb.wg_table())
        wg_pk = tb.PEERS[0][0]
        panel.store.mutate(lambda st: st["dial"].update({wg_pk: "198.51.100.10:1"}))
        self.b["server_wg"] = {"conf": "awgw0.conf", "files": {"awgw0.conf": tb.wg_conf(), "clientsTable": "[]"}}
        self.restore(self.b, server=False, server_wg=True)
        self.assertEqual(self.dial(), {self.pk: ""})


# ======================================================================= панель
class ExitWindowTest(unittest.TestCase):
    """Окно выхода на настоящем коде страницы: что видно и что уходит на сервер."""

    def window(self, conf, new="", press=None, **u):
        s = s31c.state(addrs=s31c.MAINS)
        s["upstreams"][0].update(u)
        code = f'''let sub = null;
            api = async (m, p, b) => {{ LOG.api.push([m, p, b]); return {{ config: {json.dumps(conf)} }}; }};
            openModal = (title, b, foot, s) => {{ sub = s; EL["#u-rdef"] = null; EL["#u-rdef, #u-rdefs"] = mk(); LISTS["#u-route input, #u-route textarea"] = [];
              $("#u-spare").value = "198.51.100.12:5"; $("#u-bind").value = "{s31c.A2}"; }};
            closeModal = noop;
            await editUpstream("u1");
            if ({json.dumps(new)}) {{ $("#u-conf").value = {json.dumps(new)}; $("#u-conf").oninput(); }}
            const seen = [!$("#u-sparef").hidden, !$("#u-bindf").hidden];
            await $("#u-save").onclick();
            const put = LOG.api.filter((x) => x[0] === "PUT").pop();
            return [seen, put[2].spare, put[2].bind, sub];'''
        return s31c.node(code, s)

    def test_reverse(self):
        """Щ4.01: у обратного выхода нет ни запасного адреса, ни адреса подключения."""
        both, none = [[True, True], "198.51.100.12:5", s31c.A2], [[False, False], "", ""]
        as_it_was = lambda seen: [[seen, seen], None, None]                                     # не тронуто — в запросе нет (Я4а.01)  # noqa: E731
        self.assertEqual(self.window(ORD)[:3], as_it_was(True))
        self.assertEqual(self.window(rev(endpoint="198.51.100.1:5"))[:3], as_it_was(True))
        self.assertEqual(self.window(rev(), listen_port=51936)[:3], as_it_was(False))
        self.assertEqual(self.window("vpn://AAAA", listen_port=51936)[:3], as_it_was(False))     # сохранён ссылкой: порт знает сервер
        self.assertEqual(self.window(ORD, rev())[:3], none)                                     # вписали обратный — сразу
        self.assertEqual(self.window(rev(), rev(endpoint="198.51.100.1:5"), listen_port=51936)[:3], both)
        self.assertEqual(self.window("socks5://h:1", kind="socks5")[0], [False, True])

    def test_no_interface_name_for_socks(self):
        """Щ4.05: туннеля у выхода SOCKS5 нет."""
        self.assertEqual(self.window(ORD, iface="awgr1")[3], "awgr1")
        self.assertFalse(self.window("socks5://h:1", kind="socks5", iface="awgr1")[3])


class RestOfTheTrafficTest(unittest.TestCase):
    """Щ4.03: «Остальной трафик — тоже через этот выход» при балансировке."""
    BAL = {"on": True, "skip": []}

    def test_window(self):
        w = s31c.ExitTest("test_buttons").window
        one = {"on": ("awg",), "balance": self.BAL}
        self.assertEqual(w(None, touch=False, default="direct", **one), [[False, []], "none"])           # новый выход: резерв не тронут
        self.assertEqual(w(None, default="direct", **one), [[False, []], "none"])                        # и после «Свои сайты»
        self.assertEqual(w("u1", default="up:u1", **one), [[False, []], "none"])                         # выход стоит резервом балансировки
        self.assertEqual(w("u1", box=True, default="up:u1", **one)[1], True)

    def test_server(self):
        def after(d, on=("awg",), **rec):
            st = {"upstreams": [up("u1", 1, ORD), up("u2", 2, ORD)], "lists": [], "clients": {},
                  "routing": {"rules": [], "default": "direct", **rec}, "settings": {"awg_on": "awg" in on, "wg": {"on": "wg" in on}}}
            exits.apply_exit_routing(st, "u1", {"default": d}, "x")
            return st
        r = after(False, default="up:u1", balance=dict(self.BAL))["routing"]
        self.assertEqual((r["default"], r["balance"]), ("up:u1", self.BAL))                               # снята: резерв — как был
        r = after(True, balance=dict(self.BAL))["routing"]
        self.assertEqual((r["default"], r["balance"]["on"]), ("up:u1", False))                            # нажата: балансировка выключена
        self.assertEqual(after(True)["routing"]["default"], "up:u1")
        self.assertEqual(after(False, default="up:u1")["routing"]["default"], "direct")
        self.assertEqual(after(False, default="up:u2")["routing"]["default"], "up:u2")
        st = after(True, on=("awg", "wg"))                                                               # страница до обновления: у всех
        self.assertEqual([protos.route(st, p)["default"] for p in ("awg", "wg")], ["up:u1"] * 2)
        self.assertEqual(after(True, on=())["routing"]["default"], "up:u1")


class CardsTest(unittest.TestCase):
    def test_who_uses_a_dead_exit(self):
        """Щ4.02: «Через него идут» — только пока выход работает."""
        def text(lang="ru", **u):
            s = s31c.state()
            s["upstreams"][0].update(u)
            return re.sub(r"<[^>]+>", "", s31c.node("return throughHtml(S.upstreams[0]);", s, lang))
        self.assertEqual(text(), "Через него идут: трафик по умолчанию")
        down = {"health": {"healthy": False, "state": "stale"}}
        self.assertEqual(text(**down), "Используется: трафик по умолчанию")
        self.assertEqual(text(enabled=False), "Используется: трафик по умолчанию")
        self.assertEqual(text(quota=5, over_quota=True, quota_action="direct"), "Используется: трафик по умолчанию")
        self.assertEqual(text(quota=5, over_quota=True, quota_action="notify"), "Через него идут: трафик по умолчанию")
        self.assertEqual(text(health=None), "Используется: трафик по умолчанию")
        self.assertEqual([text(lang, **down).split(":")[0].split("：")[0] for lang in ("en", "zh", "fa")], ["Used by", "使用者", "در حال استفاده"])

    def test_reverse_exit_on_the_overview(self):
        s = s31c.state()
        s["upstreams"][0].update(endpoint="", listen_port=51999, name="Home")
        html = s31c.node("return viewOverview();", s)
        self.assertIn("<span>Порт (UDP) <bdi>51999</bdi></span>", html)
        self.assertNotIn("<span><bdi></bdi></span>", html)
        self.assertEqual(html.count("<bdi>x:1</bdi>"), 2)

    def test_badge_is_not_wider_than_the_line(self):
        """Щ4.04: «вместо «имя»» обрезается многоточием, имя целиком — в подсказке. Ширину меряет только браузер — здесь правило."""
        with open(os.path.join(ROOT, "app", "static", "app.css"), encoding="utf-8") as f:
            css = f.read()
        body = re.search(r"\.line \.sub \{([^}]+)\}", css)[1]
        for x in ("overflow: hidden", "text-overflow: ellipsis", "min-width: 0"):
            self.assertIn(x, body)
        s = s31c.state()
        s["upstreams"][0]["name"] = 'Нидерланды, "Амстердам"'
        self.assertIn('<span class="sub" title="Нидерланды, &quot;Амстердам&quot;">', s31c.node('return effChip("block", "up:u1");', s))
        # «Напрямую — основной адрес» — тоже: обрезается то, что в bdi (.line > bdi)
        self.assertEqual(s31c.node('return outChip("direct@' + s31c.A1 + '");', s), f'<span class="line direct" title="Напрямую — {s31c.A1}"><bdi>Напрямую — {s31c.A1}</bdi></span>')


class ServerAddressesTest(unittest.TestCase):
    """Щ4.01: «Адреса сервера» и окно исходящего адреса — о том, как выход подключается на самом деле."""

    def setUp(self):
        was = panel.store.snapshot()
        self.addCleanup(lambda: panel.store.mutate(lambda s: (s.clear(), s.update(was))))
        p = mock.patch.object(panel.engine, "trigger")
        p.start()
        self.addCleanup(p.stop)
        ups = [up("u1", 1, ORD), up("u2", 2, rev(), bind=s31c.A2), up("u3", 3, ORD.replace("198.51.100.1:5", "10.0.0.5:5")), up("u4", 4, ORD, bind=s31c.A2)]
        panel.store.mutate(lambda s: (s.update(upstreams=ups, routing={"default": "direct", "rules": []}),
                                      s["settings"].update(out_hosts=[s31c.A1, s31c.A2], out_main=s31c.A1)))

    def test_view(self):
        uses = panel.engine.addrs_view(panel.store.snapshot())["uses"]
        self.assertEqual({a: x["exits"] for a, x in uses.items() if x["exits"]}, {s31c.A1: ["u1"], "system": ["u3"], s31c.A2: ["u4"]})

    def test_window(self):
        self.assertEqual([(x["id"], x["addr"], x["inside"]) for x in api_addrs.addr_places(R({}))["exits"]],
                         [("u1", s31c.A1, False), ("u3", "system", True), ("u4", s31c.A2, False)])

    def test_save_leaves_them_alone(self):
        """«Сохранить» в окне адреса системы: выход во внутреннюю сеть там отмечен — его настройка от этого не меняется."""
        panel.store.mutate(lambda s: s["upstreams"][1].pop("bind"))
        api_addrs.put_addr_out(R({"addr": "system", "direct": [], "exits": ["u3"]}))
        api_addrs.put_addr_out(R({"addr": s31c.A2, "direct": [], "exits": ["u2", "u4", "u1"]}))            # и страница, открытая до обновления
        self.assertEqual({u["id"]: u.get("bind") for u in panel.store.snapshot()["upstreams"]}, {"u1": s31c.A2, "u2": None, "u3": None, "u4": s31c.A2})

    def test_the_box_cannot_be_pressed(self):
        places = {"direct": [], "main": s31c.A1, "exits": [{"id": "u1", "name": "a", "addr": s31c.A1, "refs": []},
                                                           {"id": "u3", "name": "b", "addr": "system", "inside": True, "refs": []}]}
        html = s31c.node(f'''let h = ""; api = async () => ({json.dumps(places)}); openModal = (t, b) => {{ h = b; }};
            await openAddrOut("system"); return h;''', s31c.state(addrs=s31c.MAINS))
        self.assertRegex(html, r'data-exit="u3" checked disabled')
        self.assertRegex(html, r'data-exit="u1"  >')

    def test_config_became_reverse(self):
        with mock.patch.object(wginput, "udp_ports_in_use", return_value=set()):
            self.addCleanup(setattr, wginput, "EXIT_PORTS", wginput.EXIT_PORTS)
            exits.edit_upstream(R({"spare": "198.51.100.12:5", "bind": s31c.A2}), "u1")
            exits.edit_upstream(R({"config": rev(51950)}), "u1")
            uid = exits.add_upstream(R({"name": "n", "config": rev(51951), "bind": s31c.A2, "spare": "198.51.100.12:5"}))["id"]
        for u in panel.store.snapshot()["upstreams"]:
            if u["id"] in ("u1", uid):
                self.assertEqual((u.get("bind"), u.get("spare")), (None, None))


class SocksWordsTest(unittest.TestCase):
    """Щ4.05: о выходе SOCKS5 — без имени интерфейса, которого нет."""

    def test_events(self):
        import test_v127_s31f as f31
        e = f31.engine(f31.FakeT())
        e.event = mock.Mock()
        with mock.patch.object(config, "DRY_RUN", True):
            pc = awgconf.parse_upstream("socks5://a:b@198.51.100.13:1080")
            e._start_up(e.target, "u1", {"num": 3, "name": "Proxy", "id": "u1"}, pc, "h")
        m = e.event.call_args[0][1]
        self.assertEqual((m.key, m.p), ("ev.exit_up", {"name": "Proxy", "endpoint": "198.51.100.13:1080"}))
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(tunnels.TunnelsMixin, "_v6_route"), \
                mock.patch.object(e, "_start_road", mock.Mock(), create=True), mock.patch.object(e, "sox_probe", return_value="no such rule"), \
                self.assertRaises(system.SysError) as cm:
            e._start_socks(e.target, UpRT(3, "h", "k", "socks5"), pc)
        self.assertEqual((cm.exception.msg.key, cm.exception.msg.p), ("sys.socks_start_failed", {"detail": "no such rule"}))

    def test_words(self):
        with open(os.path.join(ROOT, "app", "static", "i18n.js"), encoding="utf-8") as f:
            text = f.read()
        for key in ("ev.exit_up", "ev.exit_down", "sys.socks_start_failed", "ev.restored_exit_port"):
            got = re.findall(rf'"{re.escape(key)}": "([^"]+)"', text)
            self.assertEqual((len(got), [x for x in got if "{iface}" in x]), (4, []), key)


if __name__ == "__main__":
    unittest.main()

"""1.27.0, этап 2.3, часть 1а: у каждого протокола свои настройки (Р1–Р5, С10) — на любое число протоколов (app/protos.py):
где лежат и что значит их отсутствие, одна проверка на вещь у AmneziaWG и WireGuard (API и копия), копия настроек
AmneziaWG в WireGuard при обновлении (С10) и из копии до 1.27.0 (С16), адреса машины из списков всех протоколов,
«видят контейнеры Docker» и «видят друг друга» у каждого протокола, свои MTU, keepalive и адрес в конфигах WireGuard,
одна проверка порта и подсети на все протоколы. Каждая защита — тестом, который краснеет при её поломке (проверено ломкой:
скрипт вне репозитория)."""
import contextlib
import copy
import ipaddress
import json
import os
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

from app import awgserver, config, nftgen, protos, srcaddr, system, users, wginput  # noqa: E402
from app.store import Store  # noqa: E402

import test_v127_router as tr  # noqa: E402
import test_v127_wg as tw  # noqa: E402
import test_v127_wg2 as tw2  # noqa: E402


def manager(state: dict, target=None):
    """ServerManager на подделке движка: состояние — словарь, mutate меняет его на месте."""
    e = mock.Mock()
    e.target = target
    e.lock = contextlib.nullcontext()
    e.wg_on = lambda st: protos.is_on(st, "wg")
    e.store.snapshot.side_effect = lambda: json.loads(json.dumps(state))
    e.store.mutate.side_effect = lambda fn: fn(state)
    e.note_change.return_value = False
    return users.ServerManager(e), e


# ======================================================================================== модель (protos.py)
class ModelTest(unittest.TestCase):
    """Где лежат настройки протокола: AmneziaWG — прямо в settings (откат ниже 1.27.0 читает их как были), остальные —
    settings.<протокол>; выключатель — awg_on у AmneziaWG и on у остальных; нет записи или испорчена — умолчание."""

    def test_places(self):
        st = {"settings": {"client_mtu": 1280, "wg": {"client_mtu": 1400}}}
        self.assertEqual(protos.get(st, "awg", "client_mtu"), 1280)
        self.assertEqual(protos.get(st, "wg", "client_mtu"), 1400)
        protos.edit(st, "wg")["client_dns"] = ["77.88.8.8"]
        self.assertEqual(st["settings"]["wg"]["client_dns"], ["77.88.8.8"])
        self.assertNotIn("client_dns", st["settings"])
        st2 = {"settings": {"wg": "garbage"}}
        self.assertEqual(protos.section(st2, "wg"), {})
        protos.edit(st2, "wg")["x"] = 1
        self.assertEqual(st2["settings"]["wg"], {"x": 1})

    def test_switch(self):
        self.assertEqual(protos.switch_key("awg"), "awg_on")
        self.assertEqual(protos.switch_key("wg"), "on")
        for v, want in ((None, True), (True, True), (False, False), ("no", True), (0, True)):
            s = {} if v is None else {"awg_on": v, "wg": {"on": v}}
            self.assertIs(protos.is_on({"settings": s}, "awg"), want, v)
            self.assertIs(protos.is_on({"settings": s}, "wg"), want, v)

    def test_c2c_defaults(self):
        self.assertIs(protos.c2c({"settings": {}}, "awg"), True)       # обновившиеся — видели, как до 1.27.0
        self.assertIs(protos.c2c({"settings": {}}, "wg"), False)       # WireGuard — нет и у обновившихся
        self.assertIs(protos.c2c({"settings": {"client_to_client": "x", "wg": {"client_to_client": "x"}}}, "awg"), True)
        self.assertIs(protos.c2c({"settings": {"wg": {"client_to_client": True}}}, "wg"), True)
        from app.engine.routes import RoutesMixin
        self.assertIs(RoutesMixin.c2c({"settings": {"wg": {"client_to_client": True}}}, "wg"), True)

    def test_every_protocol_has_its_fields(self):
        for p in protos.PROTOS:
            self.assertIn(p, protos.TITLE)
            for k in protos.OWN + protos.COPIED:
                self.assertIn(k, protos.FIELDS[p])
        for p in protos.CONFIGS:                # MTU — у протоколов с конфигами (у входа SOCKS5 их нет, Р26)
            self.assertIn(p, protos.DEFAULT_MTU)
        self.assertEqual(set(protos.FIELDS["socks"]) & {"client_mtu", "client_keepalive", "client_to_client"}, set())
        # С10: при обновлении не копируются свои значения WireGuard (MTU, keepalive) и «видят друг друга»
        for k in ("client_mtu", "client_keepalive", "client_to_client"):
            self.assertNotIn(k, protos.COPIED)


# ======================================================================================== копия при обновлении (С10)
AWG_OLD = {"client_host": "198.51.100.21", "extra_hosts": ["198.51.100.20", "vpn.example.com"],
           "out_hosts": ["198.51.100.7"], "out_main": "198.51.100.7", "client_dns": ["77.88.8.8"], "panel_dns": True,
           "panel_dns_enc": "dot", "docker_visible": True, "shaping": {"down": 200.0}, "client_mtu": 1280,
           "client_keepalive": "15-25", "client_to_client": True}


class UpgradeCopyTest(unittest.TestCase):
    """С10: у обновившихся WireGuard один раз получает копию настроек AmneziaWG — кроме MTU, keepalive и «видят друг
    друга»; блок WireGuard уже есть — копия была (отметку стёрла 1.26.0, Ч2б.02), и второй раз её нет; новая установка — отметка
    сразу."""

    def path(self, state):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        p = os.path.join(d, "state.json")
        with open(p, "w") as f:
            json.dump(state, f)
        return p

    def old(self, **wg):
        s = copy.deepcopy(AWG_OLD)
        if wg:
            s["wg"] = wg
        return {"version": 1, "routing": {"default": "direct", "rules": []}, "upstreams": [], "lists": [],
                "clients": {}, "settings": s, "upgraded": ["rule_names", "client_bot", "bot_switch"]}

    def test_copied_once(self):
        p = self.path(self.old())
        st = Store(p).state
        wg = st["settings"]["wg"]
        for k in protos.COPIED:
            self.assertEqual(wg[k], AWG_OLD[k], k)
        # и DNS — общий у всех протоколов (этап 2.4, часть 2б): в блок WireGuard не копируется, остаётся в settings
        for k in ("client_mtu", "client_keepalive", "client_to_client", *protos.DNS_FIELDS):
            self.assertNotIn(k, wg)
        self.assertEqual(st["settings"]["client_dns"], ["77.88.8.8"])
        self.assertIn(Store.__module__ and "wg_settings", st["upgraded"])
        # второй запуск: поправленное в панели остаётся
        with open(p) as f:
            disk = json.load(f)
        self.assertEqual(disk["settings"]["wg"]["docker_visible"], True)
        disk["settings"]["wg"]["docker_visible"] = False
        disk["settings"]["docker_visible"] = True
        with open(p, "w") as f:
            json.dump(disk, f)
        self.assertIs(Store(p).state["settings"]["wg"]["docker_visible"], False)

    def test_what_it_has_stays(self):
        # блок WireGuard есть (его пишет только 1.27.0) — копии нет: ограничение скорости, которое у него сняли, не возвращается; DNS
        # блока WireGuard (ветка этапа 2.3) уходит — он общий (отметка dns_shared)
        st = Store(self.path(self.old(on=False, client_dns=["1.1.1.1"], docker_visible=False))).state
        wg = st["settings"]["wg"]
        self.assertEqual(wg["docker_visible"], False)
        self.assertNotIn("shaping", wg)
        self.assertIn("wg_settings", st["upgraded"])
        self.assertNotIn("client_dns", wg)
        self.assertEqual(st["settings"]["client_dns"], ["77.88.8.8"])

    def test_new_install_copies_nothing(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        st = Store(os.path.join(d, "state.json")).state
        self.assertIn("wg_settings", st["upgraded"])
        self.assertFalse(Store.wg_settings_once(st))

    def test_mark_from_a_backup_only_known(self):
        st = {"settings": {"client_dns": ["9.9.9.9"]}, "upgraded": ["rule_names"]}
        self.assertTrue(Store.wg_settings_once(st, {"upgraded": ["wg_settings", "junk"]}))
        self.assertNotIn("wg", st["settings"])                       # копия 1.27.0: у WireGuard своё, копировать нечего
        self.assertEqual(st["upgraded"], ["rule_names", "wg_settings"])
        st = {"settings": {"client_dns": ["9.9.9.9"], "docker_visible": True}}
        Store.wg_settings_once(st, {"upgraded": ["rule_names"]})       # копия до 1.27.0 — копия AmneziaWG (без DNS: он общий)
        self.assertEqual(st["settings"]["wg"], {"docker_visible": True})

    def test_addresses_before_the_panel_address(self):
        # 1.24.0: адреса клиентов не было — у AmneziaWG адрес панели; у WireGuard — адрес клиентов AmneziaWG, не панели
        st = {"settings": {"public_host": "panel.example.com", "client_host": "198.51.100.21"}}
        Store.split_hosts(st)
        self.assertEqual(st["settings"]["wg"]["client_host"], "198.51.100.21")
        st = {"settings": {"public_host": "panel.example.com"}}
        Store.split_hosts(st)
        self.assertEqual(protos.get(st, "wg", "client_host"), "panel.example.com")
        self.assertEqual(protos.get(st, "wg", "extra_hosts"), ["panel.example.com"])     # домен — в своём выборе

    def test_copy_before_a_domain_of_amneziawg(self):
        # адрес клиентов AmneziaWG — домен: без копии раньше всего split_hosts дал бы WireGuard только этот домен, и
        # копия не взяла бы остальные дополнительные адреса AmneziaWG
        state = self.old()
        state["settings"]["client_host"] = "vpn.example.com"
        p = self.path(state)
        with open(os.path.join(os.path.dirname(p), "client-host"), "w") as f:
            f.write("198.51.100.99\n203.0.113.9\n")
        st = Store(p).state
        self.assertEqual(st["settings"]["wg"]["client_host"], "vpn.example.com")
        self.assertEqual(st["settings"]["wg"]["extra_hosts"], AWG_OLD["extra_hosts"])

    def test_copy_before_split_hosts_and_installer(self):
        # обновление с 1.26.0 и новый IP от установщика: WireGuard берёт дополнительные адреса AmneziaWG (копия раньше),
        # а адрес в конфигах у обоих — новый
        state = self.old()
        p = self.path(state)
        with open(os.path.join(os.path.dirname(p), "client-host"), "w") as f:
            f.write("198.51.100.21\n203.0.113.9\n")
        st = Store(p).state
        self.assertEqual(st["settings"]["client_host"], "203.0.113.9")
        self.assertEqual(st["settings"]["wg"]["client_host"], "203.0.113.9")
        self.assertEqual(st["settings"]["wg"]["extra_hosts"], AWG_OLD["extra_hosts"])


# ======================================================================================== поля через API (одна проверка)
class FieldsTest(unittest.TestCase):
    """PUT /api/server с `wg`: те же проверки, что у AmneziaWG (users._section_patch), запись — в settings.wg; настройки
    AmneziaWG не трогаются. Демо — поля пишутся (вкладка «Сервер» в браузере), порт и подсеть — нет."""

    def setUp(self):
        self.state = {"settings": {"client_host": "203.0.113.5", "extra_hosts": ["vpn.example.com"],
                                   "client_dns": ["9.9.9.9"]}, "chost": {}, "routing": {}, "upstreams": []}
        self.sm, self.e = manager(self.state, mock.Mock(kind="demo", exists=True))

    def test_written_to_its_section(self):
        res = self.sm.update_wg({"client_dns": "77.88.8.8, 77.88.8.1", "panel_dns": True, "docker_visible": True,
                                 "client_to_client": True, "client_mtu": 1380, "client_keepalive": "30",
                                 "shaping": {"down": 300, "up": 100}})
        wg = self.state["settings"]["wg"]
        # DNS — общий (этап 2.4, часть 2б): в блоке WireGuard его нет, и общий он не трогает
        for k in protos.DNS_FIELDS:
            self.assertNotIn(k, wg)
        self.assertNotIn("panel_dns", self.state["settings"])
        self.assertEqual((wg["docker_visible"], wg["client_to_client"]), (True, True))
        self.assertEqual((wg["client_mtu"], wg["client_keepalive"]), (1380, "30"))
        self.assertEqual(wg["shaping"], {"down": 300.0, "up": 100.0})
        self.assertEqual(self.state["settings"]["client_dns"], ["9.9.9.9"])     # AmneziaWG — как был
        self.assertTrue(res["configs"])                           # MTU и keepalive — в конфигах клиентов
        self.assertEqual(res["wg"]["client_mtu"], 1380)
        self.assertIs(res["wg"]["client_to_client"], True)

    def test_same_checks_as_amneziawg(self):
        for body, key in (({"client_mtu": 2000}, "srv.bad_mtu"), ({"client_keepalive": "x"}, "srv.bad_keepalive"),
                          ({"client_to_client": 1}, "err.bad_value"),
                          ({"extra_hosts": "not a host!"}, "srv.bad_extra_host"),
                          ({"out_hosts": "vpn.example.com"}, "srv.bad_out_host"),
                          ({"client_host": "vpn.example.com"}, "srv.bad_client_host")):
            with self.subTest(body=body):
                with self.assertRaises(users.UserError) as c:
                    self.sm.update_wg(body)
                # та же проверка; у WireGuard keepalive — одно число, и текст ошибки без «или диапазон» (этап 2.3, часть 4)
                self.assertEqual(c.exception.msg.key, "srv.bad_keepalive_one" if key == "srv.bad_keepalive" else key)
                with self.assertRaises(users.UserError) as c2:
                    self.sm._section_patch("awg", body, {"settings": {}})
                self.assertEqual(c2.exception.msg.key, key)
        self.assertNotIn("wg", self.state["settings"])

    def test_mtu_limits(self):
        """Границы MTU клиентов — 1100 и 1500 у AmneziaWG, WireGuard и в копии (Ч2б.05): с меньшим туннель медленнее, а на части сетей
        теряет пакеты."""
        from app.api import backup
        from app.web import HTTPError
        for v, ok in ((1099, False), (1100, True), (1500, True), (1501, False)):
            for p in protos.CONFIGS:
                with self.subTest(mtu=v, proto=p):
                    sec = {"settings": {"client_mtu": v}} if p == "awg" else {"settings": {"wg": {"client_mtu": v}}}
                    st = {"routing": {}, "upstreams": [], "lists": [], **sec}
                    if ok:
                        self.assertEqual(self.sm._section_patch(p, {"client_mtu": v}, {"settings": {}})["client_mtu"], v)
                        self.assertEqual(protos.get(backup.clean_backup_state(st), p, "client_mtu"), v)
                        continue
                    with self.assertRaises(users.UserError) as c:
                        self.sm._section_patch(p, {"client_mtu": v}, {"settings": {}})
                    self.assertEqual(c.exception.msg.key, "srv.bad_mtu")
                    with self.assertRaises(HTTPError) as h:
                        backup.clean_backup_state(st)
                    self.assertEqual((h.exception.detail.key, h.exception.detail.p["field"]),
                                     ("err.backup_field", "settings.client_mtu" if p == "awg" else "settings.wg.client_mtu"))

    def test_keepalive_one_number(self):
        with self.assertRaises(users.UserError):
            self.sm.update_wg({"client_keepalive": "25-35"})      # диапазон — придумка AmneziaWG (Р5)
        self.assertEqual(users.check_keepalive("25-35"), "25-35")
        self.assertEqual(users.check_keepalive("0", ranges=False), "0")

    def test_shaping_error_at_its_field(self):
        from app.web import HTTPError
        with self.assertRaises(HTTPError) as c:
            self.sm.update_wg({"shaping": {"down": -1}})
        self.assertEqual(c.exception.field, "wg.shaping")

    def test_domain_only_from_own_list(self):
        self.sm.update_wg({"extra_hosts": "wg.example.com", "client_host": "wg.example.com"})
        self.assertEqual(self.state["settings"]["wg"]["client_host"], "wg.example.com")
        with self.assertRaises(users.UserError):
            self.sm.update_wg({"client_host": "vpn.example.com"})      # домен AmneziaWG — не в списке WireGuard

    def test_demo_no_port(self):
        with self.assertRaises(users.UserError) as c:
            self.sm.update_wg({"port": 5000})
        self.assertEqual(c.exception.msg.key, "srv.no_wg")
        self.sm.update_wg({"on": False})
        self.assertIs(self.state["settings"]["wg"]["on"], False)

    def test_field_names(self):
        from app.api import server as api
        self.assertEqual(api.proto_field("wg", users.Msg("srv.bad_mtu")), "wg.client_mtu")
        self.assertEqual(api.proto_field("wg", users.Msg("srv.port_busy", port=1)), "wg.port")
        self.assertEqual(api.proto_field("wg", users.Msg("srv.subnet_proto", proto="x", net="y")), "wg.address")
        self.assertEqual(api.proto_field("wg", users.Msg("srv.no_wg")), "wg")


# ======================================================================================== адреса машины (С10)
class AddressesTest(unittest.TestCase):
    """У каждого протокола свои списки адресов, в систему — адреса всех; основной исходящий — из своего списка."""

    def st(self):
        return {"settings": {"out_hosts": ["198.51.100.7"], "out_main": "198.51.100.7", "extra_hosts": ["198.51.100.20"],
                             "wg": {"out_hosts": ["198.51.100.8", "198.51.100.7"], "out_main": "198.51.100.8",
                                    "extra_hosts": ["198.51.100.30", "vpn.example.com"]}}}

    def test_union_in_the_system(self):
        st = self.st()
        self.assertEqual(srcaddr.out_hosts(st), ["198.51.100.7", "198.51.100.8"])
        self.assertEqual(srcaddr.out_hosts_of(st, "wg"), ["198.51.100.8", "198.51.100.7"])
        self.assertEqual(srcaddr.main(st), "198.51.100.7")
        self.assertEqual(srcaddr.main(st, "wg"), "198.51.100.8")
        from app.engine.addrs import AddrsMixin
        self.assertEqual(AddrsMixin.inbound_ips(st), ["198.51.100.20", "198.51.100.30"])

    def test_main_from_own_list(self):
        st = self.st()
        st["settings"]["wg"]["out_main"] = "198.51.100.9"            # не из своего списка (копия, ручная правка)
        self.assertEqual(srcaddr.main(st, "wg"), "")
        self.assertTrue(srcaddr.normalize(st))
        self.assertNotIn("out_main", st["settings"]["wg"])
        self.assertEqual(st["settings"]["out_main"], "198.51.100.7")
        # «Напрямую — адрес» в правилах — любой адрес машины: и из списка WireGuard
        st["routing"] = {"default": "direct@198.51.100.8", "rules": []}
        srcaddr.normalize(st)
        self.assertEqual(st["routing"]["default"], "direct@198.51.100.8")

    def test_api_main_and_limit(self):
        state = {"settings": {"out_hosts": [f"198.51.100.{i}" for i in range(1, 11)]}, "chost": {}, "routing": {},
                 "upstreams": []}
        sm, _ = manager(state, mock.Mock(kind="demo", exists=True))
        with self.assertRaises(users.UserError) as c:
            sm.update_wg({"out_hosts": "198.51.100.1", "out_main": "198.51.100.2"})
        self.assertEqual(c.exception.msg.key, "srv.bad_out_main")      # основной — из своего списка
        with self.assertRaises(users.UserError) as c:
            sm.update_wg({"out_main": "198.51.100.2"})                  # и не из списка AmneziaWG
        self.assertEqual(c.exception.msg.key, "srv.bad_out_main")
        sm.update_wg({"out_hosts": "198.51.100.1, 198.51.100.50", "out_main": "198.51.100.50"})
        self.assertEqual(srcaddr.main(state, "wg"), "198.51.100.50")
        with self.assertRaises(users.UserError) as c:
            sm.update_wg({"out_hosts": "198.51.100.1"})                  # убрали основной — сначала другой
        self.assertEqual(c.exception.msg.key, "srv.out_main_removed")
        many = ", ".join(f"203.0.113.{i}" for i in range(1, 8))
        with self.assertRaises(users.UserError) as c:
            sm.update_wg({"out_hosts": many, "out_main": ""})           # 10 + 7 > 16 номеров на машину
        self.assertEqual(c.exception.msg.key, "srv.out_hosts_max")

    def test_not_in_any_clients_net(self):
        a = ipaddress.ip_interface("10.8.1.1/24")
        sc = type("SC", (), {"network": a})()
        with self.assertRaises(users.UserError) as c:            # адрес WireGuard внутри подсети AmneziaWG
            users.ServerManager._not_clients_net(None, {"out_hosts": "10.8.1.9"}, {"out_hosts": ["10.8.1.9"]},
                                                 {"settings": {}}, proto="wg", others=[a.network])
        self.assertEqual(c.exception.msg.key, "srv.out_in_clients")
        with self.assertRaises(users.UserError) as c:            # новая подсеть AmneziaWG накрыла бы адрес WireGuard
            users.ServerManager._not_clients_net(sc, {"address": "198.51.100.0/24"}, {},
                                                 {"settings": {"wg": {"extra_hosts": ["198.51.100.30"]}}})
        self.assertEqual(c.exception.msg.key, "srv.in_in_clients")


# ======================================================================================== конфиг клиента WireGuard
class ProfileTest(unittest.TestCase):
    """Конфиг клиента WireGuard — со своими адресом, MTU и keepalive протокола (С10, Р5); свой адрес клиента — только
    из адресов его протокола."""

    def test_own_fields(self):
        sm, _ = manager({})
        sc = awgserver.parse(tw.WG_CONF)
        with mock.patch.object(sm, "server_pub", return_value="PUB"):
            st = {"settings": {"client_host": "203.0.113.5", "client_mtu": 1280, "wg": {}}, "chost": {}}
            p = sm.profile(st, sc, None, "wg")
            self.assertEqual((p.host, p.mtu, p.keepalive), ("203.0.113.5", 1420, "25"))
            st["settings"]["wg"] = {"client_host": "203.0.113.9", "client_mtu": 1380, "client_keepalive": "40"}
            p = sm.profile(st, sc, None, "wg")
            self.assertEqual((p.host, p.mtu, p.keepalive), ("203.0.113.9", 1380, "40"))
            pa = sm.profile(st, sc, None, "awg")
            self.assertEqual((pa.host, pa.mtu), ("203.0.113.5", 1280))
            # свой адрес клиента из списка AmneziaWG у клиента WireGuard не берётся
            st["settings"]["extra_hosts"] = ["198.51.100.20"]
            st["chost"] = {"K": "198.51.100.20"}
            self.assertEqual(sm.profile(st, sc, "K", "wg").host, "203.0.113.9")
            st["settings"]["wg"]["extra_hosts"] = ["198.51.100.20"]
            self.assertEqual(sm.profile(st, sc, "K", "wg").host, "198.51.100.20")

    def test_choices_per_protocol(self):
        sm, _ = manager({})
        st = {"settings": {"client_host": "a.example.com", "extra_hosts": ["a.example.com", "198.51.100.1"],
                           "wg": {"client_host": "198.51.100.2", "extra_hosts": ["198.51.100.3"]}}}
        with mock.patch.object(config, "PUBLIC_HOST", ""):
            self.assertEqual(sm.host_choices(st), ["a.example.com", "198.51.100.1"])
            self.assertEqual(sm.host_choices(st, "wg"), ["198.51.100.2", "198.51.100.3"])
            self.assertEqual(sm.all_host_choices(st), ["a.example.com", "198.51.100.1", "198.51.100.2",
                                                       "198.51.100.3"])

    def test_asked_before_saving(self):
        state = {"settings": {"wg": {"extra_hosts": ["198.51.100.2"]}}, "chost": {"W": "198.51.100.2"},
                 "clients": {"W": {"name": "phone"}}, "routing": {}, "upstreams": []}
        sm, e = manager(state, mock.Mock(kind="demo", exists=True))
        e.dns_probe.return_value = {}
        e.clients = [{"public_key": "W", "name": "phone", "proto": "wg"}]
        res = sm.update_wg({"extra_hosts": "", "confirm": False})
        self.assertEqual(res["confirm"]["clients_n"], 1)              # у клиента сменится адрес в конфиге
        self.assertEqual(state["settings"]["wg"]["extra_hosts"], ["198.51.100.2"])     # ничего не записано
        self.assertNotIn("confirm", sm.update_wg({"extra_hosts": "", "confirm": True}))
        self.assertEqual(state["chost"], {})

    def test_chost_kept_while_some_protocol_has_it(self):
        state = {"settings": {"extra_hosts": ["198.51.100.1"], "wg": {"extra_hosts": ["198.51.100.2"]}},
                 "chost": {"A": "198.51.100.1", "W": "198.51.100.2"}, "routing": {}, "upstreams": []}
        sm, _ = manager(state, mock.Mock(kind="demo", exists=True))
        sm.update_wg({"client_dns": "1.1.1.1"})
        self.assertEqual(state["chost"], {"A": "198.51.100.1", "W": "198.51.100.2"})
        sm.update_wg({"extra_hosts": ""})
        self.assertEqual(state["chost"], {"A": "198.51.100.1"})       # адреса больше нет ни у одного протокола


class ClientAddressApiTest(unittest.TestCase):
    """Свой адрес клиента — из адресов его протокола: окно входящего адреса и окно клиента не дают клиенту WireGuard
    адрес, которого у его сервера нет (и наоборот)."""

    def setUp(self):
        from app import panel
        self.panel = panel
        st0 = panel.store.snapshot()
        self.addCleanup(lambda: panel.store.mutate(lambda s: s.update(settings=st0["settings"],
                                                                      chost=st0.get("chost", {}))))
        panel.store.mutate(lambda s: (s["settings"].update(extra_hosts=["198.51.100.1"], wg={
            "client_host": "203.0.113.6", "extra_hosts": ["198.51.100.2"]}), s.update(chost={})))
        self.A, self.W = "kP0Iu8y3hYv4mN1r2Q5s6T7u8V9w0X1y2Z3a4B5c6dE=", "aB3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R9s0T1u2vA="
        p = mock.patch.object(panel.engine, "clients", [{"public_key": self.A, "name": "a", "proto": "awg"},
                                                        {"public_key": self.W, "name": "w", "proto": "wg"}])
        p.start()
        self.addCleanup(p.stop)

    def req(self, body):
        r = mock.Mock()
        r.json.return_value = body
        return r

    def test_window(self):
        from app.api import addrs as api
        from app.web import HTTPError
        api.put_addr_in(self.req({"host": "198.51.100.2", "clients": [self.W]}))
        self.assertEqual(self.panel.store.snapshot()["chost"], {self.W: "198.51.100.2"})
        with self.assertRaises(HTTPError):
            api.put_addr_in(self.req({"host": "198.51.100.2", "clients": [self.A]}))
        # снятая галочка — снова основной своего протокола
        api.put_addr_in(self.req({"host": "198.51.100.2", "clients": []}))
        self.assertEqual(self.panel.store.snapshot()["chost"], {})

    def test_client_window(self):
        from app.api import clients as api
        from app.web import HTTPError
        api.put_client_host(self.req({"host": "198.51.100.2"}), self.W)
        with self.assertRaises(HTTPError):
            api.put_client_host(self.req({"host": "198.51.100.1"}), self.W)
        with self.assertRaises(HTTPError):
            api.put_client_host(self.req({"host": "198.51.100.2"}), self.A)
        api.put_client_host(self.req({"host": "198.51.100.1"}), self.A)


# ======================================================================================== «видят контейнеры Docker»
DOCK = {"nets": ["172.17.0.0/16"], "dns": []}


def ruleset(wg_iface, docker, link=None):
    return nftgen.generate(wg_iface, [], {}, {"default": "direct", "rules": []}, {}, docker=docker, link=link)


class DockerPerProtocolTest(unittest.TestCase):
    """Сети Docker закрыты клиентам протокола без галочки и открыты протоколу с ней (С10): в маршрутизаторе — по подсети
    клиентов, на хосте — по интерфейсу его сервера; у всех одинаково — текст правил как до 1.27.0."""

    def test_same_text_when_all_alike(self):
        closed = ruleset("awg0", {**DOCK, "open": False})
        self.assertIn('iifname "awg0" ip daddr @dock4 ct status & dnat == 0 reject', closed)
        self.assertIn("\t\tip daddr @dock4 return\n", closed)
        self.assertNotIn("ip daddr @dock4 ct status", ruleset("awg0", {**DOCK, "open": True}))

    def test_host_per_interface(self):
        r = ruleset(["awg0", "awgw0"], {**DOCK, "open": False, "closed": [("iface", "awgw0")]})
        self.assertIn('iifname "awgw0" ip daddr @dock4 ct status & dnat == 0 reject', r)
        self.assertNotIn('iifname "awg0" ip daddr @dock4', r)
        self.assertNotIn('iifname { "awg0", "awgw0" } ip daddr @dock4 ct status', r)
        self.assertIn('\t\tiifname "awgw0" ip daddr @dock4 return\n', r)

    def test_router_per_subnet(self):
        link = {"subnets": ["10.8.1.0/24", "10.8.2.0/24"], "net": "10.255.255.240/28"}
        r = ruleset("eth1", {**DOCK, "dns": ["172.17.0.2"], "open": False, "closed": [("net", "10.8.1.0/24")]}, link)
        self.assertIn('iifname "eth1" ip saddr 10.8.1.0/24 ip daddr @dock4 ip daddr != { 172.17.0.2 } ct status', r)
        self.assertIn("\t\tip saddr 10.8.1.0/24 ip daddr @dock4 return\n", r)
        self.assertNotIn("10.8.2.0/24 ip daddr @dock4", r)

    def test_engine_groups(self):
        from app.engine.routes import RoutesMixin
        e = RoutesMixin.__new__(RoutesMixin)
        e._dock = (10 ** 12, ["172.17.0.0/16"], [])
        t = tw.router()
        st = {"settings": {"docker_visible": True, "wg": {"docker_visible": False}}}
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(e, "tunnel_addr", return_value=None,
                                                                             create=True), \
                mock.patch.object(e, "client_subnets", return_value=[], create=True):
            got = e.docker_block(t, st)
            self.assertEqual(got["closed"], [("net", tw.WG_NET)])
            st["settings"]["wg"]["docker_visible"] = True
            self.assertEqual(e.docker_block(t, st)["open"], True)
            self.assertNotIn("closed", e.docker_block(t, st))
            t.wg, t.wg_net = None, None                                # WireGuard выключен — как один протокол
            st["settings"]["wg"]["docker_visible"] = False
            self.assertEqual(e.docker_block(t, st), {"nets": ["172.17.0.0/16"], "dns": [], "open": True})
        host = mock.Mock(spec=system.HostTarget, kind="host", iface="awg0", wg_net="10.8.2.0/24")
        self.assertEqual(system.client_groups(host), [("awg", "iface", "awg0"), ("wg", "iface", config.WG_IFACE)])

    @unittest.skipUnless(os.geteuid() == 0 and shutil.which("nft") and shutil.which("unshare"), "nft -c — от root")
    def test_kernel_accepts(self):
        link = {"subnets": ["10.8.1.0/24", "10.8.2.0/24"], "net": "10.255.255.240/28"}
        for r in (ruleset(["awg0", "awgw0"], {**DOCK, "dns": ["172.17.0.2"], "open": False,
                                              "closed": [("iface", "awgw0")]}),
                  ruleset("eth1", {**DOCK, "open": False, "closed": [("net", "10.8.2.0/24")]}, link)):
            with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
                f.write(r)
            self.addCleanup(os.unlink, f.name)
            p = subprocess.run(["unshare", "-n", "nft", "-c", "-f", f.name], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)


# ======================================================================================== порт и подсеть (Р6, С8)
class PortAndSubnetTest(unittest.TestCase):
    """Одна проверка порта на все протоколы (занятый на хосте — ошибка у поля и у AmneziaWG) и одна проверка подсети:
    подсеть WireGuard — пока у него нет клиентов, не на подсети AmneziaWG и не на сети связи; пересоздаётся только его
    вход, файлы стража с прежней подсетью — прочь."""

    def setUp(self):
        self.dir = tw2.wg_folder(self)
        for p in (mock.patch.object(config, "WG_HOST_DIR", self.dir), mock.patch.object(config, "HOST_ROOT", ""),
                  mock.patch.object(wginput, "udp_ports_in_use", return_value={5000})):
            p.start()
            self.addCleanup(p.stop)
        self.t = tw.router()
        self.state = {"settings": {}, "chost": {}, "routing": {}, "upstreams": []}
        self.sm, self.e = manager(self.state, self.t)
        self.syncs = []

        def sync(t, st):
            self.syncs.append(wginput.subnet(self.dir))
            t.wg = tw2.FakeWgFolderTarget()
        self.e._sync_wg_input.side_effect = sync
        self.recreate = mock.patch.object(wginput, "recreate").start()
        self.addCleanup(mock.patch.stopall)

    def test_amneziawg_port_busy_on_the_host(self):
        with mock.patch.object(self.sm, "load", return_value=(awgserver.parse(tr.CONF), [])), \
                mock.patch.object(self.sm, "_write", side_effect=AssertionError("written")):
            with self.assertRaises(users.UserError) as c:
                self.sm.update_server({"port": 5000})
        self.assertEqual(c.exception.msg.key, "srv.port_busy")

    def test_wireguard_subnet(self):
        res = self.sm.update_wg({"address": "10.8.5.0/24"})
        self.assertEqual(wginput.read_conf(self.dir).get("Address"), "10.8.5.1/24")
        self.assertFalse(os.path.exists(os.path.join(self.dir, tw2.WG_GUARD)))     # страж — новой подсети, до запуска
        self.recreate.assert_called_once_with()
        self.assertEqual(self.syncs, ["10.8.5.0/24"])
        self.assertTrue(res["configs"])
        self.assertEqual(self.e.event.call_args.args[1].key, "ev.wg_subnet")

    def test_wireguard_subnet_refused(self):
        for value, key in (("10.8.1.0/24", "srv.subnet_proto"), ("10.8.0.0/16", "srv.subnet_proto"),
                           ("10.255.255.0/24", "srv.subnet_link"), ("10.8.5.0/30", "srv.bad_subnet"),
                           ("x", "srv.bad_subnet")):
            with self.subTest(value=value):
                with self.assertRaises(users.UserError) as c:
                    self.sm.update_wg({"address": value})
                self.assertEqual(c.exception.msg.key, key)
        self.assertEqual(wginput.subnet(self.dir), tw.WG_NET)
        self.recreate.assert_not_called()

    def test_wireguard_subnet_locked_with_clients(self):
        with open(os.path.join(self.dir, f"{config.WG_IFACE}.conf"), "a") as f:
            f.write("\n[Peer]\nPublicKey = " + "A" * 43 + "=\nAllowedIPs = 10.8.2.2/32\n")
        with self.assertRaises(users.UserError) as c:
            self.sm.update_wg({"address": "10.8.5.0/24"})
        self.assertEqual(c.exception.msg.key, "srv.subnet_locked")

    def test_not_up_previous_back(self):
        self.e._sync_wg_input.side_effect = None

        def sync(t, st):
            self.syncs.append(wginput.subnet(self.dir))
            t.wg = tw2.FakeWgFolderTarget(up=len(self.syncs) > 1)
        self.e._sync_wg_input.side_effect = sync
        with self.assertRaises(users.UserError) as c:
            self.sm.update_wg({"address": "10.8.5.0/24", "client_dns": "1.1.1.1"})
        self.assertEqual(c.exception.msg.key, "srv.subnet_failed")
        self.assertEqual(self.syncs, ["10.8.5.0/24", tw.WG_NET])
        self.assertNotIn("wg", self.state["settings"])              # не поднялся — и настройки не тронуты

    def test_amneziawg_subnet_on_wireguard_or_link(self):
        for value, key in (("10.8.2.0/24", "srv.subnet_wg"), ("10.255.255.0/24", "srv.subnet_link")):
            with self.subTest(value=value):
                with self.assertRaises(users.UserError) as c:
                    self.sm._subnet_ok(value, "awg")
                self.assertEqual(c.exception.msg.key, key)

    def test_host_mode_nat(self):
        old = wginput.set_server(self.dir, net="10.8.6.0/24", host_mode=True)
        sc = wginput.read_conf(self.dir)
        self.assertEqual(sc.get("PostUp"), awgserver.nat_hooks("10.8.6.0/24")[0])
        self.assertIn("10.8.2.1/24", old)


# ======================================================================================== копии (С16)
class BackupTest(unittest.TestCase):
    """Копия несёт настройки протоколов через те же проверки; копия до 1.27.0 — копия AmneziaWG в WireGuard; адреса
    машины у каждого протокола — этого сервера, не из копии."""

    def setUp(self):
        from app.api import backup
        self.backup = backup

    def test_checked(self):
        b = self.backup.clean_backup_state({"settings": {"wg": {"on": False, "client_dns": ["77.88.8.8"],
                                                                "panel_dns": True, "client_mtu": 1380,
                                                                "client_keepalive": "30", "client_to_client": True,
                                                                "docker_visible": "x", "shaping": {"down": 5},
                                                                "client_host": "203.0.113.66"}},
                                            "upgraded": ["wg_settings"]})
        # DNS блока (копия ветки этапа 2.3) не берётся: он общий (этап 2.4, часть 2б)
        self.assertEqual(b["settings"]["wg"], {"on": False, "client_mtu": 1380, "client_keepalive": "30",
                                               "client_to_client": True, "shaping": {"down": 5.0}})
        self.assertNotIn("panel_dns", b["settings"])
        for field, v in (("client_mtu", 9000), ("client_keepalive", "25-35"), ("shaping", {"down": "x"})):
            with self.subTest(field=field):
                with self.assertRaises(Exception) as c:
                    self.backup.clean_backup_state({"settings": {"wg": {field: v}}})
                self.assertEqual(c.exception.detail.p.get("field"), f"settings.wg.{field}")

    def test_before_127_gets_the_copy(self):
        b = self.backup.clean_backup_state({"settings": {"client_dns": ["9.9.9.9"], "docker_visible": True,
                                                         "client_mtu": 1280}, "upgraded": ["rule_names"]})
        self.assertEqual(b["settings"]["wg"], {"docker_visible": True})
        self.assertEqual(b["settings"]["client_dns"], ["9.9.9.9"])
        self.assertIn("wg_settings", b["upgraded"])

    def test_own_addresses_stay(self):
        from app.api import backup
        cur = {"settings": {"client_host": "203.0.113.5", "wg": {"client_host": "203.0.113.6", "extra_hosts":
                                                                ["198.51.100.30"], "client_dns": ["1.1.1.1"]}}}
        new = {"settings": {"client_host": "192.0.2.1", "wg": {"client_host": "192.0.2.2", "out_hosts": ["192.0.2.3"],
                                                              "client_dns": ["9.9.9.9"]}},
               "chost": {"W": "198.51.100.30", "X": "192.0.2.2"}, "routing": {"default": "direct", "rules": []},
               "upstreams": []}
        with mock.patch.object(config, "PUBLIC_HOST", ""):
            backup.restore_state(cur, new)
        self.assertEqual(cur["settings"]["client_host"], "203.0.113.5")
        wg = cur["settings"]["wg"]
        self.assertEqual((wg["client_host"], wg["extra_hosts"]), ("203.0.113.6", ["198.51.100.30"]))
        self.assertNotIn("out_hosts", wg)
        self.assertEqual(wg["client_dns"], ["9.9.9.9"])               # не адреса — из копии
        self.assertEqual(cur["chost"], {"W": "198.51.100.30"})


if __name__ == "__main__":
    unittest.main()

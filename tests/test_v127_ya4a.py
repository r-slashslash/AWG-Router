"""Исправления проверки Я, чат 4а — окно выхода и его конфиг (Я4а.01, 02, 03, 11, 12, 14, 18, 19, Я14.06, Я13б.05). Окно шлёт только то, что в нём
поменяли; опечатка в конфиге — ошибка у поля, а не выход, который не запускается и держит все правки; сервер AmneziaWG, который не встаёт, не
оставляет без выхода клиентов WireGuard и SOCKS5. Каждый тест красный без своего исправления. python3 -m unittest tests.test_v127_ya4a"""
import importlib.util
import json
import os
import re
import sys
import tempfile
import time
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import awgconf, awgserver, lists, panel, protos, tgbot  # noqa: E402
from app.api import exits, routing as api_routing  # noqa: E402
from app.engine import tunnels  # noqa: E402
from app.store import Store  # noqa: E402
from app.web import HTTPError, _msg_json  # noqa: E402

import test_v127_s31c as s31c  # noqa: E402
import test_v127_s31i as s31i  # noqa: E402
import test_v127_s32c as s32c  # noqa: E402
import test_v127_s43 as s43  # noqa: E402
from node_page import page  # noqa: E402

Req, GB = s32c.Req, 1024 ** 3
KEY, PUB, PSK = "A" * 42 + "E=", "B" * 42 + "E=", "C" * 42 + "E="
MASK = {"Jc": "4", "Jmin": "40", "Jmax": "70", "S1": "50", "S2": "60", "H1": "11", "H2": "22", "H3": "33", "H4": "44"}


def conf(iface=None, peer=None, ep="203.0.113.7:51820", tail="", ih="[Interface]", ph="[Peer]", mtu="1420"):
    out = [ih, f"PrivateKey = {KEY}{tail}", f"Address = 10.8.1.2/32{tail}", f"MTU = {mtu}{tail}"]
    out += [f"{k} = {v}{tail}" for k, v in (iface or {}).items() if v is not None]
    out += ["", ph, f"PublicKey = {PUB}{tail}", "AllowedIPs = 0.0.0.0/0"] + ([f"Endpoint = {ep}{tail}"] if ep is not None else [])
    return "\n".join(out + [f"{k} = {v}{tail}" for k, v in (peer or {}).items()]) + "\n"


def said(text, strict=True):
    """Что скажет окно выхода о конфиге: None — принят."""
    try:
        awgconf.parse_upstream(text, strict=strict)
    except awgconf.ConfigError as e:
        return str(e.msg)


# ================================================================================================ конфиг
class EndpointTest(unittest.TestCase):
    """Я4а.02: адрес и порт сервера — до сохранения, словами у поля."""
    PORT, NONE = "srv.bad_port", "cfg.no_endpoint"

    def test_port(self):
        for ep, want in (("203.0.113.7:51820", None), ("203.0.113.7:1", None), ("203.0.113.7:65535", None), ("vpn.example.com:443", None), ("[2001:db8::1]:51820", None),
                         # то, что `wg` берёт, хоть так и не пишут: пробелы, ноль впереди, порт словом, IPv6 без скобок
                         ("203.0.113.7 : 51820", None), ("203.0.113.7:051820", None), ("203.0.113.7:https", None), ("2001:db8::1:51820", None), ("[fe80::1%eth0]:51820", None),
                         ("203.0.113.7:0", self.PORT), ("203.0.113.7:65536", self.PORT), ("203.0.113.7:99999", self.PORT), ("203.0.113.7:abc", self.PORT), ("203.0.113.7:51820x", self.PORT),
                         ("203.0.113.7:-1", self.PORT), ("203.0.113.7:٤٤٣", self.PORT), ("203.0.113.7:", self.NONE), ("203.0.113.7", self.NONE), (":51820", self.NONE),
                         ("2001:db8::1", self.NONE), ("2001:db8:0:0:0:0:0:1", self.NONE), ("[2001:db8::1]", self.NONE), ("[]:51820", self.NONE)):
            with self.subTest(ep):
                self.assertEqual(said(conf(ep=ep)), want)
                self.assertEqual(said(conf(MASK, ep=ep)), want)

    def test_spaces(self):
        """«адрес : порт»: имя с пробелом панель не нашла бы."""
        self.assertEqual(awgconf.parse_upstream(conf(ep="vpn.example.com : 51820")).endpoint, "vpn.example.com:51820")

    def test_the_field(self):
        with self.assertRaises(HTTPError) as cm:
            exits.add_upstream(Req({"name": "Typo", "config": conf(ep="203.0.113.7:99999")}))
        self.assertEqual((cm.exception.code, cm.exception.field, cm.exception.detail.key), (400, "config", "srv.bad_port"))

    def test_saved_before_is_not_refused(self):
        """Сохранённое раньше и копию не перепроверяют: иначе из-за одного выхода не восстановилось бы ничего."""
        for ep in ("203.0.113.7:99999", "203.0.113.7:abc", "2001:db8::1"):
            self.assertIsNone(said(conf(ep=ep), strict=False))
        self.assertEqual(said(conf(ep="203.0.113.7"), strict=False), self.NONE)          # а это не принималось и раньше

    def test_reverse_exit(self):
        """Обратный выход: Endpoint нет — порт свой."""
        self.assertIsNone(said(conf({"ListenPort": "51999"}, ep=None)))
        self.assertEqual(said(conf({"ListenPort": "99999"}, ep=None)), self.PORT)


class NotesTest(unittest.TestCase):
    """Я4а.03: подпись в конце строки («… # дом») `wg` и `awg` отрезают сами — и панель тоже."""
    NOTED = conf({**MASK, "I1": "<b 0x01><r 10>"}, {"PresharedKey": PSK, "PersistentKeepalive": "30"}, tail="  # дом #2", ih="[Interface] # мой", ph="[Peer] # он")

    def test_everything_may_have_a_note(self):
        pc, clean = awgconf.parse_upstream(self.NOTED, strict=True), awgconf.parse_upstream(conf({**MASK, "I1": "<b 0x01><r 10>"}, {"PresharedKey": PSK, "PersistentKeepalive": "30"}))
        self.assertEqual((pc.setconf, pc.mtu, pc.address, pc.endpoint, pc.params), (clean.setconf, 1420, "10.8.1.2", "203.0.113.7:51820", clean.params))

    def test_a_noted_keepalive_is_still_plain_wireguard(self):
        """С подписью у PersistentKeepalive выход WireGuard шёл не на WireGuard ядра, а на движке AmneziaWG."""
        self.assertTrue(awgconf.parse_upstream(conf(peer={"PersistentKeepalive": "25 # x"})).plain)
        self.assertTrue(awgconf.parse_upstream(conf(tail="#x")).plain)

    def test_a_note_instead_of_a_value(self):
        self.assertEqual(said(conf(ep="# потом")), "cfg.no_endpoint")
        self.assertIsNone(said(conf({"Jc": "# 4"})))                    # пустое значение — ключа нет

    def test_kept_as_the_previous_release_reads_it(self):
        """Хранится без подписей в конце строк: 1.26.0 такого конфига не читает — после возврата выход не запустился бы, а копия не принялась."""
        raw = awgconf.parse_upstream(self.NOTED).raw
        self.assertEqual(raw.split("\n")[:6], ["# мой", "[Interface]", "# дом #2", f"PrivateKey = {KEY}", "# дом #2", "Address = 10.8.1.2/32"])
        self.assertNotRegex(raw, r"(?m)^[^#\n]+#")
        again = awgconf.parse_upstream(raw, strict=True)
        self.assertEqual((again.raw, again.setconf), (raw, awgconf.parse_upstream(self.NOTED).setconf))
        for text in (conf(MASK), "# сверху\n; и так\n" + conf() + "; foo # bar\n\n# снизу"):          # без подписей — слово в слово
            self.assertEqual(awgconf.parse_upstream(text).raw, text.strip() + "\n")

    def test_headers_in_any_case(self):
        for ih, ph in (("[interface]", "[peer]"), ("[INTERFACE]", "[PEER]"), ("[interface] # дом", "[Peer]")):
            pc = awgconf.parse_upstream(conf(MASK, ih=ih, ph=ph), strict=True)
            self.assertIn("[Interface]\nPrivateKey" if "#" not in ih else "# дом\n[Interface]\n", pc.raw)     # 1.26.0 знает только такой
            self.assertEqual(pc.setconf, awgconf.parse_upstream(conf(MASK)).setconf)


@unittest.skipUnless(os.environ.get("AWGR_PREV_SRC"), "нужен код прошлого выпуска: AWGR_PREV_SRC")
class PreviousReleaseTest(unittest.TestCase):
    def test_a_noted_config_is_read_after_going_back(self):
        """Конфиг с подписями, сохранённый здесь, 1.26.0 читает (сам он отказал бы): после возврата выход работает, копия принимается."""
        src = os.path.join(os.environ["AWGR_PREV_SRC"], "app")
        spec = importlib.util.spec_from_file_location("prev_app", os.path.join(src, "__init__.py"), submodule_search_locations=[src])
        sys.modules["prev_app"] = importlib.util.module_from_spec(spec)
        self.addCleanup(lambda: [sys.modules.pop(m) for m in list(sys.modules) if m.split(".")[0] == "prev_app"])
        prev = importlib.import_module("prev_app.awgconf")
        for text in (NotesTest.NOTED, conf(MASK, ih="[interface]", ph="[peer]"), conf(MASK, tail=" # x")):
            pc = awgconf.parse_upstream(text, strict=True)
            with self.assertRaises(prev.ConfigError):
                prev.parse_upstream(text, strict=True)
            self.assertEqual(prev.parse_upstream(pc.raw, strict=True).setconf, pc.setconf)


class ValuesTest(unittest.TestCase):
    """Я4а.11: значение, с которым `awg setconf` откажет, — ошибка у поля с именем ключа. Сверено с настоящими awg и wg (стенд чата 4а)."""

    def test_refused(self):
        for iface, peer, want in (({"Jc": "129"}, {}, "srv.int_max key=Jc max=128"), ({"Jc": "x"}, {}, "srv.bad_int key=Jc"), ({"Jc": "-1"}, {}, "srv.bad_int key=Jc"),
                                  ({"Jmin": "900"}, {}, "srv.jmin_jmax"), ({"Jmin": "71"}, {}, "srv.jmin_jmax"), ({"H1": "22"}, {}, "srv.h_overlap a=H1 b=H2"), ({"H1": "10-30"}, {}, "srv.h_overlap a=H1 b=H2"),
                                  ({"H1": "200-100"}, {}, "srv.bad_range key=H1"), ({"H1": "4294967296"}, {}, "srv.bad_range key=H1"), ({"RekeyAfterTime": "x"}, {}, "srv.bad_range key=RekeyAfterTime"),
                                  ({"HeaderProtectionKey": "zzz"}, {}, "srv.bad_key key=HeaderProtectionKey"), ({"HeaderProtectionKey": PSK, "S3": "11", "S4": "30"}, {}, "srv.s_min key=S3 min=12"),
                                  ({"DisableCookies": "maybe"}, {}, "srv.bad_bool key=DisableCookies"), ({"RandomTrailers": "true"}, {}, "srv.bad_bool key=RandomTrailers"), ({"S4": "65536"}, {}, "srv.bad_int key=S4"),
                                  ({"RekeyTimeout": "4294967296"}, {}, "srv.bad_range key=RekeyTimeout"), ({}, {"AdvancedSecurity": "x"}, "srv.bad_bool key=AdvancedSecurity"), ({}, {"PersistentKeepalive": "30-22"}, "srv.bad_keepalive"),
                                  ({}, {"PresharedKey": "abc"}, "srv.bad_key key=PresharedKey"),
                                  ({}, {"PersistentKeepalive": "x"}, "srv.bad_keepalive"), ({}, {"PersistentKeepalive": "25s"}, "srv.bad_keepalive")):
            with self.subTest(iface=iface, peer=peer):
                self.assertEqual(said(conf({**MASK, **iface}, peer)), want)
                self.assertIsNone(said(conf({**MASK, **iface}, peer), strict=False))         # сохранённое раньше — как раньше
        self.assertEqual(said(conf(peer={"PresharedKey": "abc"})), "srv.bad_key key=PresharedKey")     # и у обычного WireGuard
        # чего в конфиге нет, у AmneziaWG — по умолчанию: H1–H4 — 1, 2, 3, 4, S1–S4 — 0; имя ключа — в любом регистре
        self.assertEqual(said(conf({"Jc": "4", "H1": "2"})), "srv.h_overlap a=H1 b=H2")
        self.assertEqual(said(conf({"HeaderProtectionKey": PSK})), "srv.s_min key=S1 min=12")
        self.assertEqual(said(conf({"jc": "200"})), "srv.int_max key=Jc max=128")

    def test_taken(self):
        """Чего требует только наш сервер — теги I1–I5, Jmax до 1280, S до 65000, сроки до 65535, разные размеры рукопожатия, — у чужого не отказ: конфиг рабочий."""
        for iface in ({"I1": "<b 0x01><c>"}, {"I1": "hello"}, {"Jmax": "9000"}, {"S1": "20", "S2": "76"}, {"H1": "100-200"}, {"Jmin": None, "Jmax": None}, {"Jmax": None}, {"jc": "5"},
                      {"Jc": "128"}, {"S1": "65535"}, {"RekeyAfterTime": "86400"}, {"RejectAfterTime": "4294967295"}, {"RandomTrailers": "ON", "DisableCookies": "0"},
                      {"HeaderProtectionKey": PSK, "S1": "15", "S2": "20", "S3": "25", "S4": "30"}, {"H1": "1", "H2": "2", "H3": "3", "H4": "4"}):
            self.assertIsNone(said(conf({**MASK, **iface})), iface)
        for v in ("25", "0", "off", "22-30", "(22-30)", "22 - 30", "3600", "70000", ""):
            self.assertIsNone(said(conf(MASK, {"PersistentKeepalive": v})), v)
        self.assertIsNone(said(conf(MASK, {"PresharedKey": ""})))
        for v in ("on", "off", "0", ""):
            self.assertIsNone(said(conf(MASK, {"AdvancedSecurity": v})), v)
        self.assertIsNone(said(conf()))
        for bad in ({"I1": "<c>"}, {"Jmax": "9000"}, {"S1": "20", "S2": "76"}, {"Jc": "127"}, {"S1": "65001"}, {"RekeyAfterTime": "65536"}):                      # а свой сервер — как прежде
            with self.assertRaises(awgserver.ServerConfError):
                awgserver.validate_params({**MASK, **bad})
        self.assertEqual(awgserver.validate_params({"RandomTrailers": "true"}), {"RandomTrailers": "on"})


class HugeTest(unittest.TestCase):
    """Число в тысячи цифр int() не берёт: вместо ошибки у поля был бы «внутренняя ошибка», а сохранённое — роняло бы проход."""
    N = "9" * 5000

    def test_an_error_at_the_field(self):
        for iface, peer, ep, want in (({}, {}, "h:" + self.N, "srv.bad_port"), ({"Jc": self.N}, {}, "h:1", "srv.bad_int key=Jc"), ({"Jmin": self.N}, {}, "h:1", "srv.bad_int key=Jmin"),
                                      ({"H1": self.N}, {}, "h:1", "srv.bad_range key=H1"), ({"RekeyAfterTime": "1-" + self.N}, {}, "h:1", "srv.bad_range key=RekeyAfterTime"),
                                      ({}, {"PersistentKeepalive": self.N}, "h:1", "srv.bad_keepalive")):
            text = conf({**MASK, **iface}, peer, ep=ep)
            self.assertEqual(said(text), want)
            pc = awgconf.parse_upstream(text)                           # сохранённое раньше: проход разбирает и не падает
            awgconf.start_problem(pc)
        self.assertIn("PersistentKeepalive = 25\n", awgconf.parse_upstream(conf(peer={"PersistentKeepalive": self.N})).setconf)


class KeepaliveTest(unittest.TestCase):
    """Я4а.12: пока выход лежит, через туннель не шлёт никто — с PersistentKeepalive = 3600 он возвращался бы через час."""

    def test_rare_is_25(self):
        kept = lambda v, **kw: re.search(r"PersistentKeepalive = (.*)", awgconf.parse_upstream(conf(peer={"PersistentKeepalive": v}, **kw)).setconf)[1]  # noqa: E731
        for v, want in (("3600", "25"), ("61", "25"), ("70000", "25"), ("22-3000", "25"), ("0", "25"), ("off", "25"), ("60", "60"), ("15", "15"), ("22-30", "22-30"), ("(22-30)", "22-30"), ("22 - 30", "22-30")):          # скобок `awg` не берёт
            self.assertEqual(kept(v), want, v)
        self.assertIn("PersistentKeepalive = 3600", awgconf.parse_upstream(conf(peer={"PersistentKeepalive": "3600"})).raw)       # в окне — как вписано


class JsonTest(unittest.TestCase):
    """Я13б.05 (1): конфиг, вставленный в виде JSON из приложения."""
    EXPORT = {"containers": [{"container": "amnezia-awg", "awg": {"last_config": json.dumps({"config": conf(MASK), "port": "51820"})}}], "hostName": "203.0.113.7"}

    def test_json(self):
        want = awgconf.parse_upstream(conf(MASK)).setconf
        for text in (json.dumps(self.EXPORT), "\n  " + json.dumps(self.EXPORT, indent=2), json.dumps({"config": conf(MASK)})):
            self.assertEqual(awgconf.parse_upstream(text, strict=True).setconf, want)
        self.assertEqual(awgconf.parse_upstream(json.dumps(self.EXPORT)).raw, conf(MASK))            # хранится сам конфиг

    def test_not_a_config(self):
        for text in ("{}", '{"a": "[Peer]"}', '{"config": "[Interface]', "{ [Interface]\nPrivateKey = x }"):
            self.assertEqual(said(text), "cfg.no_awg_in_json", text)


# ================================================================================================ запуск
class TypoStartTest(s31i.Case):
    """Выход с опечаткой, сохранённый раньше или из копии, — причина на карточке, и ни одна программа её не видит. На порту 99999 `wg setconf`
    стоит 30 секунд, а с ним — все правки панели (Я4а.14); Jmin больше Jmax у модуля ядра роняет весь сервер."""

    def test_jmin_above_jmax_never_reaches_the_kernel(self):
        for text in (conf({**MASK, "Jmin": "71"}), conf({**MASK, "Jmin": "65535", "Jmax": "1"}), conf({"jmin": "900", "jmax": "70", "ListenPort": "51999"}, ep=None)):
            for mod in (None, s31i.NO_MOD):
                e, self.net.calls = s31i.eng("kernel" if mod is None else "go", mod), []
                self.run_pass(e, s31i.up(1, text))
                self.assertEqual([c for c in self.net.calls if c[1] == "setconf" or c[:3] == ["ip", "link", "add"] and c[3] == "awgr1"], [])
                self.assertEqual((e.health["u1"]["state"], e.health["u1"]["error"].key, e.rt), ("error", "srv.jmin_jmax", {}))
                self.assertIsNone(e.kernel_fallback)
        for change in ({}, {"Jmin": "70"}, {"Jmax": "0"}, {"Jmax": None}, {"Jmin": None}, {"Jmin": "0"}):           # а эти модуль берёт
            self.assertIsNone(awgconf.start_problem(awgconf.parse_upstream(conf({**MASK, **change}))), change)

    def test_no_program_is_asked(self):
        for text, how in ((conf(ep="203.0.113.7:99999"), "srv.bad_port"), (conf(MASK, ep="vpn.example.com:abc"), "srv.bad_port"), (conf(ep="2001:db8::1"), "cfg.no_endpoint")):
            e, self.net.calls = s31i.eng(), []
            with mock.patch.object(awgconf, "resolve_host", side_effect=lambda h: h if h == "203.0.113.9" else self.fail("имя разбирать незачем")):
                self.assertEqual(self.run_pass(e, s31i.up(1, text), s31i.up(2, s31i.WG.replace("203.0.113.7", "203.0.113.9"))), {"u2": "wg"})
            self.assertEqual([c[2] for c in self.net.calls if c[1] == "setconf"], ["awgr2"])
            self.assertEqual((e.health["u1"]["state"], e.health["u1"]["error"].key), ("error", how))
            self.assertIsNone(e.kernel_fallback)
            self.assertGreater(e._up_fail["u1"]["next"], time.time() + 5)


class WaitTest(s31i.Case):
    """Я4а.19: сервер AmneziaWG на модуле ядра не встаёт — выходы AmneziaWG ждут его не дольше CONNECTING_SECS."""

    def setUp(self):
        super().setUp()
        self.t = 100.0
        p = mock.patch.object(tunnels, "clock", side_effect=lambda: self.t)
        p.start()
        self.addCleanup(p.stop)

    def test_the_server_never_comes(self):
        """Модуль загружен и не выгрузился — раньше выход ждал без срока."""
        e, u = s31i.eng(None), s31i.up(1, s31i.AWG)
        for dt in (0, 10, 10, 9.9):
            self.t += dt
            self.assertEqual(self.run_pass(e, u), {})
            self.assertEqual(e._waiting, {"u1"})
        self.t += 0.2
        self.assertEqual(self.run_pass(e, u), {"u1": "go"})
        self.assertEqual(e._waiting, set())
        r = e.rt["u1"]
        self.t += 600
        self.assertEqual(self.run_pass(e, u), {"u1": "go"})
        self.assertIs(e.rt["u1"], r)                                        # и не перезапускается каждый проход
        e.server_engine, e._srv_iface = "kernel", True                      # сервер встал на модуле — выход за ним
        self.assertEqual(self.run_pass(e, u), {"u1": "kernel"})

    def test_a_live_exit_is_left_alone(self):
        """Сервер перезапускают дольше полминуты: работающий выход на модуле не трогают — его клиенты сидели бы без связи дважды."""
        e, u = s31i.eng("kernel"), s31i.up(1, s31i.AWG)
        self.run_pass(e, u)
        r = e.rt["u1"]
        e.server_engine, e._srv_iface = None, False
        for _ in range(6):
            self.t += 10
            self.run_pass(e, u)
        self.assertIs(e.rt["u1"], r)
        self.assertEqual((r.engine, e._waiting), ("kernel", set()))
        new = self.run_pass(e, u, s31i.up(2, s31i.AWG.replace("203.0.113.8", "203.0.113.9")))       # а новый — уже без ожидания
        self.assertEqual(new, {"u1": "kernel", "u2": "go"})

    def test_each_restart_waits_anew(self):
        e, u = s31i.eng(None), s31i.up(1, s31i.AWG)
        self.run_pass(e, u)
        self.t += 20
        e.server_engine, e._srv_iface = "kernel", True
        self.assertEqual(self.run_pass(e, u), {"u1": "kernel"})
        e._stop_up("u1")
        e.server_engine, e._srv_iface = None, False                         # сервер перезапустили через час
        self.t += 3600
        self.assertEqual(self.run_pass(e, u), {})
        self.t += 29
        self.assertEqual(self.run_pass(e, u), {})
        self.t += 2
        self.assertEqual(self.run_pass(e, u), {"u1": "go"})

    def test_names_are_looked_up_when_the_wait_is_over(self):
        e, asked = s31i.eng(None), []
        ups = [s31i.up(i, s31i.conf("Jc = 4\n", endpoint=f"{n}.example.com:1")) for i, n in ((1, "a"), (2, "b"))]
        with mock.patch.object(awgconf, "resolve_many", side_effect=lambda h, t: asked.append(h) or {x: "203.0.113.9" for x in h}):
            self.run_pass(e, *ups)
            self.assertEqual(asked, [])
            self.t += 31
            self.assertEqual(self.run_pass(e, *ups), {"u1": "go", "u2": "go"})
        self.assertEqual(asked, [["a.example.com", "b.example.com"]])


# ================================================================================================ сервер: чего нет в запросе, остаётся
class Server(s32c.Server):
    """Демо-панель с тремя серверами и двумя выходами; правила и списки — только свои."""

    def setUp(self):
        super().setUp()

        def fn(st):
            st["routing"] = {"default": "direct", "rules": []}
            st["lists"] = [{"id": f"n{n}", "kind": "custom", "name": f"n{n}", "source": "192.0.2.0/24"} for n in (1, 2, 3)] + \
                          [{"id": f"d{n}", "kind": "domains", "name": f"d{n}", "source": f"site{n}.example"} for n in (1, 2)]
            st["clients"], st["limits"] = {}, {}
            for p in protos.PROTOS:
                st["settings"].setdefault(p, {})["on"] = True
        panel.store.mutate(fn)
        for p in (mock.patch.object(api_routing, "refresh_now_or_bg"), mock.patch.object(lists, "delete_cidrs"), mock.patch.object(api_routing, "forget_lists")):
            p.start()
            self.addCleanup(p.stop)
        self.a = exits.add_upstream(Req({"name": "Alpha", "config": conf(MASK), "fallback": "direct"}))["id"]
        self.b = exits.add_upstream(Req({"name": "Beta", "config": conf(MASK, ep="203.0.113.9:51820"), "fallback": "block"}))["id"]

    def up(self, uid=None):
        return Store.upstream(self.st(), uid or self.a)

    def put(self, _uid=None, **body):
        return exits.edit_upstream(Req(body), _uid or self.a)

    def rules(self, *rules, **kw):
        panel.store.mutate(lambda st: st["routing"].update(rules=[{"enabled": True, "comment": "", **r} for r in rules], **kw))

    def on(self, uid=None):
        """Списки включённых правил на выход, по правилам."""
        return [r["lists"] for r in self.st()["routing"]["rules"] if r["outbound"] == "up:" + (uid or self.a) and r.get("enabled", True)]

    def dflt(self):
        return [protos.route(self.st(), p)["default"] for p in ("awg", "wg", "socks")]


class KeptTest(Server):
    """Я4а.01 на сервере: поле, которого в запросе нет, остаётся как было — до байта — и заново не проверяется."""

    def test_limit_and_what_then(self):
        self.put(quota_gb="5.55555", quota_action="block")
        lim = self.up()["quota"]
        panel.store.mutate(lambda st: Store.upstream(st, self.a).update(quota_hit="2027-01", quota_warned="2027-01"))
        self.put(quota_action="up:" + self.b)                               # лимит на экране округлён: не тронут — точный
        self.assertEqual((self.up()["quota"], self.up()["quota_action"], self.up()["quota_hit"]), (lim, "up:" + self.b, None))
        panel.store.mutate(lambda st: Store.upstream(st, self.a).update(quota_hit="2027-01"))
        self.put(quota_action="up:" + self.b)                               # то же самое — «исчерпан» второй раз не придёт
        self.put(name="Alpha 2")
        self.assertEqual(self.up()["quota_hit"], "2027-01")
        self.put(quota_gb=7)
        self.assertEqual((self.up()["quota"], self.up()["quota_action"], self.up()["quota_hit"]), (7 * GB, "up:" + self.b, None))
        self.put(quota_gb="", quota_action="notify")
        self.assertEqual((self.up()["quota"], self.up()["quota_action"]), (None, "notify"))

    def test_an_old_way_to_say_it_stays(self):
        """«fallback» из первых сборок 1.3.0: лимит меняют — слово остаётся."""
        panel.store.mutate(lambda st: Store.upstream(st, self.a).update(quota=GB, quota_action="fallback"))
        self.put(quota_gb=2)
        self.assertEqual((self.up()["quota"], self.up()["quota_action"]), (2 * GB, "fallback"))
        panel.store.mutate(lambda st: Store.upstream(st, self.a).update(quota_hit="2027-01"))
        self.put(quota_action="direct")                                     # то же, что он и значил (резерв — «Напрямую»)
        self.assertEqual(self.up()["quota_hit"], "2027-01")

    def test_only_the_touched_lists(self):
        """Пока окно «Alpha» открыто, с телефона на неё направили n2; в окне отметили n1 и сняли d1 — n2 и сайты остаются."""
        self.put(routing={"domains": "own.example", "domain_lists": ["d1"], "net_lists": ["n3"], "default": []})
        own = self.up()["own_list"]
        self.assertEqual(self.on(), [[own, "d1"], ["n3"]])
        panel.store.mutate(lambda st: st["routing"]["rules"].insert(0, {"id": "ph", "lists": ["n2"], "outbound": "up:" + self.a, "enabled": True, "comment": "с телефона"}))
        self.put(routing={"lists": {"n1": True, "d1": False}})
        self.assertEqual(self.on(), [["n2", "n1"], [own], ["n3"]])
        self.assertEqual(panel.store.list_text(own), "own.example")
        self.put(routing={"lists": {"n1": True, "n2": True, "nope": True, "d2": True}})                  # уже отмечены, нет такого, новый список сайтов
        self.assertEqual(self.on(), [["n2", "n1"], [own, "d2"], ["n3"]])
        self.put(routing={"domains": "other.example"})
        self.assertEqual((self.on(), panel.store.list_text(own)), ([["n2", "n1"], [own, "d2"], ["n3"]], "other.example"))
        self.put(routing={"domains": ""})
        self.assertEqual((self.on(), "own_list" in self.up()), ([["n2", "n1"], ["d2"], ["n3"]], False))

    def test_a_switched_off_rule_is_not_switched_on(self):
        """Правило со своими сайтами выключено: тронули другую галочку — сайты не включаются снова."""
        self.put(routing={"domains": "own.example"})
        own = self.up()["own_list"]
        panel.store.mutate(lambda st: st["routing"]["rules"][0].update(enabled=False))
        self.put(routing={"lists": {"n1": True}})
        self.assertEqual(([r["lists"] for r in self.st()["routing"]["rules"] if not r["enabled"]], self.on()), ([[own]], [["n1"]]))

    def test_a_rule_with_balancing_is_not_its_own(self):
        both = {"lists": ["n1"], "outbound": "up:" + self.a, "balance": [self.a, self.b], "balance_fb": "block"}
        self.rules(both, {"lists": ["n2"], "outbound": "up:" + self.a})
        self.put(routing={"lists": {"n2": False, "n3": True}})
        self.assertEqual(self.on(), [["n3"], ["n1"]])

    def test_only_the_touched_defaults(self):
        """Кнопки «По умолчанию для клиентов»: тронута одна — выход остальных мог смениться с телефона."""
        self.rules(default="direct", protos={p: {"default": "direct"} for p in ("wg", "socks")})
        self.put(routing={"default": ["awg", "wg"]})
        self.assertEqual(self.dflt(), ["up:" + self.a, "up:" + self.a, "direct"])
        panel.store.mutate(lambda st: protos.set_route(st, "wg", "up:" + self.b, None))                  # с телефона
        self.put(routing={"default": {"socks": True}})
        self.assertEqual(self.dflt(), ["up:" + self.a, "up:" + self.b, "up:" + self.a])
        self.put(routing={"default": {"awg": False, "wg": False}})                                       # wg — уже у «Beta»: снятая кнопка её не трогает
        self.assertEqual(self.dflt(), ["direct", "up:" + self.b, "up:" + self.a])
        self.put(routing={"lists": {"n1": True}})
        self.assertEqual(self.dflt(), ["direct", "up:" + self.b, "up:" + self.a])

    def test_the_fallback_of_balancing_stays(self):
        bal = {"on": True, "skip": []}
        panel.store.mutate(lambda st: st["routing"].update(default="up:" + self.a, balance=dict(bal)))
        self.put(routing={"default": {"wg": False}})
        r = protos.route(self.st(), "awg")
        self.assertEqual((r["default"], r["balance"]["on"]), ("up:" + self.a, True))

    def test_refused(self):
        for bad in ({"lists": ["n1"]}, {"lists": {"n1": 1}}, {"default": {"awg": 1}}, {"default": {"ssh": True}}):
            with self.assertRaises(HTTPError) as cm:
                self.put(routing=bad)
            self.assertEqual((cm.exception.code, cm.exception.detail.key), (400, "err.bad_rules"), bad)

    def test_a_page_opened_before_the_update(self):
        """Прежняя страница шлёт всё целиком — и понимается, как раньше."""
        self.put(routing={"domains": "own.example", "domain_lists": ["d1"], "net_lists": ["n1"], "default": ["awg"]})
        self.put(routing={"domains": "", "domain_lists": [], "net_lists": ["n2"], "default": []})
        self.assertEqual((self.on(), "own_list" in self.up(), self.dflt()[0]), ([["n2"]], False, "direct"))


# ================================================================================================ окно
class WindowTest(Server):
    """Я4а.01: настоящее окно против настоящего сервера. Окно открыто, выход тем временем меняют с телефона — «Сохранить» не возвращает прежнего."""
    PHONE = {"fallback": "block", "quota_gb": 50, "quota_action": "block", "rate_down": 7, "rate_up": 3, "width_down": 300, "width_up": 100, "spare": "198.51.100.9"}

    def page(self, do, uid=None, srv=""):
        """Открыть окно выхода, сделать do, «Сохранить» → (что ушло на сервер, сообщения)."""
        from app.api import state as api_state
        s = json.loads(json.dumps(api_state.get_state(Req({})), default=_msg_json))
        u = next((x for x in s["upstreams"] if x["id"] == (uid or self.a)), None)
        texts = {x["id"]: {"source": panel.store.list_text(x["id"])} for x in self.st()["lists"]}
        code = f'''await editUpstream({json.dumps(uid or self.a) if u else "null"}); await wait(5);
          {do}
          if ($("#u-save")) await press("#u-save"); await wait(5);
          return [LOG.filter((x) => x[0] !== "GET"), TOASTS(), !!$("#modal") && !!$("#modal").open];'''
        return page(code, s, tab="exits", srv=srv + f'''if (u.endsWith("/config")) return {{ config: {json.dumps(u and self.up(u["id"])["config"])} }};
          if (u.startsWith("lists/")) return {json.dumps(texts)}[u.slice(6)]; return {{ ok: true }};''')

    def test_untouched(self):
        self.put(**self.PHONE, routing={"domains": "own.example", "domain_lists": ["d1"], "net_lists": ["n1"], "default": ["awg"]})
        sent, said_, _ = self.page("")
        self.assertEqual(sent, [["PUT", "upstreams/" + self.a, {}]])
        before = self.st()
        self.put()
        self.assertEqual(self.st(), before)

    def test_only_the_name(self):
        """Сменили одно имя: «Блокировать», лимит и скорость, поставленные с телефона после открытия окна, на месте."""
        sent, _, _ = self.page('set("#u-name", "Финляндия");')
        self.assertEqual(sent, [["PUT", "upstreams/" + self.a, {"name": "Финляндия"}]])
        self.put(**self.PHONE)
        self.put(**sent[0][2])
        u = self.up()
        self.assertEqual((u["name"], u["fallback"], u["quota"], u["quota_action"], u["rate_down"], u["rate_up"], u["width_down"], u["width_up"], u["spare"]),
                         ("Финляндия", "block", 50 * GB, "block", 7, 3, 300, 100, "198.51.100.9"))

    def test_each_field_alone(self):
        """Поле за полем: тронули одно — ушло одно."""
        for do, want in (('set("#u-fb", "block");', {"fallback": "block"}), ('set("#u-quota", "5");', {"quota_gb": "5"}), ('set("#u-qa", "block");', {"quota_action": "block"}),
                         ('set("#u-rd", " 20 ");', {"rate_down": "20"}), ('set("#u-ru", "5");', {"rate_up": "5"}), ('set("#u-wd", "300");', {"width_down": "300"}), ('set("#u-wu", "100");', {"width_up": "100"}),
                         ('set("#u-spare", "198.51.100.9");', {"spare": "198.51.100.9"}), ('set("#u-conf", $("#u-conf").value.replace("51820", "51821"));', {"config": conf(MASK, ep="203.0.113.7:51821").strip()}),
                         ('set("#u-doms", "a.example");', {"routing": {"domains": "a.example"}}),
                         ('const c = $("[data-rl=n2]"); c.checked = true; c.fire("input");', {"routing": {"lists": {"n2": True}}}),
                         ('const c = $("[data-rl=d1]"); c.checked = true; c.fire("input");', {"routing": {"lists": {"d1": True}}}),
                         ('const c = $("#u-rdefs [data-pp=wg]"); c.checked = true; c.fire("change");', {"routing": {"default": {"wg": True}}})):
            with self.subTest(do):
                sent, _, _ = self.page(do)
                self.assertEqual(sent, [["PUT", "upstreams/" + self.a, want]])

    def test_erased(self):
        """Стёртое поле — тоже изменение."""
        self.put(**self.PHONE, routing={"domains": "own.example", "net_lists": ["n1"], "domain_lists": [], "default": ["awg"]})
        sent, _, _ = self.page('''for (const x of ["#u-quota", "#u-rd", "#u-ru", "#u-wd", "#u-wu", "#u-spare", "#u-doms"]) set(x, "");
          for (const x of ["[data-rl=n1]", "#u-rdefs [data-pp=awg]"]) $(x).checked = false;''')
        self.assertEqual(sent[0][2], {"quota_gb": "", "rate_down": None, "rate_up": None, "width_down": None, "width_up": None, "spare": "",
                                      "routing": {"domains": "", "lists": {"n1": False}, "default": {"awg": False}}})
        self.put(**sent[0][2])
        u = self.up()
        self.assertEqual((u["quota"], [k for k in ("rate_down", "rate_up", "width_down", "width_up", "spare", "own_list") if k in u], self.on(), self.dflt()[0]), (None, [], [], "direct"))

    def test_socks(self):
        uid = exits.add_upstream(Req({"name": "Seller", "config": "socks5://198.51.100.7:1080", "fallback": "block"}))["id"]
        self.assertEqual(self.page("", uid)[0][0][2], {})
        self.assertEqual(self.page('$("#u-quic").checked = true;', uid)[0][0][2], {"quic": True})
        self.assertEqual(self.page('set("#u-sw", "pass"); set("#u-su", "me");', uid)[0][0][2], {"config": "socks5://me:pass@198.51.100.7:1080"})

    def test_a_new_exit_sends_all_it_has(self):
        sent, _, _ = self.page(f'set("#u-name", "New"); set("#u-conf", {json.dumps(conf(MASK))}); const c = $("[data-rl=n2]"); c.checked = true; c.fire("input");', "none")
        m, path, body = sent[0]
        self.assertEqual((m, path, body.pop("config")), ("POST", "upstreams", conf(MASK).strip()))
        self.assertEqual(body, {"name": "New", "fallback": "block", "spare": "", "quota_gb": "", "quota_action": "notify", "rate_down": None, "rate_up": None, "width_down": None, "width_up": None,
                                "routing": {"lists": {"n2": True}, "default": {"awg": True, "wg": True, "socks": True}}})
        uid = exits.add_upstream(Req({**body, "config": conf(MASK)}))["id"]
        self.assertEqual((self.on(uid), self.dflt()), ([["n2"]], ["up:" + uid] * 3))

    def test_own_sites_that_did_not_load(self):
        """Я14.06: связь моргнула, когда открывали окно, — окна нет, а не пустое поле, с которым «Сохранить» стёрло бы сайты."""
        self.put(routing={"domains": "own.example"})
        sent, said_, opened = self.page("", srv='if (u.startsWith("lists/")) throw new Error("Нет связи с панелью");')
        self.assertEqual((sent, said_, opened), ([], ["Нет связи с панелью"], False))
        self.assertEqual(self.page("")[2], False)                            # а прочитались — открылось, сохранено и закрыто
        self.assertEqual(self.page('if (!$("#modal").open || $("#u-doms").value !== "own.example") throw new Error("нет окна");')[0][0][2], {})

    def test_a_note_after_the_endpoint(self):
        """Сервер во внутренней сети узнаётся и с подписью после адреса."""
        s = {**s43.state(), "addrs": s31c.MAINS}
        for tail, ep in (("", "10.0.0.3:51820"), (" # дом", "10.0.0.3:51820"), ("", "203.0.113.7:51820")):
            got = page(f'''await editUpstream(null); const ta = $("#u-conf"); ta.value = {json.dumps(conf(ep=ep, tail=tail))}; ta.fire("input"); return $("#u-inside").hidden;''', s, tab="exits")
            self.assertEqual(got, ep.startswith("203"), tail)


# ================================================================================================ слова
class WordsTest(unittest.TestCase):
    def test_spare_address(self):
        """Я4а.18: сервер должен и отвечать со второго адреса — догадаться об этом нельзя (Р68)."""
        with open(os.path.join(ROOT, "app", "static", "i18n.js"), encoding="utf-8") as f:
            got = re.findall(r'"ex\.spare_hint": "([^"]*)"', f.read())
        self.assertEqual(len(got), 4)
        for text, word in zip(got, ("отвечать с него", "reply from it", "从该地址回复", "پاسخ"), strict=True):
            self.assertIn(word, text)


class BotTest(unittest.TestCase):
    """Я13б.05 (2, 3): слова бота."""

    def bot(self, **ops):
        b = tgbot.Bot.__new__(tgbot.Bot)
        b.ops, sent = mock.Mock(**ops), []
        b.ops.snapshot.return_value = {"upstreams": [{"id": "u1", "num": 1, "name": "Sweden"}, {"id": "u2", "num": 2, "name": "Finland"}]}
        b._send = lambda c, text, *a, **kw: sent.append(text)
        b.out_label = lambda c, out, st=None: {"up:u1": "Sweden", 2: "Finland"}.get(out, str(out))
        return b, sent

    def test_no_country_no_gap(self):
        for lang in ("ru", "en", "zh", "fa"):
            for cc in ("", None, "se"):
                b, _ = self.bot()
                b.ops.probe.return_value = {"ok": True, "ip": "9.9.9.9", "cc": cc, "latency_ms": 3}
                text = b.do_probe({"lang": lang}, "u1")
                self.assertRegex(text, r"9\.9\.9\.9 \(se\)(, |، | 访)" if cc else r"9\.9\.9\.9(, |، | 访)", lang)
                self.assertNotIn("  ", text)

    def test_which_exit_does_not_work(self):
        """Не работает выход из правила, а не тот, которым идут сейчас."""
        for lang, want in (("ru", "Этот выход не работает, сейчас: Finland"), ("en", "This exit isn't working, right now: Finland")):
            b, sent = self.bot()
            b.ops.trace.return_value = {"ip": "1.1.1.1", "result": "up:u1", "effective": 2, "steps": []}
            b.do_route({"lang": lang}, "1.1.1.1")
            self.assertEqual(sent[0].split("\n")[-1], want)
            b.ops.trace.return_value["effective"] = 1
            b.do_route({"lang": lang}, "1.1.1.1")
            self.assertNotIn(want.split(",")[0], sent[1])
        for lang in ("zh", "fa"):
            text = tgbot.TEXTS[lang]["rt_now"]
            self.assertTrue(text.endswith("{out}"), lang)                   # выход — после слов «не работает»


if __name__ == "__main__":
    unittest.main()

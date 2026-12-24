"""1.27.0, этап 2.3, часть 4: вкладка «Сервер» по протоколам (макеты Р1–Р5, Р20, Р21; устройство С10). Вверху — выбор
протокола (AmneziaWG / WireGuard; вход SOCKS5 этапа 2.4 — ещё одна строка в protos.PROTOS), под ним все настройки
выбранного: выключатель и строки под ним (выключен, выключены все, правки выключенного AmneziaWG ждут включения,
контейнер остановлен командой Docker), где работает и состояние, «DNS в конфигах», адреса, порт, подсеть, MTU, keepalive,
«видят контейнеры Docker», «видят друг друга», DNS, ограничение скорости; у AmneziaWG — ещё маскировка и движок.
Несохранённое при переключении — полоса «Сохраните или отмените изменения». Поля протокола — у AmneziaWG вверху тела
`PUT /api/server`, у других — в своём блоке; ошибка — у поля своего протокола. Код вкладки выполняется в node на
поддельной странице. Каждый тест краснеет при поломке своей защиты (проверено ломкой: скрипт вне репозитория)."""
import inspect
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

from app import awgserver, hostnet, users, wginput  # noqa: E402
from app.i18n import Msg  # noqa: E402

import test_v127_wg as tw  # noqa: E402


def read(*p):
    with open(os.path.join(ROOT, *p), encoding="utf-8") as f:
        return f.read()


# ============================================================================================ данные вкладки (API)
class WgViewTest(unittest.TestCase):
    """GET /api/server → wg: где работает (тем же режимом, что AmneziaWG), интерфейс, слушает ли его порт IPv6 и «DNS в
    конфигах» — той же функцией, что сами конфиги его клиентов (users.profile)."""

    def _view(self, kind="router", pdns=False):
        e = mock.Mock()
        e.target = mock.Mock(kind=kind)
        st = tw.st()
        # DNS — общий у всех протоколов (этап 2.4, часть 2б): в settings, не в блоке WireGuard
        st["settings"].update({"panel_dns": pdns, "client_dns": ["9.9.9.9", "1.1.1.1"]})
        e.store.snapshot.return_value = st
        e.dns_addr = lambda proto: {"awg": "10.8.1.1", "wg": "10.8.2.1"}[proto] if pdns else None
        e.dns_view = lambda proto=None: None
        sm = users.ServerManager(e)
        sc = awgserver.parse(tw.WG_CONF)
        with mock.patch.object(wginput, "read_conf", return_value=sc), \
                mock.patch.object(users, "server_of", return_value=mock.Mock()), \
                mock.patch.object(hostnet, "udp6_listening", return_value=True) as v6:
            v = sm.wg_view(st)
        return v, sm.profile(st, sc, None, "wg").dns, v6

    def test_where_and_iface(self):
        v, _, v6 = self._view("router")
        self.assertEqual((v["kind"], v["iface"]), ("container", "awgw0"))
        self.assertEqual(self._view("host")[0]["kind"], "host")
        self.assertTrue(v["v6_listen"])
        v6.assert_called_with(4242)                               # его порт, не порт AmneziaWG

    def test_dns_in_configs_is_what_configs_get(self):
        for pdns in (False, True):
            v, conf_dns, _ = self._view(pdns=pdns)
            self.assertEqual(v["dns_configs"], users.dns_shown(conf_dns), pdns)
        self.assertEqual(self._view(pdns=False)[0]["dns_configs"], ["9.9.9.9", "1.1.1.1"])
        self.assertEqual(self._view(pdns=True)[0]["dns_configs"], ["10.8.2.1"])        # его адрес, не AmneziaWG, и только он

    def test_demo_has_no_server(self):
        e = mock.Mock()
        e.target = mock.Mock(kind="demo")
        e.store.snapshot.return_value = tw.st()
        v = users.ServerManager(e).wg_view()
        self.assertFalse(v["available"])
        self.assertNotIn("port", v)                              # порта и подсети нет: поля на «Сервере» закрыты


class ServerViewDnsTest(unittest.TestCase):
    """GET /api/server → dns_configs у AmneziaWG: что выдаётся в конфигах (profile_dns), и при «DNS на сервере» тоже."""

    def test_follows_settings(self):
        from app import panel
        panel.engine.reconcile()                                          # демо-сервер (DRY_RUN)
        st = panel.store.snapshot()
        was = {k: st["settings"].get(k) for k in ("panel_dns", "client_dns")}

        def back(s):
            for k, v in was.items():
                if v is None:
                    s["settings"].pop(k, None)
                else:
                    s["settings"][k] = v
        self.addCleanup(lambda: panel.store.mutate(back))
        srv = panel.engine.srv
        srv.update_server({"panel_dns": False, "client_dns": "9.9.9.9, 1.1.1.1"})
        self.assertEqual(srv.server_view()["dns_configs"], ["9.9.9.9", "1.1.1.1"])
        srv.update_server({"panel_dns": True})
        v = srv.server_view()
        sc, _ = srv.load(users.server_of(panel.engine.target))
        self.assertEqual(v["dns_configs"], users.dns_shown(
            users.profile_dns(panel.store.snapshot()["settings"], sc, srv._dns_live())))
        self.assertEqual(len(v["dns_configs"]), 1)                       # только DNS на сервере (этап 2.4, часть 2г)
        self.assertNotIn("9.9.9.9", v["dns_configs"])


class KeepaliveOneNumberTest(unittest.TestCase):
    """У обычного WireGuard keepalive — одно число (Р5): ошибка говорит «число секунд», без «или диапазон», и — у поля."""

    def test_message(self):
        with self.assertRaises(users.UserError) as c:
            users.check_keepalive("25-35", ranges=False)
        self.assertEqual(c.exception.msg.key, "srv.bad_keepalive_one")
        with self.assertRaises(users.UserError) as c:
            users.check_keepalive("x")
        self.assertEqual(c.exception.msg.key, "srv.bad_keepalive")
        self.assertEqual(users.check_keepalive("25-35"), "25-35")

    def test_at_the_field(self):
        from app.api import server as api_server
        self.assertEqual(api_server.server_field(Msg("srv.bad_keepalive_one")), "client_keepalive")
        self.assertEqual(api_server.proto_field("wg", Msg("srv.bad_keepalive_one")), "wg.client_keepalive")

    def test_wg_save(self):
        from app import panel
        panel.engine.reconcile()
        with self.assertRaises(users.UserError) as c:
            panel.engine.srv.update_wg({"client_keepalive": "25-35"})
        self.assertEqual(c.exception.msg.key, "srv.bad_keepalive_one")


class DnsEventsTest(unittest.TestCase):
    """Программа DNS на сервере — одна на все протоколы (этап 2.4, часть 2б): «остановилась» и «не запустилась» — прежним
    текстом, без имени протокола (тексты «у клиентов {proto}» части 2б этапа 2.3 убраны)."""

    def test_used(self):
        from app.engine import dns
        src = inspect.getsource(dns.DnsMixin._run_dns)
        self.assertIn('Msg("ev.dns_died")', inspect.getsource(dns.DnsMixin._dns_died))
        self.assertIn('Msg("ev.dns_failed", detail=tail)', src)
        self.assertNotIn("dns_died_of", read("app", "static", "i18n.js"))


class TextsTest(unittest.TestCase):
    NEW = ("srv.proto", "srv.title_of", "srv.dns_title", "srv.dns_shared", "srv.addrs_title_of", "sh.title_of",
           "srv.on_of", "srv.all_off", "srv.pending", "srv.hand_line", "srv.state", "srv.st_on", "srv.st_off",
           "srv.st_hand", "srv.st_down", "srv.dns_configs", "srv.kind_host_of", "srv.c2c", "srv.c2c_hint",
           "srv.bad_keepalive_one", "srv.no_server_fields",
           "srv.confirm_restart_of")

    def test_four_languages(self):
        i18n = read("app", "static", "i18n.js")
        for k in self.NEW:
            self.assertEqual(i18n.count(f'"{k}":'), 4, k)
        for k in ("srv.title", "srv.clients_title", "sh.title"):          # заменены текстами с протоколом
            self.assertNotIn(f'"{k}":', i18n, k)
        # общий блок DNS (этап 2.4, часть 2в) называется просто «DNS» на всех языках (владелец 2026-12-10 17:48)
        self.assertEqual(re.findall(r'"srv.dns_title": "([^"]*)"', i18n), ["DNS"] * 4)
        # «Выключен: порт закрыт…» у одного выключенного — убрана (владелец 2026-12-09, часть 6б): ключа нет ни на одном языке
        self.assertNotIn('"srv.off_line":', i18n)
        # у каждого — имя протокола: «Сервер WireGuard», «DNS для клиентов WireGuard» (Р1), «… клиентов WireGuard» (Р4)
        for k in ("srv.title_of", "srv.dns_title_of", "sh.title_of", "srv.on_of", "srv.kind_host_of"):
            for v in re.findall(rf'"{re.escape(k)}": "([^"]+)"', i18n):
                self.assertIn("{proto}", v, k)


# ============================================================================================ вкладка в node
STUBS = r"""
"use strict";
const LOG = { leave: 0, render: 0, toast: [], flash: 0 };
const bind = {}, kept = {};
const typedFields = () => [], document = { activeElement: null };
let tab = "server", S = null, LANG = "ru";
const PROTO_TITLE = { awg: "AmneziaWG", wg: "WireGuard", socks: "SOCKS5" };
function t(k, p) { return p ? k + JSON.stringify(p) : k; }
const th = t;
function esc(x) { return String(x ?? ""); }
function tm(x) { return x && x.$t ? x.$t : String(x ?? ""); }
function sep() { return ", "; }
function fmtNum(n) { return String(n); }
function toast(m) { LOG.toast.push(m); }
function flashBar() { LOG.flash++; }
function barLeave() { LOG.leave++; }
function render() { LOG.render++; }
function shapingNotice() { return ""; }
function markField() {}
function ruleOwnName(r) { return r.comment || ""; }
function listName(x) { return x; }
let DOM = {};
const $ = (sel) => DOM[sel] || null;
const $$ = () => [];
"""


def node_page(code: str, srv: dict, state: dict | None = None, dom: dict | None = None, proto: str = "awg"):
    """server.js и addrs.js как есть, страница — поддельная: SRV, S, поля (DOM). Печатает JSON из code."""
    node = shutil.which("node")
    if not node:
        raise unittest.SkipTest("нет node")
    js = STUBS + read("app", "static", "js", "addrs.js") + "\n" + read("app", "static", "js", "server.js") + f"""
S = {json.dumps(state or {"clients": [], "addrs": {}, "settings": {}, "target": {}})};
SRV = {json.dumps(srv)};
srvDraft = {{ ...SRV.params }};
srvProto = {json.dumps(proto)};
DOM = {json.dumps(dom or {})};
const OUT = (() => {{ {code} }})();
process.stdout.write(JSON.stringify(OUT));
"""
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as f:
        f.write(js)
    try:
        r = subprocess.run([node, f.name], capture_output=True, text=True, timeout=30)
    finally:
        os.unlink(f.name)
    if r.returncode:
        raise AssertionError(r.stderr[-2000:])
    return json.loads(r.stdout)


def srv_view(**over):
    """GET /api/server в демо: AmneziaWG вверху, WireGuard — в wg (users.server_view / wg_view)."""
    v = {"exists": True, "kind": "container", "iface": "awg0", "port": 47823, "address": "10.8.1.0/24",
         "subnet_locked": False, "subnet_lock": None, "params": {"Jc": "4", "S1": "12"},
         "param_meta": {"Jc": {"type": "int", "side": "client"}, "S1": {"type": "int", "side": "server"}},
         "cps_presets": [], "version": "3.1", "public_host": "203.0.113.5", "client_host": "203.0.113.5",
         "extra_hosts": [], "out_hosts": ["198.51.100.7"], "out_main": "", "addrs": {"v4": "203.0.113.5", "v6": []},
         "client_dns": ["1.1.1.1"], "panel_dns": True, "docker_visible": False, "client_to_client": True,
         "shaping": {"down": 900}, "protos": ["awg", "wg"], "panel_dns_addr": "10.8.1.1",
         "dns_configs": ["10.8.1.1"], "panel_dns_state": None, "panel_dns_enc": "doh",
         "client_mtu": 1376, "client_keepalive": "", "keepalive_auto": "25-35", "awg_on": True, "running": True,
         "hand": False, "pending": False, "all_off": False,
         "panel_dns_addrs": ["10.8.1.1", "10.8.2.1"],
         "wg": {"available": True, "on": True, "kind": "container", "iface": "awgw0", "port": 6184,
                "address": "10.8.2.0/24", "subnet_locked": False, "running": True, "v6_listen": False,
                "client_host": "203.0.113.5", "extra_hosts": ["vpn.example.com"], "out_hosts": ["198.51.100.8"],
                "out_main": "", "docker_visible": True, "client_to_client": False, "client_mtu": 1420,
                "client_keepalive": "", "keepalive_auto": "25", "shaping": {"down": 300, "up": 100},
                "panel_dns_addr": "10.8.2.1", "dns_configs": ["10.8.2.1"]}}
    for k, x in over.items():
        if k == "wg":
            v["wg"] = {**v["wg"], **x}
        else:
            v[k] = x
    return v


class PageTest(unittest.TestCase):
    def test_picker_lists_every_protocol(self):
        # протоколы — списком из ответа (protos.PROTOS): третий (SOCKS5 этапа 2.4) — ещё одна кнопка, ничего не меняя
        out = node_page("return srvProtoPick();", srv_view(protos=["awg", "wg", "socks"], socks={"on": False}))
        self.assertEqual(re.findall(r'data-proto="(\w+)"', out), ["awg", "wg", "socks"])
        self.assertIn('data-proto="awg" aria-pressed="true"', out)
        # у кнопки — только имя: выключен ли сервер, говорят его галочка и «Состояние» (владелец 2026-12-09, часть 6б)
        self.assertIn('data-proto="socks" aria-pressed="false">SOCKS5</button>', out)
        self.assertNotIn("srv.st_off", out)
        self.assertNotIn("·", out)
        off = node_page("return srvProtoPick();", srv_view(awg_on=False, wg={"on": False}))
        self.assertIn('aria-pressed="true">AmneziaWG</button>', off)
        self.assertIn('aria-pressed="false">WireGuard</button>', off)

    def test_view_and_field_names(self):
        out = node_page('return [srvView().port, srvField("port"), srvOn(), srvView("wg").port, srvField("port", "wg")];',
                        srv_view())
        self.assertEqual(out, [47823, "port", True, 6184, "wg.port"])

    def test_whole_tab_per_protocol(self):
        awg = node_page("return viewServer();", srv_view())
        wg = node_page("return viewServer();", srv_view(), proto="wg")
        # у AmneziaWG — маскировка, перезапуск; у WireGuard — нет
        self.assertIn('id="s-gen"', awg)
        self.assertIn('id="s-restart"', awg)
        self.assertNotIn('id="s-gen"', wg)
        self.assertNotIn('id="s-restart"', wg)
        self.assertNotIn("srv.obf_title", wg)
        # заголовки называют протокол (Р1, Р4)
        for key in ("srv.title_of", "srv.addrs_title_of", "sh.title_of"):
            self.assertIn(key + '{"proto":"WireGuard"}', wg, key)
            self.assertIn(key + '{"proto":"AmneziaWG"}', awg, key)
        # DNS — общий блок над выбором протокола (Р30, этап 2.4, часть 2б): одинаковый у обоих протоколов, выше кнопок,
        # имена полей без блока протокола
        dns_awg, dns_wg = (x.split('<div class="field proto-pick">', 1)[0] for x in (awg, wg))
        self.assertEqual(dns_awg, dns_wg)
        self.assertIn('srv.dns_shared{"protos":"AmneziaWG, WireGuard"}', dns_wg)
        for f in ("client_dns", "panel_dns", "panel_dns_enc"):
            self.assertIn(f'data-field="{f}" id="s-', dns_wg)
            self.assertNotIn(f'data-field="wg.{f}"', wg)
        self.assertIn('id="s-dns" dir="ltr">1.1.1.1</textarea>', dns_wg)
        self.assertIn('srv.panel_dns_hint{"addr":"10.8.1.1, 10.8.2.1"}', dns_wg)     # адреса в конфигах всех протоколов
        self.assertNotIn("srv.dns_servers", wg.split('<div class="field proto-pick">', 1)[1])
        # адреса протокола — справа, в своём блоке (Р30): у WireGuard — его
        self.assertIn('data-field="wg.extra_hosts"', wg.split('srv.addrs_title_of', 1)[1])
        # поля — выбранного протокола, ошибка — у его поля (wg.port)
        self.assertIn('data-field="wg.port" id="s-port" min="1" max="65535" value="6184"', wg)
        self.assertIn('data-field="port" id="s-port" min="1" max="65535" value="47823"', awg)
        self.assertIn('id="s-mtu" min="1100" max="1500" value="1420"', wg)
        self.assertIn('data-field="wg.shaping" inputmode="decimal" autocomplete="off" placeholder="cl.no_limit" value="300"', wg)
        self.assertIn('data-field="shaping" inputmode="decimal" autocomplete="off" placeholder="cl.no_limit" value="900"', awg)
        self.assertRegex(wg, r'id="s-c2c"\s*>')                                        # у WireGuard снята
        self.assertRegex(awg, r'id="s-c2c" checked>')
        self.assertRegex(wg, r'id="s-dock" checked>')
        self.assertIn('placeholder="srv.auto{&quot;v&quot;:&quot;25&quot;}"'.replace("&quot;", '"'), wg)
        self.assertNotIn("srv.ka_hint", wg)                     # «Секунды.» — и так видно; диапазон AWG 3 — нет
        self.assertIn("srv.ka_hint", awg)
        self.assertIn("srv.dns_configs", wg)
        self.assertIn(">10.8.2.1</bdi>", wg)                    # «DNS в конфигах» — его адрес, своё у протокола (и только он)

    def test_no_server_yet(self):
        # сервера протокола ещё нет (демо, первый проход): порт и подсеть закрыты, строка почему
        wg = node_page("return viewServer();", srv_view(wg={"available": False, "port": None, "address": None,
                                                             "running": None}), proto="wg")
        self.assertRegex(wg, r'id="s-port" [^>]*value="" disabled>')
        self.assertRegex(wg, r'id="s-addr" [^>]*disabled>')
        self.assertIn("srv.no_server_fields", wg)

    def test_switch_lines(self):
        # выключены все — строка (Р3); у одного выключенного строки нет (владелец 2026-12-09, часть 6б: «убрать», у всех
        # протоколов); правки выключенного (остаётся) и «остановлен командой Docker» — у AmneziaWG
        on = node_page("return srvSwitch();", srv_view())
        self.assertRegex(on, r'id="w-alloff" hidden')
        off = node_page("return srvSwitch();", srv_view(awg_on=False))
        self.assertRegex(off, r'id="w-alloff" hidden')
        self.assertNotIn("srv.off_line", off)
        wgoff = node_page("return srvSwitch();", srv_view(wg={"on": False}), proto="wg")
        self.assertRegex(wgoff, r'id="w-alloff" hidden')
        self.assertNotIn("srv.off_line", wgoff)
        self.assertEqual(re.findall(r'class="field-warn" id="(w-[a-z]+)"', off), ["w-alloff"])
        both = node_page("return srvSwitch();", srv_view(awg_on=False, wg={"on": False}))
        self.assertRegex(both, r'id="w-alloff" >')
        x = node_page("return srvSwitch();", srv_view(awg_on=False, pending=True))
        self.assertIn('id="w-pending"', x)
        self.assertIn("srv.pending", x)
        x = node_page("return srvSwitch();", srv_view(hand=True, running=False))
        self.assertIn('id="w-hand"', x)

    def test_switch_lines_while_typing(self):
        # галочку сняли, не сохранив: «выключены все» — только когда другой протокол выключен (сохранённым); строки
        # «выключен» нет и тут (её элемента на странице нет, а строка показа не просит)
        code = ('srvFieldWarns(); return [DOM["#w-alloff"].hidden, DOM["#w-off"] ? DOM["#w-off"].hidden : null];')
        dom = {"#s-on": {"checked": False}, "#s-pdns": {"checked": False, "dataset": {}},
               "#s-dns": {"value": "", "dataset": {}}, "#w-alloff": {"hidden": True}, "#w-off": {"hidden": True}}
        self.assertEqual(node_page(code, srv_view(), dom=dom), [True, True])
        self.assertEqual(node_page(code, srv_view(wg={"on": False}), dom=dom), [False, True])
        dom["#s-on"]["checked"] = True
        self.assertEqual(node_page(code, srv_view(wg={"on": False}), dom=dom), [True, True])
        x = node_page("return srvSwitch();", srv_view(hand=True, running=False))
        self.assertIn('id="w-hand"', x)
        x = node_page("return srvSwitch();", srv_view(hand=True, pending=True), proto="wg")
        self.assertNotIn("w-hand", x)
        self.assertNotIn("w-pending", x)
        self.assertIn('data-field="wg.on" id="s-on" checked', x)

    def test_all_off_live(self):
        # по галочке выбранного и сохранённому у других
        out = node_page("return [srvAllOff(false), srvAllOff(true)];", srv_view(wg={"on": False}))
        self.assertEqual(out, [True, False])
        out = node_page("return [srvAllOff(false), srvAllOff(true)];", srv_view())
        self.assertEqual(out, [False, False])

    def test_state(self):
        def state(**kw):
            proto = kw.pop("proto", "awg")
            kv = node_page("return srvKv();", srv_view(**kw), proto=proto)
            return re.search(r"srv\.st_(\w+)", kv).group(1)
        self.assertEqual(state(), "on")
        self.assertEqual(state(awg_on=False, running=False), "off")
        self.assertEqual(state(hand=True, running=False), "hand")
        self.assertEqual(state(running=False), "down")                 # включили, а вход не запустился
        self.assertEqual(state(proto="wg", wg={"running": False}), "down")
        self.assertEqual(state(proto="wg", wg={"on": False, "running": False}), "off")
        kv = node_page("return srvKv();", srv_view(kind="host"), proto="wg")
        self.assertIn('srv.kind_container', kv)                        # у WireGuard — свой режим из wg
        kv = node_page("return srvKv();", srv_view(wg={"kind": "host"}), proto="wg")
        self.assertIn('srv.kind_host_of{"proto":"WireGuard"}', kv)
        self.assertIn("awgw0", kv)

    def test_pick_with_unsaved(self):
        dirty = {"#s-mtu": {"value": "1300", "dataset": {"orig": "1376"}}}
        out = node_page('srvPick("wg"); return [srvProto, LOG.leave, LOG.render];', srv_view(), dom=dirty)
        self.assertEqual(out, ["awg", 1, 0])                           # Р1: полоса «Сохраните или отмените», протокол прежний
        box = {"#s-on": {"checked": False}}
        out = node_page('srvPick("wg"); return [srvProto, LOG.leave];', srv_view(), dom=box)
        self.assertEqual(out, ["awg", 1])                              # снятый выключатель — тоже несохранённое
        sh = {"#sh-down": {"value": "5", "dataset": {"orig": ""}}}         # скорость — такое же поле (решения Ч, Ч2б2.01)
        out = node_page('srvPick("wg"); return [srvProto, LOG.leave, LOG.toast];', srv_view(), dom=sh)
        self.assertEqual(out, ["awg", 1, []])
        out = node_page('srvPick("wg"); return [srvProto, LOG.leave, LOG.render];', srv_view())
        self.assertEqual(out, ["wg", 0, 1])

    def test_bar_lines(self):
        def bar(proto="awg", on=True, **kw):
            dom = {"#s-port": {"value": "40000", "disabled": False}, "#s-on": {"checked": on}}
            return node_page("return srvBarWarn();", srv_view(**kw), dom=dom, proto=proto)
        self.assertEqual(bar(), ["srv.confirm_restart"])
        self.assertEqual(bar(proto="wg"), ['srv.confirm_restart_of{"proto":"WireGuard"}'])
        self.assertEqual(bar(proto="wg", on=False), [])                                # выключенный не перезапускается: сказать нечего
        self.assertEqual(bar(on=False), [])                                            # на диск, при включении (1г)
        self.assertEqual(bar(hand=True, running=False), [])                            # отказ у поля скажет сервер

    def test_app_clients_only_for_awg(self):
        state = {"clients": [{"has_config": False}, {"has_config": False, "proto": "wg"}], "addrs": {}, "settings": {}}
        dom = {"#s-port": {"value": "40000", "disabled": False}, "#s-on": {"checked": True}}
        out = node_page("return srvBarWarn();", srv_view(), state=state, dom=dom)
        self.assertIn('srv.confirm_port_app{"n":1}', out)
        out = node_page("return srvBarWarn();", srv_view(), state=state, dom=dom, proto="wg")
        self.assertFalse([x for x in out if "confirm_port_app" in x])

    def test_out_addresses_of_the_protocol(self):
        # на машине — адреса всех протоколов; основной у протокола и строки состояния — только из его списка
        state = {"clients": [], "settings": {}, "addrs": {"system": {"ip": "203.0.113.5"}, "out": [
            {"ip": "198.51.100.7", "state": "ok"}, {"ip": "198.51.100.8", "state": "ok"}]}}
        awg = node_page('return [outMainOptions(), addrStatusHtml("out")];', srv_view(), state=state)
        wg = node_page('return [outMainOptions(), addrStatusHtml("out")];', srv_view(), state=state, proto="wg")
        self.assertIn("198.51.100.7", awg[0])
        self.assertNotIn("198.51.100.8", awg[0])
        self.assertIn("198.51.100.8", wg[0])
        self.assertNotIn("198.51.100.7", wg[0])
        self.assertIn("198.51.100.7", awg[1])
        self.assertNotIn("198.51.100.7", wg[1])
        wg_in = node_page('return addrStatusHtml("in");', srv_view(), proto="wg")
        self.assertIn("vpn.example.com", wg_in)                         # дополнительные входящие — его

    def test_v6_hint_of_the_protocol(self):
        # «порт не принимает подключения по IPv6» — о порте выбранного протокола и по его проверке
        v = srv_view(addrs={"v4": "203.0.113.5", "v6": ["2001:db8::1"], "v6_listen": True}, wg={"v6_listen": False})
        wg = node_page('return clientHostHint("2001:db8::1");', v, proto="wg")
        self.assertIn('srv.v6_not_listening{"port":6184}', wg)
        awg = node_page('return clientHostHint("2001:db8::1");', v)
        self.assertNotIn("srv.v6_not_listening", awg)

    def test_dns_state_is_shared(self):
        # одна программа на все протоколы (этап 2.4, часть 2б): её состояние — в общем блоке, при любом протоколе; где её
        # спрашивают клиенты — адреса серверов всех протоколов, а не адрес маршрутизатора в связи
        last = {"own": False, "server": "8.8.8.8", "paths": [{"via": "direct"}]}
        st = {"state": "on", "listen": "172.31.255.242", "addrs": {"awg": "10.8.1.0", "wg": "10.8.2.1"}, "encrypt": "dot",
              "direct_down": True, "dns_last": [last]}
        for proto in ("awg", "wg"):
            out = node_page("return panelDnsStatus();", srv_view(panel_dns_state=st), proto=proto)
            self.assertIn("srv.pdns_direct_down", out)
            self.assertIn("srv.pdns_last", out)
            self.assertIn('srv.panel_dns_on{"addr":"10.8.1.0, 10.8.2.1"}', out)
        self.assertEqual(node_page("return panelDnsStatus();", srv_view(panel_dns=False, panel_dns_state=st)), "")


class SourceTest(unittest.TestCase):
    """Что не выполнить в node без страницы: привязки и место строк (как test_v127_ui.py)."""

    def test_boxes_light_the_bar(self):
        js = read("app", "static", "js", "server.js")
        self.assertIn('const SRV_BOXES = ["#s-pdns", "#s-dock", "#s-c2c", "#s-on", "#s-acc-net", "#s-acc-local"];', js)
        self.assertIn('$$("[data-proto]").forEach((b) => b.onclick = () => srvPick(b.dataset.proto));', js)

    def test_shaping_per_protocol(self):
        # скорость — поле протокола (Р4), сохраняется общей полосой: своей кнопки нет (решения Ч, Ч2б2.01). Что и куда уходит —
        # test_v126_l2.ServerFormDiffTest
        js = read("app", "static", "js", "server.js")
        self.assertIn('"#sh-down", "#sh-up"];', js.split("const SRV_INPUTS = ", 1)[1].split("\n", 2)[1])
        self.assertNotIn("sh-save", js)

    def test_lines_are_field_warn(self):
        js = read("app", "static", "js", "server.js")
        for wid in ("w-alloff", "w-pending", "w-hand"):
            self.assertRegex(js, r'class="field-warn" id="' + wid + '"', wid)
        self.assertNotIn("w-off", js)                                       # убрана (владелец 2026-12-09)


if __name__ == "__main__":
    unittest.main()

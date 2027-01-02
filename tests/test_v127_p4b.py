"""1.27.0, этап 2.4, часть 4б: «Сервер» → SOCKS5 (макеты Р26, Р27, Р29; устройство С24, С27, С28, С29). Свой набор полей:
выключатель, строка «Логин и пароль SOCKS5 передаются без шифрования», «Принимать подключения» (две галочки, видны при
включённом; одна «Из локальной сети» — оранжевая строка с адресами для своих программ, ни одной — красная «Отметьте хотя бы
одно.», сохранить нельзя), где работает, состояние и «Неверный пароль за сутки», порт TCP и UDP (смена — «Клиентам нужна новая
ссылка»), подсеть — меняется и при клиентах, «видят контейнеры Docker», адреса, ограничение скорости; ни MTU, ни keepalive, ни
«видят друг друга», ни «DNS в конфигах», ни маскировки. Порта и подсети до первого включения нет — поля закрыты со строкой почему.
Общий DNS называет и SOCKS5 (С29). Вкладка — в node на поддельной странице (как test_v127_p4). Каждый тест краснеет при поломке
своей защиты (проверено ломкой: скрипт вне репозитория)."""
import json
import os
import re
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

from app import protos  # noqa: E402

import test_v127_p4 as p4  # noqa: E402

ON = {"internet": True, "local": True}
LOCAL = {"internet": False, "local": True}


def read(*p):
    with open(os.path.join(ROOT, *p), encoding="utf-8") as f:
        return f.read()


def socks(**over):
    """GET /api/server → socks (users.socks_view): включённый вход в режиме контейнера с пользователями."""
    v = {"available": True, "on": True, "client_host": "203.0.113.5", "extra_hosts": [], "out_hosts": ["198.51.100.9"],
         "out_main": "", "docker_visible": False, "shaping": {"down": 50}, "accept": dict(ON), "port": 4777,
         "address": "10.8.3.0/24", "users": 3, "running": True, "kind": "container", "iface": "awgs0", "listening": True,
         "online": 1, "fails_day": 0, "fail_addrs_day": 0, "v6_listen": True, "local_hosts": ["127.0.0.1", "10.0.0.5"]}
    v.update(over)
    return v


def view(sx=None, **over):
    """весь ответ GET /api/server с тремя протоколами (protos.PROTOS)"""
    return p4.srv_view(protos=list(protos.PROTOS), socks=socks(**(sx or {})), **over)


def page(code, sx=None, dom=None, proto="socks", state=None, **over):
    return p4.node_page(code, view(sx, **over), state=state, dom=dom, proto=proto)


# ============================================================================================ данные вкладки (API)
class ServerViewTest(unittest.TestCase):
    """GET /api/server: кнопки всех протоколов (protos.ON_TAB убран), у SOCKS5 — адреса для своих программ всегда (строка Р27
    видна до сохранения) и «слушает ли порт IPv6»."""

    def test_every_protocol_on_the_tab(self):
        from app import panel
        panel.engine.reconcile()
        v = panel.engine.srv.server_view()
        self.assertEqual(v["protos"], list(protos.PROTOS))
        self.assertIn("socks", v["protos"])
        self.assertFalse(hasattr(protos, "ON_TAB"))

    def test_socks_view_local_hosts_and_v6(self):
        from app import awgserver, hostnet, socksbox, users
        e = mock.Mock()
        e.target = mock.Mock(kind="router")
        e.store.snapshot.return_value = {"settings": {"socks": {"on": True}}}
        sc = awgserver.parse("[Interface]\nAddress = 10.8.3.1/24\nListenPort = 4777\n")
        with mock.patch.object(socksbox, "host_dir", return_value="/x"), \
                mock.patch.object(socksbox, "read_conf", return_value=sc), \
                mock.patch.object(users, "server_of", return_value=None), \
                mock.patch.object(socksbox, "local_hosts", return_value=["127.0.0.1", "10.0.0.5"]) as lh, \
                mock.patch.object(hostnet, "udp6_listening", return_value=True) as v6:
            v = users.ServerManager(e).socks_view()
        self.assertEqual(v["local_hosts"], ["127.0.0.1", "10.0.0.5"])       # и при обеих галочках
        self.assertTrue(lh.called)
        self.assertTrue(v["v6_listen"])
        v6.assert_called_with(4777)                                          # его порт


# ============================================================================================ вкладка в node
class SetTest(unittest.TestCase):
    """Свой набор полей SOCKS5 (Р26), набор WireGuard и AmneziaWG — как был."""

    def test_its_own_fields(self):
        out = page("return viewServer();")
        # выключатель — в блоке socks, строка о шифровании под ним
        self.assertIn('data-field="socks.on" id="s-on" checked', out)
        self.assertIn('srv.on_of{"proto":"SOCKS5"}', out)
        self.assertIn("srv.socks_plain", out)
        # «Принимать подключения» — ошибка сервера у поля socks.accept (api/server.proto_field)
        self.assertRegex(out, r'data-field="socks\.accept" id="s-acc-net" checked>')
        self.assertRegex(out, r'data-field="socks\.accept" id="s-acc-local" checked>')
        # порт TCP и UDP
        self.assertIn('srv.port_tcp_udp</span><input type="number" data-field="socks.port" id="s-port" min="1" max="65535" '
                      'value="4777" >', out)
        # «нужна новая ссылка» у порта и адреса не говорим: видно и так (владелец 2026-12-24)
        for x in ('id="w-port"', 'id="w-in"', "need_links", "need_configs</span></label>"):
            self.assertNotIn(x, out.split("srv.dns_title")[0] + out.split("proto-pick", 1)[1], x)
        # подсеть — открыта и при клиентах (Р26); о соединениях говорит полоса «Сохранить» (test_bar), а не постоянная подсказка
        self.assertRegex(out, r'data-field="socks\.address" id="s-addr" dir="ltr" value="10\.8\.3\.0/24" >')
        self.assertNotIn('id="w-addr"', out)
        self.assertNotIn("srv.socks_subnet", out)
        # чего у прокси нет
        for x in ('id="s-mtu"', 'id="s-ka"', 'id="s-c2c"', "srv.dns_configs", 'id="s-gen"', 'id="s-restart"',
                  "srv.obf_title", 'id="engine"', "srv.version", "sy.iface"):
            self.assertNotIn(x, out, x)
        # что есть, как у других: «видят контейнеры», адреса, ограничение скорости — в его блоке
        self.assertIn('data-field="socks.docker_visible" id="s-dock"', out)
        self.assertIn('data-field="socks.client_host" id="s-in"', out)
        self.assertIn('data-field="socks.out_hosts" id="s-out"', out)
        self.assertIn('data-field="socks.shaping" inputmode="decimal" autocomplete="off" placeholder="cl.no_limit" value="50"',
                      out)
        self.assertIn('sh.title_of{"proto":"SOCKS5"}', out)
        self.assertIn('srv.addrs_title_of{"proto":"SOCKS5"}', out)

    def test_other_protocols_keep_theirs(self):
        wg = page("return viewServer();", proto="wg")
        awg = page("return viewServer();", proto="awg")
        for x in (wg, awg):
            self.assertIn('id="s-mtu"', x)
            self.assertIn('id="s-c2c"', x)
            # где не видно, что дело ещё и в конфиге клиента, — оранжевая строка; у порта, подсети и адреса видно и так
            for w in ("w-mtu", "w-ka", "w-dns", "w-pdns"):
                self.assertIn(f'<span class="field-warn" id="{w}" hidden>srv.need_configs</span>', x)
            for w in ("w-addr", "w-port", "w-in"):
                self.assertNotIn(w, x)
            self.assertIn(">srv.port</span>", x)
            self.assertNotIn("s-acc-", x)
            self.assertNotIn("srv.socks_plain", x)
        self.assertIn("srv.dns_configs", wg)
        self.assertIn('id="s-gen"', awg)

    def test_picker_has_socks(self):
        out = page("return srvProtoPick();", proto="awg")
        self.assertEqual(re.findall(r'data-proto="(\w+)"', out), ["awg", "wg", "socks"])

    def test_no_port_before_first_on(self):
        # порта и подсети ещё нет (не включали; демо): поля закрыты, строка почему — та же, что ошибка у поля
        out = page("return viewServer();", sx={"available": False, "port": None, "address": None, "on": False,
                                                "running": None})
        self.assertRegex(out, r'id="s-port" [^>]*value="" disabled>')
        self.assertRegex(out, r'id="s-addr" [^>]*disabled>')
        self.assertIn(">srv.socks_no_conf</p>", out)
        self.assertNotIn("srv.no_server_fields", out)


class AcceptTest(unittest.TestCase):
    """«Принимать подключения» (Р27, С27)."""

    def test_visible_only_while_on(self):
        self.assertRegex(page("return srvSwitch();"), r'<div class="field" id="s-accept" >')
        self.assertRegex(page("return srvSwitch();", sx={"on": False}), r'<div class="field" id="s-accept" hidden>')
        # у других протоколов — нет
        self.assertNotIn("s-accept", page("return srvSwitch();", proto="wg"))

    def test_lines_before_the_hint(self):
        out = page("return socksAccept(true);")
        hint = out.index('class="hint"')                                       # первая подсказка в блоке
        for wid in ("w-acc-none", "w-acc-local", "w-acc-vpn"):
            self.assertLess(out.index(f'id="{wid}"'), hint, wid)               # строки — до подсказки (Р21)
        self.assertIn('<span class="field-warn field-bad" id="w-acc-none" hidden>srv.socks_accept_none</span>', out)
        self.assertIn('<span class="field-warn" id="w-acc-local" hidden>', out)
        self.assertIn('<span class="field-warn" id="w-acc-vpn" hidden>', out)

    def test_local_only_line_with_addresses(self):
        out = page("return socksAccept(true);", sx={"accept": LOCAL})
        self.assertIn('id="w-acc-local" >srv.socks_local_only{"addrs":"127.0.0.1:4777, 10.0.0.5:4777"}', out)
        self.assertRegex(out, r'id="s-acc-net" >')                            # снята
        # порта ещё нет — адреса без порта; адресов нет (демо) — 127.0.0.1
        out = page("return socksAccept(true);", sx={"accept": LOCAL, "port": None, "local_hosts": None})
        self.assertIn('srv.socks_local_only{"addrs":"127.0.0.1"}', out)
        # IPv6 — в скобках (правило «готово к IPv6»)
        self.assertEqual(page('return hostPort("2001:db8::1", 4777);'), "[2001:db8::1]:4777")
        self.assertEqual(page('return hostPort("10.0.0.5", 4777);'), "10.0.0.5:4777")

    def test_internet_only_says_who_is_left_out(self):
        """Снята «Из локальной сети» — строка о клиентах VPN этого же сервера (Я7.10): на их телефоне прокси молчит, а почему — не догадаться."""
        out = page("return socksAccept(true);", sx={"accept": {"internet": True, "local": False}})
        self.assertIn('id="w-acc-vpn" >srv.socks_vpn_local</span>', out)
        self.assertIn('id="w-acc-local" hidden>', out)
        for acc in (LOCAL, {"internet": False, "local": False}):                # локальным открыто или закрыто всем
            self.assertIn('id="w-acc-vpn" hidden>', page("return socksAccept(true);", sx={"accept": acc}))

    def _warns(self, net, loc, on=True, sx=None):
        dom = {"#s-on": {"checked": on}, "#s-pdns": {"checked": False, "dataset": {}}, "#s-dns": {"value": "", "dataset": {}},
               "#s-acc-net": {"checked": net}, "#s-acc-local": {"checked": loc}, "#w-acc-none": {"hidden": True},
               "#w-acc-local": {"hidden": True}, "#w-acc-vpn": {"hidden": True}, "#s-accept": {"hidden": not on}}
        return page('srvFieldWarns(); return [DOM["#w-acc-none"].hidden, DOM["#w-acc-local"].hidden, DOM["#w-acc-vpn"].hidden, '
                    'DOM["#s-accept"].hidden, socksAcceptOk()];', sx=sx, dom=dom)

    def test_live_lines(self):
        self.assertEqual(self._warns(True, True), [True, True, True, False, True])
        self.assertEqual(self._warns(False, True), [True, False, True, False, True])      # только локальная — оранжевая
        self.assertEqual(self._warns(True, False), [True, True, False, False, True])      # только из интернета: клиенты VPN — локальные (Я7.10)
        self.assertEqual(self._warns(False, False), [False, True, True, False, False])    # ни одной — красная, сохранить нельзя
        # выключатель сняли — блок скрыт; но ни одной — виден (сохранить нельзя — видно почему)
        self.assertEqual(self._warns(True, True, on=False), [True, True, True, True, True])
        self.assertEqual(self._warns(False, False, on=False), [False, True, True, False, False])

    def test_unsaved(self):
        dom = {"#s-acc-net": {"checked": False}, "#s-acc-local": {"checked": True}}
        self.assertTrue(page("return srvFieldsDirty();", dom=dom))
        self.assertFalse(page("return srvFieldsDirty();", dom=dom, sx={"accept": LOCAL}))
        out = page('srvPick("awg"); return [srvProto, LOG.leave];', dom=dom)
        self.assertEqual(out, ["socks", 1])                                         # полоса «Сохраните или отмените»


class StateTest(unittest.TestCase):
    """Шапка SOCKS5 (Р29): где работает, состояние, «Неверный пароль за сутки»."""

    def kv(self, **sx):
        return page("return srvKv();", sx=sx)

    def test_state(self):
        st = lambda **sx: re.search(r"srv\.st_(\w+)", self.kv(**sx)).group(1)   # noqa: E731
        self.assertEqual(st(), "on")
        self.assertEqual(st(on=False, running=False, listening=False), "off")
        self.assertEqual(st(listening=False), "down")                  # вход запущен, а порт ему не передан (файрвол, занят)
        self.assertEqual(st(running=False, listening=False), "down")

    def test_where_and_no_vpn_rows(self):
        kv = self.kv()
        self.assertIn("<b>srv.kind_container</b>", kv)
        kv = self.kv(kind="host")
        self.assertIn("<b>srv.kind_container</b>", kv)                 # и в режиме хоста — свой контейнер (С23)
        self.assertNotIn("kind_host_of", kv)
        for x in ("sy.iface", "awgs0", "srv.version", "srv.dns_configs"):
            self.assertNotIn(x, kv, x)

    def test_wrong_passwords(self):
        kv = self.kv(fails_day=214, fail_addrs_day=37)
        self.assertIn('<span>srv.socks_fails</span><b>srv.socks_fails_n{"n":214,"from":"srv.socks_from_addrs{\\"n\\":37}"}</b>',
                      kv)
        self.assertIn("<span>srv.socks_fails</span><b>0</b>", self.kv())
        self.assertNotIn("srv.socks_fails", self.kv(on=False, running=False))              # выключен — счёта нет
        self.assertNotIn("srv.socks_fails", self.kv(available=False, running=None))        # демо — входа нет


class BarAndSaveTest(unittest.TestCase):
    """Полоса «Сохранить» и тело `PUT /api/server` у SOCKS5."""

    def bar(self, port="4777", addr="10.8.3.0/24", on=True, **sx):
        dom = {"#s-port": {"value": port, "disabled": False}, "#s-addr": {"value": addr, "disabled": False},
               "#s-on": {"checked": on}}
        return page("return srvBarWarn();", sx=sx, dom=dom)

    def test_bar(self):
        self.assertEqual(self.bar(), [])
        self.assertEqual(self.bar(port="5000"), [])                       # открытые TCP живут; о ссылках — строка у поля
        self.assertEqual(self.bar(addr="10.9.0.0/24"), ["srv.socks_subnet_restart"])
        self.assertEqual(self.bar(port="5000", on=False), [])

    def _body(self, boxes, accept=None):
        from test_v126_l2 import ServerFormDiffTest as F
        from tests.test_v125_fix import _node
        js = read("app", "static", "js", "server.js")
        i, j = js.index(F.START), js.index(F.END) + len(F.END)
        b = {"#s-pdns": True, "#s-dock": False, "#s-on": True, "#s-acc-net": True, "#s-acc-local": True, **boxes}
        v = {"panel_dns": True, "docker_visible": False, "port": 4777, "accept": accept or ON}
        code = f"""
          const BOX = {json.dumps(b)};
          const $ = (sel) => sel in BOX ? {{ checked: BOX[sel] }} : null;
          const P = "socks", awg = false, V = {json.dumps(v)}, SRV = V, srvOn = () => true;
          const srvAddrAsk = false, port = 4777, addr = "", changed = {{}};
          {js[i:j]}
          process.stdout.write(JSON.stringify(body));"""
        return json.loads(_node(code))

    def test_accept_in_its_block(self):
        self.assertEqual(self._body({}), {"confirm": False, "socks": {}})
        self.assertEqual(self._body({"#s-acc-net": False}),
                         {"confirm": False, "socks": {"accept": {"internet": False, "local": True}}})
        # обе — вместе (одна в запросе значила бы «другая — да»)
        self.assertEqual(self._body({"#s-acc-net": True}, accept=LOCAL),
                         {"confirm": False, "socks": {"accept": {"internet": True, "local": True}}})
        self.assertEqual(self._body({"#s-on": False}), {"confirm": False, "socks": {"on": False}})

    def test_none_ticked_is_not_sent(self):
        js = read("app", "static", "js", "server.js")
        save = js.split('$("#s-save").onclick', 1)[1]
        stop = save.index("if (!socksAcceptOk())")
        self.assertLess(stop, save.index('await api("PUT", "server", body)'))
        self.assertIn('markField({ field: "socks.accept" }, $("#main")); return; }', save[stop:stop + 200])

    def test_new_configs_are_said_only_where_it_is_not_seen(self):
        """Маскировка, DNS, MTU, PersistentKeepalive — оранжевой строкой до «Сохранить»; порт, подсеть и адрес — нигде. После «Сохранить» —
        обычное сообщение и больше ничего о конфигах: строка у поля это уже сказала (владелец 2026-12-24 14:46)."""
        js = read("app", "static", "js", "server.js")
        ids = re.findall(r'\$\{needConfigs\("([\w-]+)"', js)
        self.assertEqual(sorted(ids), ["w-dns", "w-ka", "w-mtu", "w-params", "w-pdns", "w-pdns-on"])
        done = js.split('await api("PUT", "server", body)', 1)[1].split("await srvReload();", 1)[0]
        self.assertEqual(re.findall(r'toast\(t\((.*?)\)\)', done), ['r.restarted ? "toast.server_restarted" : "toast.settings_saved"'])


class HintsTest(unittest.TestCase):
    def test_in_host(self):
        # постоянной подсказки нет (этап 2.5, часть 2): только строки о том, чего не видно
        self.assertNotIn("srv.in_host_hint", page('return clientHostHint("203.0.113.5");'))
        self.assertNotIn("srv.in_host_hint", page('return clientHostHint("203.0.113.5");', proto="wg"))
        # «порт не принимает по IPv6» — по его проверке (v6_listen)
        v = {"addrs": {"v4": "203.0.113.5", "v6": ["2001:db8::1"]}}
        self.assertNotIn("srv.v6_not_listening", page('return clientHostHint("2001:db8::1");', **v))
        self.assertIn('srv.v6_not_listening{"port":4777}',
                      page('return clientHostHint("2001:db8::1");', sx={"v6_listen": False}, **v))

    def test_shared_dns_names_socks(self):
        # общий DNS: строка над блоком называет и SOCKS5; подсказка «Серверы DNS» — как была (владелец 2026-12-11 18:53, решение 8
        # части 4б — «оставь как есть»)
        out = page("return dnsSection();")
        self.assertIn('srv.dns_shared{"protos":"AmneziaWG, WireGuard, SOCKS5"}', out)
        self.assertIn('<span class="hint">srv.dns_hint</span>', out)

    def test_browsers_doh_line(self):
        # «DNS на сервере»: свой DoH Chrome и Firefox не включают (этап 2.4, часть 2г: в конфиге только адрес сервера, ответ на
        # use-application-dns.net); мимо — только DoH, включённый вручную (владелец 2026-12-11 18:53: «там до сих пор написано, что
        # пойдёт»)
        i18n = read("app", "static", "i18n.js")
        hints = re.findall(r'"srv.panel_dns_hint": "([^"]*)"', i18n)
        self.assertEqual(len(hints), 4)
        for h in hints:                       # без «как устроено» (этап 2.5, часть 2): мимо — только включённый вручную
            self.assertNotIn("браузер", h)
        for h, by_hand in zip(hints, ("включённый вручную", "turned on by hand", "手动开启", "دستی")):
            self.assertIn(by_hand, h)


class TextsTest(unittest.TestCase):
    NEW = ("srv.socks_plain", "srv.socks_accept", "srv.socks_from_internet", "srv.socks_from_local", "srv.socks_local_only",
           "srv.socks_local_hint", "srv.socks_fails", "srv.socks_fails_n", "srv.socks_from_addrs", "srv.port_tcp_udp",
           "srv.socks_subnet_restart")

    def test_four_languages(self):
        i18n = read("app", "static", "i18n.js")
        for k in self.NEW:
            self.assertEqual(i18n.count(f'"{k}":'), 4, k)
        self.assertNotIn("srv.dns_hint_socks", i18n)                          # решение 8 — «оставь как есть»
        # слова владельца (Р27, поправка 2026-12-10 12:56; Р26)
        self.assertIn('"srv.socks_accept_none": "Отметьте хотя бы одно."', i18n)
        self.assertIn('"srv.socks_plain": "Логин и пароль SOCKS5 передаются без шифрования."', i18n)
        # «Локальная сеть» без перечня сетей (этап 2.5, часть 2): остаётся только то, чего не видно, — чужие серверы в сети хостинга
        for h in re.findall(r'"srv.socks_local_hint": "([^"]*)"', i18n):
            self.assertNotIn("192.168", h)
        # «214 · с 37 адресов»: в fa без «·» у числа — рядом с цифрой точка читается как ноль (۰)
        fa_n = re.findall(r'"srv.socks_fails_n": "([^"]*)"', i18n)
        self.assertEqual(fa_n[:3], ["{n} · {from}"] * 3)
        self.assertNotIn("·", fa_n[3])

    def test_red_line_style(self):
        css = read("app", "static", "app.css")
        self.assertRegex(css, r"\.field-warn\.field-bad, \.field \.field-warn\.field-bad \{ color: [^}]*var\(--bad\)")


if __name__ == "__main__":
    unittest.main()

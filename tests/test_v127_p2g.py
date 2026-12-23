"""1.27.0, этап 2.4, часть 2г: DNS в конфигах и DoH браузеров (дополнение владельца 2026-12-10 17:51).

Chrome — вариант А: с «DNS на сервере» в конфиге клиента только адрес DNS на сервере. Chrome в режиме «автоматически» (по
умолчанию) сам переходит на DoH, если среди DNS устройства есть адрес из его списка известных серверов (1.1.1.1, 8.8.8.8,
9.9.9.9…) — так делал второй адрес конфига, и серверы и путь DNS из панели в Chrome не действовали (стенд части 2в, Chrome
158). Адрес — дважды: приложение AmneziaVPN (5.1.1.10) читает строку DNS файла и QR, только когда в ней два адреса IPv4, а
пустой второй адрес ссылки vpn:// заполняет своим 1.0.0.1 — снова адресом Cloudflare. Источник один — users.profile_dns:
его берут конфиг AmneziaWG и WireGuard, vpn://, QR, файл, личная страница и бот (client_config) и строка «DNS в конфигах».

Firefox: DNS на сервере сам отвечает «нет такого имени» на use-application-dns.net — Firefox с DoH по умолчанию его тогда не
включает. Первой строкой Proxy.resolve: до правил по доменам, своего DNS правила, пути клиента и блока. Каждая защита
проверена ломкой (скрипт вне репозитория)."""
import asyncio
import base64
import json
import os
import re
import struct
import sys
import tempfile
import unittest
import zlib
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import awgserver, dnsproxy, users  # noqa: E402

import test_v127_wg as tw  # noqa: E402

# адреса из списка известных серверов DoH Chrome (net/dns/public/doh_provider_entry.cc): Cloudflare, Google, Quad9
CHROME_DOH = ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112"]
# строка DNS глазами приложения AmneziaVPN (ImportController: два адреса IPv4 в одной строке, иначе — свои 1.1.1.1, 1.0.0.1)
AMNEZIAVPN_DNS = re.compile(r"DNS = (\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b).*(\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b)")


def conf_dns(conf: str) -> list[str]:
    line = next((ln for ln in conf.splitlines() if ln.startswith("DNS")), "")
    return [x.strip() for x in line.split("=", 1)[1].split(",")] if line else []


def link_doc(link: str) -> dict:
    raw = base64.urlsafe_b64decode(link[len("vpn://"):] + "==")
    return json.loads(zlib.decompress(raw[4:]))


class ProfileDnsTest(unittest.TestCase):
    """users.profile_dns — что пишется в строку DNS конфига."""

    def sc(self, addr="10.8.1.1/24"):
        sc = mock.Mock()
        sc.get = lambda k: addr if k == "Address" else ""
        return sc

    def test_only_the_servers_address(self):
        s = {"client_dns": CHROME_DOH, "panel_dns": True}
        self.assertEqual(users.profile_dns(s, self.sc()), ["10.8.1.1", "10.8.1.1"])
        self.assertEqual(users.profile_dns(s, self.sc(), live="10.8.2.1"), ["10.8.2.1", "10.8.2.1"])   # где слушает
        self.assertEqual(users.profile_dns(s, self.sc("10.8.1.0/24")), ["10.8.1.0", "10.8.1.0"])

    def test_off_as_before(self):
        self.assertEqual(users.profile_dns({"client_dns": ["9.9.9.9", "77.88.8.8"]}, self.sc()), ["9.9.9.9", "77.88.8.8"])
        self.assertEqual(users.profile_dns({}, self.sc()), users.DEFAULT_DNS)
        # «DNS на сервере» без адреса сервера (конфиг не читается) — как выключен, а не пустая строка
        self.assertEqual(users.profile_dns({"panel_dns": True, "client_dns": ["9.9.9.9"]}, self.sc("")), ["9.9.9.9"])

    def test_shown_once(self):
        self.assertEqual(users.dns_shown(["10.8.1.1", "10.8.1.1"]), ["10.8.1.1"])
        self.assertEqual(users.dns_shown(["9.9.9.9", "1.1.1.1"]), ["9.9.9.9", "1.1.1.1"])
        self.assertIsNone(users.dns_shown(None))


class ConfigsTest(unittest.TestCase):
    """Настоящие конфиги AmneziaWG (файл, QR — его текст, vpn://) и WireGuard: с «DNS на сервере» ни одного адреса из
    списка Chrome и строка, которую AmneziaVPN читает как два адреса сервера."""

    @classmethod
    def setUpClass(cls):
        from app import panel
        cls.panel = panel
        panel.engine.reconcile()                                          # демо-сервер (DRY_RUN)

    def setUp(self):
        from app.api import clients
        st = self.panel.store.snapshot()
        was = {k: st["settings"].get(k) for k in ("panel_dns", "client_dns")}

        def back(s):
            for k, v in was.items():
                if v is None:
                    s["settings"].pop(k, None)
                else:
                    s["settings"][k] = v
        self.addCleanup(lambda: self.panel.store.mutate(back))

        class Req:
            def __init__(self, body):
                self.body = body

            def json(self, *a):
                return self.body
        self.pk = clients.add_user(Req({"name": "dns-2g"}))["public_key"]
        self.addCleanup(lambda: clients.del_user(None, self.pk))
        self.srv = self.panel.engine.srv

    def addr(self):
        sc, _ = self.srv.load(users.server_of(self.panel.engine.target))
        return self.srv._dns_live() or users.panel_dns_addr(sc)

    def test_awg_with_dns_on_the_server(self):
        self.srv.update_server({"client_dns": ", ".join(CHROME_DOH), "panel_dns": True})
        cfg = self.srv.client_config(self.pk)
        a = self.addr()
        self.assertTrue(a)
        self.assertEqual(conf_dns(cfg["conf"]), [a, a])                   # файл и QR (его текст)
        self.assertFalse(set(conf_dns(cfg["conf"])) & set(CHROME_DOH))
        m = AMNEZIAVPN_DNS.search(cfg["conf"])
        self.assertTrue(m)                                                # AmneziaVPN читает строку, а не берёт свои
        self.assertEqual((m.group(1), m.group(2)), (a, a))
        doc = link_doc(cfg["link"])                                       # vpn://: пустой dns2 приложение заполнит 1.0.0.1
        self.assertEqual((doc.get("dns1"), doc.get("dns2")), (a, a))
        self.assertEqual(self.srv.server_view()["dns_configs"], [a])     # «DNS в конфигах» — тот же источник, без повтора

    def test_awg_without_it(self):
        self.srv.update_server({"panel_dns": False, "client_dns": "9.9.9.9, 77.88.8.8"})
        cfg = self.srv.client_config(self.pk)
        self.assertEqual(conf_dns(cfg["conf"]), ["9.9.9.9", "77.88.8.8"])
        self.assertEqual((link_doc(cfg["link"])["dns1"], link_doc(cfg["link"])["dns2"]), ("9.9.9.9", "77.88.8.8"))

    def test_page_and_bot_take_the_same_config(self):
        """Личная страница и бот выдают client_config — тот же конфиг, что окно клиента."""
        from app.api import clients as api_clients
        from app.api import telegram
        for mod in (api_clients, telegram):
            with open(mod.__file__) as f:
                src = f.read()
            self.assertIn("engine.srv.client_config(", src, mod.__name__)


class WgConfigTest(unittest.TestCase):
    """Клиент обычного WireGuard: адрес DNS на сервере своего протокола, только он."""

    def conf(self, pdns: bool):
        st = tw.st()
        st["settings"].update({"client_dns": list(CHROME_DOH), "panel_dns": pdns})
        e = mock.Mock()
        e.target = mock.Mock(kind="router")
        e.store.snapshot.return_value = st
        e.dns_addr = lambda proto: {"awg": "10.8.1.1", "wg": "10.8.2.1"}[proto] if pdns else None
        sm = users.ServerManager(e)
        sc = awgserver.parse(tw.WG_CONF)
        prof = sm.profile(st, sc, None, "wg")
        p = sc.peers[0] if sc.peers else awgserver.Peer("x" * 43 + "=", "10.8.2.2/32")
        return awgserver.client_conf(sc, prof, p, "y" * 43 + "=", None)

    def test_dns_on(self):
        c = self.conf(True)
        self.assertEqual(conf_dns(c), ["10.8.2.1", "10.8.2.1"])          # его адрес, не адрес AmneziaWG
        self.assertEqual(AMNEZIAVPN_DNS.search(c).groups(), ("10.8.2.1", "10.8.2.1"))

    def test_dns_off(self):
        self.assertEqual(conf_dns(self.conf(False)), CHROME_DOH)               # выключен — серверы из настроек, как было


class OrangeLineTest(unittest.TestCase):
    """«Сервер» → DNS: включают «DNS на сервере» — своя оранжевая строка (прежние конфиги работают перехватом, но второй их
    адрес Chrome знает и идёт к нему своим DoH); выключают — прежняя «Клиентам понадобятся новые конфиги»."""

    def lines(self, saved: bool, ticked: bool):
        import test_v127_p4 as tp4
        dom = {"#s-on": {"checked": True}, "#s-pdns": {"checked": ticked, "dataset": {}},
               "#s-dns": {"value": "1.1.1.1", "dataset": {"orig": "1.1.1.1"}}, "#w-alloff": {"hidden": True},
               "#w-pdns": {"hidden": True}, "#w-pdns-on": {"hidden": True}, "#w-dns": {"hidden": True}}
        code = 'srvFieldWarns(); return [DOM["#w-pdns-on"].hidden, DOM["#w-pdns"].hidden, DOM["#w-dns"].hidden];'
        return tp4.node_page(code, tp4.srv_view(panel_dns=saved), dom=dom)

    def test_turning_on(self):
        self.assertEqual(self.lines(False, True), [False, True, True])     # включают — строка для Chrome
        self.assertEqual(self.lines(True, False), [True, False, True])     # выключают — новые конфиги нужны всем
        self.assertEqual(self.lines(True, True), [True, True, True])
        self.assertEqual(self.lines(False, False), [True, True, True])

    def test_markup_and_texts(self):
        import test_v127_p4 as tp4
        out = tp4.node_page("return dnsSection();", tp4.srv_view())
        # сразу под галочкой, до подсказки (Р21), своим текстом
        self.assertRegex(out, r'id="s-pdns"[^>]*><span>srv.panel_dns</span></label>\s*<span class="field-warn" id="w-pdns" '
                              r'hidden>srv.need_configs</span><span class="field-warn" id="w-pdns-on" hidden>'
                              r'srv.pdns_on_configs</span>\s*<span class="hint">')
        with open(os.path.join(ROOT, "app", "static", "i18n.js"), encoding="utf-8") as f:
            i18n = f.read()
        self.assertEqual([("Chrome" in v) for v in re.findall(r'"srv.pdns_on_configs": "([^"]+)"', i18n)], [True] * 4)


def q_msg(name: str, qtype: int = 1, qid: int = 0x1234) -> bytes:
    wire = b"".join(bytes([len(x)]) + x.encode() for x in name.rstrip(".").split(".")) + b"\x00"
    return struct.pack("!6H", qid, 0x0100, 1, 0, 0, 0) + wire + struct.pack("!HH", qtype, 1)


class FirefoxCanaryTest(unittest.TestCase):
    """use-application-dns.net — «нет такого имени» самим DNS на сервере, никого не спрашивая, всем клиентам."""

    def proxy(self, routes=None, policies=None):
        d = tempfile.mkdtemp()
        lp = os.path.join(d, "net.domains")
        with open(lp, "w") as f:
            f.write("net\n")
        conf = os.path.join(d, "dns.json")
        with open(conf, "w") as f:
            json.dump({"listen": "10.8.1.1", "port": 53, "clients": "10.8.1.0/24", "upstreams": ["1.1.1.1"],
                       "encrypt": "doh", "default": {"mark": 0, "tcp": False}, "routes": routes or {},
                       "dom": {"lists": {"net": lp}, "clients": {}, "policies": policies or {}}}, f)
        p = dnsproxy.Proxy(conf)
        p.asked = []

        async def resolve(query, q, route, servers=(), ip=""):
            p.asked.append((q["name"], route, servers))
            return dnsproxy.error_reply(query, q, 0)
        p._resolve = resolve
        return p

    def ask(self, p, name, ip="10.8.1.5", qtype=1):
        msg = q_msg(name, qtype)
        q = dnsproxy.parse_query(msg)
        reply = asyncio.run(p.resolve(msg, q, ip))
        flags = struct.unpack("!H", reply[2:4])[0]
        return reply, flags & 0x000F, flags

    def test_nxdomain_for_every_type_without_asking(self):
        p = self.proxy()
        for qtype in (1, 28, 65, 16):                                    # A, AAAA, HTTPS, TXT
            reply, rcode, flags = self.ask(p, "use-application-dns.net", qtype=qtype)
            self.assertEqual(rcode, dnsproxy.RC_NXDOMAIN, qtype)
            self.assertTrue(flags & 0x8000)                              # ответ, а не запрос
            self.assertEqual(reply[:2], b"\x12\x34")                     # его ID
            self.assertEqual(struct.unpack("!4H", reply[4:12]), (1, 0, 0, 0))
        self.assertEqual(p.asked, [])                                     # ни одного сервера выше
        self.assertEqual(p.stats.get("canary"), 4)

    def test_letter_case(self):
        p = self.proxy()
        self.assertEqual(self.ask(p, "USE-Application-DNS.net")[1], dnsproxy.RC_NXDOMAIN)
        self.assertEqual(p.asked, [])

    def test_blocked_client_gets_the_signal_not_a_refusal(self):
        """Клиент в блоке (и временном: выход подключается) — тот же сигнал, а не REFUSED; его другие имена — отказ."""
        p = self.proxy(routes={"10.8.1.7": None})
        self.assertEqual(self.ask(p, "use-application-dns.net", ip="10.8.1.7")[1], dnsproxy.RC_NXDOMAIN)
        self.assertEqual(self.ask(p, "example.com", ip="10.8.1.7")[1], dnsproxy.RC_REFUSED)

    def test_before_domain_rules_and_own_dns(self):
        """Правило по доменам с зоной .net и своим DNS — имя ему не уходит (ответ свой, до правила)."""
        via = {"mark": 0x2001, "tcp": False}
        p = self.proxy(policies={"p_global": [[["net"], via, ["77.88.8.8"]]]})
        self.assertEqual(self.ask(p, "use-application-dns.net")[1], dnsproxy.RC_NXDOMAIN)
        self.assertEqual(p.asked, [])
        self.ask(p, "example.net")                                        # обычное имя зоны — правилом
        self.assertEqual(p.asked, [("example.net.", via, ("77.88.8.8",))])

    def test_only_this_name(self):
        p = self.proxy()
        for name in ("x.use-application-dns.net", "use-application-dns.net.example", "application-dns.net"):
            self.assertEqual(self.ask(p, name)[1], 0, name)
        self.assertEqual(len(p.asked), 3)


if __name__ == "__main__":
    unittest.main()

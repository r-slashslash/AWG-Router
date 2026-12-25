"""1.27.0, этап 3.2, часть 7: «Серверы DNS» с шифрованием по имени (#96). До четырёх записей вперемешку: IPv4, «https://имя[:порт]/путь»,
«tls://имя[:порт]»; порядок — приоритет, каждая спрашивается, как вписана, «Шифрование запросов DNS» — только цифры. Адрес имени
находит панель (или вписан руками — «#IPv4») и отдаёт программе всегда: искать его ей не у кого, кроме этих же серверов. На диске —
как поймёт 1.26.0: в «client_dns» только цифры. Без «DNS на сервере» нужны цифры — отказ, а не молча 1.1.1.1. Время ответа каждого
сервера — из настоящих имён; остальных программа спрашивает, только пока вкладку смотрят, и только путями клиентов. Каждая защита
проверена ломкой (скрипт вне репозитория)."""
import asyncio
import copy
import json
import os
import shutil
import socket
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

from app import config, dnsaddr, dnsproxy, lists, nftgen, panel, socksbox, store, tgbot, users  # noqa: E402
from app.api import backup as r_backup  # noqa: E402
from app.api import server as r_server  # noqa: E402
from app.engine import dns as edns  # noqa: E402
from app.i18n import Msg  # noqa: E402
from app.web import HTTPError  # noqa: E402

import test_checks  # noqa: E402
import test_v127_dns as td  # noqa: E402
import test_v127_p4 as tp4  # noqa: E402
from test_v115 import TLSUpstreams, make_cert  # noqa: E402
from test_v125_p31 import AM, EXIT, FB, FB2, SHARED, Net, ask, proxy, run, settle  # noqa: E402
from test_v125_p31d import reload  # noqa: E402

HE, HET, CD = "https://ordns.he.net/dns-query", "tls://ordns.he.net", "https://freedns.controld.com/p0"
HE_IP, CD_IP = "74.82.42.42", "76.76.2.11"


class EntriesTest(unittest.TestCase):
    """Разбор — один на «Серверы DNS» и свой DNS правил (dnsaddr)."""

    def key(self, v, **kw):
        with self.assertRaises(users.UserError) as cm:
            users.check_client_dns(v, **kw)
        return cm.exception.msg.key

    def test_four_mixed_in_order(self):
        self.assertEqual(users.check_client_dns(f"9.9.9.9, {HET}\n{CD}  TLS://P0.freedns.controld.com:8853"),
                         ["9.9.9.9", HET, CD, "tls://p0.freedns.controld.com:8853"])
        self.assertEqual(users.check_client_dns(f"{HET} 8.8.8.8 9.9.9.9 8.8.4.4 1.0.0.1"), [HET, "8.8.8.8", "9.9.9.9", "8.8.4.4"])
        self.assertEqual(len(dnsaddr.entries("1.1.1.1 8.8.8.8")), 2)
        with self.assertRaises(dnsaddr.DnsAddrError):
            dnsaddr.entries("1.1.1.1 8.8.8.8 9.9.9.9")                                             # у правила — по-прежнему два

    def test_refusals(self):
        self.assertEqual(self.key("h3://dns.google/dns-query"), "srv.dns_h3")        # проверка пути общих серверов его не умеет
        self.assertEqual(dnsaddr.entries("h3://dns.google/dns-query"), ["h3://dns.google/dns-query"])      # у правила — можно
        for bad in ("dns.google", "quic://dns.google", "tls://", "https://1.1.1.1#2.2.2.2", HET + "#", HET + "#0.0.0.0", "1.1.1.1#2.2.2.2"):
            self.assertEqual(self.key(bad), "srv.bad_dns", bad)
        for six in ("2001:db8::1", "tls://[2001:db8::1]", HET + "#2001:db8::1"):
            self.assertEqual(self.key(six), "srv.dns_v6", six)

    def test_address_by_hand(self):
        e = HE + "#" + HE_IP
        self.assertEqual(users.check_client_dns(e), [e])
        self.assertEqual((dnsaddr.address(e), dnsaddr.names([e]), dnsaddr.bare(e)), (HE_IP, [], HE))
        self.assertEqual(dnsaddr.for_proxy(e, {"ordns.he.net": "192.0.2.9"}), e)      # вписанный — главный
        self.assertEqual(dnsaddr.for_proxy(HET, {"ordns.he.net": HE_IP}), HET + "#" + HE_IP)
        self.assertEqual(dnsproxy.srv(HET + ":8853#" + HE_IP), ("dot", HE_IP, "ordns.he.net", 8853, "/dns-query"))

    def test_rule_with_the_address_of_the_dns_on_the_server(self):
        from app import checks
        st = {"lists": [{"id": "d", "kind": "domains"}], "upstreams": [], "routing": {"rules": []}, "clients": {}, "settings": {}}
        for e in ("10.8.1.1", "tls://10.8.1.1", HET + "#10.8.1.1"):         # и вписанный руками адрес имени: спрашивала бы сама себя
            with self.assertRaises(HTTPError) as cm:
                checks.rules(st, [{"lists": ["d"], "outbound": "direct", "dns": e}], ["10.8.1.1"])
            self.assertIn("err.rule_dns_self", str(cm.exception.detail))

    def test_only_digits_go_to_clients(self):
        s = {"client_dns": [HET, "9.9.9.9", CD + "#" + CD_IP, "8.8.8.8"]}
        self.assertEqual(users.client_dns(s), s["client_dns"])
        self.assertEqual(users.dns_ips(s), ["9.9.9.9", "8.8.8.8"])
        self.assertEqual(users.profile_dns(s, None), ["9.9.9.9", "8.8.8.8"])
        self.assertEqual(socksbox.dns_for({"settings": s}, {"router": "172.29.0.2"}), ["9.9.9.9", "8.8.8.8"])     # программа SOCKS5
        self.assertEqual(users.client_dns({}), users.DEFAULT_DNS)
        self.assertIsNot(users.client_dns({}), users.DEFAULT_DNS)                    # список — свой: его правят
        self.assertEqual(users.dns_modes({**s, "panel_dns_enc": "plain"}), ["dot", "plain", "doh"])


class DiskTest(unittest.TestCase):
    """state.json и копия — как их поймёт 1.26.0: «https://…» в «client_dns» там отказ во всей копии."""

    ST = {"settings": {"panel_dns": True, "client_dns": ["9.9.9.9", HET + "#" + HE_IP, "8.8.8.8"]},
          "routing": {"rules": [{"dns": [HET + "#" + HE_IP, "77.88.8.8"]}]}, "clients": {"k": {"rules": [{"dns": [CD]}]}}}

    def test_round_trip(self):
        d = store.to_disk(copy.deepcopy(self.ST))
        s = d["settings"]
        self.assertEqual((s["client_dns"], s["client_dns_all"]), (["9.9.9.9", "8.8.8.8"], self.ST["settings"]["client_dns"]))
        r = d["routing"]["rules"][0]
        # вписанный руками адрес 1.26.0 в «dns_all» не разбирает: там — запись без него, с ним — рядом
        self.assertEqual((r["dns"], r["dns_all"], r["dns_at"]), (["77.88.8.8"], [HET, "77.88.8.8"], self.ST["routing"]["rules"][0]["dns"]))
        self.assertNotIn("dns_at", d["clients"]["k"]["rules"][0])
        self.assertTrue(dnsaddr.on_disk(d))
        self.assertEqual(store.from_disk(json.loads(json.dumps(d))), self.ST)
        plain = {"settings": {"client_dns": ["9.9.9.9"]}, "routing": {"rules": []}, "clients": {}}
        self.assertIs(dnsaddr.to_disk(plain), plain)                                    # без шифрованных — без копии
        self.assertFalse(dnsaddr.on_disk(plain))

    def test_names_only_previous_release_takes_its_defaults(self):
        st = {"settings": {"panel_dns": True, "client_dns": [HET, CD]}}
        d = store.to_disk(copy.deepcopy(st))
        self.assertEqual(d["settings"]["client_dns"], [])                               # 1.26.0: пусто — 1.1.1.1 и 1.0.0.1
        self.assertEqual(store.from_disk(copy.deepcopy(d)), st)
        # в прежнем выпуске «DNS на сервере» выключили: клиентам он раздал свои цифры — их и показать, а не записи, которых не раздать
        off = copy.deepcopy(d)
        off["settings"]["panel_dns"] = False
        self.assertEqual(users.client_dns(store.from_disk(off)["settings"]), users.DEFAULT_DNS)

    def test_edited_in_previous_release(self):
        d = store.to_disk(copy.deepcopy(self.ST))
        d["settings"]["client_dns"] = ["1.1.1.1"]
        d["routing"]["rules"][0]["dns"] = ["1.1.1.1"]
        got = store.from_disk(d)
        self.assertEqual(got["settings"], {"panel_dns": True, "client_dns": ["1.1.1.1"]})     # его правка и остаётся
        self.assertEqual(got["routing"]["rules"], [{"dns": ["1.1.1.1"]}])


class Demo(unittest.TestCase):
    """Панель в демо, настройки DNS — на место после теста."""

    KEYS = ("panel_dns", "client_dns", "panel_dns_enc", "client_mtu")

    def setUp(self):
        if panel.engine.target is None:
            with mock.patch.object(lists, "_fetch", side_effect=OSError("offline")):
                panel.engine.reconcile()
        st0 = panel.store.snapshot()["settings"]
        keep = {k: st0.get(k) for k in self.KEYS}
        self.addCleanup(lambda: self.put(**keep))
        self.put(panel_dns=True, client_dns=["1.1.1.1"], panel_dns_enc="doh")

    def put(self, **kw):
        panel.store.mutate(lambda s: [s["settings"].pop(k, None) if v is None else s["settings"].update({k: v}) for k, v in kw.items()])

    def save(self, **body):
        return panel.engine.srv.update_server(body)

    def refused(self, **body):
        """→ (ключ отказа, поле формы, значение)."""
        before = panel.store.snapshot()["settings"].get("client_dns")
        with self.assertRaises(users.UserError) as cm:
            self.save(**body)
        self.assertEqual(panel.store.snapshot()["settings"].get("client_dns"), before)
        return cm.exception.msg.key, r_server.server_field(cm.exception.msg), cm.exception.msg.p.get("value")


class SaveTest(Demo):
    def test_digits_needed_without_the_dns_on_the_server(self):
        self.put(panel_dns=False)
        self.assertEqual(self.refused(client_dns=f"{HET}, {CD}")[:2], ("srv.dns_need_ip", "client_dns"))
        self.save(client_dns=f"{HET}, 8.8.8.8")                                       # вперемешку — можно: клиентам — цифры
        self.save(panel_dns=True)
        self.save(client_dns=HET)
        self.assertEqual(self.refused(panel_dns=False)[:2], ("srv.dns_need_ip", "client_dns"))     # и когда снимают галочку
        self.save(client_mtu=1300)                                                    # остальное сохраняется

    def test_unknown_name_and_other_fields(self):
        e = panel.engine
        with mock.patch.object(e, "dns_lookup", return_value={}) as look:
            self.assertEqual(self.refused(client_dns=f"1.1.1.1, {HET}"), ("srv.dns_name", "client_dns", "ordns.he.net"))
            look.assert_called_once_with(["ordns.he.net"], fresh=True)
            look.reset_mock()
            self.save(client_dns=f"1.1.1.1, {HET}#{HE_IP}")                             # адрес вписан — искать нечего
            self.save(client_mtu=1310)
            look.assert_not_called()
            self.put(client_dns=[HET])
            self.save(client_dns=f"{HET}, 9.9.9.9")                                   # имя уже стоит: без интернета тоже сохраняется
            look.assert_not_called()

    def test_never_the_dns_on_the_server_itself(self):
        mine = panel.engine.dns_own_addrs()
        self.assertTrue(mine)
        self.assertEqual(self.refused(client_dns=f"1.1.1.1, {mine[0]}"), ("err.rule_dns_self", "client_dns", mine[0]))
        self.assertEqual(self.refused(client_dns=f"{HET}#{mine[0]}"), ("err.rule_dns_self", "client_dns", HET))
        with mock.patch.object(panel.engine, "dns_lookup", return_value={"ordns.he.net": mine[0]}):
            self.assertEqual(self.refused(client_dns=HET)[0], "err.rule_dns_self")      # имя с таким адресом
        self.put(panel_dns=False)
        self.save(client_dns=mine[0])               # выключен: на этом адресе — своя программа DNS владельца сервера
        self.assertEqual(self.refused(panel_dns=True)[0], "err.rule_dns_self")          # включают — на нём ответит панель, самой себе

    def test_question_each_by_its_own_way(self):
        got = {"119.29.29.29": {"mode": "dot", "enc": False, "plain": True, "cert": False},
               HET + "#" + HE_IP: {"mode": "dot", "enc": False, "plain": False, "cert": True},
               CD: {"mode": "doh", "enc": True, "plain": False, "cert": False}}
        body = dict(client_dns=list(got), panel_dns_enc="dot", confirm=False)
        with mock.patch.object(panel.engine, "dns_probe", return_value=got) as probe:
            r = self.save(**body)
        probe.assert_called_once_with(list(got), "dot")
        self.assertEqual(r["confirm"], {"dns_enc": [{"server": "119.29.29.29", "mode": "dot", "cert": False},
                                                    {"server": HET, "mode": "dot", "cert": True}], "dns_rest": True})
        # «Без шифрования» — о цифрах; запись с именем проверяется и тогда
        with mock.patch.object(panel.engine, "dns_probe", return_value={HET: {"mode": "dot", "enc": False, "plain": False, "cert": False}}):
            r = self.save(client_dns=HET, panel_dns_enc="plain", confirm=False)
        self.assertEqual(r["confirm"], {"dns_enc": [{"server": HET, "mode": "dot", "cert": False}], "dns_rest": False})

    def test_backup(self):
        self.put(client_dns=[HET + "#" + HE_IP, "9.9.9.9"])
        self.assertEqual(r_backup.make_backup()["state"]["settings"]["client_dns"], ["9.9.9.9"])
        st = test_checks.base()                     # своё состояние: в общем демо другие тесты оставляют списки
        st["settings"].update(panel_dns=True, client_dns=[HET + "#" + HE_IP, "9.9.9.9"])
        b = store.to_disk(st)
        self.assertEqual(b["settings"]["client_dns"], ["9.9.9.9"])
        self.assertEqual(r_backup.clean_backup_state(b)["settings"]["client_dns"], [HET + "#" + HE_IP, "9.9.9.9"])
        # копию правили руками: записи с именем без «DNS на сервере» — отказ, как при сохранении
        st = test_checks.base()
        st["settings"].update(client_dns=[HET], panel_dns=False)
        with self.assertRaises(HTTPError) as cm:
            r_backup.clean_backup_state(st)
        self.assertIn("settings.client_dns", str(cm.exception.detail))

    def test_demo_shows_times(self):
        self.put(client_dns=["1.1.1.1", HET + "#" + HE_IP])
        was = panel.engine.dns_state
        self.addCleanup(lambda: setattr(panel.engine, "dns_state", was))
        panel.engine.dns_state = {"state": "on", "listen": "10.8.1.1"}
        v = panel.engine.dns_view()
        self.assertEqual([x["server"] for x in v["servers"]], ["1.1.1.1", HET])
        self.assertTrue(all(x["ms"] for x in v["servers"]))


class EngineTest(td.Base):
    """Адреса имён — у панели: в программу — всегда с адресом, на любом пути; найденные лежат на диске."""

    def setUp(self):
        super().setUp()
        self.f = os.path.join(tempfile.mkdtemp(), "dns-names.json")
        p = mock.patch.object(edns, "DNS_NAMES", self.f)
        p.start()
        self.addCleanup(p.stop)

    def look(self, **ips):
        return mock.patch.object(dnsaddr, "lookup", return_value={k.replace("_", "."): v.split() for k, v in ips.items()})

    def test_always_with_an_address(self):
        e, st = td.engine(), td.state("direct", servers=("9.9.9.9", HET, CD + "#192.0.2.7"))
        with self.look(ordns_he_net=HE_IP) as look:
            want = ["9.9.9.9", HET + "#" + HE_IP, CD + "#192.0.2.7"]
            self.assertEqual(e.dns_servers(st), want)
            self.assertEqual(e.dns_servers(st), want)
        self.assertEqual(look.call_count, 1)                    # из памяти
        self.assertEqual(look.call_args[0][0], ["ordns.he.net"])
        with open(self.f) as f:
            self.assertEqual(json.load(f), {"ordns.he.net": [HE_IP]})      # вписанный руками — не там: он в настройках
        # после перезагрузки DNS самого сервера ещё не отвечает — адрес с диска
        with self.look():
            self.assertEqual(td.engine().dns_servers(st), want)
        # и он же остаётся, пока есть в ответе: набор адресов сервиса меняется, а программу каждые 10 минут не дёргать
        with self.look(ordns_he_net=HE_IP) as look:
            td.engine().dns_servers(st)
        self.assertEqual(look.call_args[1]["keep"], {"ordns.he.net": [HE_IP]})
        e2 = td.engine()
        self.assertEqual(e2.dns_servers(td.state(servers=("9.9.9.9",))), ["9.9.9.9"])
        self.assertFalse(os.path.exists(self.f))                # имён больше нет — и файла нет

    def test_lookup_keeps_the_known_address(self):
        ans = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in ("192.0.2.9", "192.0.2.10", "192.0.2.11")]
        with mock.patch.object(dnsaddr.socket, "getaddrinfo", return_value=ans):
            self.assertEqual(dnsaddr.lookup(["a.example"]), {"a.example": ["192.0.2.9", "192.0.2.10"]})      # наименьший, а не первый попавшийся (П47)
            for keep, want in ((["192.0.2.11"], ["192.0.2.11", "192.0.2.9"]), (["192.0.2.77", "192.0.2.10"], ["192.0.2.10", "192.0.2.9"]),
                               (["192.0.2.11", "192.0.2.10"], ["192.0.2.11", "192.0.2.10"]), (["192.0.2.77"], ["192.0.2.9", "192.0.2.10"])):
                self.assertEqual(dnsaddr.lookup(["a.example"], keep={"a.example": keep}), {"a.example": want})

    def test_not_found_is_not_asked(self):
        with self.look():
            self.assertEqual(td.engine().dns_servers(td.state(servers=(HET,))), [HET])     # без «#»: программа её пропускает

    def test_block_default_by_the_found_address(self):
        # путь к серверу с именем решают правила по его адресу, а в программу едет вся запись: имя и путь — в ней
        named = dnsaddr.for_proxy(HE, {"ordns.he.net": "8.8.8.8"})
        st = td.state(rules=[{"lists": ["cf"], "outbound": "block"}, {"lists": ["g"], "outbound": "up:nl"}], servers=("1.1.1.1", HE))
        with self.look(ordns_he_net="8.8.8.8"):
            self.assertEqual(self.routes(st)[0], td.each((named, td.mark(2))))
        st = td.state(rules=[{"lists": ["cf"], "outbound": "block"}, {"lists": ["ru"], "outbound": "direct"}], servers=(HE, "77.88.8.8"))
        with self.look(ordns_he_net="1.1.1.1"):                 # адрес имени — под «Блокировать»: не спрашивается
            self.assertEqual(self.routes(st)[0], td.each(("77.88.8.8", td.DIRECT)))
        os.unlink(self.f)
        with self.look():                                       # адреса нет — тоже, а не «путь неизвестен — напрямую»
            self.assertEqual(self.routes(st)[0], td.each(("77.88.8.8", td.DIRECT)))
        # «Проверка маршрута» — тем же путём
        e = td.engine()
        e.target, e.store = mock.Mock(pid=1), mock.Mock()
        st = td.state(rules=[{"lists": ["g"], "outbound": "up:nl"}], servers=(HE,))
        e.store.snapshot.return_value = st
        with self.look(ordns_he_net="8.8.8.8"), mock.patch.object(type(e), "dns_via_mark", staticmethod(lambda t, m, h: [f"192.0.2.{m & 0xF}"])):
            self.assertEqual(e.resolve_name(None, "a.example"), ("192.0.2.2", "up:nl"))

    def test_probe(self):
        e = td.engine()
        e.target = mock.Mock()
        ans = {HET + "#" + HE_IP: {"mode": "dot", "enc": True, "plain": False, "cert": False},
               "9.9.9.9": {"mode": "doh", "enc": False, "plain": True, "cert": True}}
        e.target.ns.return_value = mock.Mock(stdout=json.dumps(ans))
        with self.look(ordns_he_net=HE_IP):
            got = e.dns_probe([HET, "9.9.9.9"], "doh")
        self.assertEqual(json.loads(e.target.ns.call_args[1]["input"]), {"servers": [HET + "#" + HE_IP, "9.9.9.9"], "mode": "doh"})
        self.assertEqual(got, {HET: ans[HET + "#" + HE_IP], "9.9.9.9": ans["9.9.9.9"]})

    def test_view(self):
        e = td.engine()
        e.store = mock.Mock()
        e.store.snapshot.return_value = td.state("direct", servers=("1.1.1.1", HET, CD))
        e.dns_state = {"state": "on", "listen": "10.8.1.1", "encrypt": "doh", "modes": ["doh", "dot"]}
        e.dns = mock.Mock()
        e.dns.proc.pid = 77
        d = tempfile.mkdtemp()
        old = time.time() - 100
        stats = {"pid": 77, "times": [["1.1.1.1", 0, 24.4, False], [HET, 0, None, True], [CD, None, None, False]],
                 "last": [[False, HET, 0, old], [False, HET, nftgen.mark_for(1), old]]}
        with open(os.path.join(d, "s.json"), "w") as f:
            json.dump(stats, f)
        watch = os.path.join(d, "watch")
        with mock.patch.object(edns, "DNS_STATS", os.path.join(d, "s.json")), mock.patch.object(edns, "DNS_WATCH", watch):
            v = e.dns_view()
            self.assertFalse(os.path.exists(watch))             # бот и ссылки на клиента вкладку не открывали
            e.dns_view(watch=True)
        self.assertTrue(os.path.exists(watch))
        self.assertEqual(v["servers"], [{"server": "1.1.1.1", "ms": 24}, {"server": HET, "down": True}, {"server": CD}])
        # «не отвечает» на этом пути сказано строкой сервера; строка «отвечает следующий» — только о другом пути, и без адреса
        self.assertEqual(v["dns_last"], [{"own": False, "server": HET, "paths": [{"via": "exit", "name": "Germany"}]}])

    def test_watched_only_by_the_tab(self):
        with open(os.path.join(ROOT, "app", "api", "server.py"), encoding="utf-8") as f:
            self.assertIn("engine.srv.server_view(watch=True)", f.read())
        for name in ("telegram.py", "clients.py"):
            with open(os.path.join(ROOT, "app", "api", name), encoding="utf-8") as f:
                self.assertNotIn("watch=True", f.read())


class ProxyTest(unittest.TestCase):
    """Программа: каждый сервер — как вписан."""

    def test_each_by_its_own_way_in_order(self):
        net = Net()
        net.answer = {HET + "#" + HE_IP: FB, "9.9.9.9": FB2}
        p = proxy(net, upstreams=["1.1.1.1", HET + "#" + HE_IP, "9.9.9.9"], encrypt="plain")
        net.mode["1.1.1.1"] = "drop"

        async def go():
            return (await ask(p, "a.example"))[0]
        self.assertEqual(run(go), "fb")
        self.assertEqual([x[:2] for x in net.seen if x[3] == "a.example."], [("udp", "1.1.1.1"), ("dot", HET + "#" + HE_IP)])
        # «Шифрование запросов DNS» — только о цифрах
        net2 = Net()
        net2.mode = {CD + "#" + CD_IP: "rst"}
        p2 = proxy(net2, upstreams=[CD + "#" + CD_IP, "9.9.9.9"], encrypt="dot")
        self.assertEqual(run(lambda: ask(p2, "b.example"))[0], "shared")
        self.assertEqual([x[:2] for x in net2.seen if x[3] == "b.example."], [("doh", CD + "#" + CD_IP), ("dot", "9.9.9.9")])

    def test_named_server_never_asked_unencrypted(self):
        net = Net()
        net.mode = {HET + "#" + HE_IP: "rst"}
        p = proxy(net, upstreams=[HET + "#" + HE_IP], encrypt="plain")
        self.assertEqual(run(lambda: ask(p, "a.example"))[0], "SF")
        self.assertEqual({x[0] for x in net.seen}, {"dot"})

    def test_no_circle(self):
        """Общая запись без адреса: искать его программе не у кого — только у этих же серверов (вопрос вызывал бы сам себя)."""
        net = Net()
        p = proxy(net, upstreams=[HET, "9.9.9.9"])

        async def go():
            return (await ask(p, "a.example"))[0], (await ask(p, "b.example", "10.8.1.7"))[0]     # и через выход
        self.assertEqual(run(go), ("shared", "shared"))
        self.assertEqual({x[1] for x in net.seen}, {"9.9.9.9"})
        self.assertNotIn("ordns.he.net.", {x[3] for x in net.seen})
        self.assertIn("no address", p.last_error)
        p = proxy(net, upstreams=[HET])
        self.assertEqual(run(lambda: ask(p, "c.example"))[0], "SF")

    def test_own_dns_name_found_at_named_servers(self):
        """Имя своего DNS правила на пути «Напрямую — адрес»: общие — с именами. Вторым заходом «без шифрования» спрашиваются только
        цифры: запись с именем без шифрования не спрашивается никогда."""
        for ups, enc, want in (([HET + "#" + HE_IP, "9.9.9.9"], "doh", ["dot", "doh", "udp"]), ([HET + "#" + HE_IP], "doh", ["dot"]),
                               ([HET + "#" + HE_IP, "9.9.9.9"], "plain", ["dot", "udp"])):
            net = Net()
            net.mode = {HET + "#" + HE_IP: "rst", "9.9.9.9": "rst"}
            p = proxy(net, upstreams=ups, encrypt=enc)

            async def go():
                return await p._name_addr("dns.example", AM, False)
            run(go)
            self.assertEqual([x[0] for x in net.seen if x[3] == "dns.example."], want, (ups, enc))

    def test_own_dns_name_while_the_path_is_checked(self):
        """Путь как раз проверяется, а общие — одни записи с именем: заменить их обычным DNS нечем — спросить их же (Ш3.09), иначе «не
        нашлось» помнится минуту у всех."""
        net = Net()
        p = proxy(net, upstreams=[HET + "#" + HE_IP])

        async def go():
            p._dp(AM).probe = asyncio.ensure_future(asyncio.sleep(5))
            got = await p._name_addr("dns.example", AM, False)
            p._dp(AM).probe.cancel()
            return got
        self.assertEqual(run(go), SHARED)

    def test_new_address_same_server(self):
        """Сменился только найденный адрес — кэш имён, время и состояние пути в силе; сменилась запись — нет."""
        net = Net()
        p = proxy(net, upstreams=["1.1.1.1", HET + "#" + HE_IP])

        async def go():
            await ask(p, "a.example")
        run(go)
        dp = p._dp(0)
        reload(p, upstreams=["1.1.1.1", HET + "#192.0.2.8"])
        self.assertTrue(p.cache)
        self.assertIs(p._dp(0), dp)
        self.assertTrue(p.times[("1.1.1.1", 0)].last)
        reload(p, upstreams=["1.1.1.1", HE + "#192.0.2.8"])
        self.assertFalse(p.cache or p.times)
        run(go)
        reload(p, encrypt="dot")
        self.assertFalse(p.cache or p.times)

    def test_new_address_starts_afresh(self):
        """Прежний адрес имени молчал и ушёл в конец очереди; новый — спрашивается первым."""
        net = Net()
        old, new = HET + "#" + HE_IP, HET + "#192.0.2.8"
        net.mode = {old: "rst"}
        p = proxy(net, upstreams=[old, "9.9.9.9"])

        async def go():
            await ask(p, "a.example")
            await p.sstates[(False, old, 0)].probe
        run(go)
        self.assertEqual(p._order(0, ()), ["9.9.9.9", old])
        reload(p, upstreams=[new, "9.9.9.9"])
        self.assertEqual(p._order(0, ()), [new, "9.9.9.9"])

    def test_silent_named_server_goes_last_and_comes_back(self):
        net = Net()
        one = HET + "#" + HE_IP
        net.mode = {one: "rst"}
        p = proxy(net, upstreams=[one, "9.9.9.9"])

        async def go():
            await ask(p, "a.example")
            await p.sstates[(False, one, 0)].probe
            last = p._order(0, ())
            net.mode = {}
            p.sstates[(False, one, 0)].checked = -1e9
            await ask(p, "b.example")
            await p.sstates[(False, one, 0)].probe
            return last, p._order(0, ())
        self.assertEqual(run(go), (["9.9.9.9", one], [one, "9.9.9.9"]))
        self.assertIn(("dot", one, 0, "."), net.seen)              # проверка — своим способом

    def test_path_check_each_by_its_own_way(self):
        net = Net()
        one = HET + "#" + HE_IP
        net.mode = {one: "rst", "9.9.9.9": "drop"}
        p = proxy(net, upstreams=[one, "9.9.9.9"], encrypt="plain")

        async def go():
            await ask(p, "a.example")
            await settle(p)
        run(go)
        self.assertEqual({x[:2] for x in net.checks()}, {("dot", one), ("udp", "9.9.9.9")})
        self.assertGreater(p.direct_fail_at, p.direct_ok_at)

    def test_never_itself(self):
        net = Net()
        p = proxy(net, upstreams=[HET + "#10.8.1.1", "10.8.1.1", "9.9.9.9"])
        self.assertEqual(run(lambda: ask(p, "a.example"))[0], "shared")
        self.assertEqual({x[1] for x in net.seen}, {"9.9.9.9"})

    def test_second_attempt_for_a_named_server(self):
        """«Без шифрования», а сервер — tls://…: потерянный ответ выручает вторая попытка (Ж1), как у DoH из настроек."""
        p = proxy(Net(), upstreams=["9.9.9.9", HET + "#" + HE_IP], encrypt="plain")
        self.assertTrue(p._encrypted(()))
        self.assertFalse(proxy(Net(), upstreams=["9.9.9.9"], encrypt="plain")._encrypted(()))

    def test_block_default_legs(self):
        """Клиент с «По умолчанию — Блокировать»: у каждого сервера свой путь, у записи с именем — свой способ."""
        one = HET + "#" + HE_IP
        net = Net()
        net.mode = {"9.9.9.9": "rst"}
        p = proxy(net, upstreams=["9.9.9.9", one], routes={"10.8.1.5": {"mark": 0, "tcp": False, "each": [["9.9.9.9", 0, False], [one, EXIT, False]]}})
        self.assertEqual(run(lambda: ask(p, "a.example"))[0], "shared")
        self.assertIn(("dot", one, EXIT, "a.example."), net.seen)
        self.assertEqual({k[1] for k in p.times}, {0, EXIT})


class TimesTest(unittest.TestCase):
    """«1.1.1.1 — 24 мс»: из настоящих имён на пути, которым их больше всего; остальных спрашивать, только пока вкладку смотрят."""

    ONE = HET + "#" + HE_IP

    def watched(self, p, on=True):
        path = os.path.join(os.path.dirname(p.conf_path), "watch")
        p.cfg["watch"] = path
        if on:
            with open(path, "a"):
                os.utime(path)

    async def tick(self, p):
        p._watch()
        t = p.__dict__.get("_timing")
        if t:
            await t

    def test_only_while_watched(self):
        net = Net()
        p = proxy(net, upstreams=["1.1.1.1", self.ONE])

        async def go():
            for i in range(3):
                await ask(p, f"n{i}.example")
            await self.tick(p)
            quiet = list(p._times_view())
            asked = [x for x in net.seen if x[1] == self.ONE]
            self.watched(p)
            await self.tick(p)
            return quiet, asked, p._times_view()
        quiet, asked, view = run(go)
        self.assertEqual([x[:2] for x in quiet], [["1.1.1.1", 0], [HET, 0]])
        self.assertIsNotNone(quiet[0][2])                       # этот отвечал именам
        self.assertEqual((quiet[1][2:], asked), ([None, False], []))         # до второго очередь не дошла, и сам никто его не спросил
        self.assertIsNotNone(view[1][2])
        self.assertEqual([x for x in net.seen if x[1] == self.ONE], [("dot", self.ONE, 0, ".")] * 2)     # первый открыл соединение
        # время того, кто открыл соединение, — с рукопожатием — не в счёт: test_v127_yu3 (здесь соединений нет)
        self.assertFalse([x for x in net.checks() if x[1] == "1.1.1.1"])      # ответивший именам недавно — не спрашивается

    def test_file_forgotten(self):
        p = proxy(Net())
        self.watched(p)
        self.assertTrue(p._watched())
        os.utime(p.cfg["watch"], (time.time() - 60,) * 2)
        self.assertFalse(p._watched())
        p.cfg.pop("watch")
        self.assertFalse(p._watched())

    def test_silent_is_said_and_harms_nothing(self):
        net = Net()
        net.mode = {self.ONE: "rst"}
        p = proxy(net, upstreams=["1.1.1.1", self.ONE])

        async def go():
            await ask(p, "a.example")
            self.watched(p)
            await self.tick(p)
        run(go)
        self.assertEqual(p._times_view()[1], [HET, 0, None, True])
        self.assertEqual(p.last_error, "")                      # «Серверы DNS не отвечают» — о именах, а не о вопросе ради времени
        self.assertFalse(p.stats.get("srv_checks"))
        self.assertFalse(p.stats["errors"])
        self.assertEqual(p.direct_fail_at, 0)

    def test_one_lost_packet_is_not_silence(self):
        net = Net()
        net.lost = {"9.9.9.9": {"."}}                           # первый пакет UDP потерялся
        p = proxy(net, upstreams=["9.9.9.9"], encrypt="plain")

        async def go():
            self.watched(p)
            await self.tick(p)
        run(go)
        view = p._times_view()[0]
        self.assertFalse(view[3])
        self.assertIsNotNone(view[2])

    def test_answers_a_name_again(self):
        net = Net()
        net.mode = {"1.1.1.1": "rst"}
        p = proxy(net)

        async def go():
            self.watched(p)
            await self.tick(p)
            down = p._times_view()[0][3]
            net.mode = {}
            await ask(p, "a.example")
            return down, p._times_view()[0][3]
        self.assertEqual(run(go), (True, False))

    def test_path_of_most_names(self):
        net = Net()
        p = proxy(net)

        async def go():
            await ask(p, "a.example")
            for i in range(3):
                await ask(p, f"n{i}.example", "10.8.1.7")       # через выход
        run(go)
        self.assertEqual(p._times_view()[0][1], EXIT)

    def test_only_where_clients_go(self):
        """Своего вопроса мимо правил нет: все клиенты через выход — и вопрос через выход; все в блоке — никакого; выхода больше нет —
        его метка забыта (без правила ip rule вопрос ушёл бы напрямую)."""
        net = Net()
        ex = {"mark": EXIT, "tcp": True}
        p = proxy(net, default=ex, routes={}, dom={})

        async def go():
            self.watched(p)
            await self.tick(p)
        run(go)
        self.assertEqual({x[2] for x in net.seen}, {EXIT})
        self.assertTrue(p.times[("1.1.1.1", EXIT)].tcp)
        net.seen.clear()
        reload(p, default=None)
        self.assertEqual(p._main_ways(), [("1.1.1.1", None, False, ["1.1.1.1"])])
        self.assertFalse(p.times)
        run(go)
        self.assertEqual(net.seen, [])
        self.assertEqual(p._times_view(), [["1.1.1.1", None, None, False]])
        # правило по доменам через выход: его имена — единственные, путь — его
        reload(p, dom={"lists": {}, "policies": {"p_global": [[["l1"], ex], [["l2"], None], [["l3"], False], [["l4"], {"mark": 0}, ["8.8.8.8"]]]},
                       "clients": {}})
        self.assertEqual(p._main_ways(), [("1.1.1.1", EXIT, True, ["1.1.1.1"])])

    def test_median(self):
        t = dnsproxy.ServerTimes()
        for ms in (20, 25, 900, 24, 22):
            t.answered(ms / 1000)
        self.assertEqual(round(t.ms()), 24)                     # одно медленное имя времени не портит
        t.last = type(t.last)([(at - 700, took) for at, took in t.last])
        self.assertIsNone(t.ms())

    def test_stats_file(self):
        p = proxy(Net())
        run(lambda: ask(p, "a.example"))
        p._write_stats()
        with open(p.cfg["stats"]) as f:
            got = json.load(f)["times"]
        self.assertEqual((got[0][:2], got[0][3]), (["1.1.1.1", 0], False))


@unittest.skipUnless(shutil.which("openssl"), "нужен openssl")
class ProbeTest(unittest.TestCase):
    """--probe с настоящими DoT и DoH: запись с именем — своим способом; чужой сертификат назван."""

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.cert, key = make_cert(cls.dir, "127.0.0.1")
        cls.up = TLSUpstreams(cls.cert, key)
        cls.addClassCleanup(cls.up.close)

    @staticmethod
    def probe(*a, **kw):
        async def go():
            got = await dnsproxy.probe(*a, **kw)
            await asyncio.sleep(0.1)                # соединения закрываются в цикле событий: иначе «ResourceWarning: unclosed»
            return got
        return asyncio.run(go())

    def test_modes_and_certificate(self):
        dot, doh = self.up.dot.server_address[1], self.up.doh.server_address[1]
        got = self.probe(["tls://127.0.0.1"], "doh", port=dot, cafile=self.cert)
        self.assertEqual(got, {"tls://127.0.0.1": {"mode": "dot", "enc": True, "cert": False, "plain": False}})
        named = "https://dns.example/dns-query#127.0.0.1"       # сертификат — на адрес, а имя — другое
        got = self.probe([named, "127.0.0.1"], "doh", port=doh, cafile=self.cert)
        self.assertEqual(got[named], {"mode": "doh", "enc": False, "cert": True, "plain": False})
        self.assertEqual((got["127.0.0.1"]["enc"], got["127.0.0.1"]["cert"]), (True, False))


class WebTest(unittest.TestCase):
    def warns(self, dns, orig=None, on=True, saved=True):
        dom = {"#s-on": {"checked": True}, "#s-pdns": {"checked": on, "dataset": {}}, "#s-dns": {"value": dns, "dataset": {"orig": orig or dns}},
               **{k: {"hidden": True} for k in ("#w-alloff", "#w-pdns", "#w-pdns-on", "#w-dns", "#w-dns-ips", "#f-pdns-enc", "#h-pdns-enc")}}
        code = """srvFieldWarns(); return ["#w-dns-ips", "#w-dns", "#f-pdns-enc", "#h-pdns-enc"].map((k) => !DOM[k].hidden).concat(DOM["#w-dns-ips"].textContent);"""
        return tp4.node_page(code, tp4.srv_view(panel_dns=saved), dom=dom)

    def test_lines_before_saving(self):
        # [«Клиенты получат только…», «новые конфиги», список шифрования, его подсказка]
        self.assertEqual(self.warns(f"{CD}, 8.8.8.8", on=False)[:4], [True, False, True, True])      # и когда снимают галочку
        self.assertEqual(self.warns(f"{CD}, 8.8.8.8", orig="8.8.8.8", on=False)[:4], [True, False, True, True])      # цифры те же
        self.assertEqual(self.warns("9.9.9.9", orig="8.8.8.8", on=False)[:4], [False, True, True, False])
        self.assertEqual(self.warns(f"1.1.1.1 {CD}")[:4], [False, False, True, True])
        self.assertEqual(self.warns(CD)[:4], [False, False, False, True])            # цифр нет — шифровать нечего: списка нет
        self.assertEqual(self.warns("")[:4], [False, False, True, False])

    def rows(self, state, **over):
        return tp4.node_page("return [dnsServersHtml(), panelDnsStatus(), srvSettled()];", tp4.srv_view(panel_dns_state=state, **over))

    def test_rows(self):
        st = {"state": "on", "listen": "10.8.1.1", "modes": ["doh", "dot"], "direct_down": True,
              "servers": [{"server": "1.1.1.1", "ms": 24}, {"server": HET, "down": True}]}
        rows, status, _ = self.rows(st)
        self.assertRegex(rows, r'<span class="dot ok"></span><bdi dir="ltr">1\.1\.1\.1</bdi><span class="muted small">— srv\.dns_ms')
        self.assertRegex(rows, r'<span class="dot bad"></span><bdi dir="ltr">tls://ordns\.he\.net</bdi><span class="muted small">— srv\.dns_silent')
        self.assertIn("srv.pdns_mode_doh", status)
        self.assertIn("srv.pdns_mode_dot", status)
        self.assertIn("srv.pdns_direct_down", status)
        st["servers"] = [{"server": "1.1.1.1", "down": True}]
        self.assertNotIn("srv.pdns_direct_down", self.rows(st)[1])      # строкой сервера уже сказано
        self.assertEqual(self.rows(st, panel_dns=False)[0], "")
        self.assertEqual(self.rows({"state": "error", "error": "x", "servers": st["servers"]})[0], "")

    def test_waits_for_the_times(self):
        for servers, want in (([{"server": "1.1.1.1"}], False), ([{"server": "1.1.1.1", "ms": 5}], True), ([{"server": "1.1.1.1", "down": True}], True)):
            code = 'srvState = () => "on"; return srvSettled();'
            self.assertEqual(tp4.node_page(code, tp4.srv_view(panel_dns_state={"state": "on", "servers": servers})), want, servers)

    def test_question(self):
        c = {"dns_enc": [{"server": "1.2.3.4", "mode": "doh", "cert": False}, {"server": HET, "mode": "dot", "cert": True},
                         {"server": CD, "mode": "doh", "cert": False}], "dns_rest": True}
        with open(os.path.join(ROOT, "app", "static", "i18n.js"), encoding="utf-8") as f:
            self.assertIn('"srv.confirm_dns_none"', f.read())
        out = tp4.node_page(f"return [addrConfirmText({json.dumps(c)}), addrConfirmText({json.dumps({**c, 'dns_rest': False})})];", tp4.srv_view())
        self.assertEqual([out[0].count(k) for k in ("srv.confirm_dns_enc", "srv.confirm_dns_cert", "srv.confirm_dns_none", "srv.confirm_dns_save")],
                         [1, 1, 0, 1])                          # два по DoH — одной фразой; остальные отвечают — имена найдутся
        self.assertIn("srv.confirm_dns_none", out[1])

    def test_field(self):
        out = tp4.node_page("return dnsSection();", tp4.srv_view(client_dns=["1.1.1.1", HET]))
        self.assertRegex(out, r'<textarea[^>]*data-field="client_dns" id="s-dns" dir="ltr">1\.1\.1\.1, tls://ordns\.he\.net</textarea>')
        with open(os.path.join(ROOT, "app", "static", "js", "server.js"), encoding="utf-8") as f:
            js = f.read()
        self.assertIn('put("#s-dns-list", dnsServersHtml());', js)       # строки — состояние: набираемое не трогают


class BotTest(unittest.TestCase):
    def test_modes(self):
        line = tgbot.Bot._dns_lines("ru", {"state": "on", "names": ["10.8.1.1"], "encrypt": "plain", "modes": ["doh", "plain"]})[0]
        self.assertIn("DoH, без шифрования", line)


class NothingAllowedTest(td.Base):
    """7.0а: «не разрешено ничего» — у общей политики, у политики протокола и у клиента из нескольких устройств."""

    WG, WG_IP = "w" * 43 + "=", "10.8.2.5"
    OUT = {"lists": ["cf"], "outbound": "up:de"}

    def run_routes(self, st):
        e = td.engine(clients=((td.PK, td.IP), (self.WG, self.WG_IP)))
        e.proto_of = lambda pk: "wg" if pk in (self.WG, "@wg") else "awg"
        return self.routes(st, e)

    def test_per_protocol(self):
        """AmneziaWG — всё через выход; WireGuard — «Блокировать» и правило только для него."""
        def st(protos):
            s = td.state("up:de", rules=[{**self.OUT, "protos": protos}])
            s["settings"]["wg"] = {"route": {"default": "block"}}
            return s
        self.assertEqual(self.run_routes(st(["wg"]))[1].get("@wg", "—"), td.mark(1))
        self.assertIsNone(self.run_routes(st(["awg"]))[1].get("@wg", "—"))          # правило не его — ему не разрешено ничего

    def test_client_of_several_devices(self):
        """Правила — у клиента, пути — у каждого его устройства."""
        def st(out):
            s = td.state("direct")
            s["groups"], s["devices"] = {"c_1": {"name": "Anna"}}, {k: {"of": "c_1"} for k in (td.PK, self.WG)}
            s["clients"] = {"c_1": {"rules_mode": "custom", "outbound": "block", "rules": [{"id": "r", "enabled": True, "lists": ["cf"], "outbound": out}]}}
            return s
        r = self.run_routes(st("up:de"))[1]
        self.assertEqual((r[td.IP], r[self.WG_IP]), (td.mark(1), td.mark(1)))
        r = self.run_routes(st("block"))[1]
        self.assertEqual((r[td.IP], r[self.WG_IP]), (None, None))


class TextsTest(unittest.TestCase):
    def test_every_refusal_has_a_text(self):
        with open(os.path.join(ROOT, "app", "static", "i18n.js"), encoding="utf-8") as f:
            s = f.read()
        for k in ("srv.dns_need_ip", "srv.dns_name", "srv.dns_h3", "srv.dns_ms", "srv.dns_silent", "srv.dns_ips_only"):
            self.assertEqual(s.count(f'"{k}":'), 4, k)
            if k in r_server.SERVER_FIELDS:
                self.assertEqual(r_server.server_field(Msg(k)), "client_dns")
        self.assertEqual(config.DRY_RUN, True)


if __name__ == "__main__":
    unittest.main()

"""1.27.0, «Решения Ю», часть 1: копия, откат, правила и DNS. Копия «только настройки» не открывает интернет тем, кого не знает (Ю1.10);
откат на 1.26.0 видит смену выхода у клиента со своей балансировкой (Ю1.06); клиенты выключенного сервера путь другим не меняют
(Ю1.02); у протокола со своим «По умолчанию» и имена — его путём (Ю2.01); «Балансировка» у одного протокола включается (Ю3.01); «Когда
панель останавливают» действует сразу (Ю2.03); вопрос после новых настроек — уже по ним (Ю2.06); порт 53 — только программе DNS
панели (Ю2.10). Каждая защита проверена ломкой (скрипт вне репозитория)."""
import asyncio
import copy
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_v127_router as tr  # noqa: E402
import test_v127_s32c as c  # noqa: E402
from app import config, dnsproxy, groups, nftgen, panel, protos, store  # noqa: E402
from app.api import backup, routing  # noqa: E402
from app.api import clients as api  # noqa: E402
from app.api import state as api_state  # noqa: E402
from app.engine import Engine  # noqa: E402
from app.engine import dns as engine_dns  # noqa: E402
from app.engine.common import HelperRT  # noqa: E402

Req = c.Req


class CopyTest(c.Server):
    """Ю1.10: «Восстановить из файла» без галочек, а на сервере — клиенты новее копии."""

    def copy(self, **kw):
        b = {**json.loads(json.dumps(backup.make_backup())), **kw}
        b["state"].update(lists=[], routing={"rules": [], "default": "direct"})        # чужие тесты оставляют здесь своё
        return b

    def load(self, b):
        self.e.clients = self.e.srv.list_clients(self.e.target)
        with mock.patch.object(self.e, "refresh_lists"):
            r = backup.restore_backup(Req({"backup": b}))
        self.e.clients = self.e.srv.list_clients(self.e.target)
        return {m.key: m.p["names"] for m in r.get("notes") or ()}

    def out(self, pk):
        return groups.rec(self.st(), pk).get("outbound") or "inherit"

    def test_a_new_device_of_a_client_in_the_copy(self):
        cid, pks = self.ivan("block")
        b = self.copy()
        tv = api.add_device(Req({"name": "ТВ", "proto": "wg"}), cid)["public_key"]
        self.spend(tv, 7)
        said = self.load(b)
        self.assertEqual((groups.of(self.st(), tv), self.out(tv)), (cid, "block"))
        self.assertEqual(self.st()["devices"][tv]["name"], "ТВ")
        self.assertEqual(sum(self.e.traffic.data[tv]["total"]), 7)     # и потраченное — при нём
        self.assertEqual(said, {"ev.restored_newer": ["Иван · ТВ"]})
        self.assertTrue(set(pks) < set(self.st()["devices"]))

    def test_a_new_key_after_protocol(self):
        cid, pks = self.ivan("block")
        anna = self.add("Анна")["public_key"]
        api.put_client(Req({"outbound": "block"}), anna)
        api.apply_limits(anna, None, 5 * 10 ** 9, "month")
        b = self.copy()
        a = api.device_proto(Req({"proto": "wg"}), pks[0])["public_key"]
        n = api.device_proto(Req({"proto": "wg"}), anna)["public_key"]
        self.e.srv.sync_devices()                                       # конец прохода: правила с новым адресом стоят
        self.load(b)
        self.assertEqual((groups.of(self.st(), a), self.out(a)), (cid, "block"))
        self.assertEqual((groups.of(self.st(), n), self.out(n)), (n, "block"))
        self.assertEqual(self.st()["limits"][n]["quota"], 5 * 10 ** 9)
        self.assertIn(n, self.st()["keys"])                             # и QR-код его показать есть чем

    def test_a_new_client_with_devices(self):
        b = self.copy()
        cid, pks = self.ivan("block")
        api.apply_limits(cid, None, 5 * 10 ** 9, "month")
        said = self.load(b)
        self.assertEqual(groups.members(self.st(), cid), pks)
        self.assertEqual((self.out(cid), groups.title(self.st(), cid), self.st()["limits"][cid]["quota"]), ("block", "Иван", 5 * 10 ** 9))
        self.assertEqual(len(said["ev.restored_newer"]), 3)

    def test_the_second_device_came_after_the_copy(self):
        """В копии у Анны одно устройство: оба остаются её, с настройками из копии."""
        anna = self.add("Анна")["public_key"]
        api.put_client(Req({"outbound": "block"}), anna)
        b = self.copy()
        tv = api.add_device(Req({"name": "ТВ", "proto": "wg"}), anna)["public_key"]
        api.put_client(Req({"outbound": "direct"}), groups.of(self.st(), anna))
        self.load(b)
        cid = groups.of(self.st(), anna)
        self.assertTrue(groups.is_cid(cid))
        self.assertEqual(groups.members(self.st(), cid), [anna, tv])
        self.assertEqual((self.out(anna), self.out(tv)), ("block", "block"))
        self.assertNotIn(anna, self.st()["clients"])

    def test_two_clients_joined_after_the_copy(self):
        """В копии они порознь: порознь и станут, а новое устройство — отдельно, с нынешним «Блокировать»."""
        one, two = (self.add(n)["public_key"] for n in ("Анна", "Борис"))
        b = self.copy()
        api.add_device(Req({"from": two}), one)
        cid = groups.of(self.st(), one)
        api.put_client(Req({"outbound": "block"}), cid)
        tv = api.add_device(Req({"name": "ТВ", "proto": "wg"}), cid)["public_key"]
        self.load(b)
        self.assertFalse(self.st().get("groups"))
        self.assertEqual([self.out(k) for k in (one, two, tv)], ["inherit", "inherit", "block"])

    def test_no_such_exit_in_the_copy(self):
        b = self.copy()
        anna = self.add("Анна")["public_key"]
        panel.store.mutate(lambda st: st["clients"].update({anna: {"outbound": "up:gone1", "rules_mode": "inherit", "rules": [], "name": "Анна"}}))
        said = self.load(b)
        self.assertEqual(self.out(anna), "block")
        self.assertEqual(said, {"ev.restored_newer": ["Анна"], "ev.restored_newer_block": ["Анна"]})

    def test_a_client_the_copy_knows(self):
        """В настройках копии о нём нет ни слова, а в файле сервера — есть: он в копии «как у всех», таким и станет."""
        anna = self.add("Анна")["public_key"]
        b = self.copy(server={"kind": "container", "conf": "awg0.conf", "files": {"awg0.conf": f"[Peer]\nPublicKey = {anna}\n"}})
        self.assertIn(anna, backup.known_keys(b, {}))
        self.assertEqual(backup.known_keys({"server": {"files": {"a": 1}}, "server_wg": None, "server_socks": 5}, {}), set())
        for k in backup.PER_KEY:
            (b["state"].get(k) or {}).pop(anna, None)
        api.put_client(Req({"outbound": "block"}), anna)
        said = self.load(b)
        self.assertEqual((self.out(anna), said), ("inherit", {}))

    def test_its_server_is_from_the_copy_too(self):
        """Файл его сервера — тоже из копии: клиента больше нет, и записи о нём не остаётся."""
        anna = self.add("Анна")["public_key"]
        api.put_client(Req({"outbound": "block"}), anna)
        old = self.st()
        rest = {pk for k in backup.PER_KEY for pk in old.get(k) or {}} - {anna}
        new = copy.deepcopy(store.DEFAULT_STATE)
        got = backup.keep_newer(old, new, rest, {anna})
        self.assertEqual((got["names"], new["clients"]), ([], {}))
        self.assertEqual(backup.keep_newer(old, new, rest)["names"], ["Анна"])

    def test_many_names(self):
        b = self.copy()
        for i in range(8):
            self.add(f"К{i}")
        said = self.load(b)["ev.restored_newer"]
        self.assertEqual((len(said), said[-1]), (7, "+2"))

    def test_words(self):
        with open(os.path.join(os.path.dirname(backup.__file__), "..", "static", "i18n.js"), encoding="utf-8") as f:
            js = f.read()
        for k in ("ev.restored_newer", "ev.restored_newer_block"):
            self.assertEqual(len(re.findall(rf'"{re.escape(k)}": "[^"]*{{names}}', js)), 4)

    def test_more_devices_than_the_limit_is_still_one_client(self):
        """Записей больше предела (лишние с отметкой gone, новые после копии) — клиент после перезапуска не рассыпается."""
        cid, _ = self.ivan("block")
        st = self.st()
        for i in range(groups.DEVICES_MAX):
            st["devices"][c.tb.key()] = {"of": cid, "name": f"Д{i}", "gone": True}
        back = store.from_disk(json.loads(json.dumps(store.to_disk(st))))
        self.assertEqual(len(groups.members(back, cid)), groups.DEVICES_MAX + 3)


class RollbackBalanceTest(unittest.TestCase):
    """Ю1.06: 1.26.0 о своей балансировке клиента не знает; выбрали там ему один выход — он и остаётся."""

    def test_the_choice_made_there_stays(self):
        pks = c.K[:2]
        st = {"upstreams": [{"id": i, "fallback": "block"} for i in ("e1", "e2")],
              "clients": {"c_aaaaaa": {"outbound": "up:e1", "balance": ["e1", "e2"], "balance_fb": "block", "rules_mode": "inherit",
                                       "rules": [], "note": "", "name": "Иван"}}, "limits": {}, "shares": {}, "keys": {},
              "groups": {"c_aaaaaa": {"name": "Иван", "created": 1.0}},
              "devices": {pk: {"of": "c_aaaaaa", "name": f"Д{i}"} for i, pk in enumerate(pks)}}
        st = {**copy.deepcopy(store.DEFAULT_STATE), **st}
        disk = json.loads(json.dumps(store.to_disk(st)))
        self.assertEqual(store.from_disk(copy.deepcopy(disk))["clients"]["c_aaaaaa"]["balance"], ["e1", "e2"])
        for pk in pks:                                          # 1.26.0: PUT /api/clients пишет известные ему поля
            disk["clients"][pk] = {"outbound": "up:e1", "rules_mode": "inherit", "rules": [], "note": "", "name": disk["clients"][pk]["name"]}
        back = store.from_disk(disk)
        self.assertNotIn("balance", back["clients"]["c_aaaaaa"])
        self.assertEqual(back["clients"]["c_aaaaaa"]["outbound"], "up:e1")

    def test_without_it_the_mark_is_as_it_was(self):
        """Отпечаток клиента без балансировки прежний: копии и state.json, записанные до этой правки, читаются."""
        self.assertEqual(groups._sum({"outbound": "block"}, None), groups._sum({"outbound": "block", "balance": None}, {}))


class SwitchedOffServerTest(unittest.TestCase):
    """Ю1.02: адрес клиента выключенного сервера совпал с адресом работающего — пути, соединения и имена того не меняются."""

    def test_everything_that_asks_by_address(self):
        e = Engine.__new__(Engine)
        on = {"public_key": "A" * 43 + "=", "ip": "10.8.1.2", "proto": "socks"}
        e.clients = [on, {"public_key": "B" * 43 + "=", "ip": "10.8.1.2", "proto": "wg", "srv_off": True},
                     {"public_key": "C" * 43 + "=", "ip": "10.8.1.3", "proto": "socks", "srv_off": True}]
        st = copy.deepcopy(store.DEFAULT_STATE)
        st["clients"] = {on["public_key"]: {"outbound": "block"}, "B" * 43 + "=": {"outbound": "direct"}}
        asked = []
        with mock.patch.object(e, "domain_lists", return_value={}, create=True), \
                mock.patch.object(e, "path_sig", side_effect=lambda st, out, *a: out), \
                mock.patch.object(e, "policy_for", side_effect=lambda st, pk: {"proto": "awg", "rules": [], "default": st["clients"][pk]["outbound"]}):
            self.assertEqual(e.paths(st), {"10.8.1.2": {"rules": [], "drules": [], "default": "block"}})
        with mock.patch("app.socksbox.sites", side_effect=lambda hd, users: asked.extend(users) or []):
            e._cut_socks(mock.Mock(), {"clients": {"10.8.1.2": {}, "10.8.1.3": {}}})
        self.assertEqual(asked, ["10.8.1.2"])


class NamesWayTest(unittest.TestCase):
    """Ю2.01: AmneziaWG — «Блокировать» по настройке (имена идут к серверам DNS), WireGuard — выход, который лежит (отказ)."""

    def ways(self, awg, wg):
        e = Engine.__new__(Engine)
        e.clients = []
        gp = {"rules": [], "default": awg}
        cps = {"@wg": {"rules": [], "default": wg}}
        path = {"block-by-choice": {"mark": 0, "tcp": False}, "block-dead": None, "direct": {"mark": 0, "tcp": False}}
        with mock.patch.object(e, "_policies", return_value=(gp, cps), create=True), mock.patch.object(e, "_up_list", return_value=[], create=True), \
                mock.patch.object(e, "sticky_nums", return_value={}, create=True), mock.patch.object(e, "_dns_route_fn", return_value=None, create=True), \
                mock.patch.object(e, "dns_servers", return_value=["1.1.1.1"]), \
                mock.patch.object(nftgen, "layout", return_value=([], {"@wg": "p_global"})), \
                mock.patch.object(e, "dns_path", side_effect=lambda st, pk, eff, r, s: (path[eff], None)), \
                mock.patch.object(e, "proto_nets", return_value={"wg": "10.8.2.0/24"}):
            default, routes = e.dns_routes({"upstreams": []})
            return default, e.dns_nets(None, routes, {"clients": {}})

    def test_the_same_rules_another_way(self):
        default, nets = self.ways("block-by-choice", "block-dead")
        self.assertEqual(default, {"mark": 0, "tcp": False})
        self.assertEqual(nets, {"10.8.2.0/24": {"route": None, "policy": "p_global"}})

    def test_the_same_way(self):
        self.assertEqual(self.ways("block-by-choice", "direct")[1], {})


class BalanceBackTest(unittest.TestCase):
    """Ю3.01: у WireGuard своей записи нет, «Балансировка» показана ему одному — включается, а не остаётся на прежнем выходе."""

    def test_one_protocol(self):
        st = copy.deepcopy(store.DEFAULT_STATE)
        st["upstreams"] = [{"id": i, "name": i, "num": n, "enabled": True, "config": ""} for n, i in enumerate(("e1", "e2"), 1)]
        protos.set_route(st, "awg", "up:e1", {"on": False, "skip": []})
        self.assertIsNone(protos.own_route(st, "wg"))
        routing._put_defaults(st, {"wg": ("up:e2", {"on": True, "skip": []})}, ["wg"])
        for p in ("awg", "wg"):
            self.assertTrue(protos.route(st, p)["balance"]["on"], p)
            self.assertEqual(protos.route(st, p)["default"], "up:e2")
        self.assertIsNone(protos.own_route(st, "wg"))


class OnStopTest(unittest.TestCase):
    """Ю2.03: «Когда панель останавливают» сменили и тут же перезагрузили сервер."""

    def test_the_pass_is_at_once(self):
        with mock.patch.object(panel.engine, "trigger") as f, mock.patch.object(panel.store, "mutate"):
            api_state.put_settings(Req({"on_stop": "keep"}))
        f.assert_called()

    def shut(self, now, was, rev=7):
        e = tr.eng()
        e.stop_ev, e.wake, e.traffic, e.lock = (mock.MagicMock() for _ in range(4))
        e.store = mock.Mock(rev=7, snapshot=lambda: tr.st(on_stop=now))
        e._hold_key = ("h1", was, "router", False, rev)
        e.target = tr.FakeRouter(tr.FakeSrv())
        e.sni = None
        e.domain_rules_on = lambda st: False
        for n in ("teardown", "_save_hold", "_stop_all", "_stop_dns"):
            setattr(e, n, mock.Mock())
        with mock.patch.object(config, "DRY_RUN", False):
            e.shutdown()
        return e

    def test_the_file_before_the_panel(self):
        self.shut("keep", True)._save_hold.assert_called_once()
        self.shut("restore", False)._save_hold.assert_called_once()
        self.shut("keep", False)._save_hold.assert_not_called()
        self.shut("keep", False, rev=6)._save_hold.assert_called_once()      # сменили другую настройку: выход клиента, правило (Я1б.01)


class FreshSettingsTest(unittest.TestCase):
    """Ю2.06: программа замерла, настройки сменились, вопрос пришёл — он уже по новым."""

    def proxy(self, d, **kw):
        self.conf = os.path.join(d, "dns.json")
        self.write(**kw)
        return dnsproxy.Proxy(self.conf)

    def write(self, **kw):
        with open(self.conf, "w") as f:
            json.dump({"listen": ["127.0.0.1"], "port": 0, "clients": "127.0.0.0/8", "upstreams": ["192.0.2.1"], "encrypt": "plain",
                       "default": {"mark": 0, "tcp": False}, "routes": {}, "dom": {}, **kw}, f)

    def test_the_question_reads_them_first(self):
        with tempfile.TemporaryDirectory() as d:
            p = self.proxy(d)
            seen = []

            async def resolve(data, q, ip):
                seen.append(p.cfg["routes"])
                return data

            async def go():
                srv = dnsproxy.UDPServer(p)
                srv.connection_made(mock.Mock(is_closing=lambda: False))
                q = dnsproxy.check_query()
                with mock.patch.object(p, "resolve", resolve):
                    self.write(routes={"127.0.0.5": None})
                    p.stale = True                              # обработчик SIGHUP; цикл событий до reload ещё не дошёл
                    srv.datagram_received(q, ("127.0.0.5", 5))
                    await asyncio.sleep(0)
                    self.write(routes={"127.0.0.6": None})
                    p.stale = True
                    r = asyncio.StreamReader()
                    r.feed_data(struct.pack("!H", len(q)) + q)
                    w = mock.Mock(get_extra_info=lambda n: ("127.0.0.6", 6), drain=mock.AsyncMock())
                    t = asyncio.ensure_future(p.handle_tcp(r, w))
                    await asyncio.sleep(0.05)
                    self.write(routes={"127.0.0.7": None})
                    p.stale = True                              # соединение TCP открыто давно, а вопрос по нему — уже после новых настроек
                    r.feed_data(struct.pack("!H", len(q)) + q)
                    r.feed_eof()
                    await t
            asyncio.run(go())
            self.assertEqual(seen, [{"127.0.0.5": None}, {"127.0.0.6": None}, {"127.0.0.7": None}])

    def test_read_once(self):
        with tempfile.TemporaryDirectory() as d:
            p = self.proxy(d)
            with mock.patch.object(p, "load", wraps=p.load) as f, mock.patch.object(p, "sync_listeners", mock.AsyncMock()) as ls:
                p.stale = True
                p.fresh()
                asyncio.run(p.reload(read=False))
                self.assertEqual((f.call_count, ls.await_count), (1, 1))
                asyncio.run(p.reload())
                self.assertEqual(f.call_count, 2)

    def test_a_broken_file_leaves_the_old_ones(self):
        with tempfile.TemporaryDirectory() as d:
            p = self.proxy(d)
            with open(self.conf, "w") as f:
                f.write("{")
            p.stale = True
            with mock.patch("builtins.print"):
                self.assertFalse(p.fresh())
            self.assertEqual(p.cfg["upstreams"], ["192.0.2.1"])

    def test_the_real_signal(self):
        """Настоящая программа: замерла (SIGSTOP), новые настройки и SIGHUP, вопрос, продолжает — отказ «Блокировать», а не прежний путь."""
        with tempfile.TemporaryDirectory() as d, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as cli:
            up.bind(("127.0.0.1", 0))
            up.settimeout(5)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.bind(("127.0.0.1", 0))
                port = s.getsockname()[1]
            kw = {"port": port, "upstreams": ["127.0.0.1"], "upstream_port": up.getsockname()[1]}
            self.conf = os.path.join(d, "dns.json")
            self.write(**kw)
            pr = subprocess.Popen([sys.executable, dnsproxy.__file__, self.conf], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            try:
                pr.stdout.readline()
                cli.connect(("127.0.0.1", port))
                cli.settimeout(5)
                for i in range(10):
                    pr.send_signal(signal.SIGSTOP)
                    self.write(**kw, routes={"127.0.0.1": None} if i % 2 == 0 else {})
                    pr.send_signal(signal.SIGHUP)
                    name = bytes([2]) + b"n%d" % i + b"\x04test\x00"
                    cli.send(struct.pack("!HHHHHH", i, 0x0100, 1, 0, 0, 0) + name + b"\x00\x01\x00\x01")
                    pr.send_signal(signal.SIGCONT)
                    if i % 2 == 0:
                        while (r := cli.recv(999))[:2] != struct.pack("!H", i):
                            pass                                        # отказ прежнему имени: сервер DNS теста молчит
                        self.assertEqual(r[3] & 15, dnsproxy.RC_REFUSED)
                    else:
                        while b"n%d" % i not in up.recv(999):           # и обратно: «Блокировать» сняли — имя идёт к серверу DNS
                            pass
            finally:
                pr.kill()
                pr.wait()
                pr.stdout.close()


class Port53Test(unittest.TestCase):
    """Ю2.10: режим хоста, порт 53 держит своя программа DNS владельца — клиентам он закрыт."""

    GP = {"rules": [], "default": "direct"}

    def text(self, **kw):
        return nftgen.generate(["awg0", "awgw0"], {}, [], self.GP, {}, None, dns_to={"awg0": "10.8.1.1", "awgw0": "10.8.2.1"}, **kw)

    def test_the_rules_are_closed_by_themselves(self):
        for kw in ({}, {"hold": True}):
            t = self.text(host_nft=True, **kw)
            self.assertIn("\tchain dns_on {\n\t}", t)
            i = t.index("chain c_dns_in {")
            body = t[i:t.index("}\n", t.index("reject with tcp reset", i))]
            self.assertIn("hook input", body)
            for p, how in (("udp", "reject"), ("tcp", "reject with tcp reset")):
                self.assertLess(body.index(f"{p} dport 53 jump dns_on"), body.index(f"{p} dport 53 {how}\n"))
        self.assertNotIn("dns_on", self.text())                 # режим контейнера: порт 53 — в сети маршрутизатора, соседей там нет
        self.assertNotIn("dns_on", nftgen.generate(["awg0"], {}, [], self.GP, {}, None, host_nft=True))     # «DNS на сервере» выключен

    def eng(self, holds, state=("10.8.1.1", "10.8.2.1")):
        e = Engine.__new__(Engine)
        e.dns = mock.Mock(proc=mock.Mock(poll=lambda: None))
        e.dns_state = {"state": "on", "listens": list(state)}
        e._dns_holds = mock.Mock(side_effect=list(holds))
        t, put = mock.Mock(kind="host"), []

        def ns(cmd, **kw):
            with open(cmd[-1]) as f:
                put.append(re.findall(r"daddr (\S+) accept", f.read()))
            return mock.Mock(returncode=0)
        t.ns = ns
        return e, t, put

    def gate(self, e, t, on=True, **kw):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(config, "DRY_RUN", False), mock.patch.object(engine_dns, "RUN_DIR", d):
            e._dns_gate(t, {"settings": {"panel_dns": on}}, **kw)

    def test_only_where_our_program_listens(self):
        both = ("10.8.1.1", "10.8.2.1")
        e, t, put = self.eng([both, both, ("10.8.1.1",), (), ()])
        for _ in range(5):
            self.gate(e, t)
        self.assertEqual(put, [list(both), ["10.8.1.1"], []])   # то же самое второй раз не ставится

    def test_the_new_program_is_awaited(self):
        e, t, put = self.eng([(), (), ("10.8.1.1",), ("10.8.1.1", "10.8.2.1")])
        e._dns_new = True
        self.gate(e, t)
        self.assertEqual(put, [["10.8.1.1", "10.8.2.1"]])
        e, t, put = self.eng([(), ()])
        self.gate(e, t)                                         # работает давно, а порт чужой — не ждать каждый проход
        self.assertEqual((put, e._dns_holds.call_count), ([[]], 1))

    def test_the_panel_stops(self):
        e, t, put = self.eng([("10.8.1.1", "10.8.2.1")])
        self.gate(e, t)
        self.gate(e, t, shut=True)
        self.assertEqual(put[-1], [])
        e = tr.eng()
        e.stop_ev, e.wake, e.traffic, e.lock = (mock.MagicMock() for _ in range(4))
        e.store = mock.Mock(snapshot=lambda: tr.st(on_stop="keep"))
        e.target, e.sni, said = mock.Mock(exists=True), None, []
        e.domain_rules_on = lambda st: False
        e._stop_all = mock.Mock()
        e._dns_gate = lambda t, st, shut: said.append(("gate", shut))
        e._stop_dns = lambda: said.append("stop")
        with mock.patch.object(config, "DRY_RUN", False):
            e.shutdown()
        self.assertEqual(said, [("gate", True), "stop"])        # закрыть — раньше, чем порт освободится

    def test_not_needed(self):
        for kind, on in (("router", True), ("host", False)):
            e, t, put = self.eng([])
            t.kind = kind
            self.gate(e, t, on=on)
            self.assertEqual((put, e._dns_put), ([], None))

    def test_no_table_yet(self):
        e, t, put = self.eng([(), ()])
        t.ns = mock.Mock(return_value=mock.Mock(returncode=1))
        self.gate(e, t)
        self.gate(e, t)
        self.assertEqual((t.ns.call_count, e._dns_put), (2, None))      # не встало — следующий проход повторит

    def test_the_new_rules_carry_it(self):
        from app.engine import share
        e = Engine.__new__(Engine)
        e._share_mu, e._dns_on = mock.MagicMock(), ("10.8.1.1",)
        e.share_plan = lambda st: ({}, {})
        e.share_rates = lambda plan: {}
        with tempfile.TemporaryDirectory() as d:
            for text, want in (("table ip awgr {\n\tchain dns_on {\n\t}\n}\n", 1), ("table ip awgr {\n}\n", 0)):
                with mock.patch.object(share.nftgen, "with_rates", lambda text, r: text):
                    e._put_rules(mock.Mock(), {}, f"{d}/r", text)
                with open(f"{d}/r") as f:
                    self.assertEqual(f.read().count("ip daddr 10.8.1.1 accept"), want)
                self.assertEqual(e._dns_put, ("10.8.1.1",))

    def test_whose_sockets(self):
        """Настоящие сокеты: порт держит этот процесс — адрес его; чужой процесс, только UDP или другой порт — нет."""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u, socket.socket() as s:
            u.bind(("127.0.0.7", 0))
            port = u.getsockname()[1]
            e = Engine.__new__(Engine)
            e.dns = HelperRT(mock.Mock(pid=os.getpid(), poll=lambda: None), "h", "x")
            with mock.patch.object(engine_dns, "DNS_PORT", port):
                self.assertEqual(e._dns_holds(), ())            # TCP не открыт
                s.bind(("127.0.0.7", port))
                s.listen()
                self.assertEqual(e._dns_holds(), ("127.0.0.7",))
                p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
                try:
                    e.dns = HelperRT(p, "h", "x")
                    self.assertEqual(e._dns_holds(), ())
                finally:
                    p.kill()
                    p.wait()
                self.assertEqual(e._dns_holds(), ())            # программы уже нет
            with mock.patch.object(engine_dns, "DNS_PORT", 1):
                e.dns = HelperRT(mock.Mock(pid=os.getpid(), poll=lambda: None), "h", "x")
                self.assertEqual(e._dns_holds(), ())

    def test_said_in_plain_words(self):
        e = Engine.__new__(Engine)
        e.dns_state = None
        e.event = mock.Mock()
        e._dns_retry = 0.0
        t = mock.Mock(key="h", pid=1)
        with tempfile.TemporaryDirectory() as d, mock.patch.object(engine_dns, "LOG_DIR", d), mock.patch.object(engine_dns, "DNS_CONF", d + "/c"), \
                mock.patch.object(engine_dns.time, "sleep"), \
                mock.patch.object(engine_dns.subprocess, "Popen", side_effect=lambda *a, stdout, **k: (
                    stdout.write("dnsproxy: listen 10.8.1.1:53: [Errno 98] Address already in use\n"), stdout.flush(), mock.Mock(poll=lambda: 1))[2]):
            e._run_dns(t, {}, {}, {"listen": "10.8.1.1"})
        m = e.dns_state["error"].p["detail"]
        self.assertEqual((m.key, m.p), ("srv.port_busy", {"port": 53}))


if __name__ == "__main__":
    unittest.main()

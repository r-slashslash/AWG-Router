"""1.27.0, этап 3.1, часть 6б — обратный выход, сторона B: сервер панели сам звонит клиенту (PR #71; журнал 2026-12-07 — один механизм у
любого клиента AmneziaWG и WireGuard). Здесь: одна проверка поля «адрес или имя и порт» (API, «Добавить клиента», копия), конфиг сервера —
Endpoint и PersistentKeepalive = 25 без перезапуска, имя разбирается в фоне и при смене адреса — новый Endpoint, снятое — строки прочь и
keepalive 0, конфиг клиента без Endpoint и с ListenPort — его и берёт панель A обратным выходом, данные «куда звонит и когда дозвонился»,
удаление клиента, прежний выпуск. Каждая защита проверена ломкой (скрипт вне репозитория).
python3 -m unittest tests.test_v127_s31m"""
import copy
import os
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import awgconf, awgserver, checks, lists, revexit, users  # noqa: E402
from app.engine import roads  # noqa: E402
from app.web import HTTPError  # noqa: E402

K1, K2, K3 = "a" * 42 + "A=", "b" * 42 + "E=", "c" * 42 + "I="
MASK = {"Jc": "4", "Jmin": "40", "Jmax": "70", "S1": "50", "S2": "60", "H1": "11", "H2": "22", "H3": "33", "H4": "44"}


def err(fn, *a, **kw):
    try:
        fn(*a, **kw)
    except HTTPError as e:
        return e
    raise AssertionError("no refusal")


# ======================================================================= одна проверка
class CheckTest(unittest.TestCase):
    def test_kept_as_one_form(self):
        self.assertEqual(checks.dial("203.0.113.7:51936"), "203.0.113.7:51936")
        self.assertEqual(checks.dial(" home.example.net:4500 "), "home.example.net:4500")
        self.assertEqual(checks.dial("[2001:db8::7]:51936"), "[2001:db8::7]:51936")
        self.assertEqual(checks.dial("203.0.113.7:051936"[:-1]), "203.0.113.7:5193")      # порт — числом
        for v in (None, ""):
            self.assertEqual(checks.dial(v), "")

    def test_port_is_needed_and_nowhere_is_refused(self):
        """Порт клиент слушает (ListenPort его конфига): без него звонить некуда; 0.0.0.0 и групповой адрес — «никуда»."""
        for v in ("203.0.113.7", "home.example.net", "[2001:db8::7]", "2001:db8::7", "203.0.113.7:0", "203.0.113.7:65536",
                  "0.0.0.0:51936", "224.0.0.9:51936", "[::]:51936", "a.example:1:2", "a b:1", "a.example:1\nPostUp = x",
                  "203.0.113.7:51936/32", 51936, ["203.0.113.7:51936"], "[fe80::1%eth0]:51936", "-x.example:1"):
            self.assertEqual(err(checks.dial, v).detail.key, "cl.bad_dial", v)

    def test_ipv6_where_it_does_not_work(self):
        """Правило «готово к IPv6»: где IPv6 не работает (режим контейнера, хост без публичного IPv6) — отказ у поля, а не звонок в
        никуда; имя проверяется по виду (куда звонить — решает разбор)."""
        self.assertEqual(err(checks.dial, "[2001:db8::7]:51936", False).detail.key, "srv.dns_v6")
        self.assertEqual(checks.dial("203.0.113.7:51936", False), "203.0.113.7:51936")
        self.assertEqual(checks.dial("home.example.net:1", False), "home.example.net:1")


# ======================================================================= конфиг клиента = обратный выход A
class ClientConfTest(unittest.TestCase):
    def sc(self, masked=True):
        sc = awgserver.new_server(K1, 51820, "10.8.1.0/24", MASK if masked else {}, amnezia_style=True)
        sc.peers.append(awgserver.Peer(K2, "", "10.8.1.7/32"))
        return sc

    def conf(self, masked=True, listen=51936):
        sc = self.sc(masked)
        prof = awgserver.ClientProfile(host="203.0.113.5", port=51820, server_pub=K3, dns=["10.8.1.0"], keepalive="25")
        return awgserver.client_conf(sc, prof, sc.peers[0], K1, None, listen)

    def test_no_endpoint_and_its_port(self):
        c = self.conf()
        self.assertNotIn("Endpoint", c)
        iface, peer = c.split("[Peer]")
        self.assertIn("ListenPort = 51936\n", iface)
        self.assertIn("PersistentKeepalive = 25\n", peer)
        self.assertIn("AllowedIPs = 0.0.0.0/0, ::/0\n", peer)
        self.assertIn("S1 = 50\n", iface)                  # маскировка сервера B — у A та же
        plain = self.conf(listen=0)
        self.assertIn("Endpoint = 203.0.113.5:51820\n", plain)        # обычный клиент — как был, строка в строку
        self.assertNotIn("ListenPort", plain)

    def test_panel_a_takes_it_as_a_reverse_exit(self):
        """Конфиг, который выдаёт B, панель A берёт как есть обратным выходом (PR #71): AmneziaWG — с маскировкой, без неё — обычный
        WireGuard (WireGuard ядра у A)."""
        for masked in (True, False):
            pc = awgconf.parse_upstream(self.conf(masked))
            self.assertEqual((pc.kind, pc.listen_port, pc.endpoint, pc.plain), ("awg", 51936, "", not masked), masked)
            self.assertEqual(revexit.listen_port({"config": self.conf(masked)}), 51936)


# ======================================================================= панель целиком (демо)
class PanelTest(unittest.TestCase):
    """Через таблицу маршрутов панели (подводный камень 57): поле, конфиг сервера, проход, конфиг клиента, данные, удаление."""

    def setUp(self):
        from app import panel
        from app.api import backup, clients, state
        self.panel, self.clients, self.state, self.backup = panel, clients, state, backup
        self.e = panel.engine
        with mock.patch.object(lists, "_fetch", side_effect=OSError("offline")):
            self.e.reconcile()
        self.t = self.e.target
        conf0 = self.t.read_file(self.t.conf_path)
        dial0 = copy.deepcopy(panel.store.snapshot().get("dial") or {})
        self.addCleanup(lambda: (self.t.write_file(self.t.conf_path, conf0),
                                 panel.store.mutate(lambda st: st.update(dial=dial0))))
        self.ips = {"home.example.net": ["198.51.100.4"]}
        self.now = [1000.0]
        for p in (mock.patch.object(self.e, "trigger"),
                  mock.patch.object(awgconf, "resolve_host", side_effect=lambda h, *a: self.ips[h][0]),
                  mock.patch.object(roads, "clock", side_effect=lambda: self.now[0]),
                  mock.patch.object(roads, "threading", types.SimpleNamespace(Thread=Sync))):
            p.start()
            self.addCleanup(p.stop)
        self.e.__dict__.pop("_ep_ip", None)
        self.e.__dict__.pop("_ep_asked", None)
        # у демо-клиентов конфига нет (закрытого ключа): свои два
        self.pk, self.other = (self.route("POST", "/api/users", {"name": n})["public_key"] for n in ("dial-b", "dial-other"))
        for pk in (self.pk, self.other):
            self.addCleanup(self.e.srv.delete_client, pk)

    def route(self, method, path, body):
        got = [(f, x) for m, rx, f in self.panel.app.routes if m == method and (x := rx.match(path))]
        self.assertTrue(got, path)
        f, x = got[0]
        try:
            return f(type("R", (), {"json": lambda s, *a: body})(), *x.groups())
        except HTTPError as e:
            return e

    def peer(self, pk=None):
        return awgserver.parse(self.t.read_file(self.t.conf_path)).peer(pk or self.pk)

    def passes(self):
        with mock.patch.object(lists, "_fetch", side_effect=OSError("offline")):
            self.e.reconcile()

    def test_address_goes_to_the_server_without_a_restart(self):
        self.t.log.clear()
        got = self.route("PUT", f"/api/dial/{self.pk}", {"dial": "203.0.113.9:51936"})
        self.assertEqual(got, {"ok": True, "dial": "203.0.113.9:51936"})
        self.assertEqual(self.panel.store.snapshot()["dial"][self.pk], "203.0.113.9:51936")
        self.assertEqual(self.peer().extra, [("Endpoint", "203.0.113.9:51936"), ("PersistentKeepalive", "25")])
        cmds = list(self.t.log)
        self.assertTrue(any(" syncconf " in c for c in cmds), cmds)
        self.assertFalse([c for c in cmds if "restart" in c], cmds)
        self.assertEqual(self.peer(self.other).extra, [])          # другие клиенты — как были
        # конфиг клиента: ListenPort вписанного порта, Endpoint нет, ссылки vpn:// нет (приложение AmneziaVPN такой не берёт)
        c = self.e.srv.client_config(self.pk)
        self.assertIn("ListenPort = 51936\n", c["conf"])
        self.assertNotIn("Endpoint", c["conf"])
        self.assertEqual((c["link"], c["warn_host"]), (None, False))
        self.assertIn("Endpoint", self.e.srv.client_config(self.other)["conf"])

    def test_a_pass_writes_nothing_when_all_is_in_place(self):
        self.route("PUT", f"/api/dial/{self.pk}", {"dial": "203.0.113.9:51936"})
        with mock.patch.object(users.ServerManager, "_write") as w:
            self.passes()
            self.e.srv.sync_dials(self.panel.store.snapshot())
        w.assert_not_called()

    def test_nobody_dialled_nothing_is_read(self):
        """Записей нет — проход конфиг ради этого не читает (у всех, кто этим не пользуется, всё как было)."""
        self.panel.store.mutate(lambda st: st.update(dial={}))
        with mock.patch.object(users.ServerManager, "sync_dials") as d:
            self.passes()
        d.assert_not_called()
        with mock.patch.object(users.ServerManager, "_servers") as srv:
            self.e.srv.sync_dials({"dial": {}})
        srv.assert_not_called()

    def test_after_a_restart_the_name_does_not_resolve(self):
        """Панель перезапустили, а имя сейчас не разбирается (DNS лежит): прежний Endpoint остаётся — сервер звонит туда же."""
        self.route("PUT", f"/api/dial/{self.pk}", {"dial": "home.example.net:4500"})
        self.passes()
        self.assertEqual(dict(self.peer().extra)["Endpoint"], "198.51.100.4:4500")
        self.e.__dict__.pop("_ep_ip", None)
        self.e.__dict__.pop("_ep_asked", None)
        self.ips = {"home.example.net": []}

        def none(h, *a):
            raise awgconf.ConfigError(awgconf.Msg("cfg.endpoint_resolve", host=h))
        with mock.patch.object(awgconf, "resolve_host", side_effect=none):
            self.passes()
        self.assertEqual(self.peer().extra, [("Endpoint", "198.51.100.4:4500"), ("PersistentKeepalive", "25")])

    def test_a_new_answer_wakes_a_pass(self):
        """Адрес имени сменился — проход сразу (он перепишет конфиг), тот же ответ — нет; дорога выхода (wake=False) — как была."""
        self.e.trigger.reset_mock()
        self.assertEqual(self.e.name_ip("home.example.net"), "198.51.100.4")
        self.assertEqual(self.e.trigger.call_count, 1)
        self.now[0] += 61
        self.e.name_ip("home.example.net")
        self.assertEqual(self.e.trigger.call_count, 1)
        self.ips["home.example.net"] = ["198.51.100.5"]
        self.now[0] += 61
        self.assertEqual(self.e.name_ip("home.example.net", wake=False), "198.51.100.5")
        self.assertEqual(self.e.trigger.call_count, 1)
        self.ips["home.example.net"] = ["198.51.100.6"]
        self.now[0] += 61
        self.e.name_ip("home.example.net")
        self.assertEqual(self.e.trigger.call_count, 2)
        self.assertEqual(self.e.name_ip("203.0.113.1", ask=False), "203.0.113.1")

    def test_name_is_resolved_and_followed(self):
        """Имя (DDNS): пока не разобрано — Endpoint нет, keepalive уже есть; разобрано — адрес; адрес сменился у хостинга — через
        RERESOLVE_EVERY новый Endpoint (проход по ответу, а не через минуту)."""
        self.ips = {"home.example.net": []}

        def slow(h, *a):
            if not self.ips[h]:
                raise awgconf.ConfigError(awgconf.Msg("cfg.endpoint_resolve", host=h))
            return self.ips[h][0]
        with mock.patch.object(awgconf, "resolve_host", side_effect=slow):
            self.route("PUT", f"/api/dial/{self.pk}", {"dial": "home.example.net:4500"})
            self.assertEqual(self.peer().extra, [("PersistentKeepalive", "25")])
            self.ips["home.example.net"] = ["198.51.100.4"]
            self.now[0] += 61
            self.passes()
            self.assertEqual(self.peer().extra, [("Endpoint", "198.51.100.4:4500"), ("PersistentKeepalive", "25")])
            self.e.trigger.reset_mock()
            self.ips["home.example.net"] = ["198.51.100.5"]
            self.passes()                                          # ещё не время спрашивать
            self.assertEqual(dict(self.peer().extra)["Endpoint"], "198.51.100.4:4500")
            self.now[0] += 61
            self.passes()                                          # спросил: ответ другой — проход сразу
            self.assertTrue(self.e.trigger.called)
            self.passes()
            self.assertEqual(dict(self.peer().extra)["Endpoint"], "198.51.100.5:4500")
            view = next(r for r in self.state._state_view()["clients"] if r["public_key"] == self.pk)
            self.assertEqual({k: view["dial"][k] for k in ("to", "at")}, {"to": "home.example.net:4500", "at": "198.51.100.5:4500"})
            self.ips["home.example.net"] = []                     # имя пропало — прежний адрес остаётся, звонок идёт
            self.now[0] += 61
            self.passes()
            self.assertEqual(dict(self.peer().extra)["Endpoint"], "198.51.100.5:4500")

    def test_ipv6_answer_where_it_does_not_work(self):
        """Имя разобралось только в IPv6, а здесь IPv6 не работает (режим контейнера) — Endpoint не пишется: звонить некуда."""
        self.ips = {"home.example.net": ["2001:db8::4"]}
        with mock.patch.object(users.ServerManager, "dial_v6_ok", return_value=False):
            self.route("PUT", f"/api/dial/{self.pk}", {"dial": "home.example.net:4500"})
            self.passes()
            self.assertEqual(self.peer().extra, [("PersistentKeepalive", "25")])
        self.passes()                                              # режим хоста с IPv6 — звонит
        self.assertEqual(self.peer().extra[0], ("Endpoint", "[2001:db8::4]:4500"))

    def test_v6_ok(self):
        """IPv6 работает только в режиме хоста с публичным IPv6 (у сети Docker входа его нет)."""
        srv = self.e.srv
        with mock.patch.object(users.config, "DRY_RUN", False), mock.patch.object(users.hostnet, "global_ipv6") as g:
            for kind, v6, want in (("container", ["2001:db8::1"], False), ("host", [], False), ("host", ["2001:db8::1"], True)):
                g.return_value = v6
                with mock.patch.object(users, "server_of", return_value=types.SimpleNamespace(base_kind=kind, kind=kind)):
                    self.assertEqual(srv.dial_v6_ok(), want, (kind, v6))

    def test_data(self):
        self.route("PUT", f"/api/dial/{self.pk}", {"dial": "203.0.113.9:51936"})
        self.t.handshakes = getattr(self.t, "handshakes", {})
        rows = {r["public_key"]: r for r in self.state._state_view()["clients"]}
        self.assertEqual({k: rows[self.pk]["dial"][k] for k in ("to", "at")}, {"to": "203.0.113.9:51936", "at": "203.0.113.9:51936"})
        self.assertIn("called", rows[self.pk]["dial"])
        self.assertIsNone(rows[self.other]["dial"])

    def test_called_is_the_handshake(self):
        self.route("PUT", f"/api/dial/{self.pk}", {"dial": "203.0.113.9:51936"})
        c = {"public_key": self.pk, "live": {"handshake": 1766300000}}
        self.assertEqual(self.state._dial_view(self.panel.store.snapshot(), c)["called"], 1766300000)
        self.assertIsNone(self.state._dial_view(self.panel.store.snapshot(), {**c, "live": {"handshake": 0}})["called"])

    def test_a_lost_call_goes_back_to_the_address(self):
        """Стенд части 6в: имя сменилось, панель записала новый адрес, а ядро сервера увело его назад к прежнему (оттуда ещё шли пакеты
        клиента); прежнего не стало — сервер звонил туда без конца, а файл уже верный, и syncconf молчит. Теперь: рукопожатия нет
        дольше RekeyAfterTime + 70 и звонит не туда — адрес снова (`set … endpoint`), без записи и перезапуска. Рукопожатия идут —
        не трогаем (клиент на связи и с другого адреса); живого нет (клиент выключен, сервер не прочитан) — ничего."""
        self.route("PUT", f"/api/dial/{self.pk}", {"dial": "203.0.113.9:51936"})
        st, now, rows0 = self.panel.store.snapshot(), time.time(), self.e.clients
        self.addCleanup(setattr, self.e, "clients", rows0)
        want = f"awg set awg0 peer {self.pk} endpoint 203.0.113.9:51936"
        for live, rekey, call in (({"endpoint": "198.51.100.7:51936", "handshake": now - 191}, None, True),
                                  ({"endpoint": "198.51.100.7:51936", "handshake": now - 150}, None, False),
                                  ({"endpoint": "198.51.100.7:51936", "handshake": now - 191}, 300, False),
                                  ({"endpoint": "198.51.100.7:51936", "handshake": now - 371}, 300, True),
                                  ({"endpoint": "203.0.113.9:51936", "handshake": now - 900}, None, False),
                                  ({"endpoint": "198.51.100.7:51936", "handshake": 0}, None, True),
                                  ({"endpoint": None, "handshake": 0}, None, True),
                                  (None, None, False)):
            other = {"endpoint": "198.51.100.8:1", "handshake": now - 900 if live and live["handshake"] > now - 200 else now}
            self.e.clients = [{"public_key": self.other, "live": other}, {"public_key": self.pk, "live": live}]
            self.t.log.clear()
            with mock.patch.object(users.ServerManager, "_write") as w, \
                    mock.patch.object(awgserver.ServerConf, "params", return_value={"RekeyAfterTime": str(rekey)} if rekey else {}):
                self.e.srv.sync_dials(st)
            w.assert_not_called()
            self.assertEqual([c for c in self.t.log if " endpoint " in c], [want] if call else [], (live, rekey))
        self.assertEqual((awgconf.rekey_after({"RekeyAfterTime": "100-130"}), awgconf.rekey_after({}),
                          awgconf.rekey_after({"rekeyaftertime": "90"})), (130, 120, 90))
        conf = (f"[Interface]\nPrivateKey = {K1}\nAddress = 10.0.0.2/32\n" + "".join(f"{k} = {v}\n" for k, v in MASK.items())
                + f"RekeyAfterTime = 300\n\n[Peer]\nPublicKey = {K2}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.1:51820\n")
        self.assertEqual(awgconf.parse_upstream(conf).rekey_after, 300)         # сторона A (выход «лёг») берёт тот же разбор

    def test_taken_off(self):
        """Сняли — строки панели прочь, keepalive в работающем интерфейсе — 0 (syncconf его не снимает), запись — прочь после прохода."""
        self.route("PUT", f"/api/dial/{self.pk}", {"dial": "203.0.113.9:51936"})
        self.t.log.clear()
        self.assertEqual(self.route("PUT", f"/api/dial/{self.pk}", {"dial": ""}), {"ok": True, "dial": None})
        self.assertEqual(self.peer().extra, [])
        self.assertIn(f"awg set awg0 peer {self.pk} persistent-keepalive 0", self.t.log)
        self.assertNotIn(self.pk, self.panel.store.snapshot()["dial"])
        self.assertIn("Endpoint", self.e.srv.client_config(self.pk)["conf"])          # снова обычный конфиг
        self.t.log.clear()
        self.route("PUT", f"/api/dial/{self.pk}", {"dial": ""})                      # не было — ничего
        self.assertFalse([c for c in self.t.log if "syncconf" in c or "persistent-keepalive" in c])

    def test_taken_off_while_the_server_cannot_be_written(self):
        """Не записалось (сервер перезапускается) — снятое помнится, следующий проход уберёт строки."""
        self.route("PUT", f"/api/dial/{self.pk}", {"dial": "203.0.113.9:51936"})
        with mock.patch.object(users.ServerManager, "_write", side_effect=OSError("busy")):
            self.route("PUT", f"/api/dial/{self.pk}", {"dial": ""})
        self.assertEqual(self.panel.store.snapshot()["dial"][self.pk], "")
        self.assertIn("Endpoint", self.e.srv.client_config(self.pk)["conf"])          # конфиг клиента — уже обычный
        self.passes()
        self.assertEqual(self.peer().extra, [])
        self.assertNotIn(self.pk, self.panel.store.snapshot()["dial"])

    def test_hand_written_lines_of_others_stay(self):
        """Endpoint, вписанный человеком у другого клиента (как у автора PR #71), панель не трогает."""
        sc = awgserver.parse(self.t.read_file(self.t.conf_path))
        sc.peer(self.other).extra = [("Endpoint", "192.0.2.1:7"), ("PersistentKeepalive", "40")]
        self.t.write_file(self.t.conf_path, sc.render())
        self.route("PUT", f"/api/dial/{self.pk}", {"dial": "203.0.113.9:51936"})
        self.passes()
        self.route("PUT", f"/api/dial/{self.pk}", {"dial": ""})
        self.passes()
        self.assertEqual(self.peer(self.other).extra, [("Endpoint", "192.0.2.1:7"), ("PersistentKeepalive", "40")])

    def test_own_lines_of_this_client_become_the_panels(self):
        sc = awgserver.parse(self.t.read_file(self.t.conf_path))
        sc.peer(self.pk).extra = [("Endpoint", "192.0.2.1:7"), ("PersistentKeepalive", "40")]
        self.t.write_file(self.t.conf_path, sc.render())
        self.route("PUT", f"/api/dial/{self.pk}", {"dial": "203.0.113.9:51936"})
        self.assertEqual(self.peer().extra, [("Endpoint", "203.0.113.9:51936"), ("PersistentKeepalive", "25")])

    def test_disabled_client_keeps_them_on_disk(self):
        self.e.srv.update_client(self.pk, enabled=False)
        self.addCleanup(self.e.srv.update_client, self.pk, enabled=True)
        self.route("PUT", f"/api/dial/{self.pk}", {"dial": "203.0.113.9:51936"})
        p = self.peer()
        self.assertEqual((p.enabled, p.extra), (False, [("Endpoint", "203.0.113.9:51936"), ("PersistentKeepalive", "25")]))
        self.e.srv.update_client(self.pk, enabled=True)
        self.assertEqual(self.peer().extra[0], ("Endpoint", "203.0.113.9:51936"))

    def test_refusals_at_the_field(self):
        e = self.route("PUT", f"/api/dial/{self.pk}", {"dial": "203.0.113.9"})
        self.assertEqual((e.code, e.detail.key, e.field), (400, "cl.bad_dial", "dial"))
        with mock.patch.object(users.ServerManager, "dial_v6_ok", return_value=False):
            e = self.route("PUT", f"/api/dial/{self.pk}", {"dial": "[2001:db8::9]:51936"})
        self.assertEqual((e.detail.key, e.field), ("srv.dns_v6", "dial"))
        self.assertEqual(self.route("PUT", "/api/dial/" + K3, {"dial": "203.0.113.9:1"}).code, 404)
        socks = [{**self.e.clients[0], "public_key": K3, "proto": "socks"}]
        with mock.patch.object(self.e, "clients", self.e.clients + socks):
            e = self.route("PUT", "/api/dial/" + K3, {"dial": "203.0.113.9:1"})
        self.assertEqual((e.detail.key, e.field), ("err.bad_value", "dial"))
        self.assertNotIn(self.pk, self.panel.store.snapshot()["dial"])
        self.assertEqual(self.peer().extra, [])

    def test_new_client_with_it(self):
        n = len(self.e.clients)
        e = self.route("POST", "/api/users", {"name": "home", "dial": "nowhere"})
        self.assertEqual((e.detail.key, e.field), ("cl.bad_dial", "dial"))
        self.passes()
        self.assertEqual(len(self.e.clients), n)                    # отказ — без клиента
        e = self.route("POST", "/api/users", {"name": "s", "proto": "socks", "dial": "203.0.113.9:1"})
        self.assertEqual((e.detail.key, e.field), ("err.bad_value", "dial"))
        pk = self.route("POST", "/api/users", {"name": "home", "dial": "203.0.113.9:4500"})["public_key"]
        self.addCleanup(self.e.srv.delete_client, pk)
        self.assertEqual(self.peer(pk).extra, [("Endpoint", "203.0.113.9:4500"), ("PersistentKeepalive", "25")])
        self.assertIn("ListenPort = 4500\n", self.e.srv.client_config(pk)["conf"])

    def test_deleted_client_is_forgotten(self):
        pk = self.route("POST", "/api/users", {"name": "gone", "dial": "203.0.113.9:4500"})["public_key"]
        self.e.srv.delete_client(pk)
        self.assertNotIn(pk, self.panel.store.snapshot()["dial"])

    def test_backup_round_trip_and_refusal(self):
        self.route("PUT", f"/api/dial/{self.pk}", {"dial": "home.example.net:4500"})
        self.panel.store.mutate(lambda st: st["dial"].__setitem__(self.other, ""))     # снятое, ещё не убранное — копии не нужно
        b = self.backup.make_backup()
        self.assertEqual(b["state"]["dial"], {self.pk: "home.example.net:4500", self.other: ""})
        # остальное состояние общей панели — чужое (списки доменов других тестов без текста): копия — из одного поля
        got = self.backup.clean_backup_state({"dial": b["state"]["dial"]})
        self.assertEqual(got["dial"], {self.pk: "home.example.net:4500"})
        bad = {"dial": dict(b["state"]["dial"])}
        bad["dial"][self.pk] = "home.example.net"
        e = err(self.backup.clean_backup_state, bad)
        self.assertEqual((e.detail.key, e.detail.p.get("field")), ("err.backup_field", f"dial.{self.pk[:12]}"))
        bad["dial"] = ["x"]
        self.assertEqual(err(self.backup.clean_backup_state, bad).detail.p.get("field"), "dial")


class Sync:
    """Поток разбора имени — сразу, в том же потоке (ответ виден следующему взгляду, как у настоящего)."""

    def __init__(self, target=None, name=None, daemon=None, args=(), kwargs=None):
        self.f, self.a, self.kw = target, args, kwargs or {}

    def start(self):
        self.f(*self.a, **self.kw)

    def join(self, *a):
        pass


if __name__ == "__main__":
    unittest.main()

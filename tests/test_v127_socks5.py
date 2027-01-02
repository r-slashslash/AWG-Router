"""1.27.0, этап 2.4, часть 4: всё о сервере SOCKS5, что не на вкладке (вкладка — часть 4б, копии — часть 4в). Поля его набора
через `PUT /api/server` (Р26): адреса, «видят контейнеры Docker», ограничение скорости и «Принимать подключения» (Р27, С27) —
одна проверка на все протоколы (_section_patch); порт TCP и UDP (одна проверка портов — wginput.port_problem по занятым TCP и
UDP, и пробой самих сокетов) и подсеть (меняется и при пользователях: их адреса — с тем же номером в новой подсети). Первый
слой «Принимать подключения» — файрвол хоста (socksbox.fw_*: таблица inet awgr_sport и правила INPUT с пометкой): одна «Из
локальной сети» — снаружи порт молчит; порт программе — только при стоящем файрволе; выключатель, откат и удаление его
убирают. Свои логин и пароль (С28: одна проверка — checks.socks_login / socks_password), при одной «Из локальной сети» —
ссылки с 127.0.0.1 (Р28). Каждая защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне
репозитория)."""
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

from app import awgserver, checks, config, protos, socksbox, socksinput, system, users  # noqa: E402
from app.i18n import Msg  # noqa: E402
from app.web import HTTPError  # noqa: E402

import test_v127_router as tr  # noqa: E402

NET = "10.8.3.0/24"
SCONF = "[Interface]\nAddress = 10.8.3.1/24\nListenPort = 4777\n"
LOCAL = {"internet": False, "local": True}
INET = {"internet": True, "local": False}
BOTH = {"internet": True, "local": True}
ROOT_ONLY = os.geteuid() == 0 and shutil.which("unshare") and shutil.which("nft")


class Req:
    def __init__(self, body):
        self.body = body

    def json(self, limit=None):
        return self.body


def peer(pid, ip, login, pw="p" * 20, enabled=True):
    p = awgserver.Peer(pid, "", f"{ip}/32", enabled=enabled)
    p.extra = [("Login", login), ("Password", pw)]
    return p


# ============================================================================================ проверки полей
class AcceptCheckTest(unittest.TestCase):
    """«Принимать подключения» (Р27): обе сняты — «Отметьте хотя бы одно.»; без записи — обе; запись «ни одной» из файла
    — тоже обе (иначе прокси молча закрылся бы всем)."""

    def test_check(self):
        self.assertEqual(users.check_socks_accept({"internet": False}), LOCAL)
        self.assertEqual(users.check_socks_accept({}), BOTH)
        for bad, key in (({"internet": False, "local": False}, "srv.socks_accept_none"), ({"x": True}, "srv.bad_accept"),
                         ("both", "srv.bad_accept"), ({"internet": "no"}, None)):
            with self.assertRaises(users.UserError, msg=bad) as c:
                users.check_socks_accept(bad)
            if key:
                self.assertEqual(c.exception.msg.key, key)

    def test_read(self):
        st = lambda a: {"settings": {"socks": {"accept": a}}}  # noqa: E731
        self.assertEqual(protos.socks_accept({"settings": {}}), BOTH)
        self.assertEqual(protos.socks_accept(st(LOCAL)), LOCAL)
        self.assertEqual(protos.socks_accept(st({"internet": False, "local": False})), BOTH)
        self.assertEqual(protos.socks_accept(st("garbage")), BOTH)
        self.assertEqual(protos.socks_accept(st({"local": "no"})), BOTH)

    def test_field_of_its_set_only(self):
        """«Принимать подключения» — только у SOCKS5 (protos.FIELDS): в блоке AmneziaWG поле не пишется."""
        sm = users.ServerManager(mock.Mock())
        self.assertEqual(sm._section_patch("awg", {"accept": {"internet": False}}, {"settings": {}}), {})
        self.assertEqual(sm._section_patch("socks", {"accept": {"internet": False}}, {"settings": {}}),
                         {"accept": LOCAL})


class LoginCheckTest(unittest.TestCase):
    """С28: логин — латиница, цифры, «.», «_», «-», до 32 знаков; пароль руками — 8–64 видимых знака ASCII без пробелов."""

    def test_login(self):
        for ok in ("a", "bot.server_1-2", "x" * 32):
            self.assertEqual(checks.socks_login(ok), ok)
        for bad in ("", "x" * 33, "a b", "логин", "a\n", "a:b", "a@b", None, 5):
            with self.assertRaises(HTTPError, msg=repr(bad)):
                checks.socks_login(bad)

    def test_password(self):
        for ok in ("12345678", "Aa1!@#$%^&*()_+{}|:<>?", "x" * 64):
            self.assertEqual(checks.socks_password(ok), ok)
        for bad in ("1234567", "x" * 65, "pass word", "пароль-кириллицей", "abcdefgh\n", "abcdefgh\tx", None, 12345678):
            with self.assertRaises(HTTPError, msg=repr(bad)):
                checks.socks_password(bad)

    def test_password_survives_the_file(self):
        """Пароль со знаками (#, =, ;) переживает файл панели: строка Password = … читается обратно как была."""
        sc = awgserver.parse(SCONF)
        pid, _, _ = socksbox.add_user(sc, "own.login", "#a=b;c#")
        back = awgserver.parse(sc.render())
        self.assertEqual(socksbox.login_of(back.peer(pid)), ("own.login", "#a=b;c#"))


# ============================================================================================ подсеть и порт
class RenumberTest(unittest.TestCase):
    """Р26, С24: подсеть меняется и при пользователях — каждый (и выключенный) получает адрес с тем же номером, если он
    есть в новой подсети, иначе — первый свободный; первый адрес — «сервера», его не получает никто."""

    def conf(self, ips):
        sc = awgserver.parse(SCONF)
        sc.peers = [peer(f"id{i}", ip, f"u{i}", enabled=i != 1) for i, ip in enumerate(ips)]
        return sc

    def test_same_numbers(self):
        sc = self.conf(["10.8.3.2", "10.8.3.7", "10.8.3.200"])
        socksbox.renumber(sc, "10.9.0.0/24")
        self.assertEqual(sc.get("Address"), "10.9.0.1/24")
        self.assertEqual([p.ip for p in sc.peers], ["10.9.0.2", "10.9.0.7", "10.9.0.200"])
        self.assertFalse(sc.peers[1].enabled)

    def test_smaller(self):
        sc = self.conf(["10.8.3.2", "10.8.3.200", "10.8.3.3"])
        socksbox.renumber(sc, "10.9.0.0/29")
        self.assertEqual([p.ip for p in sc.peers], ["10.9.0.2", "10.9.0.4", "10.9.0.3"])
        self.assertNotIn("10.9.0.1", [p.ip for p in sc.peers])

    def test_does_not_fit(self):
        sc = self.conf([f"10.8.3.{i}" for i in range(2, 9)])
        with self.assertRaises(awgserver.ServerConfError) as c:
            socksbox.renumber(sc, "10.9.0.0/29")
        self.assertEqual(c.exception.msg.key, "srv.socks_subnet_small")
        self.assertEqual(socksbox.capacity("10.9.0.0/29"), 5)

    def test_set_server(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with mock.patch.object(config, "HOST_ROOT", ""):
            sc = self.conf(["10.8.3.5"])
            with open(os.path.join(d, socksbox.CONF_NAME), "w") as f:
                f.write(sc.render())
            os.makedirs(socksbox.run_dir(d))
            open(socksbox.guard_path(d), "w").close()
            old = socksbox.set_server(d, port=5000)
            self.assertIn("ListenPort = 4777", old)
            self.assertTrue(os.path.exists(socksbox.guard_path(d)))           # только порт — страж тот же
            socksbox.set_server(d, net="10.9.0.0/24")
            got = socksbox.read_conf(d)
            self.assertEqual((got.port, got.peers[0].ip), (5000, "10.9.0.5"))
            self.assertFalse(os.path.exists(socksbox.guard_path(d)))          # страж прежней подсети — прочь


class Base(unittest.TestCase):
    """Движок демо-панели, цель — «маршрутизатор» (kind router) с входом SOCKS5 на временной папке."""

    @classmethod
    def setUpClass(cls):
        from app import panel
        from app.api import server
        cls.panel, cls.server = panel, server

    def setUp(self):
        e = self.panel.engine
        if e.target is None:
            e.target = e._fake
        self.e = e
        self.hd = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.hd)
        with open(os.path.join(self.hd, socksbox.CONF_NAME), "w") as f:
            f.write(SCONF)
        with open(os.path.join(self.hd, socksbox.TABLE_NAME), "w") as f:
            f.write("[]")
        self.t = mock.Mock(kind="router", exists=True, socks=None, socks_net=NET, link={})
        self.t.read_file.return_value = "[Interface]\nAddress = 10.8.1.0/24\nListenPort = 51820\n"
        for p in (mock.patch.object(config, "HOST_ROOT", ""), mock.patch.object(config, "SOCKS_HOST_DIR", self.hd),
                  mock.patch.object(self.e, "target", self.t), mock.patch.object(self.e, "trigger"),
                  mock.patch.object(self.e, "_sync_socks_input", create=True),
                  mock.patch.object(users, "server_of", side_effect=lambda t, p="awg": t if p == "awg" else None),
                  mock.patch("app.wginput.udp_ports_in_use", return_value=set()),
                  mock.patch("app.wginput.read_conf", return_value=None),
                  mock.patch("app.wginput.target_subnet", return_value="10.8.2.0/24"),
                  mock.patch.object(socksbox, "tcp_ports_in_use", return_value={8443}),
                  mock.patch.object(socksbox, "port_free", return_value=True),
                  mock.patch.object(socksbox, "exists", return_value=True),
                  mock.patch.object(socksbox, "recreate"),
                  mock.patch.object(socksbox, "local_hosts", return_value=["127.0.0.1", "10.0.0.5"]),
                  mock.patch.object(system, "awg_held_ports", return_value=[]),
                  mock.patch.object(system, "awg_held_nets", return_value=[])):
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(self.e, "event")
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(self.e.store.mutate, lambda st: st["settings"].pop("socks", None))

    def put(self, body):
        return self.server.put_server(Req(body))

    def err(self, body):
        with self.assertRaises(HTTPError, msg=body) as c:
            self.put(body)
        return c.exception


class PortTest(Base):
    def test_changed(self):
        res = self.put({"socks": {"port": 5000}})
        self.assertEqual(socksbox.read_conf(self.hd).port, 5000)
        self.assertTrue(res["configs"])                                   # клиентам — новые ссылки
        self.e._sync_socks_input.assert_called_once()                     # сразу: файрвол нового порта
        self.assertEqual([c.args[1].key for c in self.e.event.call_args_list], ["ev.socks_port"])

    def test_tcp_busy_too(self):
        """Порт SOCKS5 — TCP и UDP: занятый программой по TCP (8443) — ошибка у поля, как занятый по UDP."""
        e = self.err({"socks": {"port": 8443}})
        self.assertEqual((e.field, e.detail.key), ("socks.port", "srv.port_busy"))
        self.assertEqual(socksbox.read_conf(self.hd).port, 4777)

    def test_other_protocols_port(self):
        e = self.err({"socks": {"port": 51820}})                           # порт AmneziaWG
        self.assertEqual(e.detail.key, "srv.port_busy")
        self.assertEqual(self.err({"socks": {"port": 53}}).detail.key, "srv.port_dns")
        self.assertEqual(self.err({"socks": {"port": "x"}}).detail.key, "srv.bad_port")

    def test_sockets_tried(self):
        """Порт свободен по спискам, но сокет не открывается (чужой сокет на одном адресе, гонка) — ошибка до записи."""
        socksbox.port_free.return_value = False
        e = self.err({"socks": {"port": 5000}})
        self.assertEqual((e.field, e.detail.key), ("socks.port", "srv.port_busy"))
        self.assertEqual(socksbox.read_conf(self.hd).port, 4777)

    def test_same_port_nothing(self):
        res = self.put({"socks": {"port": 4777}})
        self.assertFalse(res["configs"])
        self.e.event.assert_not_called()

    def test_no_server_yet(self):
        os.unlink(os.path.join(self.hd, socksbox.CONF_NAME))
        self.assertEqual(self.err({"socks": {"port": 5000}}).field, "socks.port")
        self.assertEqual(self.err({"socks": {"address": "10.9.0.0/24"}}).field, "socks.address")


class SubnetTest(Base):
    def users(self, n):
        sc = awgserver.parse(SCONF)
        for _ in range(n):
            socksbox.add_user(sc)
        with open(os.path.join(self.hd, socksbox.CONF_NAME), "w") as f:
            f.write(sc.render())

    def test_changed_with_users(self):
        self.users(3)
        self.put({"socks": {"address": "10.9.0.0/24"}})
        sc = socksbox.read_conf(self.hd)
        self.assertEqual((str(sc.network.network), [p.ip for p in sc.peers]),
                         ("10.9.0.0/24", ["10.9.0.2", "10.9.0.3", "10.9.0.4"]))
        socksbox.recreate.assert_called_once()                            # вход — заново: страж новой подсети
        self.assertEqual([c.args[1].key for c in self.e.event.call_args_list], ["ev.socks_subnet"])

    def test_too_small(self):
        """Не помещаются — ошибка до любого дела: файл тот же, вход не тронут, а в режиме хоста — и его кабель."""
        self.users(6)
        self.t.kind = "host"
        with mock.patch.object(socksbox, "host_down", return_value=[]) as hdn:
            e = self.err({"socks": {"address": "10.9.0.0/29"}})
        self.assertEqual((e.field, e.detail.key), ("socks.address", "srv.socks_subnet_small"))
        self.assertEqual(str(socksbox.read_conf(self.hd).network.network), NET)
        socksbox.recreate.assert_not_called()
        hdn.assert_not_called()

    def test_other_protocol_subnet(self):
        e = self.err({"socks": {"address": "10.8.2.0/24"}})                # подсеть WireGuard
        self.assertEqual((e.field, e.detail.key), ("socks.address", "srv.subnet_proto"))
        e = self.err({"socks": {"address": "10.8.1.0/25"}})                # подсеть AmneziaWG
        self.assertEqual(e.detail.key, "srv.subnet_proto")
        self.assertEqual(self.err({"socks": {"address": "10.9.0.0/30"}}).detail.key, "srv.bad_subnet")

    def test_host_mode_cable_first(self):
        """Режим хоста: кабель и пересылка прежней подсети — раньше, чем файл назовёт новую (host_down читает подсеть из
        файла: после записи прежняя подсеть осталась бы с NAT и маршрутом)."""
        self.t.kind = "host"
        seen = []
        with mock.patch.object(socksbox, "host_down",
                               side_effect=lambda *a: seen.append(str(socksbox.read_conf(self.hd).network.network)) or []):
            self.put({"socks": {"address": "10.9.0.0/24"}})
        self.assertEqual(seen, [NET])


class FieldsTest(Base):
    def test_accept(self):
        res = self.put({"socks": {"accept": {"internet": False, "local": True}}})
        self.assertEqual(res["socks"]["accept"], LOCAL)
        self.assertEqual(self.e.store.snapshot()["settings"]["socks"]["accept"], LOCAL)
        self.e._sync_socks_input.assert_called_once()                     # сразу: программа и файрвол
        self.put({"socks": {"accept": BOTH}})
        self.assertNotIn("accept", self.e.store.snapshot()["settings"]["socks"])   # обе — как без записи
        e = self.err({"socks": {"accept": {"internet": False, "local": False}}})
        self.assertEqual((e.field, e.detail.key), ("socks.accept", "srv.socks_accept_none"))

    def test_view_of_its_set(self):
        v = self.panel.engine.srv.socks_view()
        for k in ("client_mtu", "client_keepalive", "client_to_client", "keepalive_auto"):
            self.assertNotIn(k, v)
        for k in ("accept", "port", "address", "users", "running", "fails_day", "fail_addrs_day", "online",
                  "client_host", "extra_hosts", "out_hosts", "out_main", "docker_visible", "shaping"):
            self.assertIn(k, v)
        # адреса для своих программ — всегда (часть 4б): оранжевая строка «Порт закрыт снаружи…» видна, как только сняли «Из
        # интернета», ещё до сохранения
        self.assertEqual((v["port"], v["address"], v["local_hosts"]), (4777, NET, ["127.0.0.1", "10.0.0.5"]))
        self.put({"socks": {"accept": {"internet": False}}})
        self.assertEqual(self.panel.engine.srv.socks_view()["local_hosts"], ["127.0.0.1", "10.0.0.5"])

    def test_view_counts(self):
        srv = mock.Mock(hd=self.hd)
        with mock.patch.object(users, "server_of", side_effect=lambda t, p="awg": srv if p == "socks" else t), \
                mock.patch.object(socksbox, "control", return_value={
                    "tcp": [4777], "udp": [4777], "online": ["a", "b"], "fails_day": 214, "fail_addrs_day": 37}) as c:
            v = self.panel.engine.srv.socks_view()
        self.assertEqual((v["running"], v["listening"], v["online"], v["fails_day"], v["fail_addrs_day"]),
                         (True, True, 2, 214, 37))
        self.assertEqual(c.call_args.kwargs["timeout"], 2)                # вид не ждёт программу дольше пары секунд
        # программа отвечает числом (Ч3а.08); списком логинов — только прежний образ, пока его контейнер не пересоздан
        for got, want in (({"online": 3}, 3), ({"online": 0}, 0), ({"online": []}, 0), ({}, 0)):
            with mock.patch.object(users, "server_of", side_effect=lambda t, p="awg": srv if p == "socks" else t), \
                    mock.patch.object(socksbox, "control", return_value=got):
                self.assertEqual(self.panel.engine.srv.socks_view()["online"], want, got)

    def test_other_fields_and_questions(self):
        self.put({"socks": {"docker_visible": True, "shaping": {"down": 50}}})
        s = self.e.store.snapshot()["settings"]["socks"]
        self.assertEqual((s["docker_visible"], s["shaping"]), (True, {"down": 50.0}))
        e = self.err({"socks": {"shaping": {"down": "много"}}})
        self.assertEqual(e.field, "socks.shaping")

    def test_all_questions_before_any_write(self):
        """WireGuard, SOCKS5 и общий DNS одним «Сохранить»: вопросы всех — до первой записи; ответ «спросить» не меняет
        ничего."""
        with mock.patch.object(self.e.srv, "update_server", return_value={}) as us, \
                mock.patch.object(self.e.srv, "update_wg", return_value={}) as uw, \
                mock.patch.object(self.e.srv, "_addr_changes", return_value={"removed": ["x"]}):
            res = self.put({"socks": {"out_hosts": [], "on": True}, "wg": {"client_mtu": 1400},
                            "client_dns": ["1.1.1.1"], "confirm": False})
        self.assertIn("confirm", res)
        self.assertEqual([c.kwargs for c in us.call_args_list], [{"ask_only": True}])
        self.assertEqual([c.kwargs for c in uw.call_args_list], [{"ask_only": True}])
        self.assertFalse(protos.is_on(self.e.store.snapshot(), "socks"))


# ============================================================================================ файрвол порта
class FirewallTextTest(unittest.TestCase):
    """Первый слой «Принимать подключения» (С27): таблица и правила INPUT — по галочкам."""

    def test_both_no_table(self):
        self.assertIsNone(socksbox.fw_ruleset(7346, BOTH))
        r = socksbox.fw_rules(7346, BOTH)
        self.assertEqual(r["iptables"], [f"-p {p} --dport 7346 -m comment --comment awgr-socks-7346-all -j ACCEPT"
                                         for p in ("tcp", "udp")])

    def test_local_only(self):
        t = socksbox.fw_ruleset(7346, LOCAL)
        self.assertTrue(t.startswith("table inet awgr_sport\ndelete table inet awgr_sport\n"))   # одной транзакцией
        self.assertIn("meta l4proto { tcp, udp } th dport 7346 jump sport", t)
        body = t[t.index("chain sport"):]
        self.assertEqual([x.strip() for x in body.splitlines()[1:5]],
                         ["fib saddr type local accept", "ip saddr @local4 accept", "ip6 saddr @local6 accept", "drop"])
        for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "fc00::/7",
                  "fe80::/10", "::1/128"):
            self.assertIn(n, t)
        r = socksbox.fw_rules(7346, LOCAL)
        self.assertFalse([x for x in r["iptables"] + r["ip6tables"] if not x.startswith(("-i lo ", "-s "))])
        self.assertIn("-s fc00::/7 -p udp --dport 7346 -m comment --comment awgr-socks-7346-local -j ACCEPT",
                      r["ip6tables"])
        self.assertFalse([x for x in r["iptables"] if "127.0.0.0/8" in x])        # петля — правилом -i lo

    def test_internet_only(self):
        t = socksbox.fw_ruleset(7346, INET)
        body = t[t.index("chain sport"):]
        self.assertEqual([x.strip() for x in body.splitlines()[1:4]],
                         ["fib saddr type local drop", "ip saddr @local4 drop", "ip6 saddr @local6 drop"])
        self.assertNotIn("\t\tdrop\n", body)
        self.assertEqual(len(socksbox.fw_rules(7346, INET)["iptables"]), 2)

    def test_same_local_nets_as_the_program(self):
        """Один список «локальных» на оба слоя (С27): программа и файрвол не расходятся."""
        t = socksbox.fw_ruleset(1, LOCAL)
        for n in socksinput.LOCAL_NETS:
            self.assertIn(str(n), t)

    def test_sync_order_table_first(self):
        """Закрывающее — раньше открывающего: таблица, потом правила INPUT (снятая «Из интернета» закрывает порт раньше,
        чем правило INPUT перестанет пускать всех... и раньше, чем новое откроет его)."""
        seen = []
        with mock.patch.object(socksbox, "_nft_host", side_effect=lambda text: seen.append(("nft", text))):
            nat = mock.Mock(side_effect=lambda cmd, **kw: seen.append(("sh", cmd[-1])) or tr.cp("AWGR_FW_ADD\n"))
            socksbox.fw_sync(7346, LOCAL, native=nat)
        self.assertEqual([k for k, _ in seen], ["nft", "sh"])
        self.assertIn("drop", seen[0][1])
        with mock.patch.object(socksbox, "_nft_host", side_effect=lambda text: seen.append(("nft", text))):
            socksbox.fw_sync(7346, BOTH, native=nat)
        self.assertEqual(seen[-2][1], "table inet awgr_sport\ndelete table inet awgr_sport\n")   # обе — таблицы нет

    def test_nft_check_by_its_mark(self):
        with mock.patch.object(system, "run", return_value=tr.cp('… comment "awgr-socks-7346-local"\n')):
            self.assertTrue(socksbox.fw_nft_ok(7346, LOCAL))
            self.assertFalse(socksbox.fw_nft_ok(7347, LOCAL))             # другой порт — заново
            self.assertFalse(socksbox.fw_nft_ok(7346, INET))              # другой набор — заново
            self.assertFalse(socksbox.fw_nft_ok(7346, BOTH))              # обе: таблицы быть не должно
        with mock.patch.object(system, "run", return_value=tr.cp("", rc=1)):
            self.assertTrue(socksbox.fw_nft_ok(7346, BOTH))
            self.assertFalse(socksbox.fw_nft_ok(7346, LOCAL))             # стёрли (nft flush ruleset)


@unittest.skipUnless(ROOT_ONLY, "real nft in a namespace of its own: root")
class FirewallRealTest(unittest.TestCase):
    """Настоящий nft в своём сетевом пространстве (unshare -n): таблицу ядро принимает (fib в input), повтор ничего не меняет."""

    def test_table(self):
        """Места правил INPUT и правило человека — test_v127_ch5b.PlaceRealTest."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        steps = []
        for i, (port, acc) in enumerate(((7346, LOCAL), (7346, LOCAL), (7400, BOTH), (7400, INET))):
            with open(os.path.join(d, f"t{i}.nft"), "w") as f:
                f.write(socksbox.fw_ruleset(port, acc) or "table inet awgr_sport\ndelete table inet awgr_sport\n")
            steps.append(f"nft -f {d}/t{i}.nft; echo STEP; nft list chain inet awgr_sport input 2>/dev/null")
        out = subprocess.run(["unshare", "-n", "sh", "-c", "; ".join(steps)], capture_output=True, text=True, timeout=60)
        self.assertEqual(out.stderr, "")
        listing = out.stdout.split("STEP")[1:]
        self.assertEqual([x.count('comment "awgr-socks-') for x in listing], [1, 1, 0, 1])      # обе галочки — таблицы нет
        self.assertIn('comment "awgr-socks-7346-local"', listing[1])
        self.assertIn('comment "awgr-socks-7400-all"', listing[3])                              # одна «интернет» — есть

    KNOCK = """import json, socket, subprocess, sys
import sox_net, tun_net as tn
from app import socksbox
me, port = "203.0.113.1", 7346
sox_net.link_up("lo")
wan = tn.Tun("eth0", 1500, me + "/24")
sox_net.route(dev="eth0")
t = socket.create_server(("0.0.0.0", port))
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.bind(("0.0.0.0", port))
u.settimeout(0.2)
n = 40000
def knock(src):
    global n
    n += 1
    wan.put(tn.tcp(src, n, me, port))
    tcp = any(x.startswith(f"TCP {me}:{port}->{src}:{n}") for x in wan.got(0.3))
    wan.put(tn.udp(src, n, me, port, 5))
    try:
        return tcp, u.recvfrom(99)[1] == (src, n)
    except TimeoutError:
        return tcp, False
out = []
for acc in (None, {"internet": False, "local": True}, {"internet": True, "local": False}):
    if acc:
        subprocess.run(["nft", "-f", "-"], input=socksbox.fw_ruleset(port, acc), text=True, check=True)
    out.append([knock("198.51.100.9"), knock("192.168.7.7")])
print(json.dumps(out))
t.close(), u.close(), wan.close()
"""

    @unittest.skipUnless(os.path.exists("/dev/net/tun"), "/dev/net/tun")
    def test_who_gets_in(self):
        """Кого таблица пускает на самом деле: из интернета и из частной сети, TCP и UDP. «Ищется текст правила» — мало: таблица не
        на том крючке не закрывала ничего, а тесты были зелёными (Я13б.15)."""
        r = subprocess.run(["unshare", "-n", sys.executable, "-c", self.KNOCK], capture_output=True, text=True, timeout=60, cwd=ROOT,
                           env={**os.environ, "PYTHONPATH": f"{os.path.abspath(ROOT)}:{os.path.dirname(os.path.abspath(__file__))}"})
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        yes, no = [True, True], [False, False]
        self.assertEqual(json.loads(r.stdout), [[yes, yes], [no, yes], [yes, no]])       # таблицы нет; «только локальная»; «только интернет»


# ============================================================================================ проход
class PassFwTest(unittest.TestCase):
    """Движок: файрвол порта — по факту каждый проход (таблица), правила INPUT — при смене и раз в HOST_NAT_EVERY; порт
    программе — только при стоящем файрволе; выключили — прочь, но не каждый проход."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        with open(os.path.join(self.d, socksbox.CONF_NAME), "w") as f:
            f.write(SCONF)
        for p in (mock.patch.object(config, "HOST_ROOT", ""), mock.patch.object(config, "DRY_RUN", False),
                  mock.patch.object(config, "SOCKS_HOST_DIR", self.d)):
            p.start()
            self.addCleanup(p.stop)
        self.e = tr.eng()
        self.sync = mock.patch.object(socksbox, "fw_sync", return_value=["x"]).start()
        self.ok = mock.patch.object(socksbox, "fw_nft_ok", return_value=True).start()
        self.drop = mock.patch.object(socksbox, "fw_drop", return_value=[]).start()
        self.addCleanup(mock.patch.stopall)

    def st(self, acc=None):
        return tr.st(socks={"on": True, **({"accept": acc} if acc else {})})

    def test_key_and_fact(self):
        self.e._socks_fw(self.st(LOCAL), self.d)
        self.sync.assert_called_once_with(4777, LOCAL)
        self.assertTrue(self.e._socks_fw_ok)
        self.e._socks_fw(self.st(LOCAL), self.d)
        self.assertEqual(self.sync.call_count, 1)                         # то же и стоит — ничего
        self.ok.return_value = False
        self.e._socks_fw(self.st(LOCAL), self.d)
        self.assertEqual(self.sync.call_count, 2)                         # таблицу стёрли — заново
        self.ok.return_value = True
        self.e._socks_fw(self.st(BOTH), self.d)
        self.assertEqual(self.sync.call_args.args, (4777, BOTH))          # галочки сменились
        self.e._socks_fw_at = 0
        self.e._socks_fw(self.st(BOTH), self.d)
        self.assertEqual(self.sync.call_count, 4)                         # раз в HOST_NAT_EVERY — правила INPUT

    def test_failed_no_port(self):
        """Файрвол не встал — порт программе не передаётся, сказано один раз."""
        self.sync.side_effect = system.SysError(Msg("err.bad_value"))
        for _ in range(2):
            self.e._socks_fw(self.st(LOCAL), self.d)
        self.assertFalse(getattr(self.e, "_socks_fw_ok", False))
        self.assertEqual([c.args[1].key for c in self.e.event.call_args_list], ["ev.socks_fw_failed"])
        t = mock.Mock(kind="router", socks=mock.Mock(key="k", hd=self.d), socks_net=NET)
        self.e._socks_guarded, self.e.ruleset = "k", f"… {NET} …"
        with mock.patch.object(socksbox, "control") as ctl, mock.patch.object(socksbox, "hand_port") as hp:
            self.e._sync_socks_port(t)
            ctl.assert_not_called()
            hp.assert_not_called()
            self.e._socks_fw_ok = True
            ctl.return_value = {"tcp": [], "udp": [], "conf": socksbox.conf_sum(self.d)}
            self.e._sync_socks_port(t)
            hp.assert_called_once()

    def test_off_drops_once(self):
        t = tr.FakeRouter(tr.FakeSrv(own=True))
        with mock.patch.object(socksbox, "stop", return_value=False):
            for _ in range(3):
                self.e._sync_socks_input(t, tr.st())
        self.assertEqual(self.drop.call_count, 1)                         # один раз после запуска панели
        self.e._socks_fw_key = (4777, True, True)
        with mock.patch.object(socksbox, "stop", return_value=False):
            self.e._sync_socks_input(t, tr.st())
            self.e._sync_socks_input(t, tr.st())
        self.assertEqual(self.drop.call_count, 2)                         # этот запуск ставил — убрать, потом не трогать

    def test_off_after_the_stop(self):
        """Выключили: сначала программа с портом (stop), потом файрвол: при одной «Из локальной сети» таблица держит порт
        закрытым снаружи до того мига, когда его уже никто не слушает."""
        seen = []
        self.drop.side_effect = lambda *a: seen.append("fw") or []
        with mock.patch.object(socksbox, "stop", side_effect=lambda: seen.append("stop") or True):
            self.e._sync_socks_input(tr.FakeRouter(tr.FakeSrv(own=True)), tr.st())
        self.assertEqual(seen, ["stop", "fw"])

    def test_on_after_ensure(self):
        """Включён: файрвол — в том же проходе, что вход (до _sync_socks_port), с портом и галочками из файла и настроек."""
        t = tr.FakeRouter(tr.FakeSrv(own=True))
        srv = mock.Mock(key="k", hd=self.d)
        with mock.patch.object(socksbox, "ensure", return_value=(srv, NET, [])), \
                mock.patch("app.wginput.target_subnet", return_value=None), \
                mock.patch.object(system, "docker_nets", return_value=([], [])), \
                mock.patch.object(socksbox, "udp_free", return_value=True), \
                mock.patch("app.wginput.host_nets", return_value=[]):
            self.e._sync_socks_input(t, self.st(INET))
        self.sync.assert_called_once_with(4777, INET, udp=tuple(range(4778, 4786)))         # и запасные порты UDP (Ш2.01)
        self.drop.assert_not_called()


class RemoveTest(unittest.TestCase):
    """Откат, удаление, переход режима: файрвол порта уходит вместе со входом — после контейнера (прежняя версия о правилах
    с пометкой awgr-socks не знает)."""

    def test_after_the_container(self):
        seen = []
        with mock.patch.object(socksbox, "_inspect", return_value={"Mounts": []}), \
                mock.patch.object(socksbox, "recreate", side_effect=lambda: seen.append("container")), \
                mock.patch.object(socksbox, "fw_drop", side_effect=lambda n=None: seen.append("fw") or ["fw gone"]):
            done = socksbox.remove(host=False)
        self.assertEqual(seen, ["container", "fw"])
        self.assertIn("fw gone", done)

    def test_no_container_still_fw(self):
        with mock.patch.object(socksbox, "_inspect", return_value={}), \
                mock.patch.object(socksbox, "fw_drop", return_value=["fw gone"]) as fd:
            self.assertEqual(socksbox.remove(host=False), ["fw gone"])
        fd.assert_called_once()

    def test_drop_script_removes_every_port(self):
        """Убрать — все правила с пометкой (любой порт: прежний мог остаться от оборванной смены), больше ничего."""
        s = socksbox._fw_drop_script()
        self.assertNotIn("-I INPUT", s)
        self.assertIn('grep -- "--comment awgr-socks-" | sed "s/^-A /-D /"', s)
        self.assertNotIn("grep -v", s)


@unittest.skipUnless(shutil.which("bash"), "needs bash")
class ShellDownTest(unittest.TestCase):
    """Установщик (откат, удаление, «новая панель не запустилась», переход режима): socks_down убирает и файрвол порта —
    правила INPUT с пометкой (iptables и ip6tables) и таблицу, — оболочкой, без панели."""

    def test_socks_down(self):
        from test_v127_socks3 import sh_fn
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        b = os.path.join(tmp, "bin")
        os.makedirs(b)
        log = os.path.join(tmp, "log")
        fake_ipt = ('#!/bin/sh\necho "$(basename "$0") $*" >>"$LOG"\n[ "$1" = -C ] && exit 1\n'
                    'if [ "$1" = -S ]; then echo "-P INPUT ACCEPT"; '
                    'echo "-A INPUT -p tcp -m tcp --dport 7346 -m comment --comment awgr-socks-7346-all -j ACCEPT"; '
                    'echo "-A INPUT -p tcp -m tcp --dport 7346 -j ACCEPT"; fi\nexit 0\n')
        for n, text in (("docker", "#!/bin/sh\nexit 0\n"), ("ip", "#!/bin/sh\nexit 0\n"), ("iptables", fake_ipt),
                        ("ip6tables", fake_ipt), ("nft", '#!/bin/sh\necho "nft $*" >>"$LOG"\n')):
            with open(os.path.join(b, n), "w") as f:
                f.write(text)
            os.chmod(os.path.join(b, n), 0o755)
        r = subprocess.run(["bash", "-uo", "pipefail", "-c", f'DIR="{tmp}"\n' + sh_fn("socks_down") + "socks_down\n"],
                           env={**os.environ, "PATH": f"{b}:{os.environ['PATH']}", "LOG": log},
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(log) as f:
            ls = f.read().splitlines()
        for t in ("iptables", "ip6tables"):
            self.assertIn(f"{t} -D INPUT -p tcp -m tcp --dport 7346 -m comment --comment awgr-socks-7346-all -j ACCEPT",
                          ls)
            self.assertNotIn(f"{t} -D INPUT -p tcp -m tcp --dport 7346 -j ACCEPT", ls)       # правило человека
        self.assertIn("nft delete table inet awgr_sport", ls)


# ============================================================================================ логин, пароль, ссылки
class UsersTest(Base):
    def setUp(self):
        super().setUp()
        self.srv = system.SocksTarget(config.SOCKS_NAME, os.getpid(), self.hd, "s1")       # живой процесс
        self.t.socks, self.t.socks_files = self.srv, socksbox.files(self.hd)
        users.server_of.side_effect = lambda t, p="awg": self.srv if p == "socks" else t
        p = mock.patch.object(socksbox, "control", return_value={"ok": True})
        self.ctl = p.start()
        self.addCleanup(p.stop)
        socksbox.sync_program(self.hd, socksbox.program_config(self.hd, awgserver.parse(SCONF), ["10.8.3.1"], BOTH, []))
        self.mine = []
        self.addCleanup(self.forget)

    def forget(self):
        def fn(st):
            st["shares"] = {k: v for k, v in st.get("shares", {}).items() if v.get("pk") not in self.mine}
        self.e.store.mutate(fn)

    def add(self, **body):
        from app.api import clients
        res = clients.add_user(Req({"name": "bot", "proto": "socks", **body}))
        self.mine.append(res["public_key"])
        return res

    def test_own_login_and_password(self):
        res = self.add(login="bot.server", password="Secret-pass#1")
        self.assertEqual((res["login"], res["password"]), ("bot.server", "Secret-pass#1"))
        self.assertIn("user=bot.server", res["link"])
        p = socksbox.read_conf(self.hd).peer(res["public_key"])
        self.assertEqual(socksbox.login_of(p), ("bot.server", "Secret-pass#1"))

    def test_bad_and_taken(self):
        from app.api import clients
        self.add(login="taken")
        for body, field in (({"login": "a b"}, "login"), ({"password": "short"}, "password"),
                            ({"login": "taken"}, "login")):
            with self.assertRaises(HTTPError, msg=body) as c:
                clients.add_user(Req({"name": "x", "proto": "socks", **body}))
            self.assertEqual(c.exception.field, field)
        with self.assertRaises(HTTPError) as c:
            clients.add_user(Req({"name": "x", "proto": "awg", "login": "abc"}))          # логин — только у SOCKS5
        self.assertEqual(c.exception.field, "login")
        self.assertEqual(len(socksbox.read_conf(self.hd).peers), 1)

    def test_change_login_and_own_password(self):
        from app.api import clients
        pk = self.add(login="first")["public_key"]
        q = pk
        self.assertEqual(clients.socks_login(Req({"login": "second"}), q)["login"], "second")
        p = socksbox.read_conf(self.hd).peer(pk)
        self.assertEqual(socksbox.login_of(p)[0], "second")
        with open(os.path.join(socksbox.run_dir(self.hd), socksbox.INPUT_CONF)) as f:
            got = json.load(f)["users"]
        self.assertIn("second", got)                                       # программе — сразу, прежнего логина нет
        self.assertNotIn("first", got)
        self.assertTrue([c for c in self.ctl.call_args_list if c.args[1] == {"op": "reload"}])
        other = self.add(login="third")["public_key"]
        with self.assertRaises(HTTPError) as c:
            clients.socks_login(Req({"login": "third"}), q)
        self.assertEqual((c.exception.field, c.exception.detail.key), ("login", "err.socks_login_taken"))
        self.assertEqual(clients.socks_password(Req({"password": "Another#pass"}), q)["password"], "Another#pass")
        with self.assertRaises(HTTPError) as c:
            clients.socks_password(Req({"password": "x y z 1234"}), q)
        self.assertEqual(c.exception.field, "password")
        self.assertEqual(len(clients.socks_password(Req({}), other)["password"]), 20)

    def test_login_and_password_together(self):
        """Окно устройства шлёт оба одним запросом (этап 3.2, часть 6): отказан один — не сменилось ничего; приняты — одна запись файла и
        две строки журнала; те же самые — ни записи, ни строки."""
        from app.api import clients
        pk = self.add(login="first", password="Old-password#1")["public_key"]
        self.add(login="taken")
        now = lambda: socksbox.login_of(socksbox.read_conf(self.hd).peer(pk))  # noqa: E731
        with mock.patch.object(self.e.srv, "_write", wraps=self.e.srv._write) as wr, mock.patch.object(self.e, "event") as ev:
            for body, field in (({"login": "second", "password": "short"}, "password"), ({"login": "a b", "password": "New-password#1"}, "login"),
                                ({"login": "taken", "password": "New-password#1"}, "login"), ({"password": "New-password#1"}, "login"), ([], "login")):
                with self.assertRaises(HTTPError, msg=body) as c:
                    clients.socks_login(Req(body), pk)
                self.assertEqual((c.exception.field, now()), (field, ("first", "Old-password#1")), body)
            clients.socks_login(Req({"login": "first", "password": "Old-password#1"}), pk)
            self.assertEqual((wr.call_count, ev.call_count), (0, 0))
            got = clients.socks_login(Req({"login": "second", "password": "New-password#1"}), pk)
            self.assertEqual((got, now()), ({"login": "second", "password": "New-password#1"}, ("second", "New-password#1")))
            self.assertEqual((wr.call_count, [x.args[1].key for x in ev.call_args_list]), (1, ["ev.socks_login", "ev.socks_password"]))
            clients.socks_login(Req({"login": "second", "password": "Third-password#1"}), pk)       # один пароль
            self.assertEqual((now(), [x.args[1].key for x in ev.call_args_list][2:]), (("second", "Third-password#1"), ["ev.socks_password"]))

    def test_the_servers_own_refusal_is_said(self):
        """Сервер отказал технической строкой (включён только что, интерфейса ещё нет): 400 и эта строка, а не «Внутренняя ошибка:
        'str' object has no attribute 'key'»."""
        from app import system
        from app.api import clients
        why = "awg syncconf awg0: Unable to modify interface: No such device"
        for name, call in (("add_devices", lambda: clients.add_user(Req({"name": "x"}))),
                           ("socks_login", lambda: clients.socks_login(Req({"login": "second"}), "A" * 43 + "="))):
            with mock.patch.object(clients.engine.srv, name, side_effect=system.SysError(why)), self.assertRaises(HTTPError) as c:
                call()
            self.assertEqual((c.exception.code, str(c.exception.detail), c.exception.field), (400, why, None), name)

    def test_local_only_links(self):
        """Р28: одна «Из локальной сети» — снаружи порт молчит: ссылки с 127.0.0.1, адрес в локальной сети — в списке."""
        res = self.add()
        self.assertNotIn("127.0.0.1", res["link"])
        self.e.store.mutate(lambda st: protos.edit(st, "socks").update({"accept": LOCAL}))
        got = self.e.srv.client_config(res["public_key"])
        self.assertEqual((got["server"], got["local_hosts"], got["warn_host"]), ("127.0.0.1", ["127.0.0.1", "10.0.0.5"],
                                                                                  False))
        self.assertIn("server=127.0.0.1", got["link"])
        self.assertIn("@127.0.0.1:4777", got["url"])


class LocalHostsTest(unittest.TestCase):
    def test_only_lan(self):
        out = json.dumps([
            {"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1"}]},
            {"ifname": "eth0", "addr_info": [{"family": "inet", "local": "203.0.113.5"}]},
            {"ifname": "eth1", "addr_info": [{"family": "inet", "local": "10.0.0.5"}]},
            {"ifname": "docker0", "addr_info": [{"family": "inet", "local": "172.17.0.1"}]},
            {"ifname": "br-1a2b", "addr_info": [{"family": "inet", "local": "172.18.0.1"}]},
            {"ifname": "awg0", "addr_info": [{"family": "inet", "local": "10.8.1.1"}]},
            {"ifname": "awgs0", "addr_info": [{"family": "inet", "local": "10.255.255.242"}]},
            {"ifname": "tailscale0", "addr_info": [{"family": "inet", "local": "100.101.1.2"}]}])
        with mock.patch.object(system, "run", return_value=tr.cp(out)):
            self.assertEqual(socksbox.local_hosts(), ["127.0.0.1", "10.0.0.5", "100.101.1.2"])
        with mock.patch.object(system, "run", side_effect=OSError("no ip")):
            self.assertEqual(socksbox.local_hosts(), ["127.0.0.1"])


if __name__ == "__main__":
    unittest.main()

"""1.27.0, этап 2.3 (часть 1г): доделки выключателя AmneziaWG по ответам владельца 2026-12-07 08:38.

1. «Дорогой вариант»: выключенному AmneziaWG порт, подсеть и маскировку можно менять — с теми же проверками, что у
   включённого, но только на диск; «последний рабочий» конфиг — в записи выключателя (data/awg-off.json), один раз.
   Включение — «перезапуск с новыми настройками»: новый порт пересоздаёт остановленный контейнер, интерфейс должен подняться
   и продержаться; нет — раздел [Interface] «последнего рабочего» обратно (клиенты — нынешние), запуск с ним, событие.
2. «Предложение — да»: контейнер AmneziaWG остановлен командой Docker при включённом выключателе — цель как у выключенного
   (маршрутизатор, выходы и сервер WireGuard работают дальше), событие один раз (и Telegram); упавший сам — как раньше.

Каждая защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне репозитория)."""
import os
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

from app import awgserver, config, notify, protos, system, users, wginput  # noqa: E402
from app.engine import Engine  # noqa: E402
from app.i18n import Msg  # noqa: E402

import test_v127_awgoff as ta  # noqa: E402
import test_v127_router as tr  # noqa: E402

NAME = ta.NAME
CONF = tr.CONF                                   # 10.8.1.0/24, порт 51820
PEER = "\n[Peer]\nPublicKey = " + "C" * 43 + "=\nAllowedIPs = 10.8.1.1/32\n"
HOST_CONF = ("[Interface]\nAddress = 10.8.1.1/24\nListenPort = 51820\nPrivateKey = x\n"
             "PostUp = iptables -t nat -A POSTROUTING -s 10.8.1.0/24 -o eth0 -j MASQUERADE; true\n"
             "PostDown = iptables -t nat -D POSTROUTING -s 10.8.1.0/24 -o eth0 -j MASQUERADE; true\n")


def conf_of(a):
    return awgserver.parse(a.read_file(a.conf_path) or "")


class ApiBase(ta.TmpData):
    """ServerManager с настоящим Store и выключенным AmneziaWG в режиме контейнера (свой контейнер — файлы на диске)."""

    def setUp(self):
        super().setUp()
        from app.store import Store
        self.e = tr.eng()
        self.e.lock = mock.MagicMock()
        self.e.trigger = mock.Mock()
        self.e.dns_state = {}
        self.e.store = Store(os.path.join(self.tmp, "state.json"))
        self.m = users.ServerManager(self.e)
        self.e.srv = self.m
        p = mock.patch.object(wginput, "udp_ports_in_use", return_value={5353})
        p.start()
        self.addCleanup(p.stop)

    def off(self, conf=CONF, base_kind="container"):
        a = ta.off_files(self.tmp, base_kind=base_kind, conf=conf)
        self.e.target = tr.FakeRouter(a)
        self.e.store.mutate(lambda s: s["settings"].update(awg_on=False))
        system.awg_off_save({"mode": "container", "name": NAME, "policy": "always", "own": True})
        return a


# ---------------------------------------------------------------------------------------------- правки выключенному
class OffChangesTest(ApiBase):
    def test_port_goes_to_disk_and_last_is_kept(self):
        a = self.off()
        with mock.patch.object(system.AwgOff, "restart", side_effect=AssertionError("restart")), \
                mock.patch.object(system, "recreate_with_port", side_effect=AssertionError("recreate")):
            r = self.m.update_server({"port": 51821})
        self.assertEqual(conf_of(a).port, 51821)
        self.assertTrue(r["pending"])
        self.assertFalse(r["restarted"])
        self.assertEqual(system.awg_off_last().port, 51820)          # «последний рабочий» — прежний
        self.assertEqual(self.e.event.call_args[0][1].key, "ev.awg_off_saved")

    def test_only_the_text_differs_is_not_new(self):
        """Текст конфига другой и без правок (конфиг приложения AmneziaVPN пишет его по-своему): сохранение настроек клиентов
        — не «новые настройки сервера»: ни «последнего рабочего», ни события, ни pending."""
        self.off(conf="[Interface]\nAddress=10.8.1.0/24\nListenPort=51820\nPrivateKey=x\n")
        r = self.m.update_server({"client_dns": "1.1.1.1"})
        self.assertNotIn("pending", r)
        self.assertNotIn("last", system.awg_off_load())
        self.assertNotIn("ev.awg_off_saved", [c[0][1].key for c in self.e.event.call_args_list])

    def test_second_change_doesnt_overwrite_last(self):
        a = self.off()
        self.m.update_server({"port": 51821})
        self.m.update_server({"port": 51822, "params": {"S1": "77"}})
        self.assertEqual(conf_of(a).port, 51822)
        self.assertEqual(conf_of(a).get("S1"), "77")
        self.assertEqual(system.awg_off_last().port, 51820)
        self.assertEqual(system.awg_off_last().get("S1"), "")

    def test_subnet_and_masking(self):
        a = self.off()
        r = self.m.update_server({"address": "10.9.0.0/24", "params": {"S1": "77", "H1": "123456"}})
        self.assertFalse(r["restarted"])                        # выключенный стоит: не «Сервер перезапущен» (Ч2а.01)
        self.assertTrue(r["pending"])
        a = self.off()
        self.assertFalse(self.m.update_server({"address": "10.9.0.0/24"})["restarted"])
        a = self.off()
        self.assertFalse(self.m.update_server({"params": {"S1": "77"}})["restarted"])
        a = self.off()
        self.m.update_server({"address": "10.9.0.0/24", "params": {"S1": "77", "H1": "123456"}})
        sc = conf_of(a)
        self.assertEqual(str(sc.network.network), "10.9.0.0/24")
        self.assertEqual(sc.get("S1"), "77")
        self.assertIsNotNone(system.awg_off_last())

    def test_same_checks_as_on(self):
        """Одна проверка на вещь: занятый порт, порт DNS, плохая подсеть, подсеть WireGuard, неверная маскировка — те же
        ошибки у поля, что у включённого; на диск не ложится ничего."""
        a = self.off()
        before = a.read_file(a.conf_path)
        with mock.patch.object(wginput, "target_subnet", return_value="10.9.0.0/24"):
            for body, key in (({"port": 5353}, "srv.port_busy"), ({"port": 53}, "srv.port_dns"),
                              ({"address": "10.9.9.0/30"}, "srv.bad_subnet"),
                              ({"address": "10.9.0.0/24"}, "srv.subnet_wg"),
                              ({"params": {"S1": "99999"}}, "srv.bad_int")):
                with self.assertRaises((users.UserError, awgserver.ServerConfError), msg=body) as cm:
                    self.m.update_server(body)
                self.assertEqual(cm.exception.msg.key, key, body)
        self.assertEqual(a.read_file(a.conf_path), before)
        self.assertNotIn("last", system.awg_off_load())

    def test_app_container_subnet_still_refused(self):
        """Контейнер приложения: подсеть вписана в его start.sh — и выключенному её не менять (его start.sh читается у
        остановленного через Docker)."""
        self.off()
        with mock.patch.object(system, "_archive_read", return_value="#!/bin/bash\niptables -s 10.8.1.0/24\n"), \
                mock.patch.object(config, "DRY_RUN", False):
            with self.assertRaises(users.UserError) as cm:
                self.m.update_server({"address": "10.9.0.0/24"})
        self.assertEqual(cm.exception.msg.key, "srv.subnet_container")

    def test_view_says_pending(self):
        self.off()
        with mock.patch.object(self.m, "host_addrs", return_value={}), \
                mock.patch.object(self.m, "server_pub", return_value="pub"):
            self.assertFalse(self.m.server_view()["pending"])
            self.m.update_server({"port": 51821})
            self.assertTrue(self.m.server_view()["pending"])
            self.m.update_server({"port": 51820})                # вернули как было — применять нечего
            self.assertFalse(self.m.server_view()["pending"])

    def test_off_and_change_in_one_save(self):
        """Выключают этим же сохранением: сначала выключение (запись выключателя), потом новое — в файлы уже выключенного;
        «последний рабочий» — конфиг, с которым он работал."""
        a = ta.off_files(self.tmp)
        self.e.target = tr.FakeRouter(tr.FakeSrv())
        order = []

        def switch_off(name):
            order.append("off")
            system.awg_off_save({"mode": "container", "name": name, "policy": "always", "own": True})
            return True
        real_write = system.AwgOff.write_file

        def write(self_, p, text, mode=0o600):
            order.append("write")
            real_write(self_, p, text, mode)
        with mock.patch.object(config, "DRY_RUN", False), \
                mock.patch.object(system, "awg_switch_off_container", side_effect=switch_off), \
                mock.patch.object(system, "awg_off_container", return_value=a), \
                mock.patch.object(system.AwgOff, "write_file", write):
            r = self.m.update_server({"awg_on": False, "port": 51821})
        self.assertEqual(order[:2], ["off", "write"])
        self.assertEqual(conf_of(a).port, 51821)
        self.assertEqual(system.awg_off_last().port, 51820)
        self.assertFalse(r["awg_on"])
        self.assertTrue(r["pending"])

    def test_host_subnet_retargets_nat_on_disk(self):
        """Режим хоста: NAT в PostUp — на новую подсеть (в файле); служба стоит — убирать прежний NAT нечего (не зовётся)."""
        a = ta.off_files(self.tmp, base_kind="host", conf=HOST_CONF)
        h = system.HostTarget("awg0")
        h.exists = True
        h.awg_off_srv = a
        self.e.target = h
        self.e.store.mutate(lambda s: s["settings"].update(awg_on=False))
        system.awg_off_save({"mode": "host", "unit": "awg-quick@awg0"})
        with mock.patch.object(wginput, "read_conf", return_value=None):
            r = self.m.update_server({"address": "10.9.0.0/24"})
        sc = conf_of(a)
        self.assertIn("-s 10.9.0.0/24 ", sc.get("PostUp"))
        self.assertIn("-s 10.9.0.0/24 ", sc.get("PostDown"))
        self.assertTrue(r["pending"])

    def test_restore_forgets_last(self):
        self.off()
        self.m.update_server({"port": 51821})
        system.awg_off_forget()
        self.assertIsNone(system.awg_off_last())
        self.assertEqual(system.awg_off_load()["mode"], "container")
        src = ta.read("app", "api", "backup.py")
        self.assertIn("system.awg_off_forget(prev if not t.missing else None)", src)

    def test_wg_keeps_off_its_last_port_and_subnet(self):
        """Порт и подсеть «последнего рабочего» держит выключенный AmneziaWG: к ним вернёт неудачное включение — WireGuard их
        не берёт (одна проверка порта и подсети)."""
        self.off()
        self.m.update_server({"port": 51821, "address": "10.9.0.0/24"})
        self.assertEqual(system.awg_held_ports(), [51820])
        self.assertEqual(system.awg_held_nets(), ["10.8.1.0/24"])
        self.assertIn(("awg", __import__("ipaddress").ip_network("10.8.1.0/24")), self.m._other_nets_of("wg"))
        self.assertNotIn(("awg", __import__("ipaddress").ip_network("10.8.1.0/24")), self.m._other_nets_of("awg"))
        src = ta.read("app", "users.py")
        self.assertIn("others=[awg_port, self._socks_port(), *system.awg_held_ports()]", src)
        self.assertIn("system.awg_held_nets()", ta.read("app", "engine", "server.py"))
        self.assertIn("system.awg_held_ports()", ta.read("app", "engine", "server.py"))


# ---------------------------------------------------------------------------------------------- остановлен руками: правки
class HandChangesTest(ApiBase):
    def hand(self):
        a = ta.off_files(self.tmp)
        a.hand = True
        self.e.target = tr.FakeRouter(a)
        return a

    def test_refused_at_the_field(self):
        a = self.hand()
        before = a.read_file(a.conf_path)
        for body, field in (({"port": 51821}, "port"), ({"address": "10.9.0.0/24"}, "address"),
                            ({"params": {"S1": "77"}}, "params")):
            with self.assertRaises(users.UserError) as cm:
                self.m.update_server(body)
            self.assertEqual(cm.exception.msg.key, "srv.awg_hand_change", body)
            self.assertEqual(cm.exception.msg.p["field"], field)
        self.assertEqual(a.read_file(a.conf_path), before)
        from app.api import server as api_server
        self.assertEqual(api_server.server_field(Msg("srv.awg_hand_change", field="port")), "port")

    def test_switching_it_off_records_then_changes_go_to_disk(self):
        """Выключили остановленный руками этим же сохранением с новым портом: запись выключателя — сразу (не ждать прохода),
        и новое ложится как у выключенного."""
        a = self.hand()

        def switch_off(name):
            system.awg_off_save({"mode": "container", "name": name, "policy": "always", "own": True})
            return False
        with mock.patch.object(config, "DRY_RUN", False), \
                mock.patch.object(system, "awg_switch_off_container", side_effect=switch_off) as off:
            r = self.m.update_server({"awg_on": False, "port": 51821})
        off.assert_called_once_with(NAME)
        self.assertEqual(conf_of(a).port, 51821)
        self.assertEqual(system.awg_off_last().port, 51820)
        self.assertTrue(r["pending"])

    def test_restart_refused_with_its_own_words(self):
        a = self.hand()
        self.e.target = tr.FakeRouter(a)
        self.e.server_restart_at, self.e._settle = None, None
        with self.assertRaises(system.SysError) as cm:
            self.e.restart_server()
        self.assertEqual(cm.exception.msg.key, "srv.awg_stopped")
        a.hand = False
        with self.assertRaises(system.SysError) as cm:
            self.e.restart_server()
        self.assertEqual(cm.exception.msg.key, "srv.awg_off")

    def test_views(self):
        a = self.hand()
        with mock.patch.object(self.m, "host_addrs", return_value={}), \
                mock.patch.object(self.m, "server_pub", return_value="pub"):
            v = self.m.server_view()
        self.assertTrue(v["hand"])
        self.assertTrue(v["awg_on"])
        self.assertFalse(v["running"])
        self.assertIn('"hand": bool(getattr(srv, "hand", False))', ta.read("app", "api", "state.py"))
        self.assertNotEqual(a.key, ta.off_files(self.tmp).key)       # «руками» и «выключен» — разные цели


# ---------------------------------------------------------------------------------------------- включение: режим контейнера
class FakeDockerRe(ta.FakeDockerAwg):
    """Docker, который умеет остановленный контейнер «перезапустить» и ответить 304 на stop остановленного."""

    def api(self, method, path, timeout=10, body=None):
        base = path.split("?")[0]
        if base.endswith("/stop") and self.c is not None and not self.c["running"]:
            self.log.append((method, base, body))
            raise system.SysError(f"Docker API POST {path}: HTTP 304 b''")
        if base.endswith("/restart") and self.c is not None:
            self.log.append((method, base, body))
            self.c["running"] = True
            self.c["pid"] += 1
            return {}
        return super().api(method, path, timeout, body)


class SwitchOnPendingTest(ta.TmpData):
    def setUp(self):
        super().setUp()
        self.gc = mock.patch.object(system, "gate_close").start()
        self.go = mock.patch.object(system, "gate_open").start()
        mock.patch.object(system.time, "sleep").start()
        mock.patch.object(system, "RESTART_UP_SECS", 0).start()
        self.addCleanup(mock.patch.stopall)
        system.awg_switched.clear()
        self.addCleanup(system.awg_switched.clear)
        self.a = ta.off_files(self.tmp, conf=CONF + PEER)
        mock.patch.object(system, "awg_off_container", return_value=self.a).start()

    def pending(self, port=51820, own=True, s1="77", last=CONF):
        system.awg_off_save({"mode": "container", "name": NAME, "policy": "always", "own": own, "last": last})
        sc = conf_of(self.a)
        sc.set("ListenPort", str(port))
        if s1:
            sc.set("S1", s1)
        self.a.write_file(self.a.conf_path, sc.render())

    def test_up_keeps_the_new(self):
        self.pending()
        dk = FakeDockerRe(running=False, policy="no")
        with dk.patches()[0], dk.patches()[1], mock.patch.object(system, "_iface_in", return_value=True):
            self.assertEqual(system.awg_switch_on_container(), NAME)
        self.assertEqual(conf_of(self.a).get("S1"), "77")
        self.assertNotIn(("POST", "restart"), dk.steps())
        self.assertEqual(system.awg_switched, [])
        self.assertEqual(system.awg_off_load(), {})
        self.assertEqual(dk.c["policy"], "always")

    def test_not_up_puts_back_the_interface_keeps_clients(self):
        self.pending()
        dk = FakeDockerRe(running=False, policy="no")
        with dk.patches()[0], dk.patches()[1], mock.patch.object(system, "_iface_in", return_value=False):
            self.assertEqual(system.awg_switch_on_container(), NAME)
        sc = conf_of(self.a)
        self.assertEqual(sc.get("S1"), "")                       # маскировка — «последнего рабочего»
        self.assertEqual([p.ip for p in sc.peers], ["10.8.1.1"])   # клиент, добавленный, пока был выключен, — на месте
        self.assertEqual(dk.steps()[-1], ("POST", "restart"))
        self.assertEqual(system.awg_switched, [("back", NAME)])
        self.assertEqual(system.awg_off_load(), {})              # выключатель — «включён»

    def test_not_up_app_container_gate_again(self):
        self.pending(own=False)
        dk = FakeDockerRe(running=False, policy="no")
        with dk.patches()[0], dk.patches()[1], mock.patch.object(system, "_iface_in", return_value=False):
            system.awg_switch_on_container()
        self.assertEqual(self.gc.call_args_list, [mock.call([51820]), mock.call([51820])])

    def test_hold_counts(self):
        """Поднялся и сразу упал (значение, которого AmneziaWG не принимает, Л4.08) — тоже «не поднялся»."""
        self.pending()
        dk = FakeDockerRe(running=False, policy="no")
        seen = iter([True, False])
        with dk.patches()[0], dk.patches()[1], mock.patch.object(system, "_iface_in", side_effect=lambda n, i: next(seen)):
            system.awg_switch_on_container()
        self.assertEqual(system.awg_switched, [("back", NAME)])

    def test_no_change_no_wait(self):
        """Правок не было — обычный запуск, как раньше: интерфейс не ждут."""
        system.awg_off_save({"mode": "container", "name": NAME, "policy": "always", "own": True})
        dk = FakeDockerRe(running=False, policy="no")
        with dk.patches()[0], dk.patches()[1], mock.patch.object(system, "_iface_in") as up:
            system.awg_switch_on_container()
        up.assert_not_called()
        self.assertEqual(dk.steps(), [("POST", "update"), ("POST", "start")])

    def test_new_port_recreates_the_stopped_container(self):
        self.pending(port=51821)
        dk = FakeDockerRe(running=False, policy="no")
        calls = []

        def recreate(name, d, iface, old, new, old_conf, gate=False):
            calls.append((name, iface, old, new, gate))
            prev = awgserver.parse(old_conf)
            self.assertEqual((prev.port, prev.get("S1")), (51820, ""))      # возврат — «последний рабочий»
            self.assertEqual([p.ip for p in prev.peers], ["10.8.1.1"])
            dk.c["running"], dk.c["port"] = True, new
        with dk.patches()[0], dk.patches()[1], mock.patch.object(system, "recreate_with_port", side_effect=recreate):
            self.assertEqual(system.awg_switch_on_container(), NAME)
        self.assertEqual(calls, [(NAME, "awg0", 51820, 51821, False)])
        self.go.assert_called_once_with(ports=[51820], always=True)         # ворота выключенного на прежнем порту — прочь
        self.assertNotIn(("POST", "start"), dk.steps())
        self.assertEqual(dk.c["policy"], "always")                         # новому контейнеру — прежняя политика
        self.assertEqual(system.awg_switched, [])

    def test_new_port_app_container_through_the_gate(self):
        self.pending(port=51821, own=False)
        dk = FakeDockerRe(running=False, policy="no")
        with dk.patches()[0], dk.patches()[1], mock.patch.object(system, "recreate_with_port") as rc:
            system.awg_switch_on_container()
        self.assertTrue(rc.call_args.kwargs["gate"])

    def test_new_port_failed_is_back(self):
        self.pending(port=51821)
        dk = FakeDockerRe(running=False, policy="no")
        with dk.patches()[0], dk.patches()[1], \
                mock.patch.object(system, "recreate_with_port", side_effect=system.SysError("new port: boom")):
            self.assertEqual(system.awg_switch_on_container(), NAME)
        self.assertEqual(system.awg_switched, [("back", NAME)])
        self.go.assert_not_called()                     # прежний порт снова его: ворота откроет его страж
        self.assertEqual(system.awg_off_load(), {})
        self.assertEqual(dk.c["policy"], "always")

    def test_new_port_not_even_tried_still_starts(self):
        """Отметку смены порта не записать (диск полон): пересоздания не было, контейнер стоит с прежним конфигом — включение
        всё равно запускает его (прежние настройки), а не оставляет «включённым» и стоящим."""
        self.pending(port=51821)
        dk = FakeDockerRe(running=False, policy="no")
        with dk.patches()[0], dk.patches()[1], \
                mock.patch.object(system, "recreate_with_port", side_effect=system.SysError("srv.port_mark")):
            system.awg_switch_on_container()
        self.assertTrue(dk.c["running"])
        self.assertEqual(system.awg_switched, [("back", NAME)])

    def test_port_changed_outside_the_panel(self):
        """Порт в конфиге сменили мимо панели (записи «last» нет), а Docker публикует прежний: по факту — пересоздать, возврат
        — тот же конфиг с прежним портом."""
        system.awg_off_save({"mode": "container", "name": NAME, "policy": "always", "own": True})
        sc = conf_of(self.a)
        sc.set("ListenPort", "51821")
        self.a.write_file(self.a.conf_path, sc.render())
        dk = FakeDockerRe(running=False, policy="no")
        with dk.patches()[0], dk.patches()[1], mock.patch.object(system, "recreate_with_port") as rc:
            system.awg_switch_on_container()
        self.assertEqual(rc.call_args[0][3:5], (51820, 51821))
        self.assertEqual(awgserver.parse(rc.call_args[0][5]).port, 51820)

    def test_interrupted_recreate_keeps_the_record(self):
        """Пересоздание при включении оборвали после переименования (обрыв питания): контейнера с обычным именем нет — запись
        не убирать, пока recover_renamed не вернул прежний."""
        self.pending(port=51821)
        dk = FakeDockerRe(running=None)
        with dk.patches()[0], dk.patches()[1], \
                mock.patch.object(system, "_port_mark_get", return_value={"old": f"{NAME}-old-20261207-111111"}), \
                mock.patch.object(system, "recover_renamed", return_value=None) as rr:
            self.assertIsNone(system.awg_switch_on_container())
        rr.assert_called_once()
        self.assertEqual(system.awg_off_load()["name"], NAME)
        with dk.patches()[0], dk.patches()[1], mock.patch.object(system, "_port_mark_get", return_value={}):
            self.assertIsNone(system.awg_switch_on_container())
        self.assertEqual(system.awg_off_load(), {})              # без отметки — контейнера правда нет

    def test_interrupted_recreate_brought_back(self):
        self.pending(port=51821)
        dk = FakeDockerRe(running=None)

        def back():
            dk.c = {"running": True, "policy": "always", "mount": None, "port": 51820, "pid": 30}
            return NAME
        with dk.patches()[0], dk.patches()[1], \
                mock.patch.object(system, "_port_mark_get", return_value={"old": f"{NAME}-old-20261207-111111"}), \
                mock.patch.object(system, "recover_renamed", side_effect=back):
            self.assertEqual(system.awg_switch_on_container(), NAME)
        self.assertEqual(system.awg_off_load(), {})


class RecreateStoppedTest(ta.TmpData):
    """recreate_with_port умеет остановленный контейнер: Docker отвечает 304 на stop — не ошибка."""

    def test_stop_304_is_fine(self):
        with mock.patch.object(system, "docker_api",
                               side_effect=system.SysError("Docker API POST /x/stop: HTTP 304 b''")):
            system._docker_stop(NAME)
        with mock.patch.object(system, "docker_api", side_effect=system.SysError("Docker API: HTTP 500 boom")), \
                self.assertRaises(system.SysError):
            system._docker_stop(NAME)

    def test_recreate_of_a_stopped_container_goes_on(self):
        info = {"Id": "a" * 64, "State": {"Running": False}, "Config": {"Image": "img"},
                "HostConfig": {"RestartPolicy": {"Name": "no"}, "PortBindings": {"51820/udp": [{"HostPort": "51820"}]}},
                "Mounts": [{"Destination": config.AWG_DIR, "Type": "bind", "Source": "/x"}]}
        steps = []

        def api(method, path, timeout=10, body=None):
            base = path.split("?")[0]
            steps.append(base.rsplit("/", 1)[-1])
            if base.endswith("/stop"):
                raise system.SysError("Docker API POST: HTTP 304 b''")
            return {"Id": "new"} if "create" in base else {}
        with mock.patch.object(system, "docker_get", return_value=info), \
                mock.patch.object(system, "docker_api", side_effect=api), \
                mock.patch.object(system, "_port_mark", return_value=None), \
                mock.patch.object(system, "_wait_iface", return_value=True):
            system.recreate_with_port(NAME, config.AWG_DIR, "awg0", 51820, 51821, CONF)
        self.assertNotIn("restart", steps)                       # не ушёл в возврат прежнего
        self.assertIn("create", steps)
        self.assertEqual(steps.count("start"), 1)

    def test_wait_iface_holds(self):
        seen = iter([True, False])
        with mock.patch.object(system.time, "sleep"), \
                mock.patch.object(system, "_iface_in", side_effect=lambda n, i: next(seen)):
            self.assertFalse(system._wait_iface(NAME, "awg0"))
        with mock.patch.object(system.time, "sleep"), mock.patch.object(system, "_iface_in", return_value=True):
            self.assertTrue(system._wait_iface(NAME, "awg0"))


# ---------------------------------------------------------------------------------------------- включение: режим хоста
class SwitchOnHostTest(ta.TmpData):
    def setUp(self):
        super().setUp()
        mock.patch.object(system.time, "sleep").start()
        mock.patch.object(system, "RESTART_UP_SECS", 0).start()
        self.addCleanup(mock.patch.stopall)
        system.awg_switched.clear()
        self.addCleanup(system.awg_switched.clear)

    def host(self, conf, up=True, enable_rc=0):
        h = system.HostTarget("awg0")
        h.exists = True
        files = {h.conf_path: conf}
        calls = []
        h.read_file = lambda p: files.get(p)
        h.write_file = lambda p, text, mode=0o600: files.__setitem__(p, text)

        def native(cmd, **kw):
            calls.append(list(cmd))
            if cmd[:3] == ["systemctl", "enable", "--now"]:
                rc = enable_rc if not any(c[:2] == ["systemctl", "stop"] for c in calls) else 0
                if rc and kw.get("check", True):
                    raise system.SysError("systemctl enable --now: boom")
            if cmd[:3] == ["ip", "link", "show"]:
                return tr.cp(rc=0 if up else 1)
            if cmd[:2] == ["ufw", "status"]:
                return tr.cp("Status: active\n")
            return tr.cp()
        h.native = native
        return h, calls, files

    def new_conf(self, port="51821", net=None):
        sc = awgserver.parse(HOST_CONF + PEER)
        sc.set("ListenPort", port)
        if net:
            awgserver.retarget_nat(sc, "10.8.1.0/24", net)
            sc.set("Address", net.replace(".0/", ".1/"))
        return sc.render()

    def test_up_new_port_to_ufw(self):
        system.awg_off_save({"mode": "host", "unit": "awg-quick@awg0", "last": HOST_CONF})
        h, calls, files = self.host(self.new_conf())
        self.assertTrue(system.awg_switch_on_host(h))
        self.assertIn(["ufw", "allow", "51821/udp", "comment", "awg-router"], calls)
        self.assertNotIn(["systemctl", "stop", "awg-quick@awg0"], calls)
        self.assertEqual(system.awg_switched, [])
        self.assertEqual(system.awg_off_load(), {})

    def test_not_up_previous_back_after_postdown(self):
        """Не поднялся: служба стоп (PostDown — с новым конфигом: NAT новой подсети уходит), раздел [Interface] «последнего
        рабочего» обратно, клиенты — нынешние, запуск."""
        system.awg_off_save({"mode": "host", "unit": "awg-quick@awg0", "last": HOST_CONF})
        h, calls, files = self.host(self.new_conf(net="10.9.0.0/24"), up=False)
        order = []
        real_write = h.write_file
        h.write_file = lambda p, text, mode=0o600: (order.append(len(calls)), real_write(p, text, mode))
        system.awg_switch_on_host(h)
        stop = calls.index(["systemctl", "stop", "awg-quick@awg0"])
        self.assertLess(stop, order[0])                          # стоп — раньше записи прежнего конфига
        sc = awgserver.parse(files[h.conf_path])
        self.assertEqual((sc.port, str(sc.network.network)), (51820, "10.8.1.0/24"))
        self.assertIn("-s 10.8.1.0/24 ", sc.get("PostUp"))
        self.assertEqual(len(sc.peers), 1)
        self.assertEqual(calls[-1], ["systemctl", "enable", "--now", "awg-quick@awg0"])
        self.assertNotIn(["ufw", "allow", "51821/udp", "comment", "awg-router"], calls)
        self.assertEqual(system.awg_switched, [("back", "awg-quick@awg0")])
        self.assertEqual(system.awg_off_load(), {})

    def test_systemd_refused_is_back_too(self):
        system.awg_off_save({"mode": "host", "unit": "awg-quick@awg0", "last": HOST_CONF})
        h, calls, files = self.host(self.new_conf(), enable_rc=1)
        system.awg_switch_on_host(h)
        self.assertEqual(awgserver.parse(files[h.conf_path]).port, 51820)
        self.assertEqual(system.awg_switched, [("back", "awg-quick@awg0")])

    def test_random_port_is_not_up(self):
        """amneziawg-go, которому порт занят, поднимает интерфейс на случайном порту: «поднялся» — нет, прежние обратно
        (стенд части 1г: служба на 35568 вместо порта конфига)."""
        system.awg_off_save({"mode": "host", "unit": "awg-quick@awg0", "last": HOST_CONF})
        h, calls, files = self.host(self.new_conf())
        real = h.native

        def native(cmd, **kw):
            if cmd[1:] == ["show", "awg0", "listen-port"]:
                return tr.cp("35568\n")
            return real(cmd, **kw)
        h.native = native
        system.awg_switch_on_host(h)
        self.assertEqual(awgserver.parse(files[h.conf_path]).port, 51820)
        self.assertEqual(system.awg_switched, [("back", "awg-quick@awg0")])

    def test_listen_port_of_the_config_is_up(self):
        h, calls, files = self.host(self.new_conf())
        h.native = lambda cmd, **kw: tr.cp("51821\n") if cmd[1:] == ["show", "awg0", "listen-port"] else tr.cp()
        self.assertTrue(h._iface_now())
        h.native = lambda cmd, **kw: tr.cp("") if cmd[1:] == ["show", "awg0", "listen-port"] else tr.cp()
        self.assertTrue(h._iface_now())                         # не прочиталось — как раньше
        h.native = lambda cmd, **kw: tr.cp(rc=1) if cmd[:3] == ["ip", "link", "show"] else tr.cp("51821\n")
        self.assertFalse(h._iface_now())

    def test_no_change_as_before(self):
        system.awg_off_save({"mode": "host", "unit": "awg-quick@awg0"})
        h, calls, files = self.host(HOST_CONF)
        self.assertTrue(system.awg_switch_on_host(h))
        self.assertEqual([c for c in calls if c[0] in ("systemctl", "ufw")],
                         [["systemctl", "is-active", "awg-quick@awg0"], ["systemctl", "enable", "--now", "awg-quick@awg0"]])
        self.assertEqual(system.awg_off_load(), {})


# ---------------------------------------------------------------------------------------------- события
class EventsTest(ta.TmpData):
    def setUp(self):
        super().setUp()
        p = mock.patch.object(config, "DRY_RUN", False)
        p.start()
        self.addCleanup(p.stop)
        self.e = tr.eng()
        self.e.wake = mock.Mock()
        system.awg_switched.clear()
        self.addCleanup(system.awg_switched.clear)

    def keys(self):
        return [c[0][1].key for c in self.e.event.call_args_list]

    def test_back_not_on(self):
        system.awg_switched[:] = [("back", NAME), ("on", NAME)]
        self.e._sync_awg_switch(tr.FakeRouter(tr.FakeSrv()), tr.st())
        self.assertEqual(self.keys(), ["ev.awg_on_back"])

    def test_host_back(self):
        h = system.HostTarget("awg0")
        h.exists = True
        system.awg_off_save({"mode": "host"})
        self.e._applied_ifaces, self.e._applied_closed = ("awg0",), ()
        with mock.patch.object(system, "awg_switch_on_host",
                               side_effect=lambda t: system.awg_switched.append(("back", "u")) or True):
            self.e._awg_host_up(h, tr.st())
        self.assertEqual(self.keys(), ["ev.awg_on_back"])
        self.assertEqual(system.awg_switched, [])

    def test_hand_said_once_per_stop(self):
        a = ta.off_files(self.tmp)
        a.hand = True
        t = tr.FakeRouter(a)
        with mock.patch.object(system, "awg_switch_off_container") as off:
            self.e._sync_awg_switch(t, tr.st())
            self.e._sync_awg_switch(t, tr.st())
        off.assert_not_called()                                  # выключатель «включён»: политику и ворота не трогать
        self.assertEqual(self.keys(), ["ev.awg_hand_stopped"])
        self.e._sync_awg_switch(tr.FakeRouter(tr.FakeSrv()), tr.st())    # запустили — снова обычный вход
        a2 = ta.off_files(self.tmp)
        a2.hand, a2.started = True, "f2"                          # остановили снова — снова сказать
        self.e._sync_awg_switch(tr.FakeRouter(a2), tr.st())
        self.assertEqual(self.keys(), ["ev.awg_hand_stopped", "ev.awg_hand_stopped"])

    def test_hand_goes_to_telegram(self):
        self.assertEqual(notify.ENGINE_EVENTS["ev.awg_hand_stopped"][0], "server")
        for lang in ("ru", "en", "zh", "fa"):
            self.assertIn("awg_hand_stopped", notify.TEXTS[lang])

    def test_texts(self):
        js = ta.read("app", "static", "i18n.js")
        for k in ("srv.awg_stopped", "srv.awg_hand_change", "ev.awg_hand_stopped", "ev.awg_off_saved", "ev.awg_on_back"):
            self.assertEqual(js.count(f'"{k}"'), 4, k)
        self.assertNotIn("srv.awg_off_change", js)               # отказ у поля выключенному ушёл (дорогой вариант)


# ---------------------------------------------------------------------------------------------- остановлен руками: цель
class HandDiscoverTest(ta.TmpData):
    def setUp(self):
        super().setUp()
        mock.patch.object(config, "AWG_MODE", "container").start()
        self.addCleanup(mock.patch.stopall)

    def info(self, running=False, status="exited", restarting=False):
        return {"Id": "a" * 64, "State": {"Running": running, "Status": status, "Restarting": restarting,
                                         "StartedAt": "2026-12-07T01:00:00Z", "FinishedAt": "2026-12-07T02:00:00Z"}}

    def test_hand_stopped_only_by_a_docker_command(self):
        with mock.patch.object(system, "find_amnezia_any", return_value=NAME), \
                mock.patch.object(system, "docker_get", return_value=self.info()), \
                mock.patch.object(system, "_stopped_by_hand", return_value=True):
            self.assertEqual(system.awg_hand_stopped(), NAME)
        for info, hand in ((self.info(), False), (self.info(running=True, status="running"), True),
                           (self.info(status="restarting", restarting=True), True), (None, True),
                           (self.info(status="created"), True)):
            with mock.patch.object(system, "find_amnezia_any", return_value=NAME), \
                    mock.patch.object(system, "docker_get", return_value=info), \
                    mock.patch.object(system, "_stopped_by_hand", return_value=hand):
                self.assertIsNone(system.awg_hand_stopped(), info)

    def test_discover_keeps_the_target(self):
        a = ta.off_files(self.tmp)
        with mock.patch.object(system, "awg_switch_on_container", return_value=None), \
                mock.patch.object(system, "start_app_container"), \
                mock.patch.object(system, "find_amnezia_container", return_value=None), \
                mock.patch.object(system, "recover_renamed", return_value=None), \
                mock.patch.object(system, "awg_hand_stopped", return_value=NAME), \
                mock.patch.object(system, "awg_off_container", return_value=a) as ac, \
                mock.patch.object(system, "router_target", side_effect=lambda s: tr.FakeRouter(s)):
            t = system.discover(awg_on=True)
        ac.assert_called_once_with(NAME, hand=True)
        self.assertIs(t.server, a)
        self.assertTrue(system.awg_is_off(t))

    def test_crashed_is_as_before(self):
        with mock.patch.object(system, "awg_switch_on_container", return_value=None), \
                mock.patch.object(system, "start_app_container"), \
                mock.patch.object(system, "find_amnezia_container", return_value=None), \
                mock.patch.object(system, "recover_renamed", return_value=None), \
                mock.patch.object(system, "awg_hand_stopped", return_value=None), \
                self.assertRaises(system.SysError) as cm:
            system.discover(awg_on=True)
        self.assertEqual(cm.exception.msg.key, "sys.no_container")

    def test_awg_container_in_env(self):
        """AWG_CONTAINER в .env: его имя находится и остановленным — остановлен командой Docker — как выключенный, иначе как
        раньше (ошибка цели)."""
        a = ta.off_files(self.tmp)
        mock.patch.object(config, "AWG_CONTAINER", NAME).start()
        base = [mock.patch.object(system, "awg_switch_on_container", return_value=None),
                mock.patch.object(system, "start_app_container"), mock.patch.object(system, "_port_mark_done"),
                mock.patch.object(system, "_container_target",
                                  side_effect=system.SysError(Msg("sys.container_stopped", name=NAME))),
                mock.patch.object(system, "awg_off_container", return_value=a),
                mock.patch.object(system, "router_target", side_effect=lambda s: tr.FakeRouter(s))]
        with base[0], base[1], base[2], base[3], base[4], base[5], \
                mock.patch.object(system, "awg_hand_stopped", return_value=NAME):
            self.assertIs(system.discover(awg_on=True).server, a)
        with base[0], base[1], base[2], base[3], base[4], base[5], \
                mock.patch.object(system, "awg_hand_stopped", return_value=None), self.assertRaises(system.SysError):
            system.discover(awg_on=True)

    def test_off_switch_wins(self):
        """Выключатель «выключен» — обычный выключенный, не «руками» (политика и ворота — у выключателя)."""
        a = ta.off_files(self.tmp)
        with mock.patch.object(system, "find_amnezia_any", return_value=NAME), \
                mock.patch.object(system, "awg_off_container", return_value=a) as ac, \
                mock.patch.object(system, "awg_hand_stopped") as hs, \
                mock.patch.object(system, "router_target", side_effect=lambda s: tr.FakeRouter(s)):
            system.discover(awg_on=False)
        ac.assert_called_once_with(NAME)
        hs.assert_not_called()


class LeavePendingTest(ta.TmpData):
    """Откат ниже 1.27.0 и удаление панели: правки, ждавшие включения, — прочь (прежняя версия запустила бы сервер с новым
    портом, а Docker публикует прежний), раздел [Interface] «последнего рабочего» обратно, клиенты — нынешние."""

    def test_container(self):
        a = ta.off_files(self.tmp, conf=CONF.replace("51820", "51821") + PEER)
        system.awg_off_save({"mode": "container", "name": NAME, "policy": "always", "own": True, "last": CONF})
        with mock.patch.object(system, "awg_off_container", return_value=a):
            line = system.awg_off_pending_back()
        sc = conf_of(a)
        self.assertEqual((sc.port, len(sc.peers)), (51820, 1))
        self.assertIn("dropped", line)
        rec = system.awg_off_load()
        self.assertNotIn("last", rec)
        self.assertEqual(rec["mode"], "container")               # выключатель — как был: включит откат или удаление дальше

    def test_nothing_pending(self):
        system.awg_off_save({"mode": "container", "name": NAME, "policy": "always", "own": True})
        with mock.patch.object(system, "awg_off_container") as ac:
            self.assertIsNone(system.awg_off_pending_back())
        ac.assert_not_called()

    def test_host(self):
        files = {}
        h_path = system.HostTarget("awg0").conf_path
        files[h_path] = HOST_CONF.replace("51820", "51821") + PEER
        system.awg_off_save({"mode": "host", "unit": "awg-quick@awg0", "last": HOST_CONF})
        with mock.patch.object(system.HostTarget, "read_file", lambda self_, p: files.get(p)), \
                mock.patch.object(system.HostTarget, "write_file",
                                  lambda self_, p, text, mode=0o600: files.__setitem__(p, text)):
            system.awg_off_pending_back()
        self.assertEqual(awgserver.parse(files[h_path]).port, 51820)

    def test_called_before_the_start(self):
        with mock.patch.object(system, "awg_off_pending_back", return_value="x") as pb:
            self.assertEqual(system.awg_on_left(), ["x"])
        pb.assert_called_once()
        src = ta.read("app", "leave.py")
        self.assertLess(src.index("system.awg_off_pending_back()"), src.index("system.awg_policy_back()"))


class ModelTest(unittest.TestCase):
    def test_interface_helpers(self):
        a = awgserver.parse(CONF + PEER)
        b = awgserver.parse(CONF.replace("51820", "51821"))
        self.assertFalse(a.same_interface(b))
        self.assertTrue(a.same_interface(awgserver.parse(CONF)))          # клиенты не в счёт
        c = b.with_interface(a)
        self.assertEqual((c.port, len(c.peers)), (51820, 0))
        d = a.with_interface(b)
        self.assertEqual((d.port, len(d.peers)), (51821, 1))

    def test_switch_model_untouched(self):
        self.assertTrue(protos.is_on({"settings": {}}, "awg"))
        self.assertTrue(Engine.awg_on({"settings": {}}))


if __name__ == "__main__":
    unittest.main()

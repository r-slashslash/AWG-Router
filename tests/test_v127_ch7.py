"""1.27.0, решения по проверке Ч, часть 7 — порт и подсеть сервера: одна проверка на всех путях. Форма «Создать сервер» (Ч2а6.01),
копия (Ч2а6.02), порт и подсеть нового AmneziaWG у установщика рядом с оставленными WireGuard и SOCKS5 (Ч2а6.03, Ч6.13), подсеть на
сети самого сервера или служебная (Ч2а6.05); правка выключенного AmneziaWG переезжает вместе с ним (Ч2а6.04), а подсеть, из которой
уже есть клиенты, не возвращается (Ч6.12); чужое поле и пустой порт — ошибка, а не «сохранено» (Ч2б.01, Ч6.33); итог установщика о
WireGuard — по факту (Ч6.32). Каждая защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне репозитория)."""
import ipaddress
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

from app import awgserver, config, initserver, movehost, protos, socksbox, system, users, wginput  # noqa: E402
from app.api import backup, server as server_api  # noqa: E402
from app.web import HTTPError  # noqa: E402

import test_v121f  # noqa: E402
import test_v127_awgoff as ta  # noqa: E402
import test_v127_awgoff2 as ta2  # noqa: E402
import test_v127_backup as tb  # noqa: E402
import test_v127_p4 as p4  # noqa: E402
import test_v127_p5 as p5  # noqa: E402
import test_v127_p6 as p6  # noqa: E402
import test_v127_router as tr  # noqa: E402

sh_fn = p5.sh_fn
NAME = ta.NAME
DOCKER = (["172.17.0.0/16", "172.18.0.0/16"], [])
PEER50 = "\n[Peer]\nPublicKey = " + "C" * 43 + "=\nAllowedIPs = 10.50.0.2/32\n"


def patch(case, *ps):
    for p in ps:
        p.start()
        case.addCleanup(p.stop)


def addrs(*pairs):
    """Адреса интерфейсов хоста: («eth0», «10.1.2.3/24»), …"""
    return [(n, ipaddress.IPv4Interface(a)) for n, a in pairs]


def nat(net):
    return f"iptables -t nat -A POSTROUTING -s {net} "


# ============================================================================================ Ч2а6.05: какая подсеть годится
class ShapeTest(unittest.TestCase):
    def test_table(self):
        good = ("10.8.1.0/24", "10.0.0.0/8", "192.168.7.0/29", "172.31.0.0/16", "100.64.3.0/24", "203.0.113.0/24", "223.255.255.0/24",
                "1.0.0.0/8", "126.0.0.0/8", "128.0.0.0/8", "169.253.0.0/16")
        bad = ("0.0.0.0/0", "0.0.0.0/8", "0.5.0.0/16", "128.0.0.0/1", "10.0.0.0/7", "127.0.0.0/24", "127.0.0.0/8", "169.254.0.0/16",
               "169.254.9.0/24", "168.0.0.0/7", "224.0.0.0/24", "239.1.0.0/16", "240.0.0.0/8", "255.255.255.0/24", "10.8.5.0/30",
               "10.8.5.5/32", "fd00:8::/64")
        for n in good:
            self.assertTrue(users.subnet_shape_ok(ipaddress.ip_network(n)), n)
        for n in bad:
            self.assertFalse(users.subnet_shape_ok(ipaddress.ip_network(n)), n)
            self.assertFalse(users.subnet_shape_ok(ipaddress.ip_interface(n)), n)
        self.assertFalse(users.subnet_shape_ok(None))


class OwnNetTest(unittest.TestCase):
    """Сети самого сервера: Docker — целиком, а вокруг адреса сервера — только он сам (10.8.1.0/24 внутри 10.0.0.0/8 работает)."""

    def clash(self, net, host=(), docker=DOCKER, skip=()):
        d = mock.patch.object(system, "docker_nets", side_effect=docker if isinstance(docker, Exception) else None, return_value=docker)
        with d, mock.patch.object(wginput, "host_addrs", return_value=addrs(*host)):
            return wginput.own_net_clash(net, skip)

    def test_docker(self):
        for n in ("172.17.0.0/16", "172.17.5.0/24", "172.16.0.0/12"):
            self.assertEqual(self.clash(n), "172.17.0.0/16", n)
        self.assertEqual(self.clash("172.18.0.0/24"), "172.18.0.0/16")
        self.assertIsNone(self.clash("172.19.0.0/24"))

    def test_own_address_not_the_whole_network_around_it(self):
        lan = [("lo", "127.0.0.1/8"), ("eth0", "192.168.1.10/24"), ("eth1", "10.0.0.5/8")]
        self.assertEqual(self.clash("192.168.1.0/24", lan), "192.168.1.0/24")
        self.assertEqual(self.clash("192.168.0.0/16", lan), "192.168.1.0/24")
        self.assertEqual(self.clash("10.0.0.0/24", lan), "10.0.0.0/8")
        self.assertIsNone(self.clash("10.8.1.0/24", lan))                # подсеть по умолчанию у хостера с 10.0.0.0/8
        self.assertIsNone(self.clash("192.168.2.0/24", lan))

    def test_panels_own_interfaces_do_not_count(self):
        mine = [("awg0", "10.8.1.1/24"), ("awgw0", "10.8.2.1/24"), ("awgs0", "10.255.255.242/28"), ("awlink0", "10.8.3.1/28"),
                ("awgr12", "10.8.4.7/32")]
        for n in ("10.8.1.0/24", "10.8.2.0/24", "10.255.255.0/24", "10.8.3.0/24", "10.8.4.0/24"):
            self.assertIsNone(self.clash(n, mine), n)
        for name in ("awgrouter", "awg0-lan", "awgw01", "awgr1x"):                                        # чужие с похожим именем
            self.assertEqual(self.clash("10.9.0.0/24", [(name, "10.9.0.1/24")]), "10.9.0.0/24", name)
        self.assertEqual(self.clash("10.9.0.0/24", [("wg7", "10.9.0.1/24")]), "10.9.0.0/24")
        self.assertIsNone(self.clash("10.9.0.0/24", [("wg7", "10.9.0.1/24")], skip=("wg7",)))            # AWG_IFACE

    def test_docker_silent_the_rest_is_checked(self):
        self.assertIsNone(self.clash("172.17.0.0/16", docker=system.SysError("no docker")))
        self.assertEqual(self.clash("172.17.0.0/16", [("docker0", "172.17.0.1/16")], docker=system.SysError("x")), "172.17.0.0/16")

    def test_addresses_read(self):
        out = json.dumps([{"ifname": "eth0", "addr_info": [{"family": "inet", "local": "10.1.2.3", "prefixlen": 20},
                                                           {"family": "inet6", "local": "fe80::1", "prefixlen": 64}]}])
        with mock.patch.object(system, "run", return_value=tr.cp(out)):
            self.assertEqual(wginput.host_addrs(), addrs(("eth0", "10.1.2.3/20")))
            self.assertEqual(wginput.host_nets(), ["10.1.0.0/20"])
        with mock.patch.object(system, "run", side_effect=FileNotFoundError("ip")):
            self.assertEqual(wginput.host_addrs(), [])


class ServerSubnetTest(ta2.ApiBase):
    """«Сервер»: подсеть на сети этого сервера — ошибка у поля, на диск не ложится ничего; у всех протоколов — та же проверка."""

    def setUp(self):
        super().setUp()
        patch(self, mock.patch.object(system, "docker_nets", return_value=DOCKER),
              mock.patch.object(wginput, "host_addrs", return_value=addrs(("eth0", "192.168.1.10/24"))))

    def test_refused_at_the_field(self):
        a = self.off()
        before = a.read_file(a.conf_path)
        for net, key in (("172.17.0.0/16", "srv.subnet_here"), ("192.168.1.0/24", "srv.subnet_here"), ("127.0.0.0/24", "srv.bad_subnet"),
                         ("224.0.0.0/24", "srv.bad_subnet")):
            with self.assertRaises(users.UserError) as cm:
                self.m.update_server({"address": net})
            self.assertEqual(cm.exception.msg.key, key, net)
            self.assertEqual(server_api.server_field(cm.exception.msg), "address")
        self.assertEqual(a.read_file(a.conf_path), before)
        self.m.update_server({"address": "10.9.0.0/24"})
        self.assertEqual(str(ta2.conf_of(a).network.network), "10.9.0.0/24")

    def test_every_protocol(self):
        self.off()
        for p in protos.PROTOS:
            with self.assertRaises(users.UserError) as cm:
                self.m._subnet_ok("172.18.3.0/24", p)
            self.assertEqual((cm.exception.msg.key, cm.exception.msg.p), ("srv.subnet_here", {"net": "172.18.0.0/16"}))

    def test_current_one_is_not_asked_about(self):
        """Подсеть, которая у сервера уже стоит, — не правка: с ней сохраняется всё остальное."""
        a = self.off(conf=tr.CONF.replace("10.8.1.0/24", "172.17.0.0/16"))
        self.m.update_server({"address": "172.17.0.0/16", "port": 51821})
        self.assertEqual(ta2.conf_of(a).port, 51821)

    def test_the_server_itself_with_another_interface_name(self):
        """AWG_IFACE: адрес самого сервера — не «сеть этого сервера», как бы его интерфейс ни назывался."""
        a = self.off()
        with mock.patch.object(wginput, "host_addrs", return_value=addrs(("wg7", "10.9.0.1/24"))):
            self.assertEqual(self.m.subnet_clash("10.9.0.0/24", []), ("here", "10.9.0.0/24"))
            a.iface = "wg7"
            self.assertIsNone(self.m.subnet_clash("10.9.0.0/24", []))

    def test_demo_asks_nobody(self):
        self.e.target = mock.Mock(kind="demo", spec=["kind"])
        with mock.patch.object(wginput, "own_net_clash", side_effect=AssertionError("asked")):
            self.assertIsNone(self.m.subnet_clash("172.17.0.0/16", []))


# ============================================================================================ Ч2а6.01: «Создать сервер»
class InitHostTest(ta.TmpData):
    """Режим хоста, сервера AmneziaWG нет; WireGuard — 7311 и 10.8.2.0/24, SOCKS5 — 7322 и 10.8.3.0/24."""

    def setUp(self):
        super().setUp()
        self.e = tr.eng()
        self.e.lock, self.e.trigger, self.e.event = mock.MagicMock(), mock.Mock(), mock.Mock()
        self.e.store = mock.Mock(snapshot=lambda: {"settings": {}, "upstreams": []})
        self.m = users.ServerManager(self.e)
        self.t = system.HostTarget("awg0")
        self.t.exists, self.t.awg_off_srv, self.t.wg_net = False, None, None
        self.e.target = self.t
        self.made = []
        wg = awgserver.parse("[Interface]\nAddress = 10.8.2.1/24\nListenPort = 7311\n")
        sx = awgserver.parse("[Interface]\nAddress = 10.8.3.1/24\nListenPort = 7322\n")
        patch(self, mock.patch.object(wginput, "read_conf", return_value=wg), mock.patch.object(socksbox, "read_conf", return_value=sx),
              mock.patch.object(wginput, "subnet", return_value="10.8.2.0/24"),
              mock.patch.object(socksbox, "target_subnet", return_value="10.8.3.0/24"),
              mock.patch.object(wginput, "udp_ports_in_use", return_value={5353}),
              mock.patch.object(system, "docker_nets", return_value=DOCKER),
              mock.patch.object(wginput, "host_addrs", return_value=addrs(("eth0", "192.168.1.10/24"))),
              mock.patch.object(system, "init_host_server", side_effect=lambda t, port, net, params, start=True: self.made.append((port, net))))

    def test_the_same_checks_as_on_the_server_tab(self):
        for port, key in ((7311, "srv.port_busy"), (7322, "srv.port_busy"), (config.PANEL_PORT, "srv.port_busy"), (5353, "srv.port_busy"),
                          (53, "srv.port_dns"), ("+80", "srv.bad_port"), ("٨٠", "srv.bad_port"), (1.5, "srv.bad_port"),
                          (True, "srv.bad_port"), (70000, "srv.bad_port"), (-1, "srv.bad_port"), ("x", "srv.bad_port"), ([], None)):
            if key is None:
                continue
            with self.assertRaises(users.UserError, msg=port) as cm:
                self.m.init_host(port, "10.8.1.0/24")
            self.assertEqual(cm.exception.msg.key, key, port)
        for net, key in (("10.8.2.0/24", "srv.subnet_wg"), ("10.8.3.0/24", "srv.subnet_proto"), ("10.0.0.0/8", "srv.subnet_wg"),
                         ("fd00:8::/64", "srv.bad_subnet"), ("10.8.5.5/32", "srv.bad_subnet"), ("10.8.5.0/30", "srv.bad_subnet"),
                         ("0.0.0.0/0", "srv.bad_subnet"), ("172.17.0.0/16", "srv.subnet_here"), ("x", "srv.bad_subnet")):
            with self.assertRaises(users.UserError, msg=net) as cm:
                self.m.init_host(4712, net)
            self.assertEqual(cm.exception.msg.key, key, net)
        self.assertEqual(self.made, [])

    def test_made_as_asked(self):
        self.m.init_host(4712, "10.8.1.0/24")
        self.m.init_host("4713", "10.9.0.5/24")
        self.assertEqual(self.made, [(4712, "10.8.1.0/24"), (4713, "10.9.0.0/24")])

    def test_empty_is_a_free_one(self):
        free = {p for p in range(1000, 10000)} - {7311, 7322, 4000}
        with mock.patch.object(wginput, "udp_ports_in_use", return_value=free):
            for port in (None, 0, ""):
                self.m.init_host(port, None)
        self.assertEqual(self.made, [(4000, "10.8.1.0/24")] * 3)

    def test_by_itself_takes_what_is_free(self):
        """Сервер по AWG_INIT_PORT делает проход: занятое — не отказ (он ронял бы каждый проход), а свободное."""
        self.m.init_host(7311, "10.8.2.0/24", auto=True)
        port, net = self.made[0]
        self.assertNotIn(port, (7311, 7322, config.PANEL_PORT, 5353))
        self.assertEqual(net, "10.8.1.0/24")
        self.m.init_host(4712, "x", auto=True)
        self.m.init_host(4712, "10.9.0.0/24", auto=True)
        self.assertEqual(self.made[1:], [(4712, "10.8.1.0/24"), (4712, "10.9.0.0/24")])

    def test_by_itself_past_everything_taken(self):
        """…и мимо подсетей WireGuard и SOCKS5, сетей Docker и адресов хоста."""
        with mock.patch.object(wginput, "subnet", return_value="10.8.1.0/24"), \
                mock.patch.object(wginput, "host_addrs", return_value=addrs(("eth0", "10.8.2.9/24"))):
            self.m.init_host(4712, config.AWG_INIT_SUBNET, auto=True)
        self.assertEqual(self.made, [(4712, "10.8.4.0/24")])

    def test_there_is_one_already(self):
        self.t.exists = True
        with self.assertRaises(users.UserError) as cm:
            self.m.init_host(4712, "10.8.1.0/24")
        self.assertEqual(cm.exception.msg.key, "srv.already_exists")

    def test_api_names_the_field(self):
        for body, field in (({"port": 7311, "subnet": "10.8.1.0/24"}, "port"), ({"port": 4712, "subnet": "10.8.2.0/24"}, "address")):
            with mock.patch.object(server_api, "engine", mock.Mock(srv=self.m)), self.assertRaises(HTTPError) as cm:
                server_api.init_server(type("R", (), {"json": lambda s: body})())
            self.assertEqual((cm.exception.code, cm.exception.field), (400, field))

    def test_form_fields_have_names(self):
        out = p4.node_page("return srvCreate();", p4.srv_view())
        self.assertRegex(out, r'id="i-port" data-field="port"')
        self.assertRegex(out, r'id="i-subnet" data-field="address"')


class InitPassTest(unittest.TestCase):
    """Проход режима хоста с AWG_INIT_PORT, равным порту WireGuard: сервер делается, проход идёт дальше — WireGuard и SOCKS5 под
    присмотром."""

    def test_pass_goes_on(self):
        o = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
        o.setUp()
        self.addCleanup(o.doCleanups)
        t = system.HostTarget("awg0")
        t.ns, t.native = o.ns, o.ns
        e, seen, made = o.e, [], []
        e.event = mock.Mock()
        wg = awgserver.parse("[Interface]\nAddress = 10.8.1.1/24\nListenPort = 4712\n")
        rec = os.path.join(tempfile.mkdtemp(), "init-server")
        patch(self, mock.patch.object(config, "AWG_INIT_PORT", 4712), mock.patch.object(system, "INIT_SERVER", rec),
              mock.patch.object(wginput, "read_conf", return_value=wg), mock.patch.object(wginput, "subnet", return_value="10.8.1.0/24"),
              mock.patch.object(wginput, "udp_ports_in_use", return_value=set()), mock.patch.object(socksbox, "read_conf", return_value=None),
              mock.patch.object(system, "docker_nets", return_value=([], [])), mock.patch.object(wginput, "host_addrs", return_value=[]),
              mock.patch.object(system, "awg_off_host", return_value=None), mock.patch.object(system, "awg_switch_off_host", return_value=False),
              mock.patch.object(system, "init_host_server", side_effect=lambda t, port, net, params, start=True: (
                  made.append((port, net)), setattr(t, "exists", True))),
              mock.patch.object(e, "_sync_wg_input", side_effect=lambda t, st: seen.append(t)), mock.patch.object(e, "_sync_socks_input"))
        try:
            o.reconcile(t)
        except Exception:  # noqa: BLE001 — дальше прохода поддельной цели не хватает
            pass
        self.assertEqual(len(made), 1)
        self.assertNotEqual(made[0][0], 4712)
        self.assertEqual(made[0][1], "10.8.2.0/24")
        self.assertEqual(len(seen), 1)                                   # до WireGuard этот же проход дошёл


# ============================================================================================ Ч6.12: подсеть с клиентами остаётся
class KeptSubnetTest(unittest.TestCase):
    LAST = awgserver.parse(ta2.HOST_CONF)

    def edited(self, peers=PEER50, net="10.50.0.0/24"):
        sc = awgserver.parse(ta2.HOST_CONF + peers)
        sc.set("ListenPort", "4799")
        sc.set("S1", "77")
        awgserver.retarget_nat(sc, "10.8.1.0/24", net)
        sc.set("Address", net.replace(".0/", ".1/"))
        return sc

    def test_clients_of_the_new_subnet_keep_it(self):
        sc = self.edited().with_interface(self.LAST)
        self.assertEqual((sc.port, sc.get("S1")), (51820, ""))           # порт и маскировка — прежние
        self.assertEqual(sc.get("Address"), "10.50.0.1/24")
        for k in ("PostUp", "PostDown"):
            self.assertIn("-s 10.50.0.0/24 ", sc.get(k))                 # и NAT — их подсети
            self.assertEqual([x for x, _ in sc.iface].count(k), 1)
        self.assertEqual([x for x, _ in sc.iface].count("Address"), 1)
        self.assertEqual(sc.get("PrivateKey"), "x")
        self.assertEqual([p.ip for p in sc.peers], ["10.50.0.2"])

    def test_no_clients_everything_back(self):
        sc = self.edited(peers="").with_interface(self.LAST)
        self.assertTrue(sc.same_interface(self.LAST))

    def test_switched_off_client_counts_too(self):
        sc = self.edited()
        sc.peers[0].enabled = False
        self.assertEqual(sc.with_interface(self.LAST).get("Address"), "10.50.0.1/24")

    def test_same_or_wider_old_subnet(self):
        """Клиенты помещаются в прежнюю подсеть (она шире или та же) — возвращается всё, как раньше; адрес клиента, которого не было
        ни в одной из подсетей (чужой сервер), не решает ничего."""
        wide = awgserver.parse("[Interface]\nAddress = 10.50.0.1/16\nListenPort = 1\n")
        self.assertEqual(self.edited().with_interface(wide).get("Address"), "10.50.0.1/16")
        odd = self.edited(peers="\n[Peer]\nPublicKey = " + "C" * 43 + "=\nAllowedIPs = 192.168.77.2/32\n")
        self.assertEqual(odd.with_interface(self.LAST).get("Address"), "10.8.1.1/24")


class KeptSubnetPathsTest(ta.TmpData):
    """Неудачное включение (контейнер, хост), откат и удаление «оставить» — клиенты новой подсети остаются при своих адресах."""
    CONT = awgserver.parse(tr.CONF)

    def off_files(self):
        sc = awgserver.parse(tr.CONF + PEER50)
        sc.set("Address", "10.50.0.0/24")
        sc.set("S1", "77")
        return ta.off_files(self.tmp, conf=sc.render())

    def test_container_did_not_come_up(self):
        a = self.off_files()
        system.awg_off_save({"mode": "container", "name": NAME, "policy": "always", "own": True, "last": tr.CONF})
        dk = ta2.FakeDockerRe(running=False, policy="no")
        with dk.patches()[0], dk.patches()[1], mock.patch.object(system, "_iface_in", return_value=False), \
                mock.patch.object(system, "gate_close"), mock.patch.object(system, "gate_open"), mock.patch.object(system.time, "sleep"), \
                mock.patch.object(system, "RESTART_UP_SECS", 0), mock.patch.object(system, "awg_off_container", return_value=a):
            system.awg_switch_on_container()
        system.awg_switched.clear()
        sc = ta2.conf_of(a)
        self.assertEqual((sc.get("S1"), str(sc.network.network)), ("", "10.50.0.0/24"))

    def test_rollback_and_uninstall(self):
        a = self.off_files()
        system.awg_off_save({"mode": "container", "name": NAME, "policy": "always", "own": True, "last": tr.CONF})
        with mock.patch.object(system, "awg_off_container", return_value=a):
            line = system.awg_off_pending_back()
        self.assertEqual((ta2.conf_of(a).get("S1"), str(ta2.conf_of(a).network.network)), ("", "10.50.0.0/24"))
        self.assertIn("its new subnet stays", line)                      # установщик говорит, что осталось, а не «сброшено всё»

    def test_host_did_not_come_up(self):
        h = ta2.SwitchOnHostTest("test_up_new_port_to_ufw")
        h.setUp()
        self.addCleanup(h.doCleanups)
        system.awg_off_save({"mode": "host", "unit": "awg-quick@awg0", "last": ta2.HOST_CONF})
        sc = KeptSubnetTest().edited()
        t, calls, files = h.host(sc.render(), up=False)
        system.awg_switch_on_host(t)
        system.awg_switched.clear()
        got = awgserver.parse(files[t.conf_path])
        self.assertEqual((got.port, got.get("Address")), (51820, "10.50.0.1/24"))
        self.assertIn(nat("10.50.0.0/24"), got.get("PostUp"))
        # ufw о прежнем порте мог не знать: сервер переехал из контейнера выключенным, с новым портом (Ч2а6.04)
        i = calls.index(["ufw", "allow", "51820/udp", "comment", "awg-router"])
        self.assertLess(calls.index(["systemctl", "stop", "awg-quick@awg0"]), i)


# ============================================================================================ Ч2а6.04: правка переезжает вместе с сервером
class MoveWithEditTest(ta.TmpData):
    KEY = "A" * 43 + "="
    BASE = f"[Interface]\nPrivateKey = {KEY}\nAddress = 10.8.1.0/24\nListenPort = 4712\nJc = 4\nS1 = 20\n"

    def setUp(self):
        super().setUp()
        self.src = os.path.join(self.tmp, "src")
        os.makedirs(self.src)

    def source(self, text):
        with open(os.path.join(self.src, "awg0.conf"), "w") as f:
            f.write(text)

    def edit(self, text, port="4799", net=None, s1=None):
        sc = awgserver.parse(text)
        if port:
            sc.set("ListenPort", port)
        if s1:
            sc.set("S1", s1)
        if net:
            awgserver.retarget_nat(sc, "10.8.1.0/24", net)
            sc.set("Address", net)
        return sc.render()

    def test_the_record_of_the_other_mode_is_not_this_servers(self):
        sc = awgserver.parse(self.edit(self.BASE))
        with mock.patch.object(system, "awg_off_load", return_value={"mode": "container", "last": self.BASE}):
            self.assertEqual(movehost.pending_last(sc, "container").port, 4712)
            self.assertIsNone(movehost.pending_last(sc, "host"))
            self.assertIsNone(movehost.pending_last(awgserver.parse(self.BASE), "container"))     # ждать нечему

    def to_host(self, off=True):
        files = {}

        class Host(system.HostTarget):
            def host_path(s, p):
                return self.tmp + "/host" + p

            def native(s, cmd, **kw):
                return tr.cp()

            def write_file(s, p, text, mode=0o600):
                files[os.path.basename(p)] = text

            def is_up(s):
                return True
        with mock.patch.object(movehost, "host_target", lambda: Host("awg0")), mock.patch.object(system, "install_host_runtime"), \
                mock.patch.object(movehost, "write_hold"), mock.patch.object(system, "open_firewall_udp"):
            out = movehost.install(self.src, off=off)
        return out, awgserver.parse(files["awg0.conf"])

    def test_container_to_host(self):
        self.source(self.edit(self.BASE, net="10.50.0.0/24", s1="77") + PEER50)
        system.awg_off_save({"mode": "container", "name": NAME, "own": True, "policy": "always", "last": self.BASE})
        out, sc = self.to_host()
        self.assertEqual(out, "port=4799 clients=1 off")
        self.assertEqual((sc.port, sc.get("S1"), str(sc.network.network)), (4799, "77", "10.50.0.0/24"))
        self.assertIn(nat("10.50.0.0/24"), sc.get("PostUp"))
        rec = system.awg_off_load()
        self.assertEqual((rec["mode"], rec["unit"]), ("host", "awg-quick@awg0"))
        last = system.awg_off_last(rec)
        self.assertEqual((last.port, last.get("S1"), str(last.network.network)), (4712, "20", "10.8.1.0/24"))
        self.assertIn(nat("10.8.1.0/24"), last.get("PostUp"))            # вернётся — не останется без NAT хоста
        self.assertIn(nat("10.8.1.0/24").replace("-A", "-D"), last.get("PostDown"))
        self.assertEqual(system.awg_held_ports(), [4712])

    def test_container_to_host_nothing_waits(self):
        self.source(self.BASE)
        for last in (None, self.BASE):
            system.awg_off_save({"mode": "container", "name": NAME, "own": True, **({"last": last} if last else {})})
            out, sc = self.to_host()
            self.assertEqual((out, sc.port), ("port=4712 clients=0 off", 4712))
            self.assertNotIn("last", system.awg_off_load())

    def test_switched_on_takes_nothing_from_a_record(self):
        """Включённый: запись прошлого выключения (если осталась) ни при чём."""
        self.source(self.BASE)
        system.awg_off_save({"mode": "container", "name": NAME, "own": True, "last": self.edit(self.BASE, port="5000")})
        self.assertEqual(self.to_host(off=False)[0], "port=4712 clients=0")

    def to_own(self, off=True):
        out = os.path.join(self.tmp, "own")
        os.makedirs(out, exist_ok=True)
        line = movehost.to_own(self.src, out, off=off)
        with open(os.path.join(out, "awg0.conf")) as f:
            return line, awgserver.parse(f.read())

    def host_base(self):
        sc = awgserver.parse(self.BASE.replace("10.8.1.0/24", "10.8.1.1/24"))
        awgserver.safe_hooks(sc, True)
        return sc.render()

    def test_host_to_container(self):
        base = self.host_base()
        self.source(self.edit(base, net="10.50.0.0/24", s1="77") + PEER50)
        system.awg_off_save({"mode": "host", "unit": "awg-quick@awg0", "last": base})
        line, sc = self.to_own()
        # контейнер создаётся с портом, на котором сервер работал последним; новый ждёт включения (recreate_with_port)
        self.assertEqual(line, "port=4712 clients=1 new=4799")
        self.assertEqual((sc.port, sc.get("S1"), str(sc.network.network)), (4799, "77", "10.50.0.0/24"))
        self.assertEqual([k for k, _ in sc.iface if k in awgserver.HOOK_KEYS], [])

    def test_host_to_container_port_the_same(self):
        base = self.host_base()
        self.source(self.edit(base, port=None, s1="77"))
        system.awg_off_save({"mode": "host", "unit": "awg-quick@awg0", "last": base})
        line, sc = self.to_own()
        self.assertEqual((line, sc.get("S1")), ("port=4712 clients=0", "77"))

    def test_switched_on_there_after_the_move(self):
        """Целиком: правка порта на хосте → переезд → включение. Docker публикует прежний порт — контейнер пересоздаётся с новым."""
        base = self.host_base()
        self.source(self.edit(base))
        rec_path = system.AWG_OFF
        system.awg_off_save({"mode": "host", "unit": "awg-quick@awg0", "last": base})
        line, sc = self.to_own()
        sh = p5.Shell("run_sh")
        sh.setUp()
        self.addCleanup(sh.doCleanups)
        with open(rec_path) as f, open(os.path.join(sh.data, "awg-off.json"), "w") as g:
            g.write(f.read())
        sh.run_sh(sh_fn("awg_off_to_container") + f"awg_off_to_container {NAME} moved\n")
        with open(os.path.join(sh.data, "awg-off.json")) as f:
            system.awg_off_save(json.load(f))
        a = ta.off_files(self.tmp, conf=sc.render())
        dk = ta2.FakeDockerRe(running=False, policy="no", port=4712)
        with dk.patches()[0], dk.patches()[1], mock.patch.object(system, "_iface_in", return_value=True), \
                mock.patch.object(system, "gate_close"), mock.patch.object(system, "gate_open"), mock.patch.object(system.time, "sleep"), \
                mock.patch.object(system, "awg_off_container", return_value=a), mock.patch.object(system, "recreate_with_port") as rp:
            system.awg_switch_on_container()
        self.assertEqual(rp.call_args.args[3:5], (4712, 4799))
        prev = awgserver.parse(rp.call_args.args[5])
        self.assertEqual((prev.port, prev.get("PostUp")), (4712, ""))


class MoveEditInstallerTest(p6._HostBase):
    """Установщик: «последний рабочий» — в записи о контейнере, без команд хоста; порт в итоге — тот, что ждёт включения."""
    LAST = ("[Interface]\nPrivateKey = k\nAddress = 10.8.1.1/24\nListenPort = 4712\nSaveConfig = true\nJc = 4\n"
            "PostUp = iptables -A x; true\n  PostDown=iptables -D x\n\n[Peer]\nPublicKey = p\nAllowedIPs = 10.8.1.2/32\n")

    def test_record(self):
        self.off_record(last=self.LAST)
        self.run_sh(sh_fn("awg_off_to_container") + "awg_off_to_container amnezia-awg2 moved\n")
        rec = self.record()
        self.assertEqual((rec["mode"], rec["name"], rec["own"], rec["policy"]), ("container", "amnezia-awg2", True, "always"))
        want = awgserver.parse(self.LAST)
        awgserver.safe_hooks(want, False)
        want.iface = [(k, v) for k, v in want.iface if k != "SaveConfig"]
        got = awgserver.parse(rec["last"])
        self.assertTrue(got.same_interface(want))
        self.assertEqual(len(got.peers), 1)

    def test_a_new_server_takes_nothing(self):
        """Новая установка поверх папки, где прежний сервер был выключен с ждущей правкой: его ключ новому серверу не нужен."""
        self.off_record(last=self.LAST)
        self.run_sh(sh_fn("awg_off_to_container") + "awg_off_to_container amnezia-awg2\n")
        self.assertNotIn("last", self.record())
        self.off_record()
        self.run_sh(sh_fn("awg_off_to_container") + "awg_off_to_container amnezia-awg2 moved\n")
        self.assertNotIn("last", self.record())
        i = p5.SH.index('if [ "${AWG_OFF_NEW:-0}" = 1 ]; then\n    awg_off_to_container')
        self.assertIn('awg_off_to_container "$SRV_NAME"\n', p5.SH[i:i + 120])

    def move(self, **env):
        return self.run_sh(self.vars() + 'AMN=""; AMN_STOPPED=""; AWG_MODE=container\n' + p6.MOVE
                           + 'move_host; echo "rc=$? AMN=${AMN:-} STOPPED=${AMN_STOPPED:-} MODE=$AWG_MODE"\n', **env)

    def test_move(self):
        self.off_record(last=self.LAST)
        r, _ = self.move(OWN_OUT="port=4712 clients=2 new=4799")
        self.assertIn("rc=0 AMN=amnezia-awg2 STOPPED=off", r.stdout, r.stdout + r.stderr)
        c = self.get_state()["amnezia-awg2"]
        self.assertEqual(c["ports"], {"4712/udp": "4712"})
        self.assertIn("switched off as in the panel: UDP port 4799, the same keys and clients", r.stdout)
        self.assertIn("ListenPort = 4712", self.record()["last"])

    def test_the_old_port_may_be_taken(self):
        """AmneziaWG выключили, чтобы отдать его порт, и сменили порт: прежний занят — переезду это не мешает, он не запускается."""
        self.off_record(last=self.LAST)
        r, _ = self.move(OWN_OUT="port=4712 clients=2 new=4799", SS_BUSY="4712")
        self.assertIn("rc=0 AMN=amnezia-awg2 STOPPED=off", r.stdout)
        self.setUp()
        r, _ = self.move(OWN_OUT="port=4712 clients=2", SS_BUSY="4712")
        self.assertIn("rc=1", r.stdout)
        self.assertIn("UDP port 4712 is taken by another program", r.stdout)

    def test_cut_off_move_is_finished_with_it(self):
        src = p6.RECOVER + sh_fn("recover_cut")
        self.assertIn('host) awg_off_to_container "$SRV_NAME" moved ;;', src)


# ============================================================================================ Ч2а6.03, Ч6.13: новый сервер рядом с оставленными
class KeptServersTest(p5.Shell):
    PORTS = ('AWG_AVOID=" 1194 "\n' + sh_fn("udp_busy") + sh_fn("replaced_port") + sh_fn("conf_port") + sh_fn("awg_port_problem")
             + sh_fn("awg_random_problem") + sh_fn("random_port"))

    def keep(self, wg=None, socks=None):
        self.sxd = os.path.join(self.tmp, "awg-server", "socks")
        for d, name, conf in ((self.wgd, "awgw0.conf", wg), (self.sxd, socksbox.CONF_NAME, socks)):
            if conf:
                os.makedirs(d, exist_ok=True)
                with open(os.path.join(d, name), "w") as f:
                    f.write(f"[Interface]\nPrivateKey = k\nAddress = {conf[1]}\nListenPort = {conf[0]}\n\n[Peer]\nAllowedIPs = 10.8.9.2/32\n")
        return f'SOCKS_DATA="{self.sxd}"\n'

    def test_port(self):
        pre = self.keep((5465, "10.8.2.1/24"), (7152, "10.8.3.1/24"))
        r, _ = self.run_sh(pre + self.PORTS + "for p in 5465 7152 5466; do echo \"$p:$(awg_port_problem $p)\"; done\n")
        self.assertEqual(r.stdout.splitlines(), ["5465:Port 5465 is the WireGuard server's, pick another",
                                                 "7152:Port 7152 is the SOCKS5 server's, pick another", "5466:"], r.stderr)

    def test_random_port_goes_around(self):
        pre = self.keep((1001, "10.8.2.1/24"), (1003, "10.8.3.1/24"))
        r, _ = self.run_sh(pre + self.PORTS + "for i in 1 2 3 4 5 6 7 8; do random_port 1001 1004 awg_random_problem; done\n")
        self.assertEqual(set(r.stdout.split()) - {"1002", "1004"}, set(), r.stdout)

    def test_nothing_kept(self):
        r, _ = self.run_sh(self.PORTS + 'echo "$(awg_port_problem 5465)|"\n')
        self.assertEqual(r.stdout, "|\n", r.stderr)

    def nets(self, docker="", ip=""):
        for n, text in (("docker", f'case "$*" in "network ls -q") echo id1;; "network inspect"*) printf "{docker}";; esac'),
                        ("ip", f'printf "{ip}"')):
            with open(os.path.join(self.bin, n), "w") as f:
                f.write("#!/bin/bash\n" + text + "\n")
        pre = self.keep((5465, "10.8.1.1/24"), (7152, "10.8.2.1/24"))
        r, _ = self.run_sh(pre + sh_fn("taken_nets") + "taken_nets\n")
        return r.stdout.split()

    def test_taken_nets(self):
        ip = "".join(f"{i}: {n}    inet {a} brd x scope global {n}\\n" for i, n, a in (
            (1, "lo", "127.0.0.1/8"), (2, "eth0", "10.0.0.5/8"), (3, "awg0", "10.8.7.1/24"), (4, "awgw0", "10.8.8.1/24"), (5, "awgr3", "10.8.1.9/32"),
            (6, "awgs0", "10.255.255.242/28"), (7, "wg7", "10.8.3.1/24")))
        got = self.nets("172.17.0.0/16\\nfd00::/64\\n\\n", ip)
        self.assertEqual(got, ["10.8.1.1/24", "10.8.2.1/24", "172.17.0.0/16", "127.0.0.1/32", "10.0.0.5/32", "10.8.3.1/32"])
        self.assertEqual(wginput.pick_subnet(None, got), "10.8.4.0/24")
        self.assertEqual(wginput.pick_subnet(None, ["10.0.0.5/32"]), "10.8.1.0/24")          # хостер с 10.0.0.0/8 — подсеть прежняя

    def test_installer_hands_them_over(self):
        self.keep((5465, "10.8.1.1/24"))
        i = p5.SH.index("  mapfile -t _busy < <(taken_nets)")
        cut = p5.SH[i:p5.SH.index("\n  docker tag", i)]
        r, ls = self.run_sh('taken_nets() { printf "10.8.1.1/24\\n172.17.0.0/16\\n"; }; AWG_PORT=4712; IMAGE=img\n' + cut + "\n")
        line = next(x for x in ls if "app.initserver" in x)
        self.assertIn("--port 4712 --busy=10.8.1.1/24 --busy=172.17.0.0/16", line)
        r, ls = self.run_sh("taken_nets() { :; }; AWG_PORT=4712; IMAGE=img\n" + cut + "\n")
        self.assertTrue(next(x for x in ls if "app.initserver" in x).endswith("--port 4712"), r.stderr)


class InitServerTest(unittest.TestCase):
    def make(self, *args):
        d = tempfile.mkdtemp()
        with mock.patch.object(system, "genkey", return_value=("k", "p")), mock.patch.object(system, "local_awg", return_value="psk"), \
                mock.patch("builtins.print"):
            self.assertEqual(initserver.main(["--out", d, "--port", "4712", *args]), 0)
        with open(os.path.join(d, "awg0.conf")) as f:
            return awgserver.parse(f.read()).get("Address")

    def test_subnet(self):
        self.assertEqual(self.make(), "10.8.1.0/24")                      # как всегда, пока никому не мешает
        self.assertEqual(self.make("--busy=10.8.1.1/24", "--busy=10.8.2.1/24"), "10.8.3.0/24")
        self.assertEqual(self.make("--busy=10.8.1.1/24", "--subnet", "10.7.0.0/24"), "10.7.0.0/24")


# ============================================================================================ Ч6.32: итог — по факту
class WgSummaryTest(p5.Shell):
    BODY = p5.UFW + sh_fn("wg_port") + sh_fn("wg_switched_off") + sh_fn("wg_runs") + sh_fn("wg_summary")

    def summary(self, mode="container", **env):
        os.makedirs(self.wgd, exist_ok=True)
        with open(os.path.join(self.wgd, "awgw0.conf"), "w") as f:
            f.write("[Interface]\nListenPort = 9205\n")
        return self.run_sh(self.BODY + f'AWG_MODE={mode}; WG_WHERE="there"\nwg_summary 1\n', **env)[0].stdout

    def test_container(self):
        for st in ({}, {"awg-router-wg": {"status": "exited"}}):
            self.set_state(st)
            out = self.summary()
            self.assertIn("WARN WireGuard server: not running yet (there, UDP port 9205)", out)
            self.assertNotIn("OK WireGuard server", out)
        self.set_state({"awg-router-wg": {"status": "running"}})
        self.assertEqual(self.summary(), "OK WireGuard server: there, UDP port 9205\n")

    def test_host(self):
        self.assertEqual(self.summary("host"), "OK WireGuard server: there, UDP port 9205\n")
        self.assertIn("WARN WireGuard server: not running", self.summary("host", SYSTEMCTL_REFUSE="awg-router-wg"))


# ============================================================================================ Ч2б.01, Ч6.33: чужое поле и пустой порт
class ForeignKeysTest(unittest.TestCase):
    def put(self, body):
        srv = mock.Mock()
        srv.update_server.return_value = srv.update_wg.return_value = srv.update_socks.return_value = {}
        eng = mock.Mock(srv=srv)
        with mock.patch.object(server_api, "engine", eng), mock.patch.object(server_api, "tls", mock.Mock()), \
                mock.patch.object(server_api, "store", mock.Mock()), mock.patch.object(server_api.srcaddr, "out_hosts", return_value=[]):
            eng.inbound_ips.return_value = []
            server_api.put_server(type("R", (), {"json": lambda s: body})())
        return srv

    def refused(self, body):
        with self.assertRaises(HTTPError) as cm:
            srv = self.put(body)
            self.fail(f"{body}: {srv.mock_calls}")
        self.assertEqual(cm.exception.code, 400)
        return cm.exception.detail.key, cm.exception.field

    def test_at_its_field(self):
        for body, field in (({"bogus": 1}, "bogus"), ({"accept": {"internet": False}}, "accept"), ({"wg": {"dom_filter": True}}, "wg.dom_filter"),
                            ({"wg": {"client_dns": "9.9.9.9"}}, "wg.client_dns"), ({"wg": {"accept": {}}}, "wg.accept"),
                            ({"wg": {"awg_on": True}}, "wg.awg_on"), ({"wg": {"params": {}}}, "wg.params"), ({"on": True}, "on"),
                            ({"socks": {"client_mtu": 1300}}, "socks.client_mtu"), ({"client_mtu": 1300, "wg": {"bogus": 1}}, "wg.bogus")):
            self.assertEqual(self.refused(body), ("err.bad_value", field), body)

    def test_empty_subnet(self):
        for body, field in (({"address": ""}, "address"), ({"wg": {"address": ""}}, "wg.address"), ({"socks": {"address": None}}, "socks.address")):
            self.assertEqual(self.refused(body), ("srv.bad_subnet", field), body)

    def test_everything_the_tab_sends(self):
        """Имена полей — из самой вкладки (server.js: f, dns и выключатель) и окна адреса панели."""
        js = p4.read("app", "static", "js", "server.js")
        cut = js[js.index("    const dns = {};"):js.index("    const body = awg ?")]
        names = set(re.findall(r"\b(?:f|dns)\.(\w+) =", cut)) | set(re.findall(r"(\w+): \$\(", cut)) - {"internet", "local", "down", "up"}
        self.assertTrue({"client_host", "extra_hosts", "out_main", "out_hosts", "client_dns", "panel_dns", "panel_dns_enc", "client_mtu",
                         "port", "address", "accept", "params", "client_to_client", "shaping"} <= names, names)
        dns = set(protos.DNS_FIELDS)
        self.put({"confirm": False, "awg_on": True, "public_host": "x", "shaping": {}, **{k: "1" for k in names - {"accept", "shaping"}}})
        wg = {k: "1" for k in names - dns - {"accept", "params", "shaping"}}
        self.put({"confirm": True, "client_dns": "1.1.1.1", "wg": {**wg, "on": True, "shaping": {}}})
        self.put({"socks": {"on": True, "shaping": {}, **{k: "1" for k in (*protos.ADDR_FIELDS, "port", "address", "docker_visible", "accept")}}})

    def test_speed_limit_keys(self):
        """Опечатка в имени лимита молча снимала лимит."""
        m = users.ServerManager.__new__(users.ServerManager)
        for p, field in (("awg", "shaping"), ("wg", "wg.shaping"), ("socks", "socks.shaping")):
            with self.assertRaises(HTTPError) as cm:
                m._section_patch(p, {"shaping": {"dwon": 5}}, {"settings": {}})
            self.assertEqual((cm.exception.detail.key, cm.exception.field), ("err.bad_value", field))
            self.assertEqual(m._section_patch(p, {"shaping": {"down": 5, "up": None}}, {"settings": {}})["shaping"], {"down": 5.0})
        from app import checks
        self.assertEqual(checks.shaping_limits({"down": 5, "x": 1}), {"down": 5.0})     # копия: лишнее пропускается, как везде в ней


class EmptyPortTest(ta2.ApiBase):
    def test_api(self):
        a = self.off()
        for v in (0, "", "0"):
            with self.assertRaises(users.UserError, msg=v) as cm:
                self.m.update_server({"port": v})
            self.assertEqual(cm.exception.msg.key, "srv.bad_port")
        self.m.update_server({"port": None, "params": {"S1": "77"}})
        self.assertEqual((ta2.conf_of(a).port, ta2.conf_of(a).get("S1")), (51820, "77"))

    def save(self, port, addr="10.8.1.0/24", proto="awg", dis=False):
        """Начало «Сохранить» вкладки: что скажет и у какого поля, пока ничего не ушло."""
        js = p4.read("app", "static", "js", "server.js")
        cut = js[js.index('    const addr = $("#s-addr").value.trim(), port = c.port;'):js.index("    if (!socksAcceptOk())")]
        code = ("const marks = []; markField = (e) => marks.push(e.field); const P = srvProto, V = srvView(), c = srvChanges();\n"
                "const go = () => {\n" + cut + '\nLOG.toast.push("sent"); };\ngo(); return [LOG.toast, marks, c.portMoved];')
        return p4.node_page(code, p4.srv_view(), proto=proto, dom={"#s-port": {"value": port, "disabled": dis},
                                                                   "#s-addr": {"value": addr, "disabled": dis}})

    def test_tab(self):
        self.assertEqual(self.save(""), [["srv.bad_port"], ["port"], False])
        self.assertEqual(self.save("0"), [["srv.bad_port"], ["port"], False])
        self.assertEqual(self.save("", proto="wg", addr="10.8.2.0/24"), [["srv.bad_port"], ["wg.port"], False])
        self.assertEqual(self.save("47823"), [["sent"], [], False])
        self.assertEqual(self.save("47824"), [["sent"], [], True])
        self.assertEqual(self.save("47823", addr=""), [["srv.bad_subnet"], ["address"], False])
        self.assertEqual(self.save("", addr="", dis=True), [["sent"], [], False])            # сервера ещё нет: поля закрыты


class EngineChoiceTest(unittest.TestCase):
    """Смена движка: у выключенного сервера вкладка не говорит «Сервер перезапускается» (Ч2а.01)."""

    def test_words(self):
        js = p4.read("app", "static", "js", "server.js")
        expr = re.search(r"else toast\((t\(r\.reboot \?.*\))\);\n", js).group(1)
        for r, key in (({"action": "restarted"}, "srv.restarting"), ({"action": "saved"}, "toast.settings_saved"),
                       ({"action": "saved", "reboot": True}, "eng.go_reboot")):
            self.assertEqual(p4.node_page(f"const r = {json.dumps(r)}; return {expr};", p4.srv_view()), key)


# ============================================================================================ Ч2а6.02, Ч2а6.05: копия
class BackupSubnetTest(tb.Base):
    def setUp(self):
        super().setUp()
        self.docker = mock.Mock(return_value=([], []))
        self.addrs = mock.Mock(return_value=[])
        patch(self, mock.patch.object(system, "docker_nets", self.docker), mock.patch.object(wginput, "host_addrs", self.addrs))

    def awg_backup(self, net):
        b = tb.old_backup()
        conf = awgserver.parse(b["server"]["files"][b["server"]["conf"]])
        conf.set("Address", net)
        b["server"]["files"][b["server"]["conf"]] = conf.render()
        return b

    def here(self, net):
        sc = awgserver.parse(self.t.read_file(self.t.conf_path))
        sc.set("Address", net)
        self.t.write_file(self.t.conf_path, sc.render())

    def test_shape(self):
        for net in ("10.8.5.0/30", "10.8.5.5/32", "127.0.0.0/24"):
            d = self.refused(self.awg_backup(net), "err.backup_field", server=True, server_wg=False)
            self.assertEqual(d.p, {"field": "server.conf"})

    def test_the_same_odd_subnet_comes_back(self):
        """Чужой сервер с узкой подсетью, который панель подхватила: его собственная копия восстанавливается."""
        self.here("10.8.5.1/30")
        self.restore(self.awg_backup("10.8.5.2/30"), server=True, server_wg=False)
        self.assertEqual(self.awg_net(), "10.8.5.0/30")
        self.refused(self.awg_backup("10.8.6.0/30"), "err.backup_field", server=True, server_wg=False)

    def test_on_a_network_of_this_server(self):
        self.t.kind = "router"
        self.docker.return_value = (["172.17.0.0/16"], [])
        self.put_wg(tb.wg_conf(net="10.8.3.1/24", peers=[]))
        d = self.refused(self.backup_with_wg(tb.wg_conf(net="172.17.9.1/24", peers=[])), "err.backup_subnet_here")
        self.assertEqual(d.p, {"proto": "WireGuard", "backup": "172.17.9.0/24", "net": "172.17.0.0/16"})
        with mock.patch.object(tb.panel.engine.srv, "subnet_follows_conf", return_value=True):
            d = self.refused(self.awg_backup("172.17.0.0/16"), "err.backup_subnet_here", server=True, server_wg=False)
        self.assertEqual(d.p["proto"], "AmneziaWG")

    def test_own_backup_comes_back(self):
        """Подсеть уже стоит на этом сервере (и пересекается с сетью Docker, появившейся потом) — его копия возвращается."""
        self.t.kind = "router"
        self.docker.return_value = (["172.17.0.0/16"], [])
        self.put_wg(tb.wg_conf(net="172.17.9.1/24", peers=[]))
        self.assertTrue(self.restore(self.backup_with_wg(tb.wg_conf(net="172.17.9.1/24", peers=[])))["ok"])
        self.here("172.17.3.0/24")
        self.assertIsNone(backup._check_subnets(awgserver.parse("[Interface]\nAddress = 172.17.3.0/24\n"), None, None,
                                                awgserver.parse("[Interface]\nAddress = 172.17.3.0/24\n")))
        with self.assertRaises(HTTPError):
            backup._check_subnets(awgserver.parse("[Interface]\nAddress = 172.17.3.0/24\n"), None, None, None)
        self.assertTrue(self.restore(self.awg_backup("172.17.3.0/24"), server=True, server_wg=False)["ok"])
        self.assertEqual(self.awg_net(), "172.17.3.0/24")


if __name__ == "__main__":
    unittest.main()

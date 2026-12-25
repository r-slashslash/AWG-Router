"""1.27.0, этап 4, часть 2 — свои порты дополнительных входящих адресов (#58): что вписывают (одна проверка портов в обе стороны, занятость по
UDP и по адресу, пересылка), куда и кому ведёт таблица хоста inet awgr_in, ворота порта, уборка записей соединений, адрес, на который звонит
сервер обратного выхода, «отвечает другой сервер» (С40), копия и прежний выпуск, пути ухода. NetTest — настоящее ядро: сервер, который
отвечает, как amneziawg-go, с адреса по выбору ядра, и клиент, который чужой ответ не берёт, как за NAT (`unshare -n`, только root). Каждая
защита проверена ломкой (скрипт вне репозитория).  python3 -m unittest tests.test_v127_s42"""
import contextlib
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import config, ctflush, inaddr, leave, notify, routernet, socksbox, store as store_mod, system, users, wginput  # noqa: E402
from app.engine import Engine  # noqa: E402
from app.i18n import Msg  # noqa: E402
from app.nftread import _attr as A  # noqa: E402
from app.web import HTTPError  # noqa: E402
from test_v127_s31l import MASK, rev, up  # noqa: E402

INNER = os.environ.get("AWGR_S42_INNER") == "1"
A1, A2, L1, CL, LC, IN1, IN2 = "198.51.100.10", "198.51.100.20", "10.5.0.5", "203.0.113.77", "10.5.0.9", "172.17.0.2", "172.17.0.3"
P, W, E = 47823, 6184, 51999
RELAY = "192.0.2.44"


def read(*p):
    with open(os.path.join(ROOT, *p), encoding="utf-8") as f:
        return f.read()


def ok(out=""):
    return subprocess.CompletedProcess([], 0, out, "")


def state(ports=None, extra=(A2,), wg=(), ups=(), **kw):
    return {"settings": {"client_host": A1, "extra_hosts": list(extra), "wg": {"extra_hosts": list(wg)}, **({inaddr.KEY: ports} if ports else {}), **kw},
            "upstreams": list(ups), "clients": {}, "chost": {}, "routing": {"default": "direct", "rules": []}}


# ======================================================================= что вписано
class RecordTest(unittest.TestCase):
    def test_reading(self):
        st = state({A2: {"awg": 443, "wg": 8443}, RELAY: {"awg": 5000, "relay": True}}, [A2, RELAY], [RELAY])
        self.assertEqual([inaddr.port(st, A2, p) for p in ("awg", "wg", "socks")], [443, 8443, None])
        self.assertEqual((inaddr.relay(st, RELAY), inaddr.relay(st, A2), inaddr.relay(st, "nope")), (True, False, False))
        # порт WireGuard у адреса, которого в его списке нет, и порт пересылки этот сервер не ведёт
        self.assertEqual(inaddr.own_ports(st), [(A2, 443, "awg")])
        self.assertEqual(inaddr.taken(st), {443: frozenset({"awg"})})

    def test_damaged_file(self):
        for bad in ([], "x", {A2: []}, {A2: {"awg": "443", "wg": True}}, {A2: {"awg": 0, "wg": 70000}}):
            st = state()
            st["settings"][inaddr.KEY] = bad
            self.assertEqual((inaddr.own_ports(st), inaddr.relay(st, A2)), ([], False), bad)
            inaddr.tidy(st)
            self.assertNotIn(inaddr.KEY, st["settings"])
        self.assertEqual(inaddr.recs({"settings": None}), {})

    def test_tidy(self):
        st = state({A2: {"awg": 443, "wg": 8443}, RELAY: {"relay": True}, "gone.example": {"awg": 1, "relay": True}}, [A2], [RELAY])
        self.assertTrue(inaddr.tidy(st))
        self.assertEqual(st["settings"][inaddr.KEY], {A2: {"awg": 443}, RELAY: {"relay": True}})
        self.assertFalse(inaddr.tidy(st))                   # поправлять нечего — файл при запуске не писать


class TextTest(unittest.TestCase):
    def test_no_plain_way_to_the_main_address(self):
        """«На главный» — только с условием дороги: без него второй провайдер и внутренняя сеть перестали бы работать (С35)."""
        es = [inaddr.Entry("awg", A2, 443, P), inaddr.Entry("wg", inaddr.ANY, 8443, W), inaddr.Entry("go", "!" + A1, P, P), inaddr.Entry("exit", "!" + A1, E, E)]
        text = inaddr.table(es, "eth0", A1, ("awg0",), {(E, A2)})
        for ln in text.splitlines():
            if f"dnat ip to {A1}" in ln:
                self.assertIn('fib saddr oifname "eth0"', ln)
            if " dnat " in ln or " redirect " in ln:
                self.assertIn("fib daddr type local", ln)
        self.assertLess(text.index("awg0"), text.index("dnat"))             # пакеты клиентов — не звонок: первой строкой
        self.assertLess(text.index("443 fib"), text.index("8443 fib"))      # названный адрес — раньше любого
        self.assertEqual(inaddr.parse(text), set(es))
        self.assertIn(f'oifname "eth0" ip saddr {A1} udp sport {E} snat ip to {A2}', text)
        self.assertIn("priority -105", text)

    def test_container(self):
        text = inaddr.table([inaddr.Entry("awg", A2, 443, P, IN1)], "eth0", A1)
        self.assertIn(f"ip daddr {A2} udp dport 443 fib daddr type local dnat ip to {IN1}:{P} ", text)
        self.assertNotIn("fib saddr", text)
        self.assertNotIn("c_call", text)


# ======================================================================= занятость порта
class TakenAtTest(unittest.TestCase):
    V4 = "  sl  local_address rem_address\n"

    def files(self, v4=(), v6=()):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        def row(i, ip, port, rem=0):
            raw = socket.inet_pton(socket.AF_INET6 if ":" in ip else socket.AF_INET, ip)
            h = "".join(raw[k:k + 4][::-1].hex().upper() for k in range(0, len(raw), 4))
            return f"  {i}: {h}:{port:04X} {'0' * len(h)}:{rem:04X} 07\n"
        for n, rows in (("udp", v4), ("udp6", v6)):
            with open(os.path.join(d, n), "w") as f:
                f.write(self.V4 + "".join(row(i, *r) for i, r in enumerate(rows)))
        return os.path.join(d, "udp"), os.path.join(d, "udp6")

    def ask(self, port, at, v4=(), v6=(), docker=(), skip=()):
        with mock.patch.object(system, "docker_get", return_value=[{"Ports": list(docker)}]):
            return wginput.udp_taken_at(port, at, skip, self.files(v4, v6))

    def test_by_address(self):
        self.assertTrue(self.ask(443, A2, [("0.0.0.0", 443)]))
        self.assertTrue(self.ask(443, A2, [(A2, 443)]))
        self.assertTrue(self.ask(443, A2, (), [("::", 443)]))                       # сокет обоих видов слушает и IPv4
        self.assertTrue(self.ask(443, A2, (), [("::ffff:" + A2, 443)]))
        self.assertFalse(self.ask(443, A2, [(A1, 443), ("127.0.0.53", 443), (A2, 444)], [("2001:db8::1", 443)]))
        self.assertFalse(self.ask(443, A2, [(A2, 443, 5353)]))                       # исходящий запрос с этого порта, а не служба

    def test_any_address(self):
        self.assertTrue(self.ask(53, None, [("192.168.122.1", 53)]))                 # dnsmasq виртуальных машин: «любой адрес» забрал бы и его
        self.assertFalse(self.ask(53, None, [("127.0.0.53", 53), ("10.8.1.1", 53)], [("fe80::1", 53)], skip=("10.8.1.1",)))

    def test_docker_without_its_proxy(self):
        pub = lambda ip, port=443, kind="udp": {"IP": ip, "PublicPort": port, "Type": kind}  # noqa: E731
        self.assertTrue(self.ask(443, A2, docker=[pub("0.0.0.0")]))
        self.assertTrue(self.ask(443, None, docker=[pub(A1)]))
        self.assertFalse(self.ask(443, A2, docker=[pub(A1), pub("0.0.0.0", 443, "tcp"), pub("127.0.0.1"), pub("0.0.0.0", 444)]))


class PortCheckTest(unittest.TestCase):
    """Обратная сторона: порт сервера другого протокола, обратного выхода и прокси своим портом адреса не бывает."""

    def setUp(self):
        p = mock.patch.object(wginput, "OWN_PORTS", {443: frozenset({"awg"})})
        p.start()
        self.addCleanup(p.stop)

    def test_server_ports(self):
        self.assertEqual(wginput.port_problem(443, used=set(), proto="wg").key, "srv.port_busy")
        self.assertEqual(wginput.port_problem(443, used=set()).key, "srv.port_busy")            # порт обратного выхода
        self.assertIsNone(wginput.port_problem(443, used=set(), proto="awg"))                   # своему — не помеха: адрес тогда просто без порта
        self.assertIsNone(wginput.port_problem(444, used=set(), proto="wg"))

    def test_pickers(self):
        wginput.OWN_PORTS = {p: frozenset({"awg"}) for p in range(1000, 9999)}
        self.assertEqual(wginput.pick_port(used=set()), 9999)
        self.assertNotIn(1235, socksbox.reserve(1234))
        with self.assertRaises(system.SysError):
            wginput.OWN_PORTS[9999] = frozenset({"wg"})
            socksbox.pick_port(used=set())

    def test_every_way_says_whose_port_it_is(self):
        """Смена порта сервера, новый сервер на хосте и копия: каждый путь называет протокол — иначе свой же порт адреса мешал бы."""
        import re
        src = read("app", "users.py")
        calls = re.findall(r"wginput\.port_problem\((?:[^()]|\([^()]*\))*\)", src)
        self.assertEqual(len(calls), 4)
        for c, who in zip(calls, ("socks", "wg", "awg", "awg")):
            self.assertIn(f'proto="{who}"', c)
        from app.api import backup
        self.assertEqual(backup._free_port(443, 5000, [], set(), proto="awg"), 443)
        self.assertEqual(backup._free_port(443, 5000, [], set(), proto="wg"), 5000)


# ======================================================================= окно адреса
class ApiTest(unittest.TestCase):
    KA, KW, KB = "kP0Iu8y3hYv4mN1r2Q5s6T7u8V9w0X1y2Z3a4B5c6dE=", "aB3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R9s0T1u2vA=", "c" * 42 + "E="

    def setUp(self):
        from app import panel
        from app.api import addrs
        self.panel, self.api = panel, addrs
        was = panel.store.snapshot()
        self.addCleanup(lambda: panel.store.mutate(lambda s: s.update(settings=was["settings"], chost=was.get("chost") or {}, upstreams=was["upstreams"])))
        self.set({}, [A2, RELAY, "vpn.example.com"], [A2, RELAY])
        e = panel.engine
        self.ports = {"awg": P, "wg": W}
        for p in (mock.patch.object(e, "clients", [{"public_key": k, "name": n, "proto": p} for k, n, p in ((self.KA, "a", "awg"), (self.KB, "b", "awg"), (self.KW, "w", "wg"))]),
                  mock.patch.object(e.srv, "server_port", side_effect=lambda p, srv=None: self.ports.get(p)),
                  mock.patch.object(e.srv, "_socks_port", return_value=4777),
                  mock.patch.object(e, "_host_v4", return_value={A1: {"dev": "eth0", "label": "eth0"}, A2: {"dev": "eth0", "label": "eth0:awgr"}}),
                  mock.patch.dict(e._addr_rec()["ours"], {A2: "eth0"}), mock.patch.dict(e.addr_rt(), clear=True),
                  mock.patch.object(wginput, "EXIT_PORTS", frozenset({E})), mock.patch.object(wginput, "OWN_PORTS", {}),
                  mock.patch.object(system, "awg_held_ports", return_value=[P + 1]),
                  mock.patch.object(e, "trigger"), mock.patch.object(e, "addrs_wake")):
            m = p.start()
            self.addCleanup(p.stop)
        self.wake = m
        p = mock.patch.object(wginput, "udp_taken_at", side_effect=lambda port, at, skip=(): (port, at) in self.busy or (port, "*") in self.busy)
        p.start()
        self.addCleanup(p.stop)
        self.busy = set()

    def set(self, ports, awg, wg):
        def fn(s):
            s["settings"].update(client_host=A1, extra_hosts=list(awg), wg={"client_host": A1, "extra_hosts": list(wg)})
            s["settings"].pop(inaddr.KEY, None)
            if ports:
                s["settings"][inaddr.KEY] = ports
            s.update(chost={}, upstreams=[])
        self.panel.store.mutate(fn)

    def st(self):
        return self.panel.store.snapshot()

    def rec(self, h=A2):
        return inaddr.rec(self.st(), h)

    def put(self, host=A2, clients=(), **kw):
        return self.api.put_addr_in(type("R", (), {"json": lambda s: {"host": host, "clients": list(clients), **kw}})())

    def no(self, field, key, host=A2, **kw):
        before = self.st()
        with self.assertRaises(HTTPError) as e:
            self.put(host, **kw)
        self.assertEqual((e.exception.code, e.exception.field, getattr(e.exception.detail, "key", e.exception.detail)), (400, field, key))
        self.assertEqual(self.st(), before)

    def test_saved_and_in_configs(self):
        srv = self.panel.engine.srv
        r = self.put(clients=[self.KA, self.KW], main=False, ports={"awg": "443", "wg": 8443})
        self.assertEqual((self.rec(), sorted(r["moved"])), ({"awg": 443, "wg": 8443}, ["a", "w"]))
        self.assertEqual(wginput.OWN_PORTS, {443: frozenset({"awg"}), 8443: frozenset({"wg"})})      # сразу, а не со следующего прохода
        self.wake.assert_called()
        st = self.st()
        self.assertEqual([srv.client_port(st, k, p, self.ports[p]) for k, p in ((self.KA, "awg"), (self.KB, "awg"), (self.KW, "wg"), (None, "awg"))], [443, P, 8443, P])
        # порт сменили — у кого адрес выбран, тем нужен новый конфиг
        self.assertEqual(self.put(clients=[self.KA, self.KW], main=False, ports={"awg": 444, "wg": 8443})["moved"], ["a"])
        # пустое поле и порт самого сервера — своего порта нет
        self.put(clients=[self.KA], main=False, ports={"awg": " ", "wg": W})
        self.assertNotIn(inaddr.KEY, self.st()["settings"])

    def test_config_text(self):
        """Порт — в самом конфиге: одной функцией у обоих протоколов."""
        self.put(clients=[self.KA], main=False, ports={"awg": 443})
        srv, st = self.panel.engine.srv, self.st()
        sc = users.awgserver.parse(f"[Interface]\nPrivateKey = {'A' * 43}=\nAddress = 10.8.1.0/24\nListenPort = {P}\n")
        self.assertEqual([srv.profile(st, sc, k).port for k in (self.KA, self.KB)], [443, P])
        self.put(clients=[self.KW], main=False, ports={"wg": 8443})
        self.assertEqual(srv.profile(self.st(), sc, self.KW, "wg").port, 8443)

    def test_same_address_as_the_main_one(self):
        """Р33: основной адрес ещё раз, со своим портом. Различает запись: есть — порт строки, нет — порт сервера."""
        self.set({}, [A1], [])
        r = self.put(A1, [self.KA], main=False, ports={"awg": 443})
        srv, st = self.panel.engine.srv, self.st()
        self.assertEqual((st["chost"], r["moved"]), ({self.KA: A1}, ["a"]))
        self.assertEqual([(srv.client_host(st, k), srv.client_port(st, k, "awg", P)) for k in (self.KA, self.KB)], [(A1, 443), (A1, P)])
        self.assertEqual(self.put(A1, [self.KB, self.KA], main=True)["moved"], ["a"])               # окно основного: снова порт сервера
        self.assertEqual((self.st()["chost"], self.rec(A1)), ({}, {"awg": 443}))
        self.panel.store.mutate(lambda s: s["chost"].update({self.KA: A1}))
        self.assertEqual((self.put(A1, [], main=True)["moved"], self.st()["chost"]), ([], {self.KA: A1}))   # окно основного с дополнительного не снимает
        self.put(A1, [], main=False)
        self.assertEqual(self.st()["chost"], {})
        # страница прежней версии (main нет): адрес основной — окно основного
        self.put(A1, [self.KA])
        self.assertEqual(self.st()["chost"], {})
        # порт — строки этого же протокола: у WireGuard адрес основной, записи с портом AmneziaWG он не касается
        st = self.st()
        st["settings"][inaddr.KEY] = {A1: {"awg": 443, "wg": 8443}}
        st["chost"] = {self.KW: A1}
        self.assertEqual(srv.client_port(st, self.KW, "wg", W), W)

    def test_wrong_and_busy(self):
        f = "ports.awg"
        for v in ("0", 0, 65536, "x", True, 1.5, "٤٤٣"):
            self.no(f, "srv.bad_port", main=False, ports={"awg": v})
        for v in (W, 4777, E):                                      # WireGuard, SOCKS5, обратный выход
            self.no(f, "srv.port_busy", main=False, ports={"awg": v})
        self.no("ports.wg", "srv.port_busy", main=False, ports={"wg": P})
        self.no("ports.wg", "srv.port_busy", main=False, ports={"wg": P + 1})       # к нему вернёт неудачное включение AmneziaWG
        self.put(main=False, ports={"awg": P + 1})                                  # а самому AmneziaWG — можно
        self.busy = {(443, A2)}
        self.no(f, "srv.port_busy", main=False, ports={"awg": 443})
        self.busy = {(443, A1)}
        self.put(main=False, ports={"awg": 443})                                    # программа на другом адресе — не помеха (С38)
        self.put(main=False, ports={"awg": 53})
        self.no(None, "err.bad_value", main=False, ports={"socks": 5})
        self.no(None, "err.bad_value", main=False, ports=[443])

    def test_unchanged_port_is_not_asked_again(self):
        self.put(main=False, ports={"awg": 443})
        self.busy = {(443, "*")}
        self.put(main=False, clients=[self.KA], ports={"awg": 443})
        self.no("ports.awg", "srv.port_busy", main=False, ports={"awg": 8080}) if self.busy.add((8080, "*")) is None else None

    def test_spare_port_of_the_proxy_gives_way(self):
        self.busy = {(4778, A2)}
        with mock.patch.object(socksbox, "give_way", return_value=True) as g:
            self.put(main=False, ports={"awg": 4778})
        g.assert_called_once_with(4778)

    def test_two_protocols(self):
        self.no("ports.wg", "ra.port_twice", main=False, ports={"awg": 443, "wg": 443})
        self.put(main=False, ports={"awg": 443})
        self.put(RELAY, main=False, relay=True, ports={"awg": 443})
        # пересылка: чей пакет, пересыльщик тоже знает только по порту — и свой порт одного не бывает портом сервера другого
        self.no("ports.awg", "ra.port_twice", RELAY, main=False, relay=True, ports={"awg": W})
        self.no("ports.wg", "ra.port_twice", RELAY, main=False, relay=True, ports={"awg": 5000, "wg": 5000})
        self.put(RELAY, main=False, relay=True, ports={"awg": W, "wg": P})
        self.assertEqual(self.rec(RELAY), {"awg": W, "wg": P, "relay": True})

    def test_domain_is_every_address(self):
        """Домен без «пересылки» ведёт с любого адреса: порт другого протокола на названном адресе ему — помеха, и наоборот."""
        self.busy = {(443, None)}
        self.no("ports.awg", "srv.port_busy", "vpn.example.com", main=False, ports={"awg": 443})
        self.busy = set()
        self.put(main=False, ports={"wg": 8443})
        self.no("ports.awg", "ra.port_twice", "vpn.example.com", main=False, ports={"awg": 8443})
        self.put("vpn.example.com", main=False, ports={"awg": 443})
        self.no("ports.wg", "ra.port_twice", main=False, ports={"wg": 443})
        self.put(main=False, ports={"awg": 443, "wg": 8443})                        # тот же протокол — не спор

    def test_relay(self):
        self.no("relay", "err.bad_value", A1, main=False, relay=True) if self.set({}, [A1], []) is None else None
        self.set({}, [A2, RELAY], [A2])
        self.put(RELAY, main=False, relay=True)
        self.assertEqual((self.rec(RELAY), self.panel.engine.inbound_ips(self.st())), ({"relay": True}, [A2]))
        self.busy = {(443, "*")}
        self.put(RELAY, main=False, ports={"awg": 5001})                            # поля relay нет — остаётся, как было
        self.assertEqual(self.rec(RELAY), {"relay": True, "awg": 5001})
        self.put(RELAY, main=False, relay=True, ports={"awg": 443})                 # порт — на другом сервере: здесь ничего не спрашивать
        self.no("ports.awg", "srv.port_busy", RELAY, main=False, relay=False, ports={"awg": 443})     # сняли галочку — теперь спросить
        self.no("relay", "err.bad_value", RELAY, main=False, relay="yes")
        self.put(A2, main=False, relay=True)                                        # поставила сюда панель — может быть и чужим
        self.panel.engine._addr_rec()["ours"].pop(A2)
        self.put(A2, main=False, relay=False)
        self.no("relay", "err.bad_value", A2, main=False, relay=True)               # стоит на сервере и без панели

    def test_only_clients_leaves_the_rest(self):
        self.put(main=False, ports={"awg": 443})
        self.put(RELAY, main=False, relay=True, ports={"awg": 5000})
        for h in (A2, RELAY):
            was = self.rec(h)
            self.put(h, clients=[self.KA])
            self.assertEqual(self.rec(h), was)
        self.put(RELAY, main=False, relay=False)
        self.assertEqual(self.rec(RELAY), {"awg": 5000})

    def test_ipv6(self):
        """«Готово к IPv6»: своего порта у адреса IPv6 до 1.28.0 нет — отказ у поля; пересылке порт только пишется."""
        self.set({}, ["2001:db8::7"], [])
        self.no("ports.awg", "srv.dns_v6", "2001:db8::7", main=False, ports={"awg": 443})
        self.put("2001:db8::7", main=False, relay=True, ports={"awg": 443})

    def test_view(self):
        from app.api import state as sv
        self.put(main=False, ports={"awg": 443, "wg": 8443})
        self.put(RELAY, main=False, relay=True, ports={"awg": 5000})
        e = self.panel.engine
        e._in_err = {(A2, "awg"): Msg("srv.port_busy", port=443), (RELAY, "awg"): "x"}
        self.addCleanup(setattr, e, "_in_err", {})
        e.in_server_ports = {"awg": P}
        h = sv._state_view()["hosts"]
        self.assertEqual({k: {a: str(b) if a == "err" else b for a, b in v.items()} for k, v in h["ports"].items()},
                         {A2: {"awg": 443, "wg": 8443, "err": "{'awg': srv.port_busy port=443}"}, RELAY: {"awg": 5000, "relay": True}})
        self.assertEqual((h["by_proto"]["awg"]["extra"], h["by_proto"]["awg"]["port"], h["by_proto"]["wg"]["port"]), ([A2, RELAY, "vpn.example.com"], P, None))


class SettingsTest(ApiTest):
    """Адрес убрали на «Сервере», копия, обратный выход."""
    test_saved_and_in_configs = test_config_text = test_same_address_as_the_main_one = test_wrong_and_busy = test_view = None
    test_unchanged_port_is_not_asked_again = test_spare_port_of_the_proxy_gives_way = test_two_protocols = test_domain_is_every_address = None
    test_relay = test_only_clients_leaves_the_rest = test_ipv6 = None

    def exits(self):
        from app.api import exits
        R = lambda b: type("R", (), {"json": lambda s: b})()  # noqa: E731
        with mock.patch.object(wginput, "udp_ports_in_use", return_value=set()), mock.patch.object(wginput, "EXIT_PORTS", frozenset()):
            return exits, R, exits.add_upstream(R({"name": "r", "config": rev(51936), "call": A2}))["id"]

    def test_address_removed_on_the_server_tab(self):
        self.put(main=False, ports={"awg": 443, "wg": 8443})
        _, _, uid = self.exits()
        srv = self.panel.engine.srv
        self.panel.store.mutate(lambda s: (s["settings"].update(extra_hosts=[]), srv._tidy(s, "awg")))
        self.assertEqual(self.rec(), {"wg": 8443})                                  # у WireGuard адрес остался
        self.assertEqual(self.st()["upstreams"][0]["call"], A2)
        self.panel.store.mutate(lambda s: (s["settings"]["wg"].update(extra_hosts=[]), srv._tidy(s, "wg")))
        self.assertNotIn(inaddr.KEY, self.st()["settings"])
        self.assertNotIn("call", self.st()["upstreams"][0])

    def test_which_address_the_exit_server_calls(self):
        ex, R, uid = self.exits()
        get = lambda: self.st()["upstreams"][0].get("call")  # noqa: E731
        with mock.patch.object(wginput, "udp_ports_in_use", return_value=set()), mock.patch.object(wginput, "EXIT_PORTS", frozenset()):
            self.assertEqual(get(), A2)
            ex.edit_upstream(R({"name": "x"}), uid)
            self.assertEqual(get(), A2)
            ex.edit_upstream(R({"call": A1}), uid)                                  # основной — без записи: переедет вместе с ним
            self.assertIsNone(get())
            ex.edit_upstream(R({"call": A2}), uid)
            for bad in ("198.51.100.99", 5, [A2]):
                with self.assertRaises(HTTPError) as e:
                    ex.edit_upstream(R({"call": bad}), uid)
                self.assertEqual(e.exception.field, "call")
            self.put(A2, main=False, relay=True)                                    # это другой сервер: звонить туда B незачем
            self.assertIsNone(get())
            with self.assertRaises(HTTPError):
                ex.edit_upstream(R({"call": A2}), uid)
            self.put(A2, main=False, relay=False)
            ex.edit_upstream(R({"call": A2}), uid)
            ex.edit_upstream(R({"config": rev(51936, endpoint="203.0.113.5:51820")}), uid)
            self.assertIsNone(get())                                                # больше не обратный

    def test_backup_keeps_the_ports_of_this_server(self):
        from app.api import backup
        self.put(main=False, ports={"awg": 443})
        _, _, uid = self.exits()
        b = backup.make_backup()
        b = b.get("state", b)
        # списки, правила и клиенты, оставшиеся от других тестов, — не об этом
        b.update(lists=[], routing={"default": "direct", "rules": []}, clients={})
        self.assertEqual(b["settings"][inaddr.KEY], {A2: {"awg": 443}})
        self.put(main=False, ports={"awg": 444})
        new = backup.clean_backup_state(json.loads(json.dumps(b)))
        self.assertEqual(new["upstreams"][0]["call"], A2)
        self.panel.store.mutate(lambda s: backup.restore_state(s, new))
        self.assertEqual((self.rec(), self.st()["upstreams"][0]["call"]), ({"awg": 444}, A2))
        # другой сервер: своих портов копия ему не приносит, а адреса, на который звонил выход, у него нет
        self.set({}, ["198.51.100.77"], [])
        new = backup.clean_backup_state(json.loads(json.dumps(b)))
        self.panel.store.mutate(lambda s: backup.restore_state(s, new))
        self.assertNotIn(inaddr.KEY, self.st()["settings"])
        self.assertNotIn("call", self.st()["upstreams"][0])
        b["upstreams"][0]["call"] = "a\nPostUp = x"
        with self.assertRaises(HTTPError):
            backup.clean_backup_state(json.loads(json.dumps(b)))


# ======================================================================= проход
class Target(system.Target):
    def __init__(self, kind="host", wg=True):
        self.kind, self.iface, self.name, self.pid, self.exists = kind, "awg0", "srv", 7, True
        self.link, self.conf_path = None, "/none/awg0.conf"
        self.wg = Target("host", wg=False) if wg else None
        self.ip = IN1
        self.calls = []

    @property
    def key(self):
        return f"{self.name}:{self.pid}"

    @property
    def server(self):
        return self

    def ns(self, cmd, **kw):
        self.calls.append(cmd)
        return ok(json.dumps([{"dst": "1.1.1.1", "prefsrc": self.ip}]) if self.ip and "get" in cmd else "")


class Nft:
    """nft хоста: одна таблица; отказать и промолчать умеет."""

    def __init__(self):
        self.table, self.puts, self.err, self.log = "", 0, None, []

    def __call__(self, args, text=None, check=False):
        self.log.append(args[0])
        if self.err:
            if isinstance(self.err, system.SysError) and args[0] == "list":
                return ok(self.table)
            raise self.err
        if args[0] == "-f":
            self.table, self.puts = text.split("\n", 2)[2], self.puts + 1
        elif args[0] == "delete":
            self.table = ""
        return ok(self.table) if self.table or args[0] != "list" else subprocess.CompletedProcess([], 1, "", "No such file")


class Pass:
    """Движок с одной частью прохода: сеть хоста — подделка."""

    def engine(self, st, kind="host", go="go"):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.e = Engine(store_mod.Store(os.path.join(self.d, "state.json")))
        self.nft, self.flushed, self.knocks, self.events = Nft(), [], [], []
        self.t = self.e.target = Target(kind)
        self.e.server_engine = go
        self.e.event = lambda level, msg: self.events.append((level, msg))
        self.host = {A1: {"dev": "eth0", "label": "eth0"}, A2: {"dev": "eth0", "label": "eth0"}, "172.17.0.1": {"dev": "docker0", "label": "docker0"}}
        self.wan = {"dev": "eth0", "gw": "", "src": A1}
        self.ports, self.gated = {"awg": P, "wg": W}, set()
        self.follow = mock.Mock()
        for p in (mock.patch.object(config, "DRY_RUN", False), mock.patch.object(routernet, "_host_nft", self.nft),
                  mock.patch.object(self.e, "_wan", side_effect=lambda: dict(self.wan)), mock.patch.object(self.e, "_host_v4", side_effect=lambda: dict(self.host)),
                  mock.patch.object(self.e.srv, "server_port", side_effect=lambda p, srv=None: self.ports.get(p)),
                  mock.patch.object(self.e.srv, "_socks_port", return_value=4777), mock.patch.object(self.e, "link_engine", return_value="kernel"),
                  mock.patch.object(inaddr, "flush", side_effect=lambda es, addrs: self.flushed.append(inaddr.pairs(es, addrs)) or len(self.flushed[-1])),
                  mock.patch.object(inaddr, "flush_knocks", side_effect=lambda ps: self.knocks.append(sorted(ps)) or 1),
                  mock.patch.object(inaddr, "local_v4", side_effect=lambda: list(self.host)),
                  mock.patch.object(system, "gate_ports", side_effect=lambda: set(self.gated)), mock.patch.object(system, "gate_follow", self.follow),
                  mock.patch.object(wginput, "OWN_PORTS", {})):
            p.start()
            self.addCleanup(p.stop)
        self.st = st

    def go(self):
        self.e._sync_in(self.t, self.st)
        return inaddr.parse(self.nft.table)


class SyncTest(Pass, unittest.TestCase):
    N = inaddr.Entry

    def test_host_go(self):
        self.engine(state({A2: {"awg": 443}}))
        want = {self.N("awg", A2, 443, P), self.N("go", "!" + A1, P, P)}
        self.assertEqual(self.go(), want)
        self.assertEqual(sorted(map(tuple, self.flushed[0])), sorted([(A2, 443), (A2, P), ("172.17.0.1", P)]))
        self.assertRegex(self.nft.table, r'iifname \{ "awg0"[^}]*\} return')         # клиенты VPN своими портами не ходят
        self.assertEqual(wginput.OWN_PORTS, {443: frozenset({"awg"})})
        self.go()
        self.go()
        self.assertEqual((self.nft.puts, len(self.flushed)), (1, 1))        # ничего не сменилось — ничего не трогать
        self.nft.table = self.nft.table.replace("dnat", "drop", 1)          # правило поменяла чужая рука — по факту, а не по имени таблицы
        self.go()
        self.assertEqual((self.nft.puts, len(self.flushed)), (2, 1))
        self.nft.table = ""                                                 # сбросили правила
        self.assertEqual((self.go(), self.nft.puts), (want, 3))

    def test_kernel_engine_needs_no_table(self):
        self.engine(state(), go="kernel")
        self.go()
        self.assertEqual((self.nft.table, self.nft.puts), ("", 0))
        self.nft.log.clear()
        self.go()
        self.assertEqual(self.nft.log, [])                                  # и nft каждым проходом не спрашивать
        self.st = state({A2: {"awg": 443}})
        self.assertEqual(self.go(), {self.N("awg", A2, 443, P)})

    def test_go_with_one_address(self):
        self.engine(state(extra=()))
        self.host.pop(A2)
        self.assertEqual(self.go(), set())
        self.host["11.8.1.1"] = {"dev": "awg0"}                             # сеть клиентов — не адрес, на который звонят
        self.e._net_now = None
        self.assertEqual(self.go(), set())
        self.host["10.0.0.7"] = {"dev": "eth0"}                             # второй адрес того же интерфейса — и частный (облако)
        self.e._net_now = None
        self.assertEqual(self.go(), {self.N("go", "!" + A1, P, P)})

    def test_wireguard_on_the_host_without_the_kernel(self):
        self.engine(state(), go="kernel")
        self.e.link_engine.return_value = "go"
        self.assertEqual(self.go(), {self.N("go", "!" + A1, W, W)})
        n = self.e.link_engine.call_count
        self.go()
        self.assertEqual(self.e.link_engine.call_count, n)

    def test_container(self):
        self.engine(state({A2: {"awg": 443, "wg": 8443}}, wg=[A2]), "router")
        self.assertEqual(self.go(), {self.N("awg", A2, 443, P, IN1), self.N("wg", A2, 8443, W, IN1)})      # движок здесь ни при чём
        self.t.ip = IN2                                                     # Docker перезапустился: адрес входа другой
        self.flushed.clear()
        self.assertEqual({e.dest for e in self.go() if e.who == "awg"}, {IN2})
        self.assertIn([A2, 443], self.flushed[0])
        self.t.ip = None                                                    # не прочитался — не «нет»: что стоит, пусть стоит
        self.assertEqual({(e.who, e.dest) for e in self.go()}, {("awg", IN2), ("wg", IN1)})
        self.assertEqual(self.nft.puts, 2)

    def test_closed_gate(self):
        """Вход ещё без стража: порт сервера закрыт воротами — и вести на него нечего."""
        self.engine(state({A2: {"awg": 443, "wg": 8443}}, wg=[A2]), "router")
        self.go()
        self.gated = {P}
        self.assertEqual({e.who for e in self.go()}, {"wg"})
        self.assertIn([A2, 443], self.flushed[-1])
        self.assertEqual(self.follow.call_count, 2)
        self.gated = set()
        self.assertEqual({e.who for e in self.go()}, {"awg", "wg"})

    def test_switched_off(self):
        self.engine(state({A2: {"awg": 443, "wg": 8443}}, wg=[A2]))
        self.go()
        self.t.wg = None
        self.assertEqual({e.who for e in self.go()}, {"awg", "go"})
        off = system.AwgOff("awg0", "awg0", "/none/awg0.conf", "host")      # AmneziaWG выключен: порт на диске есть, вести некуда
        with mock.patch.object(system, "server_of", side_effect=lambda t, p: off if p == "awg" else None):
            self.assertEqual(self.go(), set())
        self.go()
        self.st = state()
        self.e.server_engine = "kernel"
        self.go()
        self.assertEqual(self.nft.table, "")
        self.assertEqual(self.e.in_server_ports, {"awg": P, "wg": W})       # подпись «пусто» у поля — и выключенного

    def test_domain_and_cloud(self):
        self.engine(state({"vpn.example.com": {"awg": 443}, "192.0.2.1": {"awg": 444}, "192.0.2.2": {"awg": 445}, "192.0.2.3": {"awg": 446}},
                          ["vpn.example.com", "192.0.2.1", "192.0.2.2", "192.0.2.3"]), go="kernel")
        self.e.addr_rt().update({"192.0.2.1": {"state": "ok", "face": True}, "192.0.2.2": {"state": "bad", "error": Msg("addr.taken")}})
        self.assertEqual({(e.addr, e.port) for e in self.go()}, {("*", 443), ("*", 444), ("*", 445), ("192.0.2.3", 446)})
        self.assertIn([A1, 443], self.flushed[0])                           # любой адрес — записи к каждому адресу сервера, и только к ним
        self.assertEqual({a for a, _ in self.flushed[0]}, {A1, A2, "172.17.0.1", "192.0.2.3"})

    def test_same_port_as_the_server(self):
        self.engine(state({A2: {"awg": P}}), go="kernel")
        self.assertEqual(self.go(), set())

    def test_other_servers_come_first(self):
        """Порт сервера сменили мимо панели (reconfigure, копия): своим портом адреса его не отбирать — и сказать один раз."""
        self.engine(state({A2: {"awg": W}, "x.example": {"awg": 4777}}, [A2, "x.example"]), go="kernel")
        for _ in range(2):
            self.assertEqual(self.go(), set())
        self.assertEqual([(lv, m.key, m.p["addr"], m.p["port"], m.p["error"].key) for lv, m in self.events],
                         [("error", "ev.in_port", A2, W, "srv.port_busy"), ("error", "ev.in_port", "x.example", 4777, "srv.port_busy")])
        self.assertEqual(self.e.in_ports_view(self.st)[A2]["err"]["awg"].key, "srv.port_busy")
        self.ports["wg"] = W + 1
        self.assertEqual({e.addr for e in self.go()}, {A2})

    def test_kernel_refuses(self):
        self.engine(state({A2: {"awg": 443}}))
        self.nft.err = system.SysError("Error: Could not process rule: Operation not supported")
        self.go()
        self.go()
        self.assertEqual([(lv, m.key) for lv, m in self.events], [("error", "ev.in_port")])
        self.assertIn("not supported", str(self.e.in_ports_view(self.st)[A2]["err"]["awg"]))
        self.nft.err = None
        self.go()
        self.assertNotIn("err", self.e.in_ports_view(self.st)[A2])

    def test_nft_is_silent(self):
        self.engine(state({A2: {"awg": 443}}))
        self.go()
        self.nft.err = subprocess.TimeoutExpired("nft", 15)
        self.go()
        self.assertEqual((self.events, self.e.in_ports_view(self.st)), ([], {A2: {"awg": 443}}))
        self.nft.err = None
        self.st = state()
        self.e.server_engine = "kernel"
        self.nft.err = subprocess.TimeoutExpired("nft", 15)
        self.go()
        self.nft.err = None
        self.go()                                                           # не убралась с первого раза — следующим проходом
        self.assertEqual(self.nft.table, "")

    def test_no_default_route(self):
        self.engine(state({A2: {"awg": 443}}))
        want = self.go()
        self.wan = {}
        self.assertEqual((self.go(), self.nft.puts), (want, 1))

    def test_main_address_changed(self):
        self.engine(state({A2: {"awg": 443}}))
        self.go()
        self.wan["src"] = "198.51.100.11"
        self.host["198.51.100.11"] = self.host.pop(A1)
        self.go()
        self.assertIn("dnat ip to 198.51.100.11:", self.nft.table)
        self.assertNotIn(A1, self.nft.table)

    def test_reverse_exits(self):
        ups = [up("u1", 1, rev(E), call=A2), up("u2", 2, rev(E + 1), enabled=False), up("u3", 3, rev(E + 2)), up("u4", 4, rev(E + 3), call="x.example")]
        self.engine(state(ups=ups), "router")
        self.e._up_fail["u3"] = {}                                          # не запустился: порт, может быть, чужой
        self.assertEqual(self.go(), {self.N("exit", "!" + A1, p, p) for p in (E, E + 3)})
        self.assertEqual([ln.strip() for ln in self.nft.table.splitlines() if "snat" in ln], [f'oifname "eth0" ip saddr {A1} udp sport {E} snat ip to {A2} comment "call {A1} {E} {A2}"'])
        self.assertEqual(self.knocks, [[(A1, E)]])                          # туннель встал раньше таблицы: записи его стука — прочь
        self.go()
        self.assertEqual(len(self.knocks), 1)
        self.host["198.51.100.30"] = self.host.pop(A2)                      # выбранного адреса на сервере нет — ответ с него не уйдёт
        self.e._net_now = None
        self.assertEqual({e.who for e in self.go()}, {"exit"})
        self.assertNotIn("snat", self.nft.table)
        self.assertEqual(self.knocks[1:], [[(A1, E)]])                      # и когда выбранного адреса не стало
        self.host.pop("198.51.100.30")
        self.e._net_now = None
        self.assertEqual(self.go(), set())                                  # адрес один — вести некуда

    def test_the_routers_link_is_named_as_the_internet(self):
        """Режим контейнера: связь маршрутизатора в его сети — тоже eth0. Второй адрес на eth0 хоста от этого не «интерфейс клиентов»; на хосте — да."""
        self.engine(state(ups=[up("u1", 1, rev(E), call=A2)]), "router")
        self.t.iface = "eth0"
        self.assertEqual(self.go(), {self.N("exit", "!" + A1, E, E)})
        self.assertIn(f"snat ip to {A2} ", self.nft.table)
        self.engine(state(ups=[up("u1", 1, rev(E))]), go="kernel")
        self.host[A2]["dev"] = "awg0"
        self.assertEqual(self.go(), set())

    def test_facts_from_the_address_thread(self):
        self.engine(state(ups=[up("u1", 1, rev(E))]), "router")
        self.e._net_now = (self.wan, self.host, time.time())
        self.go()
        self.assertEqual((self.nft.puts, self.e._wan.call_count, self.e._host_v4.call_count), (1, 0, 0))
        self.e._net_now = (self.wan, self.host, time.time() - 60)
        self.go()
        self.assertEqual(self.e._wan.call_count, 1)

    def test_leftover_of_an_earlier_start(self):
        self.engine(state(), go="kernel")
        self.nft.table = inaddr.table([self.N("awg", A2, 443, P)], "eth0", A1)
        self.go()
        self.assertEqual(self.nft.table, "")
        self.follow.assert_called_once_with()

    def test_teardown(self):
        self.engine(state())
        self.t.kind = "host"
        for stay, left in ((self.st, False), (None, True)):
            with mock.patch.object(inaddr, "drop") as drop, mock.patch.object(system, "app_autostart_back"), mock.patch.object(system, "gate_open"):
                self.e.teardown(stay=stay)
            self.assertEqual(drop.called, left, "«Вернуть всё напрямую»: серверы работают — и порты с ними")


class PreviousReleaseTest(unittest.TestCase):
    """Откат: настоящий 1.26.0 убирает адрес, о портах и «звонит на» не зная, — после возврата записей в никуда нет."""
    DRIVER = """
import json, sys
sys.path.insert(0, sys.argv[1])
from app import panel
panel.engine.reconcile()
s = panel.store.snapshot()["settings"]
panel.engine.srv.update_server({"extra_hosts": "192.0.2.44, 198.51.100.21", "confirm": True})
print(json.dumps([s["extra_hosts"], panel.store.snapshot()["settings"]["extra_hosts"]]))
"""

    def test_address_removed_there(self):
        src = os.environ.get("AWGR_PREV_SRC")
        if not src:
            if os.environ.get("AWGR_TEST_PREV") == "1":
                self.fail("AWGR_PREV_SRC is not set: the previous release's code is needed")
            self.skipTest("AWGR_PREV_SRC: the previous release's code (git archive v<previous>)")
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "state.json")
        store_mod.Store(p).mutate(lambda st: (st["settings"].update(client_host=A1, extra_hosts=[A2, RELAY], in_ports={A2: {"awg": 443}, RELAY: {"awg": 5000, "relay": True}}),
                                              st["upstreams"].append(up("u1", 1, rev(E), call=A2, created=1.0))))
        r = subprocess.run([sys.executable, "-I", "-c", self.DRIVER, os.path.abspath(src)], capture_output=True, text=True, cwd=d, timeout=120,
                           env={**os.environ, "DATA_DIR": d, "DRY_RUN": "1", "PANEL_PASSWORD": "prev-test", "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertEqual(r.returncode, 0, r.stderr[-3000:])
        self.assertEqual(json.loads(r.stdout.strip().splitlines()[-1]), [[A2, RELAY], [RELAY, "198.51.100.21"]])     # список адресов — как был
        st = store_mod.Store(p).snapshot()
        self.assertEqual((st["settings"]["in_ports"], [("call" in u, u["fallback"]) for u in st["upstreams"]]), ({RELAY: {"awg": 5000, "relay": True}}, [(False, "direct")]))


class NotifyTest(unittest.TestCase):
    def test_reason_and_place(self):
        for l in ("ru", "en", "zh", "fa"):
            t = notify.render(l, "in_port", addr=A2, port=443, error="Operation not supported")
            for x in (A2, "443", "Operation not supported"):
                self.assertIn(x, t)

    def test_event_carries_the_port(self):
        """Р38: событие движка доходит до Telegram с адресом, портом и причиной."""
        n = notify.Notifier.__new__(notify.Notifier)
        n.client_fn, got = None, []
        n.event = lambda kind, key, refs=None, **p: got.append((kind, key, p["addr"], p["port"], p["error"]))
        n.engine_event(Msg("ev.in_port", addr=A2, port=443, error="x"))
        self.assertEqual(got, [("server", "in_port", A2, 443, "x")])


# ======================================================================= адрес, который отвечает (С40)
class AnswersTest(Pass, unittest.TestCase):
    def setUp(self):
        self.engine(state(extra=[A2]))
        self.host.pop(A2)
        self.runs, self.alive = [], {A2}

        def run(cmd, **kw):
            self.runs.append(cmd)
            if cmd[0] == "ping":
                return subprocess.CompletedProcess(cmd, 0 if cmd[-1] in self.alive else 1, "", "")
            if cmd[:3] == ["ip", "addr", "add"]:
                self.host[cmd[3].split("/")[0]] = {"dev": "eth0", "label": "eth0:awgr"}
            return ok()
        for p in (mock.patch.object(system, "run", run), mock.patch.object(self.e, "_addr_probe_due"), mock.patch.object(config, "DATA_DIR", self.d),
                  mock.patch.object(self.e, "trigger")):
            m = p.start()
            self.addCleanup(p.stop)
        self.trigger = m
        self.e.public_v4, self.e.public_v4_state = A1, "ok"

    def tick(self):
        self.e._addr_tick(self.st)
        return [c[3] for c in self.runs if c[:3] == ["ip", "addr", "add"]]

    def test_taken(self):
        self.assertEqual(self.tick(), [])                                   # другой сервер отвечает — сюда не ставить: оборвал бы всех за ним
        x = self.e.addr_rt()[A2]
        self.assertEqual((x["state"], x["error"].key), ("bad", "addr.taken"))
        self.assertEqual([m.key for _, m in self.events], ["ev.addr_bad_here"])
        self.runs.clear()
        self.tick()
        self.assertEqual(self.runs, [])                                     # не спрашивать каждые 15 с
        x["at"] = 0
        self.tick()
        self.assertEqual(len(self.events), 1)                               # и повторять событие
        self.alive.clear()
        self.e.addr_rt()[A2]["at"] = 0
        self.assertEqual(self.tick(), [A2 + "/32"])

    def test_free_and_ours(self):
        self.alive.clear()
        self.assertEqual(self.tick(), [A2 + "/32"])
        self.host.pop(A2)                                                   # сеть системы перезапустили: свой — вернуть сразу, без вопроса
        self.alive.add(A2)
        self.runs.clear()
        self.assertEqual(self.tick(), [A2 + "/32"])
        self.assertFalse([c for c in self.runs if c[0] == "ping"])

    def test_forwarder_never_on_the_server(self):
        self.alive.clear()
        self.tick()
        self.st = state({A2: {"relay": True}})
        self.runs.clear()
        self.tick()
        self.assertEqual([c[:3] for c in self.runs], [["ip", "addr", "del"]])
        self.assertNotIn(A2, self.e._net_now[1])

    def test_ping_is_missing(self):
        with mock.patch.object(system, "run", side_effect=FileNotFoundError("ping")):
            self.assertFalse(self.e._addr_answers(A2))

    def test_a_change_wakes_a_pass(self):
        self.st = state(extra=())
        self.tick()
        self.trigger.reset_mock()
        self.tick()
        self.trigger.assert_not_called()
        self.wan["src"] = "198.51.100.11"
        self.tick()
        self.trigger.assert_called()


# ======================================================================= ворота
class GateTest(unittest.TestCase):
    def setUp(self):
        self.runs, self.table = [], inaddr.table([inaddr.Entry("awg", A2, 443, P, IN1), inaddr.Entry("awg", "*", 8443, P, IN1), inaddr.Entry("wg", A2, 444, W, IN2)],
                                                 "eth0", A1)
        self.gate = ""

        def run(cmd, input=None, **kw):
            c = cmd[5:] if cmd[0] == "nsenter" else cmd
            self.runs.append((c, input))
            if c[:2] == ["nft", "list"]:
                out = self.table if inaddr.TABLE in c else self.gate
                return subprocess.CompletedProcess(cmd, 0 if out else 1, out, "")
            return ok()
        for p in (mock.patch.object(system, "run", run), mock.patch.dict(system._gate, {"on": False, "ports": set(), "pairs": False})):
            p.start()
            self.addCleanup(p.stop)

    def text(self):
        return [i for c, i in self.runs if c == ["nft", "-f", "-"]][-1]

    def test_own_ports_close_with_the_servers_port(self):
        system.gate_close([P])
        t = self.text()
        self.assertIn(f"chain p{P} {{", t)
        self.assertIn(f"ip daddr {A2} udp dport 443 fib daddr type local drop", t)
        self.assertIn("meta nfproto ipv4 udp dport 8443 fib daddr type local drop", t)
        self.assertNotIn("444", t)                                          # порт WireGuard ведёт в другой вход: его клиенты ничего не замечают
        self.runs.clear()
        system.gate_open(ports=[P])
        self.assertIn(["nft", "delete", "chain", "inet", system.GATE_TABLE, f"p{P}"], [c for c, _ in self.runs])

    def test_nobody_has_them_the_text_is_the_same(self):
        self.table = ""
        system.gate_close([P])
        self.assertNotIn(f"chain p{P}", self.text())
        self.assertFalse(system._gate["pairs"])
        self.runs.clear()
        system.gate_open(ports=[P])
        self.assertFalse([c for c, _ in self.runs if "chain" in c])

    def test_follow(self):
        system.gate_follow()
        self.assertFalse([1 for c, _ in self.runs if "-f" in c])            # ворот нет
        self.gate = "set ports {\n elements = { %d }\n}" % P
        self.table = inaddr.table([inaddr.Entry("awg", A2, 500, P, IN1)], "eth0", A1)
        system.gate_follow()
        self.assertIn("udp dport 500", self.text())
        self.assertIn(f"ports {{ {P} }}", self.text())


# ======================================================================= записи соединений, пути ухода
class RecordsTest(unittest.TestCase):
    def test_job(self):
        with mock.patch.object(system, "run", return_value=ok('{"deleted": 3}')) as run:
            self.assertEqual(inaddr.flush({inaddr.Entry("awg", A2, 443, P)}, [A1, A2]), 3)
            self.assertEqual(json.loads(run.call_args.kwargs["input"]), {"to": [[A2, 443]]})
            self.assertEqual(inaddr.flush_knocks({(A1, E)}), 3)
            self.assertEqual(json.loads(run.call_args.kwargs["input"]), {"from": [[A1, E]]})
            run.reset_mock()
            self.assertEqual(inaddr.flush(set(), [A1]), 0)
            run.assert_not_called()

    def test_selection(self):
        """Только UDP и только эта пара «адрес, порт»: чужие потоки на тот же порт (QUIC сайтов — 443) живут."""
        def msg(proto, dst, port):
            tup = A(1, A(1, socket.inet_aton(CL)) + A(2, socket.inet_aton(dst))) + A(2, A(1, bytes([proto])) + A(2, struct.pack("!H", 7)) + A(3, struct.pack("!H", port)))
            return bytes(4) + A(1, tup)
        rows = [(17, A2, 443), (6, A2, 443), (17, A2, 444), (17, "192.0.2.9", 443)]
        got, sock = [], mock.MagicMock()
        body = b"".join(struct.pack("=IHHII", 16 + len(m), 256, 2, 1, 0) + m for m in (msg(*r) for r in rows)) + struct.pack("=IHHII", 20, 3, 2, 1, 0) + bytes(4)
        sock.__enter__.return_value.recv.return_value = body
        with mock.patch.object(ctflush.socket, "socket", return_value=sock), mock.patch.object(ctflush.sys, "stdin", mock.Mock(read=lambda: json.dumps({"to": [[A2, 443]]}))), \
                mock.patch.object(ctflush, "delete", side_effect=lambda s, es: got.extend(es) or len(es)), mock.patch("builtins.print"):
            ctflush.main()
        self.assertEqual([(e["proto"], e["dst"], e["dport"]) for e in got], [(17, A2, 443)])
        # начатые с порта самого сервера: стук обратного выхода (кому — всё равно)
        for pairs, want in (([[CL, 7], [A1, 443]], [(17, A2, 7), (17, A2, 7), (17, "192.0.2.9", 7)]), ([[CL, 8], [A1, 7]], [])):
            got.clear()
            with mock.patch.object(ctflush.socket, "socket", return_value=sock), \
                    mock.patch.object(ctflush.sys, "stdin", mock.Mock(read=lambda pairs=pairs: json.dumps({"from": pairs}))), \
                    mock.patch.object(ctflush, "delete", side_effect=lambda s, es: got.extend(es) or len(es)), mock.patch("builtins.print"):
                ctflush.main()
            self.assertEqual([(e["proto"], e["dst"], e["sport"]) for e in got], want)
        # чужие записи — мимо сразу: на сервере их сотни тысяч, в памяти не держим
        self.assertEqual([ctflush.entry(msg(*r)[4:], to={A2}) is None for r in rows], [False, False, False, True])


class LeaveTest(unittest.TestCase):
    def test_rollback_in_both_modes(self):
        for mode in ("host", "container"):
            with mock.patch.object(inaddr, "drop", return_value=["the own ports of incoming addresses are closed"]) as drop, mock.patch.object(leave.signal, "signal"), \
                    mock.patch.object(wginput, "host_present", return_value=False), mock.patch.object(system, "awg_off_load", return_value={}), \
                    mock.patch.object(leave, "dns_moved"), mock.patch.object(leave, "rev_drop"), mock.patch.object(config, "AWG_MODE", mode), \
                    mock.patch.object(socksbox, "host_down", return_value=[]), mock.patch("app.engine.sox.leave_host"), \
                    mock.patch.object(routernet, "present", return_value=False), mock.patch("builtins.print") as out:
                self.assertEqual(leave.main([]), 0)
                drop.assert_called_once_with()
                self.assertIn(mock.call("The own ports of incoming addresses are closed"), out.call_args_list)

    def test_gone_with_the_records(self):
        nft = Nft()
        nft.table = inaddr.table([inaddr.Entry("awg", A2, 443, P)], "eth0", A1, calls={(E, A2)})
        with mock.patch.object(routernet, "_host_nft", nft), mock.patch.object(inaddr, "flush") as fl, mock.patch.object(inaddr, "flush_knocks") as kn, mock.patch.object(inaddr, "local_v4", return_value=[A1]):
            self.assertEqual(inaddr.drop(), ["the own ports of incoming addresses are closed"])
            fl.assert_called_once_with({inaddr.Entry("awg", A2, 443, P)}, [A1])
            kn.assert_called_once_with({(A1, E)})
            self.assertEqual((nft.table, inaddr.drop()), ("", []))
            nft.err = subprocess.TimeoutExpired("nft", 15)
            self.assertIn("could not be closed", inaddr.drop()[0])

    def test_dismantle_and_uninstall(self):
        d = read("app", "routernet.py")
        d = d[d.index("def dismantle("):]
        self.assertLess(d.index("inaddr.drop()"), d.index("system.gate_open(always=True)"))        # ворота — до тех пор, пока порт ведёт во вход
        self.assertIn("for line in inaddr.drop():", read("app", "uninstall.py"))

    def shell(self, body, nft):
        """Кусок install.sh с поддельным nft."""
        sh = read("install.sh")
        fn = lambda n: sh[sh.index(f"\n{n}() {{"):sh.index("\n}", sh.index(f"\n{n}() {{")) + 2]  # noqa: E731
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "log")
            for name, text in (("nft", f'echo "$*" >>{log}\n{nft}'), ("docker", "exit 1"), ("ip", "exit 0"), ("iptables", "exit 1"), ("ip6tables", "exit 1"), ("awg", "exit 1"), ("wg", "exit 1")):
                with open(os.path.join(d, name), "w") as f:
                    f.write("#!/bin/sh\n" + text + "\n")
                os.chmod(os.path.join(d, name), 0o755)
            r = subprocess.run(["bash", "-c", f"{fn('has_1270')}\n{fn('exits_down')}\n{body}"], capture_output=True, text=True,
                               env={"PATH": f"{d}:{os.environ['PATH']}", "WG_UNIT_FILE": d + "/none", "WG_BIN": d})
            return r.returncode, read(log) if os.path.exists(log) else ""

    def test_installer(self):
        self.assertEqual(self.shell("has_1270 /nowhere", "exit 0")[0], 0)            # одна таблица — уже «здесь была 1.27.0»
        self.assertEqual(self.shell("has_1270 /nowhere", "exit 1")[0], 1)
        for what in ("router", "container"):                                        # а ни маршрутизатор, ни режим контейнера — нет
            self.assertEqual(self.shell(f"has_1270 /nowhere {what}", "exit 0")[0], 1, what)
        self.assertIn("delete table inet awgr_in\n", self.shell("exits_down", "exit 0")[1])


# ======================================================================= настоящее ядро
def _nl(kind, flags, body, pid=None):
    """Одна просьба rtnetlink: без iproute2 — в песочнице его нет."""
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
    try:
        s.bind((0, 0))
        s.send(struct.pack("=IHHII", 16 + len(body), kind, 5 | flags, 7, 0) + body)
        e = -struct.unpack_from("=i", s.recv(65536), 16)[0]
    finally:
        s.close()
    if e:
        raise OSError(e, f"rtnetlink {kind}: {os.strerror(e)}")


class Ns:
    """Своя сеть — процесс, который в ней спит. inside(f) — выполнить в ней."""

    def __init__(self, case):
        self.p = subprocess.Popen(["unshare", "-n", "sleep", "600"], stdout=subprocess.DEVNULL)
        case.addCleanup(self.p.wait)
        case.addCleanup(self.p.kill)
        me = os.readlink("/proc/self/ns/net")
        for _ in range(200):
            with contextlib.suppress(OSError):
                if os.readlink(f"/proc/{self.p.pid}/ns/net") != me:
                    break
            time.sleep(0.01)

    def inside(self, f, *a):
        out = []

        def run():
            with open(f"/proc/{self.p.pid}/ns/net") as n:
                os.setns(n.fileno(), os.CLONE_NEWNET)
            try:
                out.append((True, f(*a)))
            except BaseException as e:  # noqa: BLE001
                out.append((False, e))
        t = threading.Thread(target=run)
        t.start()
        t.join()
        good, v = out[0]
        if not good:
            raise v
        return v


def cable(name, there, ns):
    _nl(16, 0x600, bytes(16) + A(3, name.encode() + b"\0") + A(18, A(1, b"veth") + A(2, A(1, bytes(16) + A(3, there.encode() + b"\0") + A(19, struct.pack("=I", ns.p.pid))))))


def lay(name, *addrs, default=None, gw=None):
    i = socket.if_nametoindex(name)
    for a, plen in addrs:
        ip = socket.inet_aton(a)
        _nl(20, 0x600, struct.pack("=BBBBI", 2, plen, 0, 0, i) + A(1, ip) + A(2, ip))
    _nl(16, 0, struct.pack("=BxHiII", 0, 0, i, 1, 1))
    if gw:
        _nl(24, 0x600, struct.pack("=BBBBBBBBI", 2, 0, 0, 0, 254, 4, 0, 1, 0) + A(5, socket.inet_aton(gw)) + A(4, struct.pack("=i", i)))
    if default:
        _nl(24, 0x600, struct.pack("=BBBBBBBBI", 2, 0, 0, 0, 254, 4, 253, 1, 0) + A(7, socket.inet_aton(default)) + A(4, struct.pack("=i", i)))


def up_lo():
    _nl(16, 0, struct.pack("=BxHiII", 0, 0, 1, 1, 1))


def conf(key, v):
    with open("/proc/sys/net/ipv4/" + key, "w") as f:
        f.write(str(v))


class Real(Pass, unittest.TestCase):
    """Сервер (эта сеть): wan — A1 (главный) и A2, lan0 — L1; клиент c за «интернетом», l — во внутренней сети. Клиент — сокет, привязанный к
    адресу, на который звонит: ответ с другого адреса до него не доходит, как до телефона за NAT."""

    def setUp(self):
        up_lo()
        self.c, self.l = Ns(self), Ns(self)
        cable("wan", "eth0", self.c)
        cable("lan0", "eth0", self.l)
        lay("wan", (A1, 24), (A2, 24), default=A1)
        lay("lan0", (L1, 24))
        for ns, a in ((self.c, CL), (self.l, LC)):
            ns.inside(up_lo)
            ns.inside(lambda a=a: lay("eth0", (a, 24), default=a))
        for k in ("all", "default", "wan", "lan0"):
            conf(f"conf/{k}/rp_filter", 0)
        self.serve(P)

    def serve(self, port, at="0.0.0.0", say=b"vpn", ns=None):
        """Программа, которая отвечает, как amneziawg-go: с адреса, который выберет ядро."""
        def sock():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind((at, port))
            return s
        s = ns.inside(sock) if ns else sock()
        self.addCleanup(s.close)

        def loop():
            with contextlib.suppress(OSError):
                while True:
                    _, a = s.recvfrom(100)
                    s.sendto(say, a)
        threading.Thread(target=loop, daemon=True).start()
        return s

    def sock(self, addr, port, ns=None, listen=0):
        def make():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            if listen:
                s.bind(("", listen))
            s.connect((addr, port))
            s.settimeout(0.4)
            return s
        s = (ns or self.c).inside(make)
        self.addCleanup(s.close)
        return s

    def ask(self, s, tries=3):
        if not isinstance(s, socket.socket):
            s = self.sock(*s)
        for _ in range(tries):
            with contextlib.suppress(OSError):
                s.send(b"hi")
                return s.recv(100)
        return None

    def start(self, st, kind="host", go="go"):
        self.engine(st, kind, go)
        self.host = {A1: {"dev": "wan"}, A2: {"dev": "wan"}, L1: {"dev": "lan0"}}
        self.wan = {"dev": "wan", "gw": "", "src": A1}
        real = subprocess.run

        def run(cmd, input=None, check=True, timeout=30, **kw):
            c = cmd[5:] if cmd[:5] == ["nsenter", "-t", "1", "-n", "--"] else cmd
            r = real(c, input=input, capture_output=True, text=True, timeout=timeout)
            if check and r.returncode:
                raise system.SysError((r.stderr or r.stdout).strip())
            return r
        mock.patch.stopall()                    # вместо подделок Pass — настоящие nft, conntrack и ворота
        for p in (mock.patch.object(config, "DRY_RUN", False), mock.patch.object(system, "run", run), mock.patch.dict(system._gate, {"on": False, "ports": set(), "pairs": False}),
                  mock.patch.object(self.e, "_wan", side_effect=lambda: dict(self.wan)), mock.patch.object(self.e, "_host_v4", side_effect=lambda: dict(self.host)),
                  mock.patch.object(self.e.srv, "server_port", side_effect=lambda p, srv=None: self.ports.get(p)), mock.patch.object(self.e.srv, "_socks_port", return_value=None),
                  mock.patch.object(self.e, "link_engine", return_value="kernel"), mock.patch.object(wginput, "OWN_PORTS", {}),
                  mock.patch.object(inaddr, "local_v4", side_effect=lambda: list(self.host))):
            p.start()
            self.addCleanup(p.stop)
        real(["nft", "-f", "-"], input="table inet t_ct {\n chain i {\n  type filter hook input priority 0;\n  ct state new counter\n }\n}\n"
             "table ip t_nat {\n chain p {\n  type nat hook prerouting priority -100;\n }\n chain o {\n  type nat hook postrouting priority 100;\n }\n}\n",
             text=True, check=True)             # как у людей: conntrack включён, и чужой NAT (Docker) есть

    def sync(self, st=None):
        self.st = st or self.st
        self.e._sync_in(self.t, self.st)
        self.assertEqual(self.events, [])

    def test_second_address_on_amneziawg_go(self):
        self.start(state())
        s = self.sock(A2, P)
        self.assertEqual((self.ask((A1, P)), self.ask(s)), (b"vpn", None))          # беда как она есть
        self.sync()
        self.assertEqual(self.ask(s), b"vpn")                                       # и тому, кто стучался раньше правила (записи убраны)
        self.assertEqual(self.ask((A1, P)), b"vpn")
        self.assertEqual(self.ask((L1, P, self.l)), b"vpn")                         # внутренняя сеть работала — и работает

    def test_own_ports(self):
        self.start(state({A2: {"awg": 443}, A1: {"awg": 8443}}, [A2, A1]))
        self.sync()
        self.assertEqual([self.ask((A2, 443)), self.ask((A1, 8443)), self.ask((A1, 443), 1)], [b"vpn", b"vpn", None])
        s = self.sock(A2, 443)
        self.assertEqual(self.ask(s), b"vpn")
        self.sync(state())
        self.assertIsNone(self.ask(s))                                              # порт убрали — и открытое соединение не идёт

    def test_any_address_and_the_internal_network(self):
        self.start(state({"vpn.example.com": {"awg": 443}, L1: {"awg": 500}}, ["vpn.example.com", L1]))
        self.sync()
        self.assertEqual([self.ask((A1, 443)), self.ask((A2, 443)), self.ask((L1, 443, self.l)), self.ask((L1, 500, self.l))], [b"vpn"] * 4)

    def test_another_program_at_the_same_port(self):
        self.serve(443, A1, b"site")
        self.start(state({A2: {"awg": 443}}))
        self.assertTrue(wginput.udp_taken_at(443, A1, paths=("/proc/thread-self/net/udp",)))
        self.assertFalse(wginput.udp_taken_at(443, A2, paths=("/proc/thread-self/net/udp",)))
        self.sync()
        self.assertEqual((self.ask((A1, 443)), self.ask((A2, 443))), (b"site", b"vpn"))

    def test_gate(self):
        self.serve(443, A1, b"site")
        self.start(state({A2: {"awg": 443}}), "router")
        self.t.ip = A1                                                              # вход — здесь же: ворота раньше перенаправления
        self.sync()
        s = self.sock(A2, 443)
        self.assertEqual(self.ask(s), b"vpn")
        system.gate_close([P])
        self.assertEqual((self.ask(s), self.ask((A1, P), 1), self.ask((A1, 443))), (None, None, b"site"))
        system.gate_open(ports=[P])
        self.assertEqual(self.ask(s), b"vpn")
        system.gate_close([P])
        self.sync()                                                                 # вход без стража: строки нет, а ворота больше не держат чужое
        self.assertEqual(inaddr.standing(), set())
        self.serve(443, A2, b"other")
        self.assertEqual((self.ask((A2, 443)), self.ask((A1, P), 1)), (b"other", None))

    def test_container_moves(self):
        box = Ns(self)
        cable("docker0", "eth0", box)
        lay("docker0", ("172.17.0.1", 24))
        box.inside(up_lo)
        box.inside(lambda: lay("eth0", (IN1, 24), (IN2, 24), gw="172.17.0.1"))
        conf("conf/docker0/rp_filter", 0)
        conf("ip_forward", 1)
        self.serve(P, IN1, b"one", box)
        two = self.serve(P, IN2, b"two", box)
        self.assertTrue(two)
        self.start(state({A2: {"awg": 443}}), "router")
        self.sync()
        s = self.sock(A2, 443)
        self.assertEqual(self.ask(s), b"one")
        self.t.ip = IN2                                                             # systemctl restart docker меняет адреса входов местами
        self.sync()
        self.assertEqual(self.ask(s), b"two")

    def test_knock_of_a_reverse_exit(self):
        """Туннель после перезагрузки стучится к серверу выхода сам: тот за NAT ждёт пакет с адреса, на который звонил."""
        # без записи — «Адрес в конфигах»: окно выхода называет его первым (часть 3)
        for i, (call, main, want) in enumerate(((None, A1, None), (A2, A1, b"knock"), (None, A2, b"knock"), (A1, A2, None))):
            with self.subTest(call=call, main=main):
                self.start(state(ups=[up("u1", 1, rev(E), **({"call": call} if call else {}))], client_host=main), "router")
                self.sync()
                b = self.sock(A2, E, listen=40000 + i)
                k = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                k.bind(("0.0.0.0", E))
                k.sendto(b"knock", b.getsockname() if b.getsockname()[0] != "0.0.0.0" else (CL, b.getsockname()[1]))
                got = None
                with contextlib.suppress(OSError):
                    got = b.recv(100)
                k.close()
                self.assertEqual(got, want)

    def test_knocked_before_the_table(self):
        """Перезагрузка: туннель встал и постучался с главного адреса раньше, чем встала таблица, — и стучится дальше с того же порта."""
        self.start(state(ups=[up("u1", 1, rev(E), call=A2)]), "router")
        b = self.sock(A2, E, listen=40000)
        k = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(k.close)
        k.bind(("0.0.0.0", E))

        def knock():
            k.sendto(b"knock", (CL, 40000))
            with contextlib.suppress(OSError):
                return b.recv(100)
            return None
        self.assertIsNone(knock())
        self.sync()
        self.assertEqual(knock(), b"knock")
        self.sync(state(ups=[up("u1", 1, rev(E), call=A1)]))                # адрес вернули на основной — и стук с него
        self.assertIsNone(knock())


@unittest.skipUnless(os.geteuid() == 0 and not INNER and shutil.which("nft") and shutil.which("unshare"), "нужны root, nft и своя сеть")
class NetTest(unittest.TestCase):
    """Каждая проверка Real — в своей сети и своём процессе."""


def _alone(name):
    def test(self):
        with tempfile.TemporaryFile("w+") as f, tempfile.TemporaryDirectory() as d:
            r = subprocess.run(["unshare", "-n", sys.executable, "-W", "error::ResourceWarning", "-m", "unittest", f"tests.test_v127_s42.Real.{name}"],
                               cwd=ROOT, stdout=f, stderr=f, env={**os.environ, "AWGR_S42_INNER": "1", "DATA_DIR": d}, timeout=90)
            f.seek(0)
            out = f.read()
        self.assertEqual(r.returncode, 0, out[-7000:])
        self.assertIn("Ran 1 test", out)
    test.__doc__ = getattr(Real, name).__doc__
    return test


for _n in unittest.TestLoader().getTestCaseNames(Real):
    setattr(NetTest, _n, _alone(_n))
if not INNER:
    del Real                    # иначе unittest запустил бы её и в общей сети
assert MASK and threading


if __name__ == "__main__":
    unittest.main()

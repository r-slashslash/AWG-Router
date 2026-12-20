"""1.27.0, этап 2.4, часть 3в2: вход SOCKS5 в режиме хоста — хост и есть маршрутизатор.

Тот же контейнер входа, только без сети Docker: связь с хостом — «кабель», пара veth от панели (конец на хосте — awgs0, во
входе — awlink0 с адресом входа). Для правил панели awgs0 — ещё один интерфейс клиентов: пользователи прокси приходят с
него со своими адресами, как клиенты VPN со своего интерфейса, — их правила, «Блокировать», выходы, лимиты, учёт, скорость,
DNS на сервере (адрес хоста в кабеле) и посредник правил по доменам. Порядок, как у службы WireGuard на хосте: правила
панели с awgs0 → кабель → пересылка и NAT подсети пользователей (Docker ставит пересылке DROP, «Напрямую» — MASQUERADE
системы) → страж входа только в кабель к адресу хоста → порт программе. Выключили, пересеклись подсети, откат, удаление,
переход в режим контейнера — сначала кабель и пересылка на хосте, потом контейнер.

Каждая защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне репозитория)."""
import contextlib
import io
import json
import os
import shutil
import signal
import stat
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

from app import awgserver, config, dnsaway, nftgen, routernet, socksbox, system  # noqa: E402

import test_v127_router as tr  # noqa: E402

S = config.SOCKS_IFACE
NET = "10.8.3.0/24"
CAB = socksbox.cable_layout("10.255.255.240/28")
HOST_END, IN_END = CAB["router"], CAB["socks"]
SCONF = "[Interface]\nAddress = 10.8.3.1/24\nListenPort = 4777\n"
with open(os.path.join(ROOT, "install.sh")) as _f:
    SH = _f.read()


def cp(stdout="", rc=0):
    return subprocess.CompletedProcess([], rc, stdout=stdout, stderr="")


def st(**settings):
    return {"settings": {"panel_dns": False, **settings}, "routing": {}, "upstreams": []}


def host_target(socks=True):
    t = system.HostTarget("awg0")
    t.exists = True
    if socks:
        t.socks_net, t.socks_lay = NET, CAB
    return t


class FakeSocks(system.SocksTarget):
    def __init__(self, hd="/x", pid=4321):
        super().__init__(config.SOCKS_NAME, pid, hd, "t0")


def patched(test, *ps):
    es = contextlib.ExitStack()
    for p in ps:
        es.enter_context(p)
    test.addCleanup(es.close)


# ================================================================================================ кабель (сеть)
class FakeIp:
    """`ip` на хосте и во входе (system.run): интерфейсы по сетям, пары veth (конец уносит второй), адреса, маршруты хоста.
    fail — номер команды «ip link/addr» (с 1), на которой укладка оборвётся (SysError)."""

    def __init__(self, pid=4321):
        self.pid = pid
        self.links = {}             # имя → {"ns": "host" | pid, "addr": [(ip, prefix)], "peer": имя}
        self.routes = []
        self.log = []
        self.fail = None
        self.n = 0

    def _ns(self, cmd):
        if cmd[:2] == ["nsenter", "-t"]:
            return int(cmd[2]), cmd[cmd.index("--") + 1:]
        return "host", cmd

    def _find(self, ns, name):
        return next((k for k, v in self.links.items() if v["ns"] == ns and v.get("name", k) == name), None)

    def run(self, cmd, check=True, timeout=None, **kw):
        ns, c = self._ns(cmd)
        self.log.append((ns, c))
        if c[:3] == ["ip", "-d", "-j"] or c[:4] == ["ip", "-j", "-4", "addr"]:
            rows = [{"ifname": v.get("name", k), "linkinfo": {"info_kind": "veth"},
                     "addr_info": [{"family": "inet", "local": a, "prefixlen": p} for a, p in v["addr"]]}
                    for k, v in self.links.items() if v["ns"] == ns]
            if "dev" in c:
                rows = [r for r in rows if r["ifname"] == c[c.index("dev") + 1]]
            return cp(json.dumps(rows))
        if c[:5] == ["ip", "-j", "-4", "route", "show"]:
            return cp(json.dumps([r for r in self.routes if r["dst"] == c[5]]))
        if c[:3] in (["ip", "link", "add"], ["ip", "link", "set"], ["ip", "addr", "add"]):
            self.n += 1
            if self.fail == self.n:
                raise system.SysError("ip: boom")
        if c[:3] == ["ip", "link", "add"]:
            a, b = c[3], c[c.index("name") + 1]
            self.links[a] = {"ns": ns, "addr": [], "peer": b}
            self.links[b] = {"ns": ns, "addr": [], "peer": a}
        elif c[:3] == ["ip", "link", "del"]:
            k = self._find(ns, c[3])
            if k is None:
                return cp(rc=1)
            peer = self.links.pop(k)["peer"]
            self.links.pop(peer, None)
            self.routes = [r for r in self.routes if r["dev"] != c[3]]
        elif c[:3] == ["ip", "link", "set"] and "netns" in c:
            self.links[self._find(ns, c[3])]["ns"] = int(c[c.index("netns") + 1])
        elif c[:3] == ["ip", "link", "set"] and "name" in c:
            k = self._find(ns, c[3])
            v = self.links.pop(k)
            self.links[c[c.index("name") + 1]] = v
            other = self.links.get(v["peer"])
            if other:
                other["peer"] = c[c.index("name") + 1]
        elif c[:3] == ["ip", "addr", "add"]:
            a, p = c[3].split("/")
            self.links[self._find(ns, c[c.index("dev") + 1])]["addr"].append((a, int(p)))
        elif c[:3] == ["ip", "route", "replace"]:
            self.routes = [r for r in self.routes if r["dst"] != c[3]]
            self.routes.append({"dst": c[3], "gateway": c[5], "dev": c[7]})
        return cp()

    def container_dies(self):
        """Вход перезапустился: его сеть ушла — с ней его конец пары, а с ним и конец на хосте."""
        for k in [k for k, v in self.links.items() if v["ns"] == self.pid]:
            peer = self.links.pop(k)["peer"]
            self.links.pop(peer, None)


class CableTest(unittest.TestCase):
    """Кабель (socksbox.ensure_cable): на хосте awgs0 с адресом хоста, во входе awlink0 с адресом входа, маршрут к подсети
    пользователей через адрес входа. По факту каждый проход: лежит — ничего; вход перезапустился (кабель ушёл с его сетью) —
    заново; оборвалась укладка — без половинок (следующая с тем же именем не легла бы)."""

    def setUp(self):
        self.ip = FakeIp()
        patched(self, mock.patch.object(system, "run", side_effect=self.ip.run))

    def test_layout(self):
        self.assertEqual((CAB["router"], CAB["ready"], CAB["socks"]), ("10.255.255.242", "10.255.255.242",
                                                                        "10.255.255.245"))
        self.assertEqual((CAB["driver"], CAB["host"]), ("veth", True))

    def test_laid(self):
        self.assertTrue(socksbox.ensure_cable(CAB, 4321, NET))
        self.assertEqual(self.ip.links[S], {"ns": "host", "addr": [(HOST_END, 28)], "peer": routernet.VETH_NAME})
        self.assertEqual(self.ip.links[routernet.VETH_NAME]["ns"], 4321)
        self.assertEqual(self.ip.links[routernet.VETH_NAME]["addr"], [(IN_END, 28)])
        self.assertEqual(self.ip.routes, [{"dst": NET, "gateway": IN_END, "dev": S}])
        self.assertTrue(socksbox.cable_up(CAB, 4321))

    def test_nothing_when_up(self):
        socksbox.ensure_cable(CAB, 4321, NET)
        self.ip.log.clear()
        self.assertFalse(socksbox.ensure_cable(CAB, 4321, NET))
        self.assertFalse([c for _, c in self.ip.log if c[:3] in (["ip", "link", "add"], ["ip", "route", "replace"])])

    def test_route_back_by_fact(self):
        socksbox.ensure_cable(CAB, 4321, NET)
        self.ip.routes = []
        self.assertFalse(socksbox.ensure_cable(CAB, 4321, NET))
        self.assertEqual(self.ip.routes, [{"dst": NET, "gateway": IN_END, "dev": S}])

    def test_again_after_input_restart(self):
        socksbox.ensure_cable(CAB, 4321, NET)
        self.ip.container_dies()
        self.ip.pid = 5555
        self.assertTrue(socksbox.ensure_cable(CAB, 5555, NET))
        self.assertEqual(self.ip.links[routernet.VETH_NAME]["ns"], 5555)

    def test_cut_leaves_no_half(self):
        for step in range(1, 7):
            with self.subTest(step=step):
                self.ip.links, self.ip.routes, self.ip.n, self.ip.fail = {}, [], 0, step
                with self.assertRaises(system.SysError):
                    socksbox.ensure_cable(CAB, 4321, NET)
                self.assertEqual(self.ip.links, {})
                self.ip.fail = None
                self.assertTrue(socksbox.ensure_cable(CAB, 4321, NET))     # и следующая ложится

    def test_pick_keeps_the_laid_one(self):
        lay = socksbox.cable_layout("10.255.254.240/28")
        self.ip.links[S] = {"ns": "host", "addr": [(lay["router"], 28)], "peer": "x"}
        # сеть самого кабеля видна среди сетей хоста — она не «занята»
        self.assertEqual(socksbox.pick_cable(["10.255.254.240/28", "10.8.1.0/24"])["subnet"], "10.255.254.240/28")
        self.assertEqual(socksbox.pick_cable(["10.255.254.240/28", "10.255.254.0/24"])["subnet"], "10.255.255.240/28")

    def test_pick_first_free(self):
        self.assertEqual(socksbox.pick_cable(["10.255.255.0/24"])["subnet"], "10.255.254.240/28")
        self.assertEqual(socksbox.pick_cable([])["subnet"], "10.255.255.240/28")


# ====================================================================================== пересылка и NAT на хосте
FAKE_IPTABLES = r"""#!/usr/bin/env python3
import os, sys
st = os.environ["FAKE_STATE"]
a = sys.argv[1:]
rules = open(st).read().split("\n") if os.path.exists(st) else []
rules = [r for r in rules if r]
op = next(x for x in a if x in ("-A", "-I", "-C", "-D"))
i = a.index(op)
key = " ".join(a[:i] + a[i + 1:])
if op == "-C":
    sys.exit(0 if key in rules else 1)
if op == "-D":
    if key not in rules:
        sys.exit(1)
    rules.remove(key)
else:
    rules.append(key)
open(st, "w").write("\n".join(rules) + "\n")
"""
FAKE_IP = r"""#!/bin/sh
case "$*" in
  "-4 route show default") echo "default via 192.0.2.1 dev eth9" ;;
  "link del awgs0") [ -f "$FAKE_LINK" ] && rm -f "$FAKE_LINK" && exit 0; exit 1 ;;
esac
"""


class HooksTest(unittest.TestCase):
    """Пересылка и NAT подсети пользователей на хосте (socksbox.hooks_on, host_down) — настоящей оболочкой с поддельными
    iptables и ip: ставятся только недостающие (как PostUp сервера на хосте после сброса правил), убираются все — с
    кабелем и входящими к DNS и посреднику с его интерфейса."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        for name, text in (("iptables", FAKE_IPTABLES), ("ip", FAKE_IP)):
            p = os.path.join(self.d, name)
            with open(p, "w") as f:
                f.write(text)
            os.chmod(p, os.stat(p).st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
        self.state, self.link = os.path.join(self.d, "rules"), os.path.join(self.d, "link")
        self.env = {**os.environ, "PATH": f"{self.d}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                    "FAKE_STATE": self.state, "FAKE_LINK": self.link}
        self.sd = os.path.join(self.d, "socks")
        os.makedirs(self.sd)
        with open(os.path.join(self.sd, socksbox.CONF_NAME), "w") as f:
            f.write(SCONF)

    def native(self, cmd, **kw):
        kw.pop("check", None)
        return subprocess.run(cmd, capture_output=True, text=True, env=self.env, **kw)

    def rules(self):
        try:
            with open(self.state) as f:
                return [r for r in f.read().split("\n") if r]
        except OSError:
            return []

    def test_on_puts_what_is_missing(self):
        self.assertEqual(socksbox.hooks_on(self.native, NET), 3)
        self.assertIn(f"-t nat POSTROUTING -s {NET} -o eth9 -j MASQUERADE", self.rules())
        self.assertIn(f"FORWARD -i {S} -j ACCEPT", self.rules())
        self.assertEqual(socksbox.hooks_on(self.native, NET), 0)            # есть — не задваивает
        self.assertEqual(len(self.rules()), 3)
        with open(self.state, "w") as f:                                    # стёрли (iptables -F) — снова
            f.write("")
        self.assertEqual(socksbox.hooks_on(self.native, NET), 3)

    def test_down_takes_everything(self):
        socksbox.hooks_on(self.native, NET)
        with open(self.state, "a") as f:
            f.write(f"INPUT -i {S} -p udp --dport 53 -j ACCEPT\nINPUT -i {S} -p udp --dport 53 -j ACCEPT\n"
                    f"INPUT -i {S} -p tcp --dport {config.SNI_PROXY_PORT} -j ACCEPT\nFORWARD -i awg0 -j ACCEPT\n")
        open(self.link, "w").close()
        done = socksbox.host_down(self.native, self.sd)
        self.assertEqual(self.rules(), ["FORWARD -i awg0 -j ACCEPT"])         # чужое — на месте
        self.assertFalse(os.path.exists(self.link))
        self.assertEqual(len(done), 2)
        self.assertEqual(socksbox.host_down(self.native, self.sd), [])       # повторно — ничего

    def test_down_without_the_folder_takes_forwarding(self):
        socksbox.hooks_on(self.native, NET)
        socksbox.host_down(self.native, os.path.join(self.d, "nowhere"))
        self.assertEqual(self.rules(), [f"-t nat POSTROUTING -s {NET} -o eth9 -j MASQUERADE"])   # подсеть не известна


# ================================================================================================ контейнер
class BodyModeTest(unittest.TestCase):
    """Контейнер режима хоста — без сети Docker (кабель кладёт панель) и с меткой режима: контейнер одного режима в другом не
    годится (у обоих «none», а концы разные — пару к мосту маршрутизатора с тем же именем во вход не положить)."""

    def test_body(self):
        b = socksbox.create_body("/opt/x/awg-server/socks", "img", CAB)
        self.assertEqual(b["HostConfig"]["NetworkMode"], "none")
        self.assertNotIn("NetworkingConfig", b)
        self.assertEqual(b["Labels"][socksbox.MODE_LABEL], "host")
        cb = socksbox.create_body("/opt/x", "img", {**routernet.layout("10.255.255.240/28"), "driver": "veth"})
        self.assertNotIn(socksbox.MODE_LABEL, cb["Labels"])                  # режим контейнера — как было

    def test_fits(self):
        host = {"Image": "i", "HostConfig": {"NetworkMode": "none"}, "Config": {"Labels": {socksbox.MODE_LABEL: "host"}}}
        cont = {"Image": "i", "HostConfig": {"NetworkMode": "none"}, "Config": {"Labels": {"awg-router": "socks"}}}
        veth = {**routernet.layout("10.255.255.240/28"), "driver": "veth"}
        self.assertIsNone(socksbox._fits(host, CAB, "i"))
        self.assertEqual(socksbox._fits(cont, CAB, "i"), "another mode")
        self.assertEqual(socksbox._fits(host, veth, "i"), "another mode")
        self.assertIsNone(socksbox._fits(cont, veth, "i"))


class RemoveHostTest(unittest.TestCase):
    """remove (откат, удаление, переход режима): в режиме хоста — и всё, что вход ставил на хост, даже когда контейнера уже
    нет; в режиме контейнера — нет (там этого нет)."""

    def go(self, host=None, there=True, mode="host"):
        self.order = []
        info = {"Mounts": []} if there else None
        with mock.patch.object(socksbox, "_inspect", return_value=info), \
                mock.patch.object(socksbox, "recreate", side_effect=lambda: self.order.append("container")), \
                mock.patch.object(config, "AWG_MODE", mode), \
                mock.patch.object(socksbox, "host_down", side_effect=lambda *a: self.order.append("host") or ["x"]):
            out = socksbox.remove(host=host)
        return int("host" in self.order), out

    def test_host(self):
        self.assertEqual(self.go(), (1, ["x", f"the SOCKS5 input {config.SOCKS_NAME} is removed"]))
        self.assertEqual(self.order, ["host", "container"])     # кабель и пересылка — раньше контейнера
        self.assertEqual(self.go(there=False), (1, ["x"]))
        self.assertEqual(self.go(host=True, mode="container")[0], 1)

    def test_container(self):
        self.assertEqual(self.go(mode="container")[0], 0)


# ============================================================================================ проход (Engine)
class PassHostTest(unittest.TestCase):
    """_sync_socks_input на хосте: включён — тот же вход, но с кабелем (адреса кабеля этого прохода — t.socks_lay), без пары
    к мосту; выключен — сначала кабель и пересылка на хосте, потом контейнер."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        with open(os.path.join(self.d, socksbox.CONF_NAME), "w") as f:
            f.write(SCONF)
        patched(self, mock.patch.object(config, "DRY_RUN", False), mock.patch.object(config, "SOCKS_HOST_DIR", self.d),
                mock.patch.object(config, "HOST_ROOT", ""), mock.patch("app.wginput.target_subnet", return_value=None),
                mock.patch.object(socksbox, "fw_sync", return_value=[]),          # файрвол порта (часть 4) — подделкой
                mock.patch.object(socksbox, "fw_nft_ok", return_value=True), mock.patch.object(socksbox, "fw_drop", return_value=[]))
        self.e = tr.eng()
        self.e._wg_busy = mock.Mock(return_value=[])
        self.t = host_target(socks=False)
        self.t.read_file = lambda p: "[Interface]\nAddress = 10.8.1.1/24\nListenPort = 51820\n"

    def test_on(self):
        srv = FakeSocks(self.d)
        with mock.patch.object(socksbox, "ensure", return_value=(srv, NET, [])) as en, \
                mock.patch.object(socksbox, "pick_cable", return_value=CAB) as pc:
            self.e._sync_socks_input(self.t, st(socks={"on": True}))
        self.assertIs(en.call_args.args[0], CAB)
        self.assertIsNone(en.call_args.kwargs["router_pid"])
        self.assertIn(NET, pc.call_args.args[0])                        # своя подсеть — занята для кабеля
        self.assertIn("10.8.1.0/24", pc.call_args.args[0])
        self.assertEqual((self.t.socks, self.t.socks_net, self.t.socks_lay), (srv, NET, CAB))
        self.assertIn(S, system.client_ifaces(self.t))
        self.assertIn(("socks", "iface", S), system.client_groups(self.t))

    def test_guard_file_and_program_dns(self):
        with mock.patch.object(socksbox, "ensure", return_value=(None, NET, [])) as en, \
                mock.patch.object(socksbox, "pick_cable", return_value=CAB):
            self.e._sync_socks_input(self.t, st(socks={"on": True}, panel_dns=True))
        guard = en.call_args.args[1](NET)
        self.assertIn(f"rt ip nexthop {HOST_END} accept", guard)
        self.assertIn(f"dnat ip to {HOST_END}:53", guard)
        self.assertIn(f"input={IN_END} ready={HOST_END}", guard)
        with mock.patch.object(socksbox, "own_addrs", return_value=[]):
            cfg = en.call_args.args[2](awgserver.parse(SCONF))
        self.assertEqual(cfg["dns"], [HOST_END])                         # программа спрашивает DNS на сервере в кабеле

    def test_no_net_no_cable(self):
        with mock.patch.object(socksbox, "ensure", side_effect=system.SysError("boom")), \
                mock.patch.object(socksbox, "pick_cable", return_value=CAB), \
                mock.patch.object(socksbox, "subnet", return_value=None):
            self.e._sync_socks_input(self.t, st(socks={"on": True}))
        self.assertIsNone(self.t.socks_lay)
        self.assertNotIn(S, system.client_ifaces(self.t))

    def test_off_host_first(self):
        order = []
        with mock.patch.object(socksbox, "host_down", side_effect=lambda *a: order.append("host") or ["x"]), \
                mock.patch.object(socksbox, "stop", side_effect=lambda: order.append("stop") or False):
            self.e._sync_socks_input(self.t, st())
        self.assertEqual(order, ["host", "stop"])
        self.assertIsNone(self.t.socks_net)
        self.assertNotIn(S, system.client_ifaces(self.t))
        self.assertEqual([c.args[1].key for c in self.e.event.call_args_list], ["ev.socks_off"])

    def test_off_checked_not_every_pass(self):
        with mock.patch.object(socksbox, "host_down", return_value=[]) as hd, \
                mock.patch.object(socksbox, "stop", return_value=False), \
                mock.patch("os.path.isdir", return_value=False):
            for _ in range(3):
                self.e._sync_socks_input(self.t, st())
            self.assertEqual(hd.call_count, 1)                           # один раз после запуска панели
            self.e._socks_hooks_key = ("k",)                             # этот запуск ставил пересылку — снова
            self.e._sync_socks_input(self.t, st())
            self.assertEqual(hd.call_count, 2)
        with mock.patch.object(socksbox, "host_down", return_value=[]) as hd, \
                mock.patch.object(socksbox, "stop", return_value=False), \
                mock.patch("os.path.isdir", side_effect=lambda p: p == f"/sys/class/net/{S}"):
            self.e._sync_socks_input(self.t, st())
            hd.assert_called_once()                                      # кабель есть — убрать

    def test_clash_host_first(self):
        with open(os.path.join(self.d, socksbox.CONF_NAME), "w") as f:
            f.write(SCONF.replace("10.8.3.1/24", "10.8.1.1/24"))
        with mock.patch.object(socksbox, "host_down", return_value=[]) as hd, \
                mock.patch.object(socksbox, "stop", return_value=True), mock.patch.object(socksbox, "ensure") as en:
            self.e._sync_socks_input(self.t, st(socks={"on": True}))
        en.assert_not_called()
        hd.assert_called_once()
        self.assertIsNone(self.t.socks_net)


class HostUpTest(unittest.TestCase):
    """_socks_host_up — после правил с awgs0: кабель, пересылка и NAT, страж; не раньше правил; кабель не лёг — закрытый
    страж и вслух, порт не передаётся."""

    def setUp(self):
        patched(self, mock.patch.object(config, "DRY_RUN", False))
        self.e = tr.eng()
        self.t = host_target()
        self.t.socks = self.srv = FakeSocks()
        self.t.native = mock.Mock()
        self.e._applied_ifaces = ("awg0", S)
        self.order = []
        self.e._guard_socks = mock.Mock(side_effect=lambda *a: self.order.append("guard"))
        self.e._socks_closed = mock.Mock(side_effect=lambda *a: self.order.append("closed"))

    def go(self, made=False, cable_err=None):
        def cable(lay, pid, net):
            self.order.append("cable")
            if cable_err:
                raise cable_err
            return made
        with mock.patch.object(socksbox, "ensure_cable", side_effect=cable) as ec, \
                mock.patch.object(socksbox, "hooks_on", side_effect=lambda *a: self.order.append("hooks") or 0):
            self.e._socks_host_up(self.t, st())
        return ec

    def test_order(self):
        ec = self.go()
        self.assertEqual(self.order, ["cable", "hooks", "guard"])
        self.assertEqual(ec.call_args.args, (CAB, 4321, NET))

    def test_not_before_rules(self):
        self.e._applied_ifaces = ("awg0",)
        self.go()
        self.assertEqual(self.order, [])

    def test_hooks_once_per_cable(self):
        self.go()
        self.order.clear()
        self.go()
        self.assertEqual(self.order, ["cable", "guard"])
        self.order.clear()
        self.go(made=True)                                              # кабель заново — и пересылка по факту
        self.assertEqual(self.order, ["cable", "hooks", "guard"])

    def test_cable_failed(self):
        self.go(cable_err=system.SysError("boom"))
        self.assertEqual(self.order, ["cable", "closed"])

    def test_container_mode_untouched(self):
        t = tr.FakeRouter(tr.FakeSrv(own=True))
        t.socks, t.socks_net = self.srv, NET
        with mock.patch.object(socksbox, "ensure_cable") as ec:
            self.e._socks_host_up(t, st())
        ec.assert_not_called()


class PortHostTest(unittest.TestCase):
    """Порт программе (С25) на хосте — только после стража и правил с кабелем среди интерфейсов клиентов (_applied_ifaces),
    а не по подсети в тексте правил (она там и как «чужие к клиентам — только в интерфейс клиентов»)."""

    def setUp(self):
        self.e = tr.eng()
        self.t = host_target()
        self.t.socks = srv = FakeSocks()
        self.e._socks_guarded = srv.key
        self.e._socks_fw_ok = True          # файрвол порта стоит (часть 4)
        self.e.ruleset = f"... ip daddr {{ {NET} }} ..."

    def test_hands_the_port(self):
        self.e._applied_ifaces = ("awg0", S)
        with mock.patch.object(socksbox, "read_conf", return_value=awgserver.parse(SCONF)), \
                mock.patch.object(socksbox, "control", return_value={"tcp": [], "udp": [], "conf": None}), \
                mock.patch.object(socksbox, "conf_sum", return_value=None), \
                mock.patch.object(socksbox, "hand_port", return_value={"ok": True}) as hp:
            self.e._sync_socks_port(self.t)
            hp.assert_called_once()
            hp.reset_mock()
            self.e._applied_ifaces = ("awg0",)
            self.e._sync_socks_port(self.t)
            hp.assert_not_called()


class GuardHostTest(unittest.TestCase):
    """Страж входа на хосте: только в кабель к адресу хоста (не к адресу маршрутизатора — его нет), DNS — к адресу хоста."""

    def test_layout_and_dns(self):
        e = tr.eng()
        t = host_target()
        srv = FakeSocks()
        srv.ns = mock.Mock(side_effect=OSError("stop here"))
        with mock.patch.object(routernet, "socks_guard_ruleset", wraps=routernet.socks_guard_ruleset) as g:
            with self.assertRaises(OSError):
                e._guard_socks(t, st(panel_dns=True), srv)
        self.assertEqual(g.call_args.args, (CAB, NET, HOST_END))


class RulesHostTest(unittest.TestCase):
    """Правила хоста: awgs0 — интерфейс клиентов (пока вход включён), его пользователи друг друга не видят (у SOCKS5 «видят
    друг друга» нет никогда), к их адресам — только в кабель (own_nets)."""

    def setUp(self):
        self.e = tr.eng()
        self.e._policies = mock.Mock(return_value=({"rules": [], "default": "direct", "domain": []}, {}))
        for n in ("_cidrs", "labels_on", "_up_list", "sticky_nums", "strict", "limit_rates", "dns_redirect",
                  "docker_block", "dns_targets"):
            setattr(self.e, n, mock.Mock(return_value=None if n != "_up_list" else []))
        self.e.labels_on.return_value = False
        self.e._sniff_slots = {}
        self.gen = mock.patch.object(nftgen, "generate", return_value="x").start()
        self.addCleanup(mock.patch.stopall)
        self.t = host_target()
        self.t.read_file = lambda p: "[Interface]\nAddress = 10.8.1.1/24\n"

    def test_on(self):
        self.e.build_ruleset(self.t, st(client_to_client=True))
        names, kw = self.gen.call_args.args[0], self.gen.call_args.kwargs
        self.assertEqual(names, ["awg0", S])
        self.assertEqual(kw["c2c"], {"awg0": True, S: False})
        self.assertIn(NET, kw["own_nets"])

    def test_alone(self):
        """AmneziaWG выключен, WireGuard тоже — правила только об awgs0, и «видят друг друга» — его, а не AmneziaWG."""
        with mock.patch.object(system, "awg_is_off", return_value=True):
            self.e.build_ruleset(self.t, st(client_to_client=True))
        names, kw = self.gen.call_args.args[0], self.gen.call_args.kwargs
        self.assertEqual(names, [S])
        self.assertEqual(kw["c2c"], {S: False})

    def test_off(self):
        self.t.socks_net = None
        self.e.build_ruleset(self.t, st())
        names, kw = self.gen.call_args.args[0], self.gen.call_args.kwargs
        self.assertEqual(names, ["awg0"])
        self.assertNotIn(NET, kw["own_nets"])
        self.assertIsInstance(kw["c2c"], bool)                          # у тех, кто SOCKS5 не включал, — тот же текст



class RulesTextTest(unittest.TestCase):
    def test_real_text(self):
        text = nftgen.generate(["awg0", S], {}, [], {"rules": [], "default": "direct", "domain": []}, {},
                               c2c={"awg0": True, S: False}, own_nets=["10.8.1.0/24", NET])
        self.assertIn(f'iifname "{S}" oifname "{S}" reject', text)
        self.assertIn(f'"awg0", "{S}"', text)


class DnsHostTest(unittest.TestCase):
    """DNS на сервере и посредник на хосте слушают и адрес хоста в кабеле, отвечают пользователям; перехват 53 с awgs0 — к
    нему; в «DNS в конфигах» его нет (конфигов у прокси нет); без панели с «Вернуть всё напрямую» — и его запросы."""

    def setUp(self):
        patched(self, mock.patch.object(config, "DRY_RUN", False))
        self.e = tr.eng()
        self.t = host_target()

        def ns(cmd, **kw):
            dev = cmd[cmd.index("dev") + 1] if "dev" in cmd else None
            if dev == "awg0":
                return cp(json.dumps([{"ifname": "awg0", "addr_info": [
                    {"family": "inet", "local": "10.8.1.1", "prefixlen": 24}]}]))
            return cp("[]")
        self.t.ns = ns

    def test_listen(self):
        self.assertEqual(self.e.listen_addrs(self.t), [("awg", "10.8.1.1", "10.8.1.0/24"), ("socks", HOST_END, NET)])
        self.assertEqual(self.e.iface_of(self.t, "socks"), S)
        self.t.socks_net = None
        self.assertEqual(self.e.listen_addrs(self.t), [("awg", "10.8.1.1", "10.8.1.0/24")])

    def test_targets_and_plan(self):
        self.assertEqual(self.e.dns_targets(self.t, st(panel_dns=True)), {"awg0": "10.8.1.1", S: HOST_END})
        plan = self.e.dns_plan(self.t, st(panel_dns=True))
        self.assertIn(HOST_END, plan["listen"])
        self.assertIn(NET, plan["nets"])
        self.assertNotIn("socks", plan["addrs"])

    def test_handler_and_dns_answer_users(self):
        self.assertIn(NET, self.e.client_subnets(self.t, ("10.8.1.1", "10.8.1.0/24")))

    def test_away(self):
        self.e._wg_hold_paths = mock.Mock(return_value=None)
        self.e._vpn_addr = mock.Mock(side_effect=lambda t, p: "10.8.1.1" if p == "awg" else None)
        text = self.e._away_host_text(self.t, st(on_stop="restore", panel_dns=True, client_dns=["9.9.9.9"]))
        self.assertIn(S, text)
        self.assertIn(HOST_END, text)
        self.assertEqual(text, dnsaway.ruleset(["awg0", S], ["10.8.1.1", HOST_END], "9.9.9.9"))

    def test_input_rules_removed(self):
        cmds = []
        self.t.native = lambda cmd, **kw: cmds.append(cmd) or cp()
        self.t.socks_net = None
        self.e._input_rule(self.t, "del", [("udp", 53)])
        self.assertIn(f"iptables -D INPUT -i {S} -p udp --dport 53", cmds[-1][2])


class NatWatchTest(unittest.TestCase):
    """Пересылка и NAT входа на хосте — тем же взглядом раз в HOST_NAT_EVERY, что PostUp серверов (сброс одних iptables)."""

    def test_watch(self):
        e = tr.eng()
        t = host_target()
        t.socks = FakeSocks()
        t.wg = None
        t.is_up = lambda: False
        e._socks_hooks_key = ("k",)
        with mock.patch.object(socksbox, "hooks_on", return_value=2) as ho:
            e._host_nat_watch(t)
        ho.assert_called_once_with(t.native, NET)
        self.assertEqual(e.event.call_args.args[1].key, "ev.host_nat_back")

    def test_flush_resets(self):
        import inspect
        from app import engine
        src = inspect.getsource(engine.Engine.reconcile)
        self.assertIn("self._socks_hooks_key = None", src[src.index("if flushed:"):])
        self.assertLess(src.index("self._socks_host_up(t, st)"), src.index("self._sync_socks_port(t)"))


# ===================================================================================== уход панели и установщик
class LeaveHostTest(unittest.TestCase):
    """Режим хоста → режим контейнера (app.leave --host): вход режима хоста — первым (раньше сервера AmneziaWG на хосте), с
    его кабелем и пересылкой на хосте; откат в режиме хоста — кабель и пересылка, и когда контейнера уже нет."""

    def setUp(self):
        h = signal.getsignal(signal.SIGHUP)
        self.addCleanup(signal.signal, signal.SIGHUP, h)

    def test_leave_host_first(self):
        from app import leave
        order = []
        t = mock.Mock(exists=True, host_path=lambda p: "/nonexistent" + p)
        t.native.side_effect = lambda cmd, **kw: order.append(cmd[0]) or cp()
        with mock.patch.object(system, "HostTarget", return_value=t), mock.patch.object(system, "AWG_OFF", "/nonexistent"), \
                mock.patch.object(socksbox, "remove", side_effect=lambda **kw: order.append(("socks", kw["host"])) or []), \
                mock.patch("app.engine.Engine"), mock.patch("app.store.Store"), \
                mock.patch.object(routernet, "clean_input"), contextlib.redirect_stdout(io.StringIO()):
            leave.leave_host()
        self.assertEqual(order[0], ("socks", True))
        self.assertIn("systemctl", order)

    def test_rollback_host(self):
        from app import leave, wginput
        with mock.patch.object(config, "AWG_MODE", "host"), mock.patch.object(wginput, "host_present", return_value=False), \
                mock.patch.object(leave, "away_drop"), mock.patch.object(routernet, "present", return_value=False), \
                mock.patch.object(socksbox, "host_down", return_value=["the cable is removed"]) as hd, \
                mock.patch("app.engine.sox.leave_host"), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(leave.main([]), 0)
        hd.assert_called_once_with()
        self.assertIn("The cable is removed", out.getvalue())


class ShellTest(unittest.TestCase):
    """Установщик без панели (socks_down): контейнер, кабель (awgs0) и пересылка с него на хосте; «режим контейнера после
    режима хоста», когда app.leave --host отказал, — тоже он."""

    def sh_fn(self, name):
        a = SH.index(name + "() {")
        return SH[a:SH.index("\n}\n", a) + 3]

    def test_socks_down(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        log, state = os.path.join(d, "log"), os.path.join(d, "rules")
        for name, text in (("docker", '#!/bin/sh\necho "docker $*" >>"$LOG"\n'),
                           ("ip", '#!/bin/sh\necho "ip $*" >>"$LOG"\n'), ("iptables", FAKE_IPTABLES)):
            p = os.path.join(d, name)
            with open(p, "w") as f:
                f.write(text)
            os.chmod(p, 0o755)
        keep = "FORWARD -i awg0 -j ACCEPT"
        with open(state, "w") as f:
            f.write(f"FORWARD -i {S} -j ACCEPT\n{keep}\n"
                    f"FORWARD -o {S} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n")
        env = {**os.environ, "PATH": f"{d}:/usr/bin:/bin", "LOG": log, "DIR": d, "FAKE_STATE": state}
        subprocess.run(["bash", "-uc", self.sh_fn("socks_down") + "socks_down"], env=env, check=True, timeout=30)
        with open(log) as f:
            got = f.read()
        self.assertIn("docker rm -f awg-router-socks", got)
        self.assertIn(f"ip link del {S}", got)
        with open(state) as f:
            self.assertEqual(f.read().split(), keep.split())             # с кабеля — прочь, чужое — на месте

    def test_host_to_container_first(self):
        a = SH.index("# Container mode after host mode")
        block = SH[SH.index('if [ "$AWG_MODE" = container ] && [ "${PREV_AWG_MODE:-}" = host ]; then', a):]
        block = block[:block.index("\nfi\n")]
        self.assertIn("\n  socks_down\n", block)                       # и без образа панели, и когда app.leave откажет
        self.assertLess(block.index("\n  panel_pause "), block.index("socks_down"))
        self.assertLess(block.index("socks_down"), block.index("python3 -m app.leave --host"))



_FW = {}


def setUpModule():
    """Файрвол порта SOCKS5 (этап 2.4, часть 4; socksbox.fw_*) — подделкой во всём модуле: socksbox.remove и проход зовут
    его, а настоящий nsenter в хост от root поменял бы файрвол самой машины тестов (от nobody — ошибка). Свои проверки
    файрвола — tests/test_v127_socks5.py. Заменой атрибута, а не mock.patch(...).start(): mock.patch.stopall в чьей-то
    очистке снял бы и её."""
    for name, val in (("fw_sync", []), ("fw_drop", []), ("fw_nft_ok", True)):
        _FW[name] = getattr(socksbox, name)
        setattr(socksbox, name, (lambda v: lambda *a, **k: v)(val))


def tearDownModule():
    for name, fn in _FW.items():
        setattr(socksbox, name, fn)
    _FW.clear()

if __name__ == "__main__":
    unittest.main()

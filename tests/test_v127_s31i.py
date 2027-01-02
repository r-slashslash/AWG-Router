"""1.27.0, этап 3.1, часть 4 — выходы WireGuard на WireGuard ядра Linux (решения владельца Р25, С6): выход с обычным конфигом
WireGuard от движка AmneziaWG не зависит; где ядро WireGuard не умеет — прежний путь. Настоящее ядро — сетевые тесты
(tests/exit_srv.py в host_e2e.py и container_e2e.py router). Каждая защита проверена ломкой (скрипт вне репозитория).
python3 -m unittest tests.test_v127_s31i"""
import contextlib
import io
import json
import os
import re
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

from app import awgconf, config, engine, kernelmod, nftgen, routernet, system, uninstall  # noqa: E402
from app.engine import common, tunnels  # noqa: E402

KEY = "A" * 42 + "E="
OK_MOD = {"loaded": True, "version": "3.1.20260812", "ok": True}
NO_MOD = {"loaded": False, "version": None, "ok": False}


def conf(iface="", peer="", endpoint="203.0.113.7:51820", mtu=""):
    return (f"[Interface]\nPrivateKey = {KEY}\nAddress = 10.66.0.2/32\nDNS = 1.1.1.1\n{mtu}{iface}\n"
            f"[Peer]\nPublicKey = {KEY}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {endpoint}\n{peer}")


WG = conf()
AWG = conf("Jc = 4\nJmin = 40\nJmax = 70\nS1 = 50\nS2 = 60\nH1 = 5\nH2 = 6\nH3 = 7\nH4 = 8\n", endpoint="203.0.113.8:51820")


def done(cmd, out="", rc=0):
    return subprocess.CompletedProcess(cmd, rc, out, "")


class Net:
    """Сеть цели: помнит команды и интерфейсы. no — команды, на которые ядро отвечает отказом (начало команды)."""
    kind, pid, iface = "router", 4321, "eth1"

    def __init__(self, key="k1", no=(), up=True):
        self.key, self.no, self.up, self.calls, self.links, self.kw = key, list(no), up, [], {}, []
        self.confs, self.dumps, self.hang, self.off = {}, {}, set(), set()      # off — выключенные (`ip link set … down`)

    def is_up(self):
        return self.up

    def gone(self):
        return not self.up

    def ns(self, cmd, check=True, **kw):
        self.calls.append(cmd)
        self.kw.append(kw)
        for pre in self.no:
            if cmd[:len(pre)] == pre:
                raise system.SysError("Error: Unknown device type.")
        if cmd[:3] == ["ip", "link", "add"]:
            if cmd[3] in self.links:
                raise system.SysError("RTNETLINK answers: File exists")
            self.links[cmd[3]] = cmd[5]
        elif cmd[:3] == ["ip", "link", "set"] and cmd[-1] == "up":
            self.off.discard(cmd[3])
        elif cmd[:3] == ["ip", "link", "del"]:
            return done(cmd, rc=0 if self.links.pop(cmd[3], None) else 1)
        elif cmd[:4] == ["ip", "-j", "link", "show"]:
            return done(cmd, json.dumps([{"ifname": "lo", "flags": ["LOOPBACK", "UP", "LOWER_UP"]}] + [
                {"ifname": n, "flags": ["POINTOPOINT", "NOARP"] + ([] if n in self.off else ["UP", "LOWER_UP"])} for n in self.links]))
        elif cmd[1:2] == ["setconf"]:
            kind = self.links.get(cmd[2])
            # настоящие программы чужого вида интерфейса не видят
            if kind in ("wireguard", "amneziawg") and cmd[0] != {"wireguard": "wg", "amneziawg": "awg"}[kind]:
                raise system.SysError("Unable to access interface: Operation not supported")
            with open(cmd[3]) as f:
                self.confs[cmd[2]] = f.read()
        elif cmd[1:2] == ["show"]:
            if cmd[2] in self.hang or (cmd[0], "all") in self.hang and cmd[2] == "all":
                raise subprocess.TimeoutExpired(cmd, kw.get("timeout"))
            return done(cmd, self.dump(cmd[0], cmd[2], cmd[3]))
        return done(cmd)

    def dump(self, tool, what, view):
        """Как настоящие `wg` и `awg`: общий ответ — только свои интерфейсы."""
        mine = {n: hs for n, hs in self.dumps.items() if (self.links.get(n) == "wireguard") == (tool == "wg")}
        if view == "latest-handshakes":
            return f"PK\t{int(mine.get(what, 0))}\n"
        out = ""
        for n, hs in mine.items():
            if what in ("all", n):
                pre = f"{n}\t" if what == "all" else ""
                out += (f"{pre}priv\tpub\t51820\toff\n{pre}PK\t(none)\t203.0.113.7:51820\t0.0.0.0/0\t{int(hs)}\t{100 + len(n)}\t200\t25\n")
        return out

    def ran(self, *pre):
        return [c for c in self.calls if c[:len(pre)] == list(pre)]


def eng(server="kernel", mod=None, forced="auto"):
    """Движок без панели: настоящие части туннелей, модуль и сервер — как сказано."""
    e = engine.Engine.__new__(engine.Engine)
    e.rt, e.health, e._up_fail, e._parsed, e.target = {}, {}, {}, {}, None
    e.kernel_fallback, e.server_engine, e._srv_iface, e.sox = None, server, server is not None, None
    e._rr_busy, e._socks_res, e.lock = set(), {}, threading.RLock()
    e.events = []
    e.event = lambda lvl, m: e.events.append(m.key)
    e.module_info = lambda: dict(OK_MOD if mod is None else mod)
    e.exit_mark = lambda st, u: u.get("mark", 0)
    e.store = mock.Mock()
    e.store.snapshot.side_effect = lambda: {"upstreams": []}
    e.trigger = mock.Mock()
    return e


def up(i, text, **kw):
    return {"id": f"u{i}", "num": i, "name": f"X{i}", "config": text, "enabled": True, "fallback": "direct", **kw}


class Case(unittest.TestCase):
    """Настоящие команды — подделке: DRY_RUN выключен, файлы — во временной папке, amneziawg-go не запускается."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.go = mock.Mock()
        self.go.return_value.poll.return_value = None
        sock = os.path.join(self.d, "sock")
        os.makedirs(sock)

        def popen(cmd, **kw):
            open(os.path.join(sock, cmd[-1] + ".sock"), "w").close()
            self.net.links[cmd[-1]] = "tun"
            return self.go(cmd, **kw)
        self.net = Net()
        for p in (mock.patch.object(config, "DRY_RUN", False), mock.patch.object(tunnels, "RUN_DIR", self.d),
                  mock.patch.object(tunnels, "LOG_DIR", self.d), mock.patch.object(tunnels, "SOCK_DIR", sock),
                  mock.patch.object(tunnels.subprocess, "Popen", popen), mock.patch.object(config, "EXIT_ENGINE", "auto")):
            p.start()
            self.addCleanup(p.stop)

    def run_pass(self, e, *ups, net=None):
        st = {"upstreams": list(ups)}
        if net is not None:
            self.net = net
        e.target = self.net
        e._sync_upstreams(self.net, st)
        return {u: r.engine for u, r in e.rt.items()}


# ------------------------------------------------------------------------------------------ какой конфиг — обычный WireGuard
class PlainTest(unittest.TestCase):
    def plain(self, *a, **kw):
        return awgconf.parse_upstream(conf(*a, **kw)).plain

    def test_usual_configs(self):
        for what, good in (("", True), ("PersistentKeepalive = 25\n", True), ("PersistentKeepalive = off\n", True),
                           ("PresharedKey = " + KEY + "\n", True), ("PresharedKey =\n", True),
                           # ключи и значения AmneziaWG: `wg setconf` их не примет
                           ("PersistentKeepalive = 22-30\n", False), ("PersistentKeepalive = 65536\n", False),
                           ("PersistentKeepalive = ٢٥\n", False), ("AdvancedSecurity = on\n", False), ("AdvancedSecurity = off\n", False)):
            self.assertIs(self.plain(peer=what), good, what)

    def test_any_key_of_amneziawg_is_not_plain(self):
        from app import awgserver
        for k in awgserver.AWG_PARAMS:
            self.assertFalse(self.plain(f"{k} = 1\n"), k)
        self.assertFalse(self.plain("Foo = 1\n"))            # не знает и `wg`: прежний путь, прежняя ошибка
        self.assertTrue(self.plain("Jc =\nMTU = 1420\nListenPort = 7\nFwMark = 0x1\nTable = off\nPostUp = true\n"))  # в setconf не идут

    def test_socks_is_not(self):
        self.assertFalse(awgconf.parse_upstream("socks5://1.2.3.4:1080").plain)

    def test_everything_in_setconf_is_known_to_wg(self):
        """Что уходит в `wg setconf`, — только его ключи (src/config.c): иначе выход не поднялся бы вовсе."""
        known = {"privatekey", "listenport", "fwmark", "publickey", "presharedkey", "allowedips", "endpoint", "persistentkeepalive"}
        pc = awgconf.parse_upstream(conf("MTU = 1420\n", "PresharedKey = " + KEY + "\nPersistentKeepalive = off\n"))
        keys = {ln.split("=")[0].strip().lower() for ln in awgconf.with_fwmark(pc.setconf, 0x31).split("\n") if "=" in ln}
        self.assertTrue(pc.plain)
        self.assertLessEqual(keys, known)
        self.assertIn("PersistentKeepalive = 25", pc.setconf)


# ------------------------------------------------------------------------------------------ умеет ли ядро
class KernelTest(Case):
    def test_asked_once_per_target(self):
        e = eng()
        self.assertTrue(e.wg_kernel(self.net))
        n = len(self.net.calls)
        self.assertTrue(e.wg_kernel(self.net))
        self.assertEqual(len(self.net.calls), n)
        self.assertEqual(self.net.links, {})                                # пробный интерфейс убран
        new = Net("k2", no=[["ip", "link", "add"]])
        self.assertFalse(e.wg_kernel(new))                                  # новая цель — спросить снова
        self.assertEqual(len(new.ran("ip", "link", "add")), 1)

    def test_probe_is_not_of_the_server(self):
        """Проба сервера WireGuard («awgr-wgprobe» в его службе и start.sh) в тот же миг получила бы «уже есть» — и сервер ушёл бы
        на amneziawg-go."""
        from app import wginput
        with open(wginput.__file__, encoding="utf-8") as f:
            self.assertIn("awgr-wgprobe", f.read())
        self.assertNotEqual(tunnels.WG_PROBE_IF, "awgr-wgprobe")
        self.assertLess(len(tunnels.WG_PROBE_IF), 16)                       # имя интерфейса Linux
        tail = tunnels.WG_PROBE_IF[len(config.IFACE_PREFIX):]
        self.assertFalse(tail.isdigit())                                    # не туннель выхода

    def test_leftover_of_a_killed_panel(self):
        self.net.links[tunnels.WG_PROBE_IF] = "wireguard"
        self.assertTrue(eng().wg_kernel(self.net))
        self.assertEqual(self.net.links, {})

    def test_no_wireguard(self):
        self.net.no = [["ip", "link", "add"]]
        e = eng()
        pc = awgconf.parse_upstream(WG)
        self.assertEqual(e.up_engine(self.net, pc), "kernel")               # как у выхода AmneziaWG: за сервером
        e.server_engine = "go"
        self.assertEqual(e.up_engine(self.net, pc), "go")
        self.assertEqual(e.events, [])                                      # так и было до 1.27.0 — говорить не о чем

    def test_network_gone_is_no_answer(self):
        self.net.no, self.net.up = [["ip", "link", "add"]], False
        e = eng()
        with self.assertRaises(system.SysError):
            e.wg_kernel(self.net)
        self.net.no, self.net.up = [], True
        self.assertTrue(e.wg_kernel(self.net))                              # не запомнено

    def test_host_without_awg0(self):
        """Режим хоста, AmneziaWG выключен: awg0 нет законно, а сеть хоста на месте — «не умеет» и отказ модуля приняты."""
        self.net.kind, self.net.no, self.net.up = "host", [["ip", "link", "add"]], True
        self.net.is_up = lambda: False
        self.assertFalse(eng().wg_kernel(self.net))
        e = eng()
        with contextlib.suppress(system.SysError):
            e._start_up(self.net, "u2", up(2, AWG), awgconf.parse_upstream(AWG), "h", 0, "kernel")
        self.assertEqual(e.rt["u2"].engine, "go")
        self.assertIn("ev.kernel_fallback", e.events)

    def test_forced(self):
        e, pc, a = eng("go", NO_MOD), awgconf.parse_upstream(WG), awgconf.parse_upstream(AWG)
        self.assertEqual((e.up_engine(self.net, pc), e.up_engine(self.net, a)), ("wg", "go"))
        with mock.patch.object(config, "EXIT_ENGINE", "go"):
            self.assertEqual(e.up_engine(self.net, pc), "go")
        e = eng("go")
        with mock.patch.object(config, "EXIT_ENGINE", "kernel"):
            self.assertEqual((e.up_engine(self.net, pc), e.up_engine(self.net, a)), ("wg", "kernel"))


# ------------------------------------------------------------------------------------------ запуск
class StartTest(Case):
    def test_both_kinds_side_by_side(self):
        for server, mod, awg in (("kernel", None, "kernel"), ("go", NO_MOD, "go")):
            e, net = eng(server, mod), Net()
            self.assertEqual(self.run_pass(e, up(1, WG), up(2, AWG), net=net), {"u1": "wg", "u2": awg})
            self.assertEqual(net.links["awgr1"], "wireguard")
            self.assertEqual(net.ran("wg"), [["wg", "setconf", "awgr1", os.path.join(self.d, "awgr1.conf")]])
            self.assertEqual([c[:3] for c in net.ran("awg")], [["awg", "setconf", "awgr2"]])
            self.assertIn(["ip", "addr", "replace", "169.254.200.1/32", "dev", "awgr1"], net.calls)
            self.assertIn(["ip", "link", "set", "awgr1", "mtu", "1280", "up"], net.calls)
            self.assertIn(["sysctl", "-qw", "net.ipv4.conf.awgr1.rp_filter=2"], net.calls)
            self.assertFalse(os.path.exists(os.path.join(self.d, "awgr1.conf")))        # в нём ключ выхода
            self.assertEqual(e.events, ["ev.tunnel_up"] * 2)

    def test_connects_from_an_address(self):
        """«Подключаться с адреса»: метка внешних пакетов — и у WireGuard ядра."""
        e = eng()
        self.run_pass(e, up(1, WG, mark=0x31))
        self.assertIn("FwMark = 0x31", self.net.confs["awgr1"])
        self.assertIn("Endpoint = 203.0.113.7:51820", self.net.confs["awgr1"])

    def test_tunnel_of_the_previous_version_is_replaced(self):
        """Обновление в режиме хоста: awgr1 прежней версии (модуль AmneziaWG) ещё в ядре."""
        self.net.links["awgr1"] = "amneziawg"
        self.run_pass(eng(), up(1, WG))
        self.assertEqual(self.net.links["awgr1"], "wireguard")

    def test_bad_config_is_the_exits_own_trouble(self):
        """`wg setconf` не принял: ни интерфейса, ни записи «работает», выходы AmneziaWG остаются на модуле, повтор — с паузой."""
        self.net.no = [["wg", "setconf"]]
        e = eng()
        self.assertEqual(self.run_pass(e, up(1, WG), up(2, AWG)), {"u2": "kernel"})
        self.assertNotIn("awgr1", self.net.links)
        self.assertIsNone(e.kernel_fallback)
        self.assertEqual(e.health["u1"]["state"], "error")
        self.assertGreater(e._up_fail["u1"]["next"], time.time() + 5)
        self.assertEqual(self.go.call_count, 0)                             # не уводить на amneziawg-go: конфиг плох и там

    def test_module_taken_away_later(self):
        """Ядро умело WireGuard, а теперь нет (модуль убрали): следующая попытка спросит его заново, а не упрётся в прежний ответ."""
        e, u = eng(), up(1, WG)
        self.assertTrue(e.wg_kernel(self.net))
        self.net.no = [["ip", "link", "add"]]
        self.run_pass(e, u)
        self.assertEqual(e.rt, {})
        self.net.no = [["ip", "link", "add", tunnels.WG_PROBE_IF]]
        e._up_fail["u1"]["next"] = 0
        self.assertEqual(self.run_pass(e, u), {"u1": "kernel"})


# ------------------------------------------------------------------------------------------ проход
class PassTest(Case):
    def test_stays_up(self):
        e = eng()
        ups = up(1, WG), up(2, AWG)
        self.run_pass(e, *ups)
        r1, r2 = e.rt["u1"], e.rt["u2"]
        for _ in range(3):
            self.run_pass(e, *ups)
        self.assertIs(e.rt["u1"], r1)
        self.assertIs(e.rt["u2"], r2)

    def test_the_awg_engine_changes_and_wireguard_does_not_notice(self):
        """Сервер AmneziaWG перешёл на amneziawg-go (модуль пропал) и обратно: переезжают только выходы AmneziaWG."""
        e, ups = eng(), (up(1, WG), up(2, AWG))
        self.run_pass(e, *ups)
        r1 = e.rt["u1"]
        e.server_engine = "go"
        self.assertEqual(self.run_pass(e, *ups), {"u1": "wg", "u2": "go"})
        e.kernel_fallback, e.server_engine = {"error": "x"}, "kernel"
        self.assertEqual(self.run_pass(e, *ups), {"u1": "wg", "u2": "go"})
        e.kernel_fallback = None
        self.assertEqual(self.run_pass(e, *ups), {"u1": "wg", "u2": "kernel"})
        self.assertIs(e.rt["u1"], r1)

    def test_without_wireguard_in_the_kernel_it_follows_the_engine(self):
        e, u = eng(), up(1, WG)
        net = Net(no=[["ip", "link", "add", tunnels.WG_PROBE_IF]])
        self.assertEqual(self.run_pass(e, u, net=net), {"u1": "kernel"})
        r1 = e.rt["u1"]
        self.run_pass(e, u)
        self.assertIs(e.rt["u1"], r1)                                       # не перезапускается каждый проход
        e.server_engine = "go"
        self.assertEqual(self.run_pass(e, u), {"u1": "go"})

    def test_does_not_wait_for_the_server(self):
        """Контейнер AmneziaWG ещё поднимается: выход AmneziaWG ждёт (блок, а не резерв), выход WireGuard работает сразу — и имя его
        сервера разбирается вместе с другими, а имя того, кто ждёт, — нет."""
        e = eng(None)
        self.assertTrue(e.engine_pending())
        names = []
        with mock.patch.object(awgconf, "resolve_many", side_effect=lambda h, t: names.append(h) or {x: "203.0.113.9" for x in h}):
            got = self.run_pass(e, up(1, conf(endpoint="a.example.com:1")), up(2, conf("Jc = 4\n", endpoint="b.example.com:1")),
                                up(3, conf(endpoint="c.example.com:1")))
        self.assertEqual(got, {"u1": "wg", "u3": "wg"})
        self.assertEqual(e._waiting, {"u2"})
        self.assertEqual(names, [["a.example.com", "c.example.com"]])

    def test_waits_when_the_kernel_has_none(self):
        e = eng(None)
        self.run_pass(e, up(1, WG), net=Net(no=[["ip", "link", "add", tunnels.WG_PROBE_IF]]))
        self.assertEqual((e.rt, e._waiting), ({}, {"u1"}))

    def test_network_gone_stops_only_this_pass(self):
        self.net.no, self.net.up = [["ip", "link", "add"]], False
        e = eng()
        self.run_pass(e, up(1, WG))
        self.assertEqual((e.rt, e.health["u1"]["state"]), ({}, "error"))
        self.assertEqual(self.run_pass(e, up(1, WG), net=Net("k2")), {"u1": "wg"})

    def test_tunnel_lost(self):
        """Интерфейс WireGuard убрали руками: выход запускается снова."""
        e = eng()
        self.run_pass(e, up(1, WG))
        e.rt["u1"].started -= tunnels.FLAP_SECS + 1
        self.net.links.clear()
        self.assertEqual(self.run_pass(e, up(1, WG)), {"u1": "wg"})
        self.assertIn("ev.tunnel_down", e.events)
        self.assertEqual(self.net.links, {"awgr1": "wireguard"})

    def test_tunnel_switched_off(self):
        """`ip link set awgr1 down` — руками или чужой программой (Я4а.08): выключенный — тот же упавший: запускается снова, один он.
        Раньше панель его не замечала, и клиенты оставались на резерве до её перезапуска."""
        e = eng()
        self.run_pass(e, up(1, WG), up(2, AWG))
        was = e.rt["u2"]
        for r in e.rt.values():
            r.started -= tunnels.FLAP_SECS + 1
        self.net.off.add("awgr1")
        self.assertEqual(self.run_pass(e, up(1, WG), up(2, AWG)), {"u1": "wg", "u2": "kernel"})
        self.assertEqual((e.events.count("ev.tunnel_down"), self.net.off), (1, set()))
        self.assertIs(e.rt["u2"], was)

    def test_switched_off_again_and_again(self):
        """Гасят снова и снова — растущие паузы, а не перезапуск каждым проходом."""
        e, n = eng(), 0
        self.run_pass(e, up(1, WG))
        for _ in range(6):
            self.net.off.add("awgr1")
            self.run_pass(e, up(1, WG))
            n += "u1" in e.rt
        self.assertEqual(n, 0)
        self.assertEqual(len(self.net.ran("ip", "link", "add", "awgr1")), 1)

    def test_ip_failed(self):
        """`ip` ответил ошибкой, пусто или не тем (Я4а.07): «не узнать», а не «интерфейсов нет» — ни один выход не перезапускается."""
        for rc, out in ((1, ""), (0, ""), (0, "[]"), (0, "Cannot open netlink socket"), (255, "[]"),
                        (1, '[{"ifname": "lo", "flags": ["UP"]}]')):                        # оборвался на середине списка
            e = eng()
            self.run_pass(e, up(1, WG), up(2, AWG), net=Net())
            was = dict(e.rt)
            real = self.net.ns
            self.net.ns = lambda cmd, real=real, rc=rc, out=out, **kw: done(cmd, out, rc) if cmd[:4] == ["ip", "-j", "link", "show"] else real(cmd, **kw)
            self.run_pass(e, up(1, WG), up(2, AWG))
            self.assertEqual((e.rt, e.events.count("ev.tunnel_down")), (was, 0), (rc, out))
            self.assertIsNone(e._links(self.net))

    def test_speed_sees_what_is_switched_off(self):
        """Очередям скорости нужны и выключенные ifb (их же и убирать): там — все интерфейсы."""
        e = eng()
        self.net.links, self.net.off = {"awgr1": "wireguard", "ifb7": "ifb"}, {"ifb7"}
        self.assertEqual(e._links(self.net), {"lo", "awgr1", "ifb7"})
        self.assertEqual(e._links(self.net, up=True), {"lo", "awgr1"})
        self.net.ns = lambda cmd, **kw: done(cmd, '[{"ifname": "lo"}, {"ifname": "awgr1"}]', 0)          # флагов в ответе нет — не гадаем
        self.assertEqual(e._links(self.net, up=True), {"lo", "awgr1"})

    def test_stopped(self):
        e = eng()
        self.run_pass(e, up(1, WG))
        self.run_pass(e, up(1, WG, enabled=False))
        self.assertEqual((e.rt, self.net.links), ({}, {}))

    def test_config_becomes_amneziawg(self):
        e = eng()
        self.run_pass(e, up(1, WG))
        self.assertEqual(self.run_pass(e, up(1, AWG)), {"u1": "kernel"})
        self.assertEqual(self.net.links["awgr1"], "amneziawg")


# ------------------------------------------------------------------------------------------ смена движка AmneziaWG
class SwitchTest(Case):
    def running(self):
        e = eng()
        self.run_pass(e, up(1, WG), up(2, AWG))
        e.target = self.net
        s = e.rt["s"] = common.UpRT(9, "h", "k1", "socks5")
        e._stop_sox = mock.Mock(side_effect=AssertionError("выходы SOCKS5 движок AmneziaWG не трогает"))
        e.lock, e._srv_tries, e.trigger = threading.RLock(), 3, mock.Mock()
        e.target.exists = True
        return e, s

    def left(self, e, s):
        self.assertEqual(set(e.rt), {"u1", "s"})
        self.assertIs(e.rt["s"], s)
        self.assertIn("awgr1", self.net.links)
        self.assertNotIn("awgr2", self.net.links)                           # держал бы модуль

    def test_button(self):
        e, s = self.running()
        srv = mock.Mock()
        with mock.patch.object(system, "server_of", return_value=srv), mock.patch.object(kernelmod, "block", return_value=None) as block, \
                mock.patch.object(kernelmod, "update"):
            e._switch_engine("go")
        block.assert_called_once()
        self.left(e, s)

    def test_server_does_not_come_up_on_the_module(self):
        e, s = self.running()
        with mock.patch.object(kernelmod, "block", return_value=None), mock.patch.object(kernelmod, "update"):
            e._drop_module()
        self.left(e, s)


# ------------------------------------------------------------------------------------------ живость, трафик, имя
class HealthTest(Case):
    def started(self, *ups, **hs):
        e = eng()
        self.ups = ups
        self.run_pass(e, *ups)
        self.net.dumps = {k: time.time() - 5 if v is True else v for k, v in hs.items()}
        self.net.calls.clear()
        e._beyond = lambda *a: 0
        e.resolve = lambda o, st: "direct"
        return e

    def look(self, e):
        e._update_health(self.net, {"upstreams": list(self.ups)})
        return {u: h["state"] for u, h in e.health.items()}

    def test_one_question_of_each_kind(self):
        e = self.started(up(1, WG), up(2, AWG), awgr1=True, awgr2=True)
        self.assertEqual(self.look(e), {"u1": "up", "u2": "up"})
        self.assertEqual([c for c in self.net.calls if c[1] == "show"], [["wg", "show", "all", "dump"], ["awg", "show", "all", "dump"]])
        self.assertEqual((e.health["u1"]["rx"], e.health["u1"]["tx"], e.health["u1"]["endpoint"]), (105, 200, "203.0.113.7:51820"))

    def test_only_what_is_there(self):
        e = self.started(up(1, WG), awgr1=True)
        self.assertEqual(self.look(e), {"u1": "up"})
        self.assertEqual(self.net.ran("awg"), [])                           # зависший сервер AmneziaWG хоста выходу не помеха
        e = self.started(up(2, AWG), awgr2=True)
        self.look(e)
        self.assertEqual(self.net.ran("wg"), [])

    def test_hung_amneziawg_does_not_touch_wireguard(self):
        e = self.started(up(1, WG), up(2, AWG), up(3, AWG), awgr1=True, awgr2=True, awgr3=True)
        self.net.hang = {("awg", "all"), "awgr2"}
        self.assertEqual(self.look(e), {"u1": "up", "u2": "connecting", "u3": "up"})
        self.assertEqual(self.net.ran("wg"), [["wg", "show", "all", "dump"]])
        self.assertNotIn(["awg", "show", "awgr1", "dump"], self.net.calls)
        self.net.calls.clear()
        self.look(e)                                                        # и дальше: у `wg` общий ответ, `awg` — по одному
        self.assertEqual(self.net.ran("wg"), [["wg", "show", "all", "dump"]])
        self.assertEqual(self.net.ran("awg", "show", "all"), [])

    def test_hung_wireguard_does_not_touch_amneziawg(self):
        e = self.started(up(1, WG), up(2, AWG), up(3, WG), awgr1=True, awgr2=True, awgr3=True)
        self.net.hang = {("wg", "all"), "awgr1"}
        self.assertEqual(self.look(e), {"u1": "connecting", "u2": "up", "u3": "up"})
        self.assertEqual(self.net.ran("awg"), [["awg", "show", "all", "dump"]])
        self.assertEqual(sorted(c[2] for c in self.net.ran("wg")), ["all", "awgr1", "awgr3"])

    def test_asked_alone_when_not_in_the_answer(self):
        e = self.started(up(1, WG))
        self.look(e)
        self.assertIn(["wg", "show", "awgr1", "dump"], self.net.calls)

    def test_wakes_the_pass_on_the_handshake(self):
        """Клиенты нового выхода ждут в блоке: проход — сразу, как только он ответил, а не через свой срок."""
        e = self.started(up(1, WG))
        self.assertEqual(self.look(e), {"u1": "connecting"})
        self.assertFalse(e._connecting_due(self.net, time.time()))
        self.net.dumps["awgr1"] = time.time()
        self.assertTrue(e._connecting_due(self.net, time.time()))
        self.assertEqual(self.net.ran("awg"), [])

    def test_new_address_of_the_name(self):
        e = eng()
        self.ups = (up(1, conf(endpoint="relay.example.com:7")),)
        with mock.patch.object(awgconf, "resolve_host", return_value="203.0.113.9"):
            self.run_pass(e, *self.ups)
            r = e.rt["u1"]
            with mock.patch.object(awgconf, "resolve_host", return_value="203.0.113.10"):
                e._reresolve(self.net, self.ups[0], r, {"endpoint": "203.0.113.9:7"}, time.time())
                end = time.time() + 5
                while e._rr_busy and time.time() < end:
                    time.sleep(0.01)
        self.assertEqual(self.net.ran("wg", "set"), [["wg", "set", "awgr1", "peer", KEY, "endpoint", "203.0.113.10:7"]])


# ------------------------------------------------------------------------------------------ что видит человек
class ShownTest(Case):
    def test_engine_of_wireguard_exits(self):
        e = eng()
        self.assertIsNone(e.wg_exits_engine())
        self.run_pass(e, up(2, AWG))
        self.assertIsNone(e.wg_exits_engine())                              # выхода WireGuard нет — и строки о нём нет
        self.run_pass(e, up(2, AWG), up(1, WG))
        self.assertEqual(e.wg_exits_engine(), "wg")
        e = eng("go")
        self.run_pass(e, up(1, WG), net=Net(no=[["ip", "link", "add", tunnels.WG_PROBE_IF]]))
        self.assertEqual(e.wg_exits_engine(), "go")


class TabTest(unittest.TestCase):
    def test_block_on_the_server_tab(self):
        """Р25, макет: «Выходы AmneziaWG» и «Выходы WireGuard» — каждый со своим движком; выхода WireGuard нет — нет и строки."""
        import test_v127_ch7b as ui
        base = {"server": "kernel", "fit": True, "choice": "auto", "module": OK_MOD, "min": "3", "exits_now": "kernel"}

        def rows(**kw):
            html = ui.page("return engineSection();", ui.view(), state={"awg_engine": {**base, **kw}})
            return dict(re.findall(r"<div><span>(eng\.exits\w*)</span><b>(.*?)</b></div>", html))
        # слова — без bdi: «WireGuard هستهٔ Linux» начат латиницей и встал бы в нём слева направо; имя программы — в bdi
        self.assertEqual(rows(exits_wg="wg"), {"eng.exits": "eng.kernel", "eng.exits_wg": "eng.wg_kernel"})
        self.assertEqual(rows(exits_wg="go", exits_now="go"), {"eng.exits": "<bdi>amneziawg-go</bdi>", "eng.exits_wg": "<bdi>amneziawg-go</bdi>"})
        self.assertEqual(rows(exits_wg="kernel")["eng.exits_wg"], "eng.kernel")
        self.assertNotIn("eng.exits_wg", rows(exits_wg=None))
        self.assertNotIn("eng.exits_wg", rows())                            # панель ещё прежняя, страница уже новая

    def test_words(self):
        """Слова макета; что выходы «работают на amneziawg-go до перезапуска сервера», сказано только о выходах AmneziaWG."""
        with open(os.path.join(ROOT, "app", "static", "i18n.js"), encoding="utf-8") as f:
            js = f.read()
        for x in ('"eng.exits": "Выходы AmneziaWG"', '"eng.exits_wg": "Выходы WireGuard"', '"eng.wg_kernel": "WireGuard ядра Linux"'):
            self.assertIn(x, js)
        for k in ("eng.fallback", "eng.fallback_conf", "ev.kernel_fallback", "ev.kernel_conf", "ev.kernel_conf_i"):
            lines = [ln for ln in js.split("\n") if f'"{k}"' in ln]
            self.assertEqual(len(lines), 4, k)
            self.assertTrue(all("AmneziaWG" in ln for ln in lines), k)
        from app import notify
        for k in ("kernel_fallback", "kernel_conf", "kernel_conf_i"):
            self.assertTrue(all("AmneziaWG" in notify.TEXTS[lang][k] for lang in ("ru", "en", "zh", "fa")), k)

    def test_state_says_it(self):
        from app import panel
        from app.api import state
        with mock.patch.object(type(panel.engine), "wg_exits_engine", return_value="wg"):
            self.assertEqual(state.get_state(None)["awg_engine"]["exits_wg"], "wg")


# ------------------------------------------------------------------------------------------ сброс от ядра
class LateResetTest(unittest.TestCase):
    """Посредник правил по доменам и туннель выхода перезапустили вместе, а сайт шлёт дальше: сокета нет, и ядро отвечает сбросом без
    метки. Он шёл основной таблицей — мимо выхода, с адресом туннеля (стенд части 4; так было и в 1.26.0, у выходов AmneziaWG)."""

    def late(self, *late) -> list[str]:
        txt = nftgen.generate("awg0", {}, [], {"rules": [], "default": "direct"}, {}, late=late)
        m = re.search(r"chain c_late \{\n(.*?)\n\t\}", txt, re.S)
        return [x.strip() for x in m[1].splitlines()] if m else []

    def test_goes_to_the_exit_of_its_connection(self):
        """Чьё соединение — по адресу туннеля, которым оно подменено: метки conntrack у соединений посредника по имени и DNS нет."""
        # и ошибки ICMP — только в сторону сайта (Я1а.10; что куда ушло — tests/test_v127_ya1b.py, настоящее ядро)
        both = lambda n: [f"meta mark 0x0 {x} ct reply ip daddr 10.97.0.{n} meta mark set {0x2000 + n:#x}" for x in  # noqa: E731
                          ("tcp flags & rst == rst ct state established", "meta l4proto icmp ct state related ct direction original")]
        self.assertEqual(self.late((3, "10.97.0.3"), (2, "10.97.0.2")), ["type route hook output priority mangle - 2; policy accept;",
                                                                        *both(2), *both(3)])
        # одинаковый адрес у двух выходов (у WARP он у всех один) — одно правило: сброс может уйти не в тот выход, но не мимо выходов
        self.assertEqual(self.late((2, "10.97.0.2"), (3, "10.97.0.2"))[1:], both(2))
        self.assertEqual(self.late(), [])

    def test_known_before_the_tunnels(self):
        """Туннель встаёт раньше полного набора: о его адресе знают уже правила «до туннелей» и набор остановленной панели; в файле «до
        панели», который грузит nft самого сервера, туннелей нет — и этих правил тоже."""
        from app import panel
        panel.engine.reconcile()
        e = panel.engine
        st = e.store.snapshot()
        st["upstreams"].append({**up(199, WG), "enabled": True})
        rule = f"ct reply ip daddr {awgconf.parse_upstream(WG).address} meta mark set {nftgen.mark_for(199):#x}"
        for kw, want in (({"sni_wait": True}, 2), ({}, 2), ({"hold": True}, 0)):
            self.assertNotIn("u199", e.rt)
            self.assertEqual(e.build_ruleset(e.target, st, None, **kw).count(rule), want, kw)


# ------------------------------------------------------------------------------------------ панель уходит
class LeaveTest(unittest.TestCase):
    def uninstall(self, drop) -> tuple[int, str]:
        t = mock.Mock(kind="host", iface="awg0", conf_path="/etc/amnezia/amneziawg/awg0.conf", exists=True)
        t.name = "host"
        e = mock.Mock(target=t)
        e.teardown.side_effect = lambda: drop("teardown")
        out = io.StringIO()
        with mock.patch.object(uninstall, "Engine", return_value=e), mock.patch.object(uninstall, "Store", create=True), \
                mock.patch.object(config, "AWG_MODE", "host"), mock.patch.object(routernet, "present", return_value=False), \
                mock.patch.object(system, "find_amnezia_any", return_value=None), mock.patch.object(system, "discover", return_value=t), \
                mock.patch("app.socksbox.remove", return_value=[]), mock.patch("app.wginput.remove_host", return_value=[]), \
                mock.patch.object(uninstall, "awg_left", return_value=[]), \
                mock.patch.object(uninstall, "disabled_note"), mock.patch.object(uninstall.signal, "signal", create=True), \
                mock.patch.object(routernet, "drop_tunnels", side_effect=lambda x: drop(x.name)), contextlib.redirect_stdout(out):
            return uninstall.main(), out.getvalue()

    def test_uninstall_takes_the_tunnels_a_killed_panel_left(self):
        """Режим хоста: панель убили, туннели ядра остались; удаление строит новый движок и о них не знает — без drop_tunnels они
        стучались бы к своим серверам до перезагрузки."""
        log = []
        self.assertEqual(self.uninstall(log.append)[0], 0)
        self.assertEqual(log, ["teardown", "host"])

    def test_uninstall_goes_on_without_it(self):
        def drop(what):
            if what == "host":
                raise system.SysError("no nsenter")
        rc, out = self.uninstall(drop)
        self.assertEqual(rc, 0)
        self.assertIn("Could not remove the tunnels to exits: no nsenter", out)
        self.assertIn("Routing rules removed from host", out)

    def test_only_tunnels_of_exits(self):
        net = Net()
        net.links = {"awg0": "tun", "awgr1": "wireguard", "awgr12": "amneziawg", "awgr-link": "macvlan", "awgw0": "wireguard", "wg0": "wireguard"}
        routernet.drop_tunnels(net)
        self.assertEqual(sorted(net.links), ["awg0", "awgr-link", "awgw0", "wg0"])
        routernet.drop_tunnels(mock.Mock(ns=lambda *a, **kw: done(a, "не JSON", 1)))        # не прочиталось — не падать


if __name__ == "__main__":
    unittest.main()

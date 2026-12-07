"""1.27.0, этап 2.3, часть 3: ограничение скорости по протоколам (Р4, С12). У каждого протокола свой общий лимит клиентов и
свои клиенты в нём — общий лимит одного протокола клиентов другого не держит. Маршрутизатор (режим контейнера): клиенты
всех протоколов приходят по одной связи — одно дерево tc на ней, по ветке на протокол (по подсети); режим хоста — своё
дерево на интерфейсе каждого сервера (awg0 — как до 1.27.0, awgw0 — такое же) и свой ifb отдачи (awgq0, awgqw0). До части 3
общий лимит AmneziaWG в маршрутизаторе держал и клиентов WireGuard, а на хосте клиенты WireGuard не ограничивались вовсе.
Каждая защита проверена ломкой (скрипт вне репозитория). Настоящий tc — tests/shaping_e2e.py, router_e2e.py, host_e2e.py
(машина GitHub: в песочнице tc нет)."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from app import config, protos, shaping, system  # noqa: E402
from app.engine import Engine  # noqa: E402
from app.engine import common as engine_common  # noqa: E402

H = shaping.HANDLE
AN, WN = "10.8.1.0/24", "10.8.2.0/24"
W = config.WG_IFACE


def group(no, net, total=None, clients=None, dev="eth1", ifb="awgq0"):
    return {"dev": dev, "ifb": ifb, "no": no, "net": net, "total": total or {}, "clients": clients or {}}


def classes(cmds):
    """{classid: (родитель, rate, ceil)} из команд tc."""
    out = {}
    for c in cmds:
        w = c.split()
        if w[:2] == ["class", "add"]:
            out[w[w.index("classid") + 1]] = (w[w.index("parent") + 1], w[w.index("rate") + 1], w[w.index("ceil") + 1])
    return out


def flows(cmds):
    """{адрес или подсеть: (prio, flowid)} из фильтров u32 с match ip."""
    out = {}
    for c in cmds:
        w = c.split()
        if w[:2] == ["filter", "add"] and "match" in w and "ip" in w and "flowid" in w:
            i = w.index("ip", w.index("match"))
            out[w[i + 2]] = (int(w[w.index("prio") + 1]), w[w.index("flowid") + 1])
    return out


class RouterTreeTest(unittest.TestCase):
    """Связь маршрутизатора: ветка на протокол."""

    def test_each_protocol_its_own_total_and_its_own_clients(self):
        p = shaping.plan_groups([group(0, AN, {"down": 100}, {"10.8.1.2": {}, "10.8.1.3": {"down": 10}}),
                                 group(1, WN, {"down": 30}, {"10.8.2.2": {}})], [])
        cmds = p["roots"]["eth1"]
        cl, fl = classes(cmds), flows(cmds)
        self.assertEqual(cl[f"{H}:10"], (f"{H}:", "100000kbit", "100000kbit"))       # ветка AmneziaWG — его лимит
        self.assertEqual(cl[f"{H}:11"], (f"{H}:", "30000kbit", "30000kbit"))         # ветка WireGuard — свой
        # клиенты — в ветке своего протокола
        self.assertEqual(cl[fl["10.8.1.2/32"][1]][0], f"{H}:10")
        self.assertEqual(cl[fl["10.8.1.3/32"][1]][0], f"{H}:10")
        self.assertEqual(cl[fl["10.8.1.3/32"][1]][2], "10000kbit")                   # личный — внутри общего
        self.assertEqual(cl[fl["10.8.2.2/32"][1]][0], f"{H}:11")
        self.assertEqual(p["ingress"], {})                                            # только загрузка: ifb не нужен

    def test_awg_total_does_not_hold_wireguard_clients(self):
        # до части 3: одно дерево с общим лимитом AmneziaWG — клиенты WireGuard получали в нём классы
        p = shaping.plan_groups([group(0, AN, {"down": 100, "up": 50}, {"10.8.1.2": {}}),
                                 group(1, WN, {}, {"10.8.2.2": {}, "10.8.2.3": {}})], [])
        for dev in ("eth1", "awgq0"):
            text = "\n".join(p["roots"][dev])
            self.assertNotIn("10.8.2.", text)                       # ни класса, ни фильтра у клиентов WireGuard
            self.assertNotIn(f"classid {H}:11", text)               # ветки WireGuard нет
        self.assertEqual(flows(p["roots"]["eth1"])[AN], (shaping.SUBNET_PRIO, f"{H}:20"))

    def test_root_never_limits(self):
        # ветки — прямо под корнем, а не под общим классом: лимит одной не делят с другой и с прочим трафиком связи
        p = shaping.plan_groups([group(0, AN, {"down": 5}, {"10.8.1.2": {}}), group(1, WN, {"down": 3}, {})], [])
        cmds = p["roots"]["eth1"]
        self.assertTrue(cmds[0].startswith(f"qdisc add dev eth1 root handle {H}: htb default 2"))
        cl = classes(cmds)
        self.assertEqual(cl[f"{H}:2"][0], f"{H}:")
        self.assertEqual(cl[f"{H}:2"][2], f"{shaping.MAX_MBIT * 1000}kbit")           # прочее — без ограничения
        self.assertEqual({k for k, v in cl.items() if v[0] == f"{H}:"}, {f"{H}:2", f"{H}:10", f"{H}:11"})

    def test_unknown_address_of_a_subnet_stays_in_its_branch(self):
        # клиент, появившийся между проходами, — в ветке своего протокола, после фильтра клиентов
        p = shaping.plan_groups([group(0, AN, {"up": 20}, {"10.8.1.2": {}}), group(1, WN, {"up": 7}, {})], [])
        fl = flows(p["roots"]["awgq0"])
        self.assertEqual(fl[AN], (shaping.SUBNET_PRIO, f"{H}:20"))
        self.assertEqual(fl[WN], (shaping.SUBNET_PRIO, f"{H}:21"))
        self.assertGreater(shaping.SUBNET_PRIO, fl["10.8.1.2/32"][0])
        self.assertEqual(classes(p["roots"]["awgq0"])[f"{H}:21"][0], f"{H}:11")
        self.assertEqual(p["ingress"], {"eth1": "awgq0"})

    def test_same_last_byte_in_two_subnets(self):
        # 10.8.1.5 и 10.8.2.5 — одно ведро хеша, разные классы
        p = shaping.plan_groups([group(0, AN, {"down": 50}, {"10.8.1.5": {}}), group(1, WN, {"down": 50},
                                                                                   {"10.8.2.5": {}})], [])
        cmds = p["roots"]["eth1"]
        fl = flows(cmds)
        self.assertNotEqual(fl["10.8.1.5/32"][1], fl["10.8.2.5/32"][1])
        self.assertEqual(len([c for c in cmds if f" ht {shaping.HASH_HT}:5: " in c]), 2)
        self.assertEqual(len(classes(cmds)), len({c.split()[c.split().index("classid") + 1]
                                                  for c in cmds if c.startswith("class add")}))

    def test_own_limits_only(self):
        p = shaping.plan_groups([group(0, AN, {}, {"10.8.1.2": {}}),
                                 group(1, WN, {}, {"10.8.2.2": {"down": 4}, "10.8.2.3": {}})], [])
        cmds = p["roots"]["eth1"]
        cl, fl = classes(cmds), flows(cmds)
        self.assertNotIn(f"{H}:10", cl)                                 # у AmneziaWG ограничивать нечего
        self.assertEqual(set(f for f in fl if f.endswith("/32")), {"10.8.2.2/32"})
        self.assertEqual(cl[fl["10.8.2.2/32"][1]], (f"{H}:11", "4000kbit", "4000kbit"))
        self.assertEqual(cl[f"{H}:11"][2], f"{shaping.MAX_MBIT * 1000}kbit")   # ветка без общего — не ограничивает

    def test_nothing_set(self):
        p = shaping.plan_groups([group(0, AN, {}, {"10.8.1.2": {}}), group(1, WN, None, {"10.8.2.2": {"down": None}})],
                                [])
        self.assertEqual(p, {"roots": {}, "ingress": {}})


class HostTreeTest(unittest.TestCase):
    """Режим хоста: дерево на интерфейсе каждого сервера."""

    def test_tree_per_server_interface(self):
        p = shaping.plan_groups([group(0, None, {"down": 100, "up": 40}, {"10.8.1.2": {}}, dev="awg0", ifb="awgq0"),
                                 group(1, None, {"down": 30, "up": 10}, {"10.8.2.2": {"down": 5}}, dev=W,
                                       ifb="awgqw0")], [])
        self.assertEqual(set(p["roots"]), {"awg0", "awgq0", W, "awgqw0"})
        self.assertEqual(p["ingress"], {"awg0": "awgq0", W: "awgqw0"})
        # awg0 — тот же текст, что до 1.27.0 (дерево у людей не пересоздаётся при обновлении)
        old = shaping.plan("awg0", {"down": 100, "up": 40}, {"10.8.1.2": {}}, [])
        self.assertEqual(p["roots"]["awg0"], old["roots"]["awg0"])
        self.assertEqual(p["roots"]["awgq0"], old["roots"]["awgq0"])
        cl = classes(p["roots"][W])
        self.assertEqual(cl[f"{H}:1"][1:], ("30000kbit", "30000kbit"))
        self.assertIn("10.8.2.2/32", flows(p["roots"][W]))
        self.assertNotIn("10.8.2.", "\n".join(p["roots"]["awg0"] + p["roots"]["awgq0"]))
        self.assertNotIn("10.8.1.", "\n".join(p["roots"][W] + p["roots"]["awgqw0"]))

    def test_ifb_names(self):
        self.assertEqual(shaping.ifb_of("awg0", "awg0"), "awgq0")
        self.assertEqual(shaping.ifb_of("eth1", "eth1"), "awgq0")            # связь маршрутизатора — как до 1.27.0
        self.assertEqual(shaping.ifb_of(W, "awg0"), "awgqw0")
        self.assertIsNone(shaping.ifb_of("awg1", "awg0"))                     # цифра — номер выхода awgqN, не сервер
        self.assertIsNone(shaping.ifb_of("eth0", "awg0"))
        self.assertEqual(shaping.server_of_ifb("awgqw0"), W)
        self.assertIsNone(shaping.server_of_ifb("awgq3"))
        self.assertIsNone(shaping.server_of_ifb("awgq0"))
        self.assertIsNone(shaping.server_of_ifb("eth0"))

    def test_old_single_plan_unchanged(self):
        # plan() одного интерфейса (демо, сетевые тесты) — как до части 3
        p = shaping.plan("awg0", {}, {"10.8.1.2": {}, "10.8.1.200": {"up": 5}}, [{"num": 2, "iface": "awgr2", "down": 9}])
        self.assertEqual(set(p["roots"]), {"awgq0", "awgq2"})
        self.assertEqual(p["ingress"], {"awg0": "awgq0", "awgr2": "awgq2"})


class FakeRouter:
    kind, key, iface = "router", "r1", "eth1"

    def __init__(self, wg=True, awg_fail=False):
        self.wg_net = WN if wg else None
        self.fail = awg_fail

    def client_net(self):
        if self.fail:
            raise system.SysError("docker: no answer")
        return AN


class FakeHost:
    """Режим хоста: сеть с tc и ip, которые отвечают как ядро (интерфейсы, очереди, перенаправления)."""
    kind, key, iface = "host", "host:awg0", "awg0"

    def __init__(self, wg=True, links=("awg0", W, "eth0")):
        self.wg_net = WN if wg else None
        self.links = set(links)
        self.qdiscs, self.calls = [], []

    def ns(self, cmd, **kw):
        self.calls.append(list(cmd))
        out, rc, err = "", 0, ""
        if cmd[:3] == ["tc", "-j", "qdisc"]:
            out = json.dumps(self.qdiscs)
        elif cmd[:2] == ["ip", "-j"]:
            out = json.dumps([{"ifname": x} for x in sorted(self.links)])
        elif cmd[:3] == ["ip", "link", "add"]:
            self.links.add(cmd[3])
        elif cmd[:3] == ["ip", "link", "del"]:
            if any(q.get("to") == cmd[3] for q in self.qdiscs if q["kind"] == "ingress"):
                err = "ifb busy"                 # в него ещё перенаправляют — порядок уборки неверный
            self.links.discard(cmd[3])
        elif cmd[:2] == ["tc", "-batch"]:
            with open(cmd[2]) as f:
                first = f.read().split("\n")[0].split()
            dev = first[3]
            if dev not in self.links:
                return subprocess.CompletedProcess(cmd, 2, "", f'Cannot find device "{dev}"')
            if " ".join(first).endswith("ingress"):
                with open(cmd[2]) as f:
                    to = f.read().split()[-1]
                self.qdiscs.append({"kind": "ingress", "handle": "ffff:", "dev": dev, "to": to})
            elif "root" in first:
                self.qdiscs.append({"kind": "htb", "handle": H + ":", "root": True, "dev": dev})
        elif cmd[:3] == ["tc", "qdisc", "del"]:
            kind = cmd[-1]
            self.qdiscs = [q for q in self.qdiscs if not (q["dev"] == cmd[4] and (
                (kind == "root" and q.get("root")) or (kind == "ingress" and q["kind"] == "ingress")))]
        if err:
            self.calls[-1].append("ERR")
        return subprocess.CompletedProcess(cmd, rc, out, err)


def eng(clients=()):
    os.makedirs(engine_common.RUN_DIR, exist_ok=True)
    e = Engine.__new__(Engine)
    e.rt, e.events = {}, []
    e.clients = list(clients)
    e.event = lambda lvl, m: e.events.append(m.key)
    e.shape_state, e._shape, e._shape_key, e._shape_retry = None, {}, None, 0.0
    return e


CLIENTS = [{"ip": "10.8.1.2", "public_key": "A1", "proto": "awg"},
           {"ip": "10.8.1.3", "public_key": "A2", "proto": "awg"},
           {"ip": "10.8.2.2", "public_key": "W1", "proto": "wg"},
           {"ip": "10.8.2.3", "public_key": "W2", "proto": "wg"}]


def st(awg=None, wg=None, limits=None):
    s = {"settings": {}, "limits": limits or {}, "upstreams": []}
    if awg:
        protos.edit(s, "awg")["shaping"] = awg
    if wg:
        protos.edit(s, "wg")["shaping"] = wg
    return s


class EnginePlanTest(unittest.TestCase):
    def test_router_branches_by_subnet_with_each_protocols_settings(self):
        e = eng(CLIENTS)
        p = e.shaping_plan(FakeRouter(), st({"down": 100}, {"down": 30}, {"W1": {"rate_down": 5}}))
        cmds = p["roots"]["eth1"]
        cl, fl = classes(cmds), flows(cmds)
        self.assertEqual(cl[f"{H}:10"][1], "100000kbit")
        self.assertEqual(cl[f"{H}:11"][1], "30000kbit")              # settings.wg.shaping, а не AmneziaWG
        self.assertEqual(cl[fl["10.8.2.2/32"][1]], (f"{H}:11", "5000kbit", "5000kbit"))
        self.assertEqual(cl[fl["10.8.1.2/32"][1]][0], f"{H}:10")
        self.assertEqual(fl[WN], (shaping.SUBNET_PRIO, f"{H}:21"))

    def test_router_awg_total_alone_leaves_wireguard_free(self):
        e = eng(CLIENTS)
        p = e.shaping_plan(FakeRouter(), st({"down": 100, "up": 20}))
        for dev in ("eth1", "awgq0"):
            self.assertNotIn("10.8.2.", "\n".join(p["roots"][dev]))

    def test_router_wireguard_off_no_branch(self):
        e = eng(CLIENTS)
        p = e.shaping_plan(FakeRouter(wg=False), st(None, {"down": 30}, {"W1": {"rate_down": 5}}))
        self.assertEqual(p["roots"], {})

    def test_router_unread_subnet_keeps_the_queues(self):
        # вход AmneziaWG перезапускается под проходом: «не знаю» — не «нет его»; иначе ветка снималась бы на проход
        e = eng(CLIENTS)
        self.assertIsNone(e.shaping_plan(FakeRouter(awg_fail=True), st({"down": 100})))
        t = FakeRouter(awg_fail=True)
        t.ns = lambda cmd, **kw: self.fail(f"tc/ip called: {cmd}")
        old, config.DRY_RUN = config.DRY_RUN, False
        try:
            e._shape, e._shape_key, e.shape_state = {"eth1": "x"}, t.key, {"state": "on"}
            e._sync_shaping(t, st({"down": 100}))
        finally:
            config.DRY_RUN = old
        self.assertEqual(e.shape_state, {"state": "on"})
        self.assertEqual(e._shape, {"eth1": "x"})

    def test_host_tree_on_awgw0_from_wireguard_settings(self):
        e = eng(CLIENTS)
        p = e.shaping_plan(FakeHost(), st({"down": 100}, {"down": 30, "up": 10}))
        self.assertEqual(p["ingress"], {W: "awgqw0"})                # отдача: только у WireGuard задана
        self.assertEqual(classes(p["roots"][W])[f"{H}:1"][1], "30000kbit")
        self.assertEqual(classes(p["roots"]["awg0"])[f"{H}:1"][1], "100000kbit")
        self.assertIn("10.8.2.2/32", flows(p["roots"][W]))
        self.assertNotIn("10.8.2.", "\n".join(p["roots"]["awg0"]))
        self.assertIn("10.8.2.2/32", flows(p["roots"]["awgqw0"]))

    def test_host_wireguard_off_no_tree(self):
        e = eng(CLIENTS)
        p = e.shaping_plan(FakeHost(wg=False), st(None, {"down": 30}, {"W1": {"rate_up": 2}}))
        self.assertEqual(p["roots"], {})

    def test_bad_section_value(self):
        e = eng(CLIENTS)
        s = st({"down": 100})
        protos.edit(s, "wg")["shaping"] = ["x"]
        p = e.shaping_plan(FakeHost(), s)
        self.assertEqual(set(p["roots"]), {"awg0"})


class SyncHostTest(unittest.TestCase):
    def run_sync(self, e, t, s):
        old, config.DRY_RUN = config.DRY_RUN, False
        try:
            e._sync_shaping(t, s)
        finally:
            config.DRY_RUN = old

    def test_awgw0_tree_and_its_ifb(self):
        e, t = eng(CLIENTS), FakeHost()
        self.run_sync(e, t, st(None, {"down": 30, "up": 10}))
        self.assertEqual(e.shape_state, {"state": "on"})
        self.assertIn("awgqw0", t.links)
        devs = {q["dev"]: q for q in t.qdiscs}
        self.assertIn(W, devs)
        self.assertIn("awgqw0", devs)
        self.assertEqual([q.get("to") for q in t.qdiscs if q["kind"] == "ingress"], ["awgqw0"])
        self.assertNotIn("awg0", devs)                                   # у AmneziaWG ничего не задано
        # WireGuard выключен: перенаправление снято раньше ifb, ifb убран
        t.calls.clear()
        t.wg_net = None
        t.links.discard(W)                                               # служба остановлена: интерфейса и его очередей нет
        t.qdiscs = [q for q in t.qdiscs if q["dev"] != W]
        self.run_sync(e, t, st(None, {"down": 30, "up": 10}))
        self.assertNotIn("awgqw0", t.links)
        self.assertFalse([c for c in t.calls if "ERR" in c])
        self.assertIsNone(e.shape_state)

    def test_wireguard_off_ifb_removed_after_its_redirect(self):
        e, t = eng(CLIENTS), FakeHost()
        self.run_sync(e, t, st(None, {"up": 10}))
        t.calls.clear()
        t.wg_net = None                                                  # выключен, интерфейс ещё есть
        self.run_sync(e, t, st(None, {"up": 10}))
        i_ing = t.calls.index(["tc", "qdisc", "del", "dev", W, "ingress"])
        i_ifb = t.calls.index(["ip", "link", "del", "awgqw0"])
        self.assertLess(i_ing, i_ifb)

    def test_no_redirect_while_awgw0_is_missing(self):
        # служба WireGuard перезапускается: интерфейса нет — ни ошибки, ни tc на нём; встал — дерево и перенаправление
        e, t = eng(CLIENTS), FakeHost(links=("awg0", "eth0"))
        self.run_sync(e, t, st(None, {"down": 30, "up": 10}))
        self.assertEqual(e.events, [])
        self.assertNotEqual((e.shape_state or {}).get("state"), "error")
        self.assertFalse([c for c in t.calls if c[:2] == ["tc", "-batch"] and os.path.basename(c[2]).startswith(f"tc-{W}")])
        t.links.add(W)
        self.run_sync(e, t, st(None, {"down": 30, "up": 10}))
        self.assertEqual({q["dev"] for q in t.qdiscs}, {W, "awgqw0"})
        self.assertEqual(e.shape_state, {"state": "on"})

    def test_awgw0_restarted_gets_its_tree_again(self):
        e, t = eng(CLIENTS), FakeHost()
        self.run_sync(e, t, st(None, {"down": 30, "up": 10}))
        t.qdiscs = [q for q in t.qdiscs if q["dev"] != W]               # интерфейс пересоздан службой — очередей нет
        t.calls.clear()
        self.run_sync(e, t, st(None, {"down": 30, "up": 10}))
        self.assertIn(W, {q["dev"] for q in t.qdiscs if q.get("root")})
        self.assertEqual([q["dev"] for q in t.qdiscs if q["kind"] == "ingress"], [W])

    def test_ifb_source(self):
        e = eng()
        self.assertEqual(e._ifb_source(FakeHost(), "awgqw0"), W)
        self.assertEqual(e._ifb_source(FakeHost(), "awgq0"), "awg0")
        self.assertEqual(e._ifb_source(FakeRouter(), "awgq0"), "eth1")
        self.assertEqual(e._ifb_source(FakeHost(), "awgq3"), f"{config.IFACE_PREFIX}3")
        self.assertIsNone(e._ifb_source(FakeHost(), "eth0"))

    def test_clear_takes_awgqw0_away(self):
        e, t = eng(CLIENTS), FakeHost()
        self.run_sync(e, t, st({"up": 5}, {"up": 10}))
        self.assertTrue({"awgq0", "awgqw0"} <= t.links)
        old, config.DRY_RUN = config.DRY_RUN, False
        try:
            e._clear_shaping(t)
        finally:
            config.DRY_RUN = old
        self.assertFalse({"awgq0", "awgqw0"} & t.links)
        self.assertEqual(t.qdiscs, [])


class ClientGroupsStrictTest(unittest.TestCase):
    def test_strict_raises_lenient_skips(self):
        t = FakeRouter(awg_fail=True)
        self.assertEqual(system.client_groups(t), [("wg", "net", WN)])
        with self.assertRaises(system.SysError):
            system.client_groups(t, strict=True)
        self.assertEqual(system.client_groups(FakeRouter(), strict=True), [("awg", "net", AN), ("wg", "net", WN)])


if __name__ == "__main__":
    unittest.main()

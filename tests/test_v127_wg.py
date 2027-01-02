"""1.27.0, этап 2.2 (часть 1а): вход обычного WireGuard в режиме контейнера. Второй вход рядом с AmneziaWG — свой
контейнер awg-router-wg, его ведёт панель; его клиенты идут только через маршрутизатор: страж до сервера (без файла стража
вход закрыт — своего NAT у него нет), подсеть WireGuard в правилах и маршрутах маршрутизатора и в защите хоста, свои ворота
и свой закрытый страж. Каждая защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне
репозитория)."""
import json
import os
import shutil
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

from app import awgserver, config, nftgen, routernet, system, users, wginput  # noqa: E402
from app.engine import Engine  # noqa: E402
from app.engine import common as engine_common  # noqa: E402

import test_v127_router as tr  # noqa: E402

LAY = tr.LAY
WG_NET = "10.8.2.0/24"
WG_CONF = "[Interface]\nPrivateKey = x\nAddress = 10.8.2.1/24\nListenPort = 4242\n"
GUARD_WG = f"/opt/amnezia/wg/awgr-guard-{config.WG_IFACE}.nft"


class FakeWg(system.WgTarget):
    """Вход WireGuard: ns и файлы — в память, ядро — как у FakeSrv (таблицы nft, ip rule)."""

    def __init__(self, pid=31, started="w1", link_if="eth2"):
        super().__init__(config.WG_NAME, pid, config.WG_IFACE, wginput.CONF, started)
        self.files = {self.conf_path: WG_CONF, "/opt/amnezia/start.sh": "awgr-guard"}
        self.calls = []
        self.link_if = link_if
        self.fail_nft = False
        self.tables, self.guard = set(), ""

    def ns(self, cmd, **kw):
        self.calls.append(list(cmd))
        if cmd[:3] == ["nft", "list", "table"]:
            return tr.cp(self.guard if cmd[4] == routernet.GUARD_TABLE else "", rc=0 if cmd[4] in self.tables else 1)
        if cmd[:3] == ["nft", "delete", "table"]:
            self.tables.discard(cmd[4])
        if cmd[:2] == ["nft", "-f"] and cmd[2] == "-":
            self.calls[-1].append(kw.get("input", ""))
            self.tables.add(routernet.GUARD_TABLE)
            self.guard = self.calls[-1][-1]
        if cmd[:3] == ["ip", "-j", "-4"]:
            return tr.cp(tr.addr_json(self.link_if, LAY["wg"]) if self.link_if else "[]")
        if cmd[:2] == ["nft", "-f"] and cmd[2] != "-":
            if self.fail_nft and "guard" in cmd[2] and "guard6" not in cmd[2]:
                raise system.SysError("nft: boom")
            with open(cmd[2]) as f:
                self.calls[-1].append(f.read())
            if f"table ip {routernet.GUARD_TABLE} {{" in self.calls[-1][-1]:
                self.tables.add(routernet.GUARD_TABLE)
                self.guard = self.calls[-1][-1]
        if cmd[:3] == ["ip", "-force", "-batch"]:
            with open(cmd[3]) as f:
                self.calls[-1].append(f.read())
        return tr.cp()

    native = ns

    def gone(self):
        return False

    def read_file(self, p):
        return self.files.get(p)

    def write_file(self, p, text, mode=0o600):
        self.files[p] = text

    def write_files(self, files):
        for x in files:
            self.write_file(*x)

    def host_path(self, p):
        return "/nonexistent" + p


def router(wg=True, ready=False):
    t = tr.FakeRouter(tr.FakeSrv(own=True), ready=ready)
    if wg:
        t.wg, t.wg_net = FakeWg(), WG_NET
    return t


def st(**kw):
    return tr.st(**kw)


# ------------------------------------------------------------------------------- подсеть и порт (С8, С9)
class SubnetTest(unittest.TestCase):
    """Подсеть WireGuard — первая свободная /24 после AmneziaWG; подсети протоколов не пересекаются никогда: протокол
    клиента в маршрутизаторе — по подсети, а ответы при пересечении шли бы не тому серверу."""

    def test_next_after_amneziawg(self):
        self.assertEqual(wginput.pick_subnet("10.8.1.0/24"), "10.8.2.0/24")
        self.assertEqual(wginput.pick_subnet("10.8.0.0/22"), "10.8.4.0/24")       # 1000 клиентов AmneziaWG — после неё

    def test_skips_busy(self):
        self.assertEqual(wginput.pick_subnet("10.8.1.0/24", ["10.8.2.0/24", "10.8.3.128/25"]), "10.8.4.0/24")
        self.assertEqual(wginput.pick_subnet("10.8.1.0/24", ["10.8.0.0/16"]), "10.9.0.0/24")

    def test_only_private(self):
        got = wginput.pick_subnet("10.255.255.0/24")
        self.assertTrue(any(__import__("ipaddress").ip_network(got).subnet_of(p) for p in wginput.PRIVATE), got)

    def test_never_overlaps_amneziawg(self):
        for awg in ("10.8.1.0/24", "10.8.1.0/23", "172.16.5.0/24", "192.168.255.0/24"):
            self.assertFalse(wginput.clash(awg, wginput.pick_subnet(awg)), awg)

    def test_wraps_but_never_onto_amneziawg(self):
        # всё после AmneziaWG до конца 10.0.0.0/8 и всё до неё занято — по кругу снова к её подсети: её саму не взять
        rest = ["10.8.2.0/23", "10.8.4.0/22", "10.8.8.0/21", "10.8.16.0/20", "10.8.32.0/19", "10.8.64.0/18",
                "10.8.128.0/17", "10.9.0.0/16", "10.10.0.0/15", "10.12.0.0/14", "10.16.0.0/12", "10.32.0.0/11",
                "10.64.0.0/10", "10.128.0.0/9", "10.0.0.0/13", "10.8.0.0/24"]
        self.assertEqual(wginput.pick_subnet("10.8.1.0/24", rest), "172.16.0.0/24")

    def test_clash(self):
        self.assertTrue(wginput.clash("10.8.1.0/24", "10.8.1.128/25"))
        self.assertFalse(wginput.clash("10.8.1.0/24", "10.8.2.0/24"))
        self.assertFalse(wginput.clash("10.8.1.0/24", None))


class PortTest(unittest.TestCase):
    def test_free_port(self):
        for _ in range(200):
            p = wginput.pick_port([51820, 4500], used={1000, 1001})
            self.assertTrue(1000 <= p <= 9999)
            self.assertNotIn(p, system.AWG_AVOID | system.AWG_RESERVED | {1000, 1001})

    def test_not_the_amneziawg_port(self):
        free = set(range(1000, 10000)) - set(system.AWG_AVOID) - set(system.AWG_RESERVED)
        only = sorted(free)[0]
        used = free - {only, only + 1}
        self.assertEqual(wginput.pick_port([only + 1], used=used), only)

    def test_used_ports_of_the_host(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        p = os.path.join(d, "udp")
        with open(p, "w") as f:
            f.write("  sl  local_address rem_address\n   0: 00000000:1092 00000000:0000 07\n")
        with mock.patch.object(system, "docker_get", return_value=[{"Ports": [{"Type": "udp", "PublicPort": 5000}]}]):
            self.assertEqual(wginput.udp_ports_in_use((p,)), {0x1092, 5000})


# ------------------------------------------------------------------------------- контейнер входа (С21)
class InputBodyTest(unittest.TestCase):
    def test_body(self):
        b = wginput.create_body(4242, "/opt/awg-router/awg-server/wg", "awg-router-net")
        h = b["HostConfig"]
        self.assertEqual(h["PortBindings"], {"4242/udp": [{"HostPort": "4242"}]})
        self.assertNotIn("Privileged", h)
        self.assertEqual(set(h["CapAdd"]), {"NET_ADMIN", "SYS_MODULE"})
        self.assertIn("/opt/awg-router/awg-server/wg:/opt/amnezia/wg", h["Binds"])
        self.assertIn("AWGR_PROTO=wg", b["Env"])
        self.assertIn(f"AWGR_IFACE={config.WG_IFACE}", b["Env"])
        self.assertEqual(h["Sysctls"]["net.ipv4.conf.all.rp_filter"], "2")
        self.assertEqual(h["RestartPolicy"], {"Name": "always"})
        self.assertNotIn("NetworkMode", h)              # своя сеть Docker (bridge) — порт публикуется на хосте


class EnsureTest(unittest.TestCase):
    """Порядок создания — как у своего входа AmneziaWG в установщике: конфиг и файл стража до контейнера, контейнер — к
    связи до запуска, между create и start ничего долгого."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.log, self.containers = [], {}
        self.image = {"Id": "sha256:new"}
        ps = [mock.patch.object(config, "WG_HOST_DIR", self.d), mock.patch.object(config, "HOST_ROOT", ""),
              mock.patch.object(system, "docker_get", side_effect=self.get),
              mock.patch.object(system, "docker_api", side_effect=self.api),
              mock.patch.object(system, "genkey", return_value=("cHJpdmF0ZQ==", "pub")),
              mock.patch.object(wginput, "udp_ports_in_use", return_value=set())]
        for p in ps:
            p.start()
            self.addCleanup(p.stop)

    def get(self, path):
        if path.startswith("/images/"):
            return self.image
        if path.startswith("/containers/"):
            c = self.containers.get(config.WG_NAME)
            return json.loads(json.dumps(c)) if c else None
        return None

    def api(self, method, path, timeout=10, body=None):
        files = sorted(os.listdir(self.d))
        self.log.append((method, path.split("?")[0], files))
        q = config.WG_NAME
        if path.startswith("/containers/create"):
            port = list(body["HostConfig"]["PortBindings"])[0]
            self.containers[q] = {"Image": body["Image"] == "awg-router-net" and "sha256:new",
                                  "State": {"Running": False},
                                  "HostConfig": {"PortBindings": {port: [{"HostPort": port.split("/")[0]}]}},
                                  "NetworkSettings": {"Networks": {"bridge": {}}}}
        elif path.endswith("/connect"):
            ip = body["EndpointConfig"]["IPAMConfig"]["IPv4Address"]
            self.containers[q]["NetworkSettings"]["Networks"][config.LINK_NAME] = {"IPAddress": ip, "IPAMConfig": {"IPv4Address": ip}}
        elif path.endswith("/start"):
            self.containers[q]["State"] = {"Running": True, "Pid": 77, "StartedAt": "now"}
        elif method == "DELETE":
            self.containers.pop(q, None)
        return {}

    def ensure(self, lay=None, router_pid=None):
        self.asked = []
        return wginput.ensure(lay or LAY, "10.8.1.0/24", lambda n: routernet.guard_ruleset(
            config.WG_IFACE, LAY, n, input_ip=LAY["wg"]), busy=lambda: self.asked.append("busy") or [],
            avoid=lambda: self.asked.append("avoid") or [51820], router_pid=router_pid)

    def test_busy_only_when_created(self):
        self.ensure()
        self.assertEqual(self.asked, ["busy", "avoid"])
        self.ensure()
        self.assertEqual(self.asked, [])

    def test_new_input(self):
        srv, net, done = self.ensure()
        self.assertEqual(net, "10.8.2.0/24")
        self.assertIsInstance(srv, system.WgTarget)
        self.assertEqual((srv.pid, srv.iface, srv.conf_path), (77, config.WG_IFACE, wginput.CONF))
        steps = [(m, p.rsplit("/", 1)[-1]) for m, p, _ in self.log]
        self.assertEqual(steps, [("POST", "create"), ("POST", "connect"), ("POST", "start")])
        guard = f"awgr-guard-{config.WG_IFACE}.nft"
        self.assertIn(guard, self.log[0][2])            # файл стража — до контейнера
        self.assertIn(f"{config.WG_IFACE}.conf", self.log[0][2])
        with open(os.path.join(self.d, guard)) as f:
            hdr = routernet.parse_guard_header(f.read())
        self.assertEqual((hdr["input"], hdr["iface"], hdr["subnet"]), (LAY["wg"], config.WG_IFACE, "10.8.2.0/24"))
        sc = wginput.read_conf(self.d)
        self.assertEqual(str(sc.network), "10.8.2.1/24")            # сервер — первый адрес, клиенты — со второго
        self.assertNotIn("PostUp", sc.render())                      # своего NAT у входа нет: подменяет маршрутизатор
        self.assertEqual(oct(os.stat(os.path.join(self.d, f"{config.WG_IFACE}.conf")).st_mode & 0o777), "0o600")
        self.assertEqual(self.containers[config.WG_NAME]["NetworkSettings"]["Networks"][config.LINK_NAME][
            "IPAMConfig"]["IPv4Address"], LAY["wg"])

    def test_running_input_is_left_alone(self):
        self.ensure()
        self.log.clear()
        srv, net, done = self.ensure()
        self.assertEqual(self.log, [])
        self.assertEqual(done, [])
        self.assertIsNotNone(srv)

    def test_stopped_input_is_started(self):
        self.ensure()
        self.containers[config.WG_NAME]["State"] = {"Running": False}
        self.log.clear()
        srv, _, done = self.ensure()
        self.assertEqual([p.rsplit("/", 1)[-1] for _, p, _ in self.log], ["start"])
        self.assertIsNotNone(srv)

    def test_new_port_or_image_recreates(self):
        self.ensure()
        sc = wginput.read_conf(self.d)
        sc.set("ListenPort", "4343")
        with open(os.path.join(self.d, f"{config.WG_IFACE}.conf"), "w") as f:
            f.write(sc.render())
        self.log.clear()
        self.ensure()
        self.assertEqual([(m, p.rsplit("/", 1)[-1]) for m, p, _ in self.log][:2],
                         [("DELETE", config.WG_NAME), ("POST", "create")])
        self.assertIn("4343/udp", self.containers[config.WG_NAME]["HostConfig"]["PortBindings"])
        self.image = {"Id": "sha256:newer"}
        self.log.clear()
        self.ensure()
        self.assertEqual(self.log[0][0], "DELETE")

    def test_veth_link_is_not_joined(self):
        self.ensure(lay={**LAY, "driver": "veth"})
        self.assertNotIn("connect", [p.rsplit("/", 1)[-1] for _, p, _ in self.log])

    def test_veth_pair_after_start(self):
        """Запасной способ связи (ядро без macvlan, часть 1б): пару к мосту маршрутизатора кладёт панель, когда вход уже
        запущен (раньше у него нет сети); до этого его start.sh закрыт. Без пары вход WireGuard там был без связи."""
        lay = {**LAY, "driver": "veth"}
        made = []
        with mock.patch.object(routernet, "ensure_veth", side_effect=lambda *a: made.append(
                (a, self.containers[config.WG_NAME]["State"].get("Running"))) or True):
            srv, _, done = self.ensure(lay=lay, router_pid=21)
        self.assertEqual(made, [((lay, 21, 77, "wg"), True)])        # вход WireGuard, его pid; уже запущен
        self.assertIn("linked", done)
        self.assertIsNotNone(srv)
        with mock.patch.object(routernet, "ensure_veth") as ev:
            self.ensure(router_pid=21)                                # macvlan: пары нет — связь Docker
            self.containers[config.WG_NAME]["State"] = {"Running": False}
            with mock.patch.object(system, "docker_api", return_value={}):
                self.ensure(lay=lay, router_pid=21)                   # не запустился — пару класть некуда
        ev.assert_not_called()

    def test_broken_config_is_kept(self):
        with open(os.path.join(self.d, f"{config.WG_IFACE}.conf"), "w") as f:
            f.write("[Interface]\nPrivateKey = keep\n")
        with self.assertRaises(system.SysError):
            self.ensure()
        with open(os.path.join(self.d, f"{config.WG_IFACE}.conf")) as f:
            self.assertIn("keep", f.read())
        self.assertEqual(self.log, [])

    def test_no_image_no_container(self):
        self.image = None
        with self.assertRaises(system.SysError):
            self.ensure()
        self.assertEqual(self.log, [])

    def test_no_install_folder(self):
        with mock.patch.object(config, "WG_HOST_DIR", ""), \
                mock.patch("app.selfupdate.host_dir", side_effect=Exception("no label")):
            with self.assertRaises(system.SysError):
                self.ensure()
        self.assertEqual(self.log, [])


# ------------------------------------------------------------------------------- маршрутизатор: и подсеть WireGuard
class RouterBothInputsTest(unittest.TestCase):
    """С маршрутизатора — только подсети клиентов (c_link): без подсети WireGuard его клиентов не было бы вовсе, с ней —
    они идут теми же правилами, что AmneziaWG («По умолчанию» общее, этап 2.2). Маршрут — через адрес входа WireGuard."""

    def setUp(self):
        os.makedirs(engine_common.RUN_DIR, exist_ok=True)
        p = mock.patch.object(config, "DRY_RUN", False)
        p.start()
        self.addCleanup(p.stop)

    def test_nets(self):
        t = router()
        self.assertEqual(system.input_nets(t), [("10.8.1.0/24", LAY["awg"]), (WG_NET, LAY["wg"])])
        self.assertEqual(Engine.link_info(t), {"subnets": ["10.8.1.0/24", WG_NET], "net": LAY["subnet"]})
        self.assertEqual(system.input_nets(router(wg=False)), [("10.8.1.0/24", LAY["awg"])])

    def test_ruleset_passes_both(self):
        text = nftgen.generate("eth1", {}, [], {"default": "direct", "rules": []}, {}, link=Engine.link_info(router()))
        self.assertIn('iifname "eth1" ip saddr { 10.8.1.0/24, 10.8.2.0/24 } return', text)

    def test_routes_and_ready(self):
        t = router()
        tr.eng()._router_ready(t)
        batch = [c for c in t.calls if c[:3] == ["ip", "-force", "-batch"]][0][-1]
        self.assertIn(f"route replace {WG_NET} via {LAY['wg']} dev eth1", batch)
        self.assertIn(f"route replace 10.8.1.0/24 via {LAY['awg']} dev eth1", batch)

    def test_fresh_ready_address_flushed_in_both_inputs(self):
        """Адрес готовности поставлен заново (маршрутизатор пересоздан, мост связи сделан заново): оба входа забывают
        прежний адрес оборудования, иначе вход WireGuard до 30–45 с слал трафик клиентов в никуда."""
        t = router()
        tr.eng()._router_ready(t)
        for srv in (t.server, t.wg):
            self.assertIn(["ip", "neigh", "flush", "to", LAY["ready"]], srv.calls, srv.name)

    def test_old_wg_route_goes_only_via_wg(self):
        t = router()
        old = json.dumps([{"dst": "10.8.9.0/24"}])
        base = t.ns

        def ns(cmd, **kw):
            if cmd[:6] == ["ip", "-j", "-4", "route", "show", "via"]:
                t.calls.append(list(cmd))
                return tr.cp(old if cmd[6] == LAY["wg"] else "[]")
            return base(cmd, **kw)
        t.ns = ns
        tr.eng()._router_ready(t)
        batch = [c for c in t.calls if c[:3] == ["ip", "-force", "-batch"]][0][-1]
        self.assertIn(f"route del 10.8.9.0/24 via {LAY['wg']} dev eth1", batch)
        self.assertNotIn(f"route del {WG_NET}", batch)

    def test_hold_routes_file(self):
        t = router()
        e = tr.eng()
        with mock.patch.object(e, "hold_ruleset", return_value="table ip awgr {}\n"):
            e._save_router_hold(t, st(), False)
        self.assertIn(f"{WG_NET} {LAY['wg']}", t.files[routernet.ROUTER_ROUTES])

    def test_new_router_flushes_both(self):
        t = router()
        e = tr.eng()
        seen = os.path.join(config.DATA_DIR, "router-seen")
        if os.path.exists(seen):
            os.unlink(seen)
        got = []
        with mock.patch.object(routernet, "flush_unnatted", side_effect=lambda t, n: got.append(n)):
            e._router_new(t)
        self.assertEqual(got, ["10.8.1.0/24", WG_NET])

    def test_host_table_has_both(self):
        t = router()
        e = tr.eng()
        applied = []
        with mock.patch.object(system, "docker_get", return_value={}), \
                mock.patch.object(routernet, "bridges_of", return_value=["docker0"]), \
                mock.patch.object(routernet, "outguard_present", return_value=False), \
                mock.patch.object(routernet, "outguard_apply", side_effect=lambda n, b: applied.append(n)):
            e._sync_outguard(t)
        self.assertEqual(applied, [["10.8.1.0/24", WG_NET]])

    def test_dns_and_handler_serve_both(self):
        e = tr.eng()
        self.assertEqual(e.client_subnets(router(), (LAY["router"], "10.8.1.0/24")), ["10.8.1.0/24", WG_NET])
        from app import dnsproxy, sniproxy
        px = dnsproxy.Proxy.__new__(dnsproxy.Proxy)
        px.net, px.nets = None, tuple(__import__("ipaddress").ip_network(n) for n in ("10.8.1.0/24", WG_NET))
        self.assertTrue(px.allowed("10.8.2.7"))
        self.assertFalse(px.allowed("10.8.3.7"))
        self.assertTrue(sniproxy._in_nets("10.8.2.7", px.nets))
        self.assertFalse(sniproxy._in_nets("172.17.0.2", px.nets))


# ------------------------------------------------------------------------------- страж входа WireGuard
class WgGuardTest(unittest.TestCase):
    def setUp(self):
        os.makedirs(engine_common.RUN_DIR, exist_ok=True)
        ps = [mock.patch.object(config, "DRY_RUN", False), mock.patch.object(system, "docker_get", return_value=None)]
        for p in ps:
            p.start()
            self.addCleanup(p.stop)
        g = mock.patch.object(system, "gate_open")
        self.gate = g.start()
        self.addCleanup(g.stop)
        self.t, self.e = router(), tr.eng()
        self.wg = self.t.wg

    def live(self):
        return [c for c in self.wg.calls if c[:2] == ["nft", "-f"] and c[2].endswith("guard_wg.nft")][-1][-1]

    def test_guard_of_the_wg_input(self):
        self.e._sync_guard(self.t, st(panel_dns=True))
        f = self.wg.files[GUARD_WG]
        hdr = routernet.parse_guard_header(f)
        self.assertEqual((hdr["iface"], hdr["input"], hdr["subnet"]), (config.WG_IFACE, LAY["wg"], WG_NET))
        self.assertIn(f'iifname "{config.WG_IFACE}" oifname "{routernet.LINK_TOKEN}" rt ip nexthop {LAY["ready"]} accept', f)
        # DNS на сервере — один на все протоколы (этап 2.4, часть 2б): страж WireGuard ведёт порт 53 к программе в
        # маршрутизаторе на 53, выключен — перехвата нет
        self.assertIn(f"dnat to {LAY['router']}:53", f)
        self.e._guard_key_wg = None
        self.e._sync_guard(self.t, st(panel_dns=False))
        self.assertNotIn("dnat to", self.wg.files[GUARD_WG])
        self.e._guard_key_wg = None
        self.e._sync_guard(self.t, st(panel_dns=True, wg={"panel_dns": False}))      # поля блока WireGuard не действуют
        f = self.wg.files[GUARD_WG]
        self.assertIn(f"dnat to {LAY['router']}:53", f)
        self.assertIn(f'iifname "{config.WG_IFACE}" oifname "eth2" rt ip nexthop', self.live())
        batch = [c for c in self.wg.calls if c[:3] == ["ip", "-force", "-batch"]][-1][-1]
        self.assertIn(f"rule add pref {routernet.GUARD_RT} from {WG_NET} iif {config.WG_IFACE} lookup {routernet.GUARD_RT}",
                      batch)
        self.assertIn(f"/opt/amnezia/wg/awgr-guard6-{config.WG_IFACE}.nft", self.wg.files)

    def test_wg_clients_do_not_see_each_other_by_default(self):
        self.e._sync_guard(self.t, st())                     # у AmneziaWG «видят» — как было до 1.27.0 (поля нет)
        self.assertIn(f'iifname "{config.WG_IFACE}" ip daddr {WG_NET} reject', self.live())
        awg = self.t.server.files["/opt/amnezia/awg/awgr-guard-awg0.nft"]
        self.assertIn('iifname "awg0" oifname "awg0" ip daddr 10.8.1.0/24 accept', awg)
        self.e._guard_key_wg = None
        self.e._sync_guard(self.t, st(wg={"client_to_client": True}))
        self.assertIn(f'oifname "{config.WG_IFACE}" ip daddr {WG_NET} accept', self.live())

    def test_never_across_protocols(self):
        self.e._sync_guard(self.t, st(wg={"client_to_client": True}))
        self.assertNotIn("10.8.1.0/24", self.live())
        self.assertNotIn(WG_NET, self.t.server.files["/opt/amnezia/awg/awgr-guard-awg0.nft"])

    def test_gate_only_its_own_port(self):
        self.e._sync_guard(self.t, st())
        calls = [c.kwargs for c in self.gate.call_args_list]
        self.assertIn({"always": True, "ports": [51820]}, calls)          # AmneziaWG
        self.assertIn({"always": True, "ports": [4242]}, calls)           # WireGuard
        self.assertNotIn({"always": True}, calls)
        self.assertNotIn({}, calls)

    def test_closed_and_said_once(self):
        self.wg.fail_nft = True
        self.e._sync_guard(self.t, st())
        self.e._sync_guard(self.t, st())
        said = [c.args[1] for c in self.e.event.call_args_list if getattr(c.args[1], "key", "").startswith("ev.guard_closed")]
        self.assertEqual([m.key for m in said], ["ev.guard_closed_wg"])
        closed = [c for c in self.wg.calls if c[:3] == ["nft", "-f", "-"]]
        self.assertTrue(closed and f'iifname "{config.WG_IFACE}" reject' in closed[-1][-1])
        self.assertNotIn(4242, [p for c in self.gate.call_args_list for p in (c.kwargs.get("ports") or [])])

    def test_guard_by_fact(self):
        self.e._sync_guard(self.t, st())
        del self.wg.files[GUARD_WG]                         # файл стража пропал — следующим проходом снова
        self.e._sync_guard(self.t, st())
        self.assertIn(GUARD_WG, self.wg.files)
        self.wg.tables.clear()                              # таблицу убрала чужая программа
        n = len(self.wg.calls)
        self.e._sync_guard(self.t, st())
        self.assertTrue([c for c in self.wg.calls[n:] if c[:2] == ["nft", "-f"]])

    def test_records_only_on_the_first_guard(self):
        got = []
        with mock.patch.object(routernet, "flush_clients", side_effect=lambda s: got.append(s.name)):
            self.e._sync_guard(self.t, st())
            self.e._guard_key_wg = None                     # панель перезапущена, страж стоит
            self.e._sync_guard(self.t, st())
        self.assertEqual(got.count(config.WG_NAME), 1)

    def test_no_wg_subnet_closes(self):
        self.t.wg_net = None
        self.e._sync_guard(self.t, st())
        self.assertTrue([c for c in self.wg.calls if c[:3] == ["nft", "-f", "-"]])
        self.assertEqual([c.args[1].key for c in self.e.event.call_args_list], ["ev.guard_closed_wg"])


class WgEngineTest(unittest.TestCase):
    """Чем настраивать сервер WireGuard: WireGuard ядра — wg (wireguard-tools); где ядро его не умеет, вход поднят через
    awg-quick (модуль AmneziaWG или amneziawg-go) — только awg его видит (свой сокет управления, свой netlink)."""

    def kind(self, k):
        w = FakeWg()
        w.ns = lambda cmd, **kw: tr.cp(json.dumps([{"linkinfo": {"info_kind": k}}]) if k else "[]")
        return w.awg_bin

    def test_by_interface(self):
        self.assertEqual(self.kind("wireguard"), "wg")
        self.assertEqual(self.kind("tun"), "awg")              # amneziawg-go
        self.assertEqual(self.kind("amneziawg"), "awg")        # модуль AmneziaWG
        self.assertEqual(self.kind(""), "wg")                  # интерфейса ещё нет — не запоминать

    def test_remembered_per_start(self):
        w = FakeWg()
        n = []
        w.ns = lambda cmd, **kw: (n.append(1), tr.cp(json.dumps([{"linkinfo": {"info_kind": "tun"}}])))[1]
        self.assertEqual((w.awg_bin, w.awg_bin), ("awg", "awg"))
        self.assertEqual(len(n), 1)


class WgInputPassTest(unittest.TestCase):
    """Проход: вход WireGuard — когда маршрутизатор работает; не встал — AmneziaWG работает дальше, подсеть с диска."""

    def setUp(self):
        p = mock.patch.object(config, "DRY_RUN", False)
        p.start()
        self.addCleanup(p.stop)
        self.t, self.e = router(wg=False), tr.eng()

    def test_attached(self):
        w = FakeWg()
        with mock.patch.object(wginput, "ensure", return_value=(w, WG_NET, [])) as en, \
                mock.patch.object(system, "docker_nets", return_value=(["172.17.0.0/16"], [])), \
                mock.patch.object(wginput, "host_nets", return_value=["192.0.2.0/24"]):
            self.e._sync_wg_input(self.t, st(extra_hosts=["198.51.100.7"]))
            busy, avoid = en.call_args.kwargs["busy"](), en.call_args.kwargs["avoid"]()
        self.assertIs(self.t.wg, w)
        self.assertEqual(self.t.wg_net, WG_NET)
        for b in (LAY["subnet"], "172.17.0.0/16", "192.0.2.0/24", "198.51.100.7/32"):
            self.assertIn(b, busy)
        self.assertIn(51820, avoid)
        self.assertIn(config.PANEL_PORT, avoid)
        # пара запасного способа связи — к мосту этого маршрутизатора (часть 1б): без его pid вход WireGuard на паре veth
        # оставался без связи
        self.assertEqual(en.call_args.kwargs["router_pid"], self.t.pid)

    def test_failure_said_once(self):
        with mock.patch.object(wginput, "ensure", side_effect=system.SysError("boom")), \
                mock.patch.object(wginput, "subnet", return_value=WG_NET), \
                mock.patch.object(system, "docker_nets", return_value=([], [])):
            self.e._sync_wg_input(self.t, st())
            self.e._sync_wg_input(self.t, st())
        self.assertIsNone(self.t.wg)
        self.assertEqual(self.t.wg_net, WG_NET)              # правила маршрутизатора от сбоя не пересобираются
        self.assertEqual([c.args[1].key for c in self.e.event.call_args_list], ["ev.wg_input_failed"])

    def test_off_creates_nothing(self):
        with mock.patch.object(wginput, "ensure") as en:
            self.e._sync_wg_input(self.t, st(wg={"on": False}))
        en.assert_not_called()
        self.assertIsNone(self.t.wg)

    def test_host_mode_has_no_wg(self):
        with mock.patch.object(wginput, "ensure") as en:
            self.e._sync_wg_input(system.HostTarget("awg0"), st())
        en.assert_not_called()


# ------------------------------------------------------------------------------- ворота: у каждого входа свои
class GatePerInputTest(unittest.TestCase):
    def setUp(self):
        self.runs = []
        self.left = "elements = { 4242 }"
        ps = [mock.patch.object(system, "run", side_effect=self.run_),
              mock.patch.dict(system._gate, {"on": False, "ports": set()})]
        for p in ps:
            p.start()
            self.addCleanup(p.stop)

    def run_(self, cmd, **kw):
        self.runs.append(cmd[5:])
        if cmd[5:8] == ["nft", "list", "set"]:
            return tr.cp(self.left)
        return tr.cp()

    def test_opens_only_its_ports(self):
        system.gate_close([51820])
        system.gate_close([4242])
        self.runs.clear()
        system.gate_open(ports=[51820])
        self.assertIn(["nft", "delete", "element", "inet", system.GATE_TABLE, "ports", "{", "51820", "}"], self.runs)
        self.assertNotIn(["nft", "delete", "table", "inet", system.GATE_TABLE], self.runs)
        self.assertFalse([r for r in self.runs if "4242" in r])
        self.left = ""
        system.gate_open(ports=[4242])
        self.assertIn(["nft", "delete", "table", "inet", system.GATE_TABLE], self.runs)

    def test_not_closed_by_this_panel(self):
        system.gate_open(ports=[51820])
        self.assertEqual(self.runs, [])
        system.gate_open(always=True, ports=[51820])            # ворота отката (без срока) — первым стражем входа
        self.assertTrue([r for r in self.runs if "51820" in r])

    def test_docker_error_opens_only_its_own(self):
        srv = system.ContainerTarget("amnezia-awg2", 5, "awg0", "/opt/amnezia/awg/awg0.conf", "s")
        srv._own = False
        with mock.patch.object(system, "docker_get", return_value={"HostConfig": {"PortBindings": {
                "51820/udp": [{"HostPort": "51820"}]}}}), \
                mock.patch.object(system, "docker_api", side_effect=system.SysError("no")), \
                mock.patch.object(system, "gate_open") as go:
            with self.assertRaises(system.SysError):
                srv.restart()
        go.assert_called_once_with(ports=[51820])


# ------------------------------------------------------------------------------- start.sh входа WireGuard
class WgStartTest(unittest.TestCase):
    """start.sh входа WireGuard: страж — до сервера; файла стража нет — вход закрыт, а не своим NAT мимо маршрутизатора;
    nft не работает вовсе — сервер не поднимается; WireGuard ядра, где он есть, иначе awg-quick без маскировки."""

    def setUp(self):
        self.s = tr.ScriptsTest("test_input_guard_before_the_server")
        self.s.setUp()
        self.addCleanup(self.s.doCleanups)
        b = self.s.bin
        for n, body in {"wg-quick": 'echo "wg-quick $*" >> "$LOG"', "modprobe": "exit 0",
                        "ip": 'if [ "$1 $2 $3" = "-o -4 addr" ]; then printf "%s\\n" "$FAKE_ADDRS"; '
                              'elif [ "$1 $2 $3" = "link add awgr-wgprobe" ]; then echo "ip $*" >> "$LOG"; '
                              'exit "${FAKE_WG_RC:-0}"; else echo "ip $*" >> "$LOG"; fi'}.items():
            with open(os.path.join(b, n), "w") as f:
                f.write("#!/bin/sh\n" + body + "\n")
            os.chmod(os.path.join(b, n), 0o755)

    def wg_dir(self, guard=True):
        d = os.path.join(self.s.d, "wg")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, f"{config.WG_IFACE}.conf"), "w") as f:
            f.write(WG_CONF)
        if guard:
            with open(os.path.join(d, f"awgr-guard-{config.WG_IFACE}.nft"), "w") as f:
                f.write(routernet.guard_ruleset(config.WG_IFACE, LAY, WG_NET, input_ip=LAY["wg"]))
        return d

    def start(self, guard=True, link=True, **env):
        addrs = "9: eth1    inet 10.255.255.244/28 brd 10.255.255.255 scope global eth1" if link else \
            "9: eth0    inet 172.18.0.2/16 scope global eth0"
        return self.s.run_sh("start.sh", AWGR_AWG_DIR=self.wg_dir(guard), AWGR_PROTO="wg",
                             AWGR_IFACE=config.WG_IFACE, FAKE_ADDRS=addrs, **env)

    def test_guard_then_kernel_wireguard(self):
        log = self.start()
        self.assertIn(f'iifname "{config.WG_IFACE}" oifname "eth1" rt ip nexthop {LAY["ready"]} accept', log)
        up = log.index(f"wg-quick up {self.s.d}/wg/{config.WG_IFACE}.conf")
        self.assertLess(log.index("nexthop"), up)
        self.assertLess(log.index(f"ip rule add pref 7000 from {WG_NET} iif {config.WG_IFACE} lookup 7000"), up)
        self.assertNotIn("awg-quick up", log)
        self.assertNotIn("iptables", log)                       # NAT и пересылка — у маршрутизатора

    def test_no_kernel_wireguard_amneziawg(self):
        log = self.start(FAKE_WG_RC="1")
        self.assertIn(f"awg-quick up {self.s.d}/wg/{config.WG_IFACE}.conf", log)
        self.assertNotIn("wg-quick up", log.replace("awg-quick up", ""))

    def test_without_link_closed(self):
        log = self.start(link=False)
        self.assertIn(f'iifname "{config.WG_IFACE}" reject with icmp type admin-prohibited', log)
        self.assertLess(log.index("reject"), log.index("wg-quick up"))
        self.assertNotIn("nexthop", log)

    def test_without_guard_file_closed_not_nat(self):
        log = self.start(guard=False)
        self.assertIn(f'iifname "{config.WG_IFACE}" reject with icmp type admin-prohibited', log)
        self.assertLess(log.index("reject"), log.index("wg-quick up"))
        self.assertNotIn("iptables", log)                       # «прежнего пути» со своим NAT у WireGuard нет
        self.assertNotIn("awgr-hold", log)

    def test_nft_broken_no_server(self):
        for guard in (False, True):             # файл стража у людей есть всегда (Я13б.15)
            log = self.start(guard=guard, NFT_RC="1")
            self.assertNotIn("wg-quick up", log, guard)
            self.assertNotIn("awg-quick up", log, guard)

    def test_amneziawg_input_unchanged(self):
        log = self.s.run_sh("start.sh", AWGR_AWG_DIR=self.s.input_dir(guard=False, hold=True),
                            FAKE_ADDRS="9: eth0    inet 172.18.0.2/16 scope global eth0")
        self.assertIn("awgr-hold-awg0.nft", log)
        self.assertIn("iptables -t nat -A POSTROUTING", log)
        self.assertNotRegex(log, r"(?<!a)wg-quick")


# ------------------------------------------------------------------------------- клиенты WireGuard (через API)
class FakeWgFiles(system.WgTarget):
    """Сервер WireGuard на временной папке: файлы настоящие, команды не выполняются."""

    def __init__(self, root):
        super().__init__(config.WG_NAME, 41, config.WG_IFACE, wginput.CONF, "w")
        self.root = root
        self.syncs = 0
        self.write_file(self.conf_path, WG_CONF)
        self.write_file(self.clients_table_path, "[]")

    def host_path(self, p):
        return self.root + p

    def dump(self):
        return {}

    def sync(self, sc):
        self.syncs += 1

    def psk_for_new_client(self):
        return "cHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHM="


class WgClientsTest(unittest.TestCase):
    """Клиент WireGuard через API (этап 2.2): записан на сервере WireGuard, адрес — из его подсети, конфиг — обычный файл
    WireGuard без маскировки и без vpn://; дальше клиент находится по ключу на своём сервере."""

    @classmethod
    def setUpClass(cls):
        from app import panel
        cls.panel = panel

    def setUp(self):
        e = self.panel.engine
        if e.target is None:
            e.target = e._fake
        self.e = e
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.wg = FakeWgFiles(self.d)
        e.target.wg = self.wg
        self.addCleanup(lambda: setattr(e.target, "wg", None))

    def wg_peers(self):
        return awgserver.parse(self.wg.read_file(self.wg.conf_path)).peers

    def test_add_list_config_delete(self):
        pk = self.e.srv.add_client("router-1", "wg")
        self.assertEqual([p.public_key for p in self.wg_peers()], [pk])
        self.assertEqual(self.wg_peers()[0].ip, "10.8.2.2")
        mine = [c for c in self.e.srv.list_clients(self.e.target) if c["public_key"] == pk]
        self.assertEqual([c["proto"] for c in mine], ["wg"])
        self.assertTrue(all(c["proto"] == "awg" for c in self.e.srv.list_clients(self.e.target) if c["public_key"] != pk))
        cfg = self.e.srv.client_config(pk)
        self.assertIsNone(cfg["link"])
        self.assertEqual(cfg["proto"], "wg")
        for k in ("Jc", "S1", "H1", "I1"):
            self.assertNotIn(f"\n{k} =", cfg["conf"])
        self.assertIn("MTU = 1420", cfg["conf"])
        self.assertIn("Endpoint = ", cfg["conf"])
        self.assertIn(":4242\n", cfg["conf"])
        self.e.srv.update_client(pk, enabled=False)
        self.assertFalse(self.wg_peers()[0].enabled)
        self.e.srv.delete_client(pk)
        self.assertEqual(self.wg_peers(), [])

    def test_awg_clients_stay_on_awg(self):
        before = len(self.wg_peers())
        pk = self.e.srv.add_client("phone")
        self.assertEqual(len(self.wg_peers()), before)
        self.assertIsNotNone(self.e.srv.client_config(pk)["link"])
        self.e.srv.delete_client(pk)

    def test_no_wg_server(self):
        self.e.target.wg = None
        with self.assertRaises(users.UserError) as c:
            self.e.srv.add_client("x", "wg")
        self.assertEqual(c.exception.msg.key, "srv.no_wg")

    def test_bad_proto(self):
        with self.assertRaises(users.UserError):
            self.e.srv.add_client("x", "ikev2")

    def test_many_switch_each_server_once(self):
        pk = self.e.srv.add_client("r2", "wg")
        n = self.wg.syncs
        self.assertEqual(self.e.srv.set_enabled_many({pk: False}), {pk})
        self.assertEqual(self.wg.syncs, n + 1)
        self.assertFalse(self.wg_peers()[0].enabled)
        self.e.srv.delete_client(pk)

    def test_amneziawg_subnet_never_onto_wireguard(self):
        """Одна проверка на обе подсети (С8): смена подсети AmneziaWG на «Сервере» не наезжает на WireGuard."""
        sc = awgserver.parse("[Interface]\nPrivateKey = x\nAddress = 10.8.1.0/24\nListenPort = 51820\n")
        self.e.target.wg_net = WG_NET
        self.addCleanup(lambda: setattr(self.e.target, "wg_net", None))

        class Stop(Exception):
            pass
        with mock.patch.object(self.e.srv, "load", return_value=(sc, [])), \
                mock.patch.object(users.ServerManager, "subnet_follows_conf", return_value=True), \
                mock.patch.object(self.e.srv, "_write", side_effect=Stop):
            with self.assertRaises(users.UserError) as c:
                self.e.srv.update_server({"address": "10.8.2.0/23"})
            self.assertEqual(c.exception.msg.key, "srv.subnet_wg")
            with self.assertRaises(Stop):
                self.e.srv.update_server({"address": "10.8.4.0/24"})
        from app.api import server as api_server
        self.assertEqual(api_server.server_field(users.Msg("srv.subnet_wg")), "address")

    def test_api_proto(self):
        from app.api import clients
        req = mock.Mock()
        req.json.return_value = {"name": "x", "proto": "ikev2"}
        with self.assertRaises(Exception) as c:
            clients.add_user(req)
        self.assertEqual(getattr(c.exception, "field", None), "proto")


if __name__ == "__main__":
    unittest.main()

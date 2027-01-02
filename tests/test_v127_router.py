"""1.27.0, этап 2.1 (часть 1а): режим контейнера — маршрутизатор и вход. Всё, что решает, куда идёт трафик клиентов,
— в контейнере-маршрутизаторе; контейнер AmneziaWG — вход: сервер, порт и страж. Каждая защита С13 в новом устройстве
— тестом, который краснеет при её поломке (проверено ломкой: скрипт поломок вне репозитория)."""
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

import fakecmd  # noqa: E402
from app import config, hostnet, nftgen, routernet, system, users  # noqa: E402
from app.engine import Engine  # noqa: E402
from app.engine import common as engine_common  # noqa: E402

hostnet.FORWARD = os.devnull           # проход не меняет net.ipv4.ip_forward машины, на которой идут тесты
LAY = routernet.layout("10.255.255.240/28")
GUARD = "ip " + routernet.GUARD_TABLE
CONF = "[Interface]\nAddress = 10.8.1.0/24\nListenPort = 51820\nPrivateKey = x\n"


def read(*parts):
    with open(os.path.join(ROOT, *parts)) as f:
        return f.read()


def cp(stdout="", rc=0):
    return subprocess.CompletedProcess([], rc, stdout=stdout, stderr="")


def addr_json(ifname, ip, prefix=28):
    return json.dumps([{"ifname": ifname, "addr_info": [{"family": "inet", "local": ip, "prefixlen": prefix}]}])


class FakeSrv(system.ContainerTarget):
    """Вход: контейнер AmneziaWG. Сеть — общая подделка (fakecmd.Net): «убрать то, чего нет» — отказ, как у ядра (Я13б.14);
    calls — всё, что в ней спрашивали. Файлы — в память."""

    def __init__(self, name="amnezia-awg2", pid=11, started="s1", own=False, link_if="eth1"):
        super().__init__(name, pid, "awg0", "/opt/amnezia/awg/awg0.conf", started)
        self._own = own
        self.files = {self.conf_path: CONF}
        self.net = fakecmd.Net({"awg0": ["10.8.1.0/24"]})
        self.calls = self.net.seen
        self.link_if, self.ifindex = link_if, 7

    link_if = property(lambda self: self._link_if)
    ifindex = property(lambda self: self.net.index.get(self._link_if))
    fail_nft = property(lambda self: bool(self.net.fail))
    tables = property(lambda self: self.net.tables)
    rules = property(lambda self: self.net.rules)
    guard = property(lambda self: self.net.tables.get(GUARD, ""))       # что в таблице стража (Щ4.08)
    routes = property(lambda self: self.net.routes.get(str(routernet.GUARD_RT), []))

    @link_if.setter
    def link_if(self, name):
        """Интерфейс связи с постоянным адресом входа; None — входа в связи нет."""
        self.net.links.pop(getattr(self, "_link_if", None), None)
        self._link_if = name
        if name:
            self.net.links[name] = [LAY["awg"] + "/28"]

    @ifindex.setter
    def ifindex(self, n):
        self.net.index = {self._link_if: n}

    @fail_nft.setter
    def fail_nft(self, on):
        self.net.fail = [("/guard.nft", 1)] if on else []

    @guard.setter
    def guard(self, text):
        self.net.tables = self.net.load(text)

    @routes.setter
    def routes(self, rows):
        self.net.routes[str(routernet.GUARD_RT)] = list(rows)

    def ns(self, cmd, **kw):
        return self.net(cmd, **kw)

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


class FakeRouter(system.RouterTarget):
    """Маршрутизатор: своя сеть — та же подделка; ready — адрес готовности уже стоит."""

    def __init__(self, srv, pid=21, started="r1", iface="eth1", ready=False):
        super().__init__(config.ROUTER_NAME, pid, iface, started, srv, dict(LAY))
        self.files = {}
        self.net = fakecmd.Net()
        self.calls, self.ready = self.net.seen, ready

    @property
    def ready(self):
        return LAY["ready"] + "/28" in self.net.links[self.iface]

    @ready.setter
    def ready(self, on):
        self.net.links[self.iface] = [LAY["router"] + "/28"] + ([LAY["ready"] + "/28"] if on else [])

    def ns(self, cmd, **kw):
        return self.net(cmd, **kw)

    native = ns

    def read_file(self, p):
        return self.files.get(p)

    def write_file(self, p, text, mode=0o600):
        self.files[p] = text

    def write_files(self, files):
        for x in files:
            self.write_file(*x)

    def host_path(self, p):
        return "/nonexistent" + p


def eng():
    e = Engine.__new__(Engine)
    e._hold_key, e._hold_ok, e.applied_hash, e.rt = None, {}, "h1", {}
    e._dock = (0, ["172.17.0.0/16", "172.29.172.0/24"], ["172.29.172.254"])
    e.event = mock.Mock()
    e.srv = users.ServerManager(e)      # как у настоящего движка: входящие адреса протоколов (вход SOCKS5, Н19)
    return e


def st(**settings):
    return {"settings": {"panel_dns": False, **settings}, "routing": {}, "upstreams": []}


class LinkNetworkTest(unittest.TestCase):
    """Связь — внутренняя сеть Docker вида macvlan: «мост» не пропускает трафик клиентов на Docker 24, 26 и с
    br_netfilter (стенд audit-tmp-127-link), обычный «мост» Docker делает главной дорогой маршрутизатора."""

    def test_macvlan_internal_with_a_reserved_ready_address(self):
        b = routernet.create_body("10.255.255.240/28")
        self.assertEqual(b["Driver"], "macvlan")
        self.assertIs(b["Internal"], True)
        cfg = b["IPAM"]["Config"][0]
        self.assertEqual(cfg["AuxiliaryAddresses"], {"ready": "10.255.255.254"})
        self.assertNotIn("Options", b)          # без родителя: Docker делает свой пустой интерфейс

    def test_fixed_addresses(self):
        self.assertEqual((LAY["gateway"], LAY["router"], LAY["awg"], LAY["wg"], LAY["ready"]),
                         ("10.255.255.241", "10.255.255.242", "10.255.255.243", "10.255.255.244", "10.255.255.254"))

    def test_subnet_avoids_clients_and_docker(self):
        self.assertEqual(routernet.pick_subnet(["10.255.255.0/24", "10.255.254.128/25"]), "10.255.253.240/28")
        self.assertEqual(routernet.pick_subnet(["10.8.1.0/24"]), "10.255.255.240/28")

    def test_foreign_network_of_the_same_name(self):
        """Своя — по метке: такую же, но без неё, панель не берёт и не трогает (Я1б.14)."""
        self.assertIsNone(routernet.link_from_info({"Labels": {"awg-router": "link"}, "IPAM": {"Config": [{
            "Subnet": "10.255.255.240/28", "AuxiliaryAddresses": {"ready": "1.2.3.4"}}]}}))
        net = {"Driver": "macvlan", "Internal": True, "IPAM": {"Config": [
            {"Subnet": "10.255.255.240/28", "AuxiliaryAddresses": {"ready": "10.255.255.254"}}]}}
        for labels in ({}, None, {"awg-router": "router"}):
            self.assertIsNone(routernet.link_from_info({**net, "Labels": labels}))
        got = routernet.link_from_info({**net, "Labels": {"awg-router": "link"}})
        self.assertEqual(got["router"], "10.255.255.242")

    def test_router_container(self):
        b = routernet.router_body("amnezia-awg2", LAY)
        self.assertEqual(b["Entrypoint"], ["dumb-init", "/opt/amnezia/router.sh"])
        self.assertIn("AWGR_READY_IP=10.255.255.254", b["Env"])
        self.assertIn("AWGR_LINK_IP=10.255.255.242", b["Env"])
        h = b["HostConfig"]
        self.assertEqual(h["RestartPolicy"], {"Name": "always"})        # после перезагрузки — сам, без панели
        self.assertEqual(h["CapAdd"], ["NET_ADMIN"])
        self.assertEqual(h["Sysctls"]["net.ipv4.ip_forward"], "1")
        self.assertEqual(h["Sysctls"]["net.ipv4.conf.all.rp_filter"], "2")
        self.assertEqual(h["NetworkMode"], "bridge")                    # «Напрямую» — своя сеть Docker, связь — после
        self.assertNotIn("PortBindings", h)                             # маршрутизатору не нужно ничего наружу
        self.assertNotIn("Privileged", h)

    def test_iface_found_by_address(self):
        out = json.dumps([{"ifname": "eth0", "addr_info": [{"family": "inet", "local": "172.17.0.5"}]},
                          {"ifname": "eth2", "addr_info": [{"family": "inet", "local": "10.255.255.242"}]}])
        self.assertEqual(routernet.iface_of(out, "10.255.255.242"), "eth2")
        self.assertIsNone(routernet.iface_of(out, "10.255.255.243"))


class FakeNet:
    """Сети процессов и интерфейсы в них, как у ядра: у пары veth два конца — удалили один, пропал и второй, где бы он ни
    был; перенос в сеть, где такое имя уже есть, и переименование в занятое имя — отказ; команда в сеть процесса,
    которого нет, — отказ; мост: порт подключается только к мосту своей сети, перенос в другую сеть и удаление моста
    отключают порты (сами порты остаются). Подделка, которая «никогда не падает», оборванной укладки не видела (стенд части
    2б этапа 2.1)."""

    def __init__(self, pids=(21, 11)):
        self.ns = {0: {}, **{p: {} for p in pids}}          # сеть (0 — панели) → {имя: номер пары (0 — не пара)}
        self.addr = {}                                      # (сеть, имя) → адрес
        self.kind = {}                                      # (сеть, имя) → вид не пары (bridge, dummy, …)
        self.master = {}                                    # (сеть, имя порта) → мост
        self.pairs = 0
        self.calls = []
        self.die_before = None                              # (pid, начало команды): перед ней процесс умирает

    def born(self, pid):
        self.ns[pid] = {}

    def die(self, pid):
        for name, n in list(self.ns.get(pid, {}).items()):
            self._forget(pid, name)
            if n:
                self._unpair(n)
        self.ns.pop(pid, None)

    def pair(self, ns1, a, ns2, b):
        self.pairs += 1
        self.ns[ns1][a] = self.ns[ns2][b] = self.pairs

    def _forget(self, ns, name):
        for d in (self.addr, self.kind, self.master):
            d.pop((ns, name), None)
        for k in [k for k, v in self.master.items() if k[0] == ns and v == name]:
            del self.master[k]                              # удалён мост — его порты отключены

    def _unpair(self, n):
        for ns, links in self.ns.items():
            for name in [k for k, v in links.items() if v == n and n]:
                del links[name]
                self._forget(ns, name)

    def _move(self, ns, name, to, new):
        n = self.ns[ns].pop(name)
        a, k = self.addr.pop((ns, name), None), self.kind.pop((ns, name), None)
        self.master.pop((ns, name), None)
        if to != ns:
            a = None                                        # перенос в другую сеть снимает адреса и мост
        for k2 in [k2 for k2, v in self.master.items() if k2[0] == ns and v == name]:
            self.master[k2] = new                           # переименованный мост остаётся мостом своих портов
        self.ns[to][new] = n
        if a:
            self.addr[(to, new)] = a
        if k:
            self.kind[(to, new)] = k

    def run(self, cmd, input=None, timeout=30, check=True):
        cmd = list(cmd)
        flat = " ".join(cmd)
        self.calls.append(cmd)
        if self.die_before and flat.startswith(self.die_before[1]):
            self.die(self.die_before[0])
            self.die_before = None
        ns = 0
        if cmd[0] == "nsenter":
            ns, cmd = int(cmd[2]), cmd[5:]
        rc, out = self._ip(ns, cmd[1:]) if ns in self.ns else (1, "")
        if check and rc:
            raise system.SysError("boom: " + flat)
        return cp(out, rc=rc)

    def _ip(self, ns, a):
        links = self.ns[ns]
        if a[:2] == ["-o", "link"]:
            return 0, "".join(f"{i}: {n}@if9: <UP> mtu 1500\n" if v else f"{i}: {n}: <UP> mtu 1500\n"
                              for i, (n, v) in enumerate(links.items(), 2))
        if a[:4] == ["-d", "-j", "link", "show"]:
            return 0, json.dumps([{"ifname": n, "linkinfo": {"info_kind": "veth" if v else self.kind.get((ns, n), "")},
                                   **({"master": self.master[(ns, n)]} if (ns, n) in self.master else {})}
                                  for n, v in links.items()])
        if a[:3] == ["-j", "-4", "addr"]:
            return 0, json.dumps([{"ifname": n, "addr_info": [{"family": "inet", "local": ad.split("/")[0],
                                                                "prefixlen": int(ad.split("/")[1])}]}
                                  for (s, n), ad in self.addr.items() if s == ns])
        if a[:2] == ["link", "add"] and "veth" in a:
            if a[2] in links or a[7] in links:
                return 2, ""
            self.pair(ns, a[2], ns, a[7])
            return 0, ""
        if a[:2] == ["link", "add"] and a[-2] == "type":
            if a[2] in links:
                return 2, ""
            links[a[2]] = 0
            self.kind[(ns, a[2])] = a[-1]
            return 0, ""
        if a[:2] == ["link", "del"]:
            if a[2] not in links:
                return 1, ""
            n = links[a[2]]
            if n:
                self._unpair(n)
            else:
                del links[a[2]]
                self._forget(ns, a[2])
            return 0, ""
        if a[:2] == ["link", "set"] and a[3:4] == ["netns"]:
            to = int(a[4])
            if a[2] not in links or to not in self.ns or a[2] in self.ns[to]:
                return 2, ""                                # «File exists»: имя в той сети занято
            self._move(ns, a[2], to, a[2])
            return 0, ""
        if a[:2] == ["link", "set"] and a[3:4] == ["name"]:
            if a[2] not in links or a[4] in links:
                return 2, ""
            self._move(ns, a[2], ns, a[4])
            return 0, ""
        if a[:2] == ["link", "set"] and a[3:4] == ["master"]:
            if a[2] not in links or self.kind.get((ns, a[4])) != "bridge":
                return 2, ""                                # моста с таким именем в этой сети нет
            self.master[(ns, a[2])] = a[4]
            return 0, ""
        if a[:2] == ["link", "set"] and a[3:4] == ["up"]:
            return (0, "") if a[2] in links else (1, "")
        if a[:2] == ["addr", "add"]:
            if a[4] not in links:
                return 1, ""
            self.addr[(ns, a[4])] = a[2]
            return 0, ""
        return 0, ""


class LinkFallbackTest(unittest.TestCase):
    """Запасной способ связи (ответ владельца 2026-12-04): где ядро не умеет macvlan (OpenVZ, LXC), связь — пара veth от
    панели, те же постоянные адреса; переход между видами — без окна мимо маршрутизатора."""

    def setUp(self):
        routernet._probe.clear()
        self.addCleanup(routernet._probe.clear)
        for f in (routernet.LINK_MARK,):
            if os.path.exists(f):
                os.unlink(f)
            # и после теста: отметка вида связи в общей DATA_DIR — «маршрутизатор есть» для тестов, идущих следом (тесты
            # удаления в test_v126_l2 шли путём режима контейнера и стучались в Docker)
            self.addCleanup(lambda f=f: os.path.exists(f) and os.unlink(f))
        self.calls = []

    def run_fake(self, fail=()):
        def run(cmd, input=None, timeout=30, check=True):
            self.calls.append(list(cmd))
            rc = 1 if any(x in " ".join(cmd) for x in fail) else 0
            if check and rc:
                raise system.SysError("boom")
            return cp(rc=rc)
        return run

    def test_probe_macvlan(self):
        with mock.patch.object(system, "run", side_effect=self.run_fake(fail=("type macvlan",))), \
                mock.patch("time.sleep"):
            self.assertFalse(routernet.macvlan_ok())
            n = len(self.calls)
            self.assertFalse(routernet.macvlan_ok())                     # один раз на запуск панели
        self.assertEqual(len(self.calls), n)
        self.assertRegex(" ".join(self.calls[-1]), r"\Aip link del awmvd\d+\Z")  # пробный родитель убран
        # до трёх попыток, у каждой своё имя (проверка Ф, Ф1б-01: занятое имя — не «ядро не умеет»)
        tries = [c[3] for c in self.calls if c[:3] == ["ip", "link", "add"] and "dummy" in c]
        self.assertEqual(len(tries), routernet.PROBE_TRIES)
        self.assertEqual(len(set(tries)), routernet.PROBE_TRIES)
        routernet._probe.clear()
        with mock.patch.object(system, "run", side_effect=self.run_fake()):
            self.assertTrue(routernet.macvlan_ok())

    def test_veth_when_no_macvlan(self):
        api = mock.Mock(return_value={})
        with mock.patch.object(routernet, "macvlan_ok", return_value=False), \
                mock.patch.object(system, "docker_get", return_value=None), \
                mock.patch.object(system, "docker_api", api), \
                mock.patch.object(system, "docker_nets", return_value=(["10.255.255.0/24"], [])):
            lay = routernet.ensure_link(busy=["10.8.1.0/24"])
        self.assertEqual(lay["driver"], "veth")
        self.assertEqual(lay["subnet"], "10.255.254.240/28")
        api.assert_not_called()                                         # сети Docker нет и не создаётся
        self.assertEqual(routernet.link_mark(), {"kind": "veth", "subnet": "10.255.254.240/28"})
        with mock.patch.object(routernet, "macvlan_ok", return_value=False), \
                mock.patch.object(system, "docker_get", return_value=None), \
                mock.patch.object(system, "docker_nets", return_value=([], [])):
            self.assertEqual(routernet.ensure_link()["subnet"], "10.255.254.240/28")      # подсеть — из отметки
            self.assertEqual(routernet.ensure_link(busy=["10.255.254.0/24"])["subnet"], "10.255.255.240/28")

    def test_old_macvlan_network_is_removed(self):
        """Контейнер, подключённый к сети, которую ядро сделать не может, Docker не запустит: сеть связи прочь."""
        # работающих в ней нет (их и не запустить): иначе сама сеть — доказательство, что macvlan есть (Ф1б-01, ниже)
        info = {"Driver": "macvlan", "Internal": True, "Containers": {}, "Labels": {"awg-router": "link"},
                "IPAM": {"Config": [{"Subnet": "10.255.255.240/28", "AuxiliaryAddresses": {"ready": "10.255.255.254"}}]}}
        api = mock.Mock(return_value={})
        with mock.patch.object(routernet, "macvlan_ok", return_value=False), \
                mock.patch.object(system, "docker_get", return_value=info), \
                mock.patch.object(system, "docker_api", api), \
                mock.patch.object(system, "docker_nets", return_value=(["10.255.255.240/28"], [])):
            lay = routernet.ensure_link()
        self.assertEqual(lay["subnet"], "10.255.255.240/28")             # её подсеть освободилась
        paths = [c.args[:2] for c in api.call_args_list]
        self.assertEqual(paths[-1], ("DELETE", f"/networks/{config.LINK_NAME}"))

    def test_foreign_network_is_left(self):
        """Запасному способу сеть Docker не нужна: чужая с тем же именем ему не мешает (Я1б.14)."""
        with mock.patch.object(routernet, "macvlan_ok", return_value=False), \
                mock.patch.object(system, "docker_get", return_value={"Driver": "bridge", "IPAM": {"Config": [
                    {"Subnet": "10.1.0.0/16", "AuxiliaryAddresses": {"ready": "1.2.3.4"}}]}}), \
                mock.patch.object(system, "docker_api") as api, \
                mock.patch.object(system, "docker_nets", return_value=([], [])):
            self.assertEqual(routernet.ensure_link()["driver"], "veth")
        api.assert_not_called()

    def test_back_to_macvlan_is_noted(self):
        routernet._save_mark("veth", "10.255.255.240/28")
        info = {"Driver": "macvlan", "Internal": True, "Labels": {"awg-router": "link"}, "IPAM": {"Config": [
            {"Subnet": "10.255.255.240/28", "AuxiliaryAddresses": {"ready": "10.255.255.254"}}]}}
        with mock.patch.object(routernet, "macvlan_ok", return_value=True), \
                mock.patch.object(system, "docker_get", return_value=info), \
                mock.patch.object(system, "docker_nets", return_value=([], [])):
            lay = routernet.ensure_link()
        self.assertEqual(lay.get("from"), "veth")
        self.assertEqual(routernet.link_mark()["kind"], "macvlan")

    def test_router_not_connected_to_docker_link_in_veth_mode(self):
        lay = {**LAY, "driver": "veth"}
        info = {"State": {"Running": True, "Pid": 21}, "NetworkSettings": {"Networks": {"bridge": {}}}}
        with mock.patch.object(system, "docker_get", return_value=info), \
                mock.patch.object(system, "docker_api") as api:
            routernet.ensure_router(lay)
        self.assertFalse([c for c in api.call_args_list if "/connect" in c.args[1]])

    def test_veth_pair_made_when_missing(self):
        net = FakeNet()
        with mock.patch.object(system, "run", side_effect=net.run):
            self.assertTrue(routernet.ensure_veth(LAY, 21, 11))
            self.assertFalse(routernet.ensure_veth(LAY, 21, 11))         # на месте — ничего не трогать
        # в маршрутизаторе — мост с его адресом, к мосту — порт входа; у входа — свой конец со своим адресом
        self.assertEqual(net.kind[(21, "awlink0")], "bridge")
        self.assertEqual(net.addr[(21, "awlink0")], f"{LAY['router']}/28")
        self.assertEqual(net.master[(21, "awlpawg")], "awlink0")
        self.assertEqual(net.ns[21]["awlpawg"], net.ns[11]["awlink0"])  # порт и конец входа — одна пара
        self.assertEqual(net.addr[(11, "awlink0")], f"{LAY['awg']}/28")
        self.assertEqual(net.ns[0], {})                                  # в сети панели концов не осталось
        # у входа новый адрес оборудования: маршрутизатор забывает прежний, иначе ответы клиентам — в никуда
        self.assertIn(["nsenter", "-t", "21", "-n", "--", "ip", "neigh", "flush", "to", LAY["awg"]], net.calls)

    def test_bridge_has_its_own_hardware_address(self):
        """Без своего адреса мост берёт наименьший адрес портов и меняет его, когда порт приходит или уходит: входы слали
        бы трафик клиентов на прежний, пока не спросят заново."""
        net = FakeNet()
        with mock.patch.object(system, "run", side_effect=net.run):
            routernet.ensure_veth(LAY, 21, 11)
        add = next(c for c in net.calls if "bridge" in c)
        mac = add[add.index("address") + 1]
        self.assertRegex(mac, r"\A[0-9a-f][26ae](:[0-9a-f]{2}){5}\Z")    # местный, не групповой

    def test_two_inputs_on_one_bridge(self):
        """Решение владельца 2026-12-06 02:10: мост в маршрутизаторе, к нему — пара от каждого входа; у маршрутизатора
        один интерфейс связи. Пара второго входа не трогает пару первого."""
        net = FakeNet(pids=(21, 11, 31))
        with mock.patch.object(system, "run", side_effect=net.run):
            routernet.ensure_veth(LAY, 21, 11, "awg")
            awg = net.ns[11]["awlink0"]
            self.assertTrue(routernet.ensure_veth(LAY, 21, 31, "wg"))
            self.assertFalse(routernet.ensure_veth(LAY, 21, 11, "awg"))  # первая на месте
            self.assertFalse(routernet.ensure_veth(LAY, 21, 31, "wg"))
        self.assertEqual(net.ns[11]["awlink0"], awg)
        self.assertEqual(net.addr[(31, "awlink0")], f"{LAY['wg']}/28")
        self.assertEqual({k: v for k, v in net.master.items() if k[0] == 21},
                         {(21, "awlpawg"): "awlink0", (21, "awlpwg"): "awlink0"})
        self.assertEqual(sorted(net.ns[21]), ["awlink0", "awlpawg", "awlpwg"])

    def test_input_restart_lays_only_its_pair(self):
        net = FakeNet(pids=(21, 11, 31))
        with mock.patch.object(system, "run", side_effect=net.run):
            routernet.ensure_veth(LAY, 21, 11, "awg")
            routernet.ensure_veth(LAY, 21, 31, "wg")
            awg = net.ns[11]["awlink0"]
            net.die(31)                                                  # вход WireGuard перезапущен
            net.born(32)
            self.assertNotIn("awlpwg", net.ns[21])                       # его порт ушёл вместе с его концом
            self.assertTrue(routernet.ensure_veth(LAY, 21, 32, "wg"))
        self.assertEqual(net.ns[11]["awlink0"], awg)                     # пара AmneziaWG не тронута
        self.assertEqual(net.master[(21, "awlpwg")], "awlink0")
        self.assertIn("awlink0", net.ns[32])

    def test_router_restart_lays_bridge_and_every_pair(self):
        net = FakeNet(pids=(21, 11, 31))
        with mock.patch.object(system, "run", side_effect=net.run):
            routernet.ensure_veth(LAY, 21, 11, "awg")
            routernet.ensure_veth(LAY, 21, 31, "wg")
            net.die(21)                                                  # маршрутизатор перезапущен: мост и порты ушли
            net.born(22)
            self.assertEqual((net.ns[11], net.ns[31]), ({}, {}))         # а с портами — и концы входов
            self.assertTrue(routernet.ensure_veth(LAY, 22, 11, "awg"))
            self.assertTrue(routernet.ensure_veth(LAY, 22, 31, "wg"))
        self.assertEqual(sorted(net.ns[22]), ["awlink0", "awlpawg", "awlpwg"])

    def test_old_single_pair_becomes_a_bridge_once(self):
        """До этапа 2.2 связь запасного способа — одна пара прямо между маршрутизатором и входом AmneziaWG (конец
        маршрутизатора — awlink0 с его адресом). Панель убирает её и кладёт мост — один раз; дальше ничего не трогает."""
        net = FakeNet()
        net.pair(21, "awlink0", 11, "awlink0")
        net.addr[(21, "awlink0")], net.addr[(11, "awlink0")] = f"{LAY['router']}/28", f"{LAY['awg']}/28"
        with mock.patch.object(system, "run", side_effect=net.run):
            self.assertTrue(routernet.ensure_veth(LAY, 21, 11))
            self.assertEqual(net.kind[(21, "awlink0")], "bridge")
            self.assertEqual(net.master[(21, "awlpawg")], "awlink0")
            n = len(net.calls)
            self.assertFalse(routernet.ensure_veth(LAY, 21, 11))
        self.assertFalse([c for c in net.calls[n:] if "add" in c or "del" in c])

    def test_veth_pair_left_when_present(self):
        def run(cmd, input=None, timeout=30, check=True):
            self.calls.append(list(cmd))
            pid = cmd[2] if cmd[0] == "nsenter" else ""
            if "-d" in cmd:
                return cp(json.dumps([{"ifname": "awlink0", "linkinfo": {"info_kind": "bridge"}},
                                      {"ifname": "awlpawg", "linkinfo": {"info_kind": "veth"}, "master": "awlink0"}]))
            ip = LAY["router"] if pid == "21" else LAY["awg"]
            return cp(addr_json(routernet.VETH_NAME, ip))
        with mock.patch.object(system, "run", side_effect=run):
            self.assertFalse(routernet.ensure_veth(LAY, 21, 11))
        self.assertFalse([c for c in self.calls if "add" in c or "del" in c])

    def test_port_without_the_bridge_is_laid_again(self):
        """Порт есть, но не в мосту (мост сделали заново, порт остался сам по себе) — пара заново."""
        net = FakeNet()
        with mock.patch.object(system, "run", side_effect=net.run):
            routernet.ensure_veth(LAY, 21, 11)
            del net.master[(21, "awlpawg")]
            self.assertTrue(routernet.ensure_veth(LAY, 21, 11))
        self.assertEqual(net.master[(21, "awlpawg")], "awlink0")

    def test_stale_end_in_the_input_is_removed(self):
        """Во входе остался интерфейс с именем конца, но без пары в мосту (прежний вид, чужой остаток): он мешал бы новому
        концу взять своё имя — без связи вход ждал бы до перезапуска."""
        net = FakeNet()
        net.ns[11]["awlink0"] = 0
        net.kind[(11, "awlink0")] = "dummy"
        with mock.patch.object(system, "run", side_effect=net.run):
            self.assertTrue(routernet.ensure_veth(LAY, 21, 11))
        self.assertEqual(net.ns[11]["awlink0"], net.ns[21]["awlpawg"])

    def test_veth_laid_again_after_a_restart(self):
        """Вход перезапустился: его конец пропал вместе с его сетью, а с ним и порт в мосту маршрутизатора."""
        net = FakeNet()
        with mock.patch.object(system, "run", side_effect=net.run):
            routernet.ensure_veth(LAY, 21, 11)
            net.die(11)
            net.born(12)
            self.assertTrue(routernet.ensure_veth(LAY, 21, 12))
        self.assertIn("awlpawg", net.ns[21])
        self.assertIn("awlink0", net.ns[12])

    def test_veth_cleaned_on_failure(self):
        """Вход упал посреди укладки (стенд части 2б, быстрая череда падений): один конец уже в маршрутизаторе, второй —
        в сети панели. Оба должны уйти: с оставшимся концом следующая пара с тем же именем в маршрутизатор не
        переносится, и связи не было до перезапуска маршрутизатора (на стенде — больше 8 минут). Мост остаётся."""
        for step in ("ip link set awli11 netns 11", "nsenter -t 21 -n -- ip link set awlr11 name",
                     "nsenter -t 21 -n -- ip link set awlpawg master", "nsenter -t 11 -n -- ip link set awli11 name awlink0",
                     "nsenter -t 11 -n -- ip addr add"):
            net = FakeNet()
            net.die_before = (11, step)
            with mock.patch.object(system, "run", side_effect=net.run):
                self.assertRaises(system.SysError, routernet.ensure_veth, LAY, 21, 11)
                self.assertEqual((net.ns[0], sorted(net.ns[21])), ({}, ["awlink0"]), step)
                net.born(12)
                self.assertTrue(routernet.ensure_veth(LAY, 21, 12), step)   # вход запустился заново — пара легла
            self.assertEqual(net.master.get((21, "awlpawg")), "awlink0", step)

    def test_half_made_pair_of_an_earlier_try_is_removed(self):
        """Недоделанные концы, которые уборка прошлой попытки не достала (панель убита посреди укладки): их имена — по
        номерам процессов, они в сети панели и в маршрутизаторе."""
        net = FakeNet()
        net.pair(0, "awli11", 21, "awlr11")                              # как после оборванной попытки
        net.pair(0, "awli7", 0, "awlr5")                                 # и пара, не дошедшая никуда
        net.born(12)
        with mock.patch.object(system, "run", side_effect=net.run):
            self.assertTrue(routernet.ensure_veth(LAY, 21, 12))
        self.assertEqual(net.ns[0], {})
        self.assertEqual(sorted(net.ns[21]), ["awlink0", "awlpawg"])
        self.assertEqual(sorted(net.ns[12]), ["awlink0"])

    def test_foreign_interfaces_are_left(self):
        net = FakeNet(pids=(21, 11, 31))
        for ns, name in ((0, "eth0"), (0, "awgr3"), (21, "eth0"), (21, "awgr1"), (11, "awg0"), (0, "awlan0"),
                         (31, "awgw0"), (0, "awlpx")):
            net.ns[ns][name] = 0
        with mock.patch.object(system, "run", side_effect=net.run):
            routernet.ensure_veth(LAY, 21, 11)
            routernet.ensure_veth(LAY, 21, 31, "wg")
            routernet.drop_veth([21, None, 11])                          # вход WireGuard не назван — его конец уходит с портом
        self.assertEqual(sorted(net.ns[0]), ["awgr3", "awlan0", "awlpx", "eth0"])
        self.assertEqual(sorted(net.ns[21]), ["awgr1", "eth0"])          # мост и порты убраны, чужое на месте
        self.assertEqual(sorted(net.ns[11]), ["awg0"])
        self.assertEqual(sorted(net.ns[31]), ["awgw0"])

    def test_router_target_veth(self):
        srv = FakeSrv()
        rinfo = {"State": {"Running": True, "Pid": 21, "StartedAt": "r1"}, "NetworkSettings": {"Networks": {}}}
        made = []
        with mock.patch.object(routernet, "ensure_link", return_value={**LAY, "driver": "veth", "from": "macvlan"}), \
                mock.patch.object(routernet, "ensure_router", return_value=rinfo), \
                mock.patch.object(routernet, "ensure_veth", side_effect=lambda lay, r, i, k: made.append((r, i, k))), \
                mock.patch.object(routernet, "connect") as conn, \
                mock.patch.object(system, "run", return_value=cp(addr_json(routernet.VETH_NAME, LAY["router"]))):
            t = system.router_target(srv)
        self.assertEqual(made, [(21, 11, "awg")])
        conn.assert_not_called()
        self.assertEqual(t.iface, routernet.VETH_NAME)

    def test_router_target_back_from_veth_drops_the_pair_first(self):
        srv = FakeSrv()
        order = []
        rinfo = {"State": {"Running": True, "Pid": 21, "StartedAt": "r1"}, "NetworkSettings": {"Networks": {}}}
        with mock.patch.object(routernet, "ensure_link", return_value={**LAY, "driver": "macvlan", "from": "veth"}), \
                mock.patch.object(system, "docker_get", return_value=rinfo), \
                mock.patch.object(routernet, "drop_veth", side_effect=lambda pids: order.append(("drop", list(pids)))), \
                mock.patch.object(routernet, "ensure_router", side_effect=lambda lay: order.append("router") or rinfo), \
                mock.patch.object(routernet, "connect", side_effect=lambda *a: order.append("connect")), \
                mock.patch.object(system, "run", return_value=cp(addr_json("eth1", LAY["router"]))):
            system.router_target(srv)
        self.assertEqual(order, [("drop", [21, 11]), "router", "connect"])


class TargetRefreshTest(unittest.TestCase):
    """Настоящий проход движка: ключ цели — маршрутизатора, а вход перезапустился (новый PID) или связь легла заново —
    engine.target (по нему работают клиенты, конфиг, перезапуск, копия вне прохода) — уже новый, не прежний PID."""

    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        from app import store
        self.e = Engine(store.Store(os.path.join(d, "state.json")))

    def reconcile(self, t):
        e = self.e
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(system, "discover", return_value=t), \
                mock.patch.object(e.srv, "list_clients", return_value=[]), mock.patch.object(e.srv, "upgrade_masking"), \
                mock.patch.object(e, "module_info", return_value={"loaded": False, "version": None, "ok": False}), \
                mock.patch.object(e, "_watch_module"), mock.patch.object(e, "_account"), \
                mock.patch.object(e, "_account_rules"), mock.patch.object(e, "_sni_account"), \
                mock.patch.object(e, "_sync_shaping"), mock.patch.object(e, "_input_rule"), \
                mock.patch.object(e, "_app_autostart"), mock.patch.object(system, "gate_open"), \
                mock.patch.object(system, "docker_nets", return_value=([], [])):
            e.reconcile()

    def test_new_input_same_router(self):
        t1 = FakeRouter(FakeSrv(pid=11, started="s1", own=True))
        self.reconcile(t1)
        self.assertIs(system.server_of(self.e.target), t1.server)
        t2 = FakeRouter(FakeSrv(pid=12, started="s2", own=True))         # вход перезапущен, маршрутизатор тот же
        self.assertEqual(t1.key, t2.key)
        self.reconcile(t2)
        self.assertEqual(system.server_of(self.e.target).pid, 12)
        t3 = FakeRouter(FakeSrv(pid=12, started="s2", own=True), iface=routernet.VETH_NAME)   # связь легла заново
        self.reconcile(t3)
        self.assertEqual(self.e.target.iface, routernet.VETH_NAME)


class DiscoverTest(unittest.TestCase):
    """Режим контейнера: сеть правил — маршрутизатор; сервер — вход; вход — в связи с постоянным адресом."""

    def test_router_target(self):
        routernet._probe.clear()
        self.addCleanup(routernet._probe.clear)
        srv = FakeSrv()
        created, connected = [], []

        def api(method, path, timeout=10, body=None):
            if path.startswith("/networks/create"):
                created.append(body)
            if path.endswith("/connect"):
                connected.append(body)
            return {}

        nets = {"n": None}

        def get(path):
            if path == f"/networks/{config.LINK_NAME}":
                return nets["n"]
            if path == f"/containers/{config.ROUTER_NAME}/json":
                return {"State": {"Running": True, "Pid": 21, "StartedAt": "r1"},
                        "NetworkSettings": {"Networks": {"bridge": {}, config.LINK_NAME: {"IPAddress": LAY["router"]}}}}
            if path == "/containers/amnezia-awg2/json":
                return {"NetworkSettings": {"Networks": {"amnezia-dns-net": {}}}}
            return None

        def created_net(*a, **k):
            nets["n"] = {"Driver": "macvlan", "Internal": True, "Labels": {"awg-router": "link"}, "IPAM": {"Config": [
                {"Subnet": "10.255.255.240/28", "AuxiliaryAddresses": {"ready": "10.255.255.254"}}]}}
            return {}
        with mock.patch.object(system, "docker_get", side_effect=get), \
                mock.patch.object(system, "docker_api", side_effect=lambda m, p, timeout=10, body=None:
                                  (created_net() if p.startswith("/networks/create") else None) or api(m, p, timeout, body)), \
                mock.patch.object(system, "docker_nets", return_value=([], [])), \
                mock.patch.object(system, "run", return_value=cp(addr_json("eth1", LAY["router"]))):
            t = system.router_target(srv)
        self.assertEqual(t.kind, "router")
        self.assertIs(t.server, srv)
        self.assertEqual(t.iface, "eth1")
        self.assertEqual(created[0]["Driver"], "macvlan")
        self.assertEqual(connected, [routernet.connect_body("amnezia-awg2", LAY["awg"])])
        self.assertTrue(t.key.startswith("router:"))

    def test_server_of(self):
        srv = FakeSrv()
        t = FakeRouter(srv)
        self.assertIs(system.server_of(t), srv)
        self.assertIs(users.server_of(t), srv)
        h = system.HostTarget("awg0")
        self.assertIs(system.server_of(h), h)
        m = mock.MagicMock(spec=system.HostTarget)
        self.assertIs(system.server_of(m), m)       # подделки тестов — сами себе сервер


class RouterRulesTest(unittest.TestCase):
    """nftgen в маршрутизаторе: с интерфейса связи — только подсети клиентов; «Напрямую» — подмена адреса клиентов."""

    def gen(self, **kw):
        gp = {"default": "direct", "rules": []}
        return nftgen.generate("eth1", {}, [], gp, {}, link={"subnets": ["10.8.1.0/24"], "net": LAY["subnet"]}, **kw)

    def test_link_guard(self):
        r = self.gen()
        self.assertIn('iifname "eth1" ip saddr { 10.8.1.0/24 } return', r)
        self.assertIn('iifname "eth1" drop', r)
        c = r[r.index("chain c_link {"):]
        self.assertIn("priority raw", c[:c.index("}")])

    def test_nat_for_direct_not_into_tunnels_or_back(self):
        r = self.gen()
        self.assertIn('ip saddr { 10.8.1.0/24 } oifname != "eth1" oifname != "awgr*" masquerade', r)
        c = r[r.index("chain c_link_nat {"):]
        self.assertIn("priority srcnat;", c[:c.index("}")])        # после подмен выходов и адресов (srcnat - 1)

    def test_host_mode_unchanged(self):
        gp = {"default": "direct", "rules": []}
        r = nftgen.generate("awg0", {}, [], gp, {})
        self.assertNotIn("c_link", r)
        self.assertNotIn("masquerade", r)

    def test_protections_use_the_link(self):
        r = self.gen(dns_to=LAY["router"])
        for line in ('iifname "eth1" tcp dport 853 reject', 'iifname "eth1" udp dport 853 reject',
                     f'iifname "eth1" udp dport 53 dnat to {LAY["router"]}:53',
                     'iifname "eth1" ip daddr 169.254.0.0/16 reject', 'iifname != "eth1" return'):
            self.assertIn(line, r)

    @unittest.skipUnless(os.geteuid() == 0 and shutil.which("nft") and shutil.which("unshare"), "nft -c от root")
    def test_kernel_accepts(self):
        for text in (self.gen(), self.gen(dns_to=LAY["router"]), routernet.restore_ruleset("eth1"),
                     routernet.guard_ruleset("awg0", LAY, "10.8.1.0/24", LAY["router"], ["172.29.172.254"], "eth1"),
                     routernet.guard6_ruleset("awg0")):
            p = subprocess.run(["unshare", "-rn", "nft", "-c", "-f", "-"], input=text, text=True, capture_output=True)
            self.assertEqual(p.returncode, 0, p.stderr[-500:])


class GuardTest(unittest.TestCase):
    """Страж входа: трафик клиентов — только на адрес готовности маршрутизатора, IPv6 — отказ, DNS — в маршрутизатор."""

    def test_only_to_the_ready_address(self):
        g = routernet.guard_ruleset("awg0", LAY, "10.8.1.0/24", link="eth1")
        self.assertIn('iifname "awg0" oifname "eth1" rt ip nexthop 10.255.255.254 accept', g)
        fwd = g[g.index("chain g_forward"):g.index("chain g_input")]
        lines = [x.strip() for x in fwd.splitlines()]
        self.assertLess(lines.index('iifname "awg0" oifname "eth1" rt ip nexthop 10.255.255.254 accept'),
                        lines.index('iifname "awg0" reject with icmp type admin-prohibited'))
        self.assertIn('iifname "eth1" drop', fwd)                   # из связи — только ответы клиентам
        self.assertIn("priority filter - 2", fwd)

    def test_own_snat_before_foreign_masquerade(self):
        g = routernet.guard_ruleset("awg0", LAY, "10.8.1.0/24", link="eth1")
        post = g[g.index("chain g_post"):]
        self.assertIn('oifname "eth1" ip saddr 10.8.1.0/24 snat to ip saddr', post)
        self.assertIn("priority srcnat - 10", post)

    def test_dns_to_the_router(self):
        g = routernet.guard_ruleset("awg0", LAY, "10.8.1.0/24", LAY["router"], link="eth1")
        self.assertIn(f'iifname "awg0" meta l4proto {{ tcp, udp }} th dport 53 dnat to {LAY["router"]}:53', g)
        self.assertNotIn("dnat", routernet.guard_ruleset("awg0", LAY, "10.8.1.0/24", link="eth1"))

    def test_amnezia_dns_only_port_53(self):
        g = routernet.guard_ruleset("awg0", LAY, "10.8.1.0/24", None, ["172.29.172.254"], link="eth1")
        self.assertIn('iifname "awg0" ip daddr { 172.29.172.254 } meta l4proto { tcp, udp } th dport 53 accept', g)
        r = routernet.guard_routes("awg0", LAY, "10.8.1.0/24", "eth1", ["172.29.172.254"])
        self.assertIn("rule add pref 6999 to 172.29.172.254/32 iif awg0 lookup main", r)

    def test_routes(self):
        r = routernet.guard_routes("awg0", LAY, "10.8.1.0/24", "eth1")
        self.assertIn("route replace default via 10.255.255.254 dev eth1 onlink table 7000", r)
        self.assertIn("rule add pref 7000 from 10.8.1.0/24 iif awg0 lookup 7000", r)
        self.assertLess(r.index("rule del pref 7000"), r.index("rule add pref 7000 from 10.8.1.0/24 iif awg0 lookup 7000"))

    def test_ipv6_refused(self):
        self.assertIn('iifname "awg0" reject with icmpv6 type admin-prohibited', routernet.guard6_ruleset("awg0"))

    def test_header_for_start_sh(self):
        g = routernet.guard_ruleset("awg0", LAY, "10.8.1.0/24")
        h = routernet.parse_guard_header(g)
        self.assertEqual((h["iface"], h["input"], h["ready"], h["subnet"], h["table"]),
                         ("awg0", LAY["awg"], LAY["ready"], "10.8.1.0/24", "7000"))
        self.assertIn(routernet.LINK_TOKEN, g)


class EngineRouterTest(unittest.TestCase):
    """Проход в режиме контейнера: файлы маршрутизатора, адрес готовности после правил, страж входа до ворот."""

    def setUp(self):
        os.makedirs(engine_common.RUN_DIR, exist_ok=True)
        p = mock.patch.object(config, "DRY_RUN", False)
        p.start()
        self.addCleanup(p.stop)
        self.srv = FakeSrv()
        self.t = FakeRouter(self.srv)
        self.e = eng()
        self.e.build_ruleset = mock.Mock(side_effect=lambda t, st, *a, iface=None, **k: f"RULES {iface or t.iface}\n")

    def test_hold_files_go_to_the_router(self):
        self.e._save_hold(self.t, st())
        f = self.t.files
        self.assertEqual(f[routernet.ROUTER_HOLD], f"RULES {routernet.LINK_TOKEN}\n")
        self.assertIn(routernet.LINK_TOKEN, f[routernet.ROUTER_HOLD6])
        self.assertEqual(f[routernet.ROUTER_ROUTES], f"10.8.1.0/24 {LAY['awg']}\n")
        self.assertFalse([p for p in self.srv.files if "hold" in p])    # во входе правил «до панели» нет

    def test_restore_keeps_direct(self):
        self.e._save_hold(self.t, st(on_stop="restore"))
        hold = self.t.files[routernet.ROUTER_HOLD]
        self.assertIn("masquerade", hold)
        self.assertNotIn("RULES", hold)

    def test_ready_only_after_rules(self):
        self.e._router_ready(self.t)
        batch = [c for c in self.t.calls if c[:3] == ["ip", "-force", "-batch"]][0][-1]
        self.assertIn(f"addr add {LAY['ready']}/28 dev eth1", batch)
        self.assertIn(f"route replace 10.8.1.0/24 via {LAY['awg']} dev eth1", batch)
        self.assertLess(batch.index("route replace"), batch.index("addr add"))
        self.assertIn(["ip", "neigh", "flush", "to", LAY["ready"]], self.srv.calls)

    def test_ready_already_there(self):
        self.t.ready = True
        self.e._router_ready(self.t)
        batch = [c for c in self.t.calls if c[:3] == ["ip", "-force", "-batch"]][0][-1]
        self.assertNotIn("addr add", batch)

    def test_no_ready_when_the_rules_failed(self):
        """Новая сеть маршрутизатора: правила до туннелей не встали — адреса готовности нет (трафику некуда идти)."""
        e = self.e
        e._holding = None
        e.build_ruleset = mock.Mock(return_value="x")
        self.t.ns = mock.Mock(side_effect=lambda cmd, **kw: (_ for _ in ()).throw(system.SysError("nft"))
                              if cmd[:2] == ["nft", "-f"] else cp())
        e._close_forward = mock.Mock()
        self.assertFalse(e._hold_rules(self.t, st()))
        e._close_forward.assert_called_once()

    def test_reconcile_ready_after_hold(self):
        src = read("app", "engine", "__init__.py")
        self.assertIn("if self._hold_rules(t, st):\n                    self._router_ready(t)", src)
        i = src.index("self._save_hold(t, st)\n            try:\n                self._router_ready(t)")
        self.assertGreater(i, src.index('self._put_rules(t, st, path, text)'))

    def test_dns_and_listen_on_the_router(self):
        self.assertEqual(self.e.dns_redirect(self.t, st(panel_dns=True)), LAY["router"])
        self.assertIsNone(self.e.dns_redirect(self.t, st()))
        self.assertEqual(self.e.tunnel_addr(self.t), (LAY["router"], "10.8.1.0/24"))
        self.assertEqual(Engine.link_info(self.t), {"subnets": ["10.8.1.0/24"], "net": LAY["subnet"]})
        self.assertIsNone(Engine.link_info(system.HostTarget("awg0")))

    # --- страж
    def gate(self):
        g = mock.patch.object(system, "gate_open")
        m = g.start()
        self.addCleanup(g.stop)
        return m

    def test_app_container_guard_before_the_gate(self):
        order = []
        g = self.gate()
        g.side_effect = lambda *a, **k: order.append("gate")
        self.srv.ns = mock.Mock(side_effect=lambda cmd, **kw: (order.append(" ".join(cmd[:2])), FakeSrv.ns(self.srv, cmd, **kw))[1])
        self.e._sync_guard(self.t, st())
        self.assertIn("nft -f", order)
        self.assertLess(order.index("nft -f"), order.index("gate"))
        self.assertFalse([p for p in self.srv.files if "guard" in p])     # не свой контейнер: файла нет, ставит панель

    def test_guard_text_live(self):
        self.gate()
        self.e._sync_guard(self.t, st())
        nft = [c for c in self.srv.calls if c[:2] == ["nft", "-f"] and c[2].endswith("guard.nft")][0][-1]
        self.assertIn('iifname "awg0" oifname "eth1" rt ip nexthop 10.255.255.254 accept', nft)
        self.assertIn("172.29.172.254", nft)            # приложение: DNS приложения — напрямую, только порт 53
        batch = [c for c in self.srv.calls if c[:3] == ["ip", "-force", "-batch"]][0][-1]
        self.assertIn("rule add pref 7000 from 10.8.1.0/24 iif awg0 lookup 7000", batch)
        self.assertIn(["sysctl", "-qw", "net.ipv4.conf.all.rp_filter=2"], [c[:3] for c in self.srv.calls])

    def test_own_container_gets_the_file(self):
        self.gate()
        self.srv._own = True
        self.e._sync_guard(self.t, st(panel_dns=True))
        f = self.srv.files["/opt/amnezia/awg/awgr-guard-awg0.nft"]
        self.assertIn(routernet.LINK_TOKEN, f)
        self.assertIn(f"dnat to {LAY['router']}:53", f)
        self.assertNotIn("172.29.172.254", f)           # свой контейнер не в сети AmneziaDNS
        self.assertIn("/opt/amnezia/awg/awgr-guard6-awg0.nft", self.srv.files)

    def test_own_container_no_app_dns(self):
        self.gate()
        self.srv._own = True
        self.e._sync_guard(self.t, st())
        self.assertNotIn("172.29.172.254", self.srv.files["/opt/amnezia/awg/awgr-guard-awg0.nft"])

    def test_same_input_same_guard_is_left(self):
        g = self.gate()
        self.e._sync_guard(self.t, st())
        n = len(self.srv.calls)
        self.e._sync_guard(self.t, st())
        # каждый проход — взгляд на адрес связи (пара veth могла смениться) и на сам страж (проверка Ф, Ф1-05): ничего не
        # ставится заново
        self.assertEqual(self.srv.calls[n:], [["ip", "-j", "-4", "addr"], ["nft", "list", "table", "ip", "awgr_guard"],
                                              ["ip", "rule", "list", "pref", "7000"],
                                              ["ip", "route", "show", "table", "7000"],
                                              ["ip", "rule", "list", "pref", "6999"],       # DNS приложения
                                              ["ip", "rule", "list", "pref", "6992"]])      # клиенты друг к другу
        self.assertEqual(g.call_count, 1)

    def test_new_link_interface_gets_the_guard_again(self):
        """Запасной способ: пару veth панель кладёт заново с тем же именем, маршруты стража на прежней пропали вместе с
        ней — страж и его маршруты снова, хотя вход тот же."""
        self.gate()
        self.e._sync_guard(self.t, st())
        n = len(self.srv.calls)
        self.srv.ifindex = 99
        self.e._sync_guard(self.t, st())
        self.assertTrue([c for c in self.srv.calls[n:] if c[:3] == ["ip", "-force", "-batch"]])

    def test_guard_file_for_our_container_without_one(self):
        """Свой контейнер 1.27.0 без файла стража (новая установка, пересоздан с новым образом): файл пишет панель — иначе
        после перезагрузки start.sh пошёл бы старой веткой, своим NAT мимо маршрутизатора."""
        self.gate()
        self.srv._own = None
        self.srv.files["/opt/amnezia/start.sh"] = read("awg-server", "start.sh")
        self.assertFalse(self.srv.sets_own_rules())
        self.e._sync_guard(self.t, st())
        self.assertIn("/opt/amnezia/awg/awgr-guard-awg0.nft", self.srv.files)

    def test_app_container_gets_no_guard_file(self):
        self.gate()
        self.srv._own = None
        self.srv.files["/opt/amnezia/start.sh"] = "#!/bin/bash\nawg-quick up /opt/amnezia/awg/awg0.conf\n"
        self.e._sync_guard(self.t, st())
        self.assertNotIn("/opt/amnezia/awg/awgr-guard-awg0.nft", self.srv.files)
        self.assertTrue([c for c in self.srv.calls if c[:2] == ["nft", "-f"]])      # а в сеть — ставит

    def test_new_input_router_forgets_its_hardware_address(self):
        self.gate()
        self.e._sync_guard(self.t, st())
        self.assertIn(["ip", "neigh", "flush", "to", LAY["awg"]], self.t.calls)

    def test_restarted_input_gets_it_again_and_is_cleaned(self):
        self.gate()
        self.e._sync_guard(self.t, st())
        srv2 = FakeSrv(pid=12, started="s2")
        t2 = FakeRouter(srv2)
        self.e._sync_guard(t2, st())
        self.assertTrue([c for c in srv2.calls if c[:2] == ["nft", "-f"]])
        self.assertIn(["nft", "delete", "table", "ip", "awgr"], srv2.calls)       # прежние правила панели во входе
        self.assertIn(["nft", "delete", "table", "ip6", "awgr6"], srv2.calls)

    def test_failed_guard_keeps_the_gate_closed(self):
        g = self.gate()
        self.srv.fail_nft = True
        self.e._sync_guard(self.t, st())
        g.assert_not_called()
        self.assertIsNone(getattr(self.e, "_guard_key", None))

    def test_input_without_link_is_closed(self):
        self.gate()
        self.srv.link_if = None
        self.e._sync_guard(self.t, st())
        nft = [c for c in self.srv.calls if c[:2] == ["nft", "-f"] and c[2].endswith("guard.nft")][0][-1]
        self.assertIn('oifname "awgr-nolink"', nft)
        self.assertIn('iifname "awg0" reject', nft)
        self.assertFalse([c for c in self.srv.calls if c[:3] == ["ip", "-force", "-batch"]])

    def test_dns_on_changes_the_guard(self):
        self.gate()
        self.e._sync_guard(self.t, st())
        n = len(self.srv.calls)
        self.e._sync_guard(self.t, st(panel_dns=True))
        self.assertGreater(len(self.srv.calls), n)

    def test_host_only_opens_the_gate(self):
        g = self.gate()
        self.e._sync_guard(system.HostTarget("awg0"), st())
        g.assert_called_once()

    def test_reconcile_guard_after_fresh_rules(self):
        src = read("app", "engine", "__init__.py")
        self.assertLess(src.index("if self._hold_rules(t, st):"), src.index("self._sync_guard(t, st)"))
        self.assertNotIn("system.gate_open()          # контейнер приложения", src)

    def test_teardown_restores_direct_in_the_router(self):
        src = read("app", "engine", "__init__.py")
        self.assertIn("routernet.restore_ruleset(t.iface)", src)

    def test_clients_from_the_input(self):
        """Клиенты, их конфиг и живые данные — с сервера (входа), а не маршрутизатора."""
        self.srv.dump = mock.Mock(return_value={})
        m = users.ServerManager.__new__(users.ServerManager)
        m.e = mock.Mock()
        m.e.store.peek = lambda fn: fn({})
        self.assertEqual(m.list_clients(self.t), [])
        self.srv.dump.assert_called_once()
        self.assertEqual(m.load(self.t)[0].port, 51820)


class ScriptsTest(unittest.TestCase):
    """router.sh и start.sh входа с поддельными ip, nft, awg-quick: порядок «правила → маршруты → адрес готовности»,
    «страж → сервер»."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.bin = os.path.join(self.d, "bin")
        os.makedirs(self.bin)
        self.log = os.path.join(self.d, "log")
        fakes = {
            "ip": 'if [ "$1 $2 $3" = "-o -4 addr" ]; then printf "%s\\n" "$FAKE_ADDRS"; else echo "ip $*" >> "$LOG"; fi',
            "nft": 'if [ "$1 $2" = "-f -" ]; then cat > "$LOG.in"; echo "nft-stdin" >> "$LOG"; cat "$LOG.in" >> "$LOG"; '
                   '[ -n "$NFT_REFUSE" ] && grep -q -- "$NFT_REFUSE" "$LOG.in" && exit 1; '
                   'else echo "nft $*" >> "$LOG"; [ -f "$2" ] && cat "$2" >> "$LOG"; fi; exit "${NFT_RC:-0}"',
            "awg-quick": 'echo "awg-quick $*" >> "$LOG"',
            "arping": 'echo "arping $*" >> "$LOG"',
            "iptables": 'echo "iptables $*" >> "$LOG"',
            "tail": "exit 0",
        }
        for n, body in fakes.items():
            with open(os.path.join(self.bin, n), "w") as f:
                f.write("#!/bin/sh\n" + body + "\n")
            os.chmod(os.path.join(self.bin, n), 0o755)

    def run_sh(self, script, **env):
        e = {"PATH": f"{self.bin}:/usr/bin:/bin", "LOG": self.log, **env}
        subprocess.run(["bash", os.path.join(ROOT, "awg-server", script)], env=e, check=True, timeout=30,
                       capture_output=True)
        try:
            with open(self.log) as f:
                return f.read()
        except FileNotFoundError:
            return ""

    def router(self, hold=True, rc="0"):
        r = os.path.join(self.d, "awgr")
        os.makedirs(r, exist_ok=True)
        if hold:
            with open(os.path.join(r, "awgr-hold.nft"), "w") as f:
                f.write('table ip awgr {\n\tiifname "@LINK@" drop\n}\n')
        with open(os.path.join(r, "routes"), "w") as f:
            f.write(routernet.routes_text([("10.8.1.0/24", "10.255.255.243", 1420), ("10.8.2.0/24", "10.255.255.244", None)]))
        return self.run_sh("router.sh", AWGR_DIR=r, AWGR_LINK_IP="10.255.255.242", AWGR_READY_IP="10.255.255.254",
                           AWGR_LINK_PREFIX="28", NFT_RC=rc,
                           FAKE_ADDRS="1: lo    inet 127.0.0.1/8 scope host lo\n"
                                      "7: eth2    inet 10.255.255.242/28 brd 10.255.255.255 scope global eth2")

    def test_router_rules_then_routes_then_ready(self):
        log = self.router()
        self.assertIn('iifname "eth2" drop', log)                   # имя связи подставлено по адресу
        self.assertNotIn("@LINK@", log)
        i_rules, i_route = log.index('iifname "eth2" drop'), log.index("ip route replace 10.8.1.0/24 via 10.255.255.243 dev eth2 mtu lock 1420\n")
        self.assertIn("ip route replace 10.8.2.0/24 via 10.255.255.244 dev eth2\n", log)      # размер не прочитался — без него
        i_ready = log.index("ip addr add 10.255.255.254/28 dev eth2")
        self.assertLess(i_rules, i_route)
        self.assertLess(i_route, i_ready)

    def test_router_without_rules_has_no_ready(self):
        self.assertNotIn("addr add", self.router(hold=False))

    def test_router_failed_rules_have_no_ready(self):
        self.assertNotIn("addr add", self.router(rc="1"))

    def input_dir(self, guard=True, hold=False):
        a = os.path.join(self.d, "awg")
        os.makedirs(a, exist_ok=True)
        with open(os.path.join(a, "awg0.conf"), "w") as f:
            f.write(CONF)
        if guard:
            with open(os.path.join(a, "awgr-guard-awg0.nft"), "w") as f:
                f.write(routernet.guard_ruleset("awg0", LAY, "10.8.1.0/24"))
        if hold:
            with open(os.path.join(a, "awgr-hold-awg0.nft"), "w") as f:
                f.write("table ip awgr {}\n")
        return a

    def test_input_guard_before_the_server(self):
        log = self.run_sh("start.sh", AWGR_AWG_DIR=self.input_dir(),
                          FAKE_ADDRS="9: eth1    inet 10.255.255.243/28 brd 10.255.255.255 scope global eth1")
        self.assertIn('oifname "eth1" rt ip nexthop 10.255.255.254 accept', log)
        i_guard = log.index("nexthop 10.255.255.254")
        i_rule = log.index("ip rule add pref 7000 from 10.8.1.0/24 iif awg0 lookup 7000")
        i_up = log.index("awg-quick up")
        self.assertLess(i_guard, i_up)
        self.assertLess(i_rule, i_up)
        self.assertIn("ip route replace default via 10.255.255.254 dev eth1 onlink table 7000", log)
        self.assertNotIn("iptables", log)                            # NAT и пересылка — у маршрутизатора

    def test_input_without_link_is_closed(self):
        log = self.run_sh("start.sh", AWGR_AWG_DIR=self.input_dir(), FAKE_ADDRS="9: eth0    inet 172.18.0.2/16 scope global eth0")
        self.assertIn('iifname "awg0" reject with icmp type admin-prohibited', log)
        self.assertNotIn("nexthop", log)
        self.assertNotIn("ip rule add", log)
        self.assertLess(log.index("reject"), log.index("awg-quick up"))
        # закрытый страж — слово в слово тот, что знает панель: под другим именем таблицы его не убрал бы никто (Я13б.15)
        self.assertIn("nft-stdin\n" + routernet.closed_ruleset("awg0"), log)

    def test_input_real_guard_refused_is_closed(self):
        """Связь есть, а настоящий страж ядро не взяло: сервер — только за закрытым (Я13б.15)."""
        log = self.run_sh("start.sh", AWGR_AWG_DIR=self.input_dir(), NFT_REFUSE="nexthop",
                          FAKE_ADDRS="9: eth1    inet 10.255.255.243/28 brd 10.255.255.255 scope global eth1")
        self.assertIn(routernet.closed_ruleset("awg0"), log)
        self.assertLess(log.index(routernet.closed_ruleset("awg0")), log.index("awg-quick up"))

    def test_input_without_guard_file_as_before(self):
        log = self.run_sh("start.sh", AWGR_AWG_DIR=self.input_dir(guard=False, hold=True),
                          FAKE_ADDRS="9: eth0    inet 172.18.0.2/16 scope global eth0")
        self.assertLess(log.index("awgr-hold-awg0.nft"), log.index("awg-quick up"))
        self.assertIn("iptables -t nat -A POSTROUTING", log)

    def test_guard_marks_own_container(self):
        sh = read("awg-server", "start.sh")
        self.assertIn("awgr-guard", sh)                              # ContainerTarget.sets_own_rules
        # один образ на всё (этап 2.5): router.sh — в образе панели, рядом со start.sh
        df = read("Dockerfile")
        self.assertIn("COPY awg-server/start.sh awg-server/router.sh /opt/amnezia/", df)


if __name__ == "__main__":
    unittest.main()

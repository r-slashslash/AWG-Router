"""1.27.0, исправления по проверке Ф (этап 2.1, режим контейнера): каждое — тестом, который краснеет на прежнем коде
(проверено ломкой: скрипт поломок вне репозитория)."""
import json
import os
import shutil
import socket
import struct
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

from app import config, ctflush, routernet, system  # noqa: E402
from app.engine import common as engine_common  # noqa: E402
from app.web import HTTPError  # noqa: E402
import test_v127_router as tr  # noqa: E402
from test_v127_router import FakeRouter, FakeSrv, cp, eng, read, st  # noqa: E402

ROOT_NFT = os.geteuid() == 0 and shutil.which("nft") and shutil.which("unshare")

ROUTER_INFO = {"NetworkSettings": {"Networks": {
    "bridge": {"NetworkID": "n-bridge"}, "zz-awgr-out-1": {"NetworkID": "n-out1"}, config.LINK_NAME: {"NetworkID": "n-link"}}}}
NETS = {
    "n-bridge": {"Id": "b" * 64, "Driver": "bridge", "Options": {"com.docker.network.bridge.name": "docker0"}},
    "n-out1": {"Id": "0123456789abcdef" * 4, "Driver": "bridge", "Options": {}},
    "n-link": {"Id": "c" * 64, "Driver": "macvlan", "Options": {}},
}


def fake_docker_get(path):
    if path.startswith("/networks/"):
        return NETS.get(path.split("/")[2])
    if path == f"/containers/{config.ROUTER_NAME}/json":
        return ROUTER_INFO
    return None


# ------------------------------------------------------------------------------------------- Ф1-02: защита хоста
class OutGuardTest(unittest.TestCase):
    """Ф1-02: пакет с адресом клиента из мостов Docker маршрутизатора наружу — отказ на самом хосте (окно Docker до 28:
    прежний адрес оборудования, маршрутизатор пересылает до своих правил)."""

    def test_bridges_of_the_router(self):
        with mock.patch.object(system, "docker_get", side_effect=fake_docker_get):
            self.assertEqual(routernet.bridges_of(ROUTER_INFO), ["br-0123456789ab", "docker0"])    # связь — не мост

    def test_ruleset(self):
        r = routernet.outguard_ruleset(["10.8.1.0/24"], ["docker0", "br-0123456789ab"])
        self.assertIn("hook forward", r)
        self.assertIn('iifname { "br-0123456789ab", "docker0" } oifname != { "br-0123456789ab", "docker0" } '
                      'ip saddr { 10.8.1.0/24 } counter drop', r)
        self.assertIn(f"delete table inet {routernet.OUT_TABLE}", r)            # повторное применение — заново

    def test_odd_names_are_left_out(self):
        r = routernet.outguard_ruleset(["10.8.1.0/24"], ["docker0", 'x" ; flush ruleset ; "'])
        self.assertNotIn("flush", r)

    @unittest.skipUnless(ROOT_NFT, "nft -c от root")
    def test_kernel_accepts(self):
        p = subprocess.run(["unshare", "-rn", "nft", "-c", "-f", "-"], text=True, capture_output=True,
                           input=routernet.outguard_ruleset(["10.8.1.0/24", "10.9.0.0/24"], ["docker0", "br-0123456789ab"]))
        self.assertEqual(p.returncode, 0, p.stderr[-400:])

    def engine_pass(self, present=True):
        os.makedirs(engine_common.RUN_DIR, exist_ok=True)
        e, srv = eng(), FakeSrv()
        t = FakeRouter(srv)
        calls = []

        def host(args, text=None, check=False):
            calls.append((args, text))
            return cp(rc=0 if present or args[0] != "list" else 1)
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(system, "docker_get", side_effect=fake_docker_get), \
                mock.patch.object(routernet, "_host_nft", side_effect=host):
            e._sync_outguard(t)
            e._sync_outguard(t)
        return calls

    def test_engine_applies_once(self):
        calls = self.engine_pass()
        applied = [c for c in calls if c[0][0] == "-f"]
        self.assertEqual(len(applied), 1)
        self.assertIn("ip saddr { 10.8.1.0/24 }", applied[0][1])

    def test_engine_puts_it_back(self):
        """Таблицу сбросили (`nft flush ruleset`, служба nftables) — следующий проход ставит её снова."""
        applied = [c for c in self.engine_pass(present=False) if c[0][0] == "-f"]
        self.assertEqual(len(applied), 2)

    def test_host_mode_none(self):
        e = eng()
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(routernet, "_host_nft") as h:
            e._sync_outguard(mock.Mock(kind="host"))
        h.assert_not_called()

    def test_reconcile_every_pass(self):
        src = read("app", "engine", "__init__.py")
        i_guard, i_out = src.index("self._sync_guard(t, st)"), src.index("self._sync_outguard(t)")
        self.assertLess(i_guard, i_out)

    def test_dismantle_takes_it_away(self):
        """Откат, удаление, режим хоста: без маршрутизатора таблица хоста ни к чему (вход снова делает NAT сам)."""
        with mock.patch.object(system, "docker_get", return_value=None), mock.patch.object(system, "docker_api"), \
                mock.patch.object(system, "gate_open"), mock.patch.object(routernet, "outguard_drop") as d:
            routernet.dismantle(None, None)
        d.assert_called_once()

    def test_installer_without_the_panel_image_too(self):
        src = read("install.sh")
        body = src[src.index("router_down() {"):]
        body = body[:body.index("\n}\n")]
        self.assertIn(f"nft delete table inet {routernet.OUT_TABLE}", body)


# ------------------------------------------------------------------------------- Ф1-02: соединения без подмены
def ct_payload(src, dst, rsrc, rdst):
    def nla(typ, data):
        return struct.pack("=HH", 4 + len(data), typ) + data + b"\0" * ((4 - len(data) % 4) % 4)

    def tup(a, b):
        ip = nla(ctflush.CTA_IP_V4_SRC, socket.inet_aton(a)) + nla(ctflush.CTA_IP_V4_DST, socket.inet_aton(b))
        proto = nla(ctflush.CTA_PROTO_NUM, bytes([17])) + nla(ctflush.CTA_PROTO_DST_PORT, struct.pack("!H", 443))
        return nla(ctflush.CTA_TUPLE_IP | ctflush.NLA_F_NESTED, ip) + nla(ctflush.CTA_TUPLE_PROTO | ctflush.NLA_F_NESTED, proto)
    return nla(ctflush.CTA_TUPLE_ORIG | ctflush.NLA_F_NESTED, tup(src, dst)) + \
        nla(ctflush.CTA_TUPLE_REPLY | ctflush.NLA_F_NESTED, tup(rsrc, rdst))


class UnnattedTest(unittest.TestCase):
    """Ф1-02: в новом маршрутизаторе — только записи без подмены адреса (ответ — на сам адрес клиента)."""

    def test_reply_address(self):
        e = ctflush.entry(ct_payload("10.8.1.2", "203.0.113.80", "203.0.113.80", "10.8.1.2"))
        self.assertEqual(e["rdst"], "10.8.1.2")
        n = ctflush.entry(ct_payload("10.8.1.2", "203.0.113.81", "203.0.113.81", "172.17.0.2"))
        self.assertEqual(n["rdst"], "172.17.0.2")
        self.assertEqual(ctflush.unnatted([e, n]), [e])

    def test_job(self):
        t = FakeRouter(FakeSrv())
        routernet.flush_unnatted(t, "10.8.1.0/24")
        call = t.calls[-1]
        self.assertTrue(call[-1].endswith("ctflush.py"))
        # и что именно просили: только эта подсеть и только записи без подмены (Я13б.15)
        t.ns = mock.Mock()
        routernet.flush_unnatted(t, "10.8.1.0/24")
        self.assertEqual(json.loads(t.ns.call_args[1]["input"]), {"subnets": ["10.8.1.0/24"], "nonat": True})


class RouterNewTest(unittest.TestCase):
    """Ф1-02: первый проход по новому маршрутизатору (после правил «до панели», до туннелей) сбрасывает записи без
    подмены; перезапуск самой панели (тот же маршрутизатор) — нет: туннели выходов в нём не трогать."""

    def setUp(self):
        self.data = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.data)
        for p in (mock.patch.object(config, "DATA_DIR", self.data), mock.patch.object(config, "DRY_RUN", False)):
            p.start()
            self.addCleanup(p.stop)

    def run_new(self, started):
        e, t = eng(), FakeRouter(FakeSrv(), started=started)
        with mock.patch.object(routernet, "flush_unnatted") as f:
            e._router_new(t)
        return f

    def test_new_router(self):
        self.run_new("r1").assert_called_once()

    def test_same_router_after_a_panel_restart(self):
        self.run_new("r1")
        self.run_new("r1").assert_not_called()
        self.run_new("r2").assert_called_once()          # маршрутизатор перезапущен

    def test_after_hold_rules_before_tunnels(self):
        src = read("app", "engine", "__init__.py")
        i_hold = src.index("if self._hold_rules(t, st):")
        self.assertLess(i_hold, src.index("self._router_new(t)"))
        self.assertLess(src.index("self._router_new(t)"), src.index("self._sync_guard(t, st)"))


# ----------------------------------------------------------------------------- Ф1-02: новый адрес оборудования связи
class RouterMacTest(unittest.TestCase):
    """Ф1-02: router.sh первым делом даёт связи случайный адрес оборудования (Docker до 28 выводит его из IP: вход, который
    его помнит, слал трафик клиентов маршрутизатору ещё до его правил)."""

    def setUp(self):
        self.s = tr.ScriptsTest("test_router_without_rules_has_no_ready")     # поддельные ip, nft — как там
        self.s.setUp()
        self.addCleanup(self.s.doCleanups)
        self.router = self.s.router

    def test_new_mac_before_the_rules(self):
        log = self.router()
        i_mac = log.index("ip link set dev eth2 address 02:")
        self.assertLess(i_mac, log.index('iifname "eth2" drop'))
        mac = log[i_mac:].split()[6]
        self.assertRegex(mac, r"\A02(:[0-9a-f]{2}){5}\Z")
        self.assertNotEqual(mac, self.router().split("address ")[-1].split()[0])     # каждый запуск — свой


# --------------------------------------------------------------------- Ф1-01: нет дороги в маршрутизатор — вход закрыт
class ClosedInputTest(unittest.TestCase):
    """Ф1-01: контейнер, поставленный не панелью, панель запускает только при работающем маршрутизаторе; вход работает, а
    маршрутизатор или страж не встали — во входе закрытый страж (иначе через 30 с ворот клиенты шли бы его NAT мимо)."""

    def test_no_router_no_start(self):
        info = {"State": {"Running": False, "Status": "exited"}, "HostConfig": {"PortBindings": {"4711/udp": [{"HostPort": "4711"}]}}}

        def no_router():
            raise system.SysError("no router image")
        with mock.patch.object(system, "_app_saved", return_value={"amnezia-awg2": "always"}), \
                mock.patch.object(system, "docker_get", return_value=info), \
                mock.patch.object(system, "_stopped_by_hand", return_value=False), \
                mock.patch.object(system, "docker_api") as api, mock.patch.object(system, "gate_close") as gc, \
                mock.patch.dict(system._app_kicked, clear=True):
            with self.assertRaises(system.SysError):
                system.start_app_container(ready=no_router)
        api.assert_not_called()
        gc.assert_not_called()

    def test_discover_asks_for_the_router_first(self):
        src = read("app", "system.py")
        body = src[src.index("def discover(awg_on: bool = True, missing_ok"):src.index("def _router_up() -> dict:")]
        self.assertIn("start_app_container(ready=_router_up)", body)

    def test_router_up_makes_link_and_router(self):
        with mock.patch.object(routernet, "ensure_link", return_value=dict(tr.LAY)) as el, \
                mock.patch.object(routernet, "ensure_router", return_value={"State": {"Running": True}}) as er:
            system._router_up()
        el.assert_called_once()
        er.assert_called_once()
        with mock.patch.object(routernet, "ensure_link", side_effect=system.SysError("x")), self.assertRaises(system.SysError):
            system._router_up()

    def test_router_fails_after_the_start(self):
        srv = FakeSrv()
        with mock.patch.object(config, "AWG_MODE", "container"), mock.patch.object(system, "start_app_container"), \
                mock.patch.object(system, "find_amnezia_container", return_value="amnezia-awg2"), \
                mock.patch.object(system, "_port_mark_done"), mock.patch.object(system, "_container_target", return_value=srv), \
                mock.patch.object(system, "router_target", side_effect=system.SysError("sys.router_no_image")):
            with self.assertRaises(system.SysError):
                system.discover()
        closed = [c for c in srv.calls if c[:3] == ["nft", "-f", "-"]]
        self.assertTrue(closed)
        self.assertIn('iifname "awg0" reject', closed[0][-1])

    def test_a_standing_guard_is_left(self):
        srv = FakeSrv()
        srv.tables[tr.GUARD] = ""
        self.assertFalse(routernet.close_input(srv))
        self.assertFalse([c for c in srv.calls if c[:2] == ["nft", "-f"]])

    @unittest.skipUnless(ROOT_NFT, "nft -c от root")
    def test_kernel_accepts(self):
        p = subprocess.run(["unshare", "-rn", "nft", "-c", "-f", "-"], text=True, capture_output=True,
                           input=routernet.closed_ruleset("awg0"))
        self.assertEqual(p.returncode, 0, p.stderr[-400:])


class GuardEngineTest(unittest.TestCase):
    """Страж в проходе панели: не встал — закрытый (Ф1-01); по факту, а не по памяти (Ф1-05, Ф1-06); записи соединений —
    только при первом страже (Ф1-03)."""

    def setUp(self):
        os.makedirs(engine_common.RUN_DIR, exist_ok=True)
        for p in (mock.patch.object(config, "DRY_RUN", False), mock.patch.object(system, "gate_open")):
            self.gate = p.start()
            self.addCleanup(p.stop)
        self.srv = FakeSrv()
        self.t = FakeRouter(self.srv)
        self.e = eng()

    def closed(self, srv=None):
        return [c for c in (srv or self.srv).calls if c[:3] == ["nft", "-f", "-"] and "reject" in c[-1]]

    def test_failed_guard_closes_the_input(self):
        self.srv.fail_nft = True
        self.e._sync_guard(self.t, st())
        self.assertTrue(self.closed())
        self.gate.assert_not_called()

    def test_no_subnet_closes_the_input(self):
        self.srv.files[self.srv.conf_path] = "[Interface]\nListenPort = 51820\nPrivateKey = x\n"
        self.e._sync_guard(self.t, st())
        self.assertTrue(self.closed())
        self.gate.assert_not_called()

    def test_ipv6_of_clients_is_closed_too(self):
        """Я1б.16: IPv6 клиентов входа — отказ (свой start.sh ставит его сам, а у контейнера не панелью — только проход); ядро без
        IPv6 или sysctl отказало — страж всё равно стоит и порт открывается."""
        self.e._sync_guard(self.t, st())
        self.assertIn('iifname "awg0" reject', self.srv.tables[f"ip6 {routernet.GUARD_TABLE}6"])
        for refused in ("/guard6.nft", "sysctl", "ip -force -batch"):
            self.setUp()
            self.srv.net.fail = [(refused, 1)]
            self.e._sync_guard(self.t, st())
            self.assertIn("rt ip nexthop", self.srv.guard, refused)
            self.gate.assert_called()

    def test_table_gone_is_put_back(self):
        """Ф1-05: таблицу стража убрала чужая программа — следующий проход ставит её снова."""
        self.e._sync_guard(self.t, st())
        del self.srv.tables[tr.GUARD]
        n = len(self.srv.calls)
        self.e._sync_guard(self.t, st())
        self.assertTrue([c for c in self.srv.calls[n:] if c[:2] == ["nft", "-f"] and c[2].endswith("guard.nft")])
        self.assertIn(tr.GUARD, self.srv.tables)

    def test_route_rule_gone_is_put_back(self):
        self.e._sync_guard(self.t, st())
        del self.srv.rules[routernet.GUARD_RT]
        self.e._sync_guard(self.t, st())
        self.assertIn(routernet.GUARD_RT, self.srv.rules)

    def test_own_file_gone_is_written_again(self):
        """Ф1-06: файл стража своего контейнера удалили — следующий проход пишет его снова (иначе start.sh после
        перезапуска контейнера шёл бы своим NAT мимо маршрутизатора)."""
        self.srv._own = True
        path = "/opt/amnezia/awg/awgr-guard-awg0.nft"
        self.e._sync_guard(self.t, st())
        self.assertIn(path, self.srv.files)
        del self.srv.files[path]
        self.e._sync_guard(self.t, st())
        self.assertIn(path, self.srv.files)

    def flushed(self, engine, t):
        with mock.patch.object(routernet, "flush_clients") as f:
            engine._sync_guard(t, st())
        return f.called

    def test_records_dropped_on_the_move(self):
        """Ф1-03: стража во входе не было (переезд с 1.26.0) — записи соединений клиентов прочь."""
        self.assertTrue(self.flushed(self.e, self.t))

    def test_records_kept_on_a_panel_restart(self):
        """Ф1-03: перезапуск панели (новый Engine, страж во входе стоит) — записи не трогать: соединения, где следующим
        говорит сервер, иначе вставали."""
        self.e._sync_guard(self.t, st())
        self.assertFalse(self.flushed(eng(), FakeRouter(self.srv)))


# --------------------------------------------------------------------------------- Ф1б-01, Ф1б-02: связь и маршруты
class LinkProbeTest(unittest.TestCase):
    """Ф1б-01: одна неудача проверки macvlan — не повод ломать работающую связь (обрыв у всех, пара veth до следующего
    запуска панели)."""

    def setUp(self):
        routernet._probe.clear()
        self.addCleanup(routernet._probe.clear)

    def test_second_try_counts(self):
        n = {"i": 0}

        def run(cmd, input=None, timeout=30, check=True):
            if "type" in cmd and "macvlan" in cmd:
                n["i"] += 1
                return cp(rc=0 if n["i"] == 2 else 1)
            return cp()
        with mock.patch.object(system, "run", side_effect=run), mock.patch("time.sleep"):
            self.assertTrue(routernet.macvlan_ok())

    def test_working_link_network_stays(self):
        info = {"Driver": "macvlan", "Internal": True, "Labels": {"awg-router": "link"}, "Containers": {"r": {}, "i": {}},
                "IPAM": {"Config": [{"Subnet": "10.255.255.240/28", "AuxiliaryAddresses": {"ready": "10.255.255.254"}}]}}
        api = mock.Mock(return_value={})
        data = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, data)
        with mock.patch.object(routernet, "_probe_once", return_value=False), mock.patch("time.sleep"), \
                mock.patch.object(routernet, "LINK_MARK", os.path.join(data, "link.json")), \
                mock.patch.object(system, "docker_get", return_value=info), mock.patch.object(system, "docker_api", api):
            lay = routernet.ensure_link()
        self.assertEqual(lay["driver"], "macvlan")
        api.assert_not_called()                     # сеть связи не удалена

    def test_answer_given_from_outside_is_taken(self):
        """Ответ без своей попытки (сетевой тест перехода на пару veth задаёт его прямо) — как есть: переход идёт."""
        info = {"Driver": "macvlan", "Internal": True, "Containers": {"r": {}},
                "IPAM": {"Config": [{"Subnet": "10.255.255.240/28", "AuxiliaryAddresses": {"ready": "10.255.255.254"}}]}}
        routernet._probe.update(ok=True, failed=False)      # своя попытка удалась (как в сетевом тесте)…
        routernet._probe["ok"] = False                       # …а ответ задали снаружи
        data = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, data)
        with mock.patch.object(routernet, "LINK_MARK", os.path.join(data, "link.json")), \
                mock.patch.object(system, "docker_get", return_value=info), \
                mock.patch.object(system, "docker_api", return_value={}), \
                mock.patch.object(system, "docker_nets", return_value=([], [])):
            self.assertEqual(routernet.ensure_link()["driver"], "veth")


class StaleRouteTest(unittest.TestCase):
    """Ф1б-02: подсеть клиентов сменили — маршрут маршрутизатора к прежней убирается сразу, а не при его перезапуске."""

    def test_old_subnet_route_goes(self):
        os.makedirs(engine_common.RUN_DIR, exist_ok=True)
        t = FakeRouter(FakeSrv())
        routes = json.dumps([{"dst": "10.8.1.0/24", "gateway": tr.LAY["awg"]}, {"dst": "10.9.7.0/24", "gateway": tr.LAY["awg"]}])
        plain = t.ns

        def ns(cmd, **kw):
            if cmd[:6] == ["ip", "-j", "-4", "route", "show", "via"]:
                t.calls.append(list(cmd))
                return cp(routes)
            return plain(cmd, **kw)
        t.ns = ns
        with mock.patch.object(config, "DRY_RUN", False):
            eng()._router_ready(t)
        batch = [c for c in t.calls if c[:3] == ["ip", "-force", "-batch"]][0][-1]
        self.assertIn(f"route del 10.9.7.0/24 via {tr.LAY['awg']} dev eth1", batch)
        self.assertNotIn("route del 10.8.1.0/24", batch)


# -------------------------------------------------------------------- Ф2-01: свой вход на образе до 1.27.0 — как чужой
import test_v127_env as te  # noqa: E402

OLD_START = "#!/bin/bash\nHOLD=$D/awgr-hold-awg0.nft\nnft -f \"$HOLD\"\nawg-quick up\niptables -t nat -A POSTROUTING -j MASQUERADE\n"


class OldImageInputTest(te.Fixture):
    """Ф2-01: обновление не смогло пересоздать свой контейнер — остался прежний, на образе 1.26.0. Его start.sh стража не
    знает и после перезапуска ставил бы правила «до панели» дня обновления и свой NAT — мимо маршрутизатора. В режиме
    контейнера с ним — как с поставленным не панелью: автозапуск Docker выключен, запуск — панелью, через ворота и стража."""

    def router(self, start):
        files = {"/opt/amnezia/start.sh": start, "/opt/amnezia/awg/awgr-hold-awg0.nft": "table ip awgr {}\n"}
        return system.RouterTarget(config.ROUTER_NAME, 21, "eth1", "r1", te.Box(files=files), {})

    def test_old_image_loses_docker_autostart(self):
        self.look(self.router(OLD_START))
        self.assertEqual(self.policy(), "no")
        self.assertEqual(system._app_saved(), {te.NAME: "always"})

    def test_said_once(self):
        t = self.router(OLD_START)
        self.look(t)
        self.look(t)
        said = [c for c in self.e.event.call_args_list if getattr(c.args[1], "key", "") == "ev.input_old_image"]
        self.assertEqual(len(said), 1)

    def test_new_image_keeps_it(self):
        self.look(self.router(te.OUR_START))
        self.assertEqual(self.policy(), "always")
        self.assertEqual(system._app_saved(), {})

    def test_not_own_for_the_gate(self):
        """Свой по старому признаку (start.sh с правилами «до панели» и их файл) — больше не «ставит защиту сам»: запуск
        панелью — через ворота."""
        box = te.Box(files={"/opt/amnezia/start.sh": OLD_START, "/opt/amnezia/awg/awgr-hold-awg0.nft": "x"})
        self.assertFalse(box.sets_own_rules())


# -------------------------------------------------------------------- Ф1-04, Ф1-07: клиенты видят друг друга — по настройке
class ClientToClientTest(unittest.TestCase):
    """Ф1-04: «Клиенты видят друг друга» — у новой установки нет, у обновившихся (поля нет) — да, как до 1.27.0. В режиме
    контейнера — прямо во входе, мимо маршрутизатора; на хосте — в c_forward. Ф1-07: из связи к клиентам — только ответы
    (сетевая часть — router_e2e.py, c2c_scenario)."""

    def test_guard_on(self):
        g = routernet.guard_ruleset("awg0", tr.LAY, "10.8.1.0/24", link="eth1", c2c=True)
        self.assertIn('iifname "awg0" oifname "awg0" ip daddr 10.8.1.0/24 accept', g)
        self.assertIn(" c2c=1", g.splitlines()[0])
        self.assertEqual(routernet.parse_guard_header(g).get("c2c"), "1")
        self.assertIn('iifname "eth1" oifname "awg0" ct state established,related accept', g)    # из связи — ответы
        r = routernet.guard_routes("awg0", tr.LAY, "10.8.1.0/24", "eth1", c2c=True)
        self.assertIn(f"rule add pref {routernet.GUARD_C2C} to 10.8.1.0/24 iif awg0 lookup main", r)

    def test_guard_off(self):
        g = routernet.guard_ruleset("awg0", tr.LAY, "10.8.1.0/24", link="eth1")
        self.assertIn('iifname "awg0" ip daddr 10.8.1.0/24 reject', g)
        self.assertNotIn('oifname "awg0" ip daddr', g)
        self.assertNotIn("c2c", g.splitlines()[0])
        r = routernet.guard_routes("awg0", tr.LAY, "10.8.1.0/24", "eth1")
        self.assertNotIn("lookup main", " ".join(r))
        self.assertIn(f"rule del pref {routernet.GUARD_C2C}", r)          # прежний прочь при повторном применении

    def test_guard_off_takes_the_rule_away(self):
        srv = FakeSrv()
        routernet.guard_off(srv)
        self.assertIn(["ip", "rule", "del", "pref", str(routernet.GUARD_C2C)], srv.calls)

    @unittest.skipUnless(ROOT_NFT, "nft -c от root")
    def test_kernel_accepts(self):
        for c2c in (True, False):
            p = subprocess.run(["unshare", "-rn", "nft", "-c", "-f", "-"], text=True, capture_output=True,
                               input=routernet.guard_ruleset("awg0", tr.LAY, "10.8.1.0/24", link="eth1", c2c=c2c))
            self.assertEqual(p.returncode, 0, p.stderr[-400:])

    def test_host_mode(self):
        from app import nftgen
        gp = {"default": "direct", "rules": []}
        on = nftgen.generate("awg0", {}, [], gp, {}, c2c=True)
        off = nftgen.generate("awg0", {}, [], gp, {}, c2c=False)
        line = 'iifname "awg0" oifname "awg0" reject'
        self.assertNotIn(line, on)
        self.assertIn(line, off)
        self.assertNotIn(line, nftgen.generate("eth1", {}, [], gp, {}, c2c=False,
                                               link={"subnets": ["10.8.1.0/24"], "net": tr.LAY["subnet"]}))

    def test_default(self):
        from app import store
        from app.engine import Engine
        self.assertIs(store.DEFAULT_STATE["settings"]["client_to_client"], False)       # новая установка
        self.assertIs(Engine.c2c({"settings": {}}), True)                               # обновились: как раньше
        self.assertIs(Engine.c2c({"settings": {"client_to_client": False}}), False)
        self.assertIs(Engine.c2c({"settings": {"client_to_client": "no"}}), True)        # испорчено: как раньше

    def test_engine_passes_it_to_the_guard(self):
        os.makedirs(engine_common.RUN_DIR, exist_ok=True)
        srv = FakeSrv()
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(system, "gate_open"):
            eng()._sync_guard(FakeRouter(srv), st(client_to_client=True))
        guard = [c for c in srv.calls if c[:2] == ["nft", "-f"] and c[2].endswith("guard.nft")][0][-1]
        self.assertIn('oifname "awg0" ip daddr 10.8.1.0/24 accept', guard)
        batch = [c for c in srv.calls if c[:3] == ["ip", "-force", "-batch"]][0][-1]
        self.assertIn(f"pref {routernet.GUARD_C2C} to 10.8.1.0/24", batch)

    def test_backup(self):
        from app.api import backup
        from app.store import DEFAULT_STATE
        old = json.loads(json.dumps(DEFAULT_STATE))
        old["settings"].pop("client_to_client")
        self.assertIs(backup.clean_backup_state(old)["settings"]["client_to_client"], True)   # копия до 1.27.0
        old["settings"]["client_to_client"] = False
        self.assertIs(backup.clean_backup_state(old)["settings"]["client_to_client"], False)
        old["settings"]["client_to_client"] = "no"                    # испорчено — отказ (Ч2а4.01), а не «видят»
        with self.assertRaises(HTTPError) as cm:
            backup.clean_backup_state(old)
        self.assertEqual(cm.exception.detail.p, {"field": "settings.client_to_client"})

    def test_start_sh(self):
        s = tr.ScriptsTest("test_router_without_rules_has_no_ready")
        s.setUp()
        self.addCleanup(s.doCleanups)
        a = os.path.join(s.d, "awg")
        os.makedirs(a)
        with open(os.path.join(a, "awg0.conf"), "w") as f:
            f.write("[Interface]\nAddress = 10.8.1.0/24\n")
        with open(os.path.join(a, routernet.GUARD_NAME.format(iface="awg0")), "w") as f:
            f.write(routernet.guard_ruleset("awg0", tr.LAY, "10.8.1.0/24", c2c=True))
        log = s.run_sh("start.sh", AWGR_AWG_DIR=a,
                       FAKE_ADDRS=f"7: eth1    inet {tr.LAY['awg']}/28 brd 10.255.255.255 scope global eth1")
        self.assertIn(f"ip rule add pref {routernet.GUARD_C2C} to 10.8.1.0/24 iif awg0 lookup main", log)
        self.assertLess(log.index(f"ip rule add pref {routernet.GUARD_RT} "), log.index("awg-quick up"))


# ------------------------------------------------------------- Ф2-10: пакеты, которые conntrack счёл неверными, — прочь
class InvalidDropTest(unittest.TestCase):
    """Ф2-10 (разобрано стендом исправлений: журнал ядра хоста): к сайтам «Напрямую» с адресом клиента уходили только FIN и
    ACK соединений, чью запись conntrack убрали (переезд, откат, перезапуск, смена пути). Такой пакет conntrack считает
    неверным, а NAT неверные не подменяет. От клиентов — прочь, и в маршрутизаторе, и на хосте."""

    def test_both_modes(self):
        from app import nftgen
        gp = {"default": "direct", "rules": []}
        for w, link in (("awg0", None), ("eth1", {"subnets": ["10.8.1.0/24"], "net": tr.LAY["subnet"]})):
            r = nftgen.generate(w, {}, [], gp, {}, link=link)
            fwd = r[r.index("chain c_forward"):]
            self.assertIn(f'iifname "{w}" oifname != "{w}" ct state invalid drop', fwd.split("\n\t}")[0])


if __name__ == "__main__":
    unittest.main()

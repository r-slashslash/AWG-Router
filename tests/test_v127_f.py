"""1.27.0, исправления по проверке Ф (этап 2.1, режим контейнера): каждое — тестом, который краснеет на прежнем коде
(проверено ломкой: скрипт поломок вне репозитория)."""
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
import test_v127_router as tr  # noqa: E402
from test_v127_router import FakeRouter, FakeSrv, cp, eng, read  # noqa: E402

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


if __name__ == "__main__":
    unittest.main()

"""Исправления по независимой проверке Т (1.26.0): класс на находку. Каждый тест краснеет на коде до исправления
(v1.26.0, 5e1d4c4) — проверено ломкой."""
import asyncio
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

from app import awgserver, nftgen, sniproxy  # noqa: E402

ROOT_NFT = os.geteuid() == 0 and bool(shutil.which("nft")) and bool(shutil.which("unshare"))
UP = [{"num": 1, "snat": "10.9.0.2", "mtu": 1280}]
DOMAIN = {"rules": [], "default": "direct", "domain": [(["yt"], 1)]}
DOCK = {"nets": ["172.17.0.0/16", "172.29.172.0/24"], "dns": ["172.29.172.254"]}


def read(*path):
    with open(os.path.join(ROOT, *path), encoding="utf-8") as f:
        return f.read()


def chain(txt, name):
    return txt.split(f"chain {name} {{")[1].split("\n\t}")[0]


def netlink(txt):
    """Байткод набора, как его понимает ядро (`nft --debug=netlink -c`, своё сетевое пространство)."""
    with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
        f.write(txt)
    try:
        p = subprocess.run(["unshare", "-n", "nft", "--debug=netlink", "-c", "-f", f.name],
                           capture_output=True, text=True, timeout=60)
    finally:
        os.unlink(f.name)
    assert p.returncode == 0, p.stderr[-2000:]
    return p.stdout + p.stderr


# ------------------------------------------------- Т1: служебный адрес Azure через посредника правил по доменам
class CloudNotProxiedTest(unittest.TestCase):
    """У клиента с правилами по доменам TCP 80/443 к 168.63.129.16 перенаправлялся в посредника на самом сервере, и тот
    соединялся сам — от имени сервера, мимо отказа c_forward: на сервере в Azure клиент получал данные WireServer."""

    def gen(self, **kw):
        return nftgen.generate("awg0", {"yt": ["192.0.2.0/24"]}, UP, DOMAIN, {}, 10443, quic=True, **kw)

    def test_prerouting_returns_before_any_policy(self):
        txt = self.gen(docker=DOCK)
        pre, q = chain(txt, "c_prerouting"), chain(txt, "c_quic")
        line = "ip daddr { 100.100.100.200, 168.63.129.16 } return"
        self.assertLess(pre.index(line), pre.index("ip saddr vmap @clients"))
        self.assertLess(pre.index("ip daddr @dock4 return"), pre.index("ip saddr vmap @clients"))
        self.assertLess(q.index(line), q.index("queue num"))
        self.assertNotIn("@dock4 return", chain(self.gen(), "c_prerouting"))        # сетей нет — набора нет

    def test_handler_list_is_the_rules_list(self):
        self.assertEqual({str(n) for n in sniproxy.CLOUD_NETS},
                         {nftgen.LINK_LOCAL, *(f"{a}/32" for a in nftgen.CLOUD_ADDRS)})

    def test_handler_never_connects_to_them(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        p = os.path.join(d, "sni.json")
        with open(p, "w") as f:
            f.write('{"listen": "10.8.1.1", "clients": "10.8.1.0/24"}')
        s = sniproxy.Sniffer(p)
        for dip, blocked in (("168.63.129.16", True), ("169.254.169.254", True), ("100.100.100.200", True),
                             ("203.0.113.5", False)):
            sock = mock.MagicMock()
            sock.getpeername.return_value = ("10.8.1.2", 50000)
            sock.getsockname.return_value = ("10.8.1.1", 10443)
            sock.getsockopt.return_value = struct.pack("!HH4s8x", socket.AF_INET, 80, socket.inet_aton(dip))
            peek = mock.AsyncMock(return_value=(b"", False))
            with mock.patch.object(sniproxy, "peek_name", peek):
                asyncio.run(s.client(sock))
            self.assertEqual(peek.await_count, 0 if blocked else 1, dip)
        self.assertEqual(s.stats.get("cloud"), 3)

    @unittest.skipUnless(ROOT_NFT, "nft -c — только от root")
    def test_kernel_accepts(self):
        # без очереди QUIC: в песочнице нет nft_queue (на машинах GitHub набор с ней — net-tests)
        for kw in ({}, {"sni_wait": True}):
            netlink(nftgen.generate("awg0", {"yt": ["192.0.2.0/24"]}, UP, DOMAIN, {}, 10443, docker=DOCK, **kw))


# ------------------------------------------------- Т3: опубликованные порты Docker на хосте; 127.0.0.0/8
class DockerPublishedTest(unittest.TestCase):
    """`ct status != dnat` nft сравнивал со всем полем (CONFIRMED, DST_NAT_DONE…) — условие истинно всегда, и клиенты
    VPN не попадали к опубликованным портам своих служб на сервере «на хосте». Исправленная проверка открыла бы порты,
    опубликованные только на 127.0.0.1 (Docker до 28 перенаправляет их с любого интерфейса), — их закрывает отдельная
    строка. Поведение пакетом — netns_e2e.py (docker_ports)."""

    def fwd(self, **kw):
        return chain(nftgen.generate("awg0", {}, UP, {"rules": [], "default": "direct"}, {}, **kw), "c_forward")

    def test_exception_is_a_bit_test(self):
        fwd = self.fwd(docker=DOCK)
        self.assertNotIn("ct status != dnat", fwd)
        self.assertEqual(fwd.count("ct status & dnat == 0 reject"), 3)

    @unittest.skipUnless(ROOT_NFT, "nft --debug=netlink — только от root")
    def test_kernel_sees_a_bit_test(self):
        code = netlink(nftgen.generate("awg0", {}, UP, {"rules": [], "default": "direct"}, {}, docker=DOCK))
        self.assertNotIn("cmp neq reg 1 0x00000020", code)           # «поле целиком не равно 0x20» — ошибка Т3
        self.assertIn("bitwise reg 1 = ( reg 1 & 0x00000020 )", code)

    def test_loopback_closed_before_everything(self):
        line = 'iifname "awg0" ct original ip daddr 127.0.0.0/8 reject with icmp type admin-prohibited'
        for kw in ({"docker": DOCK}, {}, {"sni_wait": True, "docker": DOCK}):
            fwd = self.fwd(**kw)
            self.assertIn(line, fwd, kw)
            self.assertLess(fwd.index(line), fwd.index("meta mark"))
            if kw.get("docker"):
                self.assertLess(fwd.index(line), fwd.index("@dock4"))

    def test_network_test_checks_it(self):
        src = read("tests", "netns_e2e.py")
        self.assertIn("results += docker_ports()", src)
        self.assertIn("dnat to 172.20.0.1:80", src)


# ------------------------------------------------- Т12: «весь интернет» частями в AllowedIPs копии
class AllowedIpsPiecesTest(unittest.TestCase):
    """0.0.0.0/1 + 128.0.0.0/1 (или четверти, или половины у двух клиентов) проходили проверку копии: сервер на хосте
    уводил весь свой трафик в туннель к клиенту — ни связи, ни SSH, ни панели."""

    def test_one_client(self):
        bad = ["0.0.0.0/1, 128.0.0.0/1", "0.0.0.0/2,64.0.0.0/2,128.0.0.0/2,192.0.0.0/2", "10.8.1.2/32, 2.0.0.0/7",
               "10.8.1.2/32, ::/1, 8000::/1", "10.8.1.2/32, 2000::/3"]
        good = ["10.8.1.2/32", "10.8.1.2/32, 10.0.0.0/8", "10.8.1.2/32, 192.168.1.0/24", "10.8.1.2/32, fd00::/8",
                "10.8.1.2/32, fd42:42:42::2/128"]
        for v in bad:
            self.assertFalse(awgserver.allowed_ips_ok(v), v)
        for v in good:
            self.assertTrue(awgserver.allowed_ips_ok(v), v)

    def clean(self, *allowed):
        from app.api import backup
        from tests.test_v121f import KEY_A, KEY_B, SRV
        conf = SRV + "".join(f"\n[Peer]\nPublicKey = {k}\nAllowedIPs = {a}\n" for k, a in zip((KEY_A, KEY_B), allowed))
        return backup.clean_server_files({"conf": "awg0.conf", "files": {"awg0.conf": conf}}, "host")

    def test_in_a_backup(self):
        from app.web import HTTPError
        for pair in (("10.8.1.2/32, 0.0.0.0/1", "10.8.1.3/32, 128.0.0.0/1"),     # половины у двух клиентов
                     ("10.8.1.2/32, ::/1", "10.8.1.3/32, 8000::/1"), ("10.8.1.2/32, 0.0.0.0/1, 128.0.0.0/1",)):
            with self.assertRaises(HTTPError, msg=pair) as cm:
                self.clean(*pair)
            self.assertEqual(cm.exception.detail.p, {"field": "server.peers.AllowedIPs"}, pair)
        sc, _ = self.clean("10.8.1.2/32, 10.0.0.0/8", "10.8.1.3/32, 192.168.0.0/16")
        self.assertEqual(len(sc.peers), 2)

    def test_whole_internet_from_small_pieces(self):
        """Куски не больше /8, но вместе — весь IPv4: у одного клиента и у двух."""
        from app.web import HTTPError
        eights = [f"{i}.0.0.0/8" for i in range(256)]
        self.assertFalse(awgserver.allowed_ips_ok(", ".join(["10.8.1.2/32", *eights])))
        self.assertTrue(awgserver.allowed_ips_ok(", ".join(["10.8.1.2/32", *eights[1:]])))     # без 0.0.0.0/8 — не всё
        with self.assertRaises(HTTPError):
            self.clean(", ".join(["10.8.1.2/32", *eights[:128]]), ", ".join(["10.8.1.3/32", *eights[128:]]))


# ------------------------------------------------- Т2: таблица «фильтра по DNS» после сброса правил
class DomTableAfterFlushTest(unittest.TestCase):
    """Правила на сервере сбросили целиком (служба nftables, `nft flush ruleset`): проход ставит заново таблицу панели — и
    в том же проходе таблицу «фильтра по DNS» (awgr_dom, force). Иначе ключ цели тот же, и набор не ставился до
    перезапуска панели: сайты из правил по доменам шли по «По умолчанию», с «Напрямую» — мимо выхода. Ловит мутацию
    A30 проверки Т."""

    def setUp(self):
        from tests import test_v126_l
        self.t = test_v126_l.DomTableEngineTest("test_once_per_target_and_again_after_a_reset")
        self.t.setUp()
        self.addCleanup(self.t.doCleanups)

    def test_same_pass_after_a_flush(self):
        t = self.t
        t.st()
        with mock.patch.object(t.e, "_sync_dns"):
            t.o.reconcile(t.t)
            first = len(t.applied())
            self.assertGreaterEqual(first, 1)
            t.o.table["present"] = False                    # таблицы панели не стало — сбросили всё
            t.set_present = False
            t.o.reconcile(t.t)
        self.assertEqual(len(t.applied()), first + 1)



# ------------------------------------------------- Т7, О1, Т4, Т14: контейнер приложения AmneziaVPN
import time  # noqa: E402

from app import config, selfupdate, system  # noqa: E402
from app.engine import Engine  # noqa: E402
from tests.test_v126_l import FakeDocker  # noqa: E402


class AppFixture(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        self.d = FakeDocker(**{"amnezia-awg2": {"policy": "always", "running": True, "status": "running",
                                                "ports": (37810,)}})
        self.runs = []
        for p in (mock.patch.object(system, "APP_AUTOSTART", os.path.join(d, "app-autostart.json")),
                  mock.patch.object(system, "docker_get", self.d.get),
                  mock.patch.object(system, "docker_api", self.api),
                  mock.patch.object(system, "docker_log", self.d.log),
                  mock.patch.object(system, "run", self.run_cmd),
                  mock.patch.dict(system._app_hand, clear=True),
                  mock.patch.dict(system._app_kicked, clear=True),
                  mock.patch.dict(system._gate, {"on": False})):
            p.start()
            self.addCleanup(p.stop)
        self.c = self.d.cs["amnezia-awg2"]
        self.order = []
        system.app_autostart_off("amnezia-awg2")

    def api(self, method, path, **kw):
        self.order.append(("docker", path.rsplit("/", 1)[-1]))
        return self.d.api(method, path, **kw)

    def run_cmd(self, cmd, **kw):
        self.runs.append((cmd, kw.get("input")))
        self.order.append(("nft", " ".join(cmd[5:7])))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def exited(self, code=137, hand_at=None):
        now = time.time()
        stamp = lambda t: time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".250000000Z"  # noqa: E731
        self.c.update(running=False, status="exited", code=code, started=stamp(now - 300), finished=stamp(now - 2))
        if hand_at is not None:
            self.d.stop_by_hand("amnezia-awg2", now - hand_at)


class AppKilledTest(AppFixture):
    """Т7: контейнер приложения, убитый при работающей панели нехваткой памяти или `kill -9` (код 137, как у
    `docker stop`), панель не поднимала — VPN не работал ни у кого; Docker с автозапуском поднимал его за 2 с."""

    def test_killed_by_the_system_is_started(self):
        self.exited(137)                                     # ни «kill» в журнале Docker: OOM, kill -9 с хоста
        self.assertEqual(system.start_app_container(), "amnezia-awg2")

    def test_stopped_with_docker_is_left(self):
        self.exited(137, hand_at=12)                         # `docker stop`: «kill» после запуска контейнера
        self.assertIsNone(system.start_app_container())
        system._app_kicked.clear()
        self.assertIsNone(system.start_app_container())
        self.assertEqual(self.d.log_calls, 1)                # журнал — раз на остановку, не каждый проход

    def test_kill_before_this_run_does_not_count(self):
        self.exited(137)
        # «kill» прошлого `docker restart` — в ту же секунду, что запуск, но раньше него (журнал спрашивается с секунды)
        self.d.events.append(("id-amnezia-awg2", "kill", system._docker_ns(self.c["started"]) - 10 ** 8))
        self.assertEqual(system.start_app_container(), "amnezia-awg2")

    def test_docker_log_failure_means_start(self):
        with mock.patch.object(system, "docker_log", side_effect=system.SysError("HTTP 500")):
            self.exited(137, hand_at=12)
            self.assertEqual(system.start_app_container(), "amnezia-awg2")

    def test_nanoseconds(self):
        self.assertEqual(system._docker_ns("2026-11-19T04:58:02.123456789Z") % 10 ** 9, 123456789)
        self.assertEqual(system._docker_ns("2026-11-19T04:58:02.5Z") % 10 ** 9, 500000000)
        self.assertEqual(system._docker_ns("0001-01-01T00:00:00Z"), 0)
        self.assertEqual(system._docker_ns("x"), 0)


class AppGateTest(AppFixture):
    """О1: сеть контейнера появляется при его запуске, правила панели встают в неё через доли секунды — секунды; клиент,
    подключившийся в это окно, шёл мимо выхода. Панель закрывает его порт на хосте до запуска и открывает после правил."""

    def test_port_closed_before_the_start(self):
        self.exited(137)
        self.order.clear()
        system.start_app_container()
        self.assertEqual(self.order[:2], [("nft", "nft -f"), ("docker", "start")])
        cmd, text = self.runs[0]
        self.assertEqual(cmd[:5], ["nsenter", "-t", "1", "-n", "--"])           # сеть хоста
        self.assertIn("udp dport @ports drop", text)
        self.assertIn(f"37810 timeout {system.GATE_SECS}s", text)               # сам откроется, если панель упадёт
        self.assertIn("priority raw", text)                                      # раньше DNAT Docker
        system.gate_open()
        self.assertEqual(self.runs[-1][0][5:], ["nft", "delete", "table", "inet", system.GATE_TABLE])
        n = len(self.runs)
        system.gate_open()                                                       # уже открыт — ничего
        self.assertEqual(len(self.runs), n)

    def test_engine_opens_it_after_the_rules(self):
        from tests import test_v121f
        o = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
        o.setUp()
        self.addCleanup(o.doCleanups)
        seq = []
        with mock.patch.object(o.e, "_hold_rules", side_effect=lambda *a: seq.append("rules")), \
                mock.patch.object(system, "gate_open", side_effect=lambda **k: seq.append(("open", k))):
            o.reconcile(o.t)
        self.assertEqual(seq[:2], ["rules", ("open", {})])

    def test_teardown_removes_it(self):
        src = read("app", "engine", "__init__.py")
        td = src[src.index("    def teardown("):src.index("\n    def ", src.index("    def teardown(") + 10)]
        self.assertIn("system.gate_open(always=True)", td)

    @unittest.skipUnless(ROOT_NFT, "nft -c — только от root")
    def test_kernel_accepts(self):
        self.exited(137)
        system.start_app_container()
        with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
            f.write(self.runs[0][1])
        self.addCleanup(os.unlink, f.name)
        p = subprocess.run(["unshare", "-n", "nft", "-c", "-f", f.name], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)


class AppRollbackTest(unittest.TestCase):
    """Т4: при возврате ниже 1.26.0 установщик возвращает контейнеру приложения автозапуск, а панель 1.26.0 работает
    до конца возврата и на ближайшем проходе выключала его снова — на 1.25.0 VPN не поднимался после перезагрузки."""

    def run_it(self, installing, hold=None):
        e = Engine.__new__(Engine)
        e.event = mock.Mock()
        t = mock.Mock(kind="container")
        t.name = "amnezia-awg2"
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(e, "_hold_path", return_value=hold), \
                mock.patch.object(selfupdate, "installer_running", return_value=installing), \
                mock.patch.object(system, "app_autostart_off", return_value=True) as off, \
                mock.patch.object(system, "app_autostart_back") as back, \
                mock.patch.object(system, "app_autostart_forget") as forget:
            e._app_autostart(t, {"settings": {"on_stop": "keep"}})
        return off, back, forget

    def test_left_alone_while_an_installer_runs(self):
        off, back, _ = self.run_it(True)
        off.assert_not_called()
        back.assert_not_called()
        off, _, _ = self.run_it(False)
        off.assert_called_once()

    def test_installer_marks_before_putting_it_back(self):
        src = read("install.sh")
        upd = src[src.index('if [ "$_update" = 1 ]; then'):src.index("_args=()")]
        self.assertLess(upd.index('date +%s > "$_target/data/installing"'), upd.index('app_autostart_back "$_target"'))
        self.assertEqual(selfupdate.INSTALLING, os.path.join(config.DATA_DIR, "installing"))   # та же отметка


class OwnContainerRecordTest(AppFixture):
    """Т14: свой контейнер под именем бывшего контейнера приложения (заменили новым сервером установщика) — запись
    «контейнер приложения» убирается: иначе панель запускала его остановленным руками и ставила ему чужую политику."""

    def test_forgotten(self):
        off, _, forget = AppRollbackTest.run_it(self, False, hold="/opt/amnezia/awg/awgr-hold-awg0.nft")
        off.assert_not_called()
        forget.assert_called_once_with("amnezia-awg2")
        self.assertEqual(system._app_saved(), {"amnezia-awg2": "always"})
        system.app_autostart_forget("amnezia-awg2")
        self.assertEqual(system._app_saved(), {})
        self.assertIsNone(system.start_app_container())


if __name__ == "__main__":
    unittest.main()

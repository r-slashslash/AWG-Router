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


if __name__ == "__main__":
    unittest.main()

"""1.27.0, этап 3.2, часть 1: четыре исправления проверки Э. Окно приёма, отпущенное после тесноты, снова растёт (Э1.06); клиент общего
предела не пропадает из списка «качают» (Э1.03); датаграммы, которым прокси не дал связки, — не трафик (Э1.01); три места, которых не
держал ни один тест (Э1.07). Настоящее ядро — в своей сети (`unshare -n`, только root).
python3 -m unittest tests.test_v127_s32a"""
import os
import re
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path[:0] = [ROOT, os.path.join(ROOT, "tests")]

from app import awgserver, config, nftgen, routernet, socksout as so, system, tcpmem  # noqa: E402
from app.engine import share  # noqa: E402

import test_v127_s31e as e31  # noqa: E402
import test_v127_s31f as f31  # noqa: E402
import test_v127_shch1 as shch1  # noqa: E402
import test_v127_shch2 as shch2  # noqa: E402

root = unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "ядро: только root")


def in_a_network(code):
    """Кусок Python в своей сети, с поднятым lo; его вывод."""
    head = ("import fcntl, os, re, socket, struct, subprocess, sys, time\nsys.path.insert(0, os.getcwd())\n"
            "with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:\n"
            "    fcntl.ioctl(s, 0x8914, struct.pack('16sH14s', b'lo', 0x49, b''))\n")
    r = subprocess.run(["unshare", "-n", sys.executable, "-W", "error::ResourceWarning", "-c", head + code], cwd=ROOT, capture_output=True,
                       text=True, timeout=60, env={**os.environ, "DATA_DIR": tempfile.gettempdir()})
    if r.returncode:
        raise AssertionError(r.stdout + r.stderr)
    return r.stdout


class WindowTest(unittest.TestCase):
    """Э1.06. Порядок и то, что отправки это не касается, — test_v127_s31e.CeilingTest."""

    @root
    def test_the_kernel_opens_it_wider(self):
        """Настоящее соединение: предел сняли — ядро само раздвинуло окно вдвое против прежнего размера, порог чтения — снова 1.
        Без этого размер оставался прежним, и загрузка шла на нём до конца."""
        out = in_a_network("""
from app import tcpmem
a = socket.create_server(("127.0.0.1", 0)); b = socket.create_connection(a.getsockname()); c, _ = a.accept()
t = tcpmem.Ceiling(lambda *x: None, (10000, 20000, 30000))
if t._back(b):
    was = t._size(b, 0)
    assert t._set(b, 0, was // 2) and t._size(b, 0) == was // 2
    t.tight[(b, 0)] = was
    t._free(b, 0, was)
    assert t._size(b, 0) == was
    t._widen(b, was)
    top = int(open("/proc/sys/net/ipv4/tcp_rmem").read().split()[2])
    print(was, t._size(b, 0), min(2 * was, top), b.getsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT), b.getsockopt(socket.SOL_SOCKET, tcpmem.SO_BUF_LOCK))
for s in (a, b, c):
    s.close()
""").split()
        if not out:
            self.skipTest("ядро до 5.14: вернуть подбор нельзя")
        was, now, want, low, lock = map(int, out)
        self.assertEqual((low, lock), (1, 0))
        self.assertGreaterEqual(now, want)
        self.assertGreater(now, was)


class CrowdIsOverTest(shch2.CrowdTest):
    """Э1.06, когда раздвигать: отпущенные в тесноте растут по-прежнему сами — все разом они съели бы память, стоит приложениям встать на
    паузу (Щ2.17; стенд: у остальных 46–140 Мбит/с вместо 400), — а кончилась теснота, раздвигает ядро, один раз."""

    def freed(self, **kw):
        cs = [self.con(300_000, **kw) for _ in range(60)]
        self.tick([(c, 1_000_000) for c in cs], n=20)
        self.tick([(cs[0], 9_000_000)] + [(c, 1_000_000) for c in cs[1:]])
        return cs, cs[0].socks[1]

    def test_not_in_a_crowd_but_right_after(self):
        cs, s = self.freed()
        self.assertEqual((s.sets[-1], self.c.thin), (("lock", 0), {s}))
        self.tick([(cs[0], 9_000_000)] + [(c, 1_000_000) for c in cs[1:]], n=5)
        self.assertNotIn("lowat", [x[0] for x in s.sets])
        s.sets.clear()
        for c in cs[2:]:
            c.closed = True
            self.c.forget(c)
        self.tick([(c, 9_000_000) for c in cs[:2]], n=20)
        self.assertEqual(s.sets, [("lowat", 300_000), ("lowat", 1)])
        self.assertFalse(self.c.thin)

    def test_not_while_memory_is_short(self):
        """Соединений немного, но память заняли другие: раздвигать нечем — после."""
        cs, s = self.freed()
        s.sets.clear()
        for c in cs[2:]:
            c.closed = True
            self.c.forget(c)
        self.used, cs[1].socks[0].w = 500 * tcpmem.PAGE * 1000, 30 * e31.MB
        self.tick([(c, 1_000_000) for c in cs[:2]])
        self.assertIsNotNone(self.c.L)
        self.assertEqual((s.sets, self.c.thin), ([], {s}))
        self.used, cs[1].socks[0].w = None, 0
        self.tick([(c, 1_000_000) for c in cs[:2]], n=3)
        self.assertIn(("lowat", 1), s.sets)

    def test_closed_is_forgotten(self):
        cs, s = self.freed()
        self.c.forget(cs[0])
        self.assertFalse(self.c.thin)

    def test_few_at_once(self):
        """Соединений немного — отпущенное раздвигается сразу; очередь отправки — никогда; ядро до 5.14 не трогаем."""
        for lock, want in ((True, [(0, 64_000), ("lock", 0), ("lowat", 64_000), ("lowat", 1)]), (False, [(0, 64_000)])):
            s = e31.Sk(rb=32_000, lock=lock)
            self.setUp()
            self.c.tight = {(s, 0): 64_000}
            self.c._fit(s, 0, 0, 32_000, tcpmem.INF, tcpmem.INF)
            self.assertEqual(s.sets, want)
        s = e31.Sk(sb=32_000)
        self.c.tight = {(s, 1): 64_000}
        self.c._fit(s, 1, 0, 32_000, tcpmem.INF, tcpmem.INF)
        self.assertEqual(s.sets, [(1, 64_000), ("lock", 0)])


# от прежнего — только заготовки, а не его же проверки ещё раз
for _n in unittest.TestLoader().getTestCaseNames(shch2.CrowdTest):
    setattr(CrowdIsOverTest, _n, None)


class SeenTest(unittest.TestCase):
    """Э1.03."""

    def test_text(self):
        t = shch2.ShareTickTest.text()
        self.assertEqual(len(re.findall(r" update @rc_3 \{ ip saddr \}", t)), 2)            # транзитные и к посреднику
        self.assertNotIn("add @rc_", t)

    @root
    def test_who_keeps_talking_stays(self):
        """Настоящее ядро: клиент шлёт всё время — он в списке и после срока; замолчал — через срок его нет."""
        t = shch2.ShareTickTest.text()
        s = re.search(r"\tset rc_3 \{.*?\n\t\}", t, re.S).group().replace(f"timeout {nftgen.SHARE_SEEN}s", "timeout 1s")
        do = re.search(r"(\w+) @rc_3 \{ ip saddr \}", t).group()
        table = f"table ip t {{\n{s}\n\tchain c {{\n\t\ttype filter hook input priority 0;\n\t\tudp dport 9 {do}\n\t}}\n}}\n"
        out = in_a_network(f"""
subprocess.run(["nft", "-f", "-"], input={table!r}, text=True, check=True)
there = lambda: "127.0.0.1" in subprocess.run(["nft", "list", "set", "ip", "t", "rc_3"], capture_output=True, text=True, check=True).stdout
seen = []
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    for i in range(12):
        s.sendto(b"x", ("127.0.0.1", 9)); time.sleep(0.2); seen.append(there())
time.sleep(1.5)
print(seen.count(True), there())
""")
        self.assertEqual(out.split(), ["12", "False"])


class NoUdpTest(e31.Case):
    """Э1.01."""

    def test_what_waited_is_not_traffic(self):
        """Прокси не умеет UDP: и то, что ждало связки, в трафик клиента не идёт — ядро его уже посчитало, а дальше оно не пошло."""
        b = self.box(self.proxy())
        ex, u = b.prog.exits["e1"], b.prog.udp
        port = types.SimpleNamespace(ex=ex, lim=None)
        for ip, dst, head in (("10.9.0.1", "1.1.1.1", 28), ("fd00::1", "2606:4700::1111", 48)):
            key, done = so.key_of(dst, 53), threading.Event()

            def go(ip=ip, key=key, done=done):
                f = so.Flow.__new__(so.Flow)
                f.loop, f.ex, f.src, f.win, f.wait, f.out, f.ctl, f.fd = u, ex, (ip, 5), [0.0, 0, 0.0, 0], [], None, None, -1
                f.peers, f.conns, f.dead, f.at, f.n = {}, {}, False, 0.0, [0, 0]
                for _ in range(2):
                    f.up(port, key, memoryview(bytes(100)))
                held = u.held
                f.opened(None)
                self.got = f.wait, held, u.held
                done.set()
            u.call(go)
            self.assertTrue(done.wait(5))
            wait, held, left = self.got
            self.assertIsNone(wait)
            self.assertGreater(held, 0)
            self.assertEqual(left, 0)
            self.assertEqual(u.lost[("e1", ip, 5, key)], 2 * (100 + head))


class WatchShareTest(f31.UnitCase):
    """Э1.07: доли делит цикл раз в секунду. Проверялся только сам взгляд — цикл мог не звать его вовсе."""

    def setUp(self):
        super().setUp()
        self.e.target, self.e._share_full = self.t, {(3, "d"): 1000}
        self.looks, self.waits = [], []

    def run_loop(self, n, tick=None, dry=False):
        """n оборотов цикла: столько раз подождать, потом — «стой»."""
        self.waits.clear()

        def wait(secs):
            self.waits.append(secs)
            return len(self.waits) > n

        def look(t):
            self.looks.append((t, self.e._share_mu.locked()))
            if tick:
                tick()
        self.e.stop_ev = types.SimpleNamespace(wait=wait)
        with mock.patch.object(self.e, "_share_tick", look), mock.patch.object(config, "DRY_RUN", dry):
            self.e._watch_share()

    def test_every_second_under_the_lock(self):
        self.run_loop(3)
        self.assertEqual(self.looks, [(self.t, True)] * 3)
        self.assertEqual(self.waits, [share.SHARE_EVERY] * 4)

    def test_one_failure_is_not_the_end(self):
        with self.assertLogs("awgr", "ERROR") as log:
            self.run_loop(3, tick=lambda: 1 / 0)
        self.assertEqual((len(self.looks), len(log.records)), (3, 3))

    def test_nothing_shared_nothing_asked(self):
        self.e._share_full = {}
        self.run_loop(2)
        self.e._share_full = {(3, "d"): 1000}
        self.run_loop(2, dry=True)
        self.assertEqual(self.looks, [])


class GuardFileTest(unittest.TestCase):
    """Э1.07: настоящий файл стража не записался (нет места) — сервер всё равно запускается, с закрытым: проход его заменит."""

    def test_start_goes_on(self):
        with tempfile.TemporaryDirectory() as d:
            no = os.path.join(d, "no")
            open(no, "w").close()                                       # вместо папки — файл: записать туда нельзя и root
            sc = awgserver.parse("[Interface]\nPrivateKey = x\nAddress = 10.8.1.0/24\nListenPort = 1\n")
            with mock.patch.object(routernet, "input_dir", return_value=no), self.assertLogs("awgr", "WARNING") as log:
                system._open_guard("amnezia-awg2", sc, shch1.LAY)
            self.assertIn("its guard before the start", log.output[0])
            self.assertEqual(os.listdir(d), ["no"])


class GuardDownTest(unittest.TestCase):
    """Э1.07: закрытой таблицы на место стража не записать — страж остаётся, а с ним и маршрутизатор: без него страж вёл бы в никуда,
    а без стража клиенты вышли бы своим NAT мимо выходов."""
    setUp, go = shch1.BadPanelTest.setUp, shch1.BadPanelTest.go

    def test_guard_stays_when_nothing_to_put(self):
        for bad in ("awgr-hold-awg0.nft.tmp", "awgr-hold6-awg0.nft", "awgr-guard-x.nft"):       # папка вместо файла: ни записать, ни убрать
            with self.subTest(bad):
                p = os.path.join(self.srv, bad)
                os.mkdir(p)
                r, ls = self.go()
                self.assertFalse(any("rm -f awg-router-net" in x for x in ls), ls)
                self.assertFalse(any("restart -t 3 amnezia-awg2" in x for x in ls), ls)
                self.assertIn("run the update again", r.stdout)
                if bad != "awgr-guard-x.nft":
                    self.assertTrue({"awgr-guard-awg0.nft", "awgr-guard6-awg0.nft"} <= set(os.listdir(self.srv)))
                os.rmdir(p)


if __name__ == "__main__":
    unittest.main()

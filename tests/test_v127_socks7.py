"""1.27.0, этап 2.4, часть 5 (стенд среды на машинах GitHub): что нашёл стенд у входа SOCKS5 и как исправлено.

Н16 — смена порта при одной галочке «Принимать подключения»: проход переносил таблицу файрвола (inet awgr_sport) на новый
порт сразу, а прежний программа слушала ещё до следующего прохода (новый ей передаёт _sync_socks_port, и только тогда она
закрывает прежний). В этот миг прежний порт был открыт той стороне, которой нельзя: стенд (audit/p5s, сценарии sport и
srestore) видел, как проба снаружи при одной «Из локальной сети» доходила до программы (её второй слой не пускал). Теперь
таблица закрывает и порты, которые программа ещё слушает (её stats прошлого прохода), пока она их не отпустит. Каждая защита
— тестом, который краснеет при её поломке (проверено ломкой: скрипт вне репозитория)."""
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

from app import config, socksbox  # noqa: E402

import test_v127_router as tr  # noqa: E402

NET = "10.8.3.0/24"
SCONF = "[Interface]\nAddress = 10.8.3.1/24\nListenPort = 4777\n"
LOCAL = {"internet": False, "local": True}
INET = {"internet": True, "local": False}
BOTH = {"internet": True, "local": True}
ROOT_ONLY = os.geteuid() == 0 and shutil.which("unshare") and shutil.which("nft")


class OldPortTextTest(unittest.TestCase):
    """Таблица файрвола закрывает и порты, которые программа ещё слушает (also), — тем же правилом и с той же пометкой."""

    def test_also(self):
        t = socksbox.fw_ruleset(4777, LOCAL, also=(7400,))
        self.assertIn("meta l4proto { tcp, udp } th dport { 4777, 7400 } jump sport", t)
        self.assertIn('comment "awgr-socks-4777-local"', t)                 # пометка — нынешнего порта
        t = socksbox.fw_ruleset(4777, INET, also=[7400, 7400, 4777])
        self.assertIn("th dport { 4777, 7400 } jump sport", t)

    def test_without_also_the_same_text(self):
        """Без прежних портов — тот же текст, что был (у кого порт не менялся, ничего не меняется); нынешний порт среди
        «ещё слушает» — не второй раз."""
        self.assertEqual(socksbox.fw_ruleset(4777, LOCAL, also=(4777,)), socksbox.fw_ruleset(4777, LOCAL))
        self.assertIn("th dport 4777 jump sport", socksbox.fw_ruleset(4777, LOCAL))
        self.assertIsNone(socksbox.fw_ruleset(4777, BOTH, also=(7400,)))     # обе галочки — таблицы нет

    def test_sync_passes_also(self):
        seen = []
        with mock.patch.object(socksbox, "_nft_host", side_effect=seen.append):
            socksbox.fw_sync(4777, LOCAL, native=mock.Mock(return_value=tr.cp("")), also=(7400,))
        self.assertIn("th dport { 4777, 7400 }", seen[0])


@unittest.skipUnless(ROOT_ONLY, "real nft in a namespace of its own: root")
class OldPortRealTest(unittest.TestCase):
    """Ядро принимает таблицу с двумя портами (nft -f в своём сетевом пространстве)."""

    def test_kernel_accepts(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with open(os.path.join(d, "t.nft"), "w") as f:
            f.write(socksbox.fw_ruleset(4777, LOCAL, also=(7400,)))
        p = subprocess.run(["unshare", "-n", "sh", "-c", f"nft -f {d}/t.nft && nft list chain inet awgr_sport input"],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("4777, 7400", p.stdout)


class OldPortPassTest(unittest.TestCase):
    """Проход: порты программы — из её stats (_sync_socks_port); файрвол следующего вызова закрывает и прежний, пока программа
    его слушает, а когда отпустила — снова только нынешний."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        with open(os.path.join(self.d, socksbox.CONF_NAME), "w") as f:
            f.write(SCONF)
        for p in (mock.patch.object(config, "HOST_ROOT", ""), mock.patch.object(config, "DRY_RUN", False),
                  mock.patch.object(config, "SOCKS_HOST_DIR", self.d)):
            p.start()
            self.addCleanup(p.stop)
        self.e = tr.eng()
        self.sync = mock.patch.object(socksbox, "fw_sync", return_value=["x"]).start()
        self.ok = mock.patch.object(socksbox, "fw_nft_ok", return_value=True).start()
        self.addCleanup(mock.patch.stopall)

    def st(self, acc):
        return tr.st(socks={"on": True, "accept": acc})

    def stats(self, port):
        t = mock.Mock(kind="router", socks=mock.Mock(key="k", hd=self.d), socks_net=NET)
        self.e._socks_guarded, self.e.ruleset, self.e._socks_fw_ok = "k", f"… {NET} …", True
        with mock.patch.object(socksbox, "control",
                               return_value={"tcp": [port], "udp": [port], "conf": socksbox.conf_sum(self.d)}), \
                mock.patch.object(socksbox, "hand_port", return_value={"ok": True}):
            self.e._sync_socks_port(t)

    def test_old_port_closed_until_the_program_leaves_it(self):
        self.stats(7400)                                     # программа слушает прежний порт 7400, в файле — уже 4777
        self.assertEqual(self.e._socks_prog_ports, {7400, 4777})         # и отданный только что (Ч3б.08)
        self.e._socks_fw(self.st(LOCAL), self.d)
        self.sync.assert_called_once_with(4777, LOCAL, also=(7400,))
        self.e._socks_fw(self.st(LOCAL), self.d)
        self.assertEqual(self.sync.call_count, 1)            # то же и стоит — ничего
        self.stats(4777)                                     # отпустила прежний
        self.e._socks_fw(self.st(LOCAL), self.d)
        self.assertEqual(self.sync.call_args, mock.call(4777, LOCAL))     # снова только нынешний
        self.assertEqual(self.sync.call_count, 2)

    def test_same_port_nothing_new(self):
        self.stats(4777)
        self.e._socks_fw(self.st(INET), self.d)
        self.sync.assert_called_once_with(4777, INET)


if __name__ == "__main__":
    unittest.main()

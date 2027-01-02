"""Восстановление копии: новые клиенты серверов закрыты, пока не встанут правила с их адресами (1.27.0, этап 3.2, часть 3г).

Нашёл стенд: клиент со своим выходом, которого вернула копия, 0,2–0,3 с ходил «Напрямую» — сервер узнаёт его сразу, а правила с его
адресом ставит только следующий проход. Пакетами, в обоих режимах, — exit_srv.new_devices."""
import os
import re
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_v127_backup as tb  # noqa: E402

from app import awgserver, config, nftgen, panel, system  # noqa: E402
from app.api import backup  # noqa: E402
from app.engine import server as server_mod  # noqa: E402
from app.web import HTTPError  # noqa: E402


class Target:
    """Цель: команды — в журнал, набор панели стоит или нет."""

    def __init__(self, kind="router", there=True, fails=False):
        self.kind, self.iface = kind, "awlink0" if kind == "router" else "awg0"
        self.there, self.fails, self.done = there, fails, []
        self.wg_net, self.socks_net = "10.8.2.0/24", "10.8.3.0/24"

    def client_net(self):
        return "10.8.1.0/24"

    def ns(self, cmd, check=True, **kw):
        if cmd[1] == "-f":
            with open(cmd[2]) as f:
                self.done.append(f.read())
            bad = self.fails or not self.there and "insert rule" in self.done[-1]
            return subprocess.CompletedProcess(cmd, int(bad), "", "nft: no" if bad else "")
        return subprocess.CompletedProcess(cmd, 0 if self.there else 1, "", "")


class ShutTest(unittest.TestCase):
    """Engine.shut: кого и чем закрыть."""

    def shut(self, t, nets):
        e = panel.engine
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(e, "target", t), mock.patch.object(system, "awg_is_off", lambda x: False):
            e.shut(nets)
        return t.done

    def test_container_mode_by_subnet(self):
        """Обе подсети: нынешняя и из копии; клиенты остальных протоколов не названы."""
        text, = self.shut(Target(), {"wg": "10.8.9.0/24", "socks": "10.8.3.0/24"})
        self.assertEqual(text.split("\n")[:4], [
            f'insert rule ip {config.NFT_TABLE} c_prerouting iifname "awlink0" ip saddr {{ 10.8.2.0/24, 10.8.9.0/24 }} {x} drop'
            for x in ("ip daddr != @local4", "udp dport 53", "tcp dport 53")]
            + [f'insert rule ip {config.NFT_TABLE} c_prerouting iifname "awlink0" ip saddr {{ 10.8.3.0/24 }} ip daddr != @local4 drop'])
        self.assertNotIn("10.8.1.0", text)

    def test_server_that_is_off(self):
        """Подсети протокола здесь нет (сервер выключен) — закрыта та, что из копии."""
        t = Target()
        t.wg_net = None
        text, = self.shut(t, {"wg": "10.8.2.0/24"})
        self.assertEqual(text.count("ip saddr { 10.8.2.0/24 }"), 3)

    def test_host_mode_by_interface(self):
        text, = self.shut(Target("host"), {"awg": "10.8.1.0/24", "wg": "10.8.2.0/24", "socks": "10.8.3.0/24"})
        self.assertEqual(re.findall(r'iifname "(\w+)" ip daddr', text), ["awg0", config.WG_IFACE, config.SOCKS_IFACE])
        self.assertNotIn("saddr", text)

    def test_no_rules_at_all(self):
        """Набора панели нет — закрыты все (запасная таблица), а не «некуда вставить»."""
        done = self.shut(Target(there=False), {"wg": "10.8.2.0/24"})
        self.assertIn("reject with icmp type admin-prohibited", done[-1])

    def test_not_closed_is_an_error(self):
        with self.assertRaises(system.SysError) as e:
            self.shut(Target(fails=True), {"wg": "10.8.2.0/24"})
        self.assertIn("nft: no", str(e.exception))

    def test_nothing_to_do(self):
        self.assertEqual(self.shut(Target(), {}), [])
        with mock.patch.object(panel.engine, "target", t := Target()):       # демо
            panel.engine.shut({"wg": "10.8.2.0/24"})
        self.assertEqual(t.done, [])


@unittest.skipIf(os.geteuid(), "настоящий nft — от root")
class RealTest(unittest.TestCase):
    def test_first_lines_and_gone_with_the_next_set(self):
        """Настоящий nft: строки — раньше всех решений набора панели, на обоих концах с DNS, и следующий набор их убирает."""
        text = nftgen.generate(["awg0", "awgw0"], {}, [], {"rules": [], "default": "direct"}, {"10.8.1.2": {"rules": [], "default": "block"}})
        lines = nftgen.shut_rules(['iifname "awg0"', 'iifname "awgw0" ip saddr { 10.8.2.0/24, 10.8.9.0/24 }'])
        d = tb.tempfile.mkdtemp()
        self.addCleanup(tb.shutil.rmtree, d)
        for n, x in (("a", text), ("b", lines)):
            with open(f"{d}/{n}", "w") as f:
                f.write(x)
        r = subprocess.run(["unshare", "-n", "sh", "-c", f"nft -f {d}/a && nft -f {d}/b && nft list chain ip {config.NFT_TABLE} c_prerouting && echo ==== && "
                            f"nft -f {d}/a && nft list chain ip {config.NFT_TABLE} c_prerouting"], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        was, now = r.stdout.split("====")
        rules = [x.strip() for x in was.split("policy accept;")[1].split("\n") if x.strip(" \t}")]
        self.assertTrue(all(x.endswith(" drop") for x in rules[:6]), rules[:7])
        self.assertIn("iifname !=", rules[6])
        self.assertNotIn(" drop", now)


class RestoreTest(tb.Base):
    """Порядок восстановления: сперва закрыть, потом настройки и файлы; не закрылось — ничего не тронуто; сорвалось — откроет проход."""

    def setUp(self):
        super().setUp()
        self.log = []
        self.e = panel.engine
        self.e.applied_hash = "was"
        self.broken = None
        real = backup.routing.mutate_paths

        def shut(nets):
            self.log.append(("shut", nets))
            if self.broken:
                raise self.broken
        for p in (mock.patch.object(self.e, "shut", shut), mock.patch.object(self.e, "trigger", lambda *a: self.log.append("trigger")),
                  mock.patch.object(backup.routing, "mutate_paths", lambda fn: (self.log.append("state"), real(fn))[1]),
                  mock.patch.object(backup, "_restore_awg", lambda *a: self.log.append("awg") or []),
                  mock.patch.object(backup, "_restore_wg", lambda *a: self.log.append("wg"))):
            p.start()
            self.addCleanup(p.stop)
        self.t.kind = "host"

    def go(self, **what):
        b = self.backup_with_wg(wg_conf := tb.wg_conf(net="10.8.7.1/24"))
        self.assertIn("10.8.7.1", wg_conf)
        b["server"]["kind"] = "host"
        body = {"backup": b, "server": False, "server_wg": False, **what}
        return backup.restore_backup(type("R", (), {"json": lambda s, *a: body})())

    def test_closed_before_anything_is_written(self):
        self.go(server_wg=True)
        # trigger после «state» — смена пути (note_change): замок движка у восстановления, проход ждёт его конца
        self.assertEqual([x for x in self.log if x != "trigger"], [("shut", {"wg": "10.8.7.0/24"}), "state", "wg"])
        self.assertIsNone(self.e.applied_hash)          # иначе проход оставил бы их закрытыми: его набор тот же
        self.assertEqual(self.log[-1], "trigger")

    def test_every_server_of_the_copy(self):
        self.go(server=True, server_wg=True)
        self.assertEqual(sorted(self.log[0][1]), ["awg", "wg"])
        self.assertLess(self.log.index("state"), self.log.index("awg"))

    def test_the_socks_server_of_the_copy(self):
        """И вход SOCKS5: пользователь прокси с «Блокировать» иначе ходил бы напрямую до прохода (Я13б.15)."""
        plan = {"sc": awgserver.parse("[Interface]\nAddress = 10.8.9.1/24\nListenPort = 4777\n"), "old": None}
        b = self.backup_with_wg(tb.wg_conf(net="10.8.7.1/24"))
        b["server"]["kind"], b["server_socks"] = "host", {}
        body = {"backup": b, "server": False, "server_wg": False, "server_socks": True}
        with mock.patch.object(backup, "_socks_plan", return_value=plan), mock.patch.object(backup, "_plan_ports", return_value=[]), \
                mock.patch.object(backup, "_restore_socks", lambda *a: self.log.append("socks")):
            backup.restore_backup(type("R", (), {"json": lambda s, *a: body})())
        self.assertEqual([x for x in self.log if x != "trigger"], [("shut", {"socks": "10.8.9.0/24"}), "state", "socks"])

    def test_only_settings(self):
        """Клиенты серверов те же, правила с их адресами стоят: закрывать нечего."""
        self.go()
        self.assertEqual([x for x in self.log if x[0] == "shut"], [])

    def test_not_closed_nothing_is_touched(self):
        self.broken = system.SysError("nft: no")
        was = panel.store.snapshot()
        with self.assertRaises(HTTPError) as e:
            self.go(server_wg=True)
        self.assertEqual((e.exception.code, self.log[1:]), (500, ["trigger"]))
        self.assertEqual(panel.store.snapshot(), was)
        self.assertIsNone(self.e.applied_hash)

    def test_settings_not_written(self):
        """Закрыли, а настройки не записались: проход должен поставить свой набор, хоть он и тот же."""
        with mock.patch.object(backup.routing, "mutate_paths", side_effect=OSError("no space")), self.assertRaises(OSError):
            self.go(server_wg=True)
        self.assertIsNone(self.e.applied_hash)
        self.assertEqual(self.log[-1], "trigger")

    def test_the_real_one_is_called(self):
        """Имя то же, что у движка (подделка выше его закрывает)."""
        self.assertTrue(callable(getattr(server_mod.ServerMixin, "shut", None)))


if __name__ == "__main__":
    unittest.main()

"""Этап 2.3, часть 6в2 (1.27.0): перенос сервера AmneziaWG из контейнера на хост (`movehost install`) ставит правила «до
панели» серверу хоста — до запуска его службы.

Тестовый VPS (модуль ядра, настоящая перезагрузка) показал: после `awg-router reconfigure` → «на хост» служба
awg-quick@awg0 поднимала сервер с NAT хоста и без правил — с 1.27.0 файла «до панели» в папке своего контейнера нет (он у
маршрутизатора), у контейнера приложения его не было никогда, — и до первого прохода панели режима хоста (9 с) клиенты шли
мимо выходов прямо в интернет: сайт за мёртвым выходом ответил клиенту 29 раз, имена — мимо «DNS на сервере».
Теперь `install` пишет файл сам (`movehost.write_hold`): те же правила, что пишет панель режима хоста; не собрались —
закрытые до панели; «Вернуть всё напрямую» — файлов нет.

python3 -m unittest tests.test_v127_p62
"""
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
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app import config, movehost, nftgen, system  # noqa: E402
from app.engine import Engine  # noqa: E402
from app.engine.server import closed_ruleset, v6_ruleset  # noqa: E402
from app.store import Store  # noqa: E402
from app.users import ServerManager  # noqa: E402

K = lambda c: c * 43 + "="       # noqa: E731 — ключ нужной формы

CONF = f"""[Interface]
PrivateKey = {K("A")}
Address = 10.8.1.0/24
ListenPort = 41234
Jc = 4

[Peer]
PublicKey = {K("B")}
AllowedIPs = 10.8.1.2/32
"""
HOLD = config.HOST_AWG_DIR + "/" + system.HOLD_NAME.format(iface="awg0")
HOLD6 = config.HOST_AWG_DIR + "/" + system.HOLD6_NAME.format(iface="awg0")


class HoldBeforeStartTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()                 # «корень хоста»
        self.src = tempfile.mkdtemp()                  # копия /opt/amnezia/awg контейнера (docker cp)
        self.addCleanup(shutil.rmtree, self.root)
        self.addCleanup(shutil.rmtree, self.src)
        with open(os.path.join(self.src, "awg0.conf"), "w") as f:
            f.write(CONF)
        with open(os.path.join(self.src, "clientsTable"), "w") as f:
            json.dump([{"clientId": K("B"), "userData": {"clientName": "Phone"}}], f)
        self.cmds, self.at_start, self.kernel, self.dumps = [], [], "", 0
        root, test = self.root, self

        class FakeHost(system.HostTarget):
            def host_path(s, p):
                return root + p

            def native(s, cmd, **kw):
                test.cmds.append(cmd)
                if cmd[:3] == ["systemctl", "enable", "--now"]:
                    # что лежит на хосте в миг запуска службы (её ExecStartPre читает файл до подъёма awg0)
                    test.at_start.append(test.host(HOLD))
                if cmd[:3] == ["nft", "list", "table"]:
                    return subprocess.CompletedProcess(cmd, 0 if test.kernel else 1, test.kernel, "")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            def is_up(s):
                return True

            def dump(s):
                test.dumps += 1
                raise system.SysError("awg show: awg show awg0 dump: Unable to access interface: No such device")
        for p in (mock.patch.object(movehost, "host_target", lambda: FakeHost(movehost.IFACE)),
                  mock.patch.object(system, "install_host_runtime"),
                  mock.patch.object(system, "open_firewall_udp"),
                  mock.patch.object(movehost.time, "sleep")):
            p.start()
            self.addCleanup(p.stop)
        before = Store().snapshot()["settings"].get("on_stop")
        self.addCleanup(lambda: Store().mutate(lambda s: s["settings"].__setitem__("on_stop", before)
                                               if before is not None else s["settings"].pop("on_stop", None)))

    def host(self, p):
        try:
            with open(self.root + p) as f:
                return f.read()
        except FileNotFoundError:
            return None

    def test_hold_is_on_the_host_before_the_service_starts(self):
        """Файл «до панели» — правила панели с отметкой HOLD_MARK (первый проход их сменит) — лежит до `enable --now`."""
        self.assertEqual(movehost.install(self.src), "port=41234 clients=1")
        self.assertEqual(len(self.at_start), 1)
        hold = self.at_start[0]
        self.assertIsNotNone(hold, "the service started with no rules before the panel: clients go past the exits")
        self.assertIn(nftgen.HOLD_MARK, hold)
        self.assertIn(f"table ip {config.NFT_TABLE}", hold)
        self.assertEqual(self.host(HOLD6), v6_ruleset("awg0"))

    def test_the_same_rules_the_panel_writes_in_host_mode(self):
        """Не «какие-то» правила, а ровно те, что панель режима хоста пишет в этот файл сама (Engine._save_hold)."""
        movehost.install(self.src)
        t = movehost.host_target()
        t.exists = True
        store = Store()
        eng = Engine(store)
        eng.target = t
        eng.clients = eng.srv.list_clients(t)
        self.assertEqual(self.host(HOLD), eng.hold_ruleset(t, store.snapshot()))

    def test_a_blocked_client_stays_blocked(self):
        """Личное «Блокировать» — и в правилах до первого прохода панели (Я13б.29), и когда имена клиентов не прочитались."""
        Store().mutate(lambda s: s["clients"].update({K("B"): {"outbound": "block"}}))
        self.addCleanup(lambda: Store().mutate(lambda s: s["clients"].pop(K("B"), None)))
        real = ServerManager.list_clients
        for broken in (False, True):
            self.at_start.clear()
            shutil.rmtree(self.root + "/etc", ignore_errors=True)       # сервера на хосте ещё нет
            with mock.patch.object(ServerManager, "list_clients", autospec=True, side_effect=lambda s, t, names=True, live=True, b=broken: (
                    1 / 0 if b and names else real(s, t, names=names, live=live))):
                movehost.install(self.src)
            self.assertRegex(self.at_start[0], r"ip saddr 10\.8\.1\.2 goto p_\d", broken)

    def test_an_old_container_file_is_not_taken(self):
        """Файл «до панели» прежней версии из папки своего контейнера (до 1.27.0) — правила другой цели: не берётся."""
        with open(os.path.join(self.src, system.HOLD_NAME.format(iface="awg0")), "w") as f:
            f.write("table ip awgr {\n # STALE-CONTAINER-RULES\n}\n")
        movehost.install(self.src)
        self.assertNotIn("STALE-CONTAINER-RULES", self.at_start[0] or "")
        self.assertIn(nftgen.HOLD_MARK, self.at_start[0] or "")

    def test_rules_that_dont_build_close_until_the_panel(self):
        """Правила не собрались — закрытые до панели: клиенты ждут её, а не идут мимо выходов (и перенос идёт дальше)."""
        with mock.patch.object(Engine, "hold_ruleset", side_effect=RuntimeError("no lists")):
            self.assertEqual(movehost.install(self.src), "port=41234 clients=1")
        self.assertEqual(self.at_start, [closed_ruleset("awg0")])
        self.assertEqual(self.host(HOLD6), v6_ruleset("awg0"))

    def test_return_everything_direct_writes_none(self):
        """«Когда панель останавливают: Вернуть всё напрямую» — без панели всё напрямую: файлов нет (и прежних тоже)."""
        Store().mutate(lambda s: s["settings"].__setitem__("on_stop", "restore"))
        os.makedirs(self.root + config.HOST_AWG_DIR, exist_ok=True)
        for p in (HOLD, HOLD6):
            with open(self.root + p, "w") as f:
                f.write("old")
        movehost.install(self.src)
        self.assertEqual(self.at_start, [None])
        self.assertIsNone(self.host(HOLD6))

    def test_switched_off_gets_them_too(self):
        """Выключенный в панели переезжает выключенным (служба не запускается) — файл всё равно на месте: включат — он нужен."""
        with mock.patch.object(system, "awg_off_load", return_value={}), \
                mock.patch.object(system, "awg_off_save"):
            movehost.install(self.src, off=True)
        self.assertIn(nftgen.HOLD_MARK, self.host(HOLD) or "")
        self.assertNotIn(["systemctl", "enable", "--now", "awg-quick@awg0"], self.cmds)

    def test_no_live_read_before_the_server_is_up(self):
        """Сервер на хосте ещё не поднят: клиенты — с диска, `awg show` не зовётся и ничего не пишется в журнал (тестовый VPS:
        строка установщика «AmneziaWG runs on the host: … awg show awg0 dump: Unable to access interface: No such device»)."""
        with self.assertNoLogs(level="WARNING"):
            movehost.install(self.src)
        self.assertEqual(self.dumps, 0)
        self.assertIn(nftgen.HOLD_MARK, self.at_start[0] or "")

    def test_undo_takes_its_rules_away(self):
        """Перенос не удался (`undo`): файлы «до панели» прочь, и таблицы, которые служба успела из них поставить (отметка
        HOLD_MARK), — тоже: контейнер снова главный, его правила — у маршрутизатора."""
        movehost.install(self.src)
        self.kernel = "table ip awgr {\n chain c_prerouting {\n  comment \"" + nftgen.HOLD_MARK + "\"\n }\n}\n"
        self.cmds.clear()
        movehost.undo()
        self.assertIsNone(self.host(HOLD))
        self.assertIsNone(self.host(HOLD6))
        self.assertIn(["nft", "delete", "table", "ip", config.NFT_TABLE], self.cmds)
        self.assertIn(["nft", "delete", "table", "ip6", "awgr6"], self.cmds)

    def test_undo_leaves_a_panel_table_alone(self):
        """Таблица без отметки «до панели» — правила самой панели (не этого переноса): `undo` её не трогает."""
        movehost.install(self.src)
        self.kernel = "table ip awgr {\n chain c_prerouting {\n }\n}\n"
        self.cmds.clear()
        movehost.undo()
        self.assertFalse([c for c in self.cmds if c[:2] == ["nft", "delete"]])


if __name__ == "__main__":
    unittest.main()

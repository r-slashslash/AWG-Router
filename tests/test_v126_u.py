"""Исправления по независимой проверке У (1.26.0): класс на находку. Каждый тест краснеет на коде до исправления
(v1.26.0, f788611) — проверено ломкой."""
import asyncio
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from app import awgserver, config, nftgen, notify, selfupdate, sniproxy, system  # noqa: E402
from app.engine import Engine  # noqa: E402
from tests.test_v126_l import FakeDocker  # noqa: E402
from tests.test_v126_t import DOCK, UP, AppFixture, netlink  # noqa: E402

ROOT_NFT = os.geteuid() == 0 and bool(shutil.which("nft")) and bool(shutil.which("unshare"))


def read(*path):
    with open(os.path.join(ROOT, *path), encoding="utf-8") as f:
        return f.read()


# ------------------------------------------------- У7: перезапуск контейнера самой панелью — тоже через ворота
class GateOnPanelRestartTest(AppFixture):
    """Ворота порта (О1) ставились только при запуске после перезагрузки, перезапуска Docker и падения. Кнопка
    «Перезапустить сервер AWG», настройки с перезапуском, копия, «интерфейс пропал», смена движка и порта перезапускали
    контейнер, поставленный не панелью, без них: клиент, подключившийся раньше правил, шёл мимо выходов и «Блокировать»."""

    def target(self, own=False):
        t = system.ContainerTarget("amnezia-awg2", 4242, "awg0", "/opt/amnezia/awg/awg0.conf", "x")
        # свой — с 1.27.0 тот, чей start.sh ставит стража из файла рядом с конфигом (проверка Ф, Ф2-01: свой на образе до
        # 1.27.0 с правилами «до панели» — как поставленный не панелью)
        files = {"/opt/amnezia/start.sh": "nft -f awgr-guard-awg0.nft" if own else "awg-quick up awg0",
                 "/opt/amnezia/awg/awgr-guard-awg0.nft": "# awgr-guard iface=awg0" if own else None}
        t.read_file = lambda p: files.get(p)
        return t

    def test_restart_and_start_go_through_the_gate(self):
        for how in ("restart", "stop-start"):
            self.order.clear()
            t = self.target()
            if how == "restart":
                t.restart()
            else:
                t.stop()                    # смена движка: stop, выгрузка модуля, start — файлы читаются до остановки
                t.read_file = lambda p: None
                t.start()
            docker = [x for x in self.order if x[0] == "docker"][-1]
            self.assertIn(("nft", "nft -f"), self.order, how)
            self.assertLess(self.order.index(("nft", "nft -f")), self.order.index(docker), how)
            self.assertIn("37810 timeout", self.runs[0][1])

    def test_own_container_puts_its_rules_up_itself(self):
        t = self.target(own=True)
        t.restart()
        t = self.target(own=True)
        t.stop()
        t.read_file = lambda p: None            # остановленный: файлы через /proc/<pid>/root уже не прочитать
        t.start()
        self.assertNotIn(("nft", "nft -f"), self.order)

    def test_docker_refused_opens_it_at_once(self):
        t = self.target()
        with mock.patch.object(system, "docker_api", side_effect=system.SysError("HTTP 500")):
            with self.assertRaises(system.SysError):
                t.restart()
        self.assertEqual(self.runs[-1][0][5:], ["nft", "delete", "table", "inet", system.GATE_TABLE])

    def test_port_change_both_ways(self):
        for own in (False, True):
            with mock.patch.object(system, "recreate_with_port") as rp:
                self.target(own).change_port(37810, 37811, "conf")
            self.assertEqual(rp.call_args.kwargs.get("gate"), not own)
        # новый контейнер и вернувшийся прежний — оба через ворота
        def api(method, path, **kw):
            self.order.append(("docker", path.rsplit("/", 1)[-1]))
            return {}
        with mock.patch.object(system, "_port_mark", return_value=None), mock.patch.object(system, "docker_api", api), \
                mock.patch.object(system, "_wait_iface", return_value=False), \
                mock.patch.object(system, "extra_networks", return_value={}):
            with self.assertRaises(system.SysError):
                system.recreate_with_port("amnezia-awg2", "/opt/amnezia/awg", "awg0", 37810, 37811, "c", gate=True)
        acts = [a for a in self.order if a[0] == "nft" or a[1].startswith(("start", "restart"))]
        self.assertEqual(acts[:4], [("nft", "nft -f"), ("docker", "start"), ("nft", "nft -f"), ("docker", "restart?t=3")])

    def test_recovery_after_a_cut_port_change(self):
        self.c.update(running=False, status="created")
        self.order.clear()
        self.assertEqual(system._start_created("amnezia-awg2"), "amnezia-awg2")
        self.assertEqual([a for a in self.order if a[1] != "update"][:2], [("nft", "nft -f"), ("docker", "start")])


# ------------------------------------------------- У6: опубликованный порт Docker у клиента через выход
class DockerPublishedViaExitTest(unittest.TestCase):
    """Сервер на хосте: метку выхода политика ставила раньше, чем Docker подменял адрес опубликованного порта, и
    соединение уходило в туннель выхода с адресом контейнера — служба на сервере не открывалась у клиентов через выход,
    «Напрямую — адрес» и (через посредника) у клиентов с правилами по доменам. Так было и в 1.25.0."""

    def gen(self, docker, **kw):
        return nftgen.generate("awg0", {"yt": ["192.0.2.0/24"]}, UP, {"rules": [], "default": 1,
                                                                     "domain": [(["yt"], 1)]}, {}, 10443,
                               docker=docker, **kw)

    def test_mark_off_after_docker_dnat(self):
        for d in (DOCK, {**DOCK, "open": True}):
            for kw in ({}, {"sni_wait": True}):             # и в правилах «до панели»
                txt = self.gen(d, **kw)
                ch = txt.split("chain c_docker {")[1].split("\n\t}")[0]
                self.assertIn("type filter hook prerouting priority dstnat + 10;", ch)
                self.assertIn(f'iifname "awg0" ct status dnat ip daddr @dock4 meta mark & 0xffff != '
                              f'{config.MARK_BLOCK:#x} meta mark set 0x0', ch)        # «Блокировать» — блок
                self.assertIn("set dock4", txt)
        self.assertNotIn("c_docker", self.gen(None))

    def test_network_test_checks_it(self):
        src = read("tests", "netns_e2e.py")
        part = src[src.index("def docker_ports"):src.index("def panel_dual_stack")]
        self.assertIn('panel_apply({"rules": [], "default": 1}, {}, docker=dock)', part)
        self.assertIn('go("203.0.113.5", 8080)', part)

    @unittest.skipUnless(ROOT_NFT, "nft -c — только от root")
    def test_kernel_accepts(self):
        for d in (DOCK, {**DOCK, "open": True}):
            netlink(self.gen(d))
            netlink(self.gen(d, sni_wait=True))

    def test_handler_connects_to_the_server_itself_without_the_exit(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        p = os.path.join(d, "sni.json")
        with open(p, "w") as f:
            f.write('{"listen": "10.8.1.1", "clients": "10.8.1.0/24"}')
        s = sniproxy.Sniffer(p)
        got = {}
        for dip, to in (("203.0.113.5", {"mark": 0x2001}), ("198.51.100.7", {"mark": 0x2001}),
                        ("203.0.113.5", {"socks": {"ip": "192.0.2.9", "port": 1080}})):
            sock = mock.MagicMock()
            sock.getpeername.return_value = ("10.8.1.2", 50000)
            sock.getsockname.return_value = ("10.8.1.1", 10443)
            sock.getsockopt.return_value = struct.pack("!HH4s8x", socket.AF_INET, 443, socket.inet_aton(dip))
            up = mock.AsyncMock(side_effect=OSError("stop"))
            with mock.patch.object(sniproxy, "peek_name", mock.AsyncMock(return_value=(b"x", "cloud.example"))), \
                    mock.patch.object(s, "decide_rule", return_value=(to, "yt", 0)), \
                    mock.patch.object(s, "open_upstream", up), \
                    mock.patch.object(sniproxy, "own_addrs", return_value=frozenset({"203.0.113.5"})):
                asyncio.run(s.client(sock))
            got[(dip, "socks" in to)] = up.await_args.args[0]
        self.assertEqual(got[("203.0.113.5", False)].get("mark"), 0)
        self.assertFalse(got[("203.0.113.5", True)].get("socks"))
        self.assertEqual(got[("198.51.100.7", False)].get("mark"), 0x2001)         # чужой адрес — по правилам

    def test_own_addresses_from_the_kernel_table(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        p = os.path.join(d, "fib_trie")
        with open(p, "w") as f:
            f.write("Local:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 127.0.0.1\n        /32 host LOCAL\n"
                    "     |-- 203.0.113.5\n        /32 host LOCAL\n     |-- 203.0.113.255\n        /32 link BROADCAST\n"
                    "     |-- 10.0.0.0\n        /8 host LOCAL\n")
        with mock.patch.dict(sniproxy._own, {"at": -1e9, "ips": frozenset()}):
            self.assertEqual(sniproxy.own_addrs(p), {"127.0.0.1", "203.0.113.5"})
            self.assertEqual(sniproxy.own_addrs("/nonexistent"), {"127.0.0.1", "203.0.113.5"})   # раз в OWN_EVERY


# ------------------------------------------------- У1: возврат ниже 1.26.0 — замок установщика и прохода панели
class AutostartLockTest(unittest.TestCase):
    """Проход панели, проверивший отметку «идёт установщик» за миг до неё, выключал контейнеру автозапуск уже после того,
    как установщик его вернул: на старом выпуске контейнер после перезагрузки не поднимался, VPN — ни у кого."""

    @unittest.skipUnless(shutil.which("flock") and shutil.which("bash"), "нужен flock")
    def test_installer_waits_for_a_pass_that_looked_before_the_mark(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        data = os.path.join(d, "data")
        os.makedirs(data)
        dk = FakeDocker(**{"amnezia-awg2": {"policy": "always", "running": True, "status": "running"}})
        src = read("install.sh")
        upd = src[src.index('if [ "$_update" = 1 ]; then'):src.index("_args=()")]
        line = next(x for x in upd.splitlines() if '"$_target/data/installing"' in x).strip()
        entered, go = threading.Event(), threading.Event()
        real_off = system.app_autostart_off

        def slow_off(name):                  # Docker ответил медленно: между проверкой отметки и чтением политики
            entered.set()
            go.wait(10)
            return real_off(name)
        e = Engine.__new__(Engine)
        e.event = mock.Mock()
        t = mock.Mock(kind="container")
        t.name = "amnezia-awg2"
        installing = os.path.join(data, "installing")
        with mock.patch.object(system, "AUTOSTART_LOCK", os.path.join(data, "autostart.lock"), create=True), \
                mock.patch.object(system, "APP_AUTOSTART", os.path.join(data, "app-autostart.json")), \
                mock.patch.object(selfupdate, "INSTALLING", installing), \
                mock.patch.object(system, "docker_get", dk.get), mock.patch.object(system, "docker_api", dk.api), \
                mock.patch.object(config, "DRY_RUN", False), mock.patch.object(e, "_hold_path", return_value=None), \
                mock.patch.object(system, "app_autostart_off", slow_off):
            th = threading.Thread(target=e._app_autostart, args=(t, {"settings": {"on_stop": "keep"}}))
            th.start()
            self.assertTrue(entered.wait(5))
            p = subprocess.Popen(["bash", "-c", line], env={**os.environ, "_target": d})
            time.sleep(0.6)
            early = os.path.exists(installing)
            go.set()
            th.join(10)
            p.wait(40)
            self.assertFalse(early, "отметка записана, пока проход между проверкой и выключением")
            self.assertTrue(os.path.exists(installing))
            system.app_autostart_back()          # следующая строка установщика
            self.assertEqual(dk.cs["amnezia-awg2"]["policy"], "always")
            # отметка свежая — следующий проход политику не трогает
            e._app_autostart(t, {"settings": {"on_stop": "keep"}})
            self.assertEqual(dk.cs["amnezia-awg2"]["policy"], "always")

    def test_lock_not_taken_skips_the_step(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        lock = os.path.join(d, "autostart.lock")
        e = Engine.__new__(Engine)
        e.event = mock.Mock()
        t = mock.Mock(kind="container")
        t.name = "amnezia-awg2"
        import fcntl
        fd = os.open(lock, os.O_RDWR | os.O_CREAT)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        with mock.patch.object(system, "AUTOSTART_LOCK", lock), mock.patch.object(config, "DRY_RUN", False), \
                mock.patch.object(e, "_hold_path", return_value=None), \
                mock.patch.object(selfupdate, "installer_running", return_value=False), \
                mock.patch.object(system, "app_autostart_off") as off:
            orig = system.autostart_lock
            with mock.patch.object(system, "autostart_lock", lambda: orig(wait=0.2)):
                e._app_autostart(t, {"settings": {"on_stop": "keep"}})
        off.assert_not_called()


# ------------------------------------------------- У2: «остановлен руками» — и после перезапуска панели
class HandAfterPanelRestartTest(AppFixture):
    """Ответ «остановлен командой Docker» панель помнила только в памяти, а журнал Docker (~256 событий) проверка здоровья
    самой панели переписывает за ~43 минуты: после её перезапуска или обновления остановленный человеком контейнер
    считался упавшим и запускался. Теперь ответ и на диске — до перезапуска Docker или перезагрузки."""

    def setUp(self):
        super().setUp()
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        self.run_id = "boot-1 4242:777"
        self.real_run = getattr(system, "_docker_run", None)
        for p in (mock.patch.object(system, "APP_HAND", os.path.join(d, "app-hand.json"), create=True),
                  mock.patch.object(system, "_docker_run", lambda proc="/proc": self.run_id, create=True)):
            p.start()
            self.addCleanup(p.stop)

    def panel_restarted(self, events_gone=True):
        system._app_hand.clear()
        system._app_kicked.clear()
        if events_gone:
            self.d.events.clear()            # журнал Docker уже переписан

    def test_remembered_until_docker_restarts(self):
        self.exited(137, hand_at=12)
        self.assertIsNone(system.start_app_container())
        self.panel_restarted()
        self.assertIsNone(system.start_app_container())
        self.panel_restarted()
        self.run_id = "boot-1 5151:999"          # Docker перезапущен: как Docker с автозапуском — запустить
        self.assertEqual(system.start_app_container(), "amnezia-awg2")

    def test_reboot_and_unknown_docker(self):
        self.exited(137, hand_at=12)
        self.assertIsNone(system.start_app_container())
        self.panel_restarted()
        self.run_id = "boot-2 4242:777"
        self.assertEqual(system.start_app_container(), "amnezia-awg2")
        self.run_id = ""                         # не поняли, какой запуск Docker, — записи не верим
        self.c.update(running=False, status="exited")
        self.panel_restarted()
        self.assertEqual(system.start_app_container(), "amnezia-awg2")

    def test_crash_is_not_written(self):
        self.exited(137)
        self.assertEqual(system.start_app_container(), "amnezia-awg2")
        self.assertFalse(os.path.exists(system.APP_HAND))

    def test_docker_run_from_proc(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)

        def proc(pid, comm, start):
            os.makedirs(os.path.join(d, pid), exist_ok=True)
            with open(os.path.join(d, pid, "comm"), "w") as f:
                f.write(comm + "\n")
            with open(os.path.join(d, pid, "stat"), "w") as f:
                f.write(f"{pid} ({comm}) S 1 1 1 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 9 0 {start} 1 2 3\n")
        os.makedirs(os.path.join(d, "sys", "kernel", "random"))
        with open(os.path.join(d, "sys", "kernel", "random", "boot_id"), "w") as f:
            f.write("b-1\n")
        proc("11", "containerd", 500)
        proc("812", "dockerd", 1234)
        run = self.real_run
        self.assertEqual(run(d), "b-1 812:1234")
        proc("812", "dockerd", 9999)                                     # перезапуск Docker
        self.assertEqual(run(d), "b-1 812:9999")
        os.unlink(os.path.join(d, "812", "comm"))
        self.assertEqual(run(d), "")                                     # dockerd не найден — записи нет


# ------------------------------------------------- У4: копия с fc00::/7 за роутером
class AllowedIpsUlaTest(unittest.TestCase):
    """Проверка AllowedIPs копии (Т12) отказывала сети больше /8 и у IPv6: вся частная сеть IPv6 `fc00::/7` у роутера
    «сайт-к-сайту» (её так и пишут) — копия целиком не восстанавливалась."""

    def test_private_ipv6_range(self):
        self.assertTrue(awgserver.allowed_ips_ok("10.8.1.2/32, fc00::/7"))
        for bad in ("10.8.1.2/32, fc00::/6", "10.8.1.2/32, 2000::/3", "10.8.1.2/32, ::/1", "fc00::/7"):
            self.assertFalse(awgserver.allowed_ips_ok(bad), bad)


# ------------------------------------------------- У3: NAT сервера на хосте при его подъёме
class HostStartingTest(unittest.TestCase):
    """Первый проход после запуска панели проверял правила PostUp сервера на хосте, если интерфейс есть. А PostUp
    awg-quick ставит последним, после маршрута на каждого клиента: при загрузке панель успевала раньше — правила
    дважды и ложное «правила файрвола сброшены»."""

    def test_not_while_the_service_starts(self):
        from tests import test_v121f
        o = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
        o.setUp()
        self.addCleanup(o.doCleanups)
        o.t.kind, o.t.key = "host", "host:awg0"
        o.t.is_up.return_value = True
        o.t.starting.return_value = True
        with mock.patch.object(o.e, "_host_nat_back") as back, mock.patch.object(o.e, "_addr_pass"):
            o.reconcile(o.t)
        back.assert_not_called()

    def test_service_state(self):
        t = system.HostTarget("awg0")
        for state, unit, want in (("activating", 0, True), ("active", 0, False), ("activating", 1, False)):
            def native(cmd, **kw):
                rc = unit if cmd[1] == "cat" else 0
                return subprocess.CompletedProcess(cmd, rc, state + "\n" if cmd[1] == "is-active" else "", "")
            t.native = native
            self.assertEqual(t.starting(), want, (state, unit))


# ------------------------------------------------- У5: «Найти» не ждёт Telegram 15 с
class FindQuickTest(unittest.TestCase):
    """Первое нажатие «Найти» ждало имя бота у Telegram (getMe) со сроком 15 с и запасными путями — при молчащем
    Telegram код появлялся через 15 с и позже."""

    def test_silent_telegram(self):
        from app.api import telegram as tgapi
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        self.addCleanup(srv.close)
        with mock.patch.object(notify, "API", f"http://127.0.0.1:{srv.getsockname()[1]}"), \
                mock.patch.object(notify, "router", None), \
                mock.patch.object(tgapi, "GETME_SECS", 0.5, create=True), \
                mock.patch.dict(tgapi.__dict__.setdefault("_names", {}), clear=True), \
                mock.patch.object(tgapi, "bot", mock.Mock(_st={})):
            t0 = time.monotonic()
            self.assertEqual(tgapi._bot_name({"token": "123456:" + "A" * 35, "via": "direct"}), {})
            self.assertLess(time.monotonic() - t0, 3)
        self.assertLessEqual(tgapi.GETME_SECS, 3)

    def test_known_name_at_once(self):
        from app.api import telegram as tgapi
        with mock.patch.object(notify, "_post_once", side_effect=AssertionError("asked Telegram")), \
                mock.patch.object(notify, "_post", side_effect=AssertionError("asked Telegram")), \
                mock.patch.dict(tgapi.__dict__.setdefault("_names", {}), clear=True), \
                mock.patch.object(tgapi, "bot", mock.Mock(_st={"me": {"bot": "123456", "username": "my_bot"}})):
            self.assertEqual(tgapi._bot_name({"token": "123456:" + "A" * 35, "via": "direct"}), {"bot": "my_bot"})


# ------------------------------------------------- У8: защиты исправлений Т, которые не ловил ни один тест
class GateDeadlineTest(unittest.TestCase):
    """Срок ворот: упади панель между закрытием и открытием — столько VPN не работает ни у кого (поломка U04)."""

    def test_at_most_30_seconds(self):
        self.assertLessEqual(system.GATE_SECS, 30)
        runs = []
        with mock.patch.object(system, "run", lambda cmd, **kw: runs.append(kw.get("input"))), \
                mock.patch.dict(system._gate, {"on": False}):
            system.gate_close([51820])
        self.assertIn(f"51820 timeout {system.GATE_SECS}s", runs[0])


class DockerLogWindowTest(AppFixture):
    """Журнал Docker — с секунды запуска по «сейчас»: `docker stop` в первую секунду после запуска и только что сделанный
    должны быть видны (поломки U06, U07; поддельный Docker теперь отдаёт события только между since и until)."""

    def test_stop_in_the_same_second_as_the_start(self):
        self.exited(137)
        start = system._docker_ns(self.c["started"])
        self.d.events.append(("id-amnezia-awg2", "kill", start + 5 * 10 ** 8))      # через 0,5 с, та же секунда
        self.assertIsNone(system.start_app_container())

    def test_stop_just_now(self):
        self.exited(137, hand_at=1)
        self.assertIsNone(system.start_app_container())


class AllowedIpsSixPiecesTest(unittest.TestCase):
    """«Весь интернет» в копии кусками — и для IPv6: 256 сетей /8 у двух клиентов (поломка U10)."""

    def test_ipv6_eights(self):
        eights = [f"{i:02x}00::/8" for i in range(256)]
        nets = [awgserver.ipaddress.ip_network(n) for n in eights]
        self.assertTrue(awgserver.covers_all(nets))
        self.assertFalse(awgserver.covers_all(nets[1:]))
        peers = [awgserver.Peer(public_key="a", allowed_ips=", ".join(["10.8.1.2/32", *eights[:128]])),
                 awgserver.Peer(public_key="b", allowed_ips=", ".join(["10.8.1.3/32", *eights[128:]]))]
        self.assertTrue(awgserver.peers_cover_all(peers))


class DockerDnsOnStartTest(unittest.TestCase):
    """По запуску контейнера — и новый адрес AmneziaDNS, а не только новые сети (поломка U14): иначе DNS приложения до
    минуты закрыт клиентам."""

    def test_dns_address_changed(self):
        e = Engine.__new__(Engine)
        e.wake = mock.Mock()
        e._dock = (time.time(), ["172.29.172.0/24"], ["172.29.172.254"])
        with mock.patch.object(system, "docker_nets", return_value=(["172.29.172.0/24"], ["172.29.172.2"])):
            e.docker_started()
        e.wake.set.assert_called_once()
        self.assertEqual(e._dock[2], ["172.29.172.2"])


if __name__ == "__main__":
    unittest.main()

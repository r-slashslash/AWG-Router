"""1.27.0, решения проверки Ч, часть 2: «мимо выходов» и «VPN нет ни у кого». Контейнера AmneziaWG нет — WireGuard и SOCKS5
работают дальше (Ч2а2.01); Docker молчит — ничего не останавливать (Ч6.11), кабель SOCKS5 закрыт (Ч6.01), пересозданный
сокет Docker находится (Ч6.10); ворота портов без срока и не чужим программам (Ч2а3.03, Ч2а5.01, Ч6.24); автозапуск своего
контейнера не теряется (Ч2а3.02); DNS клиентов — у того, кто отвечает сейчас (Ч1б.01, Ч1б.03); смена пути с выхода SOCKS5 не
оставляет соединение висеть (Ч3б.10); лимит отдачи на мосту с br_netfilter (Ч2б.04). Каждая защита — тестом, который
краснеет при её поломке (проверено ломкой: скрипт вне репозитория)."""
import contextlib
import http.client
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from app.engine import Engine  # noqa: E402
from app.engine import routes as routes_mod  # noqa: E402
from app import config, ctflush, dnsaway, i18n, leave, nftgen, routernet, selfupdate, socksbox, system, uninstall, users, wginput  # noqa: E402
import test_v121f  # noqa: E402
import test_v127_away as aw  # noqa: E402
import test_v127_awgoff as ta  # noqa: E402
import test_v127_awgoff2 as ta2  # noqa: E402
import test_v127_newinstall as tn  # noqa: E402
import test_v127_router as tr  # noqa: E402
import test_v127_socksbox as tsb  # noqa: E402
import test_v127_wg as tw  # noqa: E402

NAME = ta.NAME
ROOT_NET = os.geteuid() == 0 and shutil.which("nft") and shutil.which("unshare")
TUN = os.path.exists("/dev/net/tun")


def cp(out="", rc=0, err=""):
    return subprocess.CompletedProcess([], rc, out, err)


def patch(case, *ps):
    for p in ps:
        p.start()
        case.addCleanup(p.stop)


# ------------------------------------------------------------------------------ Ч6.10: сокет Docker пересоздан на хосте
class DockerSocketTest(unittest.TestCase):
    """Docker перезапустили — файл сокета на хосте новый, а смонтированный в панель — прежний, мёртвый: панель не видела Docker
    до своего перезапуска."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.mount, self.host = os.path.join(self.d, "mount.sock"), os.path.join(self.d, "host.sock")
        patch(self, mock.patch.object(config, "DOCKER_SOCK_MOUNT", self.mount),
              mock.patch.object(config, "DOCKER_SOCK_HOST", self.host),
              mock.patch.object(config, "DOCKER_SOCK", self.mount))

    def docker(self, path, answer="ok"):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(path)
        s.listen(4)
        self.addCleanup(s.close)

        def loop():
            while True:
                try:
                    c, _ = s.accept()
                except OSError:
                    return
                with c:
                    c.recv(4096)
                    body = json.dumps({"who": answer}).encode()
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
        threading.Thread(target=loop, daemon=True).start()

    def dead(self, path):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(path)
        s.close()                               # файл есть, слушать некому — как прежний сокет после перезапуска Docker

    def test_dead_mount_goes_to_the_hosts_socket(self):
        self.dead(self.mount)
        self.docker(self.host, "new")
        self.assertEqual(system.docker_get("/info"), {"who": "new"})

    def test_mount_gone(self):
        self.docker(self.host, "new")
        self.assertEqual(system.docker_get("/info"), {"who": "new"})

    def test_live_mount_is_used(self):
        self.docker(self.mount, "mount")
        self.docker(self.host, "host")
        self.assertEqual(system.docker_get("/info"), {"who": "mount"})

    def test_docker_is_down(self):
        self.dead(self.mount)                   # и на хосте сокета нет: Docker остановлен — прежняя ошибка связи
        with self.assertRaises(ConnectionRefusedError):
            system.docker_get("/info")

    def test_own_socket_path_has_no_second_way(self):
        """DOCKER_SOCK задан человеком — другой Docker спрашивать нельзя."""
        self.docker(self.host, "other")
        with mock.patch.object(config, "DOCKER_SOCK", os.path.join(self.d, "mine.sock")), self.assertRaises(FileNotFoundError):
            system.docker_get("/info")

    def test_a_silent_docker_is_asked_once(self):
        """Не ответил за срок — не «мёртвый файл»: второй раз столько же не ждать."""
        tried = []

        class S:
            def settimeout(self, t): ...
            def close(self): ...

            def connect(self, path):
                tried.append(path)
                raise TimeoutError("timed out")
        with mock.patch.object(system.socket, "socket", lambda *a: S()), self.assertRaises(TimeoutError):
            system.docker_get("/info")
        self.assertEqual(tried, [self.mount])


# ------------------------------------------------------------------------------------ Ч6.01: папка установки и кабель SOCKS5
class SilentDockerNetsTest(unittest.TestCase):
    """Режим хоста, Docker молчит: подсети WireGuard и SOCKS5 — из файлов в папке установки, а её панель каждый проход
    спрашивала у Docker. Пустой ответ снимал правила: пользователи SOCKS5 шли прямо с сервера мимо выходов."""

    def test_folder_is_remembered(self):
        labels = {"Config": {"Labels": {"com.docker.compose.project.working_dir": "/opt/awg-router"}}}
        with mock.patch.object(selfupdate, "_dir", None):
            with mock.patch.object(system, "docker_get", return_value=labels):
                self.assertEqual(selfupdate.host_dir(), "/opt/awg-router")
            for e in (TimeoutError("timed out"), system.SysError("Docker API: HTTP 500")):
                with mock.patch.object(system, "docker_get", side_effect=e):
                    self.assertEqual(selfupdate.host_dir(), "/opt/awg-router")

    def test_a_failure_is_not_remembered(self):
        with mock.patch.object(selfupdate, "_dir", None):
            with mock.patch.object(system, "docker_get", side_effect=TimeoutError("timed out")), \
                    self.assertRaises(selfupdate.UpdateError):
                selfupdate.host_dir()
            with mock.patch.object(system, "docker_get", return_value={
                    "Mounts": [{"Destination": "/data", "Source": "/srv/panel/data"}]}):
                self.assertEqual(selfupdate.host_dir(), "/srv/panel")

    def target(self, socks_net=None):
        t = system.HostTarget("awg0")
        t.exists = True
        t.wg_net, t.socks_net = tw.WG_NET, socks_net
        return t

    def closed(self, t, cable):
        real = os.path.isdir
        with mock.patch.object(system.os.path, "isdir",
                               lambda p: cable if p == f"/sys/class/net/{config.SOCKS_IFACE}" else real(p)):
            return system.closed_ifaces(t)

    def test_cable_without_a_subnet_is_closed(self):
        self.assertIn(config.SOCKS_IFACE, self.closed(self.target(), cable=True))

    def test_working_or_absent_input_is_not(self):
        self.assertNotIn(config.SOCKS_IFACE, self.closed(self.target(), cable=False))       # выключен: кабеля нет
        t = self.target("10.8.3.0/24")
        self.assertIn(config.SOCKS_IFACE, system.client_ifaces(t))
        self.assertNotIn(config.SOCKS_IFACE, self.closed(t, cable=True))

    def test_closed_means_refused(self):
        r = nftgen.generate(["awg0"], {}, [], {"rules": [], "default": "direct"}, {}, closed_ifaces=[config.SOCKS_IFACE])
        self.assertIn(f'iifname "{config.SOCKS_IFACE}" reject with icmp type admin-prohibited', r)


# ---------------------------------------------------------------------------------------- Ч6.11: Docker молчит
class DockerSilentTest(unittest.TestCase):
    """Режим контейнера: один ответ Docker позже срока — и панель останавливала все выходы."""

    def setUp(self):
        o = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
        o.setUp()
        self.addCleanup(o.doCleanups)
        self.e = o.e
        self.e._stop_all = mock.Mock()
        self.e.event = mock.Mock()
        self.t = tr.FakeRouter(tr.FakeSrv())
        patch(self, mock.patch.object(config, "DRY_RUN", False))

    def run_pass(self, error, gone=False, target=True):
        self.e.target = self.t if target else None
        self.e.applied_hash = "h1"
        with mock.patch.object(self.t, "gone", return_value=gone), \
                mock.patch.object(system, "discover", side_effect=error):
            self.e.reconcile()

    def keys(self):
        return [c.args[1].key for c in self.e.event.call_args_list]

    def test_live_router_is_left_alone(self):
        for e in (TimeoutError("timed out"), ConnectionRefusedError("refused"), http.client.IncompleteRead(b"")):
            self.run_pass(e)
        self.e._stop_all.assert_not_called()
        self.assertIs(self.e.target, self.t)
        self.assertEqual(self.e.applied_hash, "h1")
        self.assertEqual(self.keys(), ["ev.docker_silent"])             # сказать — один раз на молчание
        self.assertEqual(self.e.target_error.key, "ev.docker_silent")

    def test_dead_router_is_lost(self):
        self.run_pass(TimeoutError("timed out"), gone=True)
        self.e._stop_all.assert_called_once()
        self.assertIsNone(self.e.target)

    def test_an_answer_of_docker_is_not_silence(self):
        self.run_pass(system.SysError(i18n.Msg("sys.no_container")))
        self.e._stop_all.assert_called_once()
        self.assertIsNone(self.e.target)

    def test_said_again_after_it_answered(self):
        self.run_pass(TimeoutError("timed out"))
        self.e._docker_quiet = False                                     # проход с ответом (reconcile, после discover)
        self.run_pass(TimeoutError("timed out"))
        self.assertEqual(self.keys(), ["ev.docker_silent"] * 2)

    def test_answer_clears_the_silence(self):
        o = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
        o.setUp()
        self.addCleanup(o.doCleanups)
        o.e._docker_quiet = True
        o.reconcile(o.t)
        self.assertFalse(o.e._docker_quiet)

    def test_first_pass_without_a_target(self):
        self.run_pass(TimeoutError("timed out"), target=False)           # прежней цели нет: держать нечего
        self.e._stop_all.assert_called_once()


# ------------------------------------------------------------------------------------ Ч2а2.01: контейнера AmneziaWG нет
class GoneFixture(ta.TmpData):
    """Docker без контейнера AmneziaWG; файлы своего контейнера — на диске хоста или нет."""

    def setUp(self):
        super().setUp()
        self.names, self.silent = [], False
        self.data = os.path.join(self.tmp, "awg-server", "data")

        def get(path):
            if self.silent:
                raise TimeoutError("timed out")
            if path.startswith("/containers/json"):
                return [{"Names": ["/" + n]} for n in self.names]
            return None
        patch(self, mock.patch.object(config, "AWG_MODE", "container"), mock.patch.object(config, "HOST_ROOT", ""),
              mock.patch.object(config, "AWG_CONTAINER", ""), mock.patch.object(config, "DRY_RUN", False),
              mock.patch.object(selfupdate, "_dir", self.tmp),
              mock.patch.object(selfupdate, "installer_running", return_value=False),
              mock.patch.object(system, "_mode_move_marked", return_value=False),
              mock.patch.object(system, "_app_saved", return_value={}),
              mock.patch.object(system, "docker_get", side_effect=get),
              mock.patch.object(system, "start_app_container", return_value=None),
              mock.patch.object(system, "_port_mark_get", return_value={}),
              mock.patch.object(system, "recover_renamed", return_value=None),
              mock.patch.object(system, "find_amnezia_any", return_value=None),
              mock.patch.object(system, "find_amnezia_container", return_value=None),
              mock.patch.object(system, "awg_hand_stopped", return_value=None),
              mock.patch.object(system, "router_target", side_effect=lambda s: tr.FakeRouter(s)))

    def files(self):
        os.makedirs(self.data)
        with open(os.path.join(self.data, "awg0.conf"), "w") as f:
            f.write(ta.CONF)


class AwgGoneTest(GoneFixture):
    """`docker system prune` удаляет остановленный контейнер AmneziaWG: панель теряла цель, и не работало ничего."""

    def test_both_switch_positions(self):
        self.files()
        for on in (True, False):
            t = system.discover(awg_on=on, missing_ok=True)
            self.assertEqual(t.kind, "router")
            s = t.server
            self.assertTrue(isinstance(s, system.AwgOff) and s.missing and s.exists and t.exists, on)
            self.assertEqual(s.hand, on)
            self.assertEqual(s.read_file(s.conf_path), ta.CONF)         # сервер — из файлов на диске
            self.assertEqual(t.client_net(), "10.8.1.0/24")
            self.assertEqual(s.off_msg().key, "srv.awg_gone")

    def test_without_files(self):
        # файлов нет — спрашивать их у Docker (архив контейнера, которого нет) каждым чтением незачем
        patch(self, mock.patch.object(system, "_archive_read", side_effect=AssertionError("asked Docker")))
        t = system.discover(awg_on=True, missing_ok=True)
        self.assertFalse(t.server.exists)
        self.assertTrue(t.exists)                                        # маршрутизатор с WireGuard и SOCKS5 работает
        self.assertTrue(system.awg_absent(t))
        self.assertEqual(system.awg_place(t), config.AWG_INIT_SUBNET)
        self.assertEqual(system.input_nets(t), [])
        with self.assertRaises(system.SysError):
            t.server.write_file(t.server.conf_path, "x")

    def test_other_callers_still_get_the_error(self):
        """Удаление и перенос: «контейнера нет» — ошибкой, маршрутизатор заново не создавать."""
        self.files()
        with self.assertRaises(system.SysError):
            system.discover()
        system.router_target.assert_not_called()

    def test_silent_docker_is_not_gone(self):
        self.files()
        self.silent = True
        with self.assertRaises(TimeoutError):
            system.discover(awg_on=True, missing_ok=True)
        system.start_app_container.assert_not_called()                  # сразу: каждый следующий вопрос ждал бы ещё 10 с
        with self.assertRaises(system.SysError):
            system.discover(awg_on=True)                                 # остальным — как раньше

    def test_there_is_one(self):
        self.files()
        for n in ("amnezia-awg2", "amnezia-awg2-prev-20261215-101010", "amnezia-awg2-app-20261215-101010"):
            self.names = [n]
            self.assertIsNone(system.awg_gone(), n)                      # упал, перезапускается, оборванное обновление
        self.names = ["amnezia-awg2-empty-20261215-101010", "web"]       # отложенный нарочно сервером уже не будет
        self.assertIsNotNone(system.awg_gone())
        with mock.patch.object(system, "_port_mark_get", return_value={"old": "amnezia-awg2-old-20261215-101010"}):
            self.names = ["amnezia-awg2-old-20261215-101010"]
            self.assertIsNone(system.awg_gone())                         # оборванная смена порта: вернёт recover_renamed
        self.assertIsNotNone(system.awg_gone())

    def test_the_installer_is_making_it(self):
        self.files()
        with mock.patch.object(selfupdate, "installer_running", return_value=True):
            self.assertIsNone(system.awg_gone())

    def test_files_of_an_older_server_are_not_taken(self):
        """Сервером был контейнер не панелью: файлы прежнего своего сервера рядом — не он."""
        self.files()
        with mock.patch.object(system, "_app_saved", return_value={NAME: "always"}):
            self.assertFalse(system.awg_gone().exists)
        system.awg_off_save({"mode": "container", "name": NAME, "policy": "no", "own": False})
        self.assertFalse(system.awg_gone().exists)
        system.awg_off_save({"mode": "container", "name": NAME, "policy": "always", "own": True})
        self.assertTrue(system.awg_gone().exists)


class GonePassTest(GoneFixture):
    """Проход движка на такой цели: новые WireGuard и SOCKS5 создаются, вкладка «Сервер» и API работают."""

    def gone(self, hand=True, base="container"):
        t = tr.FakeRouter(system.AwgOff(NAME, "awg0", "/opt/amnezia/awg/awg0.conf", base, None, hand=hand, missing=True))
        self.assertFalse(t.server.exists)
        return t

    def test_new_servers_are_made(self):
        f = tn.OffFilesTest("test_new_install_makes_both")
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.t = self.gone()
        f.run_pass(f.st(wg=False, socks=False))
        w, s = wginput.read_conf(f.wgd), socksbox.read_conf(f.sd)
        self.assertEqual(str(w.network.network), "10.8.2.0/24")         # место AmneziaWG (10.8.1.0/24) — свободно
        self.assertEqual(str(s.network.network), "10.8.3.0/24")
        f.run_pass(f.st(wg=True, socks=True))
        self.assertEqual(wginput.ensure.call_args.args[1], config.AWG_INIT_SUBNET)
        self.assertIsNotNone(socksbox.ensure.call_args.args[3])          # None — «ждать подсеть AmneziaWG»: ждал бы вечно

    def test_event_once_and_gates_go(self):
        e = tr.eng()
        with mock.patch.object(e, "_gate_left") as left:
            for _ in range(3):
                e._sync_awg_switch(self.gone(), tr.st())
        self.assertEqual([c.args[1].key for c in e.event.call_args_list], ["ev.awg_gone"])
        left.assert_called_once_with()

    def test_switched_off_says_nothing(self):
        e = tr.eng()
        with mock.patch.object(e, "_gate_left"), mock.patch.object(system, "awg_switch_off_container", return_value=False):
            e._sync_awg_switch(self.gone(hand=False), tr.st(awg_on=False))
        e.event.assert_not_called()

    def test_out_guard_keeps_the_others(self):
        """Защита хоста «клиент — только через маршрутизатор» — и без подсети AmneziaWG: подсети WireGuard и SOCKS5 в ней."""
        e, t = tr.eng(), self.gone()
        t.wg_net = tw.WG_NET
        with mock.patch.object(routernet, "bridges_of", return_value=["docker0"]), \
                mock.patch.object(routernet, "outguard_apply") as out:
            e._sync_outguard(t)
            out.assert_called_once_with([tw.WG_NET], ["docker0"])
            out.reset_mock()
            t.wg_net = None
            e._sync_outguard(t)                                          # клиентов нет вовсе — и защищать нечего
        out.assert_not_called()

    def manager(self, t, **settings):
        e = tr.eng()
        e.target, e.lock = t, threading.RLock()
        e.store = mock.Mock()
        state = {"settings": {"panel_dns": False, **settings}, "routing": {}, "upstreams": [], "clients": {}}
        e.store.snapshot.side_effect = lambda: json.loads(json.dumps(state))
        return e.srv

    def test_no_clients_not_an_error(self):
        m = self.manager(self.gone())
        sc, rows = m.load(m._target())
        self.assertEqual((sc.peers, rows), ([], []))

    def test_new_client_is_refused(self):
        with self.assertRaises(users.UserError) as x:
            self.manager(self.gone()).add_client("phone")
        self.assertEqual(x.exception.msg.key, "srv.awg_gone")


class GoneApiTest(ta2.ApiBase):
    """Вкладка «Сервер» без контейнера AmneziaWG: WireGuard, SOCKS5, DNS и выключатели — на месте, поля AmneziaWG — отказ со
    строкой, чем его вернуть."""

    def gone(self, files, on=True, base="container"):
        a = ta.off_files(self.tmp, base_kind=base)
        if not files:
            os.unlink(os.path.join(self.tmp, "srv", "awg0.conf"))
        g = system.AwgOff(NAME, "awg0", a.conf_path, base, a._path_of, hand=on, missing=True)
        self.assertEqual(g.exists, files)
        self.e.target, self.e.public_v4 = tr.FakeRouter(g), None
        self.e.store.mutate(lambda s: s["settings"].update(awg_on=on))
        return g

    def refused(self):
        for body, field in (({"port": 51821}, "port"), ({"address": "10.9.0.0/24"}, "address"), ({"params": {"S1": "77"}}, "params")):
            with self.assertRaises(users.UserError) as cm:
                self.m.update_server(body)
            self.assertEqual((cm.exception.msg.key, cm.exception.msg.p["field"]), ("srv.awg_gone", field))

    def test_no_files(self):
        self.gone(files=False)
        v = self.m.server_view()
        self.assertEqual((v["exists"], v["gone"], v["absent"], v["can_init"], v["port"], v["address"], v["server_pub"]),
                         (True, True, True, False, None, "", ""))
        self.assertIn("wg", v)
        self.refused()
        self.gone(files=False, on=False)
        self.refused()                          # и выключенному: на диске менять нечего

    def test_files_and_switched_on(self):
        g = self.gone(files=True)
        v = self.m.server_view()
        self.assertEqual((v["gone"], v["absent"], v["hand"], v["port"]), (True, False, True, 51820))
        self.refused()
        self.assertEqual(g.read_file(g.conf_path), ta.CONF)

    def test_files_and_switched_off(self):
        """Выключенному — как всегда: настройки ложатся на диск, установщик вернёт контейнер уже с ними."""
        g = self.gone(files=True, on=False)
        system.awg_off_save({"mode": "container", "name": NAME, "policy": "always", "own": True})
        self.m.update_server({"port": 51821})
        self.assertEqual(ta2.conf_of(g).port, 51821)

    def test_the_switch_works(self):
        self.gone(files=False)
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(system, "awg_switch_off_container", return_value=False):
            self.m.update_server({"awg_on": False})
        self.assertFalse(self.e.store.snapshot()["settings"]["awg_on"])

    def test_other_fields_do_not_make_a_file(self):
        """MTU клиентов — в настройках панели: сохраняется, а конфиг сервера, которого нет, не появляется."""
        g = self.gone(files=False)
        self.m.update_server({"client_mtu": 1300})
        self.assertEqual(self.e.store.snapshot()["settings"]["client_mtu"], 1300)
        self.assertIsNone(g.read_file(g.conf_path))

    def test_state_of_the_panel(self):
        """/api/state: вкладки живут по target.exists — иначе вместо «Сервера» и клиентов «сервер не найден»."""
        from app.api import state
        for files in (False, True):
            self.gone(files)
            with mock.patch.object(state.engine, "target", self.e.target), mock.patch.object(state.engine, "client_speeds", return_value={}):
                got = state.get_state(None)["target"]
            self.assertEqual((got["exists"], got["kind"], got["hand"]), (True, "container", True))

    def test_host_offers_to_create(self):
        self.gone(files=False, base="host")
        v = self.m.server_view()
        self.assertEqual((v["kind"], v["can_init"], v["exists"]), ("host", True, True))

    def test_field_of_the_error(self):
        from app.api import server as api_server
        self.assertEqual(api_server.server_field(i18n.Msg("srv.awg_gone", field="port")), "port")


class GoneHostTest(unittest.TestCase):
    """Режим хоста: сервера AmneziaWG на хосте нет (удалили) — сервер WireGuard и вход SOCKS5 работают, выключатели действуют."""

    def wanted(self, st, wg=None, socks=None):
        with mock.patch.object(wginput, "read_conf", return_value=wg), mock.patch.object(socksbox, "read_conf", return_value=socks):
            return Engine._others_wanted(st)

    def test_who_needs_the_pass(self):
        self.assertFalse(self.wanted(tr.st()))                           # ничего не создано: новая установка ждёт «Создать»
        self.assertTrue(self.wanted(tr.st(), wg=object()))
        self.assertTrue(self.wanted(tr.st(), socks=object()))
        self.assertTrue(self.wanted(tr.st(wg={"on": True})))
        self.assertFalse(self.wanted(tr.st(wg={"on": False}, socks={"on": False})))

    def run_pass(self, wanted):
        o = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
        o.setUp()
        self.addCleanup(o.doCleanups)
        t = system.HostTarget("awg0")
        self.assertFalse(t.exists)
        t.ns, t.native = o.ns, o.ns
        e, seen = o.e, []
        e.event = mock.Mock()
        patch(self, mock.patch.object(e, "_others_wanted", return_value=wanted), mock.patch.object(e, "_runtime_checked", True, create=True),
              mock.patch.object(config, "AWG_INIT_PORT", 0),
              mock.patch.object(e, "_sync_wg_input", side_effect=lambda t, st: seen.append(t)),
              mock.patch.object(e, "_sync_socks_input"), mock.patch.object(system, "awg_switch_off_host", return_value=False),
              mock.patch.object(system, "awg_off_load", return_value={}), mock.patch.object(dnsaway, "table_drop", return_value=True))
        with contextlib.suppress(Exception):
            o.reconcile(t)
        return t, seen

    def test_pass_goes_on_without_it(self):
        t, seen = self.run_pass(True)
        self.assertEqual(len(seen), 1)                                   # до выключателей WireGuard и SOCKS5 дошли
        self.assertTrue(system.awg_absent(t))
        self.assertEqual(system.awg_place(t), config.AWG_INIT_SUBNET)
        self.assertIn("awg0", system.closed_ifaces(t))                   # его клиентов, появись он сам, правила не пускают

    def test_nothing_to_run(self):
        t, seen = self.run_pass(False)
        self.assertEqual(seen, [])
        self.assertFalse(t.exists)

    def test_creating_clears_it(self):
        with tempfile.TemporaryDirectory() as d:
            t = system.HostTarget("awg0")
            t.host_path = lambda p: d + p
            t.awg_off_srv, t.exists = system.awg_off_host(t), True
            os.makedirs(d + config.HOST_AWG_DIR)
            with mock.patch.object(system, "install_host_runtime"), mock.patch.object(system, "genkey", return_value=("k", "p")), \
                    mock.patch.object(system, "open_firewall_udp"), mock.patch.object(t, "native", return_value=cp()), \
                    mock.patch.object(t, "write_file"):
                system.init_host_server(t, 51820, "10.8.1.0/24", {})
                self.assertIsNone(t.awg_off_srv)
                self.assertTrue(t.exists)
                with self.assertRaises(system.SysError):                 # сервер есть — второй не создать
                    system.init_host_server(t, 51820, "10.8.1.0/24", {})


# ------------------------------------------------------------------------------ Ч2а3.02: автозапуск своего контейнера
class LostRecordTest(ta.TmpData):
    """Выключен, а записи нет (удалили data/awg-off.json, вернули копию): политика «no» — её поставило выключение."""

    def off(self, policy, own):
        dk = ta.FakeDockerAwg(running=False, policy=policy)
        with dk.patches()[0], dk.patches()[1], mock.patch.object(system, "_own_mount", return_value=own), \
                mock.patch.object(system, "_archive_read", return_value="awgr-guard" if own else ""), \
                mock.patch.object(routernet, "input_dir", return_value=None), \
                mock.patch.object(system, "app_autostart_off", return_value=False), \
                mock.patch.object(system, "gate_has", return_value=True), mock.patch.object(system, "gate_close"), \
                mock.patch.object(system, "udp_held", return_value=set()):
            system.awg_switch_off_container(NAME)
        return system.awg_off_load()

    def test_own_gets_always(self):
        rec = self.off("no", own=True)
        self.assertEqual((rec["own"], rec["policy"]), (True, "always"))

    def test_other_policies_as_they_are(self):
        self.assertEqual(self.off("unless-stopped", own=True)["policy"], "unless-stopped")

    def test_not_own_keeps_no(self):
        self.assertEqual(self.off("no", own=False)["policy"], "no")      # его политику ведёт app-autostart.json


# ---------------------------------------------------------------------------------------- Ч2а3.03, Ч2а5.01: ворота без срока
class GateFixture(unittest.TestCase):
    def setUp(self):
        self.kernel, self.calls, self.hang = None, [], False

        def run(cmd, check=True, timeout=10, input=None, **kw):
            c = cmd[5:]
            self.calls.append(c)
            if self.hang:
                raise subprocess.TimeoutExpired(cmd, timeout)
            if c[:2] == ["nft", "-f"]:
                got = input.rsplit("ports {", 1)[1].split("}")[0]
                self.kernel = {int(x) for x in got.split(",")}
            elif c[:3] == ["nft", "list", "set"]:
                if self.kernel is None:
                    return cp(rc=1, err="No such file or directory")
                els = ", ".join(map(str, sorted(self.kernel)))
                return cp("set ports {" + (f" elements = {{ {els} }}" if els else "") + " }")
            elif c[:3] == ["nft", "delete", "element"]:
                self.kernel = (self.kernel or set()) - {int(c[-2])}
            elif c[:3] == ["nft", "delete", "table"]:
                self.kernel = None
            return cp()
        patch(self, mock.patch.object(system, "run", side_effect=run), mock.patch.object(config, "DRY_RUN", False),
              mock.patch.dict(system._gate, {"on": False, "ports": set()}))


class GateTest(GateFixture):
    def test_ports_of_the_previous_panel_stay(self):
        self.kernel = {37810}                       # прежняя панель упала сразу после запуска входа
        system.gate_close([4242])
        self.assertEqual(self.kernel, {37810, 4242})

    def test_open_that_failed_is_tried_again(self):
        """nft не ответил: сами ворота не откроются — помнить и открыть следующим проходом."""
        system.gate_close([37810])
        self.hang = True
        system.gate_open(ports=[37810])
        self.assertTrue(system.gate_pending())
        system.gate_open()
        self.assertTrue(system.gate_pending())
        self.hang = False
        system.gate_open(ports=[37810])
        self.assertIsNone(self.kernel)
        self.assertFalse(system.gate_pending())

    def start(self, error):
        t = system.ContainerTarget(NAME, 11, "awg0", "/opt/amnezia/awg/awg0.conf", "s1")
        info = {"HostConfig": {"PortBindings": {"37810/udp": [{"HostPort": "37810"}]}}}
        with mock.patch.object(system, "docker_get", return_value=info), \
                mock.patch.object(system, "docker_api", side_effect=error), \
                mock.patch.object(system.ContainerTarget, "sets_own_rules", return_value=False), \
                self.assertRaises(type(error)):
            t.restart()

    def test_docker_refused_open_at_once(self):
        self.start(system.SysError("port is already allocated"))
        self.assertIsNone(self.kernel)

    def test_docker_did_not_answer_stays_closed(self):
        """Контейнер может запуститься и после срока: его NAT вёл бы клиентов мимо выходов."""
        self.start(TimeoutError("timed out"))
        self.assertEqual(self.kernel, {37810})

    def guard(self, e, t):
        e._guard_input(t, tr.st(), t.server, "awg")

    def test_guard_in_place_opens_what_is_still_closed(self):
        e, t = tr.eng(), tr.FakeRouter(tr.FakeSrv())
        info = {"HostConfig": {"PortBindings": {"37810/udp": [{"HostPort": "37810"}]}}}
        with mock.patch.object(system, "docker_get", return_value=info) as ask, mock.patch.object(e, "_clean_input"), \
                mock.patch.object(e, "_guard_gone", return_value=None), mock.patch.object(routernet, "flush_dns"), \
                mock.patch.object(wginput, "read_conf", return_value=None):
            self.kernel = {37810, 37811}            # ворота прежней панели, 37811 — прежний порт (оборванная смена)
            self.guard(e, t)
            self.assertIsNone(self.kernel)          # первый страж — и его порт, и тот, которого у входа нет
            system.gate_close([37810])              # перезапуск, на который Docker не ответил
            self.guard(e, t)
            self.assertIsNone(self.kernel)
            n = len(self.calls), ask.call_count
            self.guard(e, t)                        # всё открыто — ни nft, ни Docker каждым проходом
            self.assertEqual((len(self.calls), ask.call_count), n)

    def test_port_of_wireguard_is_not_opened_by_the_first_guard(self):
        e, t = tr.eng(), tr.FakeRouter(tr.FakeSrv())
        self.kernel = {37810, 4242}
        with mock.patch.object(system, "docker_get", return_value={}), mock.patch.object(e, "_clean_input"), \
                mock.patch.object(wginput, "read_conf", return_value=mock.Mock(port=4242)):
            self.guard(e, t)
        self.assertEqual(self.kernel, {4242})       # вход WireGuard, может быть, как раз запускается через них


# ----------------------------------------------------------------------------- Ч6.24: ворота и чужая программа
class AlienPortTest(GateFixture):
    """AmneziaWG выключили, чтобы отдать порт другой программе, — она запускалась, но не получала ни одного пакета."""

    def off(self, held, running=False):
        dk = ta.FakeDockerAwg(running=running, policy="no")
        with tempfile.TemporaryDirectory() as d, mock.patch.object(system, "AWG_OFF", os.path.join(d, "awg-off.json")):
            system.awg_off_save({"mode": "container", "name": NAME, "policy": "no", "own": False})
            with dk.patches()[0], dk.patches()[1], mock.patch.object(system, "udp_held", return_value=held):
                system.awg_switch_off_container(NAME)

    def test_closed_while_free(self):
        self.off(set())
        self.assertEqual(self.kernel, {51820})      # запущенный руками вёл бы клиентов своим NAT

    def test_open_for_the_program_that_took_it(self):
        self.kernel = {51820}
        self.off({51820})
        self.assertIsNone(self.kernel)
        self.off({51820})
        self.assertIsNone(self.kernel)              # и не закрывать снова каждым проходом
        self.off(set())
        self.assertEqual(self.kernel, {51820})      # программа ушла — снова закрыт

    def test_just_stopped_is_dockers_own_socket(self):
        self.off({51820}, running=True)             # docker-proxy ещё держит порт контейнера, который останавливается
        self.assertEqual(self.kernel, {51820})

    def test_who_listens(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "udp")
            head = "  sl  local_address rem_address   st tx_queue rx_queue\n"
            with open(p, "w") as f:
                f.write(head + "  1: 00000000:CA6C 00000000:0000 07 00000000:00000000\n"
                        "  2: 0100007F:1538 0800A8C0:0035 01 00000000:00000000\nbad line\n")
            self.assertEqual(system.udp_held((p, os.path.join(d, "none"))), {51820})     # сокет с собеседником — не служба

    def test_a_real_socket(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", 0))
            self.assertIn(s.getsockname()[1], system.udp_held())


# ------------------------------------------------------------------- Ч1б.01, Ч1б.03, Ч3б.10: настоящее ядро
@unittest.skipUnless(ROOT_NET and TUN, "нужны root, nft, unshare и /dev/net/tun")
class KernelPathTest(unittest.TestCase):
    """Настоящие правила и записи conntrack в своей сети (dns_path_check.py): кто ответил на DNS клиента и что проходит с
    выхода к клиенту."""

    @classmethod
    def setUpClass(cls):
        p = subprocess.run(["unshare", "-n", sys.executable, os.path.join(HERE, "dns_path_check.py")],
                           capture_output=True, text=True, timeout=120)
        if p.returncode:
            raise AssertionError(p.stderr[-2000:])
        cls.got = json.loads(p.stdout.splitlines()[-1])

    def is_(self, case, want):
        self.assertEqual(self.got[case], want, f"{case}: {self.got}")

    def test_left_over_table_takes_nothing(self):
        """Ч1б.01: таблица «DNS без панели» осталась при правилах панели — отвечает программа, а не первый сервер мимо выхода."""
        self.is_("panel, the server", "program")
        self.is_("panel, another DNS", "program")
        self.is_("left over, the server", "program")
        self.is_("left over, another DNS", "program")
        self.is_("no panel, the server", "first")

    def test_one_socket_moves_with_the_panel(self):
        """Ч1б.03: клиент, который спрашивает с одного порта, — туда же, куда новые сокеты; без сброса — прежним путём."""
        self.is_("one socket, panel back, not flushed", "first")
        self.is_("one socket, panel back", "program")
        self.is_("one socket, panel stopped, not flushed", "program")
        self.is_("one socket, panel stopped", "first")

    def test_other_connections_live(self):
        """Сброс — только DNS: соединение другой программы клиента идёт, как шло."""
        self.is_("other program before", "old")
        self.is_("other program after", "old")
        self.is_("other program, new socket", "new")

    def test_only_answers_from_an_exit(self):
        """Ч3б.10: повтор программы выхода после смены пути не заводит запись «сайт → клиент»."""
        self.is_("to the site", True)
        self.is_("its answer", True)
        self.is_("new from the exit", False)


class ForwardRuleTest(unittest.TestCase):
    def test_both_modes(self):
        pol = {"rules": [], "default": "direct"}
        host = nftgen.generate(["awg0", "awgw0"], {}, [], pol, {})
        self.assertIn('iifname "awgr*" oifname { "awg0", "awgw0" } ct state new drop', host)
        router = nftgen.generate("eth1", {}, [], pol, {}, link={"subnets": ["10.8.1.0/24"], "net": tr.LAY["subnet"]})
        self.assertIn('iifname "awgr*" oifname "eth1" ct state new drop', router)


class LatePathChangeTest(unittest.TestCase):
    """Двоим клиентам сменили путь подряд: второе сохранение — посреди прохода, который его ещё не видел. Записи соединений
    второго удалялись раньше его правил и тут же заводились снова прежним путём — соединение висело (стенд `hang2`)."""

    def setUp(self):
        o = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
        o.setUp()
        self.addCleanup(o.doCleanups)
        self.o, self.e = o, o.e
        self.a, self.b = "a" * 43 + "=", "b" * 43 + "="
        self.known = [{"ip": "10.8.1.2", "public_key": self.a}, {"ip": "10.8.1.3", "public_key": self.b}]
        self.changes = 0
        o.reconcile(o.t, self.clients)

    def clients(self, *a, **kw):
        return [dict(c) for c in self.known]

    def change(self, pk, out="direct"):
        old = self.e.store.snapshot()
        self.e.store.mutate(lambda s: s["clients"].setdefault(pk, {}).update(outbound=out))
        self.changes += self.e.note_change(old, self.e.store.snapshot())

    def flushed(self, **during):
        self.o.t.ns.reset_mock()
        with contextlib.ExitStack() as es:
            for name, fn in during.items():
                es.enter_context(mock.patch.object(self.e, name, side_effect=fn))
            self.o.reconcile(self.o.t, self.clients)
        return [sorted(json.loads(c.kwargs["input"])["clients"]) for c in self.o.t.ns.call_args_list
                if c.args[0][-1:] == [routes_mod.CTFLUSH] and "clients" in json.loads(c.kwargs["input"])]

    def test_the_later_one_waits_for_its_rules(self):
        self.change(self.a)

        def late(t, st):
            self.change(self.b)
        self.assertEqual(self.flushed(_sync_dns=late), [["10.8.1.2"]])
        self.assertEqual(self.changes, 2)
        self.assertEqual(self.flushed(), [["10.8.1.3"]])
        self.assertEqual(self.flushed(), [])

    def test_changed_again_meanwhile(self):
        """Тот же клиент, ещё раз и посреди прохода: сбросить — с правилами последней смены."""
        self.change(self.a)

        def late(t, st):
            self.change(self.a, "block")
        self.assertEqual(self.flushed(_sync_dns=late), [])
        self.assertEqual(self.changes, 2)
        self.assertEqual(self.flushed(), [["10.8.1.2"]])

    def test_the_handler_of_domain_rules_too(self):
        with open(os.path.join(ROOT, "app", "engine", "sni.py"), encoding="utf-8") as f:
            src = f.read()
        i = src.index('drop = getattr(self, "_drop_sni", None)')
        for gen, upto, want in ((3, 2, False), (3, 3, True), (3, 4, True)):
            e, cfg = mock.Mock(_drop_sni={"gen": gen}, _drop_upto=upto), {}
            part = src[i:src.index('cfg["drop"] = drop', i) + len('cfg["drop"] = drop')]
            exec("\n".join(ln[8:] if ln.startswith(" " * 8) else ln for ln in part.splitlines()), {"self": e, "cfg": cfg})
            self.assertEqual("drop" in cfg, want, (gen, upto))


# ----------------------------------------------------------------------------------- Ч1б.03: когда сбрасывать
class FlushDnsTest(unittest.TestCase):
    def test_only_port_53(self):
        rows = [{"src": "10.8.1.2", "dst": "9.9.9.9", "dport": p, "proto": 17, "mark": 0, "rdst": "10.8.1.2", "tuple": b"x"}
                for p in (53, 443, 5353)]
        out = io.StringIO()
        with mock.patch.object(ctflush.socket, "socket"), mock.patch.object(ctflush, "dump", return_value=rows), \
                mock.patch.object(ctflush, "delete", side_effect=lambda s, e: len(e)) as dele, \
                mock.patch.object(sys, "stdin", io.StringIO(json.dumps({"subnets": ["10.8.1.0/24"], "dport": 53}))), \
                contextlib.redirect_stdout(out):
            ctflush.main()
        self.assertEqual([e["dport"] for e in dele.call_args.args[1]], [53])
        self.assertEqual(json.loads(out.getvalue()), {"seen": 3, "deleted": 1})

    def test_never_stops_the_pass(self):
        t = mock.Mock()
        t.ns.side_effect = subprocess.TimeoutExpired("x", 3)
        with mock.patch.object(config, "DRY_RUN", False), self.assertLogs("awgr", "WARNING"):
            routernet.flush_dns(t, ["10.8.1.0/24"], timeout=3)
        self.assertEqual(t.ns.call_args.kwargs["timeout"], 3)
        t.ns.reset_mock()
        with mock.patch.object(config, "DRY_RUN", False):
            routernet.flush_dns(t, [None])
        t.ns.assert_not_called()                            # подсетей нет — не «все отправители»

    def test_after_the_rules_once_per_change(self):
        """Проход: первое применение после запуска панели, сброшенные правила, переключение «DNS на сервере» — и больше никогда."""
        o = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
        o.setUp()
        self.addCleanup(o.doCleanups)
        who = [None]
        with mock.patch.object(o.e, "dns_targets", side_effect=lambda t, st: who[0]), \
                mock.patch.object(o.e, "_dns_moved", side_effect=lambda t: o.log.append(("flush",))) as m:
            o.reconcile(o.t)                                # правила стояли (панель перезапустили): первое применение
            self.assertEqual(m.call_count, 1)
            self.assertLess(o.log.index(("nft", True)), o.log.index(("flush",)))
            o.reconcile(o.t)
            self.assertEqual(m.call_count, 1)
            o.e.store.mutate(lambda st: st["routing"].update(default="direct"))
            o.reconcile(o.t)
            self.assertEqual(m.call_count, 1)               # другие правила — DNS отвечает тот же
            who[0] = "10.8.1.1"
            o.reconcile(o.t)
            self.assertEqual(m.call_count, 2)
            o.table["present"] = False                      # правила сбросили: DNS вела таблица «без панели»
            o.reconcile(o.t)
            self.assertEqual(m.call_count, 3)

    def test_subnets_of_every_protocol(self):
        e = tr.eng()
        t = tr.FakeRouter(tr.FakeSrv())
        t.wg_net, t.socks_net = "10.8.2.0/24", "10.8.3.0/24"
        h = system.HostTarget("awg0")
        h.read_file = lambda p: tr.CONF
        h.wg_net, h.socks_net = "10.8.2.0/24", "10.8.3.0/24"
        for x in (t, h):
            with mock.patch.object(routernet, "flush_dns") as f:
                e._dns_moved(x, timeout=3)
            f.assert_called_once_with(x, ["10.8.1.0/24", "10.8.2.0/24", "10.8.3.0/24"], timeout=3)

    def test_guard_of_the_input(self):
        """Режим контейнера: страж входа ведёт порт 53 сам — сменился, и записи DNS в сети входа прочь; новый вход (стража не
        было) сбрасывается целиком — как раньше."""
        e, t = tr.eng(), tr.FakeRouter(tr.FakeSrv())
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(system, "docker_get", return_value={}), \
                mock.patch.object(system, "gate_open"), mock.patch.object(system, "gate_ports", return_value=set()), \
                mock.patch.object(e, "_clean_input") as clean, mock.patch.object(e, "_guard_gone", return_value=None), \
                mock.patch.object(routernet, "flush_dns") as f:
            e._guard_input(t, tr.st(), t.server, "awg")
            clean.assert_called_once_with(t.server, flush=True)
            f.assert_not_called()
            e._guard_input(t, tr.st(), t.server, "awg")
            f.assert_not_called()                           # ничего не сменилось
            e._guard_input(t, tr.st(panel_dns=True), t.server, "awg")
            f.assert_called_once_with(t.server, ["10.8.1.0/24"])


    def test_guard_of_socks5(self):
        g = tsb.GuardPassTest("test_guard_with_link")
        g.setUp()
        self.addCleanup(g.doCleanups)
        with mock.patch.object(routernet, "flush_dns") as f:
            g.guard()
            g.guard()                                       # тот же страж — ничего
            self.assertEqual(f.call_count, 1)
            g.guard(tsb.st(panel_dns=True))
        self.assertEqual(f.call_count, 2)
        f.assert_called_with(g.srv, [tsb.NET])

    def test_uninstall_in_host_mode(self):
        """Удаление с оставленным сервером: программы больше нет, DNS ведёт таблица — и спрашивающим с одного порта тоже."""
        t = mock.Mock(exists=True, conf_path="/etc/amnezia/amneziawg/awg0.conf", iface="awg0")
        t.name = "host"
        t.read_file.return_value = tr.CONF
        eng = mock.Mock()
        eng.remove_own_addrs.return_value = []
        aw.keep_hup(self)
        order = []
        t.ns.side_effect = lambda cmd, **kw: order.append("table")
        with mock.patch.object(uninstall.webfront, "remove"), mock.patch.object(uninstall, "Engine", return_value=eng), \
                mock.patch.object(uninstall, "Store"), mock.patch.object(config, "AWG_MODE", "host"), \
                mock.patch.object(socksbox, "remove", return_value=[]), mock.patch.object(wginput, "remove_host", return_value=[]), \
                mock.patch.object(system, "discover", return_value=t), mock.patch.object(uninstall, "awg_left", return_value=[]), \
                mock.patch.object(uninstall, "away_of", return_value=("TEXT", "10.8.1.1", "1.1.1.1")), \
                mock.patch.object(uninstall, "disabled_note"), mock.patch.dict(os.environ, {"AWGR_DROP": "0"}), \
                mock.patch.object(routernet, "flush_dns", side_effect=lambda t, nets: order.append(nets)), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(uninstall.main(), 0)
        self.assertEqual(order, ["table", ["10.8.1.0/24"]])


class StopFlushTest(unittest.TestCase):
    """Остановка: сброс — после новой таблицы и коротким сроком (Docker даёт 10 с), и только когда панель уходит с «Вернуть всё
    напрямую»."""

    def run_teardown(self, t, away):
        e = tr.eng()
        e.target, e.lock = t, mock.MagicMock()
        for n in ("_stop_all", "_stop_sni", "_stop_dns", "_clear_shaping", "_input_rule", "_drop_hold", "_save_router_hold"):
            setattr(e, n, mock.Mock())
        e._away_host_on = lambda t, st: t.calls.append(["AWAY"])
        e._router_routes = lambda t: []
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(system, "gate_open"), \
                mock.patch.object(system, "app_autostart_back"), mock.patch.object(dnsaway, "host_drop") as self.dropped, \
                mock.patch.object(routernet, "flush_dns",
                                  side_effect=lambda t, nets, timeout: t.calls.append(["FLUSH", nets, timeout])):
            e.teardown(away=away)
        return t.calls

    def host(self):
        t = system.HostTarget("awg0")
        t.calls = []
        t.ns = lambda cmd, **kw: t.calls.append(list(cmd)) or cp("[]")
        t.read_file = lambda p: tr.CONF
        t.host_path = lambda p: "/nonexistent" + p
        return t

    def test_router(self):
        calls = self.run_teardown(tr.FakeRouter(tr.FakeSrv()), {"settings": {"on_stop": "restore"}})
        i = [k for k, c in enumerate(calls) if c[0] == "FLUSH"]
        self.assertEqual(len(i), 1)
        self.assertEqual(calls[i[0]][1:], [["10.8.1.0/24"], 3])
        self.assertTrue(any(c[:2] == ["nft", "-f"] for c in calls[:i[0]]))

    def test_host(self):
        calls = self.run_teardown(self.host(), {"settings": {"on_stop": "restore"}})
        self.assertLess(calls.index(["AWAY"]), calls.index(["FLUSH", ["10.8.1.0/24"], 3]))
        self.assertEqual(self.dropped.call_args.kwargs, {"tries": 1})       # повтор после 15 с молчания nft не уложился бы

    def test_uninstall_does_it_itself(self):
        self.assertFalse([c for c in self.run_teardown(self.host(), None) if c[0] == "FLUSH"])


# ------------------------------------------------------------------------------ Ч1б.01: откат и таблица «DNS без панели»
class AwayDropTest(unittest.TestCase):
    def drop(self, *answers):
        t = mock.Mock()
        t.ns.side_effect = list(answers)
        return dnsaway.table_drop(t), t.ns.call_count

    def test_gone_or_never_was(self):
        self.assertEqual(self.drop(cp()), (True, 1))
        self.assertEqual(self.drop(cp(rc=1, err="Error: No such file or directory")), (True, 1))

    def test_silence_is_not_gone(self):
        hang = subprocess.TimeoutExpired("nft", 15)
        self.assertEqual(self.drop(hang, cp()), (True, 2))
        self.assertEqual(self.drop(hang, hang), (False, 2))
        self.assertEqual(self.drop(cp(rc=1, err="Device or resource busy"), cp(rc=1, err="busy")), (False, 2))

    def test_rollback_says_it(self):
        for gone in (True, False):
            out = io.StringIO()
            with mock.patch.object(dnsaway, "host_drop", return_value=gone), mock.patch.object(wginput, "host_dir", return_value=None), \
                    mock.patch.object(system, "_client_net", return_value="10.8.1.0/24"), \
                    mock.patch.object(wginput, "subnet", return_value=None), \
                    mock.patch.object(routernet, "flush_dns") as f, contextlib.redirect_stdout(out):
                leave.away_drop()
            self.assertEqual("nft delete table inet awgr_away" in out.getvalue(), not gone)
            f.assert_called_once()                          # и записи DNS, начатые при таблице


# ------------------------------------------------------------------------------------ Ч2б.04: мост связи и br_netfilter
class BridgeNetfilterTest(unittest.TestCase):
    def test_every_pass(self):
        """Мост стоит и больше ничего не делается — а ключи всё равно ставятся: модуль грузят и позже панели."""
        calls = []

        def run(cmd, **kw):
            calls.append(cmd)
            return cp(json.dumps([{"ifname": routernet.VETH_NAME, "addr_info": [{"family": "inet", "local": tr.LAY["router"]}]}]))
        with mock.patch.object(system, "run", run), \
                mock.patch.object(routernet, "_links", return_value={routernet.VETH_NAME: {"kind": "bridge"}}):
            self.assertFalse(routernet.ensure_bridge(tr.LAY, 21))
        got = [c for c in calls if "sysctl" in c]
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0][:5], ["nsenter", "-t", "21", "-n", "--"])          # в сети маршрутизатора, не хоста
        self.assertIn("-e", got[0])                          # ключа нет, пока модуль не загружен, — не ошибка
        for k in ("iptables", "ip6tables", "arptables"):
            self.assertIn(f"net.bridge.bridge-nf-call-{k}=0", got[0])


# ----------------------------------------------------------------------------------------- Ч6.07: сборка программы выхода
class HevBuildTest(unittest.TestCase):
    def test_hello_is_not_held(self):
        with open(os.path.join(ROOT, "Dockerfile"), encoding="utf-8") as f:
            src = f.read()
        hev = src[src.index("AS hev\n"):src.index("COPY --from=awg-go")]
        self.assertIn("sed -i 's/ | MSG_MORE,/,/g'", hev)
        self.assertLess(hev.index("MSG_WAITALL | MSG_MORE,' "), hev.index("sed -i 's/ | MSG_MORE"))     # было два — заменены
        self.assertIn("""test "$(grep -c '| MSG_MORE' "/src/${HEV_HELLO}")" -eq 0""", hev)
        self.assertLess(hev.index("-eq 0"), hev.index("make -C /src"))


if __name__ == "__main__":
    unittest.main()

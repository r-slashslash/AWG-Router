"""Этап 2.1, часть 3 (1.27.0): найденное на тестовом VPS (1 vCPU, модуль ядра AmneziaWG стоит). Тест красный на коде до
исправления — проверено ломкой.

Чем работает сервер (модуль ядра или amneziawg-go), панель узнавала по типу интерфейса цели движка — а в режиме контейнера
цель — маршрутизатор, и его интерфейс — связь (macvlan или пара veth): ни модуль, ни amneziawg-go. Сервер на модуле панель
видела «неизвестно»: выходы AmneziaWG шли на amneziawg-go (больше процессора на 1 vCPU), «Сервер → Движок AmneziaWG»
писал «неизвестно», пропажу модуля после обновления ядра панель не замечала. Теперь — интерфейс и ключ сервера (входа).

Откат ниже 1.27.0 (и удаление) у контейнера, поставленного не панелью: страж снят, а записи conntrack соединений клиентов
остались с его «нулевой» подменой адреса — пакеты соединения, которое клиент не прерывает (звонок, игра, постоянное
соединение приложения), уходили с адресом клиента (журнал ядра стенда: SRC=10.8.2.1 вместо адреса контейнера), ответ не
возвращался — соединение висело, пока клиент сам его не бросит (на стенде больше 4 минут). Теперь записи клиентов во входе
удаляются, когда страж снят, и когда встал при переезде (там прежняя подмена NAT приложения: в связи такой адрес
маршрутизатор не пропустит)."""
import os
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

import io  # noqa: E402
import json  # noqa: E402

import test_v127_router as tr  # noqa: E402
from app import config, ctflush, routernet, system  # noqa: E402
from app.engine import Engine, common  # noqa: E402

KERNEL = "7: awg0: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1376\n    link/none promiscuity 0\n    amneziawg \n"
GO = "7: awg0: <POINTOPOINT,UP,LOWER_UP> mtu 1376\n    link/none\n    tun type tun pi off vnet_hdr off\n"
MACVLAN = "9: eth1@if3: <BROADCAST,MULTICAST,UP> mtu 1500\n    link/ether 02:42:0a:fd:00:02\n    macvlan mode bridge \n"
VETH = "9: awlink0@if10: <BROADCAST,MULTICAST,UP> mtu 1500\n    link/ether 6e:1d:aa:00:00:01\n    veth \n"


class Input(system.ContainerTarget):
    """Вход: `ip -d link show awg0` в его сети отвечает типом интерфейса сервера."""

    def __init__(self, pid, started, link):
        super().__init__("amnezia-awg2", pid, "awg0", "/opt/amnezia/awg/awg0.conf", started)
        self.link, self.asked = link, []

    def ns(self, cmd, **kw):
        self.asked.append(cmd)
        ok = cmd[:4] == ["ip", "-d", "link", "show"] and cmd[4] == "awg0"
        return subprocess.CompletedProcess(cmd, 0 if ok else 1, self.link if ok else "", "" if ok else "no device")

    def read_file(self, p):
        return "[Interface]\nAddress = 10.8.1.0/24\n"


class Router(system.RouterTarget):
    """Маршрутизатор: его интерфейс — связь; спросят тип у него — ответит macvlan (или veth)."""

    def __init__(self, server, iface="eth1", link=MACVLAN):
        super().__init__(config.ROUTER_NAME, 21, iface, "r1", server, {"kind": "macvlan"})
        self.text = link

    def ns(self, cmd, **kw):
        ok = cmd[:4] == ["ip", "-d", "link", "show"] and cmd[4] == self.iface
        return subprocess.CompletedProcess(cmd, 0 if ok else 1, self.text if ok else "", "")


def engine():
    e = Engine.__new__(Engine)
    e.server_engine, e._srv_engine_at, e.module_warn, e._module_warned = None, ("", 0.0), None, None
    e.kernel_fallback = None
    e.event = lambda lvl, m: None
    return e


class ServerEngineInRouterModeTest(unittest.TestCase):
    def watch(self, e, t, info=None):
        info = info or {"loaded": True, "version": "3.1.20261113", "ok": True}
        with mock.patch.object(config, "DRY_RUN", False), \
                mock.patch.object(e, "module_info", return_value=info, create=True):
            e._watch_engine(t)

    def test_server_on_the_kernel_module_behind_the_router(self):
        for iface, link in (("eth1", MACVLAN), ("awlink0", VETH)):
            e, srv = engine(), Input(11, "s1", KERNEL)
            self.watch(e, Router(srv, iface, link))
            self.assertEqual(e.server_engine, "kernel", iface)       # было None: тип связи маршрутизатора
            self.assertIn(["ip", "-d", "link", "show", "awg0"], srv.asked)
            with mock.patch.object(e, "module_info", return_value={"loaded": True, "version": "3.1", "ok": True},
                                   create=True), mock.patch.object(config, "EXIT_ENGINE", "auto"):
                self.assertEqual(e.exit_engine(), "kernel")           # выходы — за сервером, на модуле

    def test_restarted_input_is_read_again_at_once(self):
        """Вход перезапущен на amneziawg-go (смена движка), маршрутизатор тот же: ключ маршрутизатора не изменился, а
        сервер новый — тип читается сразу, а не через SERVER_ENGINE_EVERY, и прежний отказ модуля забывается."""
        e = engine()
        self.watch(e, Router(Input(11, "s1", KERNEL)))
        self.assertEqual(e.server_engine, "kernel")
        e.kernel_fallback = {"error": "x", "at": 0}
        self.watch(e, Router(Input(12, "s2", GO)))
        self.assertEqual(e.server_engine, "go")
        self.assertIsNone(e.kernel_fallback)

    def test_host_and_old_fakes_unchanged(self):
        """На хосте и у подделок без Target (server_of — сама цель) — как раньше: свой интерфейс."""
        e = engine()
        t = mock.Mock(key="host:awg0", iface="awg0", conf_path="/c")
        t.ns = lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, GO, "")
        t.read_file = lambda p: ""
        self.watch(e, t)
        self.assertEqual(e.server_engine, "go")


class FlushSrv(Input):
    """Вход с конфигом сервера; ns пишет команды и то, что ушло на stdin."""

    def __init__(self):
        super().__init__(11, "s1", KERNEL)
        self.calls = []

    def ns(self, cmd, **kw):
        self.calls.append((list(cmd), kw.get("input")))
        return subprocess.CompletedProcess(cmd, 0, "[]", "")

    def read_file(self, p):
        return "[Interface]\nAddress = 10.8.2.0/24\nListenPort = 4711\n"


def flushed(srv):
    return [json.loads(i) for c, i in srv.calls if c[-1] == routernet.CTFLUSH]


class ClientsConntrackTest(unittest.TestCase):
    def test_subnet_selection(self):
        sel = ctflush.SrcIn(["10.8.2.0/24"])
        self.assertIn("10.8.2.7", sel)
        self.assertNotIn("10.8.3.7", sel)
        self.assertNotIn("172.17.0.2", sel)
        self.assertNotIn("junk", sel)

    def test_main_deletes_every_entry_of_the_subnets(self):
        got = {}
        rows = [{"src": "10.8.2.2", "tuple": b"a"}, {"src": "10.8.2.9", "tuple": b"b"}]

        def dump(sock, want=None):
            got["want"] = want
            return [r for r in rows if want is None or r["src"] in want]
        out = io.StringIO()
        with mock.patch.object(ctflush, "dump", side_effect=dump), \
                mock.patch.object(ctflush, "delete", side_effect=lambda s, e: len(e)), \
                mock.patch.object(ctflush.socket, "socket"), \
                mock.patch("sys.stdin", io.StringIO(json.dumps({"subnets": ["10.8.2.0/24"]}))), \
                mock.patch("sys.stdout", out):
            ctflush.main()
        self.assertIsInstance(got["want"], ctflush.SrcIn)
        self.assertEqual(json.loads(out.getvalue()), {"seen": 2, "deleted": 2})

    def test_dismantle_flushes_while_the_guard_table_stands(self):
        srv = FlushSrv()
        with mock.patch.object(system, "docker_get", return_value=None), \
                mock.patch.object(system, "docker_api"), mock.patch.object(system, "gate_open"), \
                mock.patch.object(routernet, "input_dir", return_value=None), \
                mock.patch.object(routernet, "LINK_MARK", os.path.join(tempfile.mkdtemp(), "link.json")):
            routernet.dismantle("amnezia-awg2", srv, None, restart=False)
        cmds = [c for c, _ in srv.calls]
        rule = cmds.index(["ip", "rule", "del", "pref", str(routernet.GUARD_RT)])
        guard = cmds.index(["nft", "delete", "table", "ip", routernet.GUARD_TABLE])
        flush = next(i for i, c in enumerate(cmds) if c[-1] == routernet.CTFLUSH)
        # после маршрутов стража (новое соединение мимо связи его таблица ещё отбрасывает — запись не подтверждается), но
        # раньше его таблицы: иначе пакеты потока с записью «нулевой» подмены уходили с адресом клиента (проверка Х, Х1-04)
        self.assertLess(rule, flush)
        self.assertLess(flush, guard)
        self.assertEqual(flushed(srv), [{"subnets": ["10.8.2.0/24"]}])

    def test_moved_input_flushed_after_its_guard(self):
        srv = FlushSrv()
        e = Engine.__new__(Engine)
        e._clean_input(srv)
        self.assertEqual(flushed(srv), [{"subnets": ["10.8.2.0/24"]}])

    def test_the_guard_first_then_the_records(self):
        """Проход ставит стража и только потом убирает записи: убранные раньше завелись бы снова с прежней подменой адреса, и начатые
        звонки повисли бы (Я13б.15)."""
        srv = tr.FakeSrv()
        t = tr.FakeRouter(srv)
        os.makedirs(common.RUN_DIR, exist_ok=True)
        with mock.patch.object(system, "gate_open"), mock.patch.object(config, "DRY_RUN", False):
            tr.eng()._sync_guard(t, tr.st())
        cmds = [" ".join(map(str, c)) for c in srv.calls]
        guard = next(i for i, c in enumerate(cmds) if c.startswith("nft -f"))
        flush = [i for i, c in enumerate(cmds) if c.endswith(routernet.CTFLUSH)]
        self.assertTrue(flush and guard < flush[0], cmds)

    def test_unknown_subnet_flushes_nothing(self):
        srv = FlushSrv()
        srv.read_file = lambda p: None
        routernet.flush_clients(srv)
        self.assertEqual(flushed(srv), [])


if __name__ == "__main__":
    unittest.main()

"""Этап 2.1, часть 3 (1.27.0): найденное на тестовом VPS (1 vCPU, модуль ядра AmneziaWG стоит). Тест красный на коде до
исправления — проверено ломкой.

Чем работает сервер (модуль ядра или amneziawg-go), панель узнавала по типу интерфейса цели движка — а в режиме контейнера
цель — маршрутизатор, и его интерфейс — связь (macvlan или пара veth): ни модуль, ни amneziawg-go. Сервер на модуле панель
видела «неизвестно»: выходы AmneziaWG шли на amneziawg-go (больше процессора на 1 vCPU), «Сервер → Движок AmneziaWG»
писал «неизвестно», пропажу модуля после обновления ядра панель не замечала. Теперь — интерфейс и ключ сервера (входа)."""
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

from app import config, system  # noqa: E402
from app.engine import Engine  # noqa: E402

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


if __name__ == "__main__":
    unittest.main()

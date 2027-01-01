"""1.27.0, этап 2.3 (часть 1б): выключатель AmneziaWG (Р3, С7) на всех путях запуска в обоих режимах, откат ниже 1.27.0 и
удаление панели включают его снова (С17). Выключен — его вход (свой контейнер, поставленный не панелью) или служба на хосте
остановлены и без автозапуска, его клиентов правила не пускают никуда, присмотр «интерфейс пропал» его не поднимает; выходы
и сервер WireGuard работают. Каждая защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне
репозитория)."""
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
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import awgserver, config, protos, routernet, system, users  # noqa: E402
from app.engine import Engine  # noqa: E402
from app.web import HTTPError  # noqa: E402

import test_v127_router as tr  # noqa: E402

CONF = tr.CONF
NAME = "amnezia-awg2"


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


class TmpData(unittest.TestCase):
    """Своя папка данных панели: запись «выключен» (data/awg-off.json) — в ней."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.object(system, "AWG_OFF", os.path.join(self.tmp, "awg-off.json"))
        p.start()
        self.addCleanup(p.stop)


def off_files(tmp, base_kind="container", conf=CONF, name=NAME):
    """Выключенный AmneziaWG с файлами в папке tmp (как том своего контейнера на диске хоста)."""
    d = os.path.join(tmp, "srv")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "awg0.conf"), "w") as f:
        f.write(conf)
    root = config.AWG_DIR.rstrip("/") + "/"
    return system.AwgOff(name, "awg0", f"{root}awg0.conf", base_kind,
                         lambda p: os.path.join(d, p[len(root):]) if p.startswith(root) else None)


class FakeDockerAwg:
    """Docker с контейнером AmneziaWG: inspect находит его и остановленным, update/stop/start меняют состояние. Журнал
    вызовов — по порядку."""

    def __init__(self, running=True, policy="always", mount=None, port=51820):
        self.c = {"running": running, "policy": policy, "mount": mount, "port": port, "pid": 11} \
            if running is not None else None
        self.log = []
        self.fail = None

    def get(self, path):
        if path.startswith(f"/containers/{NAME}/json") and self.c:
            c = self.c
            return {"Id": "a" * 64, "Name": "/" + NAME,
                    "State": {"Running": c["running"], "Pid": c["pid"] if c["running"] else 0,
                              "Status": "running" if c["running"] else "exited", "StartedAt": f"t{c['pid']}",
                              "FinishedAt": "f1"},
                    "HostConfig": {"RestartPolicy": {"Name": c["policy"]},
                                   "PortBindings": {f"{c['port']}/udp": [{"HostPort": str(c["port"])}]}},
                    "NetworkSettings": {"Ports": {f"{c['port']}/udp": [{"HostIp": "0.0.0.0",
                                                                         "HostPort": str(c["port"])}]}},
                    "Mounts": [{"Type": "bind", "Source": c["mount"], "Destination": config.AWG_DIR}]
                    if c["mount"] else []}
        return None

    def api(self, method, path, timeout=10, body=None):
        base = path.split("?")[0]
        self.log.append((method, base, body))
        if self.fail and method == self.fail[0] and base.endswith(self.fail[1]):
            raise system.SysError("docker: boom")
        if base.startswith(f"/containers/{NAME}") and self.c is not None:
            if base.endswith("/update"):
                self.c["policy"] = body["RestartPolicy"]["Name"]
            elif base.endswith("/stop"):
                self.c["running"] = False
            elif base.endswith("/start"):
                self.c["running"] = True
                self.c["pid"] += 1
        return {}

    def patches(self):
        return [mock.patch.object(system, "docker_get", side_effect=self.get),
                mock.patch.object(system, "docker_api", side_effect=self.api)]

    def steps(self):
        return [(m, p.rsplit("/", 1)[-1]) for m, p, _ in self.log]


def patched(*ps):
    for p in ps:
        p.start()
    return ps


# ---------------------------------------------------------------------------------------------------- модель
class SwitchModelTest(unittest.TestCase):
    def test_no_record_or_a_bad_value_is_on(self):
        self.assertTrue(Engine.awg_on({"settings": {}}))
        self.assertTrue(Engine.awg_on({"settings": {"awg_on": "no"}}))   # не bool — включён: ошибка не закрывает VPN
        self.assertFalse(Engine.awg_on({"settings": {"awg_on": False}}))
        self.assertTrue(Engine.awg_on({"settings": {"awg_on": True}}))


class AwgOffTargetTest(TmpData):
    """Выключенный сервер — его файлы: читать и писать можно, живого нет (sync — ничего, перезапуск и смена порта — отказ)."""

    def test_files_live_refused(self):
        a = off_files(self.tmp)
        self.assertTrue(a.exists)
        self.assertEqual(a.read_file(a.conf_path), CONF)
        a.write_file(a.clients_table_path, "[]", 0o644)
        self.assertEqual(a.read_file(a.clients_table_path), "[]")
        a.sync(awgserver.parse(CONF))                       # пиры — только на диске: ничего не делает и не падает
        self.assertFalse(a.is_up())
        self.assertFalse(a.gone())
        for f in (a.restart, a.start, a.dump, lambda: a.change_port(1, 2, None), lambda: a.ns(["ip"])):
            with self.assertRaises(system.SysError):
                f()

    def test_container_files_through_docker(self):
        """Контейнер, поставленный не панелью (папка сервера внутри него): через Docker — и у остановленного."""
        a = system.AwgOff(NAME, "awg0", "/opt/amnezia/awg/awg0.conf", "container", None)
        with mock.patch.object(system, "_archive_read", return_value=CONF) as ar, \
                mock.patch.object(system, "docker_api") as api:
            self.assertEqual(a.read_file(a.conf_path), CONF)
            a.write_file(a.conf_path, "x")
        ar.assert_called_with(NAME, "/opt/amnezia/awg/awg0.conf")
        self.assertEqual(api.call_args[0][:2], ("PUT", f"/containers/{NAME}/archive?path=/opt/amnezia/awg"))

    def test_server_of_and_is_off(self):
        a = off_files(self.tmp)
        t = tr.FakeRouter(a)
        self.assertIs(system.server_of(t), a)
        self.assertTrue(system.awg_is_off(t))
        self.assertFalse(system.awg_is_off(tr.FakeRouter(tr.FakeSrv())))
        h = system.HostTarget("awg0")
        self.assertFalse(system.awg_is_off(h))
        h.awg_off_srv = system.awg_off_host(h)
        self.assertTrue(system.awg_is_off(h))
        self.assertIsInstance(system.server_of(h), system.AwgOff)
        self.assertEqual(system.server_of(h).base_kind, "host")
        self.assertFalse(system.awg_is_off(mock.MagicMock()))   # подделки тестов — не выключены


# ---------------------------------------------------------------------------------------------------- правила
class NetsTest(TmpData):
    """Выключенный AmneziaWG: его подсети нет среди входов маршрутизатора (его клиентов c_link не пропускает), на хосте его
    интерфейс закрыт; подсеть его — с диска — остаётся в «к клиентам только в интерфейс клиентов» и защите хоста."""

    def test_router_input_nets(self):
        t = tr.FakeRouter(off_files(self.tmp))
        t.wg_net = "10.8.2.0/24"
        self.assertEqual(system.input_nets(t), [("10.8.2.0/24", tr.LAY["wg"])])
        self.assertEqual(system.client_groups(t), [("wg", "net", "10.8.2.0/24")])
        self.assertEqual(t.client_net(), "10.8.1.0/24")        # подсеть с диска — для проверок пересечения подсетей
        on = tr.FakeRouter(tr.FakeSrv())
        self.assertEqual(system.input_nets(on), [("10.8.1.0/24", tr.LAY["awg"])])

    def test_own_nets_keep_it(self):
        t = tr.FakeRouter(off_files(self.tmp))
        t.wg_net = "10.8.2.0/24"
        nets = Engine.own_nets(t)
        self.assertIn("10.8.2.0/24", nets)
        self.assertIn("10.8.1.0/24", nets)
        self.assertNotIn("10.8.1.0/24", Engine.link_info(t)["subnets"])      # а в c_link — нет: никуда не пропускает

    def host(self, awg_off, wg_net=None):
        h = system.HostTarget("awg0")
        h.exists = True
        h.wg_net = wg_net
        if awg_off:
            h.awg_off_srv = system.AwgOff("host", "awg0", h.conf_path, "host", lambda p: None)
        return h

    def test_host_ifaces(self):
        self.assertEqual(system.client_ifaces(self.host(False, "10.8.2.0/24")), ["awg0", "awgw0"])
        self.assertEqual(system.closed_ifaces(self.host(False, "10.8.2.0/24")), [])
        h = self.host(True, "10.8.2.0/24")                 # AmneziaWG выключен, WireGuard включён
        self.assertEqual(system.client_ifaces(h), ["awgw0"])
        self.assertEqual(system.closed_ifaces(h), ["awg0"])
        self.assertEqual(system.client_groups(h), [("wg", "iface", "awgw0")])
        h = self.host(True)                                 # оба выключены: набору нужен интерфейс — awg0, и он закрыт
        self.assertEqual(system.client_ifaces(h), ["awg0"])
        self.assertEqual(system.closed_ifaces(h), ["awg0", "awgw0"])
        self.assertEqual(system.closed_ifaces(self.host(False)), ["awgw0"])

    def test_host_listen_on_wireguard_while_off(self):
        """Режим хоста, AmneziaWG выключен: посредник правил по доменам и DNS на сервере слушают адрес сервера WireGuard —
        иначе у его клиентов не было бы DNS на сервере, а сайты из правил по доменам были бы в блоке. С этапа 2.3, части 1в
        — у каждого протокола свой адрес всегда (tunnel_addr — только AmneziaWG, выключенный — None; listen_addrs)."""
        def ns(cmd, **kw):
            dev = cmd[-1]
            ip = {"awg0": "10.8.1.1", "awgw0": "10.8.2.1"}.get(dev)
            return tr.cp(json.dumps([{"addr_info": [{"family": "inet", "local": ip, "prefixlen": 24}]}] if ip else []))
        e = tr.eng()
        p = mock.patch.object(config, "DRY_RUN", False)
        p.start()
        self.addCleanup(p.stop)
        h = self.host(True, "10.8.2.0/24")
        h.ns = ns
        self.assertIsNone(e.tunnel_addr(h))
        self.assertEqual(e.listen_addrs(h), [("wg", "10.8.2.1", "10.8.2.0/24")])
        h = self.host(False, "10.8.2.0/24")
        h.ns = ns
        self.assertEqual(e.tunnel_addr(h), ("10.8.1.1", "10.8.1.0/24"))
        self.assertEqual(e.listen_addrs(h), [("awg", "10.8.1.1", "10.8.1.0/24"), ("wg", "10.8.2.1", "10.8.2.0/24")])
        h = self.host(True)                                  # оба выключены: awg0 закрыт — не на нём
        h.ns = ns
        self.assertIsNone(e.tunnel_addr(h))
        self.assertEqual(e.listen_addrs(h), [])

    def test_closed_first_in_forward(self):
        import test_v127_wg3 as w3
        fw = w3.lines(w3.gen(["awg0"], closed_ifaces=["awg0", "awgw0"]), "c_forward")
        self.assertEqual([x.strip() for x in fw[1:4]], ['iifname "awgr*" oifname != "awg0" drop',       # о клиентах — следующие
                                                        'iifname "awg0" reject with icmp type admin-prohibited',
                                                        'iifname "awgw0" reject with icmp type admin-prohibited'])

    def test_outguard_keeps_it(self):
        e = tr.eng()
        t = tr.FakeRouter(off_files(self.tmp))
        t.wg_net = "10.8.2.0/24"
        with mock.patch.object(config, "DRY_RUN", False), \
                mock.patch.object(system, "docker_get", return_value={}), \
                mock.patch.object(routernet, "bridges_of", return_value=["docker0"]), \
                mock.patch.object(routernet, "outguard_present", return_value=False), \
                mock.patch.object(routernet, "outguard_apply") as oa:
            e._sync_outguard(t)
        self.assertEqual(set(oa.call_args[0][0]), {"10.8.2.0/24", "10.8.1.0/24"})


# ---------------------------------------------------------------------------------------------------- discover
class DiscoverOffTest(TmpData):
    def setUp(self):
        super().setUp()
        patched(*[p for p in (mock.patch.object(config, "AWG_MODE", "container"),)])
        self.addCleanup(mock.patch.stopall)

    def test_off_finds_the_stopped_input_and_starts_nothing(self):
        a = off_files(self.tmp)
        with mock.patch.object(system, "start_app_container") as sac, \
                mock.patch.object(system, "find_amnezia_any", return_value=NAME), \
                mock.patch.object(system, "find_amnezia_container", return_value=None), \
                mock.patch.object(system, "awg_off_container", return_value=a), \
                mock.patch.object(system, "router_target", side_effect=lambda s: tr.FakeRouter(s)) as rt:
            t = system.discover(awg_on=False)
        sac.assert_not_called()                 # выключен: контейнер приложения панель не запускает
        self.assertIs(t.server, a)
        rt.assert_called_once_with(a)

    def test_on_starts_the_switched_off_input_first(self):
        order = []
        with mock.patch.object(system, "awg_switch_on_container",
                               side_effect=lambda ready: order.append("on") or NAME), \
                mock.patch.object(system, "start_app_container", side_effect=lambda ready: order.append("app")), \
                mock.patch.object(system, "find_amnezia_container", side_effect=lambda: order.append("find") or NAME), \
                mock.patch.object(system, "_container_target", return_value=tr.FakeSrv()), \
                mock.patch.object(system, "_port_mark_done"), \
                mock.patch.object(system, "router_target", side_effect=lambda s: tr.FakeRouter(s)):
            system.awg_switched.clear()
            t = system.discover(awg_on=True)
        self.assertEqual(order, ["on", "app", "find"])
        self.assertEqual(system.awg_switched, [("on", NAME)])
        system.awg_switched.clear()
        self.assertFalse(system.awg_is_off(t))

    def test_on_that_failed_stays_off_not_lost(self):
        """Включили, а вход не запустился: цель — как выключенная (маршрутизатор и WireGuard работают дальше), а не «контейнера
        нет» — без цели у клиентов WireGuard не стало бы ничего. Следующий проход пробует снова."""
        system.awg_off_save({"mode": "container", "name": NAME, "policy": "always", "own": True})
        a, why = off_files(self.tmp), "start: boom" + "x" * 300 + "port is already allocated"
        with mock.patch.object(system, "awg_switch_on_container", side_effect=system.SysError(why)), \
                mock.patch.object(system, "start_app_container") as sac, \
                mock.patch.object(system, "find_amnezia_any", return_value=NAME), \
                mock.patch.object(system, "find_amnezia_container", return_value=None), \
                mock.patch.object(system, "awg_off_container", return_value=a), \
                mock.patch.object(system, "router_target", side_effect=lambda s: tr.FakeRouter(s)):
            system.awg_switched.clear()
            t = system.discover(awg_on=True)
        self.assertIs(t.server, a)
        sac.assert_not_called()
        self.assertEqual(system.awg_switched, [("on_failed", why)])         # целиком: про занятый порт Docker говорит в конце
        system.awg_switched.clear()

    def test_host_off(self):
        with mock.patch.object(config, "AWG_MODE", "host"), mock.patch.object(os.path, "exists", return_value=True):
            t = system.discover(awg_on=False)
            self.assertTrue(system.awg_is_off(t))
            self.assertFalse(system.awg_is_off(system.discover(awg_on=True)))

    def test_router_target_doesnt_touch_a_switched_off_input(self):
        a = off_files(self.tmp)
        with mock.patch.object(routernet, "ensure_link", return_value={**tr.LAY, "driver": "veth"}), \
                mock.patch.object(routernet, "ensure_router",
                                  return_value={"State": {"Running": True, "Pid": 21, "StartedAt": "r"}}), \
                mock.patch.object(routernet, "ensure_veth") as ev, mock.patch.object(routernet, "connect") as cn, \
                mock.patch.object(routernet, "ensure_bridge") as eb, \
                mock.patch.object(system, "run", return_value=tr.cp(tr.addr_json("awlink0", tr.LAY["router"]))):
            t = system.router_target(a)
        ev.assert_not_called()
        cn.assert_not_called()
        eb.assert_called_once_with({**tr.LAY, "driver": "veth"}, 21)    # мост связи — как всегда: на нём адрес маршрутизатора
        self.assertIs(t.server, a)


# ---------------------------------------------------------------------------------------------------- выключить и включить
class SwitchContainerTest(TmpData):
    def setUp(self):
        super().setUp()
        self.gc = mock.patch.object(system, "gate_close").start()
        self.gh = mock.patch.object(system, "gate_has", return_value=True).start()
        self.addCleanup(mock.patch.stopall)

    def test_off_order_own(self):
        """Свой контейнер: запись (с прежней политикой) — первой, закрытый файл стража, политика «no», потом остановка."""
        d = os.path.join(self.tmp, "srv")
        os.makedirs(d)
        guard = os.path.join(d, routernet.GUARD_NAME.format(iface="awg0"))
        with open(guard, "w") as f:
            f.write("# awgr-guard input=10.255.255.243 ready=10.255.255.254 subnet=10.8.1.0/24 table=7000\n")
        dk = FakeDockerAwg(policy="always", mount=d)
        order = []
        real_save = system.awg_off_save

        def save(rec):
            order.append(("save", dk.c["policy"], dk.c["running"]))
            real_save(rec)
        srv = tr.FakeSrv(own=True)
        with dk.patches()[0], dk.patches()[1], mock.patch.object(system, "awg_off_save", side_effect=save), \
                mock.patch.object(system, "_container_target", return_value=srv), \
                mock.patch.object(routernet, "input_dir", return_value=d):
            self.assertTrue(system.awg_switch_off_container(NAME))
        self.assertEqual(order, [("save", "always", True)])
        self.assertEqual(dk.steps(), [("POST", "update"), ("POST", "stop")])
        rec = system.awg_off_load()
        self.assertEqual((rec["mode"], rec["name"], rec["policy"], rec["own"]), ("container", NAME, "always", True))
        with open(guard) as f:
            self.assertEqual(f.read(), system.CLOSED_GUARD.format(iface="awg0"))
        self.assertNotIn("input=", system.CLOSED_GUARD)     # start.sh не найдёт связь — закрыт

    def test_off_again_keeps_the_first_policy(self):
        """Запущенный руками, пока выключен: снова остановлен, а запомненная политика — прежняя (не «no»)."""
        dk = FakeDockerAwg(policy="no", mount=None)
        system.awg_off_save({"mode": "container", "name": NAME, "policy": "always", "own": False})
        with dk.patches()[0], dk.patches()[1], mock.patch.object(routernet, "input_dir", return_value=None):
            self.assertTrue(system.awg_switch_off_container(NAME))
            self.assertFalse(system.awg_switch_off_container(NAME))     # уже стоит — ничего
        self.assertEqual(system.awg_off_load()["policy"], "always")
        self.assertEqual(dk.steps(), [("POST", "stop")])

    def test_app_container_no_guard_file(self):
        dk = FakeDockerAwg(policy="no")                  # контейнер приложения: политику и так держит панель (Л10.01)
        srv = tr.FakeSrv(own=False)
        with dk.patches()[0], dk.patches()[1], mock.patch.object(system, "_container_target", return_value=srv), \
                mock.patch.object(routernet, "input_dir") as idir:
            system.awg_switch_off_container(NAME)
        idir.assert_not_called()
        self.assertEqual(system.awg_off_load()["policy"], "no")
        self.assertFalse(system.awg_off_load()["own"])

    def test_app_container_policy_through_app_autostart(self):
        """Политику контейнера не панелью (вернул «Вернуть всё напрямую» или приложение) — как всегда у него: его собственная —
        в app-autostart.json (её вернёт удаление панели), а не в записи выключателя: иначе включение поставило бы ему «no» навсегда."""
        dk = FakeDockerAwg(policy="always")
        srv = tr.FakeSrv(own=False)
        with dk.patches()[0], dk.patches()[1], mock.patch.object(system, "_container_target", return_value=srv), \
                mock.patch.object(system, "app_autostart_off", return_value=True) as aoff:
            system.awg_switch_off_container(NAME)
        aoff.assert_called_once_with(NAME)
        self.assertEqual(system.awg_off_load()["policy"], "no")

    def test_port_closed_without_deadline(self):
        """Р3 «порт закрыт»: ворота без срока на его порту, пока выключен (запущенный руками контейнер не панелью до следующего
        прохода не получил бы ни одного пакета клиента); стоят — не трогать; панель перезапустилась — по факту."""
        dk = FakeDockerAwg(running=False, policy="no")
        system.awg_off_save({"mode": "container", "name": NAME, "policy": "no", "own": False})
        self.gh.return_value = False
        with dk.patches()[0], dk.patches()[1]:
            system.awg_switch_off_container(NAME)
        self.gc.assert_called_once_with([51820])
        self.gc.reset_mock()
        self.gh.return_value = True
        with dk.patches()[0], dk.patches()[1]:
            system.awg_switch_off_container(NAME)
        self.gc.assert_not_called()

    def test_on_start_gate_for_app(self):
        dk = FakeDockerAwg(running=False, policy="no")
        system.awg_off_save({"mode": "container", "name": NAME, "policy": "no", "own": False})
        ready = mock.Mock()
        with dk.patches()[0], dk.patches()[1], mock.patch.object(system, "gate_open") as go:
            self.assertEqual(system.awg_switch_on_container(ready=ready), NAME)
        ready.assert_called_once()
        self.gc.assert_called_once_with([51820])
        go.assert_not_called()                          # откроет страж входа (_sync_guard)
        self.assertEqual(dk.steps(), [("POST", "start")])     # политику ведёт app-autostart
        self.assertEqual(system.awg_off_load(), {})

    def test_on_own_policy_back_then_start_no_gate(self):
        dk = FakeDockerAwg(running=False, policy="no")
        system.awg_off_save({"mode": "container", "name": NAME, "policy": "always", "own": True})
        with dk.patches()[0], dk.patches()[1]:
            system.awg_switch_on_container()
        self.gc.assert_called_once_with([])
        self.assertEqual(dk.steps(), [("POST", "update"), ("POST", "start")])
        self.assertEqual(dk.c["policy"], "always")

    def test_on_fails_keeps_record_and_opens_the_gate(self):
        dk = FakeDockerAwg(running=False, policy="no")
        dk.fail = ("POST", "/start")
        system.awg_off_save({"mode": "container", "name": NAME, "policy": "no", "own": False})
        with dk.patches()[0], dk.patches()[1], \
                mock.patch.object(system, "gate_open") as go, self.assertRaises(system.SysError):
            system.awg_switch_on_container()
        go.assert_called_once_with(ports=[51820])
        self.assertEqual(system.awg_off_load()["name"], NAME)

    def test_on_router_first(self):
        """Маршрутизатора нет — вход не запускается (через GATE_SECS клиенты шли бы мимо него, Ф1-01)."""
        dk = FakeDockerAwg(running=False, policy="no")
        system.awg_off_save({"mode": "container", "name": NAME, "policy": "always", "own": False})

        def no_router():
            raise system.SysError("no router")
        with dk.patches()[0], dk.patches()[1], self.assertRaises(system.SysError):
            system.awg_switch_on_container(ready=no_router)
        self.gc.assert_not_called()
        self.assertNotIn(("POST", "start"), dk.steps())

    def test_on_without_record_or_container(self):
        self.assertIsNone(system.awg_switch_on_container())
        system.awg_off_save({"mode": "container", "name": NAME, "policy": "always"})
        dk = FakeDockerAwg(running=None)
        with dk.patches()[0], dk.patches()[1]:
            self.assertIsNone(system.awg_switch_on_container())
        self.assertEqual(system.awg_off_load(), {})


class GateHasTest(unittest.TestCase):
    def test_gate_has(self):
        out = {"v": ""}
        with mock.patch.object(system, "run", side_effect=lambda *a, **k: tr.cp(out["v"])):
            out["v"] = "table inet awgr_gate {\n set ports {\n  type inet_service\n  elements = { 51820, 4242 }\n }\n}\n"
            self.assertTrue(system.gate_has([51820]))
            out["v"] = "set ports {\n elements = { 51820 timeout 30s expires 12s }\n}\n"
            self.assertFalse(system.gate_has([51820]))     # со сроком — сам откроется: не то
            out["v"] = "set ports {\n type inet_service\n}\n"
            self.assertFalse(system.gate_has([51820]))
        with mock.patch.object(system, "run", return_value=tr.cp(rc=1)):
            self.assertFalse(system.gate_has([51820]))


class SwitchHostTest(TmpData):
    def host(self, active="active", enabled="enabled", up=True):
        h = system.HostTarget("awg0")
        h.exists = True
        h.read_file = lambda p: None
        calls = []
        now = {"up": up}

        def native(cmd, **kw):
            nonlocal up
            up = now["up"]
            calls.append(list(cmd))
            if cmd[:3] == ["systemctl", "disable", "--now"] and active == "active" or cmd[:2] == ["awg-quick", "down"]:
                now["up"] = False
            if cmd[:2] == ["systemctl", "is-active"]:
                return tr.cp(active + "\n")
            if cmd[:2] == ["systemctl", "is-enabled"]:
                return tr.cp(enabled + "\n")
            if cmd[:3] == ["ip", "link", "show"]:
                return tr.cp(rc=0 if up else 1)
            return tr.cp()
        h.native = native
        return h, calls

    def test_off_record_first_then_disable(self):
        h, calls = self.host()
        order = []
        real = system.awg_off_save
        with mock.patch.object(system, "awg_off_save", side_effect=lambda r: (order.append(len(calls)), real(r))):
            self.assertTrue(system.awg_switch_off_host(h))
        self.assertEqual(order, [0])
        self.assertIn(["systemctl", "disable", "--now", "awg-quick@awg0"], calls)
        self.assertEqual(system.awg_off_load()["mode"], "host")

    def test_up_by_hand_without_service(self):
        h, calls = self.host(active="inactive", enabled="disabled", up=True)
        system.awg_switch_off_host(h)
        self.assertIn(["awg-quick", "down", "awg0"], calls)

    def test_already_off(self):
        h, calls = self.host(active="inactive", enabled="disabled", up=False)
        self.assertFalse(system.awg_switch_off_host(h))
        self.assertNotIn(["systemctl", "disable", "--now", "awg-quick@awg0"], calls)

    def test_refused_is_taken_down(self):
        """systemd отказал — сервер снимает панель (Ч2а5.03); отказ — только если интерфейс не ушёл и после этого."""
        h, calls = self.host()
        real = h.native
        h.native = lambda cmd, **kw: tr.cp(rc=1) if cmd[:2] == ["systemctl", "disable"] else real(cmd, **kw)
        self.assertTrue(system.awg_switch_off_host(h))
        self.assertIn(["awg-quick", "down", "awg0"], calls)
        self.assertIn(["rm", "-f", "/etc/systemd/system/multi-user.target.wants/awg-quick@awg0.service"], calls)
        h.native = lambda cmd, **kw: tr.cp(rc=int(cmd[0] != "ip"))
        with self.assertRaises(system.SysError) as cm:
            system.awg_switch_off_host(h)
        self.assertEqual(cm.exception.msg.key, "sys.unit_stays")


# ---------------------------------------------------------------------------------------------------- движок
class EngineOffTest(TmpData):
    def setUp(self):
        super().setUp()
        p = mock.patch.object(config, "DRY_RUN", False)
        p.start()
        self.addCleanup(p.stop)
        self.e = tr.eng()
        self.e.wake = mock.Mock()

    def test_watch_server_leaves_it_alone(self):
        t = tr.FakeRouter(off_files(self.tmp))
        self.e._srv_down = 1.0
        self.e.server_restart_at = None
        with mock.patch.object(system.AwgOff, "restart") as rs:
            self.assertFalse(self.e._watch_server(t))
        rs.assert_not_called()
        self.assertIsNone(self.e._srv_down)

    def test_watch_server_host_waits_for_rules_after_on(self):
        """Хост: включили снова — службу запускает _awg_host_up после правил с awg0, не «интерфейс пропал» раньше них."""
        h = system.HostTarget("awg0")
        h.exists = True
        system.awg_off_save({"mode": "host"})
        self.e._srv_down = None
        with mock.patch.object(system.HostTarget, "restart") as rs, \
                mock.patch.object(system.HostTarget, "is_up", return_value=False):
            self.assertFalse(self.e._watch_server(h))
        rs.assert_not_called()

    def test_sync_guard_skips_it(self):
        t = tr.FakeRouter(off_files(self.tmp))
        with mock.patch.object(self.e, "_guard_input") as gi:
            self.e._sync_guard(t, tr.st())
        gi.assert_not_called()
        on = tr.FakeRouter(tr.FakeSrv())
        with mock.patch.object(self.e, "_guard_input") as gi:
            self.e._sync_guard(on, tr.st())
        gi.assert_called_once()

    def test_router_ready_drops_routes_to_it(self):
        t = tr.FakeRouter(off_files(self.tmp), ready=True)
        real = t.ns

        def ns(cmd, **kw):
            if cmd[:5] == ["ip", "-j", "-4", "route", "show"] and cmd[-1] == tr.LAY["awg"]:
                return tr.cp(json.dumps([{"dst": "10.8.1.0/24", "gateway": tr.LAY["awg"]}]))
            return real(cmd, **kw)
        t.ns = ns
        self.e._router_ready(t)
        batch = next(c[-1] for c in t.calls if c[:3] == ["ip", "-force", "-batch"])
        self.assertIn(f"route del 10.8.1.0/24 via {tr.LAY['awg']}", batch)

    def test_router_ready_new_address_doesnt_ask_it(self):
        """Адрес готовности — заново (маршрутизатор пересоздан): входы забывают его прежний адрес оборудования — выключенный
        не спрашивают (его сети нет — проход не должен падать)."""
        t = tr.FakeRouter(off_files(self.tmp), ready=False)
        self.e._router_ready(t)
        batch = next(c[-1] for c in t.calls if c[:3] == ["ip", "-force", "-batch"])
        self.assertIn(f"addr add {tr.LAY['ready']}", batch)

    def test_router_ready_unread_keeps_the_route(self):
        """Включён, а подсеть не прочиталась (вход перезапускается): «не знаю» — маршрут к нынешним клиентам не трогать (Х1-01)."""
        srv = tr.FakeSrv()
        srv.files = {}
        t = tr.FakeRouter(srv, ready=True)
        real = t.ns
        t.ns = lambda cmd, **kw: tr.cp(json.dumps([{"dst": "10.8.1.0/24"}])) \
            if cmd[:5] == ["ip", "-j", "-4", "route", "show"] else real(cmd, **kw)
        self.e._router_ready(t)
        batch = next((c[-1] for c in t.calls if c[:3] == ["ip", "-force", "-batch"]), "")
        self.assertNotIn("route del 10.8.1.0/24", batch)

    def test_sync_switch_stops_a_hand_started_input(self):
        t = tr.FakeRouter(off_files(self.tmp))
        with mock.patch.object(system, "awg_switch_off_container", return_value=True) as off:
            self.e._sync_awg_switch(t, tr.st(awg_on=False))
        off.assert_called_once_with(NAME)
        self.assertEqual(self.e.event.call_args[0][1].key, "ev.awg_off")
        self.e.event.reset_mock()
        with mock.patch.object(system, "awg_switch_off_container", return_value=False):
            self.e._sync_awg_switch(t, tr.st(awg_on=False))
        self.e.event.assert_not_called()

    def test_sync_switch_on_reports(self):
        system.awg_switched[:] = [("on", NAME)]
        self.e._sync_awg_switch(tr.FakeRouter(tr.FakeSrv()), tr.st())
        self.assertEqual(self.e.event.call_args[0][1].key, "ev.awg_on")
        system.awg_switched[:] = [("on_failed", "boom"), ("on_failed", "boom")]
        self.e.event.reset_mock()
        self.e._sync_awg_switch(tr.FakeRouter(tr.FakeSrv()), tr.st())
        self.assertEqual(self.e.event.call_count, 1)        # один раз на ошибку

    def test_sync_switch_host(self):
        h = system.HostTarget("awg0")
        h.awg_off_srv = system.awg_off_host(h)
        with mock.patch.object(system, "awg_switch_off_host", return_value=True) as off:
            self.e._sync_awg_switch(h, tr.st(awg_on=False))
        off.assert_called_once_with(h)
        self.assertEqual(self.e.event.call_args[0][1].key, "ev.awg_off_host")

    def test_host_up_only_after_rules_with_it_open(self):
        h = system.HostTarget("awg0")
        h.exists = True
        system.awg_off_save({"mode": "host"})
        with mock.patch.object(system, "awg_switch_on_host") as on:
            self.e._applied_ifaces, self.e._applied_closed = ("awgw0",), ("awg0",)
            self.e._awg_host_up(h, tr.st())
            on.assert_not_called()
            self.e._applied_ifaces, self.e._applied_closed = ("awgw0",), ()       # правила ещё без awg0
            self.e._awg_host_up(h, tr.st())
            on.assert_not_called()
            self.e._applied_ifaces, self.e._applied_closed = ("awg0",), ("awg0", "awgw0")    # оба были выключены
            self.e._awg_host_up(h, tr.st())
            on.assert_not_called()
            self.e._applied_ifaces, self.e._applied_closed = ("awg0", "awgw0"), ()
            self.e._awg_host_up(h, tr.st(awg_on=False))
            on.assert_not_called()                      # снова выключили до прохода
            self.e._awg_host_up(h, tr.st())
            on.assert_called_once_with(h)

    def test_host_up_failure_said_once(self):
        h = system.HostTarget("awg0")
        system.awg_off_save({"mode": "host"})
        self.e._applied_ifaces, self.e._applied_closed = ("awg0",), ()
        with mock.patch.object(system, "awg_switch_on_host", side_effect=system.SysError("x")):
            self.e._awg_host_up(h, tr.st())
            self.e._awg_retry = 0.0
            self.e._awg_host_up(h, tr.st())
        self.assertEqual(self.e.event.call_count, 1)

    def test_switch_on_host_drops_record(self):
        h, calls = SwitchHostTest.host(self)
        system.awg_off_save({"mode": "host"})
        system.awg_switch_on_host(h)
        self.assertIn(["systemctl", "enable", "--now", "awg-quick@awg0"], calls)
        self.assertEqual(system.awg_off_load(), {})

    def test_watch_engine_follows_the_module(self):
        t = tr.FakeRouter(off_files(self.tmp))
        self.e.server_engine, self.e._srv_engine_at, self.e._srv_iface = None, ("", 0.0), False
        self.e.kernel_fallback, self.e.module_warn = None, None
        with mock.patch.object(Engine, "module_info", return_value={"loaded": True, "version": "3.1", "ok": True}):
            self.e._watch_engine(t)
        self.assertEqual(self.e.server_engine, "kernel")       # выходы — тем же, чем пошёл бы сервер, а не «неизвестно»
        self.assertTrue(self.e._srv_iface)
        with mock.patch.object(Engine, "module_info", return_value={"loaded": False, "version": None, "ok": False}):
            self.e._watch_engine(t)
        self.assertEqual(self.e.server_engine, "go")

    def test_host_no_queues_on_a_missing_awg0(self):
        h = system.HostTarget("awg0")
        h.awg_off_srv = system.awg_off_host(h)
        self.e.clients = [{"public_key": "k", "ip": "10.8.1.2"}]
        self.e.rt = {}
        st = {"settings": {"shaping": {"down": 100, "up": 50}}, "limits": {"k": {"rate_down": 5}}, "upstreams": []}
        self.assertEqual(self.e.shaping_plan(h, st)["roots"], {})
        on = system.HostTarget("awg0")
        self.assertIn("awg0", self.e.shaping_plan(on, st)["roots"])

    def test_restart_button_refused(self):
        self.e.lock = mock.MagicMock()
        self.e.target = tr.FakeRouter(off_files(self.tmp))
        self.e.server_restart_at, self.e._settle = None, None
        with self.assertRaises(system.SysError) as cm:
            self.e.restart_server()
        self.assertEqual(cm.exception.msg.key, "srv.awg_off")
        self.assertIsNone(self.e.server_restart_at)         # шапка не ждёт «перезапуска», которого не будет
        self.assertIsNone(self.e._settle)

    def test_engine_switch_while_off(self):
        """Смена движка у выключенного: модуль запрещается и выгружается (выходы — на amneziawg-go), а сервер не
        останавливается и не запускается — он выключен."""
        from app import kernelmod
        self.e.lock = mock.MagicMock()
        self.e.trigger, self.e._stop_all = mock.Mock(), mock.Mock()
        self.e.switching = False
        self.e.target = tr.FakeRouter(off_files(self.tmp))
        with mock.patch.object(Engine, "module_info", return_value={"loaded": True, "version": "3.1", "ok": True}), \
                mock.patch.object(kernelmod, "block", return_value=None) as blk, \
                mock.patch.object(kernelmod, "update"), mock.patch.object(system.AwgOff, "start") as start:
            self.assertEqual(self.e.switch_engine("go")["action"], "saved")     # не «перезапускается»: стоит (Ч2а.01)
        blk.assert_called_once()
        start.assert_not_called()
        with mock.patch.object(Engine, "module_info", return_value={"loaded": True, "version": "3.1", "ok": True}), \
                mock.patch.object(kernelmod, "update"), mock.patch.object(self.e, "restart_server") as rs:
            self.assertEqual(self.e.switch_engine("kernel")["action"], "saved")
        rs.assert_not_called()

    def test_reconcile_passes_the_switch(self):
        src = read("app", "engine", "__init__.py")
        self.assertIn("system.discover(awg_on=self.awg_on(st), missing_ok=True, live=self._router_lives())", src)
        a = src.index("self._sync_awg_switch(t, st)")
        self.assertLess(a, src.index("self._sync_wg_input(t, st)"))
        self.assertLess(src.index("self._applied_closed = tuple(system.closed_ifaces(t))"),
                        src.index("self._awg_host_up(t, st)"))


# ---------------------------------------------------------------------------------------------------- API
class ApiOffTest(TmpData):
    """`PUT /api/server` с awg_on: выключили — вход остановлен до ответа; выключенному порт, подсеть и маскировку на стороне
    сервера не поменять (ошибка у поля); клиенты и файлы — без живого сервера."""

    def setUp(self):
        super().setUp()
        from app.store import Store
        self.e = tr.eng()
        self.e.lock = mock.MagicMock()
        self.e.trigger = mock.Mock()
        self.e.dns_state = {}
        self.e.store = Store(os.path.join(self.tmp, "state.json"))
        self.m = users.ServerManager(self.e)
        self.e.srv = self.m

    def test_off_stops_before_answer(self):
        self.e.target = tr.FakeRouter(tr.FakeSrv())
        with mock.patch.object(system, "awg_switch_off_container", return_value=True) as off, \
                mock.patch.object(config, "DRY_RUN", False):
            r = self.m.update_server({"awg_on": False})
        off.assert_called_once_with(NAME)
        self.assertFalse(self.e.store.snapshot()["settings"]["awg_on"])
        self.assertFalse(r["awg_on"])
        self.assertFalse(r["all_off"])
        self.assertEqual(self.e.event.call_args[0][1].key, "ev.awg_off")

    def test_both_off(self):
        self.e.target = tr.FakeRouter(tr.FakeSrv())
        self.e.store.mutate(lambda s: protos.edit(s, "wg").update(on=False))
        with mock.patch.object(system, "awg_switch_off_container", return_value=True), \
                mock.patch.object(config, "DRY_RUN", False):
            r = self.m.update_server({"awg_on": False})
        self.assertTrue(r["all_off"])

    def test_on_only_writes_and_triggers(self):
        self.e.target = tr.FakeRouter(off_files(self.tmp))
        self.e.store.mutate(lambda s: s["settings"].update(awg_on=False))
        with mock.patch.object(system, "awg_switch_off_container") as off:
            r = self.m.update_server({"awg_on": True})
        off.assert_not_called()
        self.assertTrue(r["awg_on"])
        self.e.trigger.assert_called()

    # выключенному порт, подсеть и маскировка с части 1г — на диск, применит включение: tests/test_v127_awgoff2.py

    def test_field_of_the_error(self):
        from app.api import server as api_server
        from app.i18n import Msg
        self.assertEqual(api_server.server_field(Msg("srv.awg_hand_change", field="port")), "port")
        self.assertEqual(api_server.server_field(Msg("srv.awg_hand_change", field="address")), "address")

    def test_clients_on_disk_while_off(self):
        a = off_files(self.tmp)
        self.e.target = tr.FakeRouter(a)
        self.e.store.mutate(lambda s: s["settings"].update(awg_on=False))
        with mock.patch.object(system, "genkey", return_value=("p" * 43 + "=", "K" * 43 + "=")), \
                mock.patch.object(system, "local_awg", return_value="P" * 43 + "="):
            pk = self.m.add_client("phone")
        self.assertIn(pk, a.read_file(a.conf_path))         # конфиг на диске — сервер прочитает при включении
        with mock.patch.object(system.AwgOff, "dump") as dump:
            out = self.m.list_clients(self.e.target)
        dump.assert_not_called()                             # живых данных нет — и не спрашиваем
        self.assertEqual([c["public_key"] for c in out], [pk])
        self.assertEqual(self.m.client_config(pk)["name"], "phone")

    def test_view(self):
        self.e.target = tr.FakeRouter(off_files(self.tmp))
        self.e.store.mutate(lambda s: s["settings"].update(awg_on=False))
        with mock.patch.object(self.m, "host_addrs", return_value={}), \
                mock.patch.object(self.m, "server_pub", return_value="pub"):
            v = self.m.server_view()
        self.assertFalse(v["awg_on"])
        self.assertFalse(v["running"])
        self.assertEqual(v["kind"], "container")


# ---------------------------------------------------------------------------------------------------- копия
class BackupOffTest(TmpData):
    def test_switch_carried(self):
        from app.api import backup
        base = {"routing": {}, "upstreams": [], "lists": [], "settings": {}}
        st = backup.clean_backup_state({**base, "settings": {"awg_on": False}})
        self.assertIs(st["settings"]["awg_on"], False)
        st = backup.clean_backup_state(base)
        self.assertNotIn("awg_on", st["settings"])                  # нет поля — включён
        # неверное — отказ с именем поля (Ч2а4.01): «как нет» молча включало сервер, который в копии выключен
        with self.assertRaises(HTTPError) as cm:
            backup.clean_backup_state({**base, "settings": {"awg_on": "maybe"}})
        self.assertEqual(cm.exception.detail.p, {"field": "settings.awg_on"})

    def test_kind_of_the_switched_off(self):
        src = read("app", "api", "backup.py")
        self.assertIn('srv = {"kind": getattr(t, "base_kind", t.kind)', src)
        self.assertIn('kind = getattr(t, "base_kind", t.kind)', src)
        # восстановление у выключенного — файлы, без перезапуска
        a = src.index("def _restore_awg(")
        self.assertLess(src.index("    if off:\n        return notes\n", a), src.index("t.restart()", a))


# ---------------------------------------------------------------------------------------------------- откат и удаление
class LeaveOnTest(TmpData):
    """Откат ниже 1.27.0 включает AmneziaWG (С17): прежняя политика до его запуска, запись и выключатель в настройках
    прочь — снова вперёд он включён. Переход в режим хоста (--free) — нет: выключатель действует и там."""

    def setUp(self):
        super().setUp()
        import signal
        # leave.main() ставит SIGHUP «пропускать» — в процессе тестов: его унаследовали бы оболочки следующих тестов
        self.addCleanup(signal.signal, signal.SIGHUP, signal.getsignal(signal.SIGHUP))

    def run_leave(self, args, rec, srv_running=False):
        from app import leave, wginput
        system.awg_off_save(rec)
        calls = []
        with mock.patch.object(wginput, "host_present", return_value=False), \
                mock.patch.object(wginput, "remove", return_value=[]), \
                mock.patch("app.socksbox.remove", return_value=[]), \
                mock.patch.object(routernet, "present", return_value=True), \
                mock.patch.object(routernet, "input_dir", return_value=self.tmp), \
                mock.patch.object(system, "find_amnezia_any", return_value=NAME), \
                mock.patch.object(system, "_container_target",
                                  side_effect=system.SysError("stopped") if not srv_running else None,
                                  return_value=tr.FakeSrv()), \
                mock.patch.object(leave, "start_input", side_effect=lambda n: calls.append("start") or None), \
                mock.patch.object(system, "awg_policy_back", side_effect=lambda: calls.append("policy")), \
                mock.patch.object(routernet, "dismantle", side_effect=lambda *a, **k: calls.append("dismantle") or []), \
                mock.patch.object(system, "start_app_left", return_value=[]), \
                mock.patch.object(leave, "_awg_setting_on", side_effect=lambda: calls.append("setting")), \
                mock.patch("builtins.print"):
            leave.main(args)
        return calls

    def test_rollback_switches_it_on(self):
        calls = self.run_leave([], {"mode": "container", "name": NAME, "policy": "always", "own": False})
        self.assertEqual(calls[:2], ["policy", "start"])            # политика — до запуска
        self.assertIn("dismantle", calls)
        self.assertEqual(calls[-1], "setting")
        self.assertEqual(system.awg_off_load(), {})

    def test_free_doesnt(self):
        calls = self.run_leave(["--free"], {"mode": "container", "name": NAME, "policy": "always", "own": False})
        self.assertNotIn("policy", calls)
        self.assertNotIn("setting", calls)
        self.assertEqual(system.awg_off_load()["name"], NAME)

    def test_host_rollback(self):
        from app import leave, wginput
        system.awg_off_save({"mode": "host", "unit": "awg-quick@awg0"})
        with mock.patch.object(wginput, "host_present", return_value=False), \
                mock.patch.object(routernet, "present", return_value=False), \
                mock.patch.object(system, "awg_on_left", return_value=["started"]) as on, \
                mock.patch.object(leave, "_awg_setting_on") as so, mock.patch("builtins.print"):
            self.assertEqual(leave.main([]), 0)
        on.assert_called_once()
        so.assert_called_once()

    def test_setting_on(self):
        from app import leave
        from app.store import Store
        path = os.path.join(self.tmp, "state.json")
        Store(path).mutate(lambda s: s["settings"].update(awg_on=False))
        with mock.patch("app.store.Store", side_effect=lambda: Store(path)):
            leave._awg_setting_on()
        self.assertNotIn("awg_on", Store(path).snapshot()["settings"])

    def test_policy_back(self):
        dk = FakeDockerAwg(running=False, policy="no")
        system.awg_off_save({"mode": "container", "name": NAME, "policy": "always", "own": True})
        with dk.patches()[0], dk.patches()[1]:
            system.awg_policy_back()
        self.assertEqual(dk.c["policy"], "always")
        self.assertEqual(system.awg_off_load()["name"], NAME)          # запись — когда всё сделано
        dk = FakeDockerAwg(running=False, policy="always")             # не панелью: его политику вернул app_autostart_back
        system.awg_off_save({"mode": "container", "name": NAME, "policy": "no", "own": False})
        with dk.patches()[0], dk.patches()[1]:
            system.awg_policy_back()
        self.assertEqual(dk.steps(), [])

    def test_on_left_container_and_host(self):
        dk = FakeDockerAwg(running=False, policy="no")
        system.awg_off_save({"mode": "container", "name": NAME, "policy": "always", "own": True})
        with dk.patches()[0], dk.patches()[1]:
            out = system.awg_on_left()
        self.assertEqual(dk.steps(), [("POST", "update"), ("POST", "start")])
        self.assertTrue(out and "started" in out[0])
        self.assertEqual(system.awg_off_load(), {})
        system.awg_off_save({"mode": "host", "unit": "awg-quick@awg0"})
        calls = []
        with mock.patch.object(system.HostTarget, "native", side_effect=lambda cmd, **kw: calls.append(cmd) or tr.cp()):
            system.awg_on_left()
        self.assertIn(["systemctl", "enable", "--now", "awg-quick@awg0"], calls)
        self.assertEqual(system.awg_off_load(), {})

    def test_uninstall_switches_it_on(self):
        src = read("app", "uninstall.py")
        main = src[src.index("def main()"):src.index("\ndef ", src.index("def main()") + 1)]
        # оба режима — через awg_left: включает, когда сам сервер остаётся (при «убрать» — нет: этап 2.4, часть 6б, test_v127_rm)
        self.assertEqual(main.count("awg_left()"), 2)
        self.assertIn("    if not dropping():\n        return system.awg_on_left()", src)
        a = main.index("routernet.dismantle(name, srv, ")
        self.assertLess(a, main.index("awg_left()"))                    # после снятия устройства (без стража)
        self.assertLess(main.index("eng.teardown()"), main.rindex("awg_left()"))   # хост — после правил панели


class ShellTest(TmpData):
    """Установщик видит выключенный AmneziaWG (data/awg-off.json): откат ниже 1.27.0 идёт через app.leave, который включит
    его снова — без него у клиентов AmneziaWG после отката VPN не было бы вовсе."""

    def has(self, *args):
        src = read("install.sh")
        a = src.index("has_1270() {")
        fn = src[a:src.index("\n}\n", a) + 3]
        os.makedirs(os.path.join(self.tmp, "data"), exist_ok=True)
        body = ("docker() { return 1; }\n" + fn +
                f'WG_UNIT_FILE={self.tmp}/no.service has_1270 "{self.tmp}" {" ".join(args)}; echo "rc=$?"\n')
        r = subprocess.run(["bash", "-c", body], capture_output=True, text=True, timeout=30)
        return "rc=0" in r.stdout

    def test_mark_is_a_sign(self):
        self.assertFalse(self.has())
        open(os.path.join(self.tmp, "data", "awg-off.json"), "w").close()
        self.assertTrue(self.has())
        self.assertFalse(self.has("router"))           # не признак маршрутизатора: режим хоста его не снимает


class SubnetProtoTest(TmpData):
    """Мелочь части 1а: «пересекается с подсетью клиентов {proto}» называет протокол той подсети, с которой пересеклось, — а
    не первый чужой (при трёх протоколах, SOCKS5 этапа 2.4, назвал бы не тот)."""

    def test_names_the_overlapping_one(self):
        e = tr.eng()
        e.target = None
        m = users.ServerManager(e)
        with mock.patch.object(m, "_other_nets_of", return_value=[("socks", __import__("ipaddress").ip_network("10.8.3.0/24")),
                                                                 ("awg", __import__("ipaddress").ip_network("10.8.1.0/24"))]), \
                mock.patch.object(protos, "TITLE", {**protos.TITLE, "socks": "SOCKS5"}):
            with self.assertRaises(users.UserError) as cm:
                m._subnet_ok("10.8.1.0/24", "wg")
            self.assertEqual(cm.exception.msg.p["proto"], "AmneziaWG")
            with mock.patch.object(protos, "PROTOS", ("awg", "wg", "socks")), self.assertRaises(users.UserError) as cm:
                m._subnet_ok("10.8.3.0/24", "wg")
            self.assertEqual(cm.exception.msg.p["proto"], "SOCKS5")       # не первый чужой (AmneziaWG), а тот, с кем


if __name__ == "__main__":
    unittest.main()

"""Исправления проверки Я, чат 1г — Docker и контейнер маршрутизатора: Я1б.02, 03, 06, 07, 09, 14 и Я13а.03, 05. Каждый тест красный без
своего исправления. Docker — общая подделка (fakecmd.Docker): её ответы о сетях сверены с настоящими пяти версий."""
import contextlib
import http.client
import io
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import fakecmd  # noqa: E402
import test_v127_f2 as f2  # noqa: E402
import test_v127_router as tr  # noqa: E402
import test_v127_ya1 as ya1  # noqa: E402
from app import config, linkup, protos, routernet, socksbox, system, wginput  # noqa: E402
from app import engine as engine_mod  # noqa: E402
from app.engine import Engine, server, sni, sox  # noqa: E402
from app.engine import common as engine_common  # noqa: E402
from app.i18n import Msg  # noqa: E402

LAY, LINK, AWG = tr.LAY, config.LINK_NAME, "amnezia-awg2"


class Quiet(unittest.TestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)

    def patch(self, obj, name, new):
        p = mock.patch.object(obj, name, new)
        p.start()
        self.addCleanup(p.stop)
        return new

    def dir(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        return d


class DockerCase(Quiet):
    """Настоящие router_target и ensure_router на подделке Docker: вход AmneziaWG работает, остальное панель делает сама."""

    def setUp(self):
        super().setUp()
        self.d = d = fakecmd.Docker()
        d.images[config.ROUTER_IMAGE] = {}
        self.patch(system, "_UnixHTTP", d.conn)
        self.patch(system, "run", d.machine.run)
        self.patch(routernet, "LINK_MARK", os.path.join(self.dir(), "link.json"))
        self.patch(routernet, "_probe", {"ok": True, "failed": False})
        self.patch(system, "_wg_subnet", lambda: None)
        self.patch(config, "AWG_MODE", "container")
        self.awg = d.add(AWG)
        self.srv = tr.FakeSrv(pid=self.awg["pid"])

    def go(self):
        self.d.log.clear()
        return system.router_target(self.srv)

    def did(self):
        """Что панель попросила Docker сделать (не спросить): [(метод, путь без параметров, код)]."""
        return [(m, p.split("?")[0], rc) for m, p, rc in self.d.log if m != "GET"]

    def thief(self, ip):
        c = self.d.add("thief", running=False)
        c["nets"], c["want"] = [LINK], {LINK: ip}
        self.d.start(c)
        return c

    def out(self, c, net):
        """`docker network disconnect` руками."""
        self.assertEqual(self.d.disconnect(c, net, {})[0], 200)


# --------------------------------------------------------------------------------- связь и маршрутизатор с нуля (места Я13б, S11)
class RouterMadeTest(DockerCase):
    def test_from_nothing_and_then_nothing(self):
        t = self.go()
        r = self.d.get(config.ROUTER_NAME)
        self.assertEqual(self.did(), [("POST", "/networks/create", 201), ("POST", "/containers/create", 201), ("POST", f"/networks/{LINK}/connect", 200),
                                      ("POST", f"/containers/{config.ROUTER_NAME}/start", 204), ("POST", f"/networks/{LINK}/connect", 200)])
        self.assertEqual((r["image"], bool(r["pid"]), r["ip"][LINK], self.awg["ip"][LINK]), (config.ROUTER_IMAGE, True, LAY["router"], LAY["awg"]))
        self.assertTrue(routernet.link_ours(self.d.networks[LINK]))
        self.assertEqual((t.pid, t.iface, t.link_refused), (r["pid"], "eth1", None))
        for _ in range(3):                          # всё стоит — ни одной просьбы: лишняя рвала бы VPN у всех каждый проход
            self.go()
            self.assertEqual(self.did(), [])

    def test_stopped_router_is_started(self):
        self.go()
        self.d.stop(self.d.get(config.ROUTER_NAME))
        self.go()
        self.assertEqual(self.did(), [("POST", f"/containers/{config.ROUTER_NAME}/start", 204)])       # адрес связи за ним записан — не переподключать

    def test_no_image(self):
        self.d.images.clear()
        with self.assertRaises(system.SysError) as cm:
            self.go()
        self.assertEqual(cm.exception.msg.key, "sys.router_no_image")

    def test_no_macvlan(self):
        """Ядро без macvlan, сети связи ещё нет: пара veth, а не ошибка; и «вид связи сменился» — только когда он сменился: иначе панель
        каждый проход рвала бы связь."""
        self.patch(routernet, "_probe", {"ok": False, "failed": False})
        self.assertEqual([(x["driver"], x.get("from")) for x in (routernet.ensure_link(), routernet.ensure_link())], [("veth", None)] * 2)
        self.patch(routernet, "_probe", {"ok": True, "failed": False})
        self.assertEqual([(x["driver"], x.get("from")) for x in (routernet.ensure_link(), routernet.ensure_link())], [("macvlan", "veth"), ("macvlan", None)])
        self.patch(routernet, "_probe", {"ok": False, "failed": False})
        self.assertEqual(routernet.ensure_link().get("from"), "macvlan")

    def test_another_address(self):
        """Стоит в связи с чужим адресом: сперва отключить, иначе Docker откажет («already exists»)."""
        self.go()
        self.out(self.awg, LINK)
        self.d.connect(self.awg, LINK, {"EndpointConfig": {"IPAMConfig": {"IPv4Address": LAY["socks"]}}})
        self.go()
        self.assertEqual(self.did(), [("POST", f"/networks/{LINK}/disconnect", 200), ("POST", f"/networks/{LINK}/connect", 200)])
        self.assertEqual(self.awg["ip"][LINK], LAY["awg"])


# ------------------------------------------------------------------------------------------- Я1б.06: маршрутизатор без bridge
class RouterBridgeTest(DockerCase):
    def test_taken_out_of_its_bridge(self):
        """`docker network disconnect bridge awg-router-net`: интернета не было ни у кого, панель «Работает» и не чинила."""
        self.go()
        r = self.d.get(config.ROUTER_NAME)
        self.out(r, "bridge")
        t = self.go()
        self.assertEqual(self.did(), [("POST", "/networks/bridge/connect", 200)])
        self.assertIn("bridge", r["ip"])
        self.assertEqual((t.pid, r["ip"][LINK]), (r["pid"], LAY["router"]))        # тот же контейнер: правила и туннели в нём живы
        self.go()
        self.assertEqual(self.did(), [])

    def test_stopped_without_its_bridge(self):
        self.go()
        r = self.d.get(config.ROUTER_NAME)
        self.d.stop(r)
        self.out(r, "bridge")
        self.go()
        self.assertEqual([p for _, p, _ in self.did()], ["/networks/bridge/connect", f"/containers/{config.ROUTER_NAME}/start"])
        self.assertIn("bridge", r["ip"])

    def test_veth_link(self):
        """Запасная связь: у маршрутизатора нет других сетей Docker — словарь пуст, а не «не прочитался»."""
        self.go()
        r, lay = self.d.get(config.ROUTER_NAME), {**LAY, "driver": "veth"}
        self.out(r, LINK), self.out(r, "bridge")
        self.d.log.clear()
        routernet.ensure_router(lay)
        self.assertEqual(self.did(), [("POST", "/networks/bridge/connect", 200)])


# ------------------------------------------------------------------------- Я1б.09: Docker отказал подключить вход AmneziaWG к связи
class RefusedLinkTest(DockerCase):
    def refused(self, remembers):
        self.d.remembers = remembers
        self.go()
        self.out(self.awg, LINK)
        thief = self.thief(LAY["awg"])
        for _ in range(3):
            t = self.go()                           # проход идёт: у клиентов WireGuard и SOCKS5 всё работает
            self.assertEqual(t.kind, "router")
            self.assertIn("Address already in use", t.link_refused)
            # пробует снова — и не просит отключить того, кто не подключён: на это Docker отвечает ошибкой 500
            self.assertEqual(self.did(), [("POST", f"/networks/{LINK}/connect", 403)])
        self.d.stop(thief)
        t = self.go()
        self.assertEqual((t.link_refused, self.awg["ip"][LINK]), (None, LAY["awg"]))
        self.go()
        self.assertEqual(self.did(), [])

    def test_docker_before_29_remembers_the_order(self):
        self.refused(True)

    def test_docker_29(self):
        self.refused(False)

    def test_silence_is_not_a_refusal(self):
        self.go()
        self.patch(routernet, "connect", mock.Mock(side_effect=TimeoutError("timed out")))
        self.assertRaises(TimeoutError, self.go)

    def test_the_installer_is_told(self):
        """Те же руки у установщика (app.linkup): там отказ — отказ."""
        self.go()
        self.out(self.awg, LINK)
        self.thief(LAY["awg"])
        self.assertRaises(system.SysError, routernet.connect, AWG, LAY["awg"])

    def test_address_given_not_ordered(self):
        """Состояния из ответов настоящего Docker."""
        def info(ip, pid, want=LAY["wg"], restarting=False):
            return {"State": {"Running": True, "Restarting": restarting, "Pid": pid},
                    "NetworkSettings": {"Networks": {LINK: {"IPAddress": ip, "IPAMConfig": {"IPv4Address": want} if want else None}}}}
        self.assertEqual(routernet.link_ip_of(info(LAY["wg"], 5)), LAY["wg"])
        self.assertIsNone(routernet.link_ip_of(info("", 5)))                                    # отказал и запомнил
        self.assertEqual(routernet.link_ip_of(info("", 0)), LAY["wg"])                          # стоит: адрес дадут при запуске
        self.assertEqual(routernet.link_ip_of(info("", 0, restarting=True)), LAY["wg"])         # падает по кругу: между запусками
        self.assertEqual(routernet.link_ip_of(info(LAY["socks"], 5, want=None)), LAY["socks"])
        self.assertIsNone(routernet.link_ip_of({"State": {"Pid": 5}, "NetworkSettings": {"Networks": {"bridge": {}}}}))


class LinkLostTest(Quiet):
    """Вход работает, а в связи его нет: у его клиентов нет ничего, страж закрыт — шапка была зелёной и событий не было."""

    def setUp(self):
        super().setUp()
        os.makedirs(engine_common.RUN_DIR, exist_ok=True)
        self.patch(config, "DRY_RUN", False)
        self.patch(system, "gate_open", mock.Mock())
        self.srv = tr.FakeSrv()
        self.srv.gone = lambda: False
        self.t = tr.FakeRouter(self.srv)
        self.e = tr.eng()

    def go(self):
        self.e._sync_guard(self.t, tr.st())

    def said(self):
        return [(c.args[0], c.args[1].key, c.args[1].p["error"]) for c in self.e.event.call_args_list]

    def down(self):
        self.t.exists = True
        with mock.patch.object(protos, "is_on", lambda st, p: p == "awg"):
            return self.e.servers_now(self.t, tr.st())["awg"]

    def test_said_once_and_until_it_is_back(self):
        self.go()
        self.assertEqual((self.said(), self.down()), ([], "on"))
        self.srv.link_if, self.t.link_refused = None, "HTTP 403 Address already in use"
        self.go()
        self.assertEqual(self.said(), [])                                           # первый проход: мог застать само подключение
        for _ in range(3):
            self.go()
            self.assertEqual(self.said(), [("error", "ev.guard_closed", "HTTP 403 Address already in use")])
            self.assertEqual(self.down(), "down")
        del self.srv.tables[tr.GUARD]                                               # стража стёрли и поставили снова — связи всё так же нет
        self.go()
        self.assertEqual((len(self.said()), self.down()), (1, "down"))
        self.srv.link_if, self.t.link_refused = "eth1", None
        self.go()
        self.assertEqual((len(self.said()), self.down()), (1, "on"))
        self.srv.link_if = None
        self.go()
        self.assertEqual(len(self.said()), 1)                                       # счёт — с начала
        self.go()
        self.assertEqual(len(self.said()), 2)

    def test_a_restart_between_the_passes(self):
        self.srv.link_if = None
        self.go()
        self.srv.pid, self.srv.started = 12, "s2"
        self.go()
        self.assertEqual(self.said(), [])

    def test_docker_says_nothing_the_interface_is_gone(self):
        self.srv.link_if = None
        self.go(), self.go()
        why = self.said()[0][2]
        self.assertEqual((why.key, why.p["name"], why.p["ip"]), ("sys.router_no_link", AWG, LAY["awg"]))

    def test_wireguard_by_itself(self):
        wg = tr.FakeSrv(config.WG_NAME, pid=13, own=True, link_if=None)
        wg.gone, wg.iface = lambda: False, config.WG_IFACE
        self.t.wg, self.t.wg_net, self.t.link_refused = wg, "10.9.1.0/24", "about AmneziaWG"
        self.go(), self.go()
        self.assertEqual([(k, w if isinstance(w, str) else w.key) for _, k, w in self.said()], [("ev.guard_closed_wg", "sys.router_no_link")])
        self.assertEqual(self.down(), "on")


# ------------------------------------------------------------------------------------------- Я1б.03: Docker ответил ошибкой
class DockerErrorsTest(Quiet):
    """Проход целиком (reconcile на подделках PassTest): маршрутизатор жив — выходы стоят, что бы Docker ни ответил."""

    def setUp(self):
        super().setUp()
        self.o = o = ya1.PassTest("test_router")
        o.setUp()
        self.addCleanup(o.doCleanups)
        self.t, self.e = tr.FakeRouter(tr.FakeSrv()), o.e
        self.t.gone = lambda: self.dead
        self.dead, self.helped = False, []
        self.patch(self.e, "_helpers_back", lambda: self.helped.append(1))
        o.go(self.t)

    def blow(self, e):
        self.o.boom = {"discover": e}
        return self.o.go()

    def test_docker_is_overloaded(self):
        for e in (system.SysError("Docker API GET /networks/awgr-link: HTTP 500 context deadline exceeded", docker=500), system.SysError("x", docker=503),
                  subprocess.TimeoutExpired(["nsenter", "-t", "5", "-n", "--", "ip", "-j", "-4", "addr"], 10), http.client.BadStatusLine("")):
            self.assertNotIn("_stop_all", self.blow(e))
            self.assertIs(self.e.target, self.t)
            self.assertTrue(self.e.applied_hash)
            self.assertEqual(self.e.target_error.key, "ev.docker_silent")
        self.assertIn("HTTP 500", system.SysError("HTTP 500", docker=500).args[0])
        self.assertEqual(self.o.said().count("ev.docker_silent"), 1)                # сказать — один раз на молчание
        self.assertNotIn("ev.target_lost", self.o.said())
        self.assertEqual(len(self.helped), 4)                                       # упавшие DNS и посредник — поднять и без Docker

    def test_the_reason_is_shown(self):
        self.blow(system.SysError("Docker API GET /x: HTTP 500 context deadline exceeded", docker=500))
        self.assertIn("HTTP 500 context deadline exceeded", self.e.target_error.p["error"])
        self.blow(subprocess.TimeoutExpired(["nsenter", "-t", "5", "-n", "--", "ip", "addr"], 10))
        self.assertEqual(self.e.target_error.p["error"], "ip addr: no answer in 10 s")

    def test_a_refusal_is_said_as_it_is(self):
        """Отказ по делу: адрес самого маршрутизатора занят — «VPN работает» было бы неправдой."""
        for _ in range(3):
            self.assertNotIn("_stop_all", self.blow(system.SysError("HTTP 403 Address already in use", docker=403)))
        self.assertEqual(self.e.target_error, "HTTP 403 Address already in use")
        self.assertEqual(self.o.said().count("ev.target_lost"), 1)
        self.assertNotIn("ev.docker_silent", self.o.said())
        self.o.boom = {}
        self.assertIn("_pass_done", self.o.go())
        self.assertIsNone(self.e.target_error)
        self.blow(system.SysError("HTTP 403 Address already in use", docker=403))
        self.assertEqual(self.o.said().count("ev.target_lost"), 2)

    def test_the_rest_is_a_loss_as_before(self):
        for dead, e in ((True, system.SysError("x", docker=500)), (False, system.SysError(Msg("sys.no_container")))):
            self.dead = dead
            self.assertIn("_stop_all", self.blow(e))
            self.assertIsNone(self.e.target)
            self.dead, self.o.boom = False, {}
            self.o.go(self.t)

    def test_the_code_of_the_answer(self):
        d = fakecmd.Docker()
        d.fail = [("GET", "/networks", 500), ("POST", "/connect", 403)]
        with mock.patch.object(system, "_UnixHTTP", d.conn):
            for call, code in ((("GET", "/networks"), 500), (("POST", "/networks/x/connect"), 403)):
                with self.assertRaises(system.SysError) as cm:
                    system.docker_api(*call)
                self.assertEqual(cm.exception.docker, code)
        self.assertEqual(system.SysError("x").docker, 0)


class DiscoverErrorsTest(DockerCase):
    """Ошибка на любой из вопросов доходит до прохода как ответ Docker, а не как «сети нет» и «контейнера нет»."""

    def setUp(self):
        super().setUp()
        self.patch(system, "_container_target", self.found)
        self.go()

    def found(self, name):
        if not system.docker_get(f"/containers/{name}/json"):
            raise system.SysError(Msg("sys.container_missing", name=name))
        return self.srv

    def test_every_question(self):
        for bad in (f"/networks/{LINK}", f"/{config.ROUTER_NAME}/json", f"/{AWG}/json", "/containers/json"):
            self.d.fail, n = [("GET", bad, 500)], len(self.d.networks)
            self.d.log.clear()
            with self.assertRaises(system.SysError) as cm:
                system.discover(True, missing_ok=True, live=True)
            self.assertEqual((cm.exception.docker, self.did(), len(self.d.networks)), (500, [], n), bad)
        self.d.fail = []
        self.assertEqual(system.discover(True, missing_ok=True, live=True).kind, "router")


# ----------------------------------------------------------------------------------------------- Я1б.14: чужая сеть с именем связи
FOREIGN = {"Name": LINK, "Driver": "bridge", "Labels": {}, "IPAM": {"Config": [{"Subnet": "10.200.0.0/16"}]}}


class ForeignLinkTest(DockerCase):
    def setUp(self):
        super().setUp()
        self.d.networks[LINK] = dict(FOREIGN)
        self.his = self.d.add("his")
        self.d.connect(self.his, LINK, {})

    def test_said_in_words(self):
        for net in (FOREIGN, {**FOREIGN, "Driver": "macvlan", "Labels": None}, {**FOREIGN, "Labels": {"awg-router": "router"}}):
            self.d.networks[LINK] = dict(net)
            with self.assertRaises(system.SysError) as cm:
                self.go()
            self.assertEqual((cm.exception.msg.key, self.did()), ("sys.link_foreign", []))
        with contextlib.redirect_stdout(io.StringIO()) as out, mock.patch.object(linkup.signal, "signal"):
            self.assertEqual(linkup.main(["--input", AWG]), 1)
        self.assertEqual(out.getvalue().splitlines()[-1], f"Docker network {LINK} exists but is not the panel's — rename or remove it")

    def test_ours_is_taken(self):
        self.d.disconnect(self.his, LINK, {})
        del self.d.networks[LINK]
        self.assertEqual(self.go().kind, "router")
        self.assertEqual(self.d.networks[LINK]["Labels"], {"awg-router": "link"})

    def test_a_veth_link_lives_next_to_it(self):
        """Ядро без macvlan: сеть Docker панели не нужна — чужая ей не мешает, и трогать её нечего."""
        self.patch(routernet, "_probe", {"ok": False, "failed": False})
        self.d.log.clear()
        self.assertEqual(routernet.ensure_link()["driver"], "veth")
        self.assertEqual((self.did(), LINK in self.d.networks), ([], True))
        self.assertEqual(routernet.ensure_link(busy=lambda: ["10.8.1.0/24"])["subnet"], "10.255.255.240/28")

    def test_the_panel_leaves(self):
        self.patch(socksbox, "remove", lambda: [])
        self.patch(wginput, "remove", lambda: [])
        self.patch(system, "gate_open", mock.Mock())
        self.patch(routernet, "outguard_drop", lambda: None)
        self.d.connect(self.awg, LINK, {})                                          # и сам сервер AmneziaWG человек в неё подключил
        self.assertFalse(routernet.present())
        routernet.dismantle(AWG)
        self.assertIn(LINK, self.d.networks)
        self.assertIn(LINK, self.awg["ip"])
        self.d.disconnect(self.awg, LINK, {})
        self.assertIn(LINK, self.his["ip"])                                         # контейнер человека — со своей сетью
        self.d.disconnect(self.his, LINK, {})
        del self.d.networks[LINK]
        self.go()
        self.assertTrue(routernet.present())
        done = routernet.dismantle(AWG)
        self.assertEqual((LINK in self.d.networks, LINK in self.awg["nets"], self.d.get(config.ROUTER_NAME)), (False, False, None))
        self.assertIn(f"the link network {LINK} is removed", done)
        self.assertFalse(routernet.present())


class ForeignLinkShellTest(Quiet):
    """Установщик: откат и удаление убирают сеть связи по её метке, а не по имени. Без проверки контейнер человека отключался от своей
    сети, и она удалялась."""

    DOCKER = """#!/usr/bin/env bash
echo "$*" >> "$LOG"
case "$*" in
  "network inspect"*) [ "$NET" = none ] && { echo; exit 1; }; case "$*" in *Labels*) echo "$NET" ;; esac; exit 0 ;;
  "ps -aq"*) echo aaa111 ;;
  "container inspect"*) exit 1 ;;
esac
exit 0
"""

    def setUp(self):
        super().setUp()
        self.tmp = self.dir()
        os.makedirs(os.path.join(self.tmp, "data"))
        with open(os.path.join(self.tmp, "docker"), "w") as f:
            f.write(self.DOCKER)
        os.chmod(f.name, 0o755)

    def sh(self, net, body):
        log = os.path.join(self.tmp, "log")
        with open(log, "w"):
            pass
        fns = "".join(f2.sh_fn(n) for n in ("link_mine", "has_1270", "router_down", "router_made_go"))
        r = subprocess.run(["bash", "-uo", "pipefail", "-c", f'DIR="{self.tmp}" ROUTER=awg-router-net LINK_NET=awgr-link\n'
                            + "socks_down() { :; }; exits_down() { :; }; wg_host_down() { :; }; nft() { :; }; ip() { :; }\n" + fns + body],
                           env={**os.environ, "PATH": f"{self.tmp}:{os.environ['PATH']}", "LOG": log, "NET": net},
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.stderr, "")
        with open(log) as f:
            return r.stdout, [ln for ln in f.read().splitlines() if ln.startswith("network") and "inspect" not in ln]

    def test_router_down(self):
        for net in ("", "router", "<no value>"):
            self.assertEqual(self.sh(net, "router_down; echo rc=$?"), ("rc=0\n", []), net)
        self.assertEqual(self.sh("link", "router_down; echo rc=$?"), ("rc=0\n", ["network disconnect -f awgr-link aaa111", "network rm awgr-link"]))
        self.sh("none", "router_down")                                             # сети нет — «убрать» безвредно, контейнеры с её именем — тоже

    def test_a_move_that_did_not_go(self):
        self.assertEqual(self.sh("", "router_made_go")[1], [])
        self.assertEqual(self.sh("link", "router_made_go")[1], ["network rm awgr-link"])

    def test_it_is_not_a_sign_of_1270(self):
        for net, rc in (("", 1), ("router", 1), ("none", 1), ("link", 0)):
            self.assertEqual(self.sh(net, f'has_1270 "{self.tmp}" router; echo rc=$?')[0], f"rc={rc}\n", net)

    def test_docker_answers_for_a_network_without_labels(self):
        """Настоящий ответ на `index .Labels` у сети без меток — пустая строка и код 0, у несуществующей — пустая строка и код 1."""
        self.assertEqual(self.sh("", "link_mine; echo $?")[0], "1\n")
        self.assertEqual(self.sh("none", "link_mine; echo $?")[0], "1\n")


# --------------------------------------------------------------------------------------------- Я1б.07: вход перезапустился посреди прохода
class MidPassTest(Quiet):
    def setUp(self):
        super().setUp()
        os.makedirs(engine_common.RUN_DIR, exist_ok=True)
        self.patch(config, "DRY_RUN", False)
        self.gate = self.patch(system, "gate_open", mock.Mock())
        self.e = tr.eng()
        self.e.wake = threading.Event()
        self.dead = True
        self.srv = self.input(AWG, 11)
        self.t = tr.FakeRouter(self.srv)

    def input(self, name, pid):
        s = tr.FakeSrv(name, pid=pid)
        s.gone = lambda: self.dead
        return s

    def said(self):
        return [c.args[1].key for c in self.e.event.call_args_list]

    def refuse(self, s):
        """Процесса нет: `nsenter` в его сеть — отказ на любую команду, файлов тоже нет."""
        s.ns = lambda cmd, check=True, **kw: fakecmd.answer(cmd, 1, err="cannot open /proc/36751/ns/net: No such file or directory", check=check)

    def run_guard(self, s, proto):
        with mock.patch.object(routernet, "close_input") as close:
            {"awg": lambda: self.e._guard_input(self.t, tr.st(), s, "awg"), "wg": lambda: self.e._guard_input(self.t, tr.st(), s, "wg"),
             "socks": lambda: self.e._guard_socks(self.t, tr.st(), s)}[proto]()
        return close.called

    def cases(self):
        self.t.wg_net, self.t.socks_net = "10.9.1.0/24", "10.10.1.0/24"
        self.patch(socksbox, "write_guard", lambda *a: None)
        for proto, name in (("awg", AWG), ("wg", config.WG_NAME), ("socks", config.SOCKS_NAME)):
            s = self.input(name, 11)
            s.hd = "/nonexistent"
            self.refuse(s)
            yield proto, s, "" if proto == "awg" else "_" + proto

    def test_no_false_alarm(self):
        for proto, s, sfx in self.cases():
            self.e.wake.clear()
            setattr(self.e, "_guard_key" + sfx, ("k",))
            self.assertFalse(self.run_guard(s, proto), proto)                       # закрывать нечего
            self.assertEqual((self.said(), getattr(self.e, "_guard_fail" + sfx, None), getattr(self.e, "_guard_key" + sfx)), ([], None, None), proto)
            self.assertTrue(self.e.wake.is_set(), proto)                            # новый процесс — следующим проходом, сразу
            self.e.wake.clear()
            self.run_guard(s, proto)
            self.assertFalse(self.e.wake.is_set(), proto)                           # Docker всё называет мёртвый — не крутиться
        self.gate.assert_not_called()

    def test_the_process_itself_is_asked(self):
        """Не подделка: у входа SOCKS5 файлы — на хосте, и по ним мёртвый процесс выглядел живым (стенд: 10 ложных тревог из 24)."""
        p = subprocess.Popen(["true"])
        p.wait()
        for pid, dead in ((p.pid, True), (os.getpid(), False)):
            for t in (system.ContainerTarget(AWG, pid, "awg0", "/x/awg0.conf", "s"), system.WgTarget(config.WG_NAME, pid, config.WG_IFACE, wginput.CONF, "s"),
                      system.SocksTarget(config.SOCKS_NAME, pid, "/opt/awg-router/awg-server/socks", "s")):
                self.assertEqual(t.gone(), dead, t.name)

    def test_config_not_read(self):
        """Подсеть не прочиталась потому, что процесса уже нет."""
        self.srv.files = {}
        self.assertFalse(self.run_guard(self.srv, "awg"))
        self.assertEqual(self.said(), [])
        self.dead = False
        self.assertTrue(self.run_guard(self.srv, "awg"))
        self.assertEqual(self.said(), ["ev.guard_closed"])

    def test_the_list_of_clients_is_not_read(self):
        """Та же минута раньше: процесса нет уже к списку клиентов — «Не удалось прочитать клиентов» было бы так же ложным."""
        o = ya1.PassTest("test_router")
        o.setUp()
        self.addCleanup(o.doCleanups)
        o.go(self.t)
        o.boom = {"list_clients": system.SysError(Msg("srv.no_server"))}
        for dead, said in ((True, 0), (False, 1)):
            self.dead = dead
            self.assertIn("_pass_done", o.go())
            self.assertEqual(o.said().count("ev.clients_failed"), said)

    def test_docker_named_a_dead_one(self):
        """Процесс умер между ответом Docker и взглядом на папку сервера: спросить снова. «Папки нет» останавливало выходы у всех."""
        d = self.dir()
        with open(os.path.join(d, "awg0.conf"), "w") as f:
            f.write("[Interface]\n")
        self.patch(config, "AWG_DIR", d)
        self.patch(config, "AWG_IFACE", "")
        p = subprocess.Popen(["true"])
        p.wait()
        seen = []

        def ask(*pids):
            seen.clear()
            left = list(pids)

            def get(path):
                pid = left.pop(0) if len(left) > 1 else left[0]
                seen.append(pid)
                return {"State": {"Running": bool(pid), "Pid": pid, "StartedAt": "s"}}
            with mock.patch.object(system, "docker_get", get):
                return system._container_target(AWG)

        def key(*pids):
            with self.assertRaises(system.SysError) as cm:
                ask(*pids)
            return cm.exception.msg.key, len(seen)
        self.assertEqual((ask(p.pid, os.getpid()).pid, len(seen)), (os.getpid(), 2))
        self.assertEqual(key(p.pid, 0), ("sys.container_stopped", 2))              # между остановкой и запуском: awg_down подождёт Docker
        self.assertEqual(key(p.pid), ("sys.no_awg_dir", 3))                        # Docker всё называет мёртвого — не вечно
        with mock.patch.object(system.glob, "glob", mock.Mock(side_effect=[[], [f"/proc/{os.getpid()}/root{d}/awg0.conf"]])), \
                mock.patch.object(os.path, "isdir", mock.Mock(side_effect=[True, False, True])):
            self.assertEqual((ask(7, 8).pid, len(seen)), (8, 2))                    # умер на миг позже: папка была, файлов уже нет
        self.patch(config, "AWG_DIR", d + "/none")
        self.assertEqual(key(os.getpid()), ("sys.no_awg_dir", 1))                  # живой, а папки нет — ответ верный

    def test_a_real_refusal_is_said(self):
        self.dead = False
        want = {"awg": "ev.guard_closed", "wg": "ev.guard_closed_wg", "socks": "ev.guard_closed_socks"}
        for proto, s, sfx in self.cases():
            self.e.event.reset_mock()
            self.run_guard(s, proto), self.run_guard(s, proto)
            self.assertEqual(self.said(), [want[proto]])                            # один раз на вход
            self.assertEqual(getattr(self.e, "_guard_fail" + sfx), s.key)
            self.assertFalse(self.e.wake.is_set())


# ------------------------------------------------------------------------------------------------- Я1б.02: часы перевели назад
class ClockBackTest(Quiet):
    """Настенные часы ушли на час назад (синхронизация после загрузки): сроки серверов и NAT идут по своим."""

    def setUp(self):
        super().setUp()
        self.wall, self.mono = 1_800_000_000.0, 5000.0
        self.patch(time, "time", lambda: self.wall)
        self.patch(time, "monotonic", lambda: self.mono)
        self.patch(config, "DRY_RUN", False)

    def back(self, secs):
        self.wall += secs - 3600
        self.mono += secs

    def test_servers_are_started_in_time(self):
        for kind in ("container", "wg"):
            o = ya1.PassTest("test_router")
            o.setUp()
            self.addCleanup(o.doCleanups)
            e, srv = Engine(o.e.store), mock.Mock(kind="container", iface="awg0")
            srv.is_up.return_value = False
            e.applied_hash = "h"
            watch = (lambda e=e, srv=srv: e._watch_wg(srv)) if kind == "wg" else (lambda e=e, srv=srv: e._watch_server(srv))
            with mock.patch.object(system, "awg_is_off", lambda t: False), mock.patch.object(system, "server_of", lambda t, p="awg": t), \
                    mock.patch.object(e, "module_info", lambda: {"loaded": False}):
                self.assertFalse(watch())
                self.back(server.SERVER_GRACE + 1)
                self.assertTrue(watch(), kind)                                      # не через час с лишним
                self.assertFalse(watch())
                self.back(server.SERVER_PAUSES[0] + 1)
                self.assertTrue(watch(), kind)
            self.assertEqual(srv.restart.call_count, 2)

    def host_up(self, up, retry, start, mod):
        """Повтор запуска службы на хосте: не получилось — снова через WG_HOST_RETRY."""
        n = []

        def refuse(*a, **kw):
            n.append(1)
            raise system.SysError("refused")
        with mock.patch.object(mod, start, refuse):
            up(), up()
            self.assertEqual(len(n), 1)
            self.back(server.WG_HOST_RETRY + 1)
            up()
            self.assertEqual(len(n), 2)

    def test_services_of_the_host(self):
        t = ya1.FakeHost()
        e = tr.eng()
        e.wake, e._applied_ifaces, e._applied_closed = threading.Event(), (config.WG_IFACE, "awg0"), ()

        def wg():
            e._wg_pending = (t.wg, False)
            e._wg_host_up(t)
        self.host_up(wg, "_wg_retry", "start_host", wginput)
        with mock.patch.object(system, "awg_is_off", lambda t: False), mock.patch.object(system, "awg_off_load", lambda: {"mode": "host"}), \
                mock.patch.object(protos, "is_on", lambda st, p: True):
            self.host_up(lambda: e._awg_host_up(t, {}), "_awg_retry", "awg_switch_on_host", system)

    def test_nat_of_the_host(self):
        e, seen, t = tr.eng(), [], ya1.FakeHost()
        t.wg = None
        t.is_up = lambda: True
        e._host_nat_back = seen.append
        e._input_rules_follow = lambda t, again=False: 0
        e._host_nat_watch(t), e._host_nat_watch(t)
        self.assertEqual(len(seen), 1)
        self.back(engine_mod.HOST_NAT_EVERY + 1)
        e._host_nat_watch(t)
        self.assertEqual(len(seen), 2)

    def test_the_pass_sets_the_same_clock(self):
        """Сброс правил сдвигает минутную сверку NAT — теми же часами: иначе она не настала бы никогда."""
        o = ya1.PassTest("test_host")
        o.setUp()
        self.addCleanup(o.doCleanups)
        o.go(ya1.FakeHost())
        self.assertEqual(o.e._nat_watch_at, self.mono + engine_mod.HOST_NAT_EVERY)

    def test_firewall_of_the_proxy(self):
        e, put = tr.eng(), []
        self.patch(socksbox, "fw_nft_ok", lambda *a: True)
        self.patch(socksbox, "fw_sync", lambda *a, **kw: put.append(1) or [])
        one = lambda: e._socks_fw_put(1080, {"internet": True, "local": True}, ())  # noqa: E731
        one(), one()
        self.assertEqual(len(put), 1)
        self.back(engine_mod.HOST_NAT_EVERY + 1)
        one()
        self.assertEqual(len(put), 2)

    def test_the_header(self):
        """«Перезапуск…» кончается в свой срок и тогда, когда отметку ставит кнопка и смена движка."""
        o = ya1.PassTest("test_router")
        o.setUp()
        self.addCleanup(o.doCleanups)
        e = o.e
        e.target = t = tr.FakeRouter(tr.FakeSrv())
        t.exists = True
        with mock.patch.object(tr.FakeSrv, "restart", lambda self: None), mock.patch.object(e, "trigger", lambda: None):
            e.restart_server()
        self.assertEqual(e.phase(), "server_restart")
        self.back(engine_mod.SERVER_DOWN_AFTER + 1)
        self.assertEqual(e.phase(), "server_down")
        with mock.patch.object(tr.FakeSrv, "restart", lambda self: None), mock.patch.object(e, "trigger", lambda: None):
            e.restart_server()
        e.server_restart_at = None
        self.assertEqual(e.phase(), "server_restart")                               # _settle: до первого удачного прохода
        self.back(engine_mod.SETTLE_SECS + 1)
        self.assertNotEqual(e.phase(), "server_restart")
        with mock.patch.object(server.kernelmod, "block", lambda: ""), mock.patch.object(server.kernelmod, "update", lambda **kw: None), \
                mock.patch.object(e, "module_info", lambda: {"loaded": True}), mock.patch.object(tr.FakeSrv, "stop", lambda self: None), \
                mock.patch.object(tr.FakeSrv, "start", lambda self: None), mock.patch.object(e, "trigger", lambda: None):
            e.switch_engine("go")
        self.assertEqual(e.phase(), "engine")
        self.back(engine_mod.SETTLE_SECS + 1)
        self.assertNotEqual(e.phase(), "engine")


# --------------------------------------------------------------------------------------------- Я13а.03: присмотр раз в секунду
class HelperWatchTest(Quiet):
    def setUp(self):
        super().setUp()
        self.patch(config, "DRY_RUN", False)
        self.e = e = Engine.__new__(Engine)
        e.sni = e.dns = e.sox = None
        e.wake, e.rt, e.health = threading.Event(), {}, {}

    def ticks(self, n):
        left = [n]

        def wait(secs):
            left[0] -= 1
            return left[0] < 0
        self.e.stop_ev = types.SimpleNamespace(wait=wait)
        self.e._watch_sni()
        self.assertEqual(left, [-1])                                                # дошёл до конца сам

    def test_an_error_does_not_end_it(self):
        calls = []

        def due():
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("dictionary changed size during iteration")
            return len(calls) == 3
        self.e._sox_due = due
        self.ticks(2)
        self.assertFalse(self.e.wake.is_set())
        self.ticks(1)
        self.assertTrue(self.e.wake.is_set())

    def test_the_mark_goes_while_it_looks(self):
        """Программа вернула выход между двумя чтениями отметки."""
        class R:
            kind, reads = "socks5", 0

            @property
            def sox_lost(self):
                self.reads += 1
                return 1.0 if self.reads == 1 else None
        self.e.rt = {"u1": R()}
        self.e.health = {"u1": {"healthy": True}}
        self.patch(sox, "clock", lambda: 1.0 + sox.SOX_GRACE)
        self.assertTrue(self.e._sox_due())
        self.assertEqual(sni.SNI_WATCH_EVERY, 1)


if __name__ == "__main__":
    unittest.main()

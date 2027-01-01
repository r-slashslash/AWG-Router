"""1.27.0, этап 3.2, часть 4: выключенный протокол и звонок сервера клиенту. Клиенты выключенных WireGuard и SOCKS5 — в списке, конфиг им
выдаётся, правила их не видят; «Включить …» вместе с клиентом — всё или ничего; сервер ещё поднимается — подождать; «Сервер сам
подключается к этому клиенту», подсказка о протоколе. Окна — в node на маленькой странице (node_page.py). Каждая защита — тестом, который
краснеет при её поломке. python3 -m unittest tests.test_v127_s32g"""
import json
import os
import re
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
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import config, limits, panel, protos, socksbox, system, users, wginput  # noqa: E402
from app.api import clients as api, state as api_state  # noqa: E402
from app.engine import Engine, server as eng_server  # noqa: E402
from app.i18n import Msg  # noqa: E402
from app.users import UserError  # noqa: E402

import test_v127_router as tr  # noqa: E402
import test_v127_s32c as s32c  # noqa: E402
import test_v127_s32e as s32e  # noqa: E402
import test_v127_socks2 as s2  # noqa: E402
import test_v127_wg as tw  # noqa: E402
import test_v127_wg3 as wg3  # noqa: E402
from node_page import page  # noqa: E402

Req, st, row, ivan, TEXT, CONF, NOW = s32c.Req, s32e.st, s32e.row, s32e.ivan, s32e.TEXT, s32e.CONF, s32e.NOW


class Off(s32c.Server):
    """Демо-панель: AmneziaWG работает, WireGuard и SOCKS5 выключены — у цели только их файлы (Engine._off_server)."""

    def setUp(self):
        super().setUp()
        self.t = t = self.e.target
        p = mock.patch.object(system.WgFiles, "psk_for_new_client", tw.FakeWgFiles.psk_for_new_client)       # программы awg в тестах нет
        p.start()
        self.addCleanup(p.stop)
        self.wgd = tempfile.mkdtemp(dir=self.d)
        files = system.WgFiles(self.wgd)
        files.write_files([(files.conf_path, tw.WG_CONF, 0o600), (files.clients_table_path, "[]", 0o644)])
        t.wg = t.socks = t.socks_net = t.socks_files = None
        self.addCleanup(t.__dict__.pop, "off", None)
        t.off = {"wg": files, "socks": socksbox.files(self.hd)}
        panel.store.mutate(lambda s: [protos.edit(s, p).update({protos.switch_key(p): False}) for p in ("wg", "socks")])
        self.e.clients = self.e.srv.list_clients(t)

    def file(self, p="wg"):
        return self.e.srv.load(self.t.off[p])

    def peer(self, pk, p="wg"):
        return self.file(p)[0].peer(pk)


class OffServerTest(Off):
    def test_added_to_a_switched_off_server(self):
        """Без галочки: клиент — в файле, сервер выключен, конфиг выдаётся сразу; программ не запускают."""
        pk = api.add_user(Req({"name": "Анна", "proto": "wg"}))["public_key"]
        self.assertTrue(self.peer(pk).enabled)
        self.assertFalse(protos.is_on(self.st(), "wg"))
        c = self.dev(pk)
        self.assertEqual((c["name"], c["proto"], c["live"], c["has_config"], c["srv_off"]), ("Анна", "wg", None, True, True))
        conf = api.user_config(Req({}), pk)
        self.assertIn("Address = " + c["ip"], conf["conf"])
        self.assertIn("Endpoint = ", conf["conf"])
        self.assertIsNone(conf["link"])
        so = api.add_user(Req({"name": "Браузер", "proto": "socks"}))
        self.assertTrue(so["link"].startswith("tg://socks?"))
        self.assertTrue(self.dev(so["public_key"])["srv_off"])

    def test_the_rules_do_not_see_them(self):
        """Адрес клиента выключенного сервера, совпавший с адресом клиента AmneziaWG (подсети пересеклись, пока он выключен): в правилах
        остаётся только второй — со своим «Блокировать»."""
        a = api.add_user(Req({"name": "Анна"}))["public_key"]
        w = api.add_user(Req({"name": "Роутер", "proto": "wg"}))["public_key"]
        api.put_client(Req({"outbound": "block"}), a)
        api.put_client(Req({"outbound": "direct"}), w)
        ip = self.dev(a)["ip"]
        self.e.clients = [{**c, "ip": ip} if c["public_key"] == w else c for c in self.e.clients]
        self.assertEqual([c["public_key"] for c in self.e.clients if c["ip"] == ip], [a, w])
        self.assertEqual([c["public_key"] for c in self.e.led if c["ip"] == ip], [a])
        _, cps = self.e._policies(self.st())
        self.assertEqual(cps[ip]["default"], "block")
        self.assertNotIn(w, {q for q in self.e._own_traffic()})

    def test_every_rule_consumer_takes_the_led(self):
        """В частях движка о правилах, DNS, учёте, балансировке и очередях список клиентов — led; self.clients — только имена и протоколы."""
        d = os.path.dirname(sys.modules["app.engine"].__file__)
        left = {}
        for f in ("routes.py", "roads.py", "tunnels.py", "speed.py", "sni.py", "sox.py", "dns.py", "share.py", "split.py", "spare.py"):
            with open(os.path.join(d, f), encoding="utf-8") as h:
                left[f] = [ln.strip()[:28] for ln in h if re.search(r"""self\.clients\b|getattr\(self, ["']clients""", ln)]
        # имена для журнала и окна, протокол клиента и «есть ли клиенты вообще» — по полному списку (getattr — Ю1.02); seen — тот же ли список
        self.assertEqual({k: v for k, v in left.items() if v}, {
            "routes.py": ['seen = getattr(self, "client', 'cs = getattr(self, "clients"', 'c = next((x for x in self.cl'], "tunnels.py": ['names = {c["public_key"]: c.'],
            "roads.py": ['if config.DRY_RUN or not get'], "dns.py": ['names = {c["public_key"]: c.']})

    def test_rename_disable_delete(self):
        pk = api.add_user(Req({"name": "Анна", "proto": "wg"}))["public_key"]
        api.edit_user(Req({"name": "Аня", "enabled": False}), pk)
        self.assertFalse(self.peer(pk).enabled)
        self.assertEqual(self.dev(pk)["name"], "Аня")
        api.del_user(Req({}), pk)
        self.assertIsNone(self.peer(pk))
        self.assertNotIn(pk, self.st()["keys"])

    def test_a_client_with_a_device_there(self):
        """Клиент из устройств, одно — на выключенном сервере: удалить и переименовать можно целиком (раньше — отказ и прежнее имя в файле)."""
        cid, pks = self.ivan()
        self.assertEqual([self.dev(pk)["proto"] for pk in pks], ["awg", "wg", "socks"])
        self.e.clients = self.e.srv.list_clients(self.t)
        api.edit_user(Req({"name": "Пётр"}), cid)
        self.assertEqual([r["userData"]["clientName"] for r in self.file()[1]], ["Пётр · Роутер"])
        api.del_user(Req({}), cid)
        self.assertEqual([self.dev(pk) for pk in pks], [None] * 3)

    def test_expiry_reaches_the_file(self):
        """Срок кончился у клиента выключенного сервера: в файле он отключён — включённый сервер его не пустит."""
        pk = api.add_user(Req({"name": "Анна", "proto": "wg"}))["public_key"]
        panel.store.mutate(lambda s: s.setdefault("limits", {}).update({pk: {"expires": time.time() - 5, "period": "month"}}))
        self.e.clients = self.e.srv.list_clients(self.t)
        limits.enforce(self.e)
        self.assertFalse(self.peer(pk).enabled)
        self.assertEqual(self.st()["limits"][pk]["auto_off"], "exp")

    def test_a_new_device_of_a_client_with_an_exit(self):
        """Новое устройство клиента со своим выходом и на выключенном сервере ждёт прохода (wait) — и включается в файле."""
        a = api.add_user(Req({"name": "Анна"}))["public_key"]
        api.put_client(Req({"outbound": "block"}), a)
        pk = api.add_device(Req({"name": "Роутер", "proto": "wg"}), a)["public_key"]
        self.assertFalse(self.peer(pk).enabled)
        self.e.clients = self.e.srv.list_clients(self.t)
        self.e.srv.sync_devices()
        self.assertTrue(self.peer(pk).enabled)
        self.assertNotIn("wait", self.st()["devices"][pk])

    def test_the_servers_own_call(self):
        """Звонок сервера клиенту: адрес — в файл, снятый — из файла, без единой команды (сервера нет)."""
        pk = api.add_user(Req({"name": "Роутер", "proto": "wg", "dial": "203.0.113.7:51820"}))["public_key"]
        self.assertEqual(dict(self.peer(pk).extra)["Endpoint"], "203.0.113.7:51820")
        self.assertIn("ListenPort = 51820", api.user_config(Req({}), pk)["conf"])
        api.put_dial(Req({"dial": ""}), pk)
        self.assertEqual(dict(self.peer(pk).extra), {})
        self.assertNotIn(pk, self.st()["dial"])

    def test_the_browser_and_the_personal_page(self):
        pk = api.add_user(Req({"name": "Анна", "proto": "wg"}))["public_key"]
        self.e.clients = self.e.srv.list_clients(self.t)
        s = api_state._state_view()
        r = next(c for c in s["clients"] if c["public_key"] == pk)
        self.assertNotIn("srv_off", r)
        self.assertEqual(s["protos_on"], ["awg"])
        tok = next(k for k, v in self.st()["shares"].items() if v["pk"] == pk)
        self.assertIn("[Peer]", api.share_info(tok)["config"]["conf"])

    def test_first_connection_is_still_awaited(self):
        """«Подключился впервые»: клиента выключенного сервера раньше считали удалённым, и события не было бы никогда."""
        pk = api.add_user(Req({"name": "Анна", "proto": "wg"}))["public_key"]
        self.e.clients = self.e.srv.list_clients(self.t)
        limits.first_seen(self.e)
        self.assertIn(pk, self.st()["await_first"])

    def test_commands_go_nowhere(self):
        for f in self.t.off.values():
            for fn in (f.ns, f.native):
                with self.assertRaises(system.SysError):
                    fn(["true"])

    def test_socks_never_switched_on(self):
        """SOCKS5 у обновившихся с 1.26.0 (записи нет, файлов нет): клиента добавили — файлы сервера делаются сразу, он выключен записью."""
        panel.store.mutate(lambda s: s["settings"].pop("socks"))
        new, asked = self.t.off.pop("socks"), []

        def files(proto, t, state):
            asked.append((proto, protos.section(state, proto).get("on")))
        with mock.patch.object(self.t, "kind", "router"), mock.patch.object(self.e, "_off_files", files), \
                mock.patch.object(self.e, "_off_server", lambda proto, t: t.off.update({proto: new})):
            r = api.add_user(Req({"name": "Браузер", "proto": "socks"}))
        self.assertEqual(asked, [("socks", False)])
        self.assertIsNotNone(self.peer(r["public_key"], "socks"))
        self.assertFalse(protos.is_on(self.st(), "socks"))

    def test_no_files_no_client(self):
        self.t.off.clear()
        self.assertEqual(self.key(api.add_user, Req({"name": "Анна", "proto": "wg"}))[0], "srv.no_wg")
        panel.store.mutate(lambda s: protos.edit(s, "wg").update(on=True))
        with mock.patch.object(self.t, "kind", "router"), mock.patch.object(self.e, "_off_files") as f:
            self.assertEqual(self.key(api.add_user, Req({"name": "Анна", "proto": "wg"}))[0], "srv.no_wg")     # включён, а не работает
        f.assert_not_called()
        self.assertTrue(protos.is_on(self.st(), "wg"))


class PassTest(unittest.TestCase):
    """Проход: чьи файлы у цели."""

    def setUp(self):
        self.wgd, self.sd = tempfile.mkdtemp(), tempfile.mkdtemp()
        w = system.WgFiles(self.wgd)
        w.write_files([(w.conf_path, tw.WG_CONF, 0o600)])
        with open(os.path.join(self.sd, socksbox.CONF_NAME), "w") as f:
            f.write(s2.SCONF)
        self.asked = []
        for p in (mock.patch.object(config, "DRY_RUN", False), mock.patch.object(config, "HOST_ROOT", ""),
                  mock.patch.object(wginput, "host_dir", lambda: self.asked.append("wg") or self.wgd),
                  mock.patch.object(socksbox, "host_dir", lambda: self.asked.append("socks") or self.sd),
                  mock.patch.object(wginput, "stop", return_value=False), mock.patch.object(wginput, "stop_host", return_value=False),
                  mock.patch.object(socksbox, "stop", return_value=False), mock.patch.object(Engine, "_socks_host_off", return_value=False),
                  mock.patch.object(Engine, "_socks_fw_off")):
            p.start()
            self.addCleanup(p.stop)
        self.e = tr.eng()

    def run_(self, kind, wg, socks):
        t = types.SimpleNamespace(kind=kind, off={"wg": "прежний", "socks": "прежний"})
        s = tr.st(wg={"on": wg}, socks={"on": socks})
        for fn in (self.e._sync_wg_input, self.e._sync_socks_input):
            try:
                fn(t, s)
            except AttributeError:          # включённому нужна настоящая цель: здесь — только что стало с off
                pass
        return t

    def test_both_modes(self):
        for kind in ("router", "host"):
            t = self.run_(kind, False, False)
            self.assertEqual({p: (type(f), f.conf_path) for p, f in t.off.items()}, {
                "wg": (system.WgFiles, f"{self.wgd}/{config.WG_IFACE}.conf"), "socks": (system.SocksFiles, f"{self.sd}/socks.conf")})
            self.assertEqual((t.wg_net, t.socks_net), (None, None))         # в правилах их подсетей по-прежнему нет
            self.assertEqual(self.run_(kind, True, True).off, {})           # включили — файлов «выключенного» нет

    def test_the_folder_is_asked_once(self):
        self.run_("router", False, False)
        n = len(self.asked)
        for _ in range(3):
            self.run_("router", False, False)
        self.assertEqual(len(self.asked), n)

    def test_no_files_nothing(self):
        os.unlink(os.path.join(self.wgd, f"{config.WG_IFACE}.conf"))
        t = types.SimpleNamespace(kind="router", off={}, client_net=lambda: None)
        self.e._sync_wg_input(t, tr.st(wg={"on": False}))
        self.assertEqual(t.off, {})


class WaitTest(unittest.TestCase):
    """Сервер ещё поднимается: подождать; не дождались — словами."""

    def setUp(self):
        self.e = tr.eng()
        self.e.store = mock.Mock()
        self.on = {"wg": {"on": True}, "socks": {"on": True}}
        self.e.store.peek = lambda fn: fn(tr.st(**self.on))
        self.e.store.snapshot = lambda: tr.st(**self.on)
        self.t = self.e.target = system.RouterTarget("r", 1, "eth1", "s", system.Target("a", 1, "awg0", "/x/awg0.conf", ""), {})
        self.t.exists = True
        for p in (mock.patch.object(config, "DRY_RUN", False), mock.patch.object(time, "sleep", self.sleep)):
            p.start()
            self.addCleanup(p.stop)
        self.slept = 0

    def sleep(self, s):
        if threading.current_thread() is not threading.main_thread():
            return REAL_SLEEP(s)                        # поток, оставшийся от другого теста: не наш счёт
        self.slept += 1
        if self.slept == 3:
            self.later()

    def later(self):
        pass

    def server(self, proto, up=True):
        s = system.WgTarget.__new__(system.WgTarget) if proto == "wg" else system.SocksTarget.__new__(system.SocksTarget)
        s.is_up = lambda: up
        s.gone = lambda: False
        return s

    def test_until_it_is_up(self):
        self.later = lambda: setattr(self.t, "wg", self.server("wg"))
        self.e.srv.wait_up(["wg"])
        self.assertEqual(self.slept, 3)

    def test_the_interface_counts_not_the_container(self):
        self.t.wg = self.server("wg", up=False)
        self.later = lambda: setattr(self.t.wg, "is_up", lambda: True)
        self.e.srv.wait_up(["wg"])
        self.assertEqual(self.slept, 3)
        self.t.wg.is_up = mock.Mock(side_effect=system.SysError("nsenter"))
        self.assertFalse(self.e.srv._up("wg"))

    def test_not_forever_and_in_words(self):
        for p, key in (("wg", "srv.no_wg"), ("socks", "srv.no_socks")):
            with self.assertRaises(UserError) as c:
                self.e.srv.wait_up([p], secs=0)
            self.assertEqual(c.exception.msg.key, key)
        self.assertEqual(users.UP_SECS, eng_server.PROBLEM_AFTER)       # «не работает» — не раньше, чем это скажет сама панель

    def test_switched_off_needs_no_wait(self):
        self.on = {"wg": {"on": False}, "socks": {"on": False}}
        self.e.srv.wait_up(["wg", "socks"], secs=0)                      # файлов нет — скажет само добавление
        self.t.off = {"wg": system.WgFiles("/nowhere")}
        self.e.srv.wait_up(["wg"], secs=0)

    def test_amneziawg_that_is_about_to_start(self):
        """Режим хоста: включён, а цель прохода ещё «выключен» — клиент лёг бы в файл мимо запущенной уже службы. Остановленный руками,
        упавший, пропавший — не ждать: это его файлы."""
        off = system.AwgOff("host", "awg0", "/nowhere", "host")
        self.t._server = off
        self.assertFalse(self.e.srv._up("awg"))
        for k, v in (("hand", True), ("missing", True), ("down", "порт занят")):
            with mock.patch.object(off, k, v):
                self.assertTrue(self.e.srv._up("awg"), k)
        self.on["awg_on"] = False
        self.assertTrue(self.e.srv._up("awg"))

    def test_adding_waits_before_the_lock(self):
        """Поднимает сервер проход, а он — под замком движка: ждать под ним — не дождаться никогда."""
        e = panel.engine
        seen = []
        free = lambda: seen.append(not e.lock._is_owned())  # noqa: E731
        with mock.patch.object(users.ServerManager, "wait_up", lambda s, ps, secs=None: (seen.append(list(ps)), free())), \
                mock.patch.object(users.ServerManager, "_up", lambda s, p: True), mock.patch.object(e.store, "snapshot", side_effect=RuntimeError("дальше не нужно")):
            for fn in (lambda: e.srv.add_client("Анна", "wg"), lambda: e.srv.change_proto("K", "wg")):
                with self.assertRaises((RuntimeError, UserError)):
                    fn()
        self.assertEqual(seen[:4], [["wg"], True, ["wg"], True])


class LockTest(Off):
    def test_ready_is_asked_again_under_the_lock(self):
        """Между «готов» и замком прошёл целый проход, и сервер снова не готов — не отказ, а ждать дальше, отпустив замок."""
        e, ups, held = self.e, [True, False], []

        def up(s, p):
            if e.lock._is_owned():
                return ups.pop()
            return True
        with mock.patch.object(users.ServerManager, "_up", up), \
                mock.patch.object(users.ServerManager, "wait_up", lambda s, ps, secs=None: held.append((e.lock._is_owned(), list(ps), secs <= users.UP_SECS))):
            pk = e.srv.add_client("Анна", "wg")
        self.assertIsNotNone(self.peer(pk))
        self.assertEqual((ups, held), ([], [(False, ["wg"], True)] * 2))
        self.assertFalse(e.lock._is_owned())

    def test_the_time_is_one(self):
        """Готов — не готов по кругу: конец срока — дальше решает само добавление, а не вечное ожидание."""
        t0 = time.monotonic()
        with mock.patch.object(users, "UP_SECS", 0.3), mock.patch.object(users.ServerManager, "_up", lambda s, p: not self.e.lock._is_owned()):
            with self.e.srv.locked_up(["wg"]):
                self.assertTrue(self.e.lock._is_owned())
        self.assertLess(time.monotonic() - t0, 2)
        with self.assertRaises(RuntimeError), self.e.srv.locked_up([]):
            raise RuntimeError
        self.assertFalse(self.e.lock._is_owned())


class SwitchedOnForRealTest(unittest.TestCase):
    """«Включён» — это сервер работает на своём порту (стенд части 4: порт заняла другая программа)."""

    def setUp(self):
        p = mock.patch.object(config, "DRY_RUN", False)
        p.start()
        self.addCleanup(p.stop)

    def wg_host(self, up, listens=4242):
        """systemd отвечает «готово» всегда — так делает настоящий `enable --now`."""
        h = wg3.HostRoot(self)
        real = h.host

        def host(cmd, **kw):
            if cmd[:3] == ["ip", "link", "show"]:
                h.log.append(tuple(cmd))
                return wg3.cp("", 0 if up and h.active else 1)
            if cmd[1:2] == ["show"] and cmd[-1] == "listen-port":
                return wg3.cp(f"{listens}\n")
            return real(cmd, **kw)
        for q in (mock.patch.object(wginput, "_host", side_effect=host), mock.patch.object(system.WgHostTarget, "native", lambda s, cmd, **kw: host(cmd, **kw))):
            q.start()
            self.addCleanup(q.stop)
        return h

    def start(self, held=()):
        with mock.patch.object(system, "udp_held", return_value=set(held)):
            wginput.start_host(system.WgHostTarget(wg3.HD))

    def test_wireguard_on_the_host_did_not_start(self):
        """Служба не поднялась, а systemctl ответил «готово»: раньше — «запущен» каждые полсекунды и зелёная шапка."""
        for held, key in (({4242}, "srv.port_busy"), ((), "sys.unit_not_up")):
            h = self.wg_host(up=False)
            with self.assertRaises(system.SysError) as c:
                self.start(held)
            self.assertEqual(c.exception.msg.key, key)
            self.assertEqual(h.calls("systemctl")[-1], ("systemctl", "stop", "--no-block", system.WG_UNIT))
            self.assertNotIn(("ufw", 4242), h.log)

    def test_wireguard_on_a_foreign_port(self):
        """Ядро без WireGuard: amneziawg-go на занятом порту берёт случайный — это тоже «не поднялся»."""
        self.wg_host(up=True, listens=35568)
        with self.assertRaises(system.SysError) as c:
            self.start({4242})
        self.assertEqual(c.exception.msg.key, "srv.port_busy")

    def test_wireguard_started(self):
        h = self.wg_host(up=True)
        self.start({4242})                                      # порт держит сам сервер
        self.assertIn(("ufw", 4242), h.log)
        self.assertEqual(h.calls("systemctl", "stop"), [])

    def test_switched_on_again_is_a_new_try(self):
        """Не поднялся, выключили и включили снова: не ждать паузу между попытками (WG_HOST_RETRY)."""
        e = tr.eng()
        e.wake, e._off_files, e._off_server = mock.Mock(), mock.Mock(), mock.Mock()
        far = e._wg_retry = e._awg_retry = time.monotonic() + 60
        t = wg3.host_target()
        with mock.patch.object(wginput, "stop_host", return_value=False):
            e._sync_wg_host(t, tw.st(wg={"on": False}))
        self.assertEqual(e._wg_retry, 0.0)
        e._sync_awg_switch(t, tr.st())
        self.assertEqual(e._awg_retry, far)                     # включён — пауза идёт
        e._sync_awg_switch(t, tr.st(awg_on=False))
        self.assertEqual(e._awg_retry, 0.0)

    def test_a_taken_proxy_port_is_said_again(self):
        e = tr.eng()
        e._off_files, e._off_server, e._socks_fw_off = mock.Mock(), mock.Mock(), mock.Mock()
        e._socks_port_said(1080, OSError("занят"))
        e._socks_port_said(1080, OSError("занят"))
        self.assertEqual(e.event.call_count, 1)
        with mock.patch.object(socksbox, "stop", return_value=False):
            e._sync_socks_input(tr.FakeRouter(tr.FakeSrv()), tr.st())
        e._socks_port_said(1080, OSError("занят"))
        self.assertEqual(e.event.call_count, 2)

    def test_the_proxy_has_its_port(self):
        """Вход запущен, а порта у программы ещё нет — не «работает»: занят порт другой программой, узнают только при передаче."""
        e = tr.eng()
        with mock.patch.object(socksbox, "read_conf", return_value=types.SimpleNamespace(port=1080)):
            for ports, want in ((None, False), (set(), False), ({1081}, False), ({1080, 1081}, True)):
                e._socks_prog_udp = ports
                self.assertIs(e.socks_open(), want)
        with mock.patch.object(socksbox, "read_conf", return_value=None):
            self.assertFalse(e.socks_open())
        srv = users.ServerManager(types.SimpleNamespace(servers={"socks": "on"}, events=[], target=None, socks_open=lambda: False))
        with mock.patch.object(srv, "_up", return_value=True), mock.patch.object(users, "ON_SECS", 0.3), self.assertRaises(UserError) as c:
            srv._wait_on("socks", time.time())
        self.assertEqual(c.exception.msg.key, "srv.no_socks")
        srv.e.socks_open = lambda: True
        with mock.patch.object(srv, "_up", return_value=True):
            srv._wait_on("socks", time.time())


class LostNetworkTest(unittest.TestCase):
    """Docker 29.0–29.4 после отказа «порт занят» отрывает контейнер от его сети (опыт на шести версиях): следующий запуск — без порта."""

    def docker(self, busy=True, mode="bridge", ports=True, running=False, nets=("bridge", "awgr-link")):
        w = types.SimpleNamespace(busy=busy, running=running, nets=set(nets), log=[], connect=204)

        def ask(method, path, *a, **kw):
            w.log.append((method, path.split("?")[0]))
            if path.endswith("/json"):
                return 200, {"Id": "id1", "Name": "/awg-router-wg", "State": {"Running": w.running}, "NetworkSettings": {"Networks": {n: {} for n in w.nets}},
                             "HostConfig": {"NetworkMode": mode, "PortBindings": {"4242/udp": [{"HostPort": "4242"}]} if ports else {}}}
            if path.endswith("/connect"):
                self.assertEqual(json.loads(a[0]), {"Container": "id1"})
                if w.connect < 300:
                    w.nets.add(path.split("/")[2])
                return w.connect, {}
            net = "bridge" if mode == "default" else mode
            if net in w.nets and w.busy:
                w.nets.discard(net)                             # так делает Docker 29.1
                return 500, {"message": "failed to bind host port 0.0.0.0:4242/udp: address already in use"}
            w.running, w.published = True, net in w.nets
            return 204, None

        class Conn:
            def __init__(s, *a):
                pass

            def request(s, *a):
                s.status, s.body = ask(*a)

            def getresponse(s):
                return types.SimpleNamespace(status=s.status, read=lambda: json.dumps(s.body).encode() if s.body is not None else b"")

            def close(s):
                pass
        p = mock.patch.object(system, "_UnixHTTP", Conn)
        p.start()
        self.addCleanup(p.stop)
        return w

    def start(self):
        return system.docker_api("POST", "/containers/awg-router-wg/start", timeout=60)

    def test_the_port_is_published_after_a_refusal(self):
        for mode in ("bridge", "default", "own_net"):
            w = self.docker(mode=mode, nets=("own_net" if mode == "own_net" else "bridge", "awgr-link"))
            for _ in range(2):                                  # и второй раз подряд — отказ, а не «запущен» без порта
                with self.assertRaises(system.SysError):
                    self.start()
            w.busy = False
            self.start()
            self.assertTrue(w.published, mode)

    def test_nothing_to_give_back(self):
        """Сеть на месте, портов нет, своя сеть не нужна, контейнер работает — только посмотреть."""
        for kw in ({}, {"ports": False, "nets": ()}, {"mode": "none", "nets": ()}, {"mode": "host", "nets": ()}, {"mode": "container:x", "nets": ()}, {"running": True, "nets": ()}):
            w = self.docker(busy=False, **kw)
            self.start()
            self.assertEqual([p for _, p in w.log], ["/containers/awg-router-wg/json", "/containers/awg-router-wg/start"], kw)

    def test_not_given_back_is_not_a_stop(self):
        w = self.docker(busy=False, nets=())
        w.connect = 500
        self.start()
        self.assertTrue(w.running)


class TogetherTest(Off):
    """«Включить …» вместе с клиентом: всё или ничего."""

    def setUp(self):
        super().setUp()
        self.log = []
        self.fails = {}                     # протокол → чем кончается включение
        self.e.servers = {"awg": "on", "wg": "off", "socks": "off"}
        self.addCleanup(setattr, self.e, "servers", {})
        for p in (mock.patch.object(users.ServerManager, "_switch", self.switch), mock.patch.object(users, "FAIL_SECS", 0.3),
                  mock.patch.object(users, "ON_SECS", 1.0)):
            p.start()
            self.addCleanup(p.stop)

    def switch(self, p, on):
        self.log.append((p, on))
        if on and isinstance(self.fails.get(p), Exception):
            raise self.fails[p]
        panel.store.mutate(lambda s: protos.edit(s, p).update({protos.switch_key(p): on}))
        if on and p in self.fails:
            self.e.servers[p] = "down"
            if self.fails[p]:
                self.e.events.append({"t": time.time(), "level": "error", "msg": Msg(f"ev.{p}_input_failed", error=self.fails[p])})
        else:
            self.e.servers[p] = "on" if on else "off"

    def names(self):
        return [c["name"] for c in self.e.srv.list_clients(self.t)]

    def test_on_and_added(self):
        r = api.add_user(Req({"name": "Анна", "proto": "wg", "turn_on": ["wg"]}))
        self.assertEqual(self.log, [("wg", True)])
        self.assertIsNotNone(self.peer(r["public_key"]))
        self.assertTrue(protos.is_on(self.st(), "wg"))

    def test_the_server_first(self):
        """Сервер — раньше клиента: у работающего он появляется тем же путём, что всегда (до правил — никуда)."""
        real = users.ServerManager.add_devices
        with mock.patch.object(users.ServerManager, "add_devices", lambda s, *a, **k: self.log.append("клиент") or real(s, *a, **k)):
            api.add_user(Req({"name": "Анна", "proto": "wg", "turn_on": ["wg"]}))
        self.assertEqual(self.log, [("wg", True), "клиент"])

    def test_several_protocols(self):
        api.add_user(Req({"name": "Иван", "devices": [{"name": "Т", "proto": "awg"}, {"name": "Б", "proto": "socks"}, {"name": "Р", "proto": "wg"}],
                          "turn_on": ["socks", "wg"]}))
        self.assertEqual(self.log, [("wg", True), ("socks", True)])

    def test_did_not_start_no_client(self):
        self.fails["wg"] = "порт занят"
        before = self.names()
        t0 = time.monotonic()
        with self.assertRaises(api.HTTPError) as c:
            api.add_user(Req({"name": "Анна", "proto": "wg", "turn_on": ["wg"]}))
        self.assertLess(time.monotonic() - t0, 0.9)             # причина известна — до конца срока не ждать
        self.assertEqual((c.exception.detail.key, c.exception.detail.p["error"], c.exception.field), ("ev.wg_input_failed", "порт занят", "turn_on"))
        self.assertEqual(self.log, [("wg", True), ("wg", False)])
        self.assertEqual(self.names(), before)
        self.assertFalse(protos.is_on(self.st(), "wg"))

    def test_a_taken_port_in_our_words(self):
        """Docker о занятом порте — тремя строками с «HTTP 500»: человеку — «Порт N уже занят на этом сервере»."""
        head = "HTTP 500 failed to set up container networking: driver failed programming external connectivity on endpoint awg-router-wg (2d1f): "
        for text in (head + "failed to bind host port for 0.0.0.0:2899:172.18.0.3:2899/udp: address already in use",
                     head + "Error starting userland proxy: listen udp4 0.0.0.0:2899: bind: address already in use",
                     head + "Bind for 0.0.0.0:2899 failed: port is already allocated"):
            self.fails["wg"] = text
            self.log.clear()
            with self.assertRaises(api.HTTPError) as c:
                api.add_user(Req({"name": "Анна", "proto": "wg", "turn_on": ["wg"]}))
            m = c.exception.detail
            self.assertEqual((m.key, m.p["error"].key, m.p["error"].p), ("ev.wg_input_failed", "srv.port_busy", {"port": 2899}))
        self.fails["wg"] = Msg("srv.port_busy", port=7)
        self.assertEqual(self.key(api.add_user, Req({"name": "Анна", "proto": "wg", "turn_on": ["wg"]})), ("ev.wg_input_failed", "turn_on"))

    def test_no_reason_still_in_words(self):
        self.fails["wg"] = None
        self.assertEqual(self.key(api.add_user, Req({"name": "Анна", "proto": "wg", "turn_on": ["wg"]})), ("srv.no_wg", "turn_on"))

    def test_an_old_error_is_not_the_reason(self):
        self.e.events.append({"t": time.time() - 60, "level": "error", "msg": Msg("ev.wg_input_failed", error="вчера")})
        self.addCleanup(self.e.events.pop)
        self.fails["wg"] = None
        self.assertEqual(self.key(api.add_user, Req({"name": "Анна", "proto": "wg", "turn_on": ["wg"]}))[0], "srv.no_wg")

    def test_the_second_did_not_start(self):
        """Не включился второй — выключен и первый: порт без клиента открытым не остаётся."""
        self.fails["socks"] = UserError(Msg("srv.port_busy", port=1))
        body = {"name": "Иван", "devices": [{"name": "Р", "proto": "wg"}, {"name": "Б", "proto": "socks"}], "turn_on": ["wg", "socks"]}
        self.assertEqual(self.key(api.add_user, Req(body)), ("srv.port_busy", "turn_on"))
        self.assertEqual(self.log, [("wg", True), ("socks", True), ("socks", False), ("wg", False)])

    def test_the_client_was_refused(self):
        """Сервер включился, а клиент не создан (логин занят) — включённое здесь выключено; ошибка — у своего поля, а не у галочки."""
        api.add_user(Req({"name": "А", "proto": "socks", "login": "anna", "password": "password-1"}))
        self.log.clear()
        self.assertEqual(self.key(api.add_user, Req({"name": "Б", "proto": "socks", "login": "anna", "turn_on": ["socks"]})), ("err.socks_login_taken", "login"))
        self.assertEqual(self.log, [("socks", True), ("socks", False)])

    def test_what_was_on_stays_on(self):
        panel.store.mutate(lambda s: protos.edit(s, "wg").update(on=True))
        with mock.patch.object(users.ServerManager, "add_devices", side_effect=UserError(Msg("err.bad_value"))):
            self.key(api.add_user, Req({"name": "Анна", "proto": "wg", "turn_on": ["wg"]}))
        self.assertEqual(self.log, [])                          # включили с другого устройства: не наше — не выключать

    def test_checked_before_anything_is_switched(self):
        for body, want in (({"name": "А", "proto": "wg", "turn_on": ["socks"]}, ("err.bad_value", "turn_on")),
                           ({"name": "А", "proto": "wg", "turn_on": "wg"}, ("err.bad_value", "turn_on")),
                           ({"name": "А", "proto": "wg", "turn_on": ""}, ("err.bad_value", "turn_on")),
                           ({"name": "А", "proto": "wg", "turn_on": 1}, ("err.bad_value", "turn_on")),
                           ({"name": " ", "proto": "wg", "turn_on": ["wg"]}, ("err.name_required", None)),
                           ({"name": "А", "proto": "wg", "dial": "нет", "turn_on": ["wg"]}, ("cl.bad_dial", "dial"))):
            self.assertEqual(self.key(api.add_user, Req(body)), want)
        self.assertEqual(self.log, [])

    def test_a_device_and_another_protocol(self):
        a = api.add_user(Req({"name": "Анна"}))["public_key"]
        w = api.add_device(Req({"name": "Роутер", "proto": "wg", "turn_on": ["wg"]}), a)
        self.assertIsNotNone(self.peer(w["public_key"]))
        self.e.clients = self.e.srv.list_clients(self.t)
        n = api.device_proto(Req({"proto": "socks", "turn_on": ["socks"]}), w["public_key"])
        self.assertIsNotNone(self.peer(n["public_key"], "socks"))
        self.assertEqual(self.log, [("wg", True), ("socks", True)])
        self.log.clear()
        self.switch("socks", False)
        self.fails["socks"] = "нет места"
        self.log.clear()
        self.assertEqual(self.key(api.device_proto, Req({"proto": "socks", "turn_on": ["socks"]}), a)[1], "turn_on")
        self.assertIsNotNone(self.dev(a))                       # протокол не включился — прежний ключ на месте
        self.assertEqual(self.log, [("socks", True), ("socks", False)])

    def test_the_switch_is_the_tabs_own(self):
        srv = users.ServerManager(mock.Mock())
        with mock.patch.object(srv, "update_server") as a, mock.patch.object(srv, "update_wg") as w, mock.patch.object(srv, "update_socks") as s:
            for p in protos.PROTOS:
                REAL_SWITCH(srv, p, True)
        a.assert_called_once_with({"awg_on": True})
        w.assert_called_once_with({"on": True})
        s.assert_called_once_with({"on": True})

    def test_working_means_the_interface_too(self):
        """Проход сказал «работает», а интерфейса уже нет — ждать дальше."""
        ups = [True, False, False]
        with mock.patch.object(users.ServerManager, "_up", lambda s, p: ups.pop() if ups else True), mock.patch.object(users.ServerManager, "wait_up"):
            api.add_user(Req({"name": "Анна", "proto": "wg", "turn_on": ["wg"]}))       # wait_up — своё ожидание у создания клиента
        self.assertEqual(ups, [])


REAL_SWITCH, REAL_SLEEP = users.ServerManager._switch, time.sleep


# ============================================================================================ окна
OK = 'if (m === "POST") return { public_key: "Knew", client: "c_new" }; return {};'


class NewClientTest(unittest.TestCase):
    def posted(self, code, on, **kw):
        return page(f'await press("#add-client"); set("#n-name", "Б"); {code}\nawait press("#n-save"); return [LOG.filter((x) => x[0] === "POST").map((x) => x[2]), TOASTS()];',
                    ivan(on=on), srv=OK, **kw)

    def test_a_protocol_that_is_off(self):
        """Отмечена сразу; снятая — клиент без включения; у включённого галочки нет."""
        see = 'return $$("#n-devs .proto-off").map((x) => [text(x), $("input", x).checked]);'
        self.assertEqual(page(TEXT + f'await press("#add-client"); {see}', ivan(on=())), [["Протокол выключен Включить AmneziaWG", True]])
        self.assertEqual(page(TEXT + f'await press("#add-client"); set("#n-p0", "wg"); {see}', ivan(on=("awg",))), [["Протокол выключен Включить WireGuard", True]])
        self.assertEqual(page(TEXT + f'await press("#add-client"); {see}', ivan(on=("awg",))), [])
        self.assertEqual(self.posted("", ())[0], [{"name": "Б", "turn_on": ["awg"]}])
        self.assertEqual(self.posted('set("#n-p0", "wg");', ("awg",))[0], [{"name": "Б", "turn_on": ["wg"], "proto": "wg"}])
        off = '$("[data-turn]").checked = false; $("[data-turn]").fire("change");'
        self.assertEqual(self.posted(off, ())[0], [{"name": "Б"}])
        self.assertEqual(self.posted("", ("awg",))[0], [{"name": "Б"}])

    def test_several_devices(self):
        """Один протокол у двух устройств — галочка одна; снятая остаётся снятой, что бы ни добавляли."""
        got = page(TEXT + '''await press("#add-client"); set("#n-name", "Б"); set("#n-p0", "wg"); $("[data-turn]").checked = false; $("[data-turn]").fire("change");
          await press("#n-dev-add"); set("#n-d1", "Р"); set("#n-p1", "wg"); await press("#n-dev-add"); set("#n-d2", "П"); set("#n-p2", "socks");
          const see = $$("[data-turn]").map((x) => [x.dataset.turn, x.checked]); await press("#n-save");
          return [see, $$("#n-devs .hint").length, LOG.find((x) => x[0] === "POST")[2].turn_on];''', ivan(on=("awg",)), srv=OK)
        self.assertEqual(got, [[["wg", False], ["socks", True]], 0, ["socks"]])

    def test_hint_about_the_protocol(self):
        got = page(TEXT + '''await press("#add-client"); const h = () => $$("#n-devs .hint").map(text); const out = [h()]; set("#n-p0", "wg"); out.push(h());
          set("#n-p0", "awg"); out.push(h().length); await press("#n-dev-add"); out.push(h().length); return out;''', ivan())
        self.assertEqual(got, [["С маскировкой. Для приложений AmneziaWG и AmneziaVPN."], [], 1, 0])      # у нескольких устройств — без неё

    def test_waiting_is_said_and_a_refusal_is_at_the_tick(self):
        srv = '''if (m === "POST") { SAID.push($("#n-save").textContent); const e = new Error("Порт занят"); e.field = "turn_on"; throw e; } return {};'''
        got = page('''globalThis.SAID = []; await press("#add-client"); set("#n-name", "Б"); await press("#n-save");
          return [SAID, $("#n-save").textContent, $("#n-save").disabled, $$("#modal .invalid").map((x) => x.dataset.turn), TOASTS()];''', ivan(on=()), srv=srv)
        self.assertEqual(got, [["Запуск…"], "Создать", False, ["awg"], ["Порт занят"]])

    def test_the_server_calls(self):
        tick = '$("#n-dial-on").checked = true; await $("#n-dial-on").fire("change");'
        self.assertEqual(self.posted(tick + 'set("#n-dial", " home.example.net:51820 ");', ("awg",))[0], [{"name": "Б", "dial": "home.example.net:51820"}])
        self.assertEqual(self.posted(tick + 'set("#n-dial", "x:1"); $("#n-dial-on").checked = false; await $("#n-dial-on").fire("change");', ("awg",))[0], [{"name": "Б"}])
        got = self.posted(tick, ("awg",))                       # пустой адрес сервер принял бы за «не звонить»
        self.assertEqual(got, [[], ["IP или имя и порт: 203.0.113.7:51820"]])

    def test_the_call_is_for_one_vpn_device(self):
        got = page('''await press("#add-client"); const there = () => !!$("#n-dial-on"); const out = [there(), $("#n-dial-box").hidden]; set("#n-p0", "socks"); out.push(there());
          set("#n-p0", "wg"); out.push(there()); $("#n-dial-on").checked = true; await $("#n-dial-on").fire("change"); set("#n-dial", "x:1"); await press("#n-dev-add"); out.push(there());
          set("#n-d1", "Р"); set("#n-name", "Б"); await press("#n-save"); out.push(JSON.stringify(LOG.find((x) => x[0] === "POST")[2]).includes("dial"));
          return out;''', ivan(), srv=OK)
        self.assertEqual(got, [True, True, False, True, False, False])

    def test_typed_address_survives_another_protocol(self):
        got = page('''await press("#add-client"); $("#n-dial-on").checked = true; await $("#n-dial-on").fire("change"); set("#n-dial", "x:1"); set("#n-p0", "wg");
          return [$("#n-dial").value, $("#n-dial-on").checked, $("#n-dial-box").hidden];''', ivan())
        self.assertEqual(got, ["x:1", True, False])


class DeviceTest(unittest.TestCase):
    def test_add_a_device(self):
        srv = 'if (m === "POST") return { public_key: "Knew", client: "c_iv" }; ' + CONF + "return {};"
        got = page('''editClient("c_iv", "manage"); await press("#c-dev-add"); const see = () => [!$("#a-hint").hidden, $$("#a-turn [data-turn]").map((x) => x.checked)];
          const out = [see()]; set("#a-proto", "wg"); out.push(see()); set("#a-name", "Р"); await press("#a-ok"); await wait(20);
          out.push(LOG.filter((x) => x[0] === "POST")); return out;''', ivan(on=("awg",)), srv=srv)
        self.assertEqual(got, [[True, []], [False, [True]], [["POST", "devices/c_iv", {"name": "Р", "proto": "wg", "turn_on": ["wg"]}]]])

    def test_a_refusal_gives_the_button_back(self):
        srv = 'if (m === "POST") { const e = new Error("Порт занят"); e.field = "turn_on"; throw e; } ' + CONF + "return {};"
        got = page(TEXT + '''editClient("c_iv", "manage"); await press("#c-dev-add"); set("#a-proto", "wg"); set("#a-name", "Р"); const was = text($("#a-ok")); await press("#a-ok"); await wait(20);
          return [text($("#a-ok")) === was, $("#a-ok").disabled, $("#a-name").value, $$("#modal2 .invalid").map((x) => x.dataset.turn), TOASTS()];''', ivan(on=("awg",)), srv=srv)
        self.assertEqual(got, [True, False, "Р", ["wg"], ["Порт занят"]])

    def test_another_protocol(self):
        """Прежний протокол выключен — об этом «Подключение»; выбран выключенный другой — «Включить …»."""
        srv = 'if (u.startsWith("device-proto")) return { public_key: "Kc", client: "c_iv" }; ' + CONF + "return {};"
        got = page('''editClient("c_iv", "manage"); await press('#c-devlist [data-dv="2"]'); const see = () => $$("#d-turn [data-turn]").map((x) => x.dataset.turn);
          const out = [see(), $("#d-hint").hidden]; set("#d-proto", "socks"); out.push(see()); set("#d-proto", "awg"); out.push(see(), $("#d-hint").hidden); set("#d-proto", "socks");
          await press("#d-save"); await wait(20); out.push(LOG.filter((x) => x[0] === "PUT")); return out;''', ivan(on=("awg",)), srv=srv)
        self.assertEqual(got, [[], True, ["socks"], [], False, [["PUT", "device-proto/Kc", {"proto": "socks", "turn_on": ["socks"]}]]])


class ListTest(unittest.TestCase):
    def test_the_server_is_off(self):
        """Клиент с одним устройством на выключенном сервере — с пометкой и без «никогда»; у клиента из устройств — у своей строки, а у него
        самого — когда выключены все."""
        s = ivan(on=("awg",))
        s["clients"].append(row("Kp", "Папа", "wg", ip="10.9.1.7"))
        code = TEXT + 'openClients.add("c_iv"); render(); return $$("#cl-rows tr").map((r) => [text(r.querySelector(".client-name")), $$(".tag-warn", r).map(text), text(r.children[2])]);'
        got = {n: (tags, act) for n, tags, act in page(code, s)}
        self.assertEqual(got["Папа"], (["сервер выключен"], "—"))
        self.assertEqual(got["Роутер"], (["сервер выключен"], "—"))
        self.assertEqual((got["Иван"][0], got["Телефон"][0], got["Анна"][0]), ([], [], []))
        got = {n: tags for n, tags, _ in page(code, {**s, "protos_on": []})}
        self.assertEqual(got["Иван"], ["сервер выключен"])

    def test_the_device_in_the_window(self):
        code = TEXT + 'editClient("c_iv", "manage"); return $$("#c-devlist .dev-line").map((x) => [$$(".tag-warn", x).map(text), text($(".dev-side", x))]);'
        got = page(code, ivan(on=("awg",)))
        self.assertEqual([g[0] for g in got], [[], [], ["сервер выключен"]])
        self.assertEqual(got[2][1], "300 Б")                            # один трафик: ни «N назад», ни «никогда»
        self.assertNotEqual(page(code, ivan())[2][1], "300 Б")


class OffWindowTest(unittest.TestCase):
    SRV = 'if (u === "server") { STATE.protos_on = ["awg", "wg"]; STATE.servers = { awg: "on", wg: "down" }; setTimeout(() => { STATE.servers.wg = "on"; }, 700); return {}; } ' + CONF + "return {};"

    def test_config_is_there_and_the_server_can_be_switched_on(self):
        got = page(TEXT + '''editClient("Kc"); await press('#c-devs [data-dv="2"]'); await wait(20); const out = [text($("#c-off")), text($("#c-conn pre"))];
          const p = $("#c-turn").click(); await wait(20); out.push($("#c-turn").disabled, text($("#c-turn"))); await p; await wait(20);
          out.push(LOG.filter((x) => x[0] === "PUT"), $("#c-off").innerHTML, TOASTS(), $("#modal").open); return out;''', ivan(on=("awg",)), srv=self.SRV)
        self.assertEqual(got, ["Сервер WireGuard выключен.Включить", "conf of users/Kc/config", True, "Запуск…", [["PUT", "server", {"wg": {"on": True}}]], "", [], True])

    def test_amneziawg_has_its_own_switch(self):
        srv = 'if (u === "server") { STATE.protos_on = ["awg"]; STATE.servers = { awg: "on" }; } ' + CONF + "return {};"
        got = page('editClient("Kn"); await press("#c-turn"); await wait(20); return LOG.filter((x) => x[0] === "PUT");', ivan(on=()), srv=srv)
        self.assertEqual(got, [["PUT", "server", {"awg_on": True}]])

    def test_refused(self):
        srv = 'if (u === "server") throw new Error("Порт занят"); ' + CONF + "return {};"
        got = page('editClient("Kn"); await press("#c-turn"); await wait(20); return [TOASTS(), $("#c-turn").disabled, $("#c-turn").textContent];', ivan(on=()), srv=srv)
        self.assertEqual(got, [["Порт занят"], False, "Включить"])

    def test_never_came_up(self):
        """Включили, а сервер так и не поднялся — сказать, а не молча оставить «Включить» без него."""
        srv = 'if (u === "server") { STATE.protos_on = ["awg", "wg"]; STATE.servers = { awg: "on", wg: "down" }; return {}; } ' + CONF + "return {};"
        got = page('''const st = setTimeout; globalThis.setTimeout = (f, n) => st(f, n / 200); editClient("Kc"); await press('#c-devs [data-dv="2"]'); await wait(2000);
          await $("#c-turn").click(); for (let i = 0; i < 500 && !TOASTS().length; i++) await wait(2000); return TOASTS();''', ivan(on=("awg",)), srv=srv)
        self.assertEqual(got, ["Сервер WireGuard не работает"])

    def test_the_protocol_is_on(self):
        self.assertEqual(page('editClient("Kn"); await wait(10); return $("#c-off").innerHTML;', ivan(), srv=CONF + "return {};"), "")


class DialTest(unittest.TestCase):
    """«Сервер сам подключается к этому клиенту» в «Подключении»."""
    TICK = '$("#c-dial-on").checked = !$("#c-dial-on").checked; await $("#c-dial-on").fire("change"); '
    SRV = 'if (u.startsWith("dial/")) { const c = STATE.clients.find((x) => x.public_key === u.slice(5)); c.dial = body.dial ? { to: body.dial, at: null, called: null } : null; } ' + CONF + "return {};"

    def run_(self, code, s=None, **kw):
        return page(TEXT + 'const see = () => [$("#c-dial-warn").hidden, $("#c-dial-back").hidden, $("#c-save").hidden, text($("#c-dial-state"))];\n' + code,
                    s or st([row("Ka", "Анна", ago=30)]), srv=self.SRV, **kw)

    def dialed(self, called=None, on=True, **kw):
        return st([row("Ka", "Анна", ago=None if called is None else called, on=on, dial={"to": "home.example.net:51820", "at": None, "called": None if called is None else NOW - called})], **kw)

    def test_as_before_without_the_tick(self):
        self.assertEqual(self.run_('editClient("Ka"); await wait(20); return [...see(), $("#c-dial-box").hidden];'), [True, True, True, "", True])

    def test_ticked_and_saved(self):
        """Оранжевая строка — до сохранения; сохранили — окно снова здесь, с новым конфигом и «подключается…»."""
        got = self.run_('editClient("Ka"); await wait(20); ' + self.TICK + '''const out = [see()]; set("#c-dial", " home.example.net:51820 "); out.push(see()); await press("#c-save"); await wait(20);
          out.push(LOG.filter((x) => x[0] !== "GET").map((x) => [x[0], x[1], x[2].dial]), $("#modal").open, see(), $("#c-dial").value, LOG.filter((x) => x[1].endsWith("/config")).length);
          return out;''')
        self.assertEqual(got, [[False, True, False, ""], [False, True, False, ""],
                               [["PUT", "dial/Ka", "home.example.net:51820"]], True, [True, True, True, "подключается…"],
                               "home.example.net:51820", 2])

    def test_what_needs_a_new_config(self):
        """Сменился только адрес — конфиг клиента прежний (в нём один порт); порт или галочка — новый."""
        got = self.run_('editClient("Ka"); await wait(20); const out = [see()]; for (const v of ["203.0.113.7:51820", "home.example.net:4000", "home.example.net:51820"]) { set("#c-dial", v); out.push(see().slice(0, 3)); } '
                        + self.TICK + "out.push(see().slice(0, 3)); " + self.TICK + "out.push(see().slice(0, 3)); return out;", self.dialed(40))
        self.assertEqual(got[0], [True, True, True, "Сервер дозвонился 40 сек. назад"])
        self.assertEqual(got[1:], [[True, True, False], [False, True, False], [True, True, True], [True, False, False], [True, True, True]])

    def test_empty_address_is_not_saved(self):
        got = self.run_('editClient("Ka"); await wait(20); ' + self.TICK + 'await press("#c-save"); await wait(10); return [LOG.filter((x) => x[0] === "PUT"), TOASTS(), $("#modal").open, $("#c-dial").classList.contains("invalid")];')
        self.assertEqual(got, [[], ["IP или имя и порт: 203.0.113.7:51820"], True, True])

    def test_state(self):
        code = 'editClient("Ka"); await wait(20); return text($("#c-dial-state"));'
        self.assertEqual(self.run_(code, self.dialed()), "Сервер не может дозвониться")
        self.assertEqual(self.run_(code, self.dialed(3600)), "Сервер не может дозвониться")        # звонили, а связи давно нет
        self.assertEqual(self.run_(code, self.dialed(40, on=False)), "")                            # отключённому не звонят
        self.assertEqual(self.run_(code, self.dialed(40)), "Сервер дозвонился 40 сек. назад")
        s = self.dialed()
        s["protos_on"] = []
        self.assertEqual(self.run_(code, s), "")

    def test_state_follows_the_poll(self):
        """Окно живёт на своём состоянии, а строка — на том, что панель узнала опросом."""
        got = self.run_('''editClient("Ka"); await wait(20); const out = [text($("#c-dial-state"))]; STATE.tag = "2"; STATE.now += 5; STATE.clients[0].dial.called = STATE.now - 2;
          await refresh(true); await wait(2100); out.push(text($("#c-dial-state"))); return out;''', self.dialed())
        self.assertEqual(got, ["Сервер не может дозвониться", "Сервер дозвонился 2 сек. назад"])

    def test_each_device_has_its_own(self):
        """Набранное у одного держится, пока смотрят другое; «Сохранить» шлёт оба; у SOCKS5 звонка нет."""
        s = ivan()
        s["clients"].append(row("Kd", "Иван · Браузер", "socks", of="c_iv", dev="Браузер"))
        s["groups"]["c_iv"]["devices"].append("Kd")
        s["clients"][-1]["has_config"] = True
        got = self.run_('editClient("c_iv"); await wait(20); ' + self.TICK + '''set("#c-dial", "a:1"); await press('#c-devs [data-dv="2"]'); await wait(10); const out = [$("#c-dial-on").checked, $("#c-save").hidden]; '''
                        + self.TICK + '''set("#c-dial", "b:2"); await press('#c-devs [data-dv="0"]'); out.push($("#c-dial").value); await press('#c-devs [data-dv="3"]'); out.push($("#c-dial-row").innerHTML);
          await press("#c-save"); await wait(20); out.push(LOG.filter((x) => x[1].startsWith("dial/")).map((x) => [x[1], x[2].dial])); return out;''', s)
        self.assertEqual(got, [False, False, "a:1", "", [["dial/Ka", "a:1"], ["dial/Kc", "b:2"]]])

    def test_half_saved(self):
        """Второе устройство не сохранилось — окно остаётся: первое уже сохранено (галочка на месте) и второй раз не шлётся."""
        srv = 'if (u === "dial/Kc" && !globalThis.OK2) throw new Error("нет"); ' + self.SRV
        code = 'editClient("c_iv"); await wait(20); ' + self.TICK + '''set("#c-dial", "a:1"); await press('#c-devs [data-dv="2"]'); await wait(10); ''' + self.TICK + '''set("#c-dial", "b:2");
          await press("#c-save"); await wait(20); const out = [$("#modal").open]; await press('#c-devs [data-dv="0"]'); out.push($("#c-dial-on").checked, $("#c-dial").value);
          globalThis.OK2 = true; await press("#c-save"); await wait(20); out.push(LOG.filter((x) => x[1].startsWith("dial/")).map((x) => [x[1], x[2].dial])); return out;'''
        self.assertEqual(page(TEXT + code, ivan(), srv=srv), [True, True, "a:1", [["dial/Ka", "a:1"], ["dial/Kc", "b:2"], ["dial/Kc", "b:2"]]])

    def test_other_tabs_as_before(self):
        """«Сохранить» «Маршрута» закрывает окно и звонка не трогает."""
        got = self.run_('editClient("Ka"); await wait(20); await press(\'#c-view [data-v="route"]\'); const a = $("#c-save").hidden; set("#c-note", "з"); await press("#c-save"); await wait(20); return [a, $("#modal").open, LOG.filter((x) => x[0] === "PUT").map((x) => x[1])];', self.dialed(40))
        self.assertEqual(got, [False, False, ["clients/Ka"]])


class TextTest(unittest.TestCase):
    def test_words_of_the_call_and_the_switch(self):
        """Принятые слова ×4 (владелец 2026-12-23 12:11): AmneziaWG — раньше AmneziaVPN."""
        for lang, hint, off in (("ru", "С маскировкой. Для приложений AmneziaWG и AmneziaVPN.", "Протокол выключен"),
                                ("en", "Obfuscated. For the AmneziaWG and AmneziaVPN apps.", "The protocol is off"),
                                ("zh", "带混淆。适用于 AmneziaWG 和 AmneziaVPN 应用。", "协议已关闭"),
                                ("fa", "با استتار. برای برنامه‌های AmneziaWG و AmneziaVPN.", "پروتکل خاموش است")):
            got = page('return [t("cl.awg_hint"), t("cl.proto_off")];', ivan(), lang=lang)
            self.assertEqual(got, [hint, off])


if __name__ == "__main__":
    unittest.main()

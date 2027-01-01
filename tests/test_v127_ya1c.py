"""Исправления проверки Я, чат 1в — перезагрузка и чужие скрипты: Я1б.01, 04, 05, 08, 12, 13, 15 и Я14.07. Каждый тест красный без
своего исправления. Службу и строки PostUp выполняет настоящая оболочка, iptables — подделка с памятью (FakeIptables): «нет такого
правила» она говорит кодом 1, как настоящая."""
import contextlib
import functools
import io
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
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

import test_v127_router as tr  # noqa: E402
import test_v127_s32e as s32e  # noqa: E402
import test_v127_ya1 as ya1  # noqa: E402
from node_page import page  # noqa: E402
from app import awgserver, config, hostnet, leave, protos, system, users  # noqa: E402
from app import engine  # noqa: E402
from app.engine import Engine, server  # noqa: E402
from app.i18n import Msg  # noqa: E402

NAME, DIR, CONF = ya1.NAME, ya1.DIR, ya1.CONF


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


class HostFiles(ya1.FakeHost):
    """Режим хоста, где видно, что панель на хост записала."""

    def __init__(self, root):
        self.root, self.wrote = root, []
        super().__init__()

    def host_path(self, p):
        return self.root + p

    def write_file(self, p, text, mode=0o600):
        self.wrote.append(p)
        super().write_file(p, text, mode)


class PassCase(Quiet):
    """Настоящий reconcile на подделках PassTest."""

    def setUp(self):
        super().setUp()
        self.o = ya1.PassTest("test_router")
        self.o.setUp()
        self.addCleanup(self.o.doCleanups)
        self.e, self.root = self.o.e, self.dir()
        self.t = HostFiles(self.root)

    def real(self, name):
        self.patch(self.e, name, functools.partial(getattr(Engine, name), self.e))

    def read(self, p):
        with open(self.root + p, encoding="utf-8") as f:
            return f.read()


# ------------------------------------------------------------------------------------------- Я1б.01: файл «до панели»
class HoldFollowsSettingsTest(PassCase):
    """Выбрали выход, который сейчас лежит (резерв — «Напрямую»): набор в силе тот же, а файл для загрузки сервера — другой."""
    HOLD = f"{config.HOST_AWG_DIR}/awgr-hold-awg0.nft"

    def setUp(self):
        super().setUp()
        self.real("_save_hold")
        self.o.text = lambda t, st, *a, hold=False, **kw: ya1.RULES + (f"# before the panel: {st['routing']['default']}\n" if hold else "")

    def choose(self, out):
        self.e.store.mutate(lambda st: st["routing"].update(default=out))

    def test_a_change_the_rules_in_force_do_not_show(self):
        self.o.go(self.t)
        self.assertIn("before the panel: direct", self.read(self.HOLD))
        h = self.e.applied_hash
        self.choose("up:u1")
        self.o.go()
        self.assertEqual(self.e.applied_hash, h)                            # набор в силе — тот же
        self.assertIn("before the panel: up:u1", self.read(self.HOLD))
        self.t.wrote.clear()
        self.o.go()
        self.assertEqual(self.t.wrote, [])                                  # ничего не меняли — не писать каждый проход

    def test_a_change_in_the_middle_of_the_pass(self):
        """Правка пришла, когда проход уже взял настройки: файл пока по прежним, а следующий проход обязан его переписать."""
        self.o.go(self.t)
        real = self.e.store.snapshot

        def snap(*a, **kw):
            st = real(*a, **kw)
            self.e.store.snapshot = real
            self.choose("up:late")
            return st
        self.e.store.snapshot = snap
        self.o.go()
        self.assertIn("before the panel: direct", self.read(self.HOLD))
        self.o.go()
        self.assertIn("before the panel: up:late", self.read(self.HOLD))

    def test_changed_and_stopped_before_the_next_pass(self):
        """Поменяли и тут же перезагрузили сервер: панель, останавливаясь, пишет файл по новым настройкам."""
        self.o.go(self.t)
        self.choose("up:u2")
        for n in ("_stop_all", "_stop_sni", "_stop_dns", "_dns_gate"):
            self.patch(self.e, n, mock.Mock())
        self.e.shutdown()
        self.assertIn("before the panel: up:u2", self.read(self.HOLD))


# ------------------------------------------------------------------------------------- Я1б.04: служба без правил не запускается
class HostUnitTest(Quiet):
    """ExecStartPre службы awg-quick@ настоящей оболочкой, nft — поддельный."""

    def setUp(self):
        super().setUp()
        self.d = self.dir()
        self.hold, self.mark, self.log = (os.path.join(self.d, n) for n in ("hold.nft", "mark", "log"))
        self.bin = os.path.join(self.d, "bin")
        os.makedirs(self.bin)
        os.symlink(shutil.which("grep"), os.path.join(self.bin, "grep"))
        self.pre = [ln for ln in system.UNIT_TEXT.splitlines() if ln.startswith("ExecStartPre=")]
        line = self.pre[0]
        self.assertTrue(line.startswith("ExecStartPre=/bin/sh -c '"), line)     # без «-»: отказ — сервер не запускается
        self.script = line[len("ExecStartPre=/bin/sh -c '"):-1].replace("$$", "$") \
            .replace(f"{config.HOST_AWG_DIR}/awgr-hold-%i.nft", self.hold).replace(system.RULES_MARK, self.mark)
        self.assertNotIn(config.HOST_AWG_DIR, self.script)

    def run_pre(self, hold=True, table=1, load=0, mark=False, nft=True, tables="exit 1"):
        exe = os.path.join(self.bin, "nft")
        for p, there in ((self.hold, hold), (self.mark, mark), (exe, nft), (self.log, True)):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(p)
            if there:
                open(p, "w").close()
        if nft:
            with open(exe, "w") as f:
                f.write(f'#!/bin/sh\necho "$1 $2" >>"{self.log}"\n[ "$1 $2" = "list tables" ] && {tables}\n'
                        f'[ "$1" = list ] && exit {table}\nexit {load}\n')
            os.chmod(exe, 0o755)
        p = subprocess.run(["/bin/sh", "-c", self.script], env={"PATH": self.bin}, capture_output=True, text=True, timeout=20)
        with open(self.log) as f:
            return p.returncode, f.read().split("\n")[:-1], p.stderr

    def test_no_rules_no_server(self):
        self.assertEqual(self.run_pre(load=0), (0, ["list table", f"-f {self.hold}"], ""))   # после перезагрузки: файл встал
        rc, _, err = self.run_pre(load=1)
        self.assertEqual(rc, 1)                                             # не встал — сервер ждёт панель, а не выпускает всех напрямую
        self.assertIn("waits for the panel", err)                           # и journalctl говорит почему
        self.assertEqual(self.run_pre(nft=False)[0], 1)                     # nft на хосте нет — проверить нечем: тоже ждёт

    def test_rules_of_the_panel_stand(self):
        self.assertEqual(self.run_pre(table=0, load=1)[:2], (0, ["list table"]))     # перезапуск службы: правила панели не трогать
        # nft хоста нет или он сломан, а панель свои правила поставила (своим nft) — её отметка: иначе VPN не было бы никогда
        self.assertEqual(self.run_pre(nft=False, mark=True)[0], 0)
        self.assertEqual(self.run_pre(load=1, mark=True)[0], 0)
        # работает, но читать таблицу панели не умеет (Debian 11 и 12: падал на ней), а имя видит — правила стоят
        self.assertEqual(self.run_pre(load=1, tables="{ echo table ip awgr_acct; echo table ip awgr; exit 0; }")[0], 0)
        # работает и таблицы не видит — отметка устарела: `nft flush ruleset` при остановленной панели, а файл негоден
        self.assertEqual(self.run_pre(load=1, mark=True, tables="{ echo table ip awgr_acct; echo table ip6 awgr; exit 0; }")[0], 1)
        # отметка есть, а таблицу стёрли (`nft flush ruleset`) при стоящей панели — сперва файл, как и раньше
        self.assertEqual(self.run_pre(mark=True)[1], ["list table", f"-f {self.hold}"])

    def test_no_file_as_before(self):
        """Файла нет — панель удалена с «оставить сервер» или выбрано «Вернуть всё напрямую»: сервер работает и без неё."""
        for nft in (True, False):
            self.assertEqual(self.run_pre(hold=False, nft=nft, load=1), (0, [], ""))

    def test_ipv6_does_not_stop_the_server(self):
        self.assertTrue(self.pre[1].startswith("ExecStartPre=-/bin/sh"))    # ядро с ipv6.disable=1: таблице ip6 не встать (П11)
        self.assertEqual(len(self.pre), 2)


class HostRuntimeTest(Quiet):
    """Программы и служба сервера на хосте: новая служба действует сразу, а не после перезагрузки, и программы — с правом запуска."""

    def test_put_and_put_again(self):
        root, src, asked = self.dir(), self.dir(), []
        names = [(n, system.HOST_BIN_DIR) for n in system.HOST_PROGRAMS] + [(n, system.WG_BIN_DIR) for n in system.WG_PROGRAMS]
        for n, _ in names:
            with open(os.path.join(src, n), "w") as f:
                f.write("program " + n)
            os.chmod(os.path.join(src, n), 0o600)
        t = system.HostTarget("awg0")
        t.native, t.host_path = lambda cmd, **kw: asked.append(cmd), lambda p: root + p
        os.makedirs(os.path.dirname(root + system.HOST_UNIT))
        with mock.patch.object(system.shutil, "which", lambda n: os.path.join(src, n)):
            for again in (False, True):
                if again:                                                   # обновление: служба прежнего выпуска, программа другая
                    with open(root + system.HOST_UNIT, "a") as f:
                        f.write("# 1.26.0\n")
                    with open(os.path.join(src, "awg-quick"), "a") as f:
                        f.write(" new")
                asked.clear()
                self.assertTrue(system.install_host_runtime(t))
                self.assertEqual(asked, [["systemctl", "daemon-reload"]])
                for n, d in names:
                    self.assertEqual(os.stat(f"{root}{d}/{n}").st_mode & 0o777, 0o755, n)
                    with open(f"{root}{d}/{n}") as f, open(os.path.join(src, n)) as g:
                        self.assertEqual(f.read(), g.read())
                with open(root + system.HOST_UNIT) as f:
                    self.assertEqual(f.read(), system.UNIT_TEXT)
                self.assertFalse(system.install_host_runtime(t))            # всё на месте — ничего не трогать
                self.assertEqual(len(asked), 1)


class UnitOffTest(Quiet):
    """Сервер на хосте останавливается, что бы ни ответил systemd. Команды отвечают, как настоящие: без check=False отказ — ошибка."""

    def host(self, up, refused=False, active="inactive", enabled="enabled"):
        self.up, self.asked = up, []

        def native(cmd, check=True, **kw):
            self.asked.append(" ".join(cmd))
            rc, out = 0, ""
            if cmd[:3] == ["ip", "link", "show"]:
                rc = 0 if self.up else 1
            elif cmd[:3] == ["ip", "link", "del"]:
                self.up = False
            elif cmd[:2] == ["systemctl", "disable"]:
                rc = 1 if refused else 0
                self.up = self.up and refused
            elif cmd[:2] == ["systemctl", "is-active"]:
                rc, out = 0 if active == "active" else 3, active
            elif cmd[:2] == ["systemctl", "is-enabled"]:
                rc, out = 0 if enabled == "enabled" else 1, enabled
            if rc and check:
                raise system.SysError(f"{cmd}: {rc}")
            return subprocess.CompletedProcess(cmd, rc, out, "Access denied" if rc else "")
        return native

    def test_systemd_refused(self):
        self.assertFalse(system.unit_off(self.host(True, refused=True), "awg-quick@awg0", "awg0"))
        self.assertIn("ip link del awg0", self.asked)                       # сервер снят всё равно: порт не остался открыт
        self.assertTrue(system.unit_off(self.host(True), "awg-quick@awg0", "awg0"))
        self.assertNotIn("ip link del awg0", self.asked)

    def test_off_and_still_enabled(self):
        """Не работает, а в автозапуске остался: после перезагрузки выключенный поднялся бы сам."""
        t = system.HostTarget("awg0")
        for enabled, times in (("enabled", 1), ("disabled", 0)):
            t.native = self.host(False, enabled=enabled)
            with mock.patch.object(system, "awg_off_load", return_value={"mode": "host"}), mock.patch.object(system, "_host_conf", return_value=None):
                self.assertFalse(system.awg_switch_off_host(t))
            self.assertEqual(self.asked.count("systemctl disable --now awg-quick@awg0"), times)


class RulesBeforeTheServerTest(PassCase):
    """Режим хоста, панель запустилась, а сервер лежит: сперва правила, потом сервер — службе без правил всё равно не подняться."""

    def watch(self, kind="host"):
        t = mock.Mock(kind=kind, iface="awg0")
        t.is_up.return_value = False
        with mock.patch.object(system, "awg_is_off", return_value=False), mock.patch.object(system, "awg_off_load", return_value={}), \
                mock.patch.object(system, "server_of", side_effect=lambda t, p="awg": t):
            return Engine._watch_server(self.e, t), t

    def test_first_the_rules(self):
        e = self.e
        self.assertEqual((e.applied_hash, e.wake.is_set()), (None, False))
        got, t = self.watch()
        self.assertFalse(got)                                               # проход идёт дальше — к правилам
        t.restart.assert_not_called()
        self.assertTrue(e.wake.is_set())                                    # а следующий — сразу
        self.assertEqual((e._srv_tries, self.o.said()), (0, []))              # это не «сервер не поднялся»: модуль ядра ни при чём
        e.wake.clear()
        self.watch()
        self.assertFalse(e.wake.is_set())                                   # правила не встают — не крутиться без паузы
        e.applied_hash = "h"
        got, t = self.watch()
        self.assertTrue(got)
        t.restart.assert_called_once_with()
        self.assertEqual(self.o.said(), ["ev.server_iface_gone"])

    def test_the_button_is_forgotten_when_the_server_is_up(self):
        """Нажали «Перезапустить», сервер поднялся — через десять минут шапка не должна говорить «не поднимается»."""
        self.e.applied_hash, self.e.server_restart_at = "h", time.monotonic() - 660
        t = mock.Mock(kind="host", iface="awg0")
        t.is_up.return_value = True
        with mock.patch.object(system, "awg_is_off", return_value=False), mock.patch.object(system, "awg_off_load", return_value={}), \
                mock.patch.object(system, "server_of", side_effect=lambda t, p="awg": t):
            self.assertFalse(Engine._watch_server(self.e, t))
        self.assertIsNone(self.e.server_restart_at)

    def test_a_container_keeps_its_own_way(self):
        got, t = self.watch("container")
        self.assertFalse(self.e.wake.is_set())
        self.e._srv_down -= server.SERVER_GRACE + 1
        self.assertTrue(self.watch("container")[0])

    def test_the_mark(self):
        mark = self.root + system.RULES_MARK
        self.real("_rules_note")
        self.o.text = "delete table ip nosuch\n"                            # набор не принят — правил нет, и отметки тоже
        with self.assertRaises(system.SysError):
            self.o.go(self.t)
        self.assertFalse(os.path.exists(mark))
        self.o.text = ya1.RULES
        self.o.go()
        self.assertTrue(os.path.exists(mark))
        self.t.net.tables.clear()
        self.o.go()                                                         # правила поставлены ещё раз — отметка та же
        self.assertEqual(self.t.wrote.count(system.RULES_MARK), 1)
        for n in ("_clear_shaping", "_drop_hold", "_dns_moved", "_input_rule", "_sox_input"):
            self.patch(self.e, n, mock.Mock())
        self.patch(system, "app_autostart_back", mock.Mock())
        self.patch(system, "gate_open", mock.Mock())
        self.patch(engine.inaddr, "drop", mock.Mock(return_value=[]))
        self.patch(engine.routernet, "flush_exits", mock.Mock())
        self.e.teardown()
        self.assertFalse(os.path.exists(mark))                              # правила сняты — и отметки нет
        self.assertFalse(self.e._rules_noted)

    def test_container_mode_has_no_mark(self):
        self.real("_rules_note")
        self.o.go(tr.FakeRouter(tr.FakeSrv()))
        self.assertFalse(getattr(self.e, "_rules_noted", False))


# --------------------------------------------------------------------------------- Я1б.12: порт не закрылся — не запускать
class NftDead:
    """nft хоста не отвечает (перегруженный сервер), остальное — как у машины."""

    def __init__(self, run):
        self.run, self.dead, self.asked = run, True, 0

    def __call__(self, cmd, **kw):
        if self.dead and "nft" in cmd:
            self.asked += 1
            raise subprocess.TimeoutExpired(cmd, 15)
        return self.run(cmd, **kw)


class GateShutTest(ya1.DockerFixture):
    """Контейнер, поставленный не панелью, до её правил выпускает клиентов своим NAT: порт закрыт — или запуска нет, на каждом пути."""

    def setUp(self):
        super().setUp()
        self.nft = NftDead(self.d.machine.run)
        p = mock.patch.object(system, "run", self.nft)
        p.start()
        self.addCleanup(p.stop)
        for d in (system._app_kicked, system._app_hand):
            p = mock.patch.dict(d, clear=True)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.dict(system._fallen, {"name": None, "since": 0.0, "tried": None, "error": ""})
        p.start()
        self.addCleanup(p.stop)
        self.c = self.d.add(NAME, ports=[4242], files={CONF: "[Interface]\nListenPort = 4242\n", "/opt/amnezia/start.sh": "#!/bin/bash\n"}, policy="no")

    def saved(self):
        with open(system.APP_AUTOSTART, "w") as f:
            json.dump({NAME: "always"}, f)

    def starts(self):
        return [x[1].split("?")[0].rsplit("/", 1)[1] for x in self.d.log if x[0] == "POST"]

    def test_after_a_reboot(self):
        self.saved()
        self.d.stop(self.c)
        with mock.patch.object(system, "_stopped_by_hand", return_value=False):
            self.assertIsNone(system.start_app_container())
            self.assertEqual((self.starts(), self.c["pid"]), ([], 0))
            self.nft.dead = False
            self.assertEqual(system.start_app_container(), NAME)            # следующий же проход, а не через APP_KICK_EVERY
        self.assertEqual((self.closed(), bool(self.c["pid"])), ({4242}, True))

    def test_the_reason_is_said(self):
        self.saved()
        self.d.stop(self.c)
        with mock.patch.object(system, "_stopped_by_hand", return_value=False), mock.patch.object(system, "_mode_move_marked", return_value=False), \
                mock.patch.object(system, "awg_off_container", side_effect=lambda n: types.SimpleNamespace(down=None)):
            system.start_app_container()
            down = system.awg_down().down
            self.assertEqual(down.key, "sys.gate_failed")
            self.assertIn("nft", down.p["error"])
            self.nft.dead = False
            system.gate_close([4242])
            self.assertEqual(system.awg_down().down, "exit code None")      # закрылись — причина уже не в воротах

    def test_restart_by_the_panel(self):
        """Кнопка, «интерфейс пропал», настройки, копия: контейнер работает, как работал, а не перезапущен без ворот."""
        t = system.ContainerTarget.__new__(system.ContainerTarget)
        t.name, t.sets_own_rules = NAME, lambda: False
        for act in (t.restart, t.start):
            with self.assertRaises(system.SysError) as x:
                act()
            self.assertEqual(x.exception.msg.key, "sys.gate_failed")
        self.assertEqual(self.starts(), [])
        t.sets_own_rules = lambda: True                                     # свой ставит стража сам — ворота не нужны
        t.restart()
        self.assertEqual(self.starts(), ["restart"])

    def test_down_and_switched_on(self):
        self.d.stop(self.c)
        self.c["policy"] = "always"                                         # его автозапуск панель не выключала (awg_down)
        self.assertFalse(system._awg_start_again(NAME, system.docker_get(f"/containers/{NAME}/json"), None))
        self.assertEqual(self.starts(), [])
        self.assertFalse(system.gate_pending())
        self.gate.update(on=True, ports={4242})                             # закрыт прежней попыткой, а теперь nft молчит: и открывать нечем —
        self.nft.asked = 0                                                  # второго ожидания по 15 секунд нет
        self.assertFalse(system._awg_start_again(NAME, system.docker_get(f"/containers/{NAME}/json"), None))
        self.assertEqual((self.nft.asked, system.gate_pending()), (1, True))
        self.gate.update(on=False, ports=set())
        with mock.patch.object(system, "awg_off_load", return_value={"mode": "container", "name": NAME, "own": False, "policy": "no"}), \
                mock.patch.object(system, "_off_confs", return_value=(mock.Mock(dir=DIR, iface="awg0"), None, None)), \
                mock.patch.object(system, "awg_off_drop") as drop, self.assertRaises(system.SysError):
            system.awg_switch_on_container()
        self.assertEqual((self.starts(), self.c["pid"]), ([], 0))
        drop.assert_not_called()                                            # остаётся выключенным: следующий проход попробует снова

    def test_switched_on_with_a_new_port_and_no_room_for_the_mark(self):
        """Порт сменили выключенному, а диск полон: смены нет, запускается прежний — за своими воротами или никак."""
        self.d.stop(self.c)
        now, last = (awgserver.parse(f"[Interface]\nListenPort = {p}\nMTU = {p - 3000}\n") for p in (4343, 4242))
        for p in (mock.patch.object(system, "awg_off_load", return_value={"mode": "container", "name": NAME, "own": False, "policy": "no"}),
                  mock.patch.object(system, "_off_confs", return_value=(mock.Mock(dir=DIR, iface="awg0"), now, last)),
                  mock.patch.object(system, "_port_mark", return_value="No space left on device")):
            p.start()
            self.addCleanup(p.stop)
        with mock.patch.object(system, "awg_off_drop") as drop:
            with self.assertRaises(system.SysError) as x:
                system.awg_switch_on_container()
            self.assertEqual((x.exception.msg.key, self.starts(), self.c["pid"]), ("sys.gate_failed", [], 0))
            drop.assert_not_called()
            self.nft.dead, at = False, []
            real = self.d.start
            with mock.patch.object(self.d, "start", side_effect=lambda c: (at.append(self.closed()), real(c))):
                self.assertEqual(system.awg_switch_on_container(), NAME)
            self.addCleanup(system.awg_switched.clear)
            self.assertEqual((at, self.starts(), self.c["ports"]), ([{4242}], ["start"], [4242]))        # закрыт раньше запуска
            self.assertEqual(awgserver.parse(self.c["files"][CONF]).port, 4242)
            drop.assert_called_once_with()

    def test_switched_on_while_it_already_runs(self):
        """Прошлый запуск удался, а Docker ответил поздно: второй раз не запускать (он отказал бы — и так каждый проход), автозапуск вернуть."""
        for own, policy in ((True, "always"), (False, "no")):
            self.c["policy"] = "no"
            self.d.log.clear()
            with mock.patch.object(system, "awg_off_load", return_value={"mode": "container", "name": NAME, "own": own, "policy": "always"}), \
                    mock.patch.object(system, "awg_off_drop") as drop:
                self.assertEqual(system.awg_switch_on_container(), NAME)
            drop.assert_called_once_with()
            self.assertEqual((self.starts(), self.c["policy"]), (["update"] if own else [], policy))

    def test_port_change(self):
        was = self.c["id"]
        with self.assertRaises(system.SysError) as x:
            system.recreate_with_port(NAME, DIR, "awg0", 4242, 4343, "OLD", gate=True)
        self.assertEqual(x.exception.msg.key, "sys.gate_failed")
        self.assertEqual((self.c["id"], bool(self.c["pid"]), self.c["files"][CONF], self.starts()), (was, True, "OLD", []))
        self.assertFalse(os.path.exists(os.path.join(self.data, "port-change.json")))
        # ворота нынешнего порта закрылись, а нового — нет: новый не запущен, прежний вернулся — и он за своими воротами
        self.nft.dead = False
        real, n = system.gate_close, []

        def second(ports):
            n.append(ports)
            self.nft.dead = len(n) > 1
            return real(ports)
        with mock.patch.object(system, "gate_close", second), self.assertRaises(system.SysError):
            system.recreate_with_port(NAME, DIR, "awg0", 4242, 4343, "OLD", gate=True)
        self.nft.dead = False
        self.assertEqual([(c["name"], bool(c["pid"]), c["ports"]) for c in self.d.cs], [(NAME, True, [4242])])
        self.assertEqual((n[:2], self.closed()), ([[4242], [4343]], {4242}))
        # удалась: прежний порт открыт — его может занять любая программа; новый закрыт до стража
        system.recreate_with_port(NAME, DIR, "awg0", 4242, 4343, "OLD", gate=True)
        self.assertEqual(self.closed(), {4343})

    def test_cut_port_change_and_a_container_never_started(self):
        """Возврат после обрыва: порт не закрылся — не изменено ничего, и следующий проход начинает с того же места."""
        self.saved()
        old = f"{NAME}-old-20261230-101010"
        self.d.stop(self.c)
        self.c.update(name=old, policy="no")
        system._port_mark({"old": old, "dir": DIR, "iface": "awg0", "conf": "OLD", "id": self.c["id"], "policy": {"Name": "no"}})
        with mock.patch.object(system.time, "time", return_value=time.time() + 10 ** 8), mock.patch.object(system, "_host_move_undo") as undo:
            self.assertIsNone(system.recover_renamed())
            self.assertEqual((self.c["name"], self.c["policy"], self.starts()), (old, "no", []))
            self.nft.dead = False
            self.assertEqual(system.recover_renamed(), NAME)
        undo.assert_not_called()                                            # переноса на хост не было — awg0.conf хоста не наш
        self.assertEqual((self.c["name"], self.closed(), bool(self.c["pid"])), (NAME, {4242}, True))
        system.recovered.clear()
        self.nft.dead = True
        self.gate.update(on=False, ports=set())
        self.d.machine.nets[1].tables.clear()
        self.d.stop(self.c)
        self.c.update(status="created", policy="no")
        with mock.patch.object(system.time, "time", return_value=time.time() + 10 ** 8):
            self.assertIsNone(system._start_created(NAME))
        self.assertEqual((self.c["policy"], self.c["pid"]), ("no", 0))

    def test_docker_refused_and_the_other_input_stays_closed(self):
        """Контейнер не запустился — открыть только его порт: у второго входа правил ещё нет."""
        self.nft.dead = False
        self.d.fail = [("POST", "/start", 500)]
        self.saved()
        for how in ("app", "again"):
            self.d.stop(self.c)
            self.d.log.clear()
            system._app_kicked.clear()
            system.gate_close([5353])
            self.c["policy"] = "no" if how == "app" else "always"
            if how == "app":
                with mock.patch.object(system, "_stopped_by_hand", return_value=False):
                    self.assertIsNone(system.start_app_container())
            else:
                os.unlink(system.APP_AUTOSTART)                             # такой ведёт не «запускает панель», а его политика
                self.assertFalse(system._awg_start_again(NAME, system.docker_get(f"/containers/{NAME}/json"), None))
            self.assertIn("start", self.starts())
            self.assertEqual(self.closed(), {5353}, how)

    def test_open_takes_the_own_ports_of_addresses_too(self):
        """Панель перезапустилась при закрытых воротах: в памяти пусто, а цепочка своего порта адреса (203.0.113.7:443) стоит."""
        self.nft.dead, asked = False, []
        with mock.patch.object(system, "run", side_effect=lambda cmd, **kw: (asked.append(cmd[5:]), self.nft(cmd, **kw))[1]):
            system.gate_open(ports=[4242], always=True)
        self.assertIn(["nft", "delete", "chain", "inet", system.GATE_TABLE, "p4242"], asked)

    def test_whom_to_bring_back(self):
        """Рядом лежат отложенные: вернуть последний, а чужой с похожим именем — не наш и проход не роняет."""
        self.nft.dead = False
        self.d.cs.clear()
        self.d.add("nextcloud-app-1", running=False)
        with mock.patch.object(system.time, "time", return_value=time.time() + 10 ** 8):
            self.assertIsNone(system.recover_renamed())
            old = self.d.add("amnezia-awg2-prev-20260115-101010", running=False)
            new = self.d.add("amnezia-awg-prev-20261215-101010", running=False)
            for c in (old, new):
                c["status"] = "exited"
            self.assertEqual(system.recover_renamed(), "amnezia-awg")
        system.recovered.clear()
        self.assertEqual((old["name"], bool(old["pid"]), new["name"], bool(new["pid"])),
                         ("amnezia-awg2-prev-20260115-101010", False, "amnezia-awg", True))

    def test_port_change_leaves_nothing_to_docker(self):
        """Автозапуск снят раньше остановки: перезагрузка посреди смены порта не поднимет прежний контейнер под чужим именем. И имя
        общего образа панели не снимается — из него создают остальные контейнеры."""
        self.nft.dead, at, stop = False, [], self.d.stop
        for on_disk in (False, True):
            self.d.cs.clear()
            c = self.d.add(NAME, ports=[4242], files={CONF: "NEW"}, mounts=[{"Destination": DIR, "Type": "bind", "Source": "/x"}] if on_disk else ())
            c["image"] = "awg-router-net:latest"
            self.d.images["awg-router-net:latest"] = {}
            at.clear()
            with mock.patch.object(self.d, "stop", side_effect=lambda x: (at.append(x["policy"]), stop(x))):
                system.recreate_with_port(NAME, DIR, "awg0", 4242, 4343, "OLD", gate=True)
            self.assertEqual(at[0], "no")
            self.assertIn("awg-router-net:latest", self.d.images)

    def test_rollback(self):
        self.d.stop(self.c)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertIsNone(leave.start_input(NAME))
        self.assertEqual(self.starts(), [])
        self.assertIn("its port could not be closed", out.getvalue())

    def test_rollback_waits_for_the_server(self):
        """Откат запускает остановленный вход: серверу в нём нужны секунды, а упавшего и того, что не поднимется, — не ждать вечно."""
        self.nft.dead, tries = False, []

        def target(name, falls=False, comes=0):
            tries.append(self.now[0])
            assert len(tries) < 100, "ждёт вечно"                           # цикл обязан кончиться и с поломкой
            if falls:
                self.d.stop(self.c)
            if comes and len(tries) >= comes:
                return "the server"
            raise system.SysError("no awg0 yet")
        for kw, got, waits in (({"comes": 3}, "the server", 2), ({"falls": True}, None, 0), ({}, None, leave.START_SECS)):
            self.d.stop(self.c)
            tries.clear()
            out = io.StringIO()
            with mock.patch.object(system, "_container_target", functools.partial(target, **kw)), contextlib.redirect_stdout(out):
                self.assertEqual(leave.start_input(NAME), got, kw)
            self.assertEqual(round(tries[-1] - tries[0]), waits, kw)
            self.assertEqual((bool(self.c["pid"]), self.closed()), (bool(got), {4242} if got else set()), kw)     # не вышло — как был
            self.assertEqual("status: exited" in out.getvalue(), "falls" in kw)
            system.gate_open(always=True)

    def test_what_a_person_sees(self):
        """Настройки сервера: контейнер не трогали — файлы прежние, а ответ говорит о порте, а не «настройки не приняты»."""
        t = mock.Mock(kind="container", base_kind="container")
        t.read_file.side_effect = lambda p: "[Interface]\nMTU = 1280\n"
        t.restart.side_effect = system.SysError(Msg("sys.gate_failed", error="nft"))
        t.change_port.side_effect = t.restart.side_effect
        m = users.ServerManager.__new__(users.ServerManager)
        m.e, m._put_back = mock.Mock(), mock.Mock()
        sc = awgserver.parse("[Interface]\nMTU = 1300\n")
        with mock.patch.object(users, "server_of", side_effect=lambda t: t):
            for kw in ({"restart": True}, {"port": (1, 2)}):
                with self.assertRaises(users.UserError) as x:
                    m._write(t, sc, **kw)
                self.assertEqual(x.exception.msg.key, "sys.gate_failed")
        t.restart.assert_called_once_with()                                 # второй раз не пробовать
        m._put_back.assert_called_once()


# ---------------------------------------------------------------------------------------- Я1б.05: пересылка пакетов выключена
class ForwardingTest(PassCase):
    def test_the_file(self):
        p = os.path.join(self.dir(), "ip_forward")
        for was, got, now in (("1\n", None, "1\n"), ("0\n", "", "1"), ("2\n", None, "2\n")):
            with open(p, "w") as f:
                f.write(was)
            self.assertEqual(hostnet.forwarding(p), got)
            with open(p) as f:
                self.assertEqual(f.read(), now)
        self.assertIsNone(hostnet.forwarding(p + ".no"))
        with open(p, "w") as f:
            f.write("0")
        real = open
        with mock.patch("builtins.open", side_effect=lambda f, mode="r", **kw: real(f, mode, **kw) if mode == "r" else (_ for _ in ()).throw(OSError(30, "Read-only file system"))):
            self.assertIn("Read-only", hostnet.forwarding(p))

    def test_back_in_the_next_pass_and_said_once(self):
        self.real("_watch_forwarding")
        now = [None]
        self.patch(hostnet, "forwarding", lambda: now[0])
        for t in (tr.FakeRouter(tr.FakeSrv()), self.t):                     # в обоих режимах: пересылает хост
            self.e.events.clear()
            seen = []
            for x in (None, "", None, None, "", "ro", "ro", None, "ro"):
                now[0] = x
                self.o.go(t)
                seen.append((self.o.said().count("ev.forward_back"), self.o.said().count("ev.forward_off")))
            self.assertEqual(seen, [(0, 0), (1, 0), (1, 0), (1, 0), (2, 0), (2, 1), (2, 1), (2, 1), (2, 2)])

    def test_not_possible_is_not_green(self):
        """Включить нельзя — ни один сервер не «работает»: шапка, вкладка и бот берут ответ у servers_now."""
        self.real("_watch_forwarding")
        self.patch(hostnet, "forwarding", lambda: "Read-only file system")
        self.o.go(self.t)
        e = self.e
        e._srv_up, e._wg_fail, e._wg_down = True, None, None
        self.assertEqual({p: x for p, x in e.servers_now(self.t, e.store.snapshot()).items() if x != "off"}, {"awg": "down", "wg": "down"})
        self.patch(hostnet, "forwarding", lambda: None)
        self.o.go()
        e._srv_up = True
        self.assertEqual(e.servers_now(self.t, e.store.snapshot())["awg"], "on")

    def test_nobody_to_forward_for(self):
        """Все протоколы выключены (новая установка) — чужую настройку не трогать."""
        self.real("_watch_forwarding")
        f = self.patch(hostnet, "forwarding", mock.Mock(return_value=""))
        self.e.store.mutate(lambda st: (st["settings"].update(awg_on=False), st["settings"]["wg"].update(on=False),
                                        st["settings"].setdefault("socks", {}).update(on=False)))
        self.assertFalse(any(protos.is_on(self.e.store.snapshot(), p) for p in protos.PROTOS))
        self.o.go(self.t)
        f.assert_not_called()


# ------------------------------------------------------------------------------- чужие скрипты и iptables: Я1б.13, 15, Я14.07
class FakeIptables(Quiet):
    """iptables с памятью (файл rules): -C — код 1, когда правила нет; -A, -I, -D — как настоящая. ip — для адреса WAN."""

    def setUp(self):
        super().setUp()
        d = self.dir()
        self.rules, b = os.path.join(d, "rules"), os.path.join(d, "bin")
        os.makedirs(b)
        open(self.rules, "w").close()
        with open(os.path.join(b, "iptables"), "w") as f:
            f.write(f"""#!{sys.executable}
import re, sys
a = " ".join(sys.argv[1:])
m = re.fullmatch(r"(.*?)-([ACDI]) (\\S+)( \\d+)?(.*)", a)
if not m or "-j" not in a: sys.exit(2)
line, op = m.group(1) + m.group(3) + m.group(5), m.group(2)
have = open("{self.rules}").read().splitlines()
if op in "CD" and line not in have: sys.exit(1)
if op == "D": have.remove(line)
if op in "AI": have.append(line)
if op != "C": open("{self.rules}", "w").write("".join(x + "\\n" for x in have))
""")
        for n, text in (("ip", "echo 'default via 192.0.2.1 dev eth0'"), ("logger", "cat >/dev/null"),
                        ("sysctl", ":")):                                   # PostUp панели включает пересылку — не на машине тестов
            with open(os.path.join(b, n), "w") as f:
                f.write(f"#!/bin/sh\n{text}\n")
        for n in os.listdir(b):
            os.chmod(os.path.join(b, n), 0o755)
        self.env = {**os.environ, "PATH": f"{b}:{os.environ['PATH']}"}

    def native(self, cmd, check=True, timeout=30, **kw):
        return subprocess.run(cmd, capture_output=True, text=True, env=self.env, timeout=timeout)

    def have(self):
        with open(self.rules) as f:
            return f.read().splitlines()

    def flush(self):
        open(self.rules, "w").close()

    def server(self, *ups):
        """Сервер на хосте с такими PostUp, запущенный: awg-quick выполнил каждую строку."""
        text = "[Interface]\nAddress = 10.8.1.1/24\n" + "".join(f"PostUp = {u}\n" for u in ups)
        for u in ups:
            self.native(["bash", "-c", u.replace("%i", "awg0")])
        t = mock.Mock(iface="awg0", conf_path="x", kind="host")
        t.read_file.return_value, t.native = text, self.native
        return t


class OwnHooksTest(FakeIptables):
    NAT = awgserver.nat_hooks("10.8.1.0/24")[0]
    TWO = "iptables -A FORWARD -s 10.9.0.0/24 -j ACCEPT; iptables -A FORWARD -d 10.9.0.0/24 -j ACCEPT"
    OWN = {"brackets": f"({TWO})", "brackets | logger": f"({TWO}) 2>&1 | logger", "braces": f"{{ {TWO}; }}", "nested": f"( ( {TWO} ) && true ) || true",
           "| logger": "iptables -A FORWARD -s 10.9.0.0/24 -j ACCEPT 2>&1 | logger; iptables -A FORWARD -d 10.9.0.0/24 -j ACCEPT 2>&1 | logger",
           "plain": TWO}

    def test_all_come_back_after_a_flush(self):
        """Чужой `iptables -F`: возвращаются и строки панели, и свои — как бы человек их ни записал и где бы они ни стояли."""
        for name, own in self.OWN.items():
            for ups in ((own, self.NAT), (self.NAT, own)):
                with self.subTest(name, own_first=ups[0] is own):
                    self.flush()
                    t = self.server(*ups)
                    want = self.have()
                    self.assertEqual(len(want), 5, want)
                    self.flush()
                    e = mock.Mock()
                    Engine._host_nat_back(e, t)
                    self.assertEqual(sorted(self.have()), sorted(want))
                    self.assertEqual(e.event.call_args.args[1].p, {"n": 5})
                    e.event.reset_mock()
                    Engine._host_nat_back(e, t)                             # всё на месте — ничего, и второго набора нет
                    self.assertEqual(sorted(self.have()), sorted(want))
                    e.event.assert_not_called()

    def test_a_line_nobody_understands_stops_only_itself(self):
        odd = "iptables -A FORWARD -s 10.9.0.0/24 -j ACCEPT -m comment --comment 'it"
        t = self.server(self.NAT)
        want = self.have()
        with mock.patch.object(awgserver, "hook_rules", side_effect=lambda sc, i, real=awgserver.hook_rules: [(odd, odd.replace("-A", "-C")), *real(sc, i)]):
            self.flush()
            Engine._host_nat_back(mock.Mock(), t)
            self.assertEqual(self.have(), want)
            system._drop_rules(self.native, awgserver.hook_rules(awgserver.parse(t.read_file("x")), "awg0"))
            self.assertEqual(self.have(), [])

    def test_all_go_when_the_server_goes(self):
        """Сервер погиб или его выключили без PostDown: уходят все его строки, сколько бы наборов ни накопилось, — и за доли секунды: с
        `| logger` проверка всегда отвечала «есть», и сервер было ни поднять, ни включить (Я14.07)."""
        for name, own in self.OWN.items():
            with self.subTest(name):
                self.flush()
                t = self.server(own, self.NAT)
                self.server(own, self.NAT)
                self.native(["bash", "-c", "iptables -A FORWARD -i br0 -j ACCEPT"])
                self.assertEqual(len(self.have()), 11)
                at = time.monotonic()
                system._drop_rules(self.native, awgserver.hook_rules(awgserver.parse(t.read_file("x")), "awg0"))
                self.assertEqual(self.have(), ["FORWARD -i br0 -j ACCEPT"])     # чужое — на месте
                self.assertLess(time.monotonic() - at, 12)

    def test_a_check_that_always_says_yes(self):
        """Проверка, которая отвечает «есть» всегда, — не вечный цикл: предел, а не срок."""
        n = os.path.join(self.dir(), "n")
        with mock.patch.object(system, "DROP_MAX", 5):
            system._drop_rules(self.native, [("", f"echo x >>{n}; true iptables -C FORWARD")])
        with open(n) as f:
            self.assertEqual(len(f.readlines()), 10)                        # пять раз «есть ли» и пять — «убрать»

    def test_no_answer_does_not_hold_the_server(self):
        """iptables не ответила за срок — правила остались, а сервер запускается и останавливается: раньше отказ шёл наружу."""
        def slow(cmd, **kw):
            if cmd[0] == "bash":
                raise subprocess.TimeoutExpired(cmd, 15)
            calls.append(cmd[:2])
            return subprocess.CompletedProcess(cmd, 1 if cmd[0] == "ip" else 0, "", "")
        calls = []
        t = system.HostTarget("awg0")
        t.native, t.read_file = slow, lambda p: f"[Interface]\nPostUp = {self.NAT}\n"
        t.restart()
        self.assertIn(["systemctl", "restart"], calls)

    def test_parts(self):
        """Границы: скобки вокруг команд — граница, скобки внутри $( … ) и кавычек — нет."""
        P = awgserver._shell_parts
        self.assertEqual(P("(a; b) 2>&1 | logger; c"), ["a", "b", "2>&1 | logger", "c"])
        self.assertEqual(P("a $(b (c); d) e && f"), ["a $(b (c); d) e", "f"])
        self.assertEqual(P("a $((1+2)) b; c"), ["a $((1+2)) b", "c"])
        self.assertEqual(P("a '(b; c)' \"d)\"; e"), ["a '(b; c)' \"d)\"", "e"])
        up = self.NAT.replace("%i", "awg0")
        self.assertEqual(len(awgserver.hook_rules(awgserver.parse(f"[Interface]\nPostUp = {up}\n"), "awg0")), 3)       # строки самой панели


class InputRulesBackTest(FakeIptables):
    """Я1б.13: `iptables -F` стёр и разрешения INPUT; пока файрвола нет, этого не видно, а включили ufw — у всех нет имён сайтов."""

    def engine(self, sni=True, dns=True, sox=True):
        e = Engine.__new__(Engine)
        e.event = mock.Mock()
        e.sni, e.dns, e.sox = (object() if x else None for x in (sni, dns, sox))
        e._nat_watch_at = 0.0
        t = ya1.FakeHost()
        t.wg = t.wg_net = None
        t.native, t.is_up = self.native, lambda: False
        return e, t

    def test_back_within_a_minute(self):
        self.patch(config, "DRY_RUN", False)
        e, t = self.engine()
        e._input_rules_follow(t)
        want = sorted(self.have())
        self.assertEqual([re.search(r"--dport (\d+)|--mark", x).group(1) for x in want if "awg0" in x].count("53"), 2)
        self.assertEqual(len(want), 4)                                      # посредник, DNS по UDP и TCP, программа выходов
        self.flush()
        e._input_rules_follow(t)
        self.assertEqual(self.have(), [])                                   # набор интерфейсов тот же — сам проход их не вернёт
        e._host_nat_watch(t)
        self.assertEqual(sorted(self.have()), want)
        self.assertEqual([(c.args[1].key, c.args[1].p) for c in e.event.call_args_list], [("ev.host_nat_back", {"n": 4})])
        e._nat_watch_at = 0.0
        e._host_nat_watch(t)                                                # на месте — ни второго набора, ни события
        self.assertEqual((sorted(self.have()), e.event.call_count), (want, 1))

    def test_only_what_runs(self):
        self.patch(config, "DRY_RUN", False)
        e, t = self.engine(sni=False, sox=False)
        e._host_nat_watch(t)
        self.assertEqual(len(self.have()), 2)
        self.flush()
        e, t = self.engine(dns=False, sox=False)
        e._host_nat_watch(t)
        self.assertIn(str(config.SNI_PROXY_PORT), self.have()[0])
        self.assertEqual(len(self.have()), 1)


# ------------------------------------------------------------------------------------------------ Я1б.08: вопрос перед обновлением
class UpdateQuestionTest(unittest.TestCase):
    """«Вернуть всё напрямую» открывает интернет и тем, кому стоит «Блокировать», — сказать до обновления, и только когда такие есть."""

    def ask(self, on_stop, effective, enabled=True, lang="ru", **settings):
        s = s32e.st([s32e.row("Ka", "Анна"), s32e.row("Kb", "Борис")])
        s["clients"][1].update(effective=effective, enabled=enabled)
        s["settings"].update(on_stop=on_stop, **settings)
        s["version"] = {"current": "1.26.0", "latest": "1.27.0", "available": True}
        return page('''const b = document.createElement("div"); b.innerHTML = '<button data-update>x</button>'; document.body.append(b);
          bindUpdate(); $("[data-update]").click(); await wait(5); return $(".ask-text").textContent;''', s, lang=lang, tab="system")

    def test_said_only_when_needed(self):
        word = "Клиенты с «Блокировать» на это время получат интернет."
        self.assertTrue(self.ask("restore", "block").endswith("(«Когда панель останавливают»). " + word))
        self.assertIn(word, self.ask("restore", "block", panel_dns=True))
        for args in (("restore", "direct"), ("keep", "block")):
            self.assertNotIn(word, self.ask(*args))
        self.assertNotIn(word, self.ask("restore", "block", enabled=False))    # отключённому сервер не отвечает и без панели

    def test_every_language(self):
        for lang, word in (("en", "“Block”"), ("zh", "「阻止」"), ("fa", "«مسدود»")):
            self.assertGreaterEqual(self.ask("restore", "block", lang=lang).count(word), 1, lang)


if __name__ == "__main__":
    unittest.main()

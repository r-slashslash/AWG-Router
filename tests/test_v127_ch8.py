"""1.27.0, решения Ч, часть 8: копии, VPN на хосте, адреса.

1. Восстановление из копии: порт AmneziaWG из копии — и у выключенного, и у своего контейнера (Ч6.05), что он другой — словами в
   окне (Ч5.03); оборвалось или не хватило места посреди — сказано, что копия восстановлена не полностью (Ч2а4.02, Ч6.18);
   выключатель, записанный в копии не так, — отказ (Ч2а4.01).
2. Состояние: взята прежняя копия повреждённого state.json — сказано один раз (Ч2а3.01); «1.26.0 и снова вперёд» настройки
   AmneziaWG в WireGuard второй раз не копирует (Ч2б.02).
3. Режим хоста: служба сервера не останавливается — сервер снимает панель за 10 с (Ч2а5.03, Ч2а5.04); «включён» — только когда
   поднялся (Ч2а3.04).
4. Свой адрес клиента — из адресов его протокола (Ч5.01), имя в вопросах — нынешнее (Ч5.02).

Каждая защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне репозитория)."""
import copy
import errno
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import awgserver, config, notify, panel, protos, routernet, system, tgbot, uitext, wginput  # noqa: E402
from app.api import addrs, backup, clients, state  # noqa: E402
from app.engine import Engine  # noqa: E402
from app.i18n import Msg, msg_of, to_json  # noqa: E402
from app.store import Store  # noqa: E402
from app.users import UserError  # noqa: E402
from app.web import HTTPError  # noqa: E402

import test_v127_awgoff as ta  # noqa: E402
import test_v127_awgoff2 as ta2  # noqa: E402
import test_v127_backup as tb  # noqa: E402
import test_v127_p4 as p4  # noqa: E402
import test_v127_router as tr  # noqa: E402
import test_v127_texts as tt  # noqa: E402
import test_v127_wg3c as wc  # noqa: E402
from test_v125_fix import _fn  # noqa: E402

LANGS = ("ru", "en", "zh", "fa")
NAME = ta.NAME
UNIT = "awg-quick@awg0"


def cp(out="", rc=0, err=""):
    return subprocess.CompletedProcess([], rc, out, err)


# ================================================================================================= служба на хосте
class Host:
    """Хост для unit_off: служба и её интерфейс. hang — остановка висит; refuse — systemctl отказал; gone — интерфейс ушёл сам, хотя
    остановка ещё идёт; stuck — интерфейс не убрать ничем."""

    def __init__(self, up=True, state="active", hang=False, refuse=False, gone=False, stuck=False, quick_works=True):
        self.up, self.state, self.hang, self.refuse, self.gone, self.stuck = up, state, hang, refuse, gone, stuck
        self.quick_works, self.enabled, self.log, self.waits = quick_works, True, [], []

    def __call__(self, cmd, **kw):
        self.log.append(list(cmd))
        self.waits.append(kw.get("timeout"))
        if cmd[:2] == ["systemctl", "is-active"]:
            return cp(self.state + "\n", 0 if self.state == "active" else 3)
        if cmd[:2] == ["systemctl", "is-enabled"]:
            return cp("enabled\n" if self.enabled else "disabled\n")
        if cmd[:3] == ["systemctl", "disable", "--now"]:
            if self.refuse:
                return cp(rc=1, err="Access denied")
            self.enabled = False
            if self.hang:
                self.state, self.up = "deactivating", self.up and not self.gone
                raise subprocess.TimeoutExpired(["nsenter", "-t", "1", "-m", "--", *cmd], kw["timeout"])
            if self.state in ("active", "activating"):
                self.state, self.up = "inactive", self.stuck
        if cmd[:3] == ["systemctl", "enable", "--now"]:
            self.state, self.up, self.enabled = "active", True, True
        if cmd[:2] == ["systemctl", "kill"]:
            self.state = "failed"
        if cmd[:3] == ["ip", "link", "show"]:
            return cp(rc=0 if self.up else 1)
        if cmd[:3] == ["ip", "link", "del"] or cmd[1:2] == ["down"] and self.quick_works:
            self.up = self.up and self.stuck
        if cmd[0] == "rm":
            self.enabled = False
        return cp()

    def has(self, *head):
        return [c for c in self.log if c[:len(head)] == list(head)]

    def drops(self):
        return [c for c in self.log if c[0] == "bash" and " -D " in c[2]]


SC = awgserver.parse(ta2.HOST_CONF)


class UnitOffTest(unittest.TestCase):
    def off(self, h, **kw):
        return system.unit_off(h, UNIT, "awg0", SC, **kw)

    def test_stopped_by_systemd(self):
        h = Host()
        self.assertTrue(self.off(h, quick="awg-quick"))
        self.assertEqual([c for c in h.log if c not in h.drops()], [["systemctl", "disable", "--now", UNIT], ["ip", "link", "show", "awg0"]])

    def test_hung_stop_is_finished_by_the_panel(self):
        """Ч2а5.03: остановка висит — интерфейс прочь, за ним правила его PostUp, висящая остановка прервана."""
        h = Host(hang=True)
        self.assertFalse(self.off(h, quick="awg-quick"))
        self.assertFalse(h.up)
        self.assertEqual(h.waits[0], system.UNIT_STOP_SECS)
        self.assertLessEqual(system.UNIT_STOP_SECS, 10)                  # Ч2а5.04: ответ выключателя — меньше 15 с
        self.assertEqual(h.has("awg-quick"), [])                        # второй раз ждать ту же wg-quick down незачем
        order = [h.log.index(h.has("ip", "link", "del")[0]), h.log.index(h.drops()[0]), h.log.index(h.has("systemctl", "kill")[0])]
        self.assertEqual(order, sorted(order))
        self.assertIn("iptables -t nat -D POSTROUTING -s 10.8.1.0/24 -o eth0 -j MASQUERADE", h.drops()[0][2])

    def test_own_postdown_is_left_to_finish(self):
        h = Host(hang=True, gone=True)
        self.assertFalse(self.off(h, quick="awg-quick"))
        self.assertEqual((h.has("systemctl", "kill"), h.drops(), h.has("ip", "link", "del")), ([], [], []))

    def test_refused(self):
        h = Host(refuse=True)
        self.assertFalse(self.off(h, quick="awg-quick"))
        self.assertFalse(h.up or h.enabled)                             # и после перезагрузки не встанет
        self.assertEqual(h.has("rm"), [["rm", "-f", f"/etc/systemd/system/multi-user.target.wants/{UNIT}.service"]])
        self.assertEqual(len(h.has("awg-quick", "down", "awg0")), 1)    # PostDown человека выполнится

    def test_failed_service_with_its_interface_up(self):
        """Служба уже «failed»: systemctl отвечает успехом, а wg-quick down не выполнял никто."""
        h = Host(state="failed", quick_works=False)
        self.assertFalse(self.off(h, quick="awg-quick"))
        self.assertFalse(h.up)
        self.assertTrue(h.drops())

    def test_interface_that_stays_is_an_error(self):
        h = Host(stuck=True)
        with self.assertRaises(system.SysError) as cm:
            self.off(h)
        self.assertEqual(cm.exception.msg.key, "sys.unit_stays")

    @unittest.skipUnless(shutil.which("bash"), "needs bash")
    def test_every_copy_of_a_rule_goes(self):
        """Правила PostUp — по факту и сколько бы их ни было: настоящая оболочка, iptables — подделка с памятью."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        rules = os.path.join(d, "rules")
        mine = ["FORWARD -i awg0 -j ACCEPT", "-t nat POSTROUTING -s 10.8.1.0/24 -o eth0 -j MASQUERADE"]
        with open(rules, "w") as f:
            f.write("\n".join([mine[0], mine[0], mine[1], "FORWARD -i docker0 -j ACCEPT"]) + "\n")
        with open(os.path.join(d, "iptables"), "w") as f:
            f.write('#!/bin/bash\nt=""; [ "$1" = -t ] && { t="-t $2 "; shift 2; }\nop="$1"; shift; r="$t$*"; F="$RULES"\n'
                    'grep -qxF -- "$r" "$F" || exit 1\n[ "$op" = -D ] || exit 0\n'
                    'awk -v r="$r" \'!d && $0 == r {d = 1; next} {print}\' "$F" >"$F.n" && mv "$F.n" "$F"\n')
        os.chmod(os.path.join(d, "iptables"), 0o755)
        env = {**os.environ, "PATH": d + ":" + os.environ["PATH"], "RULES": rules}
        sc = awgserver.parse("[Interface]\nPostUp = iptables -I FORWARD -i %i -j ACCEPT; iptables -t nat -A POSTROUTING -s 10.8.1.0/24 "
                             "-o eth0 -j MASQUERADE; true\n")
        system._drop_rules(lambda cmd, **kw: subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=10),
                           awgserver.hook_rules(sc, "awg0"))
        self.assertEqual(tb.rd(rules), "FORWARD -i docker0 -j ACCEPT\n")

    def test_words_of_a_command_without_an_answer(self):
        e = subprocess.TimeoutExpired(["nsenter", "-t", "1", "-m", "-u", "--", "systemctl", "restart", UNIT], 60)
        self.assertEqual(msg_of(e), f"systemctl restart {UNIT}: no answer in 60 s")


class SwitchHostTest(ta.TmpData):
    """Выключатель AmneziaWG в режиме хоста: запись — первой; зависшая служба — не дольше срока, второй проход её не трогает."""

    def target(self, h):
        t = system.HostTarget("awg0")
        t.exists, t.native = True, h
        t.read_file = lambda p: ta2.HOST_CONF
        return t

    def test_hung(self):
        h = Host(hang=True)
        t = self.target(h)
        self.assertTrue(system.awg_switch_off_host(t))                  # «выключен» — правда: интерфейса нет
        self.assertEqual(system.awg_off_load()["mode"], "host")
        self.assertTrue(h.drops())                                      # правила — из конфига сервера
        h.state = "deactivating"                                        # прервать не вышло: systemd ещё ждёт
        n = len(h.has("systemctl", "disable"))
        self.assertFalse(system.awg_switch_off_host(t))
        self.assertEqual(len(h.has("systemctl", "disable")), n)

    def test_refusing_systemd_is_not_said_every_pass(self):
        h = Host(refuse=True)
        t = self.target(h)
        self.assertTrue(system.awg_switch_off_host(t))
        self.assertFalse(system.awg_switch_off_host(t))

    def on(self, h, held=(), conf=None):
        t = self.target(h)
        if conf is not None:
            t.read_file = lambda p: conf
        system.awg_off_save({"mode": "host", "unit": UNIT})
        with mock.patch.object(system.time, "sleep"), mock.patch.object(system, "udp_held", return_value=set(held)):
            return system.awg_switch_on_host(t)

    def test_on_only_when_it_is_up(self):
        """Ч2а3.04: служба «запущена», а интерфейса нет (порт занят) — не «включён»: ошибка с причиной, запись остаётся, служба
        остановлена — следующая попытка начнёт заново."""
        h = Host(up=False, state="inactive")
        h.stuck = True
        real = h.__call__
        dead = lambda cmd, **kw: cp(rc=1) if cmd[:3] == ["ip", "link", "show"] else real(cmd, **kw)  # noqa: E731
        with mock.patch.object(system.time, "monotonic", side_effect=iter(range(0, 10000, 3))), \
                self.assertRaises(system.SysError) as cm:
            self.on(dead, held={51820})
        self.assertEqual((cm.exception.msg.key, cm.exception.msg.p), ("srv.port_busy", {"port": 51820}))
        self.assertEqual(system.awg_off_load()["mode"], "host")
        self.assertEqual(h.has("systemctl", "stop"), [["systemctl", "stop", "--no-block", UNIT]])
        with mock.patch.object(system.time, "monotonic", side_effect=iter(range(0, 10000, 3))), \
                self.assertRaises(system.SysError) as cm:
            self.on(dead)
        self.assertEqual(cm.exception.msg.key, "sys.unit_not_up")

    def test_on(self):
        h = Host(up=False, state="inactive")
        self.assertTrue(self.on(h))
        self.assertEqual(system.awg_off_load(), {})

    def test_on_after_a_stop_that_left_the_interface(self):
        h = Host(up=True, state="failed")
        self.assertTrue(self.on(h))
        self.assertLess(h.log.index(h.has("ip", "link", "del")[0]), h.log.index(h.has("systemctl", "enable")[0]))
        self.assertTrue(h.drops())                                      # PostUp поставит их заново — не вторым разом

    def test_on_does_not_wait_for_a_stop_that_goes_on(self):
        h = Host(up=False, state="deactivating")
        with self.assertRaises(system.SysError) as cm:
            self.on(h)
        self.assertEqual(cm.exception.msg.key, "sys.unit_stopping")
        self.assertEqual(h.has("systemctl", "enable"), [])
        self.assertEqual(system.awg_off_load()["mode"], "host")


class WgHostTest(unittest.TestCase):
    """Служба WireGuard на хосте: выключатель, удаление и откат, запуск — решает интерфейс."""

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        hd = os.path.join(self.root, "wg")
        os.makedirs(hd)
        up, down = awgserver.nat_hooks("10.8.2.0/24")
        with open(os.path.join(hd, "awgw0.conf"), "w") as f:
            f.write(f"[Interface]\nPrivateKey = {tb.key()}\nAddress = 10.8.2.1/24\nListenPort = 4242\nPostUp = {up}\nPostDown = {down}\n")
        self.unit = self.root + system.WG_UNIT_PATH
        os.makedirs(os.path.dirname(self.unit))
        open(self.unit, "w").close()
        for p in (mock.patch.object(config, "HOST_ROOT", self.root), mock.patch.object(config, "WG_HOST_DIR", "/wg"),
                  mock.patch.object(system, "open_firewall_udp")):
            p.start()
            self.addCleanup(p.stop)

    def host(self, **kw):
        h = Host(**kw)
        for p in (mock.patch.object(wginput, "_host", side_effect=h), mock.patch.object(system.WgHostTarget, "native", lambda s, cmd, **k: h(cmd, **k))):
            p.start()
            self.addCleanup(p.stop)
        return h

    def test_hung_switch(self):
        h = self.host(hang=True)
        self.assertTrue(wginput.stop_host())
        self.assertFalse(h.up)
        self.assertIn("-s 10.8.2.0/24", h.drops()[0][2])
        self.assertFalse(wginput.stop_host())                           # второй проход — ничего

    def test_interface_of_a_stopped_service(self):
        h = self.host(state="failed")
        h.enabled = False
        self.assertTrue(wginput.stop_host())                            # раньше: «нечего делать», awgw0 поднят дальше
        self.assertFalse(h.up)

    def test_remove(self):
        """«Убрать всё» и откат после зависшей остановки: ни интерфейса, ни правил NAT, файл службы прочь."""
        h = self.host(state="failed")
        self.assertIn("is removed", wginput.remove_host()[0])
        self.assertFalse(h.up or os.path.exists(self.unit))
        self.assertIn("MASQUERADE", h.drops()[0][2])

    def test_remove_without_the_unit_file(self):
        os.unlink(self.unit)
        h = self.host(state="inactive")
        self.assertIn("awgw0", wginput.remove_host()[0])
        self.assertFalse(h.up)
        self.assertEqual(wginput.remove_host(), [])

    def test_start_clears_what_was_left(self):
        h = self.host(state="failed")
        wginput.start_host(system.WgHostTarget("/wg"))
        self.assertLess(h.log.index(h.has("ip", "link", "del")[0]), h.log.index(h.has("systemctl", "enable")[0]))
        self.assertTrue(h.up)

    def test_not_stopped_is_an_error_of_the_switch(self):
        """Выключатель WireGuard: не выключился — ошибка у него и «не выключился» в журнале, а не «выключен» и «не работает»."""
        e = tr.eng()
        e.lock, e.trigger, e.wg_on = mock.MagicMock(), mock.Mock(), lambda st: st["settings"].get("wg", {}).get("on", True)
        e._off_files = mock.Mock()
        e.store = Store(os.path.join(self.root, "state.json"))
        e.target = system.HostTarget("awg0")
        from app.users import ServerManager
        m = ServerManager(e)
        self.host(stuck=True)
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(m, "wg_view", return_value={}), \
                self.assertRaises(UserError) as cm:
            m.update_wg({"on": False})
        self.assertEqual(cm.exception.msg.key, "ev.wg_off_failed")
        self.assertEqual(cm.exception.msg.p["error"].key, "sys.unit_stays")
        self.assertEqual([c[0][1].key for c in e.event.call_args_list], ["ev.wg_off_failed"])
        self.assertIs(e.store.state["settings"]["wg"]["on"], False)
        self.host(up=False, state="inactive")
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(m, "wg_view", return_value={}):
            m.update_wg({"on": True})
            m.update_wg({"on": False})                                  # прошлая причина не повторяется


@unittest.skipUnless(shutil.which("bash") and shutil.which("timeout"), "needs bash and timeout")
class InstallerUnitOffTest(wc.Base):
    """host_unit_off установщика: служба не останавливается или уже «failed» — интерфейс и правила прочь."""

    def setUp(self):
        super().setUp()
        self.rules = os.path.join(self.tmp, "rules")
        up, down = awgserver.nat_hooks("10.8.2.0/24")
        with open(os.path.join(self.wgd, "awgw0.conf"), "w") as f:
            f.write(f"[Interface]\nAddress = 10.8.2.1/24\nPostUp = {up}\nPostDown = {down}\n")
        self.keep = ["-P FORWARD DROP", "-A FORWARD -i docker0 -j ACCEPT", "-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE"]
        with open(self.rules, "w") as f:
            f.write("\n".join([*self.keep, "-A FORWARD -o awgw0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
                               "-A FORWARD -i awgw0 -j ACCEPT", "-A FORWARD -i awgw0 -j ACCEPT",
                               "-A POSTROUTING -s 10.8.2.0/24 -o eth0 -j MASQUERADE"]) + "\n")
        fakes = {
            "iptables": '#!/bin/bash\n[ "$1" = -t ] && shift 2\nop="$1"; shift\ncase "$op" in -S) grep -E -- "^-[AP] $1" "$RULES" ;;\n'
                        '-D) awk -v r="-A $*" \'!d && $0 == r {d = 1; next} {print}\' "$RULES" >"$RULES.n" && mv "$RULES.n" "$RULES" ;; esac\n',
            "ip": '#!/bin/bash\necho "ip $*" >>"$DOCKER_LOG"\ncase "$*" in "link show"*) [ ! -e "$RULES.gone" ] ;; '
                  '"link del"*) touch "$RULES.gone" ;; esac\n',
            "timeout": f'#!/bin/bash\nshift\nexec {shutil.which("timeout")} 1 "$@"\n',
            "systemctl": '#!/bin/bash\necho "systemctl $*" >>"$DOCKER_LOG"\n[ -z "${HANG:-}" ] || exec sleep 20\nexit 0\n'}
        for n, text in fakes.items():
            with open(os.path.join(self.tmp, "bin", n), "w") as f:
                f.write(text)
            os.chmod(os.path.join(self.tmp, "bin", n), 0o755)
        self.env["RULES"] = self.rules

    def down(self, **env):
        return self.run_sh(f'DIR="{self.tmp}" WG_DATA="{self.wgd}"\n' + 'warn() { echo "WARN $1"; }\n' + wc.sh_fn("host_unit_off")
                           + wc.sh_fn("wg_host_down") + 'wg_host_down; echo "rc=$?"\n', **env)

    def test_hung(self):
        open(self.unit, "w").close()
        t = time.monotonic()
        r, ls = self.down(HANG="1")
        self.assertLess(time.monotonic() - t, 10)
        self.assertIn("rc=1", r.stdout)
        self.assertIn("could not be stopped", r.stdout)
        self.assertIn("ip link del awgw0", ls)
        self.assertEqual(tb.rd(self.rules).splitlines(), self.keep)
        self.assertFalse(os.path.lexists(self.wants))

    def test_failed_service(self):
        open(self.unit, "w").close()
        r, ls = self.down()
        self.assertIn("rc=0", r.stdout)
        self.assertIn("ip link del awgw0", ls)
        self.assertEqual(tb.rd(self.rules).splitlines(), self.keep)
        self.assertFalse(os.path.exists(self.unit))

    def test_gone_with_the_service(self):
        open(self.unit, "w").close()
        open(self.rules + ".gone", "w").close()
        _, ls = self.down()
        self.assertNotIn("ip link del awgw0", ls)

    def test_bounded(self):
        sh = wc.sh_fn("host_unit_off")
        self.assertIn("t=(timeout 15)", sh)
        src = p4.read("install.sh")
        # в остальных местах — только слова человеку
        self.assertEqual([x.strip()[:4] for x in src.splitlines() if "systemctl disable --now" in x and "host_unit_off" not in x], ["else", "die ", "warn"])
        self.assertEqual([x for x in src.splitlines() if "systemctl stop" in x and not x.lstrip().startswith("#")],
                         [x for x in sh.splitlines() if "systemctl stop" in x])      # прежний сервер хоста — тоже только через неё (Ш1.12)


# ================================================================================================= state.json
class DamagedStateTest(unittest.TestCase):
    """Ч2а3.01: state.json не прочитался, взята прежняя копия — человеку об этом один раз."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.p = os.path.join(self.d, "state.json")
        s = Store(self.p)
        s.mutate(lambda st: st["settings"].update(socks={"on": True}))
        s.mutate(lambda st: st["settings"]["socks"].update(on=False))
        with open(self.p, "w") as f:
            f.write('{"version": 1, "set')

    def told(self, store):
        e = Engine.__new__(Engine)
        e.store, e.event = store, mock.Mock()
        e.tell()
        return [(c[0][0], c[0][1].key) for c in e.event.call_args_list]

    def test_said_once(self):
        s = Store(self.p)
        self.assertIs(s.state["settings"]["socks"]["on"], True)          # последнее изменение пропало
        self.assertEqual(self.told(s), [("warn", "ev.state_damaged")])
        self.assertEqual(self.told(s), [])
        self.assertEqual(self.told(Store(self.p)), [])

    def test_a_module_of_the_installer_was_first(self):
        Store(self.p)                                                   # app.leave, app.movehost открыли состояние раньше панели
        self.assertEqual(self.told(Store(self.p)), [("warn", "ev.state_damaged")])

    def test_damaged_again(self):
        Store(self.p)                                                   # отметка «сказать» — уже и в прежней копии
        s = Store(self.p)
        s.mutate(lambda st: None)
        with open(self.p, "w") as f:
            f.write("")
        self.assertEqual(self.told(Store(self.p)), [("warn", "ev.state_damaged")])

    def test_healthy_says_nothing(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "state.json")
        self.assertEqual(self.told(Store(p)), [])
        self.assertEqual(self.told(Store(p)), [])

    def test_full_disk_does_not_stop_the_panel(self):
        """Файл мог испортиться от полного диска: запись «сказать» не удалась — панель всё равно запускается и говорит."""
        with mock.patch.object(Store, "_write", side_effect=OSError(errno.ENOSPC, "No space left on device")):
            s = Store(self.p)
            self.assertEqual(self.told(s), [("warn", "ev.state_damaged")])
            self.assertEqual(self.told(s), [])                          # этот запуск второй раз не повторяет

    def test_reaches_telegram(self):
        for k in ("ev.state_damaged", "ev.restore_cut"):
            kind, key = notify.ENGINE_EVENTS[k]
            self.assertEqual(kind, "server")
            for l in LANGS:
                self.assertTrue(notify.TEXTS[l][key], (l, key))
                self.assertIn(k, tt.dicts(p4.read("app", "static", "i18n.js"))[l])


class OnceCopiedTest(unittest.TestCase):
    """Ч2б.02: копия настроек AmneziaWG в WireGuard — один раз в жизни, и после возврата на 1.26.0."""

    AWG = {"shaping": {"down": 50, "up": 20}, "extra_hosts": ["vpn2.example.com"], "docker_visible": True}

    def test_by_the_block_in_the_source(self):
        st = {"settings": {**self.AWG, "wg": {"client_host": "203.0.113.5"}}, "upgraded": ["rule_names"]}
        self.assertTrue(Store.wg_settings_once(st))
        self.assertEqual(st["settings"]["wg"], {"client_host": "203.0.113.5"})
        self.assertIn("wg_settings", st["upgraded"])

    def test_backup_of_1260_is_copied(self):
        """Копия 1.26.0: блок WireGuard восстанавливаемому состоянию создаёт сама панель — смотреть надо в файл копии."""
        src = {"settings": dict(self.AWG), "upgraded": ["rule_names"]}
        st = {"settings": {**self.AWG, "wg": {"client_host": "203.0.113.5"}}, "upgraded": ["rule_names"]}
        Store.wg_settings_once(st, src)
        self.assertEqual(st["settings"]["wg"]["shaping"], {"down": 50, "up": 20})

    def test_forward_back_and_forward(self):
        """Настоящий 1.26.0 (AWGR_PREV_SRC, как PrevReleaseTest): вперёд, назад, вперёд на одном файле."""
        src = os.environ.get("AWGR_PREV_SRC")
        if not src:
            if os.environ.get("AWGR_TEST_PREV") == "1":
                self.fail("AWGR_PREV_SRC is not set: the previous release's code is needed")
            self.skipTest("AWGR_PREV_SRC: the previous release's code (git archive v<previous>)")
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "state.json")
        run = "import sys; sys.path.insert(0, sys.argv[1]); from app.store import Store; Store(sys.argv[2])"

        def prev():
            subprocess.run([sys.executable, "-c", run, src, p], check=True, capture_output=True, text=True, cwd=d, timeout=60,
                           env={**os.environ, "DATA_DIR": d, "PUBLIC_HOST": "203.0.113.5"})
        prev()
        with open(p) as f:
            st = json.load(f)
        st["settings"].update(self.AWG)
        with open(p, "w") as f:
            json.dump(st, f)
        with mock.patch.object(config, "PUBLIC_HOST", "203.0.113.5"):
            s = Store(p)
            self.assertEqual(s.state["settings"]["wg"]["shaping"], {"down": 50, "up": 20})
            s.mutate(lambda x: [x["settings"]["wg"].pop(k, None) for k in ("shaping", "extra_hosts")])
            prev()
            with open(p) as f:
                back = json.load(f)
            self.assertNotIn("wg_settings", back["upgraded"])            # 1.26.0 стёрла отметку, а блок оставила
            self.assertIn("wg", back["settings"])
            wg = Store(p).state["settings"]["wg"]
        self.assertNotIn("shaping", wg)
        self.assertNotIn("extra_hosts", wg)


# ================================================================================================= копия: поля
class BackupSwitchesTest(unittest.TestCase):
    """Ч2а4.01: выключатель и «видят друг друга» в копии — да, нет или отказ; молча «включён» — никогда."""

    BAD = ("false", "true", 0, 1, None, "", "0", [], {}, 0.0, "off")
    WHERE = {"settings.awg_on": lambda v: {"awg_on": v}, "settings.wg.on": lambda v: {"wg": {"on": v}},
             "settings.socks.on": lambda v: {"socks": {"on": v}}, "settings.client_to_client": lambda v: {"client_to_client": v}}

    def test_bad_value_is_refused_with_its_field(self):
        for field, put in self.WHERE.items():
            for v in self.BAD:
                with self.assertRaises(HTTPError, msg=(field, v)) as cm:
                    backup.clean_backup_state({"settings": put(v)})
                self.assertEqual((cm.exception.detail.key, cm.exception.detail.p), ("err.backup_field", {"field": field}), v)

    def test_yes_no_and_absent(self):
        for v in (True, False):
            s = backup.clean_backup_state({"settings": {"awg_on": v, "client_to_client": v, "wg": {"on": v}, "socks": {"on": v}}})
            self.assertEqual([protos.is_on(s, p) for p in protos.PROTOS], [v] * 3)
            self.assertIs(protos.c2c(s, "awg"), v)
        s = backup.clean_backup_state(tb.old_backup()["state"])          # копия 1.26.0 этих полей не знает
        self.assertEqual([protos.is_on(s, p) for p in protos.PROTOS], [True, True, False])
        self.assertIs(protos.c2c(s, "awg"), True)


# ================================================================================================= копия: порт AmneziaWG
def conf(port, key="k"):
    return awgserver.parse(f"[Interface]\nPrivateKey = {key}\nAddress = 10.8.1.1/24\nListenPort = {port}\n")


class PlanPortsTest(ta.TmpData):
    """Ч6.05: порт AmneziaWG из копии берётся, если он свободен и поставить его панель может; нет — об этом говорится."""

    def setUp(self):
        super().setUp()
        self.used, self.own = set(), "/proc/1/root/opt/awg-router/awg-server/data"
        for p in (mock.patch.object(wginput, "udp_ports_in_use", lambda *a: set(self.used)),
                  mock.patch.object(wginput, "read_conf", return_value=None),
                  mock.patch.object(backup, "_socks_port_now", return_value=None),
                  mock.patch.object(routernet, "input_dir", lambda n: self.own)):
            p.start()
            self.addCleanup(p.stop)

    def plan(self, t, want=47823, now=6505, wg=None):
        sc = conf(want)
        notes = backup._plan_ports(t, sc, conf(now), isinstance(t, system.AwgOff), wg, None)
        return sc.port, notes

    def off(self, kind="container", **kw):
        a = ta.off_files(self.tmp, base_kind=kind)
        for k, v in kw.items():
            setattr(a, k, v)
        return a

    def test_free_port_is_taken_everywhere(self):
        on = mock.Mock(kind="container", base_kind="container")
        on.name = NAME
        host = mock.Mock(kind="host", base_kind="host")
        for t in (on, host, self.off(), self.off("host"), self.off(missing=True), self.off(missing=True, hand=True)):
            self.assertEqual(self.plan(t), (47823, []), t)

    def test_busy_port_keeps_the_current_one(self):
        self.used = {47823}
        self.assertEqual(self.plan(self.off()), (6505, [("awg", 47823, 6505, False)]))

    def test_where_the_panel_cannot(self):
        """Контейнер, поставленный не панелью, и остановленный командой Docker: порт прежний — и строка об этом."""
        self.assertEqual(self.plan(self.off(hand=True)), (6505, [("awg", 47823, 6505, True)]))
        self.own = None
        on = mock.Mock(kind="container", base_kind="container")
        on.name = NAME
        for t in (on, self.off()):
            self.assertEqual(self.plan(t), (6505, [("awg", 47823, 6505, True)]))
            self.assertEqual(self.plan(t, want=6505), (6505, []))       # тот же порт — говорить не о чем

    def test_docker_silent_is_not_a_yes(self):
        with mock.patch.object(routernet, "input_dir", side_effect=system.SysError("no answer")):
            self.assertEqual(self.plan(self.off())[0], 6505)

    def test_switched_off_holds_its_port_until_it_is_on(self):
        """Прежний порт выключенного держит его контейнер: WireGuard из той же копии его не берёт."""
        wg = {"sc": conf(6505), "old": None}
        with mock.patch.object(wginput, "pick_port", return_value=7007):
            self.assertEqual(self.plan(self.off(), wg=wg), (47823, [("wg", 6505, 7007, False)]))
        system.awg_off_save({"mode": "container", "name": NAME, "own": True, "last": conf(6505).render()})
        wg = {"sc": conf(6505), "old": None}                            # порт уже меняли выключенному: держится тот, что в записи
        with mock.patch.object(wginput, "pick_port", return_value=7007):
            self.assertEqual(self.plan(self.off(), now=7000, wg=wg), (47823, [("wg", 6505, 7007, False)]))


class RestoreAwgTest(ta2.ApiBase):
    """Файлы сервера из копии и порт: включённый свой контейнер — тем же путём, что смена порта; выключенный — до включения."""

    KEY = "Z" * 43 + "="

    def restore(self, t, want=47823, now=51820, off=False, kind="container", notes=()):
        sc = conf(want, self.KEY)
        with mock.patch.object(backup, "engine", self.e):
            return backup._restore_awg(t, sc, {"clientsTable": "[]"}, kind, off, conf(now), want, list(notes))

    def live(self):
        t = mock.Mock(spec=system.ContainerTarget)
        t.conf_path, t.dir = "/opt/amnezia/awg/awg0.conf", "/opt/amnezia/awg"
        t.read_file.return_value = conf(51820).render()
        return t

    def test_notes_of_the_replaced_file(self):
        """Файл, который копия заменяет, подписан человеком: сперва копия рядом, потом запись (Я6а.13)."""
        t = self.live()
        self.restore(t)
        t.keep_copy.assert_not_called()
        t.read_file.return_value += "\n### Client Anna\n"
        t.keep_copy.return_value = "/opt/amnezia/awg/awg0.conf.before-1"
        self.restore(t)
        self.assertEqual([c[0] for c in t.method_calls if c[0] in ("keep_copy", "write_files")][-2:], ["keep_copy", "write_files"])
        t.keep_copy.assert_called_once_with(t.conf_path)

    def test_running_container_moves_to_the_port(self):
        t = self.live()
        self.assertEqual(self.restore(t), [])
        (files,), _ = t.write_files.call_args
        self.assertEqual([f[0] for f in files], ["/opt/amnezia/awg/awg0.conf", "/opt/amnezia/awg/clientsTable"])
        old, new, prev = t.change_port.call_args[0]
        self.assertEqual((old, new), (51820, 47823))
        prev = awgserver.parse(prev)                                    # не выйдет — сервер из копии на прежнем порту
        self.assertEqual((prev.port, prev.get("PrivateKey")), (51820, self.KEY))
        t.restart.assert_not_called()

    def test_same_port_only_restarts(self):
        t = self.live()
        self.restore(t, want=51820)
        t.change_port.assert_not_called()
        t.restart.assert_called_once_with()

    def test_port_that_did_not_come_up_is_said(self):
        t = self.live()
        t.change_port.side_effect = system.SysError("new port 47823: boom")
        self.assertEqual(self.restore(t), [("awg", 47823, 51820, False)])
        t.restart.assert_not_called()                                   # прежний контейнер уже перезапущен с этим конфигом
        t.change_port.side_effect = system.SysError(Msg("srv.port_mark", error="x"))
        self.assertEqual(self.restore(t), [("awg", 47823, 51820, False)])
        t.restart.assert_called_once_with()                             # смены не было — он ещё с прежним
        t.change_port.side_effect = system.SysError(Msg("sys.gate_failed", error="nft"))
        self.assertEqual(self.restore(t), [("awg", 47823, 51820, False)])
        self.assertEqual(t.restart.call_count, 2)                       # порт не закрылся (Я1б.12) — контейнер тоже не трогали

    def test_server_that_does_not_start_is_said_and_the_rest_goes_on(self):
        t = self.live()
        t.restart.side_effect = subprocess.TimeoutExpired(["systemctl"], 60)
        self.assertEqual(self.restore(t, want=51820), [])
        self.assertEqual([c[0][1].key for c in self.e.event.call_args_list], ["ev.server_start_failed"])

    def test_switched_off_waits_with_the_port(self):
        a = self.off()
        self.restore(a, off=True)
        self.assertEqual(ta2.conf_of(a).port, 47823)
        last = system.awg_off_last()
        self.assertEqual((last.port, last.get("PrivateKey")), (51820, self.KEY))       # ключ — копии, а не прежнего сервера
        # откат и удаление: сервер из копии — на порту, который публикует Docker
        with mock.patch.object(system, "awg_off_container", return_value=a):
            system.awg_off_pending_back()
        self.assertEqual((ta2.conf_of(a).port, ta2.conf_of(a).get("PrivateKey")), (51820, self.KEY))

    def test_switched_off_same_port_or_no_container(self):
        a = self.off()
        self.m.update_server({"port": 51821})                          # ждала правка прежнего сервера
        self.restore(a, want=51820, now=51821, off=True)
        self.assertIsNone(system.awg_off_last())
        a.missing = True
        self.restore(a, off=True)
        self.assertIsNone(system.awg_off_last())

    def test_port_changed_while_off_before(self):
        a = self.off()
        self.m.update_server({"port": 51821})                          # Docker публикует 51820, в конфиге уже 51821
        self.restore(a, now=51821, off=True)
        self.assertEqual(system.awg_off_last().port, 51820)

    def test_switching_on_makes_the_container_on_the_port(self):
        a = self.off()
        self.restore(a, off=True)
        info = {"State": {"Running": False}, "HostConfig": {"PortBindings": {"51820/udp": [{"HostPort": "51820"}]},
                                                            "RestartPolicy": {"Name": "no"}}}
        with mock.patch.object(system, "docker_get", return_value=info), mock.patch.object(system, "docker_api"), \
                mock.patch.object(system, "awg_off_container", return_value=a), mock.patch.object(system, "gate_open"), \
                mock.patch.object(system, "recreate_with_port") as re_:
            self.assertEqual(system.awg_switch_on_container(), NAME)
        args = re_.call_args[0]
        self.assertEqual(args[3:5], (51820, 47823))
        self.assertEqual((awgserver.parse(args[5]).port, awgserver.parse(args[5]).get("PrivateKey")), (51820, self.KEY))


# ================================================================================================= восстановление целиком
class RestoreTest(tb.Base):
    """Весь путь /api/restore на демо-панели: отметка, отказы на каждом шаге, ответ."""

    def setUp(self):
        super().setUp()
        self.mark = os.path.join(os.path.dirname(panel.store.path), "restoring")
        self.addCleanup(lambda: os.path.exists(self.mark) and os.unlink(self.mark))
        self.ev = mock.Mock()
        p = mock.patch.object(panel.engine, "event", self.ev)
        p.start()
        self.addCleanup(p.stop)

    def keys(self):
        return [c[0][1].key for c in self.ev.call_args_list]

    def b(self, port=None):
        b = tb.old_backup()
        if port:
            f = b["server"]["files"]
            f["awg0.conf"] = re.sub(r"ListenPort = \d+", f"ListenPort = {port}", f["awg0.conf"])
        return b

    def test_mark_stands_from_the_first_write_to_the_last(self):
        seen = {}
        real, wr = panel.store.mutate, type(self.t).write_files

        def mutate(fn):
            seen.setdefault("state", os.path.exists(self.mark))
            return real(fn)

        def files(t, x):
            seen.setdefault("files", os.path.exists(self.mark))
            return wr(t, x)
        with mock.patch.object(panel.store, "mutate", mutate), mock.patch.object(type(self.t), "write_files", files):
            self.assertTrue(self.restore(self.b(), server=True, server_wg=False)["ok"])
        self.assertEqual(seen, {"state": True, "files": True})
        self.assertFalse(os.path.exists(self.mark))

    def test_settings_only_have_no_mark(self):
        with mock.patch.object(panel.store, "restoring", side_effect=AssertionError("mark")):
            self.restore(self.b(), server=False, server_wg=False)
        self.assertEqual([k for k in self.keys() if k != "ev.restored_newer"][-1:], ["ev.restored"])

    def test_cut_is_said_by_the_next_start(self):
        """Панель оборвалась между настройками и файлами — новая скажет один раз."""
        with mock.patch.object(backup, "_restore_awg", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.restore(self.b(), server=True, server_wg=False)        # не Exception: как обрыв процесса — без обработки
        self.assertTrue(os.path.exists(self.mark))
        self.ev.reset_mock()
        panel.engine.restore_cut()
        panel.engine.restore_cut()
        self.assertEqual([(c[0][0], c[0][1].key) for c in self.ev.call_args_list], [("error", "ev.restore_cut")])
        self.assertFalse(os.path.exists(self.mark))
        src = p4.read("app", "panel.py")
        self.assertIn("\nengine.restore_cut()", src)
        self.assertLess(src.index("engine.notifier = notifier"), src.index("engine.restore_cut()"))     # и в Telegram

    def test_disk_full_after_the_settings(self):
        """Ч6.18: место кончилось на файлах сервера — не «ничего не сохранено», а «не полностью»."""
        def full(t, x):
            raise OSError(errno.ENOSPC, "No space left on device")
        with mock.patch.object(type(self.t), "write_files", full), self.assertRaises(HTTPError) as cm:
            self.restore(self.b(), server=True, server_wg=False)
        e = cm.exception
        self.assertEqual((e.code, e.detail.key, e.detail.p["error"].key), (507, "ev.restore_cut", "bk.cut_space"))
        self.assertEqual(self.keys()[-1:], ["ev.restore_cut"])
        self.assertNotIn("ev.restored_server", self.keys())
        self.assertFalse(os.path.exists(self.mark))                     # сказано — следующий запуск не повторит

    def test_second_server_fails(self):
        self.t.kind = "host"
        self.put_wg(tb.wg_conf())
        with mock.patch.object(wginput, "put_files", side_effect=OSError("boom")), self.assertRaises(HTTPError) as cm:
            self.restore(self.backup_with_wg(base=self.b()), server=False)
        self.assertEqual((cm.exception.code, cm.exception.detail.key), (500, "ev.restore_cut"))

    def test_before_the_settings_nothing_is_touched(self):
        """Отказ раньше состояния — прежний ответ: «ничего не сохранено» тогда правда."""
        st0 = panel.store.snapshot()
        for who, name in ((panel.store, "restoring"), (panel.store, "_write")):
            with mock.patch.object(who, name, side_effect=[OSError(errno.ENOSPC, "full"), None]), self.assertRaises(OSError):
                self.restore(self.b(), server=True, server_wg=False)
            self.assertEqual(panel.store.snapshot(), st0)
            self.assertFalse(os.path.exists(self.mark), name)
        self.assertEqual(self.keys(), [])

    def test_under_the_engine_lock(self):
        """Проход между настройками и файлами выключил бы сервер по копии под рукой: замок — на всё восстановление."""
        held = []

        class L:
            n = 0

            def __enter__(s):
                s.n += 1

            def __exit__(s, *a):
                s.n -= 1
        lock = L()
        real, wr = panel.store.mutate, type(self.t).write_files
        with mock.patch.object(panel.engine, "lock", lock), \
                mock.patch.object(panel.store, "mutate", lambda fn: held.append(lock.n) or real(fn)), \
                mock.patch.object(type(self.t), "write_files", lambda t, x: held.append(lock.n) or wr(t, x)):
            self.restore(self.b(), server=True, server_wg=False)
        self.assertTrue(held and all(held), held)

    def test_server_with_its_process_now(self):
        """Контейнер сделан заново только что, а цель прохода ещё с прежним процессом (Ч2б2.16): файлы — в нынешний."""
        now, seen, wr = copy.copy(self.t), [], type(self.t).write_files
        with mock.patch.object(panel.engine.srv, "_alive", return_value=now), \
                mock.patch.object(type(self.t), "write_files", lambda t, x: seen.append(t) or wr(t, x)):
            self.restore(self.b(), server=True, server_wg=False)
        self.assertEqual([t is now for t in seen], [True])

    def test_answer_says_it_in_words(self):
        """Ч5.03: что порт другой, говорит и окно — теми же словами, что «Журнал»."""
        now = self.awg_port()
        r = self.restore(self.b(now + 7), server=True, server_wg=False)     # контейнер демо — «не панелью»: порт не взять
        self.assertEqual(r["ports"], [{"proto": "awg", "backup": now + 7, "port": now, "kept": True}])
        note = {"$t": "ev.restored_port_kept", "p": {"backup": now + 7, "port": now}}
        self.assertEqual(to_json(r["notes"]), [note])
        self.assertIn(note, [to_json(c[0][1]) for c in self.ev.call_args_list])
        self.assertEqual(self.awg_port(), now)
        r = self.restore(self.b(now), server=True, server_wg=False)
        self.assertNotIn("notes", r)

    def test_own_container_takes_the_port(self):
        now = self.awg_port()
        with mock.patch.object(routernet, "input_dir", return_value="/x"), mock.patch.object(type(self.t), "change_port") as ch:
            r = self.restore(self.b(now + 7), server=True, server_wg=False)
        self.assertEqual(ch.call_args[0][:2], (now, now + 7))
        self.assertNotIn("ports", r)
        self.assertEqual(self.awg_port(), now + 7)

    def test_both_files_or_none(self):
        self.put_wg("old", "old names")
        for mod, args in ((wginput, ("new", "names")), (__import__("app.socksbox", fromlist=["x"]), ("new", "names", False))):
            hd = self.hd if mod is wginput else os.path.join(self.d, "awg-server", "socks")
            os.makedirs(hd, exist_ok=True)
            name = "awgw0.conf" if mod is wginput else "socks.conf"
            with open(os.path.join(hd, name), "w") as f:
                f.write("old")
            real, n = os.open, []

            def second(p, *a, **kw):
                n.append(p)
                if len(n) == 2:
                    raise OSError(errno.ENOSPC, "full")
                return real(p, *a, **kw)
            with mock.patch.object(os, "open", second), self.assertRaises(OSError):
                mod.put_files(hd, *args)
            self.assertEqual(tb.rd(os.path.join(hd, name)), "old", mod.__name__)


@unittest.skipUnless(shutil.which("node"), "needs node")
class WindowTest(unittest.TestCase):
    """Окно восстановления: ответ со словами о порте и адресах — окном, которое закрывают сами, на четырёх языках."""

    def run_js(self, answer, lang):
        js = p4.read("app", "static", "js", "settings.js")
        i18n = p4.read("app", "static", "i18n.js")
        core = p4.read("app", "static", "js", "core.js")
        code = ("globalThis.document = {documentElement: {}}; globalThis.localStorage = {getItem: () => " + json.dumps(lang) + "};\n"
                + i18n + "\n" + _fn(core, "function tm(") + "\n"
                + "const out = {modals: [], toasts: []}; const esc = (x) => String(x).replace(/</g, '&lt;'); const listName = (x) => x;\n"
                + "const toast = (m) => out.toasts.push(m); const openModal = (t, b) => out.modals.push(b); const closeModal = () => {};\n"
                + "const refresh = () => {}; const setTimeout = () => {}; class AuthError extends Error {}\n"
                + "const els = {}; const $ = (s) => (els[s] = els[s] || {checked: true});\n"
                + "const fmtDay = String, dtSep = () => '', dateFmt = () => ({format: String}), S = {target: {kind: 'container'}};\n"
                + "const api = async (m, p) => (p === 'restore' ? " + json.dumps(answer) + " : {});\n"
                + _fn(js, "function bkClients(") + "\n" + _fn(js, "async function showRestore(") + "\n"
                + "(async () => { await showRestore({format: 'awg-router-backup', state: {}}); out.modals = [];"
                + " await $('#bk-go').onclick(); console.log(JSON.stringify(out)); })();\n")
        d = tempfile.mkdtemp()                      # файлом: весь i18n.js в командную строку не помещается
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "w.js"), "w", encoding="utf-8") as f:
            f.write(code)
        return json.loads(subprocess.run([shutil.which("node"), os.path.join(d, "w.js")], capture_output=True, text=True, check=True,
                                         timeout=30).stdout)

    def test_words(self):
        notes = [{"$t": "ev.restored_port", "p": {"proto": "AmneziaWG", "backup": 47823, "port": 6505}},
                 {"$t": "ev.restored_addrs", "p": {"where": [{"$t": "ra.p_default", "p": {}}], "n": 1}}]
        for lang in LANGS:
            o = self.run_js({"ok": True, "restarted": True, "notes": notes}, lang)
            self.assertEqual((len(o["modals"]), o["toasts"]), (1, []), lang)
            self.assertIn("47823", o["modals"][0])
            self.assertIn("6505", o["modals"][0])
            d = tt.dicts(p4.read("app", "static", "i18n.js"))[lang]
            self.assertIn(d["bk.done_server"], o["modals"][0])
            self.assertIn(d["ra.p_default"], o["modals"][0])
            self.assertNotIn("$t", o["modals"][0])
            o = self.run_js({"ok": True, "restarted": False}, lang)
            self.assertEqual((o["modals"], o["toasts"]), ([], [d["bk.done"]]))

    def test_names_from_the_backup_are_only_text(self):
        o = self.run_js({"ok": True, "restarted": True, "notes": [
            {"$t": "ev.restored_addrs", "p": {"where": [{"$t": "ref.client", "p": {"client": "<img src=x onerror=alert(1)>"}}], "n": 1}}]}, "en")
        self.assertIn("&lt;img", o["modals"][0])
        self.assertNotIn("<img", o["modals"][0])


# ================================================================================================= адреса и имена клиентов
class ClientHostTest(ta2.ApiBase):
    """Ч5.01: свой адрес клиента действует, только пока он есть у его протокола; вопрос «у кого сменится» — по нему же."""

    SECOND = "198.51.100.20"

    def setUp(self):
        super().setUp()
        self.A, self.W, self.X = "A" * 43 + "=", "W" * 43 + "=", "X" * 43 + "="
        self.e.store.mutate(lambda s: s.update(
            settings={**s["settings"], "client_host": "203.0.113.10", "extra_hosts": [self.SECOND],
                      "wg": {"client_host": "203.0.113.10", "extra_hosts": [self.SECOND]}},
            chost={self.A: self.SECOND, self.W: self.SECOND, self.X: self.SECOND}, clients={self.A: {"name": "old name"}}))
        self.e.clients = [{"public_key": self.A, "name": "Телефон Ани", "proto": "awg"}, {"public_key": self.W, "name": "", "proto": "wg"}]

    def st(self):
        return self.e.store.snapshot()

    def ask(self, proto):
        a = self.m._addr_changes(self.st(), {"extra_hosts": []}, proto)
        return [m.p["client"] for m in (a or {}).get("clients", [])]

    def test_asked_by_protocol(self):
        self.assertEqual(self.ask("awg"), ["Телефон Ани"])              # имя — нынешнее, не из записи (Ч5.02)
        self.assertEqual(self.ask("wg"), [self.W[:8]])                  # без имени — начало ключа

    def test_address_left_at_the_other_protocol(self):
        self.e.store.mutate(lambda s: (s["settings"].update(extra_hosts=[]), self.m._tidy(s, "awg")))
        st = self.st()
        self.assertEqual(st["chost"][self.A], self.SECOND)              # запись остаётся: он есть у WireGuard
        self.assertEqual(self.m.client_host(st, self.A), "203.0.113.10")
        self.assertEqual(self.m.client_host(st, self.W, "wg"), self.SECOND)
        self.assertIsNone(self.m.own_host(st, self.A))
        self.assertEqual(self.ask("awg"), [])                           # уже не у него
        self.assertEqual(self.ask("wg"), [self.W[:8], self.X[:8]])      # кого движок не знает — когда адреса нет ни у кого

    def test_and_the_other_way(self):
        self.e.store.mutate(lambda s: s["settings"]["wg"].pop("extra_hosts"))
        self.assertEqual(self.m.client_host(self.st(), self.W, "wg"), "203.0.113.10")
        self.assertEqual(self.m.client_host(self.st(), self.A), self.SECOND)

    def test_no_question_about_those_who_keep_it(self):
        a = self.m._addr_changes(self.st(), {"extra_hosts": [self.SECOND, "198.51.100.21"]}, "awg")
        self.assertIsNone(a)


class PanelNamesTest(unittest.TestCase):
    """Ч5.02 и окно клиента: настоящие обработчики на демо-панели."""

    def setUp(self):
        st0 = panel.store.snapshot()
        self.addCleanup(lambda: panel.store.mutate(lambda st: (st.clear(), st.update(st0))))
        self.pk = "kP0Iu8y3hYv4mN1r2Q5s6T7u8V9w0X1y2Z3a4B5c6dE="
        c = {"public_key": self.pk, "name": "Телефон Ани", "proto": "awg", "ip": "10.8.1.5"}
        p = mock.patch.object(panel.engine, "clients", [c])
        p.start()
        self.addCleanup(p.stop)

    def req(self, body):
        return mock.Mock(json=lambda *a: body, headers={})

    def test_renamed_everywhere(self):
        uid = "u1a2b3"
        panel.store.mutate(lambda st: (st["upstreams"].append({"id": uid, "name": "ex", "num": 60, "config": "", "fallback": "direct"}),
                                       st["clients"].update({self.pk: {"name": "Телефон Ани", "outbound": "up:" + uid,
                                                                       "rules_mode": "custom", "note": "",
                                                                       "rules": [{"id": "r1", "lists": ["l1"], "outbound": "direct"}]}})))
        with mock.patch.object(panel.engine.srv, "update_client"), mock.patch.object(panel.engine, "trigger"):
            clients.edit_user(self.req({"name": "Телефон Пети"}), self.pk)
        st = panel.store.snapshot()
        self.assertEqual(st["clients"][self.pk]["name"], "Телефон Пети")
        for refs in (Store.outbound_refs(st, "up:" + uid), Store.list_refs(st, "l1")):
            self.assertIn("Телефон Пети", str(refs))
            self.assertNotIn("Ани", str(refs))

    def test_rename_makes_no_record(self):
        with mock.patch.object(panel.engine.srv, "update_client"), mock.patch.object(panel.engine, "trigger"):
            clients.edit_user(self.req({"name": "Телефон Пети"}), self.pk)
        self.assertNotIn(self.pk, panel.store.snapshot()["clients"])

    def test_window_shows_the_address_in_force(self):
        second = "198.51.100.20"

        def put(extra):
            panel.store.mutate(lambda st: (st["settings"].update(client_host="203.0.113.10", extra_hosts=extra,
                                                                 wg={"client_host": "203.0.113.10", "extra_hosts": [second]}),
                                           st.update(chost={self.pk: second})))
            return next(r for r in state._state_view()["clients"] if r["public_key"] == self.pk)["host"]
        self.assertEqual(put([second]), second)
        self.assertIsNone(put([]))

    def test_incoming_address_window(self):
        """Клиент, чей адрес уже не действует, отмечен у основного: снятая галочка чужого адреса ничего у него не меняет."""
        second = "198.51.100.20"
        panel.store.mutate(lambda st: (st["settings"].update(client_host="203.0.113.10", extra_hosts=[],
                                                             wg={"client_host": "203.0.113.10", "extra_hosts": [second]}),
                                       st.update(chost={self.pk: second})))
        r = addrs.put_addr_in(self.req({"host": second, "clients": []}))
        self.assertEqual(r["moved"], [])


class TextsTest(unittest.TestCase):
    KEYS = ("ev.wg_off_failed", "sys.unit_stays", "sys.unit_stopping", "sys.unit_not_up", "ev.restored_port_kept", "ev.restore_cut",
            "bk.cut_stopped", "bk.cut_space", "ev.state_damaged")

    def test_every_language(self):
        d = tt.dicts(p4.read("app", "static", "i18n.js"))
        for k in self.KEYS:
            marks = {l: sorted(re.findall(r"\{(\w+)\}", d[l][k])) for l in LANGS}
            self.assertEqual(len({str(m) for m in marks.values()}), 1, (k, marks))
        self.assertIn("10", uitext.text("en", Msg("ev.restored_port_kept", backup=10, port=20)))

    def test_state_button_under_a_cut_restore(self):
        """Под сообщением в Telegram — «Состояние»: там видно, какой сервер работает."""
        self.assertTrue(tgbot.notify_buttons("restore_cut", {}, "en"))


if __name__ == "__main__":
    unittest.main()

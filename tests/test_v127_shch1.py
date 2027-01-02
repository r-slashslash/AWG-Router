"""1.27.0, «Решения Щ», часть 1: установка и пути ухода. Каждая защита — тестом, который краснеет на её поломке (tools/mutate.py)."""
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
sys.path[:0] = [ROOT, os.path.join(ROOT, "tests")]

import test_v127_awgoff as ta  # noqa: E402
import test_v127_router as tr  # noqa: E402
import test_v127_s31f as sf  # noqa: E402
import test_v127_s31h as sh  # noqa: E402
import test_v127_s31l as sl  # noqa: E402
import test_v127_socks3 as s3  # noqa: E402
import test_v127_socksbox as tb  # noqa: E402
import test_v127_wg as tw  # noqa: E402
from app import awgserver, config, engine, leave, linkup, revexit, routernet, store, system  # noqa: E402
from app.engine import common as engine_common  # noqa: E402
from app.engine import server as engine_server  # noqa: E402
from app.engine import tunnels  # noqa: E402
from app.i18n import Msg  # noqa: E402

LAY = tr.LAY
WAY = f'rt ip nexthop {LAY["ready"]} accept'


def sh_fn(name):
    """Функция установщика целиком: строка «имя() {» — до первой «}» в начале строки (однострочная — она сама)."""
    a = s3.SH.index("\n" + name + "() {") + 1
    line = s3.SH[a:s3.SH.index("\n", a) + 1]
    return line if line.rstrip().endswith("}") else s3.SH[a:s3.SH.index("\n}\n", a) + 3]


def closed_text():
    return routernet.closed_ruleset("awg0")


class ClosedOverRealTest(unittest.TestCase):
    """Щ4.08: start.sh опоздал — «отказ всем» лёг поверх настоящего стража. Таблица есть, правило и дорога есть, VPN нет ни у
    кого — следующий проход ставит настоящего."""

    def setUp(self):
        os.makedirs(engine_common.RUN_DIR, exist_ok=True)
        for p in (mock.patch.object(config, "DRY_RUN", False), mock.patch.object(system, "gate_open")):
            p.start()
            self.addCleanup(p.stop)
        self.srv = tr.FakeSrv(own=True)
        self.t, self.e = tr.FakeRouter(self.srv), tr.eng()

    def put(self, srv, n=0):
        return [c for c in srv.calls[n:] if c[:2] == ["nft", "-f"]]

    def test_awg(self):
        self.e._sync_guard(self.t, tr.st())
        self.assertIn(WAY, self.srv.guard)
        n = len(self.srv.calls)
        self.e._sync_guard(self.t, tr.st())
        self.assertEqual(self.put(self.srv, n), [])         # настоящий на месте — не трогать
        self.srv.guard = closed_text()
        self.e._sync_guard(self.t, tr.st())
        self.assertIn(WAY, self.srv.guard)

    def test_wireguard(self):
        wg = tw.FakeWg()
        self.t.wg, self.t.wg_net = wg, "10.8.2.0/24"
        self.e._sync_guard(self.t, tr.st())
        self.assertIn(WAY, wg.guard)
        wg.rules = True
        with mock.patch.object(wg, "ns", side_effect=self.kernel(wg)):
            n = len(wg.calls)
            self.e._sync_guard(self.t, tr.st())
            self.assertEqual(self.put(wg, n), [])
            wg.guard = routernet.closed_ruleset(config.WG_IFACE)
            self.e._sync_guard(self.t, tr.st())
        self.assertIn(WAY, wg.guard)

    @staticmethod
    def kernel(wg):
        """Правило и дорога стража на месте (у FakeWg их нет) — чтобы ответ зависел от одной таблицы."""
        ns = type(wg).ns

        def f(cmd, **kw):
            if cmd[:3] == ["ip", "rule", "list"]:
                return tr.cp(f"7000: from 10.8.2.0/24 lookup {routernet.GUARD_RT}")
            if cmd[:3] == ["ip", "route", "show"]:
                return tr.cp(f"default via {LAY['ready']} dev eth2 onlink")
            return ns(wg, cmd, **kw)
        return f

    def test_closed_file_is_not_the_file(self):
        """Файл стража — тоже по содержимому: с закрытым start.sh после перезапуска снова ставил бы «отказ всем»."""
        path = os.path.join("/opt/amnezia/awg", routernet.GUARD_NAME.format(iface="awg0"))
        self.e._sync_guard(self.t, tr.st())
        real = self.srv.files[path]
        for bad in (system.CLOSED_GUARD.format(iface="awg0"), None):
            self.srv.files[path] = bad
            self.e._sync_guard(self.t, tr.st())
            self.assertEqual(self.srv.files[path], real)

    def test_no_link_yet_is_not_an_alarm(self):
        """Связи ещё нет: страж и должен вести в никуда — каждый проход заново его не ставит."""
        self.srv.link_if = None
        self.e._sync_guard(self.t, tr.st())
        n = len(self.srv.calls)
        self.e._sync_guard(self.t, tr.st())
        self.assertEqual(self.put(self.srv, n), [])

    def test_guard_of_another_link_is_not_ours(self):
        self.e._sync_guard(self.t, tr.st())
        self.srv.guard = self.srv.guard.replace('oifname "eth1"', 'oifname "eth9"')
        self.e._sync_guard(self.t, tr.st())
        self.assertIn(f'oifname "eth1" {WAY}', self.srv.guard)


class ClosedSocksGuardTest(unittest.TestCase):
    """То же у входа SOCKS5: закрытого ставит socksstart (связи ещё не было)."""
    setUp, guard = tb.GuardPassTest.setUp, tb.GuardPassTest.guard

    def test_closed_over_real(self):
        self.guard()
        self.srv.guard = routernet.socks_closed_ruleset()
        self.guard()
        self.assertIn(WAY, self.srv.guard)
        self.assertEqual(self.e._socks_guarded, self.srv.key)


@unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "ядро: только root")
class RealGuardTest(unittest.TestCase):
    """Настоящий nft в своей сети: строку «в связь на адрес готовности» ядро отдаёт так, как её ищет guard_way."""

    def test_kernel_text(self):
        code = f"""
import subprocess, sys
sys.path.insert(0, {ROOT!r})
from app import routernet as r
class S:
    def ns(self, cmd, check=True, input=None, **k):
        return subprocess.run(cmd, input=input, capture_output=True, text=True, check=check)
s, lay = S(), {dict(LAY)!r}
up = lambda text: s.ns(["nft", "-f", "-"], input=text)
socks = lambda: r.guard_way(s, "eth3", lay["ready"], "inet", r.SOCKS_GUARD_TABLE)
awg = lambda: r.guard_way(s, "eth1", lay["ready"])
print(awg(), socks())
up(r.guard_ruleset("awg0", lay, "10.8.1.0/24", lay["router"], ["172.29.172.254"], link="eth1", c2c=True, nat_direct=True))
up(r.socks_guard_ruleset(lay, "10.8.3.0/24", lay["router"], link="eth3"))
print(awg(), socks())
up(r.closed_ruleset("awg0")); up(r.socks_closed_ruleset())
print(awg(), socks())
"""
        p = subprocess.run(["unshare", "-n", sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.stdout.split("\n")[:3], ["None None", "True True", "False False"], p.stderr)


class OpenGuardBeforeStartTest(ta.TmpData):
    """Щ4.08, второй слой: включение своего входа — настоящий файл стража раньше запуска, start.sh закрытого не ставит вовсе."""

    def setUp(self):
        super().setUp()
        for name in ("gate_close", "gate_open"):
            mock.patch.object(system, name).start()
        self.addCleanup(mock.patch.stopall)
        self.d = os.path.join(self.tmp, "srv")
        os.makedirs(self.d)
        self.guard = os.path.join(self.d, routernet.GUARD_NAME.format(iface="awg0"))
        with open(self.guard, "w") as f:
            f.write(system.CLOSED_GUARD.format(iface="awg0"))
        self.seen = []

    def on(self, own=True, conf=tr.CONF, ready=lambda: dict(LAY), holds=True, last=None):
        dk = ta.FakeDockerAwg(running=False, policy="no", mount=self.d)
        system.awg_off_save({"mode": "container", "name": ta.NAME, "policy": "always", "own": own})
        api = dk.patches()[1]
        srv = mock.Mock(conf_path="/opt/amnezia/awg/awg0.conf", iface="awg0")

        def docker_api(method, path, *a, **kw):
            if path.split("?")[0].endswith(("/start", "/restart")):
                with open(self.guard) as f:
                    self.seen.append(f.read())
            return dk.api(method, path, *a, **kw)
        with dk.patches()[0], api, mock.patch.object(system, "docker_api", side_effect=docker_api), \
                mock.patch.object(routernet, "input_dir", return_value=self.d), mock.patch.object(system, "_holds", return_value=holds), \
                mock.patch.object(system, "_off_confs", return_value=(srv, conf and awgserver.parse(conf), last)):
            system.awg_switch_on_container(ready=ready)
        return srv

    def test_real_file_before_the_start(self):
        self.on()
        self.assertEqual(len(self.seen), 1)
        self.assertEqual(self.seen[0], routernet.guard_ruleset("awg0", LAY, "10.8.1.0/24", None, c2c=linkup._c2c()))
        self.assertIn(f"input={LAY['awg']} ", self.seen[0])     # по нему start.sh находит связь

    def test_previous_settings_bring_their_subnet(self):
        """Новые настройки не поднялись — вернулись прежние: и страж — с прежней подсетью."""
        self.on(conf=tr.CONF.replace("10.8.1.0", "10.9.9.0"), holds=False, last=awgserver.parse(tr.CONF))
        self.assertEqual(len(self.seen), 2)
        self.assertIn("subnet=10.9.9.0/24", self.seen[0])
        self.assertIn("subnet=10.8.1.0/24", self.seen[1])

    def test_not_ours_untouched(self):
        self.on(own=False)
        self.assertEqual(self.seen, [system.CLOSED_GUARD.format(iface="awg0")])

    def test_nothing_known_stays_closed(self):
        """Нет конфига или связи — остаётся закрытый (не пустой файл и не отказ включать): откроет проход."""
        for kw in ({"conf": None}, {"ready": lambda: None}):
            self.seen.clear()
            self.on(**kw)
            self.assertEqual(self.seen, [system.CLOSED_GUARD.format(iface="awg0")], kw)

    def test_router_up_gives_the_link(self):
        with mock.patch.object(routernet, "ensure_link", return_value=dict(LAY)), \
                mock.patch.object(routernet, "ensure_router", return_value={"State": {"Running": True}}):
            self.assertEqual(system._router_up(), LAY)


# =========================================================================== обновление: новая панель не запустилась
DOCKER = r"""#!/usr/bin/env bash
echo "docker $*" | tr '\n' ' ' >>"$DOCKER_LOG"; echo >>"$DOCKER_LOG"
case "$1" in
  container) [ "$2" = inspect ] && [ "$3" = awg-router-net ]; exit $? ;;
  inspect) case "$*" in *Mounts*) echo "${MOUNT:-/elsewhere}" ;; *State.Status*) echo "${STATUS:-running}" ;; esac; exit 0 ;;
  image) [ "$2" = inspect ] && echo "sha256:new"; exit 0 ;;
  run) case "$*" in *"app/routernet.py"*) exit 3 ;; *--network\ container:*) exit "${IN_RC:-0}" ;; esac ;;
  compose) case "$*" in *app.leave*) echo "left the router"
             n=$(cat "$DOCKER_LOG.n" 2>/dev/null || echo 0); echo $((n + 1)) >"$DOCKER_LOG.n"
             [ "$n" -ge "${LEAVE_FAILS:-9}" ]; exit $? ;; esac ;;
esac
exit 0
"""
BLOCK = 'if [ ! -f "$DIR/data/status.json" ]; then'


@unittest.skipUnless(shutil.which("bash") and shutil.which("flock"), "needs bash and flock")
class BadPanelTest(unittest.TestCase):
    """Щ3.05, Щ3.02: обновление с 1.26.0 — новая панель не запустилась, и её app.leave не отработал. Раньше маршрутизатор и
    страж оставались: клиенты выходов без связи до следующего обновления, а прежняя панель показывала «работает»."""

    def setUp(self):
        s3.ShellTest.setUp(self)
        with open(os.path.join(self.tmp, "bin", "docker"), "w") as f:
            f.write(DOCKER)
        self.srv = os.path.join(self.tmp, "awg-server", "data")
        os.makedirs(self.srv)
        for n in ("awgr-guard-awg0.nft", "awgr-guard6-awg0.nft", "awg0.conf"):
            open(os.path.join(self.srv, n), "w").close()

    def go(self, mode="container", amn="amnezia-awg2", own=True, **env):
        a = s3.SH.index(BLOCK)
        blk = s3.SH[a:s3.SH.index("\nfi\n", a) + 4]
        fns = "".join(sh_fn(n) for n in ("last_line", "old_panel_router", "link_mine", "has_1270", "socks_down", "host_unit_off", "wg_host_down", "exits_down",
                                         "router_down", "our_container", "closed_table", "closed_table6", "guard_down"))
        head = f'AWG_MODE={mode} AMN={amn} SRV_DATA="{self.srv}"\n'
        return s3.ShellTest.run_sh(self, head + fns + blk, **{**({"MOUNT": self.srv} if own else {}), **env})

    @staticmethod
    def at(ls, what):
        return next(i for i, x in enumerate(ls) if what in x)

    def test_leave_once_more(self):
        """Модуль умер (память кончилась) — второй раз отработал: дальше как при удачном переносе, стража он снял сам."""
        r, ls = self.go(LEAVE_FAILS="1")
        self.assertEqual(sum("python3 -m app.leave" in x for x in ls), 2)
        self.at(ls, "docker rm -f awg-router-net")
        self.assertFalse(any("restart -t 3 amnezia-awg2" in x for x in ls), ls)
        self.assertNotIn("Could not move", r.stdout)

    def test_leave_done_at_once(self):
        r, ls = self.go(LEAVE_FAILS="0")
        self.assertEqual(sum("python3 -m app.leave" in x for x in ls), 1)

    def test_own_container_by_the_shell(self):
        """Образ сломан: файлы стража прочь, вместо них — закрытая таблица до первого прохода прежней панели; потом
        маршрутизатор, потом перезапуск входа — и только после этого прежний образ."""
        r, ls = self.go()
        self.assertEqual(sum("python3 -m app.leave" in x for x in ls), 2)
        self.assertEqual(sorted(os.listdir(self.srv)), ["awg0.conf", "awgr-hold-awg0.nft", "awgr-hold6-awg0.nft"])
        with open(os.path.join(self.srv, "awgr-hold-awg0.nft")) as f:
            self.assertEqual(f.read(), engine_server.closed_ruleset("awg0"))
        with open(os.path.join(self.srv, "awgr-hold6-awg0.nft")) as f:
            self.assertEqual(f.read(), engine_server.v6_ruleset("awg0"))
        self.assertLess(self.at(ls, "rm -f awg-router-net"), self.at(ls, "docker restart -t 3 amnezia-awg2"))
        self.assertLess(self.at(ls, "docker restart -t 3 amnezia-awg2"), self.at(ls, "docker tag sha256:old"))
        self.assertNotIn("run the update again", r.stdout)
        self.assertFalse(any("update --restart" in x for x in ls))

    def test_own_container_switched_off(self):
        """Выключенный в новой панели: прежняя выключателя не знает — включается, как при откате."""
        off = os.path.join(self.tmp, "data", "awg-off.json")
        open(off, "w").close()
        r, ls = self.go()
        self.assertLess(self.at(ls, "docker update --restart always amnezia-awg2"), self.at(ls, "docker restart -t 3 amnezia-awg2"))
        self.assertFalse(os.path.exists(off))

    def test_not_ours_in_its_network(self):
        """Контейнер не панелью: стража снимает nft прежнего образа в сети самого контейнера; файлы панели его не касаются."""
        r, ls = self.go(own=False)
        i = self.at(ls, "--network container:amnezia-awg2")
        self.assertIn("sha256:old", ls[i])
        self.assertLess(i, self.at(ls, "rm -f awg-router-net"))
        self.assertFalse(any("restart -t 3" in x for x in ls))
        self.assertIn("awgr-guard-awg0.nft", os.listdir(self.srv))

    def test_not_ours_stopped(self):
        r, ls = self.go(own=False, STATUS="exited")
        self.assertFalse(any("--network container:" in x for x in ls))
        self.at(ls, "docker rm -f awg-router-net")

    def test_guard_stays_router_stays(self):
        """Снять не вышло: маршрутизатор остаётся (страж без него — в никуда), остальное — прочь, exits_down — раньше wg_host_down:
        та убирает программу wg панели, а exits_down ищет ею туннели обратных выходов (Щ3.02)."""
        r, ls = self.go(own=False, IN_RC="1")
        self.assertFalse(any("rm -f awg-router-net" in x for x in ls))
        self.assertIn("run the update again", r.stdout)
        a = s3.SH.index(BLOCK)
        blk = s3.SH[a:s3.SH.index("\nfi\n", a)]
        tail = blk[blk.index("run the update again"):]
        self.assertLess(tail.index("        socks_down\n"), tail.index("        exits_down\n"))
        self.assertLess(tail.index("        exits_down\n"), tail.index("        wg_host_down\n"))
        rd = sh_fn("router_down")
        self.assertLess(rd.index("  exits_down\n"), rd.index("  wg_host_down\n"))

    def test_host_mode_exits_leave(self):
        """Режим хоста (Щ3.02): на сервере не остаётся правила 19990 и разрешения порта обратного выхода."""
        b = os.path.join(self.tmp, "bin")
        with open(os.path.join(b, "ip"), "w") as f:
            f.write('#!/bin/sh\necho "ip $*" >>"$DOCKER_LOG"\n[ "$1 $2" = "rule show" ] && printf "19990:\\tfrom all to 10.8.1.0/24 lookup main\\n"\n'
                    '[ "$1 $2" = "rule del" ] && exit 1\nexit 0\n')
        with open(os.path.join(b, "iptables"), "w") as f:
            f.write('#!/bin/sh\necho "iptables $*" >>"$DOCKER_LOG"\n[ "$1" = -S ] && echo "-A INPUT -p udp -m udp --dport 51936 -m comment '
                    '--comment awgr-rexit-udp -j ACCEPT"\n[ "$1" = -C ] && exit 1\nexit 0\n')
        os.chmod(os.path.join(b, "iptables"), 0o755)
        r, ls = self.go(mode="host")
        self.assertTrue(any(x.startswith("iptables -D INPUT -p udp") for x in ls), ls)
        self.assertTrue(any(x.startswith("ip rule del") for x in ls), ls)
        self.assertFalse(any("restart -t 3" in x or "--network container:" in x for x in ls))      # контейнер рядом — не панели


@unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "ядро: только root")
class GuardOffInTheNetworkTest(unittest.TestCase):
    """Щ3.05, контейнер не панелью: сам скрипт снятия — настоящим nft в своей сети (ip — подделка: в песочнице его нет)."""

    def go(self, before):
        fn = sh_fn("guard_down")
        a = fn.index("--entrypoint sh \"$1\" -c '") + len("--entrypoint sh \"$1\" -c '")
        script = fn[a:fn.rindex("' >>")]
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "ip"), "w") as f:
                f.write(f'#!/bin/sh\necho "$*" >>{d}/ip.log\n[ "$1 $2" = "rule show" ] && echo "7000:	from 10.8.1.0/24 iif awg0 lookup 7000"\nexit 0\n')
            os.chmod(os.path.join(d, "ip"), 0o755)
            os.makedirs(os.path.join(d, "app"))
            with open(os.path.join(d, "app", "ctflush.py"), "w") as f:
                f.write(f'import sys\nopen("{d}/ct.log", "w").write(sys.stdin.read())\n')
            for n, text in (("before.nft", before), ("s.sh", script)):
                with open(os.path.join(d, n), "w") as f:
                    f.write(text)
            tables = "".join(sh_fn(n) for n in ("closed_table", "closed_table6"))
            r = subprocess.run(["unshare", "-n", "bash", "-c", tables + 'nft -f before.nft; T4="$(closed_table @IF@)" T6="$(closed_table6 @IF@)" sh s.sh; '
                                'echo "rc=$?"; nft list ruleset'], cwd=d, capture_output=True, text=True, timeout=60,
                               env={**os.environ, "PATH": f"{d}:{os.environ['PATH']}"})
            logs = {}
            for n in ("ip.log", "ct.log"):
                try:
                    with open(os.path.join(d, n)) as f:
                        logs[n] = f.read()
                except OSError:
                    logs[n] = ""
        return r, logs

    def test_closed_until_the_older_panel(self):
        for before in (routernet.guard_ruleset("awg0", LAY, "10.8.1.0/24", link="eth1"), closed_text()):
            r, logs = self.go(before + routernet.guard6_ruleset("awg0"))
            self.assertIn("rc=0", r.stdout, r.stderr)
            self.assertNotIn("awgr_guard", r.stdout)                      # и стража IPv6
            self.assertIn("table ip6 awgr6 {", r.stdout)                  # и IPv6 клиентов закрыт до прохода прежней панели (Я13б.15)
            self.assertIn('iifname "awg0" reject with icmpv6', r.stdout)
            self.assertIn("table ip awgr {", r.stdout)                    # прежняя панель заменит её своей
            self.assertIn('iifname "awg0" reject with icmp', r.stdout)
            self.assertIn("rule del pref 7000", logs["ip.log"])
            self.assertIn(f"rule del pref {routernet.GUARD_RT - routernet.GUARD_PREFS + 1}\n", logs["ip.log"])
            self.assertNotIn(f"rule del pref {routernet.GUARD_RT - routernet.GUARD_PREFS}\n", logs["ip.log"])
            self.assertIn(f"link del {routernet.VETH_NAME}", logs["ip.log"])

    def test_connections_under_the_guard_go(self):
        """Записи соединений, начатых под стражем, — прочь: ctflush прежнего образа понимает такую просьбу."""
        from app import ctflush
        _, logs = self.go(closed_text())
        job = json.loads(logs["ct.log"])
        self.assertEqual(len(job["clients"]), 256)
        e = {"src": "10.8.1.7", "dst": "198.51.100.1", "proto": 17, "dport": 9, "mark": 0}
        self.assertEqual(ctflush.changed(job, [e]), [e])

    def test_no_guard_nothing_closed(self):
        r, logs = self.go("")
        self.assertIn("rc=0", r.stdout)
        self.assertNotIn("table", r.stdout)


# =========================================================================== обратный выход: порт свободен сразу
class RouterStopsTest(unittest.TestCase):
    """Щ3.06: Docker останавливает маршрутизатор — туннели выходов уходят раньше его сети: иначе сокет прежнего туннеля держал
    порт обратного выхода на хосте ещё ~105 с."""
    setUp = tr.ScriptsTest.setUp

    def test_tunnels_go_on_term(self):
        with open(os.path.join(self.bin, "ip"), "w") as f:
            f.write('#!/bin/sh\nif [ "$1 $2 $3" = "-o link show" ]; then printf "1: lo: <L>\\n4: awgr2: <P>\\n5: awgr13@if9: <P>\\n6: awgrx1: <P>\\n7: eth0@if3: <B>\\n"\n'
                    'elif [ "$1 $2 $3" = "-o -4 addr" ]; then :\nelse echo "ip $*" >>"$LOG"; fi\n')
        with open(os.path.join(self.bin, "tail"), "w") as f:
            f.write('#!/bin/sh\necho waiting >>"$LOG"\nexec sleep 60\n')
        p = subprocess.Popen(["bash", os.path.join(ROOT, "awg-server", "router.sh")], start_new_session=True, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, env={"PATH": f"{self.bin}:/usr/bin:/bin", "LOG": self.log, "AWGR_DIR": self.d,
                                                             "AWGR_LINK_IP": "10.255.255.242", "AWGR_READY_IP": "10.255.255.254"})
        self.addCleanup(p.wait)
        self.addCleanup(lambda: p.poll() is None and os.killpg(p.pid, signal.SIGKILL))
        end = time.monotonic() + 10
        while time.monotonic() < end and not (os.path.exists(self.log) and "waiting" in tr.read(self.log)):
            time.sleep(0.02)
        self.assertIsNone(p.poll())                     # работает, пока не велели остановиться
        os.killpg(p.pid, signal.SIGTERM)                # dumb-init отдаёт сигнал всей группе
        self.assertEqual(p.wait(5), 0)
        self.assertEqual([x for x in tr.read(self.log).split("\n") if "link del" in x], ["ip link del awgr2", "ip link del awgr13"])


class RouterRemovedTest(unittest.TestCase):
    """То же, когда панель или установщик убирают маршрутизатор силой (router.sh сигнала не получит)."""

    def go(self, call, state, fail=False):
        self.log = []

        def run(cmd, **kw):
            self.log.append(" ".join(cmd))
            if fail:
                raise system.SysError("nsenter: boom")
            return tr.cp('[{"ifname": "lo"}, {"ifname": "awgr2"}, {"ifname": "awgr13"}, {"ifname": "eth0"}]' if "show" in cmd else "")

        def get(path):
            return {"Id": "new"} if path.startswith("/images/") else {"Image": "old", "State": state} if config.ROUTER_NAME in path else None
        with mock.patch.object(system, "run", side_effect=run), mock.patch.object(system, "docker_get", side_effect=get), \
                mock.patch.object(system, "docker_api", side_effect=lambda m, p, **k: self.log.append(f"{m} {p}")):
            call()
        return self.log

    def check(self, log):
        gone = next(i for i, x in enumerate(log) if x.startswith("DELETE /containers/"))
        self.assertEqual([x for x in log[:gone] if "link del" in x],
                         [f"nsenter -t 77 -n -- ip link del awgr{n}" for n in (2, 13)])

    def test_update(self):
        self.check(self.go(routernet.router_refresh, {"Running": True, "Pid": 77}))

    def test_dismantled(self):
        self.check(self.go(lambda: routernet.dismantle(None), {"Running": True, "Pid": 77}))

    def test_stopped_or_unreadable_goes_all_the_same(self):
        log = self.go(routernet.router_refresh, {"Running": False, "Pid": 0})
        self.assertFalse(any("nsenter" in x for x in log))
        self.assertTrue(any(x.startswith("DELETE") for x in log))
        self.assertTrue(any(x.startswith("DELETE") for x in self.go(routernet.router_refresh, {"Running": True, "Pid": 77}, fail=True)))


class BusyPortTest(unittest.TestCase):
    """Порт занят — первые BUSY_SECS пробовать каждым проходом (его держит сеть умершего маршрутизатора), потом — как всех;
    событие — одно."""

    def setUp(self):
        e = self.e = engine.Engine.__new__(engine.Engine)
        e._up_fail, e.health, e._exit_said, e.store = {}, {}, mock.Mock(), mock.Mock()

    def waits(self, err, times):
        out = []
        for at in times:
            with mock.patch.object(tunnels.time, "time", return_value=1000.0 + at):
                f = self.e._failed_up("u1", "sig", err() if callable(err) else err, {"id": "u1"})
            out.append(f["next"] - 1000 - at)
        return out

    def test_busy(self):
        busy = lambda: Msg("sys.exit_port_busy", port=51936)  # noqa: E731
        self.assertEqual(self.waits(busy, (0, 10, 100, 149, 151, 162, 200)), [5, 5, 5, 5, 10, 30, 60])
        self.assertEqual(self.e._exit_said.call_count, 1)

    def test_others_as_before(self):
        self.assertEqual(self.waits("boom", (0, 11, 50, 200, 400, 800)), [10, 30, 60, 120, 300, 300])

    def test_busy_after_another_reason_starts_its_own_time(self):
        self.waits("boom", (0, 11))
        self.assertEqual(self.waits(lambda: Msg("sys.exit_port_busy", port=1), (500, 510)), [5, 5])


class PortClosedOnStopTest(unittest.TestCase):
    """Щ3.07: «Вернуть всё напрямую» — панель стоит, туннеля нет, и порт обратного выхода в файрволе закрыт."""

    def go(self, fw, rules=()):
        e = tr.eng()
        e.lock, e.event = mock.MagicMock(), mock.Mock()
        t = e.target = tr.FakeRouter(tr.FakeSrv(own=True))
        self.ran = []

        def ns(cmd, **kw):
            self.ran.append(" ".join(cmd))
            return tr.cp(json.dumps(list(rules)) if cmd[-2:] == ["rule", "show"] else "[]")
        t.ns = ns
        if fw is not None:
            e._rexit_fw = fw
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(revexit, "fw_drop", return_value=[]) as drop, \
                mock.patch.multiple(e, _stop_all=mock.DEFAULT, _stop_sni=mock.DEFAULT, _stop_dns=mock.DEFAULT, _input_rule=mock.DEFAULT,
                                    _sox_input=mock.DEFAULT, _dns_moved=mock.DEFAULT, _nets_of_clients=mock.Mock(return_value=[]),
                                    _tunnel_ips=mock.Mock(return_value=[]),
                                    _save_router_hold=mock.DEFAULT, create=True), \
                mock.patch.object(system, "gate_open"), mock.patch.object(system, "app_autostart_back"), \
                mock.patch.object(routernet, "flush_exits"):
            e.teardown(stay={"settings": {}})
        return e, drop

    def test_closed_and_forgotten(self):
        e, drop = self.go((51936,))
        drop.assert_called_once()
        self.assertLessEqual(drop.call_args.kwargs["timeout"], 3)       # Docker даёт остановке 10 с на всё
        self.assertEqual(e._rexit_fw, ())                                # запустят снова — откроет заново

    def test_unknown_is_checked_none_is_left_alone(self):
        self.go(None)[1].assert_not_called()                             # обратных выходов не было — файрвол не трогать
        self.go(())[1].assert_not_called()
        e, drop = self.go((51936,))
        self.assertTrue(drop.called)

    def test_foreign_rule_outlives_the_stop(self):
        """Щ3.04 там же: чужое правило с приоритетом 19990 остаётся, своё уходит."""
        self.go(None, [*FOREIGN, NEAR])
        self.assertEqual([x for x in self.ran if x.startswith("ip rule del")], ["ip rule del priority 19990 to 10.8.1.0/24 lookup main"])

    def test_deadline_reaches_the_command(self):
        native = mock.Mock(return_value=tr.cp("AWGR_FW_DEL"))
        self.assertTrue(revexit.fw_drop(native, timeout=3))
        self.assertEqual(native.call_args.kwargs["timeout"], 3)


class RollbackTakesTheReverseExitTest(unittest.TestCase):
    """Щ3.03: в откате rev_drop — единственный, кто снимает с хоста туннель и порт обратного выхода: само её тело, с настоящим
    хранилищем и обратным выходом в нём."""

    def test_body(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        s = store.Store(os.path.join(d, "state.json"))
        s.mutate(lambda st: st.update(upstreams=[sl.up("u1", 4, sl.rev()), sl.up("u2", 5, sl.rev(51937)), sl.up("u3", 6, sl.rev(51938, endpoint="198.51.100.9:51820"))]))
        ran = []
        host = mock.Mock(ns=lambda cmd, **kw: ran.append(" ".join(cmd)) or tr.cp())
        with mock.patch.object(store, "Store", return_value=s), mock.patch.object(system, "HostTarget", return_value=host), \
                mock.patch.object(revexit, "fw_drop", side_effect=lambda *a, **k: ran.append("fw") or []):
            leave.rev_drop()
        self.assertEqual(ran, ["ip link del awgr4", "ip link del awgr5", "fw"])      # обычный выход — не его


# =========================================================================== чужое правило с приоритетом 19990
NEAR = {"priority": 19990, "src": "all", "dst": "10.8.1.0", "dstlen": 24, "table": "main"}
FOREIGN = [{"priority": 19990, "src": "203.0.113.7", "table": "777"},                                       # без «to»: ломало весь пакет
           {"priority": 19990, "src": "all", "dst": "10.8.1.0", "dstlen": 24, "table": "777"},              # к тем же, но в свою таблицу
           {"priority": 19990, "src": "203.0.113.7", "dst": "10.8.1.0", "dstlen": 24, "table": "main"},
           {"priority": 19990, "src": "all", "dst": "10.9.0.0", "dstlen": 16, "table": "main", "iif": "eth5"},
           {"priority": 19990, "src": "all", "table": "main"},
           {"priority": 19991, "src": "all", "dst": "10.8.1.0", "dstlen": 24, "table": "main"}]


class ForeignRuleTest(sf.UnitCase):
    """Щ3.04: своё правило панель узнаёт по виду «к подсети клиентов — основная таблица», а не по приоритету."""
    batch = sf.RoutesTest.batch

    def test_by_its_form(self):
        self.assertEqual(routernet.near_rule(NEAR), "priority 19990 to 10.8.1.0/24 lookup main")
        self.assertEqual(routernet.near_rule({"priority": 19990, "dst": "10.8.1.7", "table": "main"}), "priority 19990 to 10.8.1.7/32 lookup main")
        for r in FOREIGN:
            self.assertIsNone(routernet.near_rule(r), r)

    def test_pass_leaves_it_and_sets_its_own(self):
        self.run_exit(1)
        got = self.batch(False, FOREIGN)
        self.assertFalse([x for x in got if x.startswith("rule del")], got)
        self.assertNotIn("None", " ".join(got))
        self.assertIn("rule add to 10.8.1.0/24 lookup main priority 19990", got)
        self.assertIn("route replace local default dev lo src 127.0.0.1 table 2001", got)

    def test_pass_takes_its_stale_one_only(self):
        """Своё правило к прежней подсети уходит с «to»: без него `ip rule del priority 19990` снял бы первое попавшееся — чужое."""
        self.run_exit(1)
        got = self.batch(False, [*FOREIGN, {**NEAR, "dst": "10.8.9.0"}])
        self.assertEqual([x for x in got if x.startswith("rule del")], ["rule del priority 19990 to 10.8.9.0/24 lookup main"])

    def test_leaving_leaves_it(self):
        ran = []
        srv = tr.FakeSrv()

        def ns(cmd, input=None, **kw):
            ran.append(" ".join(cmd) + " " + (input or ""))
            return tr.cp(json.dumps([*FOREIGN, NEAR]) if cmd[-2:] == ["rule", "show"] else "[]")
        srv.ns = srv.native = ns
        for go in (lambda: routernet.clean_input(srv), lambda: engine.sox.leave_host(srv)):
            ran.clear()
            go()
            dels = [x for r in ran for x in r.replace("ip -force -batch - ", "").split("\n") if "rule del" in x]
            self.assertEqual([x.replace("ip rule", "rule").strip() for x in dels], ["rule del priority 19990 to 10.8.1.0/24 lookup main"])

    def test_refusal_is_said_once(self):
        """Ошибка пакета команд — в журнал панели: раньше она глоталась, и выход «работал», а у его клиентов не открывалось ничего."""
        self.run_exit(1)
        self.t.ns = lambda cmd, **kw: tr.cp("[]") if "-j" in cmd else subprocess.CompletedProcess(cmd, 1, "", "Error: inet prefix is expected\n")
        with mock.patch.object(engine.routes.log, "warning") as w:
            for _ in range(3):
                try:
                    self.e._sync_rules(self.t)
                except Exception:  # noqa: BLE001, S110 — недостающее правило потом ставится отдельной командой, и она тут тоже отвечает ошибкой
                    pass
        self.assertEqual([c.args[1] for c in w.call_args_list], ["Error: inet prefix is expected"])


@unittest.skipUnless(shutil.which("bash"), "needs bash")
class ForeignRuleShellTest(unittest.TestCase):
    IP, IPT = sh.InstallerTest.IP, sh.InstallerTest.IPT
    setUp, put, get, sh = sh.InstallerTest.setUp, sh.InstallerTest.put, sh.InstallerTest.get, sh.InstallerTest.sh
    THEIRS = "19990:\tfrom 203.0.113.7 lookup 777\n19990:\tfrom all to 10.8.1.0/24 lookup 777\n"

    def test_installer(self):
        """has_1270: чужое — не след 1.27.0; exits_down своё убирает, чужое — нет, и не крутится на нём вечно."""
        has = sh_fn("link_mine") + sh_fn("has_1270") + f'has_1270 "{self.d}"; echo "rc=$?"\n'
        self.put("rules", self.THEIRS)
        self.assertIn("rc=1", self.sh(has).stdout)
        self.put("rules", self.THEIRS + "19990:\tfrom all to 10.8.2.0/24 lookup main\n")
        self.assertIn("rc=0", self.sh(has).stdout)
        self.assertEqual(self.sh(sh_fn("exits_down") + "exits_down; echo rc=$?\n").stdout, "rc=0\n")
        self.assertEqual(self.get("rules"), self.THEIRS)


# =========================================================================== смена режима: записи соединений через выходы
class LeaveHostNetsTest(unittest.TestCase):
    """Щ3.08: «на хосте» → «в контейнере»: папка сервера AmneziaWG уже отложена, у цели нет подсетей WireGuard и SOCKS5 — записи
    соединений через выходы всё равно стираются, у клиентов всех трёх протоколов."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.addCleanup(signal.signal, signal.SIGHUP, signal.getsignal(signal.SIGHUP))

    def folder(self, name, net=None):
        p = os.path.join(self.d, "etc", "amnezia", name)
        os.makedirs(p)
        if net:
            with open(os.path.join(p, "awg0.conf"), "w") as f:
                f.write(tr.CONF.replace("10.8.1.0/24", net))

    def go(self, exists=False, wg="10.8.2.0/24", socks="10.8.3.0/24"):
        d, seen = self.d, []

        class T(system.HostTarget):
            native = ns = lambda self, cmd, **kw: tr.cp("[]")
            is_up = lambda self: True  # noqa: E731
            host_path = lambda self, p: d + p  # noqa: E731
        T.exists = exists

        def teardown(e):
            seen.append(e._nets_of_clients(e.target))
        sub = lambda v: mock.Mock(side_effect=v) if isinstance(v, Exception) else mock.Mock(return_value=v)  # noqa: E731
        with mock.patch.object(system, "HostTarget", T), mock.patch.object(engine.Engine, "teardown", teardown), mock.patch.object(store, "Store"), \
                mock.patch.object(config, "HOST_AWG_DIR", "/etc/amnezia/amneziawg"), mock.patch.object(system, "unit_off", return_value=True), \
                mock.patch.object(routernet, "clean_input"), mock.patch.object(system, "awg_off_load", return_value={}), \
                mock.patch("app.socksbox.remove", return_value=[]), mock.patch("app.wginput.subnet", sub(wg)), mock.patch("app.socksbox.subnet", sub(socks)):
            self.assertEqual(leave.main(["--host"]), 0)
        return seen[0]

    def test_folder_set_aside(self):
        self.folder("amneziawg.moved-20261101-101010", "10.7.7.0/24")
        self.folder("amneziawg.removed-20261222-101010", "10.8.1.0/24")            # самая свежая, как бы ни звалась
        self.folder("amneziawg.moved-20261223-101010")                              # без конфига — мимо
        self.assertEqual(self.go(), ["10.8.1.0/24", "10.8.2.0/24", "10.8.3.0/24"])

    def test_server_still_there(self):
        self.folder("amneziawg", "10.8.1.0/24")
        self.folder("amneziawg.moved-20261101-101010", "10.7.7.0/24")
        self.assertEqual(self.go(exists=True), ["10.8.1.0/24", "10.8.2.0/24", "10.8.3.0/24"])

    def test_nothing_known(self):
        self.assertEqual(self.go(wg=system.SysError("x"), socks=None), [])


class LintJobTest(unittest.TestCase):
    """Щ0.01: один красный юнит-тест не прячет проверку прежнего выпуска, HTTP/3 и незакрытых файлов."""

    def test_steps_after_the_unit_tests(self):
        y = tr.read(".github", "workflows", "net-tests.yml")
        job = y[y.index("\n  lint:\n"):y.index("\n  net:\n")]
        steps = job[job.index("- name: Unit tests"):].split("      - name: ")[1:]
        self.assertEqual(len(steps), 3)
        for s in steps:
            self.assertIn("\n        if: ${{ !cancelled() }}", s)


if __name__ == "__main__":
    unittest.main()

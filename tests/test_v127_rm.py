"""1.27.0, этап 2.4, часть 6б — удаление панели: Н21 и «убрать всё» (решения владельца 2026-12-12 11:45 и 11:54).

1. Н21 (тестовый VPS части 6): удаление «убрать и сервер» в режиме хоста снимало правила панели раньше, чем установщик
   останавливал сервер AmneziaWG на хосте, — около 1,4 с его клиенты шли в интернет напрямую (NAT из его PostUp), мимо выходов
   (5 ответов сайта за мёртвым выходом, дважды). Теперь модуль удаления останавливает сервер первым (`systemctl disable
   --now`; systemd отказал — интерфейс прочь), правила снимаются после; цель нашлась раньше остановки. Выключенный в панели
   AmneziaWG при «убрать» больше не запускается перед удалением (та же щель в обоих режимах).
2. «Убрать всё» убирает всё (вариант А): с «Remove them too» для сервера — его отложенные копии (папки `.removed-*`, `.moved-*`,
   `$SRV_DATA.old-*`, контейнеры `-moved-`, `-app-`, `-prev-`, `-empty-` и их образы, если больше никому не нужны), папка сервера
   хоста — совсем, а не в сторону; ключи своего контейнера — тоже; с «Remove them too» на всё, о чём спросили, — и то, что
   установщик поставил в систему: правила ufw портов панели (с пометкой `awg-router` — и прежние порты), модуль ядра и источник
   Amnezia, файлы загрузки и запрета модуля, перезагрузка после сбоя ядра. Docker — никогда; TCP 80 — только если его никто не
   слушает; модуль и источник — только если на сервере не осталось другого AmneziaWG.
3. Часть 6б2 (стенды удаления на машинах GitHub и тестовом VPS): Н22 — «убрать и сервер» в режиме контейнера: модуль удаления
   перезапускал свой вход его NAT-ом, а установщик убирал его ~1,5 с спустя — 11–47 пакетов к сайту за мёртвым выходом; теперь
   вход останавливается (до снятия защиты хоста). Н23 — в режиме хоста от сервера оставались имена клиентов (`clientsTable`) и,
   после переноса из контейнера, файлы его ключей — с ними и папка; а файлы своего контейнера, оставленные переносом на хост
   (`awg-server/data`), — в папке панели при «убрать сервер, оставить настройки». Н24 — после возврата из режима хоста в режим
   контейнера «убрать всё» оставляло файл службы и программы, которые панель ставила для сервера на хосте.
Каждая защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне репозитория)."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_v127_f2 import SH, keep_hup, sh_fn  # noqa: E402  (ставит окружение панели до её импорта)

from app import routernet, system, uninstall  # noqa: E402


# ======================================================================================== 1. Н21: модуль удаления панели
class FakeHost(system.HostTarget):
    """Сервер на хосте без хоста: команды и записи — в общий журнал вместе со снятием правил."""
    name = "the host"

    def __init__(self, log, refuse=False, boom=False):
        self.iface = "awg0"
        self.conf_path = "/etc/amnezia/amneziawg/awg0.conf"
        self.exists = True
        self.log, self.refuse, self.boom = log, refuse, boom
        self.up = True

    def native(self, cmd, **kw):
        self.log.append(("native", list(cmd)))
        if cmd[:3] == ["ip", "link", "show"]:
            return subprocess.CompletedProcess(cmd, 0 if self.up else 1, "", "")
        if cmd[:3] == ["ip", "link", "del"] or cmd[:2] == ["systemctl", "disable"] and not (self.refuse or self.boom):
            self.up = False
        if cmd[:2] == ["systemctl", "disable"]:
            if self.boom:
                raise subprocess.TimeoutExpired(cmd, 60)
            return subprocess.CompletedProcess(cmd, 1 if self.refuse else 0, "", "boom" if self.refuse else "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def write_file(self, p, text, mode=0o600):
        self.log.append(("write", p))

    def read_file(self, p):
        return None


class UninstallModuleTest(unittest.TestCase):
    def setUp(self):
        keep_hup(self)
        self.log = []
        self.dis = mock.Mock(return_value=[])

    def run_main(self, drop, mode="host", t=None, off=None):
        """app.uninstall.main с подделками вокруг; → (вывод, журнал, подделки системы)."""
        eng = mock.Mock()
        eng.remove_own_addrs.return_value = []
        eng.teardown.side_effect = lambda: self.log.append(("teardown",))
        eng.store.snapshot.return_value = {"settings": {}}
        sysm = {"awg_on_left": mock.Mock(return_value=["AmneziaWG server (awg-quick@awg0) started: it was off only in the panel"]),
                "awg_off_drop": mock.Mock(), "start_app_left": mock.Mock(return_value=[])}
        t = t or FakeHost(self.log)
        out = io.StringIO()
        env = {"AWGR_DROP": "1"} if drop else {}
        with contextlib.ExitStack() as es:
            es.enter_context(mock.patch.dict(os.environ, env))
            if not drop:
                os.environ.pop("AWGR_DROP", None)
            es.enter_context(mock.patch.object(uninstall.webfront, "remove"))
            es.enter_context(mock.patch.object(uninstall, "Engine", return_value=eng))
            es.enter_context(mock.patch.object(uninstall, "Store"))
            es.enter_context(mock.patch.object(uninstall.config, "AWG_MODE", mode))
            es.enter_context(mock.patch.object(uninstall, "disabled_note", side_effect=lambda t: self.log.append(("note",))))
            for k, v in sysm.items():
                es.enter_context(mock.patch.object(system, k, v))
            if mode == "host":
                from app import socksbox, wginput
                es.enter_context(mock.patch.object(routernet, "present", return_value=False))
                es.enter_context(mock.patch.object(routernet, "drop_tunnels"))
                es.enter_context(mock.patch.object(socksbox, "remove", return_value=[]))
                es.enter_context(mock.patch.object(wginput, "remove_host", return_value=[]))
                es.enter_context(mock.patch.object(system, "discover", return_value=t))
            else:
                es.enter_context(mock.patch.object(routernet, "present", return_value=True))
                es.enter_context(mock.patch.object(system, "find_amnezia_any", return_value="amnezia-awg2"))
                es.enter_context(mock.patch.object(system, "_container_target", return_value=mock.Mock(iface="awg0")))
                es.enter_context(mock.patch.object(routernet, "input_dir", return_value=None))
                es.enter_context(mock.patch.object(routernet, "dismantle", self.dis))
            es.enter_context(contextlib.redirect_stdout(out))
            self.assertEqual(uninstall.main(), 0)
        return out.getvalue(), sysm

    def idx(self, item):
        return self.log.index(item)

    def test_drop_stops_the_server_before_the_rules(self):
        """Н21: «убрать и сервер» — служба сервера на хосте остановлена (сначала автозапуск, `disable --now`) раньше, чем панель
        снимает свои правила; отметка остановки — раньше самой остановки."""
        out, _ = self.run_main(drop=True)
        stop = self.idx(("native", ["systemctl", "disable", "--now", "awg-quick@awg0"]))
        mark = self.idx(("write", "/etc/amnezia/amneziawg/" + uninstall.STOP_MARK))
        self.assertLess(mark, stop)
        self.assertLess(stop, self.idx(("teardown",)))
        self.assertIn("is stopped: it goes with the panel", out)
        self.assertNotIn(("native", ["ip", "link", "del", "awg0"]), self.log)

    def test_keep_leaves_the_server_running(self):
        """«Оставить сервер»: служба не трогается (клиенты остаются на связи без панели — так задумано)."""
        self.run_main(drop=False)
        self.assertFalse([x for x in self.log if x[0] == "native" and x[1][:2] == ["systemctl", "disable"]], self.log)
        self.assertIn(("teardown",), self.log)
        self.assertFalse([x for x in self.log if x[0] == "write"])

    def test_refused_takes_the_interface_down_and_goes_on(self):
        """systemd отказал: интерфейс прочь (через его NAT никто не пройдёт), ссылка автозапуска прочь — и тоже раньше снятия
        правил; правила панели снимаются всё равно."""
        out, _ = self.run_main(drop=True, t=FakeHost(self.log, refuse=True))
        down = self.idx(("native", ["ip", "link", "del", "awg0"]))
        wants = self.idx(("native", ["rm", "-f", "/etc/systemd/system/multi-user.target.wants/awg-quick@awg0.service"]))
        self.assertLess(down, self.idx(("teardown",)))
        self.assertLess(wants, self.idx(("teardown",)))
        self.assertIn("could not be stopped", out)

    def test_systemctl_hung_is_refusal(self):
        self.run_main(drop=True, t=FakeHost(self.log, boom=True))
        self.assertLess(self.idx(("native", ["ip", "link", "del", "awg0"])), self.idx(("teardown",)))
        self.idx(("native", ["systemctl", "kill", "--signal=SIGKILL", "awg-quick@awg0"]))      # и остановка больше не висит (Ч2а5.03)

    def test_drop_never_starts_a_switched_off_server_host(self):
        """Выключенный в панели AmneziaWG при «убрать» не запускается (правила уже сняты — его клиенты шли бы мимо выходов, пока
        установщик его не уберёт), запись выключателя — прочь."""
        out, sysm = self.run_main(drop=True)
        sysm["awg_on_left"].assert_not_called()
        sysm["awg_off_drop"].assert_called()
        self.assertNotIn("started", out)
        self.assertNotIn(("note",), self.log)             # клиенты удаляемого сервера — не о чем говорить

    def test_keep_starts_a_switched_off_server(self):
        out, sysm = self.run_main(drop=False)
        sysm["awg_on_left"].assert_called()
        self.assertIn(("note",), self.log)

    def test_drop_never_starts_a_switched_off_server_container(self):
        out, sysm = self.run_main(drop=True, mode="container")
        sysm["awg_on_left"].assert_not_called()
        sysm["awg_off_drop"].assert_called()
        sysm["start_app_left"].assert_called()             # чужой контейнер, оставленный без автозапуска, — как прежде

    def test_keep_container_starts_it(self):
        out, sysm = self.run_main(drop=False, mode="container")
        sysm["awg_on_left"].assert_called()

    def test_drop_stops_its_own_container(self):
        """Н22 (часть 6б2): «убрать и сервер» в режиме контейнера — свой вход останавливается, а не перезапускается своим NAT
        (до docker rm установщика его клиенты шли бы мимо выходов: стенд — 11–47 пакетов к сайту за мёртвым выходом)."""
        self.run_main(drop=True, mode="container")
        kw = self.dis.call_args.kwargs
        self.assertIs(kw.get("stop"), True)
        self.assertIs(kw.get("restart"), False)

    def test_keep_restarts_its_own_container(self):
        """«Оставить сервер»: свой вход — перезапуск, он снова делает NAT сам (клиенты остаются на связи — так задумано)."""
        self.run_main(drop=False, mode="container")
        kw = self.dis.call_args.kwargs
        self.assertFalse(kw.get("stop", False))
        self.assertIsNot(kw.get("restart", True), False)

    def test_marks_match(self):
        """Отметка «удаление остановило сервер» — одно имя у модуля и установщика."""
        self.assertIn(f"HOST_STOP_MARK={uninstall.STOP_MARK} ", SH)



class OwnStopTest(unittest.TestCase):
    """Н22: dismantle(stop=True) — свой вход останавливается (не перезапуск), и раньше, чем снят его страж (со своим NAT — после
    обновления с 1.26.0 — он пускал бы клиентов мимо выходов: стенд этапа 3.1, части 3г) и защита хоста (без своего NAT пакеты
    уходили бы с адресом клиента: проверка Х, Х1-04); чужой контейнер не трогается."""

    def setUp(self):
        import test_v127_installer as ti
        self.ti = ti
        self.d = ti.DismantleTest("test_the_rules_go_in_live")
        self.d.setUp()
        self.addCleanup(self.d.doCleanups)

    def run_it(self, own=True, fail=None, log=None, **kw):
        ti = self.ti
        j = ti.Journal()
        j.fail, j.log = fail or {}, j.log if log is None else log
        s = ti.Srv(j, own=own)
        with contextlib.ExitStack() as es:
            for p in j.patches():
                es.enter_context(p)
            es.enter_context(mock.patch.object(routernet, "input_dir", return_value=self.d.dir if own else None))
            es.enter_context(mock.patch.object(routernet, "LINK_MARK", self.d.mark))
            es.enter_context(mock.patch.object(routernet, "outguard_drop", side_effect=lambda: j.log.append(("outguard",))))
            done = routernet.dismantle("amnezia-awg2", s, None, **kw)
        return j.log, done

    @staticmethod
    def calls(log, what):
        return [i for i, x in enumerate(log) if x[:3] == ("docker", "POST", f"/containers/amnezia-awg2/{what}")]

    def test_stopped_not_restarted_before_the_host_guard_goes(self):
        log, done = self.run_it(restart=False, stop=True)
        stop = self.calls(log, "stop")
        self.assertEqual(len(stop), 1, log)
        self.assertFalse(self.calls(log, "restart"))
        self.assertLess(stop[0], log.index(("outguard",)))
        self.assertIn("amnezia-awg2 is stopped: it goes with the panel", done)
        router = [i for i, x in enumerate(log) if x[:2] == ("docker", "DELETE") and "awg-router-net" in str(x)]
        self.assertLess(stop[0], router[0], log)                # и раньше маршрутизатора
        self.assertFalse([x for x in log if x[0] == "ns"], log)  # страж не снимался: сети входа уже нет
        self.assertFalse([x for x in done if "guard" in x], done)

    def test_stop_wins_over_restart(self):
        log, _ = self.run_it(stop=True)
        self.assertEqual((len(self.calls(log, "stop")), len(self.calls(log, "restart"))), (1, 0), log)

    def test_not_stopped_keeps_the_guard(self):
        """Docker не остановил вход — ошибка до того, как снят хоть один страж: установщик повторит."""
        log = []
        with self.assertRaises(system.SysError):
            self.run_it(restart=False, stop=True, fail={"/stop": system.SysError("no answer")}, log=log)
        self.assertEqual(len(self.calls(log, "stop")), 1)
        self.assertFalse([x for x in log if x[0] in ("ns", "outguard")], log)

    def test_default_still_restarts(self):
        log, done = self.run_it()
        self.assertTrue(self.calls(log, "restart"))
        self.assertFalse(self.calls(log, "stop"))

    def test_not_ours_never_stopped(self):
        log, _ = self.run_it(own=False, restart=False, stop=True)
        self.assertFalse(self.calls(log, "stop") + self.calls(log, "restart"))

class FirewallMarkTest(unittest.TestCase):
    """Правило ufw, которое ставит панель (порт сервера на хосте, WireGuard на хосте), — с пометкой; ufw без пометок — без неё."""

    def host(self, comment_rc=0):
        calls = []

        class T:
            def native(self, cmd, **kw):
                calls.append(list(cmd))
                if cmd[:2] == ["ufw", "status"]:
                    return subprocess.CompletedProcess(cmd, 0, "Status: active\n", "")
                return subprocess.CompletedProcess(cmd, comment_rc if "comment" in cmd else 0, "", "")
        return T(), calls

    def test_marked(self):
        t, calls = self.host()
        system.open_firewall_udp(t, 4242)
        self.assertEqual(calls[1:], [["ufw", "allow", "4242/udp", "comment", "awg-router"]])
        self.assertIn('UFW_MARK=awg-router ', SH)

    def test_old_ufw_without_comments(self):
        t, calls = self.host(comment_rc=1)
        system.open_firewall_udp(t, 4242)
        self.assertEqual(calls[-1], ["ufw", "allow", "4242/udp"])


# =================================================================================== 2. «Убрать всё»: оболочка удаления
# Одна поддельная система на все команды, что трогает удаление: docker (контейнеры, образы), ufw (правила с пометками), dpkg,
# apt-mark, apt-get, rmmod, sysctl, systemctl, ip, ss. Состояние — FAKE_STATE (JSON), каждый вызов — строкой в LOG.
FAKE = r'''#!/usr/bin/env python3
import json, os, sys
tool = os.path.basename(sys.argv[0]); a = sys.argv[1:]
S = json.load(open(os.environ["FAKE_STATE"]))
open(os.environ["LOG"], "a").write(tool + " " + " ".join(a) + "\n")
def save():
    json.dump(S, open(os.environ["FAKE_STATE"], "w"))
def fail(name):
    return name in os.environ.get("FAILS", "").split(",")
C = S.setdefault("containers", {})
rc = 0
if tool == "docker":
    if S.get("docker_down"):                          # демон не отвечает: ошибкой отвечает любая команда
        sys.stderr.write("Cannot connect to the Docker daemon\n")
        sys.exit(1)
    if a[:2] == ["compose", "run"]:                   # модули панели: коды app.uninstall по очереди (run_rc), потом 0
        codes = S.get("run_rc", [])
        rc = codes.pop(0) if "app.uninstall" in a and codes else 0
        print(f"MODULE rc={rc}")
    elif a[:2] == ["container", "inspect"]:
        rc = 0 if a[-1] in C else 1
    elif a[:1] == ["update"]:
        rc = 0 if a[-1] in C else 1
        if a[-1] in C:
            C[a[-1]]["policy"] = a[1].split("=", 1)[1]
    elif a[:2] == ["image", "inspect"]:
        rc = 1 if S.get("no_image") else 0
        print("" if rc else "sha256:panel")
    elif a[:1] == ["inspect"] and "{{.State.Status}}" in a:
        if a[-1] not in C:
            sys.exit(1)
        print(C[a[-1]].get("status", "running"))
    elif a[:1] == ["ps"]:
        # остановленные — только с -a, как у настоящего: без этого «docker ps» вместо «docker ps -a» проходило, а у людей
        # остановленный сервер не нашёлся бы, и ключи ушли бы с папкой без вопроса (Я13б.09)
        seen = {n: c for n, c in C.items() if "-a" in a or "-aq" in a or c.get("status", "running") == "running"}
        if "--filter" in a:
            anc = a[a.index("--filter") + 1].split("=", 1)[1]
            print("\n".join(n for n, c in seen.items() if c.get("image") == anc))
        else:
            print("\n".join(seen))
    elif a[:1] == ["inspect"]:
        c = C.get(a[-1])
        if c is None:
            sys.exit(1)
        print(c.get("image", ""))
    elif a[:2] == ["rm", "-f"]:
        if a[2] not in C or fail("docker-rm"):
            sys.exit(1)
        del C[a[2]]
    elif a[:3] == ["image", "rm", "-f"]:
        S.setdefault("images_gone", []).append(a[3])
elif tool == "ufw":
    R = S.setdefault("ufw", [])
    if a[:2] == ["show", "added"]:
        print("Added user rules (see 'ufw status' for running firewall):")
        for r in R:
            print("ufw " + r)
    elif a[:1] == ["status"] and S.get("ufw_active"):
        print("Status: active")
        for r in R:
            print(r.split()[1] + " ALLOW Anywhere")
    elif a[:1] == ["delete"]:
        spec = " ".join(a[1:])
        left = [r for r in R if r != spec and not r.startswith(spec + " comment ")]
        rc = 0 if len(left) < len(R) else 1
        S["ufw"] = left
    elif a[:1] == ["allow"]:
        if "comment" in a and fail("ufw-comment"):
            sys.exit(1)
        spec = "allow " + a[1]
        R[:] = [r for r in R if r != spec and not r.startswith(spec + " comment ")]
        R.append(spec + (" comment '" + a[a.index("comment") + 1] + "'" if "comment" in a else ""))
elif tool == "dpkg":
    # -s: и у убранного пакета, от которого остались настройки («deinstall ok config-files»), код 0 — как у настоящего
    rc = 0 if a[-1] in S.get("pkgs", []) or a[-1] in S.get("pkgs_rc", []) else 1
    if rc == 0 and a[:1] == ["-s"]:
        print(f"Package: {a[-1]}\nStatus: " + ("install ok installed" if a[-1] in S.get("pkgs", []) else "deinstall ok config-files"))
elif tool == "modinfo":
    rc = 0 if S.get("modinfo") else 1
elif tool == "apt-mark":
    print("\n".join(S.get("auto", [])))
elif tool == "apt-get":
    if fail("apt"):
        sys.exit(100)
    S["pkgs"] = [p for p in S.get("pkgs", []) if p not in a]
elif tool == "rmmod":
    if fail("rmmod"):
        sys.exit(1)
    import shutil
    shutil.rmtree(os.path.join(os.environ["AWG_SYS_DIR"], "module", "amneziawg"), ignore_errors=True)
elif tool == "sysctl":
    if a[:2] == ["-n", "kernel.panic"]:
        print(S.get("panic", "0"))
    elif a[-1].startswith("kernel.panic="):
        S["panic"] = a[-1].split("=", 1)[1]
elif tool == "systemctl":
    if a[:1] == ["disable"] and fail("systemctl"):
        sys.exit(1)
elif tool == "ip":
    if a[:2] == ["-o", "link"]:
        print("\n".join(f"7: {i}: <POINTOPOINT,UP> mtu 1420" for i in S.get("awg_ifaces", [])))
    elif a[:2] == ["link", "show"]:
        rc = 0 if a[2] in S.get("ifaces", []) else 1
elif tool == "ss":
    for p in S.get("tcp_listen", []):
        print(f"tcp   LISTEN 0 4096 0.0.0.0:{p} 0.0.0.0:*")
save()
sys.exit(rc)
'''
TOOLS = ("docker", "ufw", "dpkg", "apt-mark", "apt-get", "rmmod", "sysctl", "systemctl", "ip", "ss", "modinfo")


def piece(start, end):
    a = SH.index(start)
    return SH[a:SH.index(end, a)]


@unittest.skipUnless(shutil.which("bash"), "needs bash")
class Shell(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        b = self.p("bin")
        os.makedirs(b)
        with open(os.path.join(b, "fake"), "w") as f:
            f.write(FAKE)
        os.chmod(os.path.join(b, "fake"), 0o755)
        for t in TOOLS:
            os.symlink(os.path.join(b, "fake"), os.path.join(b, t))
        self.state = self.p("state.json")
        self.log = self.p("log")
        self.S = {"containers": {}, "ufw": [], "pkgs": [], "auto": [], "panic": "0", "ifaces": [], "awg_ifaces": [],
                  "tcp_listen": []}
        self.save()
        self.panel = self.p("opt", "awg-router")
        os.makedirs(os.path.join(self.panel, "data"))
        with open(os.path.join(self.panel, "docker-compose.yml"), "w") as f:
            f.write("x")
        self.amn = self.p("etc", "amnezia", "amneziawg")
        self.env = {**os.environ, "PATH": f"{b}:{os.environ['PATH']}", "FAKE_STATE": self.state, "LOG": self.log,
                    "AWG_SYS_DIR": self.p("sys"), "AWGR_APT_SRC": self.p("apt", "sources.list.d"),
                    "AWGR_APT_KEYS": f'{self.p("apt", "trusted.gpg.d")} {self.p("keyrings")}',
                    "AWGR_APT_LISTS": self.p("apt", "lists")}
        for d in ("apt/sources.list.d", "apt/trusted.gpg.d", "keyrings", "apt/lists", "etc/modules-load.d",
                  "etc/modprobe.d", "etc/sysctl.d", "etc/systemd/system/multi-user.target.wants"):
            os.makedirs(self.p(*d.split("/")), exist_ok=True)

    def p(self, *parts):
        return os.path.join(self.tmp, *parts)

    def save(self):
        with open(self.state, "w") as f:
            json.dump(self.S, f)

    def now(self):
        with open(self.state) as f:
            return json.load(f)

    def touch(self, *parts, text="x"):
        path = self.p(*parts)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        return path

    def head(self):
        return (f'DIR="{self.panel}"; ENV_FILE="$DIR/.env"; SRV_DATA="$DIR/awg-server/data"; IMAGE=awg-router:latest\n'
                f'HOSTCONF="{self.amn}/awg0.conf"; HOST_UNIT="{self.p("etc", "systemd", "system")}/awg-quick@.service"\n'
                f'HOST_BIN="{self.p("usr", "local", "bin")}"; WG_BIN="{self.p("usr", "local", "lib", "awg-router")}"\n'
                f'AWG_SYS="{self.p("sys")}"; MODLOAD="{self.p("etc", "modules-load.d", "amneziawg.conf")}"\n'
                f'MODBLOCK="{self.p("etc", "modprobe.d", "awg-router-amneziawg.conf")}"\n'
                f'PANIC_CONF="{self.p("etc", "sysctl.d", "90-awg-router-panic.conf")}"\n'
                'ROUTER=awg-router-net; LINK_NET=awgr-link; SRV_NAME=amnezia-awg2\n'
                'ok() { echo "OK $1"; }; warn() { echo "WARN $1"; }; die() { echo "DIE $1"; exit 1; }; step() { :; }\n'
                'envget() { [ -f "$ENV_FILE" ] && grep -E "^$1=" "$ENV_FILE" | tail -1 | cut -d= -f2- || true; }\n')

    def run_sh(self, body, **env):
        open(self.log, "w").close()
        r = subprocess.run(["bash", "-uo", "pipefail", "-c", self.head() + body], env={**self.env, **env},
                           capture_output=True, text=True, timeout=30)
        with open(self.log) as f:
            return r, f.read().splitlines()

    def fns(self, *names):
        return 'UFW_MARK=awg-router; HOST_STOP_MARK=awgr-uninstall-stop\n' \
               'APT_SRC_DIR="${AWGR_APT_SRC:-/etc/apt/sources.list.d}"; APT_KEY_DIRS="${AWGR_APT_KEYS:-x}"\n' \
               'APT_LISTS="${AWGR_APT_LISTS:-/var/lib/apt/lists}"; AMN_PPA=\'ppa\\.launchpad(content)?\\.net/amnezia/ppa\'\n' \
               + "".join(sh_fn(n) for n in names)

    # --- исходные состояния
    def module(self):
        """Модуль, как его ставит установщик: пакет, загружен, файл загрузки, перезагрузка после сбоя ядра, источник Amnezia."""
        self.S["pkgs"] = ["amneziawg-dkms", "docker.io"]
        self.S["panic"] = "10"
        self.save()
        os.makedirs(self.p("sys", "module", "amneziawg"), exist_ok=True)
        self.touch("etc", "modules-load.d", "amneziawg.conf", text="amneziawg\n")
        self.touch("etc", "sysctl.d", "90-awg-router-panic.conf", text="kernel.panic = 10\n")
        self.touch("apt", "sources.list.d", "amnezia-ubuntu-ppa-noble.sources",
                   text="Types: deb\nURIs: https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu/\n")
        self.touch("apt", "sources.list.d", "ubuntu.sources", text="URIs: http://archive.ubuntu.com/ubuntu/\n")
        self.touch("apt", "trusted.gpg.d", "amnezia-ubuntu-ppa.gpg")
        self.touch("keyrings", "amnezia-ppa.gpg")
        self.touch("keyrings", "docker.gpg")
        self.touch("apt", "lists", "ppa.launchpadcontent.net_amnezia_ppa_ubuntu_dists_noble_InRelease")
        self.touch("apt", "lists", "archive.ubuntu.com_ubuntu_dists_noble_InRelease")

    def module_gone(self):
        n = self.now()
        return (not os.path.exists(self.p("sys", "module", "amneziawg")) and "amneziawg-dkms" not in n["pkgs"]
                and not os.path.exists(self.p("etc", "modules-load.d", "amneziawg.conf"))
                and not os.listdir(self.p("apt", "trusted.gpg.d"))
                and os.listdir(self.p("apt", "sources.list.d")) == ["ubuntu.sources"])


class SparesTest(Shell):
    """Отложенные копии сервера — его ключи и клиенты: «убрать сервер» уносит и их; только имена, которые даёт установщик."""

    def setup_spares(self):
        for n in ("amneziawg.removed-20261201-101010", "amneziawg.moved-20261202-111111", "amneziawg.removed-mine"):
            self.touch("etc", "amnezia", n, "awg0.conf")
        self.touch("opt", "awg-router", "awg-server", "data.old-20261203-121212", "awg0.conf")
        self.touch("opt", "awg-router", "awg-server", "data.old-keep", "awg0.conf")
        self.S["containers"] = {
            "amnezia-awg2-moved-20261204-131313": {"image": "sha256:moved"},
            "amnezia-awg2-app-20261204-141414": {"image": "sha256:app"},
            "amnezia-awg2-prev-20261204-151515": {"image": "sha256:shared"},
            "amnezia-awg-empty-20261204-161616": {"image": "sha256:empty"},
            "amnezia-awg2-mine": {"image": "sha256:mine"},
            "other": {"image": "sha256:shared"}}
        self.save()

    def test_all_copies_go(self):
        self.setup_spares()
        r, log = self.run_sh(self.fns("was_before", "hostdir_gone", "image_gone", "spares_gone") + "spares_gone\n")
        left = sorted(os.listdir(self.p("etc", "amnezia")))
        self.assertEqual(left, ["amneziawg.removed-mine"])                         # не имя установщика — не трогаем
        self.assertEqual(sorted(os.listdir(self.p("opt", "awg-router", "awg-server"))), ["data.old-keep"])
        self.assertEqual(sorted(self.now()["containers"]), ["amnezia-awg2-mine", "other"])
        gone = self.now()["images_gone"]
        self.assertEqual(sorted(gone), ["sha256:app", "sha256:empty", "sha256:moved"])   # образ, который ещё нужен, — нет
        self.assertIn("Removed 7 copies", r.stdout)

    def test_not_a_panel_folder(self):
        """Папка без файла панели — её `.old-*` не трогаем (как и папку саму)."""
        self.setup_spares()
        os.unlink(self.p("opt", "awg-router", "docker-compose.yml"))
        self.run_sh(self.fns("was_before", "hostdir_gone", "image_gone", "spares_gone") + "spares_gone\n")
        self.assertIn("data.old-20261203-121212", os.listdir(self.p("opt", "awg-router", "awg-server")))

    def test_container_not_removed_keeps_image(self):
        self.S["containers"] = {"amnezia-awg2-moved-20261204-131313": {"image": "sha256:moved"}}
        self.save()
        self.run_sh(self.fns("was_before", "hostdir_gone", "image_gone", "spares_gone") + "spares_gone\n", FAILS="docker-rm")
        self.assertNotIn("images_gone", self.now())

    def test_nothing_says_nothing(self):
        r, _ = self.run_sh(self.fns("was_before", "hostdir_gone", "image_gone", "spares_gone") + "spares_gone; echo rc=$?\n")
        self.assertNotIn("Removed", r.stdout)
        self.assertIn("rc=0", r.stdout)


class HostServerTest(Shell):
    """Сервер на хосте с «Remove them too» — совсем, а не в сторону (`.removed-<время>`); чужой конфиг рядом остаётся."""

    def server(self):
        self.touch("etc", "amnezia", "amneziawg", "awg0.conf")
        self.touch("etc", "amnezia", "amneziawg", "awgr-hold-awg0.nft")
        self.touch("etc", "amnezia", "amneziawg", "awgr-uninstall-stop", text="")

    def test_removed_for_good(self):
        self.server()
        r, log = self.run_sh(self.fns("was_before", "hostdir_gone", "host_server_files", "host_unit_off", "remove_host_server") + "remove_host_server\n")
        self.assertIn("systemctl disable --now awg-quick@awg0", log)
        self.assertFalse(os.path.exists(self.p("etc", "amnezia")))                  # и пустая /etc/amnezia
        self.assertNotIn("WARN", r.stdout)

    def test_keys_and_names_go_with_the_folder(self):
        """Н23 (часть 6б2): имена клиентов (clientsTable) и файлы ключей, которые приносит перенос из контейнера, — тоже прочь,
        и папка с ними (стенд: «other files in /etc/amnezia/amneziawg stay» — оставалась с ключом удалённого сервера)."""
        self.server()
        for n in ("clientsTable", "wireguard_server_private_key.key", "wireguard_server_public_key.key", "wireguard_psk.key"):
            self.touch("etc", "amnezia", "amneziawg", n)
        r, _ = self.run_sh(self.fns("was_before", "hostdir_gone", "host_server_files", "host_unit_off", "remove_host_server") + "remove_host_server\n")
        self.assertFalse(os.path.exists(self.p("etc", "amnezia")), r.stdout)
        self.assertNotIn("other files", r.stdout)

    def test_other_config_keeps_only_itself(self):
        self.server()
        for n in ("clientsTable", "wireguard_server_private_key.key"):
            self.touch("etc", "amnezia", "amneziawg", n)
        self.touch("etc", "amnezia", "amneziawg", "awg1.conf")
        self.run_sh(self.fns("was_before", "hostdir_gone", "host_server_files", "host_unit_off", "remove_host_server") + "remove_host_server\n")
        self.assertEqual(os.listdir(self.amn), ["awg1.conf"])

    def test_other_config_stays(self):
        self.server()
        self.touch("etc", "amnezia", "amneziawg", "awg1.conf")
        r, _ = self.run_sh(self.fns("was_before", "hostdir_gone", "host_server_files", "host_unit_off", "remove_host_server") + "remove_host_server\n")
        self.assertEqual(os.listdir(self.amn), ["awg1.conf"])
        self.assertIn("other files in", r.stdout)

    def test_refused_interface_down(self):
        self.server()
        self.S["ifaces"] = ["awg0"]
        self.save()
        wants = self.touch("etc", "systemd", "system", "multi-user.target.wants", "awg-quick@awg0.service")
        r, log = self.run_sh(self.fns("was_before", "hostdir_gone", "host_server_files", "host_unit_off", "remove_host_server") + "remove_host_server\n", FAILS="systemctl")
        self.assertIn("ip link del awg0", log)
        self.assertFalse(os.path.lexists(wants))
        self.assertIn("could not be stopped", r.stdout)
        self.assertFalse(os.path.exists(self.p("etc", "amnezia", "amneziawg", "awg0.conf")))

    def test_refused_but_not_running_says_nothing(self):
        self.server()
        r, log = self.run_sh(self.fns("was_before", "hostdir_gone", "host_server_files", "host_unit_off", "remove_host_server") + "remove_host_server\n", FAILS="systemctl")
        self.assertNotIn("ip link del awg0", log)
        self.assertNotIn("WARN", r.stdout)


class UfwTest(Shell):
    """Правила ufw портов панели: с пометкой — все (и прежние порты), без пометки — нынешние; 80 — пока его никто не слушает."""

    def rules(self, *r):
        self.S["ufw"] = list(r)
        self.save()

    def test_marked_and_current(self):
        self.rules("allow 22/tcp", "allow 8443/tcp", "allow 41000/udp comment 'awg-router'",
                   "allow 39000/udp comment 'awg-router'", "allow 51820/udp", "allow 52000/udp", "allow 80/tcp comment 'awg-router'",
                   "allow 443/tcp comment 'site'")
        r, _ = self.run_sh(self.fns("tcp_busy", "ufw_gone") + "ufw_gone 8443 51820 ''\n")
        self.assertEqual(self.now()["ufw"], ["allow 22/tcp", "allow 52000/udp", "allow 443/tcp comment 'site'"])
        self.assertIn("Removed 5 ufw rules", r.stdout)

    def test_port80_listened_stays(self):
        self.rules("allow 80/tcp", "allow 8443/tcp comment 'awg-router'")
        self.S["tcp_listen"] = [80]
        self.save()
        r, _ = self.run_sh(self.fns("tcp_busy", "ufw_gone") + "ufw_gone 8443\n")
        self.assertEqual(self.now()["ufw"], ["allow 80/tcp"])
        self.assertIn("TCP 80 stays open", r.stdout)

    def test_no_rule_no_word(self):
        """Правила для 80 нет — и строки «TCP 80 остаётся открытым» нет, хоть его и слушают; чужих правил ufw не трогает вовсе."""
        self.rules("allow 22/tcp")
        self.S["tcp_listen"] = [80]
        self.save()
        r, log = self.run_sh(self.fns("tcp_busy", "ufw_gone") + "ufw_gone 8443 51820\n")
        self.assertNotIn("TCP 80", r.stdout)
        self.assertFalse([x for x in log if x.startswith("ufw delete")], log)

    def test_port80_free_goes_only_marked(self):
        """Порт 80 свободен: правило с пометкой панели — прочь, без пометки (было до панели или от 1.26.0 — не узнать) остаётся,
        и об этом строка; чужая пометка — чужое правило, без слов (Ч6.31, владелец 2026-12-16, «Д»)."""
        for rule, left, word in (("allow 80/tcp comment 'awg-router'", False, False), ("allow 80/tcp", True, True),
                                 ("allow 80/tcp comment 'site'", True, False)):
            self.rules(rule)
            self.S["tcp_listen"] = [8080]
            self.save()
            r, _ = self.run_sh(self.fns("tcp_busy", "ufw_gone") + "ufw_gone ''\n")
            self.assertEqual(self.now()["ufw"], [rule] if left else [], rule)
            self.assertEqual("ufw delete allow 80/tcp" in r.stdout, word, rule)

    def test_port80_rule_from_before_gets_no_mark(self):
        """Установка: правило 80/tcp, которое уже есть, чужое — не помечать (иначе «убрать всё» закрыло бы сайт, остановленный в
        эту минуту); нет его — поставить со своей пометкой; своё остаётся своим (Ч6.31)."""
        for have, want in ((["allow 80/tcp"], ["allow 80/tcp"]), (["allow 80/tcp comment 'site'"], ["allow 80/tcp comment 'site'"]),
                           ([], ["allow 80/tcp comment 'awg-router'"]),
                           (["allow 80/tcp comment 'awg-router'"], ["allow 80/tcp comment 'awg-router'"])):
            self.rules(*have)
            r, _ = self.run_sh(self.fns("ufw_allow", "ufw_allow_web") + "ufw_allow_web 80; echo rc=$?\n")
            self.assertEqual(self.now()["ufw"], want, have)
            self.assertIn("rc=0", r.stdout)

    def firewall(self, port, *have, access="public"):
        """Шаг установщика «firewall» с этим портом панели."""
        self.S["ufw_active"] = True
        self.rules(*have)
        step = piece("if command -v ufw >/dev/null && ufw status 2>/dev/null | grep \"Status: active\" >/dev/null; then\n  if [ \"$ACCESS\"", '\n  [ -n "$AWG_PORT" ]')
        r, _ = self.run_sh(self.fns("ufw_allow", "ufw_allow_web") + f"ACCESS={access}; PANEL_PORT={port}\n" + step + "\nfi; echo rc=$?\n")
        self.assertIn("rc=0", r.stdout, r.stderr)
        return self.now()["ufw"]

    def test_panel_on_443_beside_a_sites_rule(self):
        """Панель на 443 (1.27.0): разрешение 443/tcp, которое было до неё, — чужое, как и у порта 80: пометки не получает, удаление панели его
        не трогает и говорит об этом; своё — ставится и уходит. Прежнее правило другого порта — по-прежнему с пометкой."""
        ours, own80 = "allow 443/tcp comment 'awg-router'", "allow 80/tcp comment 'awg-router'"
        for have, left, word in (("allow 443/tcp", True, True), ("allow 443/tcp comment 'site'", True, False), (ours, False, False), (None, False, False)):
            got = self.firewall(443, *([have] if have else []))
            self.assertEqual(sorted(got), sorted([have or ours, own80]), have)
            r, _ = self.run_sh(self.fns("tcp_busy", "ufw_gone") + "ufw_gone 443 51820\n")
            self.assertEqual(self.now()["ufw"], [have] if left else [], have)
            self.assertEqual("TCP 443 stays open in ufw: the rule is not marked" in r.stdout, word, have)
        self.assertEqual(self.firewall(8443, "allow 8443/tcp"), ["allow 8443/tcp comment 'awg-router'", own80])
        self.assertEqual(self.firewall(80, "allow 80/tcp"), ["allow 80/tcp"])
        self.assertEqual(self.firewall(443, access="ssh"), [])

    def test_443_taken_by_a_site_since_stays(self):
        """Панель переехала с 443 на другой порт, и 443 слушает сайт — наше правило остаётся; о чужом 443 при панели на другом порту — ни слова."""
        self.rules("allow 443/tcp comment 'awg-router'", "allow 8443/tcp comment 'awg-router'")
        self.S["tcp_listen"] = [443]
        self.save()
        r, _ = self.run_sh(self.fns("tcp_busy", "ufw_gone") + "ufw_gone 8443\n")
        self.assertEqual(self.now()["ufw"], ["allow 443/tcp comment 'awg-router'"])
        self.assertIn("TCP 443 stays open in ufw: a program on this server listens there", r.stdout)
        self.rules("allow 443/tcp")
        r, _ = self.run_sh(self.fns("tcp_busy", "ufw_gone") + "ufw_gone 8443\n")
        self.assertEqual((self.now()["ufw"], r.stdout), (["allow 443/tcp"], ""))

    def test_leftovers_name_only_our_rule_of_443(self):
        """«Left on the server»: команду убрать правило 443 панель даёт, только если оно её."""
        self.touch("opt", "awg-router", ".env", text="PANEL_PORT=443\n")
        self.S["ufw_active"] = True
        for rule, word in (("allow 443/tcp", False), ("allow 443/tcp comment 'awg-router'", True)):
            self.rules(rule)
            r, _ = self.run_sh(self.fns("was_before", "leftovers") + "leftovers\n")
            self.assertEqual("ufw delete allow 443/tcp" in r.stdout, word, r.stdout + r.stderr)

    def test_no_args_no_ufw(self):
        r, _ = self.run_sh(self.fns("tcp_busy", "ufw_gone") + "ufw() { return 127; }; ufw_gone; echo rc=$?\n")
        self.assertIn("rc=0", r.stdout)

    def test_allow_marks(self):
        r, log = self.run_sh(self.fns("ufw_allow") + "ufw_allow 41000/udp && ufw_allow 41000/udp && echo ok\n")
        self.assertEqual(self.now()["ufw"], ["allow 41000/udp comment 'awg-router'"])
        self.assertIn("ok", r.stdout)

    def test_allow_old_ufw(self):
        self.run_sh(self.fns("ufw_allow") + "ufw_allow 41000/udp\n", FAILS="ufw-comment")
        self.assertEqual(self.now()["ufw"], ["allow 41000/udp"])

    def test_installer_marks_its_rules(self):
        """Все места, где установщик открывает порт в ufw, — через пометку (иначе «убрать всё» не найдёт прежние порты)."""
        body = SH.split("if [ \"$UNINSTALL\" = 1 ]", 1)[1]
        self.assertNotRegex(body, r"\bufw allow ")
        self.assertGreaterEqual(body.count("ufw_allow "), 4)


class ModuleTest(Shell):
    """Модуль ядра, его источник и файлы — только если на сервере не осталось другого AmneziaWG."""

    def test_removed(self):
        self.module()
        r, log = self.run_sh(self.fns("other_awg", "module_there", "ppa_gone", "module_gone")
                             + "module_there && ! other_awg && module_gone\n")
        self.assertTrue(self.module_gone(), (log, r.stdout))
        self.assertLess(log.index("rmmod amneziawg"), next(i for i, x in enumerate(log) if x.startswith("apt-get remove")))
        self.assertEqual(self.now()["panic"], "0")                             # и в работающем ядре
        self.assertFalse(os.path.exists(self.p("etc", "sysctl.d", "90-awg-router-panic.conf")))
        self.assertEqual(os.listdir(self.p("keyrings")), ["docker.gpg"])
        self.assertEqual(os.listdir(self.p("apt", "lists")), ["archive.ubuntu.com_ubuntu_dists_noble_InRelease"])
        self.assertIn("docker.io", self.now()["pkgs"])

    def test_own_panic_setting_untouched(self):
        """kernel.panic, который человек поставил сам (не 10), удаление не трогает."""
        self.module()
        self.S["panic"] = "30"
        self.save()
        self.run_sh(self.fns("other_awg", "module_there", "ppa_gone", "module_gone") + "module_gone\n")
        self.assertEqual(self.now()["panic"], "30")

    def test_tools_only_when_apt_put_them(self):
        self.module()
        self.S["pkgs"] += ["amneziawg-tools"]
        self.save()
        self.run_sh(self.fns("other_awg", "module_there", "ppa_gone", "module_gone") + "module_gone\n")
        self.assertIn("amneziawg-tools", self.now()["pkgs"])
        self.S = self.now()
        self.S["pkgs"] = ["amneziawg", "amneziawg-dkms", "amneziawg-tools"]
        self.S["auto"] = ["amneziawg-tools", "dkms"]
        self.save()
        self.run_sh(self.fns("other_awg", "module_there", "ppa_gone", "module_gone") + "module_gone\n")
        self.assertEqual(self.now()["pkgs"], [])

    def test_in_use_unloads_at_reboot(self):
        self.module()
        r, log = self.run_sh(self.fns("other_awg", "module_there", "ppa_gone", "module_gone") + "module_gone\n",
                             FAILS="rmmod")
        self.assertIn("unloads at the next reboot", r.stdout)
        self.assertNotIn("amneziawg-dkms", self.now()["pkgs"])

    def test_apt_refused_says_so(self):
        self.module()
        r, _ = self.run_sh(self.fns("other_awg", "module_there", "ppa_gone", "module_gone") + "module_gone\n", FAILS="apt")
        self.assertIn("Could not remove the AmneziaWG kernel module", r.stdout)

    def other(self, how):
        self.module()
        if how == "container":
            self.S["containers"] = {"amnezia-awg2": {"image": "sha256:app"}}
        elif how == "iface":
            self.S["awg_ifaces"] = ["awg9"]
        self.save()
        if how == "conf":
            self.touch("etc", "amnezia", "amneziawg", "awg1.conf")
        return self.run_sh(self.fns("other_awg", "module_there", "ppa_gone", "module_gone")
                           + "if module_there && ! other_awg; then module_gone; fi\n")

    def kept(self, how):
        self.other(how)
        self.assertTrue(os.path.exists(self.p("sys", "module", "amneziawg")), how)
        self.assertIn("amneziawg-dkms", self.now()["pkgs"])
        self.assertTrue(os.path.exists(self.p("apt", "sources.list.d", "amnezia-ubuntu-ppa-noble.sources")))
        self.assertTrue(os.path.exists(self.p("etc", "modules-load.d", "amneziawg.conf")))

    def test_container_not_made_by_the_panel_keeps_it(self):
        self.kept("container")

    def test_awg_interface_of_another_program_keeps_it(self):
        self.kept("iface")

    def test_another_config_on_the_host_keeps_it(self):
        self.kept("conf")

    def test_debian_source(self):
        """Debian: источник установщика `amnezia-ppa.list` и его ключ в keyrings."""
        self.touch("apt", "sources.list.d", "amnezia-ppa.list",
                   text="deb [signed-by=/usr/share/keyrings/amnezia-ppa.gpg] https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu focal main\n")
        self.touch("keyrings", "amnezia-ppa.gpg")
        r, _ = self.run_sh(self.fns("module_there", "ppa_gone") + "module_there && ppa_gone\n")
        self.assertEqual(os.listdir(self.p("apt", "sources.list.d")), [])
        self.assertEqual(os.listdir(self.p("keyrings")), [])
        self.assertIn("Removed the Amnezia source", r.stdout)


class UninstallFlowTest(Shell):
    """Удаление целиком (функция uninstall установщика) на поддельной системе: какие ответы что уносят."""

    def flow(self, answers, host=False, ours=True, foreign=False, extra=""):
        with open(os.path.join(self.panel, ".env"), "w") as f:
            f.write(f"AWG_MODE={'host' if host else 'container'}\nPANEL_PORT=8443\n")
        if host:
            self.touch("etc", "amnezia", "amneziawg", "awg0.conf", text="[Interface]\nListenPort = 51820\n")
        elif ours:
            self.touch("opt", "awg-router", "awg-server", "data", "awg0.conf", text="[Interface]\nListenPort = 51821\n")
            self.S["containers"]["amnezia-awg2"] = {"image": "sha256:own"}
        if foreign:
            self.S["containers"]["amnezia-awg2"] = {"image": "sha256:app"}
        self.touch("opt", "awg-router", "awg-server", "wg", "awgw0.conf", text="[Interface]\nListenPort = 51822\n")
        self.S["ufw"] = ["allow 22/tcp", "allow 8443/tcp comment 'awg-router'", "allow 80/tcp comment 'awg-router'",
                         "allow 51820/udp", "allow 51821/udp", "allow 51822/udp comment 'awg-router'",
                         "allow 40000/udp comment 'awg-router'"]
        self.S["containers"]["amnezia-awg2-moved-20261204-131313"] = {"image": "sha256:moved"}
        self.save()
        self.touch("etc", "amnezia", "amneziawg.removed-20261201-101010", "awg0.conf")
        self.touch("etc", "modprobe.d", "awg-router-amneziawg.conf")
        self.module()
        # своего контейнера в поддельном docker нет «монтирований» — свой ли он, скажет подмена our_container
        stubs = (f'our_container() {{ [ "{1 if ours and not foreign else 0}" = 1 ]; }}\n'
                 'ask() { REPLY="${ANSWERS%%,*}"; ANSWERS="${ANSWERS#*,}"; }\n'
                 'choose() { CHOICE="${ANSWERS%%,*}"; ANSWERS="${ANSWERS#*,}"; echo "Q $1"; }\n'
                 'own_session() { "$@"; }; app_autostart_back() { :; }; recover_cut() { :; }; trap() { :; }\n'
                 'remove_host_runtime() { echo "remove_host_runtime"; }; router_down() { echo "router_down"; }\n'
                 + sh_fn("host_server_files"))
        body = (piece("docker_up() {", "# Is anything of 1.27.0 here that only")
                + piece("our_container() {", "if [ \"$UNINSTALL\" = 1 ]").replace("our_container() {", "_ours_unused() {", 1)
                + stubs + extra + "uninstall\necho rc=$?\n")
        return self.run_sh(body, ANSWERS=answers + ",")

    def test_host_remove_everything(self):
        """Режим хоста, «убрать» сервер и настройки: сервер совсем, копии, ufw всех портов панели, модуль, источник, файлы."""
        r, log = self.flow("yes,2,2", host=True)
        self.assertIn("rc=0", r.stdout, r.stdout + r.stderr)
        self.assertFalse(os.path.exists(self.p("etc", "amnezia")), r.stdout)
        self.assertEqual(self.now()["ufw"], ["allow 22/tcp", "allow 51821/udp"])      # 51821 — не порт этого сервера
        self.assertTrue(self.module_gone())
        self.assertFalse(os.path.exists(self.p("etc", "modprobe.d", "awg-router-amneziawg.conf")))
        self.assertNotIn("amnezia-awg2-moved-20261204-131313", self.now()["containers"])
        self.assertFalse(os.path.exists(self.panel))
        self.assertIn("Docker stays", r.stdout)
        self.assertIn("docker.io", self.now()["pkgs"])

    def test_container_remove_server_keep_settings(self):
        """Свой контейнер, «убрать» сервер, настройки оставить: ключи сервера и копии — прочь, система — не трогается."""
        r, log = self.flow("yes,2,1")
        self.assertFalse(os.path.exists(os.path.join(self.panel, "awg-server", "data")), r.stdout)
        self.assertTrue(os.path.exists(os.path.join(self.panel, ".env")))
        self.assertFalse(os.path.exists(self.p("etc", "amnezia", "amneziawg.removed-20261201-101010")))
        self.assertNotIn("amnezia-awg2-moved-20261204-131313", self.now()["containers"])
        self.assertEqual(len(self.now()["ufw"]), 7)                                   # система — только при «убрать всё»
        self.assertTrue(os.path.exists(self.p("sys", "module", "amneziawg")))
        self.assertNotIn("Docker stays", r.stdout)

    def test_container_remove_everything(self):
        r, log = self.flow("yes,2,2")
        self.assertEqual(self.now()["ufw"], ["allow 22/tcp", "allow 51820/udp"])      # 51820 — не порт этого сервера
        self.assertTrue(self.module_gone())

    def test_keep_server_touches_nothing_of_the_system(self):
        r, log = self.flow("yes,1,2", host=True)
        self.assertTrue(os.path.exists(self.p("etc", "amnezia", "amneziawg", "awg0.conf")))
        self.assertTrue(os.path.exists(self.p("etc", "amnezia", "amneziawg.removed-20261201-101010")))
        self.assertIn("amnezia-awg2-moved-20261204-131313", self.now()["containers"])
        self.assertEqual(len(self.now()["ufw"]), 7)
        self.assertTrue(os.path.exists(self.p("sys", "module", "amneziawg")))
        self.assertNotIn("systemctl disable --now awg-quick@awg0", log)

    def test_foreign_container_remove_settings(self):
        """Контейнер AmneziaWG не панелью (о сервере не спрашивают), «убрать» настройки: ufw панели — прочь, модуль и его
        источник остаются (тот контейнер может работать на модуле), копии сервера — не трогаются (сервер не убирали)."""
        r, log = self.flow("yes,2", ours=False, foreign=True)
        self.assertIn("was not made by the panel and stays", r.stdout)
        self.assertEqual(self.now()["ufw"], ["allow 22/tcp", "allow 51820/udp", "allow 51821/udp"])
        self.assertTrue(os.path.exists(self.p("sys", "module", "amneziawg")))
        self.assertIn("amneziawg-dkms", self.now()["pkgs"])
        self.assertTrue(os.path.exists(self.p("etc", "modules-load.d", "amneziawg.conf")))
        self.assertFalse(os.path.exists(self.p("etc", "modprobe.d", "awg-router-amneziawg.conf")))
        self.assertTrue(os.path.exists(self.p("etc", "amnezia", "amneziawg.removed-20261201-101010")))

    def test_keep_after_a_cut_removal_starts_it_again(self):
        """Н21: прошлое удаление «убрать» остановило сервер на хосте и оборвалось; теперь ответ «оставить» — сервер снова
        работает (иначе «Done. The AmneziaWG server keeps running» при остановленном и выключенном), отметка — прочь."""
        self.touch("etc", "amnezia", "amneziawg", "awgr-uninstall-stop", text="")
        r, log = self.flow("yes,1,1", host=True)
        self.assertIn("systemctl enable --now awg-quick@awg0", log)
        self.assertFalse(os.path.exists(self.p("etc", "amnezia", "amneziawg", "awgr-uninstall-stop")))
        self.assertIn("runs again", r.stdout)

    def test_keep_without_the_mark_leaves_the_service(self):
        r, log = self.flow("yes,1,1", host=True)
        self.assertNotIn("systemctl enable --now awg-quick@awg0", log)

    def test_host_remove_server_takes_own_container_files_left_by_the_move(self):
        """Н23: режим хоста после переноса «контейнер → хост» — файлы своего контейнера (копия ключей сервера) остались в
        папке панели; «убрать сервер, оставить настройки» уносит и их, настройки остаются."""
        self.touch("opt", "awg-router", "awg-server", "data", "awg0.conf", text="[Interface]\nListenPort = 51821\n")
        r, _ = self.flow("yes,2,1", host=True)
        self.assertFalse(os.path.exists(os.path.join(self.panel, "awg-server", "data")), r.stdout)
        self.assertTrue(os.path.exists(os.path.join(self.panel, ".env")))
        self.assertIn("from before the move to the host removed", r.stdout)

    def test_host_keep_server_keeps_own_container_files(self):
        self.touch("opt", "awg-router", "awg-server", "data", "awg0.conf", text="[Interface]\nListenPort = 51821\n")
        self.flow("yes,1,1", host=True)
        self.assertTrue(os.path.exists(os.path.join(self.panel, "awg-server", "data", "awg0.conf")))

    def test_container_remove_everything_takes_the_host_runtime(self):
        """Н24: режим контейнера после возврата из режима хоста — программы и файл службы, которые панель ставила для сервера
        на хосте, остались; «убрать всё» уносит и их (а «оставить настройки» систему не трогает)."""
        r, _ = self.flow("yes,2,2")
        self.assertIn("remove_host_runtime", r.stdout)

    def test_container_keep_settings_leaves_the_host_runtime(self):
        r, _ = self.flow("yes,2,1")
        self.assertNotIn("remove_host_runtime", r.stdout)

    def test_host_runtime_stays_with_a_config_on_the_host(self):
        """Конфиг AmneziaWG на хосте (чужой туннель) — программы и файл службы панели остаются: он может ими работать."""
        self.touch("etc", "amnezia", "amneziawg", "awg1.conf")
        r, _ = self.flow("yes,2,2")
        self.assertNotIn("remove_host_runtime", r.stdout)

    def test_ports_read_before_the_files_go(self):
        """Порты серверов для ufw — из их конфигов до того, как файлы ушли (иначе правило старого порта без пометки осталось бы)."""
        u = sh_fn("uninstall")
        self.assertLess(u.index('ports+=("$(conf_port "$HOSTCONF")")'), u.index("remove_host_server"))
        self.assertLess(u.index('ports+=("$(conf_port "$wgd/awgw0.conf")")'), u.index('rm -rf "$wgd"'))


if __name__ == "__main__":
    unittest.main()

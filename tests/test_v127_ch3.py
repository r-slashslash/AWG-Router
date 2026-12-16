"""1.27.0, решения проверки Ч, часть 3: удаление панели. Docker не отвечает — удаление останавливается до первого вопроса, а
ключи сервера AmneziaWG, чьего контейнера нет, вопрос называет (Ч4а.01); модуль удаления умер — ещё раз, потом остановка, и та
же команда доводит (Ч4а.09, Ч5.10); повтор оборванного удаления в режиме контейнера не закрывает вход (Ч6.02); перенос
«контейнер → хост», оборванный на любом шаге, доводит или возвращает следующий запуск и удаление (Ч4б.03, Ч4б.04, Ч6.03);
строки удаления — словами, а не ключами, и не «остаются», когда уходят (Ч1б.05); модуль ядра и источник Amnezia, которые были до
панели, «убрать всё» оставляет (ответ «Е» владельца 2026-12-16); три защиты установщика, которые не держал ни один тест
(Ч4б.12). Каждая защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне репозитория)."""
import contextlib
import io
import json
import os
<<<<<<< HEAD
=======
import re
>>>>>>> v1.27.0
import shutil
import sys
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, HERE)

from app import config, dnsaway, routernet, selfupdate, socksbox, system, uninstall, wginput  # noqa: E402
import test_v127_newinstall as tn  # noqa: E402
import test_v127_p5 as p5  # noqa: E402
import test_v127_p6 as p6  # noqa: E402
import test_v127_rm as rm  # noqa: E402
from test_v127_f2 import keep_hup  # noqa: E402
from test_v127_p5 import SH, between, sh_fn  # noqa: E402

MOVED = "amnezia-awg2-moved-20261216-101010"
IMAGES = {"sha256:" + "1" * 64: {"refs": ["awg-router:latest", "awg-router-net:latest", "amnezia-awg2:latest"], "arch": "amd64"}}


# ======================================================================= перенос «контейнер → хост», оборванный посередине
class RecoverMoveTest(p6._HostBase):
    """Ч4б.03, Ч4б.04, Ч6.03: recover_cut решает по тому, что есть. Подделка Docker отвечает на `docker inspect amnezia-awg2` и
    образом с этим именем — как настоящий (из-за этого прежняя проверка «контейнера нет» не срабатывала никогда)."""

    def setUp(self):
        super().setUp()
        shutil.rmtree(self.etc)                              # сервера на хосте ещё нет
        with open(self.env_file, "w") as f:
            f.write("PANEL_PORT=1\nAWG_MODE=host\n")
        with open(os.path.join(self.bin, "ip"), "w") as f:   # awg0 не поднимается — по просьбе теста
            f.write('#!/bin/bash\necho "ip $*" >> "$DOCKER_LOG"\n[ "${NO_AWG0:-}" = 1 ] && [ "$2" = show ] && exit 1\nexit 0\n')

    def cut(self, containers, line2="amnezia-awg2 always", first="container"):
        with open(self.mode_from, "w") as f:
            f.write(first + "\n" + (line2 + "\n" if line2 else ""))
        with open(self.state, "w") as f:
            json.dump({"containers": containers, "images": json.loads(json.dumps(IMAGES))}, f)

    def own(self, **kw):
        return {"status": "exited", "policy": "no", "mounts": ["/lib/modules", self.srv], **kw}

    def host(self):
        os.makedirs(self.etc)
        with open(os.path.join(self.etc, "awg0.conf"), "w") as f:
            f.write(p6.HOST_CONF)

    def off(self, name="amnezia-awg2"):
        with open(os.path.join(self.data, "awg-off.json"), "w") as f:
            json.dump({"mode": "container", "name": name, "own": True, "policy": "always"}, f)

    def recover(self, **env):
        return self.run_sh(self.vars() + "IMAGE=awg-router:latest\n" + p5.UFW + sh_fn("conf_port") + sh_fn("has_1270")
                           + sh_fn("recover_move") + p6.RECOVER
                           + 'echo "MOVED=$HOST_MOVED MODE=$AWG_MODE PREV=$PREV_AWG_MODE"\n', **env)

    def back(self, r, ls, name="amnezia-awg2", policy="always", status="running"):
        """Сервер снова в своём контейнере, режим — контейнер, отметки перехода нет."""
        c = self.get_state()
        self.assertEqual([n for n in c if "-moved-" in n], [], r.stdout)
        self.assertEqual((c[name]["policy"], c[name]["status"]), (policy, status), r.stdout + r.stderr)
        self.assertIn("MODE=container PREV=container", r.stdout)
        self.assertEqual(self.env_mode(), "container")
        self.assertFalse(os.path.exists(self.mode_from))
        self.assertNotIn(f"docker start {MOVED}", ls)

    def test_renamed_no_server_on_the_host(self):
        """mh2: контейнер отложен, конфига хоста ещё нет — имя, автозапуск и запуск назад, раньше, чем что-то решать."""
        self.cut({MOVED: self.own()})
        r, ls = self.recover()
        self.back(r, ls)
        self.assertIn("the server is in amnezia-awg2 again", r.stdout)

    def test_renamed_without_the_second_line(self):
        self.cut({MOVED: self.own()}, line2="")
        self.back(*self.recover())

    def test_stopped_not_renamed(self):
        """mh1: остановлен, ещё под своим именем — автозапуск и запуск назад (раньше: «is stopped and stays so», VPN нет)."""
        self.cut({"amnezia-awg2": self.own()})
        self.back(*self.recover())

    def test_nothing_begun_container_untouched(self):
        """Переход остановился до переноса («нет образа»): контейнер как был, и остановленный человеком — тоже."""
        for c in (self.own(status="running", policy="always"), self.own(status="exited", policy="always")):
            with open(self.env_file, "w") as f:
                f.write("AWG_MODE=host\n")
            self.cut({"amnezia-awg2": c}, line2="")
            r, ls = self.recover()
            self.back(r, ls, status=c["status"])
            self.assertFalse([x for x in ls if x.startswith(("docker start", "docker update"))], ls)

    def test_switched_off_in_the_panel_stays_off(self):
        for c in ({MOVED: self.own()}, {"amnezia-awg2": self.own()}):
            with open(self.env_file, "w") as f:
                f.write("AWG_MODE=host\n")
            self.cut(c, line2="amnezia-awg2 no")
            self.off()
            r, ls = self.recover()
            self.back(r, ls, policy="no", status="exited")
            self.assertIn("switched off as in the panel", r.stdout)

    def test_server_on_the_host_in_service(self):
        """mh4: служба на хосте включена — переход состоялся: режим хоста, служба работает, порт в ufw, отметки нет; второй
        сервер рядом не ставится, отложенный контейнер лежит."""
        self.cut({MOVED: self.own()})
        self.host()
        r, ls = self.recover(UFW="active")
        self.assertIn("MODE=host PREV=host", r.stdout, r.stdout + r.stderr)
        self.assertEqual(self.env_mode(), "host")
        self.assertIn("systemctl enable --now awg-quick@awg0", ls)
        self.assertIn("ufw allow 51820/udp comment awg-router", ls)
        self.assertIn(MOVED, self.get_state())
        self.assertFalse(os.path.exists(self.mode_from))
        self.assertIn("it is finished now", r.stdout)
        self.assertNotIn("run the same command again", r.stdout)

    def test_server_on_the_host_switched_off(self):
        """Выключенный в панели переехал: запись — о хосте; служба не включается и не запускается."""
        self.cut({MOVED: self.own()}, line2="amnezia-awg2 no")
        self.host()
        self.off_record()
        r, ls = self.recover()
        self.assertIn("MODE=host PREV=host", r.stdout)
        self.assertFalse([x for x in ls if x.startswith("systemctl enable")], ls)
        self.assertIn(MOVED, self.get_state())

    def test_host_config_written_service_not_enabled(self):
        """mh3: конфиг хоста есть, служба ещё не включена (файлов правил «до панели» может не быть — её клиенты шли бы мимо
        выходов): назад в контейнер, написанное на хосте — в сторону, службу не запускать."""
        self.cut({MOVED: self.own()})
        self.host()
        r, ls = self.recover(SYSTEMCTL_REFUSE="is-enabled")
        self.back(r, ls)
        self.assertTrue([x for x in ls if "app.movehost undo" in x], ls)
        self.assertFalse([x for x in ls if x.startswith("systemctl enable")], ls)
        self.assertFalse(os.path.exists(os.path.join(self.etc, "awg0.conf")))
        self.assertTrue([n for n in os.listdir(self.etc) if n.startswith("awg0.conf.failed-")])

    def test_server_on_the_host_does_not_come_up(self):
        self.cut({MOVED: self.own()})
        self.host()
        r, ls = self.recover(NO_AWG0="1")
        self.back(r, ls)
        self.assertTrue([x for x in ls if "app.movehost undo" in x], ls)

    def test_not_made_by_the_panel_starts_behind_the_gate(self):
        """Контейнер не панелью, который вела панель (есть маршрутизатор): запуск — `app.leave --start`, автозапуск «no»
        остаётся (его запускает панель): своим NAT он вёл бы клиентов мимо выходов до её прохода."""
        for name in (MOVED, "amnezia-awg2"):
            with open(self.env_file, "w") as f:
                f.write("AWG_MODE=host\n")
            self.cut({name: self.own(mounts=["/x"]), "awg-router-net": {"status": "running"}}, line2="amnezia-awg2 no")
            r, ls = self.recover()
            self.back(r, ls, policy="no")
            self.assertTrue([x for x in ls if "app.leave --start amnezia-awg2" in x], ls)
            self.assertNotIn("docker start amnezia-awg2", ls)

    def test_not_made_by_the_panel_new_install(self):
        """Новая установка с переносом сразу на хост: панель этот контейнер ещё не вела — его автозапуск и обычный запуск, а
        режим — как до установки: та же команда спросит то же самое."""
        self.cut({"amnezia-awg-moved-20261216-101010": self.own(mounts=["/x"])}, line2="amnezia-awg unless-stopped", first="new")
        r, ls = self.recover()
        c = self.get_state()["amnezia-awg"]
        self.assertEqual((c["policy"], c["status"]), ("unless-stopped", "running"))
        self.assertIn("docker start amnezia-awg", ls)
        self.assertIn("MODE= PREV=\n", r.stdout)

    def test_new_install_finished_on_the_host(self):
        self.cut({MOVED: self.own(mounts=["/x"])}, line2="amnezia-awg2 always", first="new")
        self.host()
        r, _ = self.recover()
        self.assertIn("MODE=host PREV=host", r.stdout, r.stdout)

    def test_old_finished_move_is_left(self):
        """Отложенный контейнер давнего, удачного переноса (отметки перехода нет) — не трогать."""
        self.cut({MOVED: self.own()})
        os.remove(self.mode_from)
        self.host()
        r, ls = self.recover()
        self.assertIn(MOVED, self.get_state())
        self.assertIn("MODE=host PREV=host", r.stdout)
        self.assertEqual([x for x in ls if not x.startswith("docker ps")], [])

    def test_name_not_given_back_stops(self):
        self.cut({MOVED: self.own()})
        r, _ = self.recover(RENAME_FAILS=MOVED)
        self.assertEqual(r.returncode, 1)
        self.assertIn("DIE Could not give container", r.stdout)
        self.assertTrue(os.path.exists(self.mode_from))      # та же команда попробует снова

    def test_no_bare_docker_inspect_for_is_it_there(self):
        """«Есть ли контейнер» — только `docker container inspect`: образ с тем же именем есть всегда (Ч4б.03)."""
        bad = [ln.strip() for ln in SH.splitlines() if "docker inspect \"" in ln and "-f" not in ln and not ln.lstrip().startswith("#")]
        self.assertEqual(bad, [])


class MoveMarkTest(p6._HostBase):
    """Перенос на хост записывает, какой контейнер и с каким автозапуском он трогает, — до первого изменения."""

    def write(self, prev, new, move_from=""):
        self.run_sh(self.vars() + f'PREV_AWG_MODE="{prev}"; AWG_MODE="{new}"; MOVE_FROM="{move_from}"\n' + p6.MODE_BLOCK)
        try:
            with open(self.mode_from) as f:
                return f.read()
        except FileNotFoundError:
            return None

    def test_any_move_is_marked(self):
        self.assertEqual(self.write("", "host", "amnezia-awg2"), "new\n")             # новая установка
        self.assertEqual(self.write("host", "host", "amnezia-awg2"), "host\n")         # режим хоста без сервера, AWGR_MOVE=yes
        self.assertEqual(self.write("container", "host", "amnezia-awg2"), "container\n")

    def test_written_before_the_container_is_touched(self):
        self.set_state({"amnezia-awg2": {"status": "running", "policy": "unless-stopped"}}, files={"amnezia-awg2": {"awg0.conf": "x"}})
        self.write("container", "host", "amnezia-awg2")
        # установщик убит на первом же изменении контейнера
        self.run_sh(self.vars() + 'AMN_STOPPED=""\n' + sh_fn("move_server")
                    + 'docker() { [ "$1" = update ] && kill -9 $$; command docker "$@"; }\nmove_server amnezia-awg2\n')
        with open(self.mode_from) as f:
            self.assertEqual(f.read(), "container\namnezia-awg2 unless-stopped\n")


# ======================================================================= три защиты установщика (Ч4б.12)
class KeptConfigGuardTest(p5.Shell):
    """ni-hold: контейнер из оставленного конфига (с клиентами) получает закрытого стража до создания — и когда связь с
    маршрутизатором не удалась (app.linkup вернул ошибку): иначе его первый запуск шёл бы своим NAT мимо выходов."""

    def test_guard_file_there_before_the_container(self):
        os.makedirs(self.srv)
        with open(os.path.join(self.srv, "awg0.conf"), "w") as f:
            f.write(p5.CONF)
        guard = os.path.join(self.srv, "awgr-guard-awg0.nft")
        body = (tn.NewInstallShellTest.FUNCS + 'router_up() { return 1; }\n'
                + 'docker() { if [ "$1" = create ]; then cp "' + guard + '" "$DIR/guard-at-create"; fi; command docker "$@"; }\n'
                + "INSTALL_AWG=container; AWG_OFF_NEW=0; IMAGE=awg-router:latest; AWG_PORT=51820\n"
                + p5.block('if [ "$INSTALL_AWG" = container ]; then'))
        r, ls = self.run_sh(body)
        self.assertIn("is running", r.stdout, r.stdout + r.stderr)
        with open(os.path.join(self.tmp, "guard-at-create")) as f:
            self.assertEqual(f.read(), "# awgr-guard iface=awg0\n")


class KeepAnswerTest(p5.Shell):
    """ma-keep: «нет» на вопрос обновления о переносе контейнера не панелью помнится (AWG_APP=keep в .env) — иначе его
    спрашивали бы на каждом обновлении, а Enter — это «да»."""

    def ask(self, choice):
        self.set_state({"amnezia-awg2": {"status": "running", "mounts": ["/x"]}})
        with open(os.path.join(self.tmp, ".env"), "w") as f:
            f.write("AWG_MODE=container\nAWG_APP=\n")
        r, _ = self.run_sh('ENV_FILE="$DIR/.env"; AWG_MODE=container; ACCESS=public; RECONF=0; AMN=amnezia-awg2; AMN_STOPPED=""; BROKEN=""; MOVE_FROM=""\n'
                           + p5.QUESTIONS.replace(sh_fn("have_tty"), "have_tty() { return 0; }\n")
                           .replace(sh_fn("choose"), f"choose() {{ CHOICE={choice}; }}\n"))
        return r

    def test_no_is_remembered(self):
        r = self.ask(2)
        self.assertIn("MODE=container MOVE=0 KEEP=keep", r.stdout, r.stdout + r.stderr)

    def test_yes_moves(self):
        r = self.ask(1)
        self.assertIn("MODE=container MOVE=1 KEEP= ", r.stdout, r.stdout + r.stderr)


# ======================================================================= удаление: оболочка
class FlowBase(rm.UninstallFlowTest):
    """Удаление целиком на поддельной системе test_v127_rm (её проверки здесь не повторяются)."""

    def go(self, answers, sh="", **kw):
        self.save()
        back = "app_autostart_back() { echo \"AUTOSTART $*\"; }\n"
        dirs = ('WG_DATA="$DIR/awg-server/wg"; SOCKS_DATA="$DIR/awg-server/socks"\n' + between("PANEL_DIRS=(", "\n") + "\n")
        return self.flow(answers, extra=dirs + back + 'journalctl() { :; }; service() { return 1; }; seq() { echo 1; }\n' + sh, **kw)

    def keys(self):
        return os.path.exists(os.path.join(self.panel, "awg-server", "data", "awg0.conf"))


for _n in [n for n in dir(rm.UninstallFlowTest) if n.startswith("test_")]:
    setattr(FlowBase, _n, None)


class DockerDownTest(FlowBase):
    """Ч4а.01: Docker есть, но не отвечает."""

    def test_stops_before_the_first_question(self):
        for host in (False, True):
            self.S["docker_down"] = True
            r, log = self.go("yes,2,2", host=host)
            self.assertIn("DIE The Docker service does not start", r.stdout, r.stdout + r.stderr)
            self.assertIn("Nothing was changed", r.stdout)
            self.assertNotIn("Q ", r.stdout)
            self.assertTrue(self.keys() if not host else os.path.exists(os.path.join(self.amn, "awg0.conf")))
            self.assertTrue(os.path.exists(os.path.join(self.panel, ".env")))
            self.assertFalse([x for x in log if x.startswith(("docker rm", "ufw delete", "apt-get"))], log)

    def test_checked_before_a_cut_move_is_put_right(self):
        u = sh_fn("uninstall")
        self.assertLess(u.index("ensure_daemon"), u.index("\n  recover_cut"))
        self.assertLess(SH.index("ensure_daemon() {"), SH.index('if [ "$UNINSTALL" = 1 ]'))

    def test_no_docker_at_all_goes_on(self):
        self.S["docker_down"] = True
        r, _ = self.go("yes,2,2", host=True, sh='command() { [ "$*" = "-v docker" ] && return 1; builtin command "$@"; }\n')
        self.assertNotIn("DIE", r.stdout, r.stdout + r.stderr)
        self.assertFalse(os.path.exists(self.panel))


class KeysNamedTest(FlowBase):
    """Своего контейнера нет, а его ключи в папке панели есть: вопрос о настройках называет их (Ч4а.01, Ч6.03)."""

    def asked(self, answers, **kw):
        r, _ = self.go(answers, **kw)
        return next(x for x in r.stdout.splitlines() if x.startswith("Q Panel settings"))

    def conf(self):
        self.touch("opt", "awg-router", "awg-server", "data", "awg0.conf", text="[Interface]\nListenPort = 51821\n")

    def test_container_gone(self):
        self.conf()
        q = self.asked("yes,1", ours=False)
        self.assertIn(f"the AmneziaWG server's keys and clients kept in {self.panel}/awg-server/data", q)
        self.assertTrue(self.keys())

    def test_next_to_a_container_not_made_by_the_panel(self):
        self.conf()
        self.assertIn("the AmneziaWG server's keys and clients kept in", self.asked("yes,1", ours=False, foreign=True))

    def test_host_mode_says_copy(self):
        self.conf()
        q = self.asked("yes,1,1", host=True)
        self.assertIn("a copy of the AmneziaWG keys from before the move to the host", q)
        self.assertNotIn("keys and clients kept in", q)

<<<<<<< HEAD
=======
    def test_container_set_aside_is_named(self):
        """Перенос контейнера не панелью в свой (или смена порта), оборванный до появления своего: сервер лежит остановленным под
        другим именем — сказать, какой и как запустить, а не молча «Done»."""
        self.conf()
        self.S["containers"] = {"amnezia-awg2-app-20261216-101010": {"image": "sha256:app", "status": "exited"}}
        r, _ = self.go("yes,1", ours=False)
        self.assertIn("docker rename amnezia-awg2-app-20261216-101010 amnezia-awg2 && docker update --restart always", r.stdout)
        self.assertIn("amnezia-awg2-app-20261216-101010", self.now()["containers"])
        self.setUp()
        r, _ = self.go("yes,1,1", host=True)                     # сервер на хосте есть — отложенный ни при чём
        self.assertNotIn("is kept stopped", r.stdout)

>>>>>>> v1.27.0
    def test_nothing_to_name(self):
        self.assertNotIn("AmneziaWG", self.asked("yes,1", ours=False))
        self.conf()
        self.assertNotIn("AmneziaWG keys", self.asked("yes,2,1", host=True))        # сервер убирают — о ключах уже спросили


class ModuleDiedTest(FlowBase):
    """Ч4а.09, Ч5.10: код возврата модуля app.uninstall."""

    def runs(self, log):
        return [x for x in log if "python3 -m app.uninstall" in x]

    def mark(self):
        return os.path.join(self.panel, "data", "uninstall-failed")

    def test_once_more_at_once(self):
        self.S["run_rc"] = [137]
        r, log = self.go("yes,1,1", host=True)
        self.assertEqual(len(self.runs(log)), 2, log)
        self.assertIn("Done. The AmneziaWG server keeps running", r.stdout)
        self.assertFalse(os.path.exists(self.mark()))

    def test_good_runs_once(self):
        r, log = self.go("yes,1,1", host=True)
        self.assertEqual(len(self.runs(log)), 1)

    def test_twice_stops_before_anything_goes(self):
        """Оба режима, оба ответа: образ, команда, папка, маршрутизатор — на месте, ошибка, «та же команда»."""
        for host, answers in ((True, "yes,1,2"), (True, "yes,2,2"), (False, "yes,1"), (False, "yes,2,2")):
            with self.subTest(host=host, answers=answers):
                self.setUp()
                self.S["run_rc"] = [137, 137]
                r, log = self.go(answers, host=host)
                self.assertEqual(len(self.runs(log)), 2)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("DIE The panel's rules could not be taken off the server (code 137", r.stdout)
                self.assertNotIn("Done", r.stdout)
                self.assertNotIn("router_down", r.stdout)
                self.assertTrue(os.path.exists(os.path.join(self.panel, ".env")))
                self.assertTrue(os.path.exists(self.mark()))
                self.assertFalse([x for x in log if x.startswith(("docker image rm", "docker rm", "ufw delete", "apt-get"))], log)
                self.assertTrue(os.path.exists(os.path.join(self.amn, "awg0.conf")) if host else self.keys())
                self.assertIn("AUTOSTART " + self.panel + " keep", r.stdout)

    def test_the_same_command_again_finishes(self):
        self.S["run_rc"] = [137, 137]
        self.go("yes,1,1", host=True)
        self.S = self.now()
        r, log = self.go("yes,1,1", host=True)
        self.assertEqual(len(self.runs(log)), 1)
        self.assertIn("Done.", r.stdout)
        self.assertFalse(os.path.exists(self.mark()))
        self.assertNotIn("again (code", r.stdout)

    def test_no_dead_end(self):
        """Модуль не проходит никогда: вторая команда идёт дальше без него и честно говорит, что осталось."""
        for answers, dns in (("yes,1,1", True), ("yes,2,1", False)):
            self.setUp()
            self.S["run_rc"] = [137, 137]
            self.go(answers, host=True)
            self.S = self.now()
            self.S["run_rc"] = [137, 137]
            r, log = self.go(answers, host=True)
            self.assertIn("WARN The panel's rules could not be taken off again (code 137)", r.stdout)
            self.assertEqual("may get no names" in r.stdout, dns)
            self.assertIn("router_down", r.stdout)
            self.assertIn("Done.", r.stdout)
            self.assertFalse(os.path.exists(self.mark()))

    def test_foreign_guard_goes_with_a_restart(self):
        """Контейнер не панелью, а модуль его стража так и не снял: перезапуск — в новой сети стража нет."""
        for rcs, want in (([137] * 2, True), ([], False)):
            self.setUp()
            self.touch("opt", "awg-router", "data", "uninstall-failed", text="")
            self.S["run_rc"] = rcs
            r, log = self.go("yes,1", ours=False, foreign=True)
            self.assertEqual("docker restart -t 3 amnezia-awg2" in log, want, log)

    def test_the_image_is_gone_says_no_lie(self):
        self.S["no_image"] = True
        r, log = self.go("yes,1,1", host=True)
        self.assertEqual(self.runs(log), [])
        self.assertNotIn("already took", r.stdout)
        self.assertIn("There is no panel image", r.stdout)

    def test_folders_and_answers_given_to_the_module(self):
        """Ч1б.05: папки WireGuard и SOCKS5 — модулю (контейнера панели, по которому он их искал, уже нет)."""
        _, log = self.go("yes,1,2", host=True)
        ln = self.runs(log)[0]
        for x in (f"-e AWGR_WG_HOST_DIR={self.panel}/awg-server/wg", f"-e AWGR_SOCKS_HOST_DIR={self.panel}/awg-server/socks",
                  "-e AWGR_DROP=0", "-e AWGR_PURGE=1"):
            self.assertIn(x, ln)


class AutostartBackTest(rm.Shell):
    """Ч4а.01 (в): запись об автозапуске контейнера не панелью стирается, только когда автозапуск вернулся."""

    def back(self, **state):
        self.S.update(state)
        self.save()
        self.f = self.touch("opt", "awg-router", "data", "app-autostart.json", text='{"amnezia-awg2": "always"}')
        return self.run_sh(sh_fn("app_autostart_back") + f'app_autostart_back "$DIR" {self.arg}; echo "rc=$?"\n')

    arg = ""

    def test_policy_back_record_gone(self):
        r, log = self.back(containers={"amnezia-awg2": {"image": "x"}})
        self.assertIn("docker update --restart=always amnezia-awg2", log)
        self.assertIn("starts on its own again", r.stdout)
        self.assertFalse(os.path.exists(self.f))

    def test_docker_silent_record_stays(self):
        r, _ = self.back(containers={"amnezia-awg2": {"image": "x"}}, docker_down=True)
        self.assertTrue(os.path.exists(self.f))
        self.assertIn("docker update --restart=always amnezia-awg2", r.stdout)       # команда человеку
        self.assertIn("rc=", r.stdout)

    def test_container_removed_by_hand(self):
        r, _ = self.back()
        self.assertFalse(os.path.exists(self.f))
        self.assertNotIn("does not start", r.stdout)

    def test_kept_for_the_next_run(self):
        self.arg = "keep"
        r, log = self.back(containers={"amnezia-awg2": {"image": "x"}})
        self.assertIn("docker update --restart=always amnezia-awg2", log)
        self.assertTrue(os.path.exists(self.f))


class FailedCopiesTest(rm.Shell):
    """Копии ключей, которые перенос на хост отложил, не поднявшись (`.failed-<время>`, movehost undo и recover_move), — тоже копии
    сервера: «убрать сервер» уносит и их; чужие имена — нет."""

    def files(self, *more):
        for n in ("awg0.conf.failed-20261216-101010", "clientsTable.failed-20261216-101010", *more):
            self.touch("etc", "amnezia", "amneziawg", n)

    def test_container_mode(self):
        self.files("awg0.conf.failed-mine")
<<<<<<< HEAD
        self.run_sh(self.fns("image_gone", "spares_gone") + "spares_gone\n")
=======
        self.run_sh(self.fns("was_before", "hostdir_gone", "image_gone", "spares_gone") + "spares_gone\n")
>>>>>>> v1.27.0
        self.assertEqual(os.listdir(self.amn), ["awg0.conf.failed-mine"])

    def test_empty_folder_goes(self):
        self.files()
<<<<<<< HEAD
        self.run_sh(self.fns("image_gone", "spares_gone") + "spares_gone\n")
=======
        self.run_sh(self.fns("was_before", "hostdir_gone", "image_gone", "spares_gone") + "spares_gone\n")
>>>>>>> v1.27.0
        self.assertFalse(os.path.exists(self.p("etc", "amnezia")))

    def test_host_mode(self):
        self.files("awg0.conf")
<<<<<<< HEAD
        r, _ = self.run_sh(self.fns("remove_host_server") + "remove_host_server\n")
=======
        r, _ = self.run_sh(self.fns("was_before", "hostdir_gone", "remove_host_server") + "remove_host_server\n")
>>>>>>> v1.27.0
        self.assertFalse(os.path.exists(self.p("etc", "amnezia")), r.stdout)


# ======================================================================= что было на сервере до панели (ответ «Е»)
class BeforePanelTest(rm.Shell):
    FNS = ("before_panel", "was_before", "other_awg", "module_there", "ppa_gone", "module_gone")

    def panel_fns(self):
        return 'BEFORE="$DIR/data/before-panel"\n' + self.fns(*self.FNS)

    def record(self):
        try:
            with open(os.path.join(self.panel, "data", "before-panel")) as f:
                return f.read().split()
        except FileNotFoundError:
            return None

    def before(self):
        return self.run_sh(self.panel_fns() + "before_panel\n")

    def there(self, module=True, source=True):
        """Модуль и источник, которые поставил человек: без файла загрузки — его пишет только панель."""
        self.module()
        os.unlink(self.p("etc", "modules-load.d", "amneziawg.conf"))
        os.unlink(self.p("etc", "sysctl.d", "90-awg-router-panic.conf"))
        self.S["panic"] = "0"
        if not module:
            self.S["pkgs"] = ["docker.io"]
            shutil.rmtree(self.p("sys", "module", "amneziawg"))
        if not source:
            os.unlink(self.p("apt", "sources.list.d", "amnezia-ubuntu-ppa-noble.sources"))
        self.save()

    def installed_over(self):
        """Что ставит панель сверху: файл загрузки и перезагрузка после сбоя ядра."""
        self.touch("etc", "modules-load.d", "amneziawg.conf", text="amneziawg\n")
        self.touch("etc", "sysctl.d", "90-awg-router-panic.conf", text="kernel.panic = 10\n")
        self.S = self.now()
        self.S["panic"] = "10"
        self.save()

    def remove(self):
        return self.run_sh(self.panel_fns() + "if module_there && ! other_awg; then module_gone; fi\n")

    def test_was_there_stays(self):
        self.there()
        self.before()
        self.assertEqual(self.record(), ["module", "source"])
        self.installed_over()
        r, log = self.remove()
        self.assertTrue(os.path.exists(self.p("sys", "module", "amneziawg")))
        self.assertIn("amneziawg-dkms", self.now()["pkgs"])
        self.assertTrue(os.path.exists(self.p("apt", "sources.list.d", "amnezia-ubuntu-ppa-noble.sources")))
        self.assertTrue(os.path.exists(self.p("apt", "trusted.gpg.d", "amnezia-ubuntu-ppa.gpg")))
        self.assertIn("kernel module stays: it was on the server before the panel", r.stdout)
        self.assertIn("(PPA) stays: it was on the server before the panel", r.stdout)
        self.assertFalse([x for x in log if x.startswith(("rmmod", "apt-get"))], log)
        # своё — прочь и тогда: файл загрузки и перезагрузка после сбоя ядра
        self.assertFalse(os.path.exists(self.p("etc", "modules-load.d", "amneziawg.conf")))
        self.assertFalse(os.path.exists(self.p("etc", "sysctl.d", "90-awg-router-panic.conf")))
        self.assertEqual(self.now()["panic"], "0")

    def test_was_not_there_goes(self):
        self.there(module=False, source=False)
        self.before()
        self.assertEqual(self.record(), [])
        shutil.rmtree(self.p("apt"))
        for d in ("sources.list.d", "trusted.gpg.d", "lists"):
            os.makedirs(self.p("apt", d))
        self.module()                                        # поставила панель
        self.remove()
        self.assertTrue(self.module_gone())

    def test_each_on_its_own(self):
        self.there(source=False)
        self.before()
        self.assertEqual(self.record(), ["module"])
        self.touch("apt", "sources.list.d", "amnezia-ubuntu-ppa-noble.sources", text="URIs: https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu/\n")
        self.remove()
        self.assertIn("amneziawg-dkms", self.now()["pkgs"])
        self.assertEqual(os.listdir(self.p("apt", "sources.list.d")), ["ubuntu.sources"])

<<<<<<< HEAD
=======
    def test_folder_of_the_programs_stays(self):
        """Стенд rmpre-h: пустую /etc/amnezia/amneziawg пакет программ AmneziaWG сделал до панели — «убрать всё» её не уносит, а
        файлы сервера и копии — уносит; без записи «до панели» (и с одним источником) — уходит и папка."""
        fns = self.fns("was_before", "hostdir_gone", "remove_host_server", "image_gone", "spares_gone")
        for rec, stays in (("module\nsource\n", True), ("source\n", False), (None, False)):
            with self.subTest(rec=rec):
                for n in ("awg0.conf", "clientsTable", "awg0.conf.failed-20261216-010101"):
                    self.touch("etc", "amnezia", "amneziawg", n)
                if rec is not None:
                    self.touch("opt", "awg-router", "data", "before-panel", text=rec)
                else:
                    os.unlink(os.path.join(self.panel, "data", "before-panel"))
                r, _ = self.run_sh('BEFORE="$DIR/data/before-panel"\n' + fns + "remove_host_server; spares_gone\n")
                self.assertEqual(os.path.isdir(self.amn), stays)
                self.assertEqual(os.path.exists(self.p("etc", "amnezia")), stays)
                if stays:
                    self.assertEqual(os.listdir(self.amn), [])
                self.assertIn("is removed with its keys and clients (", r.stdout)
                self.assertNotIn("other files", r.stdout)

>>>>>>> v1.27.0
    def test_no_record_goes_as_before(self):
        self.module()
        self.remove()
        self.assertTrue(self.module_gone())

    def test_traces_of_an_earlier_panel_are_not_before(self):
        self.module()                                        # с файлом загрузки: ставила прежняя панель
        self.before()
        self.assertEqual(self.record(), [])

    def test_removed_package_with_settings_left_is_not_there(self):
        self.there(module=False)
        self.S["pkgs_rc"] = ["amneziawg-dkms"]
        self.save()
        self.before()
        self.assertEqual(self.record(), ["source"])

    def test_module_built_by_hand(self):
        self.there(module=False, source=False)
        self.S["modinfo"] = True
        self.save()
        self.before()
        self.assertEqual(self.record(), ["module"])

    def test_written_once(self):
        """Повтор оборванной установки и новая установка поверх «настройки оставить»: запись первой — в силе."""
        self.there(module=False, source=False)
        self.before()
        self.touch("opt", "awg-router", ".env", text="AWG_MODE=container\n")
        self.S["pkgs"] = ["amneziawg-dkms"]
        self.save()
        self.before()
        self.assertEqual(self.record(), [])
        # прошлый запуск остановился, ничего не начав (нет .env): что есть сейчас, то и было до панели
        os.unlink(os.path.join(self.panel, ".env"))
        self.before()
        self.assertEqual(self.record(), ["module"])

    def test_before_the_kernel_module_is_installed_and_only_on_a_new_install(self):
        line = '[ "${NEW_INSTALL:-0}" = 1 ] && before_panel\n'
        self.assertIn(line, SH)
        self.assertLess(SH.index(line), SH.index("KERNEL_SOFT=1 install_kernel"))
        self.assertLess(SH.index(line), SH.index('cat > "$ENV_FILE" <<EOF'))

    def test_leftovers_do_not_advise_to_remove_it(self):
        self.there()
        self.before()
        self.S = self.now()
        self.S["containers"] = {}
        self.save()
        r, _ = self.run_sh(self.panel_fns() + sh_fn("leftovers") + "leftovers\n")
        self.assertNotIn("apt remove amneziawg-dkms", r.stdout)
        os.unlink(os.path.join(self.panel, "data", "before-panel"))
        r, _ = self.run_sh(self.panel_fns() + sh_fn("leftovers") + "leftovers\n")
        self.assertIn("apt remove amneziawg-dkms", r.stdout)


class BeforePanelFlowTest(FlowBase):
    def test_keep_settings_install_again_remove_everything(self):
        """Установка → удаление «настройки оставить» → установка → «убрать всё»: модуль, который был до панели, на месте
        (запись читается раньше, чем уходит папка)."""
        self.touch("opt", "awg-router", "data", "before-panel", text="module\nsource\n")
        r, _ = self.go("yes,2,1")
        self.assertTrue(os.path.exists(os.path.join(self.panel, "data", "before-panel")))
        self.S = {**self.now(), "containers": {}}
        r, _ = self.go("yes,2,2")
        self.assertFalse(os.path.exists(self.panel))
        self.assertTrue(os.path.exists(self.p("sys", "module", "amneziawg")), r.stdout)
        self.assertIn("amneziawg-dkms", self.now()["pkgs"])


# ======================================================================= удаление: модуль панели
class ModuleAgainTest(unittest.TestCase):
    """Ч6.02: режим контейнера, повтор удаления, когда маршрутизатора, сети связи и link.json уже нет. Настоящие main, dismantle
    и discover; Docker — подделка, которая помнит вызовы."""

    def setUp(self):
        keep_hup(self)
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        self.conf = os.path.join(self.dir, "awg0.conf")
        with open(self.conf, "w") as f:
            f.write("[Interface]\nPrivateKey = x\nAddress = 10.8.1.1/24\nListenPort = 4711\n")
        self.calls = []

<<<<<<< HEAD
    def run_main(self, mode="container", present=False, drop=False, fail=None):
=======
    def run_main(self, mode="container", present=False, drop=False, fail=None, name="amnezia-awg2"):
>>>>>>> v1.27.0
        srv = mock.Mock(spec=system.ContainerTarget)
        srv.configure_mock(name="amnezia-awg2", iface="awg0", conf_path=self.conf, dir=self.dir, exists=True, pid=1)
        srv.read_file.side_effect = uninstall._read
        srv.guard_capable.return_value = True
        eng = mock.Mock()
        eng.remove_own_addrs.return_value = []
        eng.store.snapshot.return_value = {"settings": {"panel_dns": True, "client_dns": ["1.1.1.1"]}}

        def api(method, path, *a, **kw):
            self.calls.append((method, path.split("?")[0]))
            if fail and fail in path:
                raise system.SysError("boom")
        out = io.StringIO()
        P = mock.patch.object
        with contextlib.ExitStack() as es:
            for p in (P(uninstall.webfront, "remove"), P(uninstall, "Engine", return_value=eng), P(uninstall, "Store"),
                      P(config, "AWG_MODE", mode), P(system, "docker_get", return_value=None),
<<<<<<< HEAD
                      P(system, "docker_api", side_effect=api), P(system, "find_amnezia_any", return_value="amnezia-awg2"),
                      P(system, "find_amnezia_container", return_value="amnezia-awg2"),
=======
                      P(system, "docker_api", side_effect=api), P(system, "find_amnezia_any", return_value=name),
                      P(system, "find_amnezia_container", return_value=name), P(system, "recover_renamed", return_value=None),
                      P(system, "awg_hand_stopped", return_value=None),
>>>>>>> v1.27.0
                      P(system, "_container_target", return_value=srv), P(system, "awg_switch_on_container", return_value=None),
                      P(system, "start_app_container"), P(system, "_port_mark_done"), P(system, "start_app_left", return_value=[]),
                      P(system, "awg_on_left", return_value=[]), P(system, "awg_off_drop"), P(system, "gate_open"),
                      P(routernet, "present", return_value=present), P(routernet, "ensure_link", side_effect=system.SysError("no image")),
                      P(routernet, "close_input", side_effect=lambda t: self.calls.append("CLOSED")),
                      P(routernet, "input_dir", return_value=self.dir), P(routernet, "outguard_drop"),
                      P(routernet, "clean_input"), P(routernet, "guard_off"), P(socksbox, "remove", return_value=[]),
                      P(wginput, "remove", return_value=[]), P(wginput, "remove_host", return_value=[]),
                      P(uninstall, "disabled_note"), mock.patch.dict(os.environ, {"AWGR_DROP": "1" if drop else "0"}),
                      contextlib.redirect_stdout(out)):
                es.enter_context(p)
            self.discover = es.enter_context(P(system, "discover", side_effect=system.discover))
            rc = uninstall.main()
        return rc, out.getvalue()

    def test_router_gone_input_never_closed(self):
        rc, out = self.run_main()
        self.assertEqual(rc, 0)
        self.discover.assert_not_called()
        self.assertNotIn("CLOSED", self.calls)
        self.assertIn(("POST", "/containers/amnezia-awg2/restart"), self.calls)     # снова свой NAT
        self.assertTrue(os.path.exists(dnsaway.file_path(self.dir, "awg0")), out)    # и «DNS без панели» (Н14)
        self.assertNotIn("nothing to clean", out)

    def test_drop_stops_it(self):
        self.run_main(drop=True)
        self.assertIn(("POST", "/containers/amnezia-awg2/stop"), self.calls)
        self.assertNotIn(("POST", "/containers/amnezia-awg2/restart"), self.calls)

    def test_docker_error_is_not_success(self):
        """Вход не перезапустился — не «готово»: код не 0 (исключение), установщик повторит (Ч4а.09)."""
        with self.assertRaises(system.SysError):
            self.run_main(fail="/restart")

<<<<<<< HEAD
    def test_auto_mode_still_looks(self):
        """AWG_MODE=auto: ничего от 1.27.0 — как раньше, поиск сервера (он может быть и на хосте)."""
        self.run_main(mode="auto")
=======
    def test_auto_mode(self):
        """AWG_MODE=auto (и пустой — новая установка, оборванная посреди переноса на хост): контейнер есть — тем же путём, вход не
        закрывается; контейнера нет — поиск сервера, как раньше (он может быть на хосте)."""
        self.run_main(mode="auto")
        self.discover.assert_not_called()
        self.assertNotIn("CLOSED", self.calls)
        self.run_main(mode="auto", name=None)
>>>>>>> v1.27.0
        self.discover.assert_called()


class ModuleHostTest(rm.UninstallModuleTest):
    def test_rules_go_without_the_amneziawg_server(self):
        """Режим хоста, сервера AmneziaWG нет, а WireGuard или SOCKS5 панель вела (Ч2а2.01): её правила и туннели выходов — прочь,
        а не «нечего убирать» до перезагрузки."""
        t = rm.FakeHost(self.log)
        t.exists = False
        with mock.patch.object(routernet, "clean_input", side_effect=lambda t: self.log.append(("clean",))):
            out, _ = self.run_main(drop=False, t=t)
        self.assertEqual([x for x in self.log if x in (("teardown",), ("clean",))], [("teardown",), ("clean",)])
        self.assertIn("Routing rules removed from the host", out)


for _n in [n for n in dir(rm.UninstallModuleTest) if n.startswith("test_")]:
    setattr(ModuleHostTest, _n, None)


class WordsTest(unittest.TestCase):
    """Ч1б.05: вывод удаления — словами, а не ключами (`err.…`, `srv.…`, `sys.…`), и «остаются» — только что остаётся."""

    def setUp(self):
        keep_hup(self)

    def test_folder_given_no_key_printed(self):
        """Контейнера панели уже нет (`docker compose down` раньше модуля): папка — из окружения, предупреждения нет."""
        with mock.patch.object(selfupdate, "_dir", None), mock.patch.object(system, "docker_get", return_value=None):
            with mock.patch.object(config, "WG_HOST_DIR", "/opt/awg-router/awg-server/wg"), \
                    mock.patch.object(config, "SOCKS_HOST_DIR", "/opt/awg-router/awg-server/socks"), \
                    self.assertNoLogs("awgr", "WARNING"):
                self.assertEqual(wginput.host_dir(), "/opt/awg-router/awg-server/wg")
                self.assertEqual(socksbox.host_dir(), "/opt/awg-router/awg-server/socks")

    def test_every_call_of_a_leaving_module_names_the_folders(self):
        """Установщик: удаление, откат, уход из режима, связь — с папками; иначе в терминал шёл ключ `err.update_dir`."""
<<<<<<< HEAD
        text = SH.replace("\\\n", " ")
        for mod in ("app.uninstall", "app.leave --free", "app.leave --host", "app.leave >>", "app.leave)", "app.linkup"):
            ln = next(x for x in text.splitlines() if f"python3 -m {mod}" in x and "docker compose run" in x)
            self.assertTrue("PANEL_DIRS[@]" in ln or "AWGR_WG_HOST_DIR=" in ln and "AWGR_SOCKS_HOST_DIR=" in ln, mod)
=======
        text = re.sub(r"\s*\\\n\s*", " ", SH)
        calls = [x for x in text.splitlines() if "docker compose run" in x and re.search(r"python3 -m app\.(uninstall|leave|linkup)\b", x)
                 and "app.leave --start" not in x]               # только запуск контейнера за воротами: папок не читает
        self.assertGreaterEqual(len(calls), 6)
        for ln in calls:
            self.assertTrue("PANEL_DIRS[@]" in ln or "AWGR_WG_HOST_DIR=" in ln and "AWGR_SOCKS_HOST_DIR=" in ln, ln.strip()[:160])
>>>>>>> v1.27.0
        self.assertIn('PANEL_DIRS=(-e "AWGR_WG_HOST_DIR=$WG_DATA" -e "AWGR_SOCKS_HOST_DIR=$SOCKS_DATA")', SH)

    def test_server_not_found_in_words(self):
        eng = mock.Mock()
        eng.remove_own_addrs.return_value = []
        out = io.StringIO()
        P = mock.patch.object
        with P(uninstall.webfront, "remove"), P(uninstall, "Engine", return_value=eng), P(uninstall, "Store"), \
                P(config, "AWG_MODE", "auto"), P(routernet, "present", return_value=False), P(socksbox, "remove", return_value=[]), \
                P(wginput, "remove_host", return_value=[]), \
                P(system, "discover", side_effect=system.SysError(system.Msg("sys.no_container"))), contextlib.redirect_stdout(out):
            self.assertEqual(uninstall.main(), 0)
        self.assertIn("nothing to clean", out.getvalue())
        self.assertNotRegex(out.getvalue(), r"\b(err|srv|sys|ev)\.[a-z_]+")

    def test_keys_stay_only_when_they_do(self):
        for env, stays in (({}, True), ({"AWGR_DROP": "0", "AWGR_PURGE": "0"}, True), ({"AWGR_DROP": "1"}, False), ({"AWGR_PURGE": "1"}, False)):
            with mock.patch.dict(os.environ, env):
                for k in ("AWGR_DROP", "AWGR_PURGE"):
                    if k not in env:
                        os.environ.pop(k, None)
                with mock.patch.object(wginput, "host_present", return_value=True), mock.patch.object(wginput, "_host"), \
                        mock.patch.object(wginput, "_drop_programs"), mock.patch.object(wginput, "host_dir", return_value="/nonexistent/wg"), \
                        mock.patch.object(config, "HOST_ROOT", "/nonexistent"):
                    line = wginput.remove_host()[0]
                self.assertEqual("its keys and clients stay in /nonexistent/wg" in line, stays, env)


if __name__ == "__main__":
    unittest.main()

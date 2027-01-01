"""1.27.0, решения проверки Ш, часть 1: установка, переносы, удаление, выпуск.

1. Слова команды: «замени» вместе с названным режимом — заменить (Ш1.01); та же команда переноса ещё раз не переносит ничего, и когда
   контейнеров AmneziaWG два (Ш1.02); «перенеси», а контейнера нет — остановиться и сказать, как его вернуть (Ш1.03).
2. Обрывы: остановленный прежний сервер хоста снова работает (Ш1.04); отметка прежнего переноса не делает из работающего сервера «пустой»
   (Ш1.07, Ш1.09); записки — на диске раньше, чем .env (Ш1.10).
3. Прежний сервер хоста останавливается по интерфейсу, а не по ответу systemd (Ш1.12); правила погибшей программы уходят (Ш1.08).
4. Удаление уносит и «-old-» (Ш1.06), перенос на хост не держит прежний образ (Ш1.11), черновик выпуска — один (Ш1.05).
5. Три защиты установщика, которые не держал ни один тест (Ш1.13).

Каждая защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне репозитория)."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from app import awgserver, system  # noqa: E402
import test_v127_awgoff2 as ta2  # noqa: E402
import test_v127_ch3 as c3  # noqa: E402
import test_v127_ch4 as c4  # noqa: E402
import test_v127_ch4b as cb  # noqa: E402
import test_v127_ch8 as c8  # noqa: E402
import test_v127_oneimage2 as oi  # noqa: E402
import test_v127_p5 as p5  # noqa: E402
import test_v127_p6 as p6  # noqa: E402
from test_v127_p5 import between, sh_fn  # noqa: E402

NAME = "amnezia-awg2"
MOVED = NAME + "-moved-20261218-101010"
EMPTY = "[Interface]\nListenPort = 4711\n"


def rd(path):
    with open(path) as f:
        return f.read()


# ======================================================================= слова команды
class ReplaceNamedTest(cb._Mode):
    """Ш1.01: AWGR_MODE=container AWGR_REPLACE=yes на сервере, где AmneziaWG стоит на хосте: новый вставал в контейнер, а прежний работал рядом
    мимо панели — и об этом ни слова."""

    def setUp(self):
        super().setUp()
        self.host()

    def settled(self):
        cb.write(os.path.join(self.tmp, "data", "state.json"), "{}")      # панель здесь уже работала

    def test_new_install(self):
        out, log = self.mode(AWGR_MODE="container", AWGR_REPLACE="yes")
        self.assertIn("MODE=container MOVE= INSTALL=container\nREPLACE=1", out)
        self.assertNotIn("not found", out)
        self.untouched(log)                                                   # уходит в последний миг (replaced_gone)

    def test_it_goes(self):
        out, log = self.run_sh("have_tty() { return 1; }\n" + self.gone_block(), AWGR_MODE="container", AWGR_REPLACE="yes", SRV_NAME=NAME)
        self.assertIn("OK The old AmneziaWG server is stopped", out)
        self.assertEqual(len(self.removed()), 1)

    def test_the_same_command_after_a_stop_halfway(self):
        """Первый запуск остановился («образ не скачался»), а .env режим уже называет: это всё ещё новая установка."""
        for mode, want in (("container", "INSTALL=container"), ("host", "INSTALL=host")):
            out, _ = self.mode(env_mode=mode, AWGR_MODE=mode, AWGR_REPLACE="yes")
            self.assertIn(f"MODE={mode} MOVE= {want}\nREPLACE=1", out)

    def test_never_on_an_update(self):
        self.settled()
        for mode in ("container", "host"):
            out, _ = self.mode(env_mode=mode, AWGR_MODE=mode, AWGR_REPLACE="yes")
            self.assertIn("\nREPLACE=0", out)
        out, _ = self.mode(env_mode="container", RECONF="1", AWGR_MODE="container", AWGR_REPLACE="yes")
        self.assertIn("INSTALL=container\nREPLACE=1", out)

    def test_not_said_not_touched(self):
        """Владелец 2026-12-09: без слова «замени» сервер хоста, который панель не вела, рядом с новым в контейнере не трогается."""
        out, _ = self.mode(AWGR_MODE="container")
        self.assertIn("INSTALL=container\nREPLACE=0", out)
        self.assertIn("WARN The AmneziaWG container was not found", out)

    def test_after_host_mode_the_switch_stops_it(self):
        out, _ = self.mode(env_mode="host", AWGR_MODE="container", AWGR_REPLACE="yes")
        self.assertIn("INSTALL=container\nREPLACE=0", out)


class SameMoveAgainTest(cb._Mode):
    """Ш1.02: свой контейнер перенесён на хост, рядом лежит второй (приложения) — та же команда ещё раз откладывала только что
    перенесённый сервер с клиентами и ставила на его место второй."""

    CMD = {"AWGR_MODE": "host", "AWGR_MOVE": "yes", "AWGR_REPLACE": "yes"}

    def setUp(self):
        super().setUp()
        self.host()
        self.container("amnezia-awg")

    def test_nothing_moves(self):
        open(os.path.join(self.state, "all", MOVED), "w").close()
        for kw in ({"RECONF": "0"}, {"RECONF": "1"}):
            for cmd in (self.CMD, {k: v for k, v in self.CMD.items() if k != "AWGR_REPLACE"}):
                out, log = self.mode(env_mode="host", **kw, **cmd)
                self.assertIn("MODE=host MOVE= INSTALL=\nREPLACE=0", out)
                self.assertIn("OK The AmneziaWG server is on the host already: nothing to move", out)
                self.untouched(log)

    def test_the_second_one_stopped_stays_so(self):
        os.unlink(os.path.join(self.state, "run", "amnezia-awg"))
        out, log = self.mode(env_mode="host", **self.CMD)
        self.assertNotIn("docker start", log)
        self.assertIn("MODE=host MOVE= INSTALL=\nREPLACE=0", out)

    def test_an_update_says_nothing_of_it(self):
        out, _ = self.mode(env_mode="host")
        self.assertNotIn("nothing to move", out)

    def test_the_first_time_it_moves(self):
        """Сервер хоста поставлен не переносом, человек просит поставить на его место сервер контейнера — с --reconfigure."""
        out, _ = self.mode(env_mode="host", RECONF="1", **self.CMD)
        self.assertIn("MODE=host MOVE=amnezia-awg INSTALL=\nREPLACE=1", out)


class NothingToMoveTest(cb._Mode):
    """Ш1.03: просят перенести, а контейнера под обычным именем нет — вставал новый пустой сервер, о прежних ключах ни слова."""

    CMD = {"AWGR_MODE": "host", "AWGR_MOVE": "yes"}

    def keys(self):
        cb.write(os.path.join(self.tmp, "awg-server", "data", "awg0.conf"), "[Interface]\nListenPort = 4711\n")

    def test_the_command_that_brings_it_back(self):
        self.keys()
        for kw in ({"env_mode": "container"}, {}, {"env_mode": "container", "AWGR_INSTALL": "host"}, {"env_mode": "container", "RECONF": "1"}):
            out, log = self.mode(**kw, **self.CMD)
            self.assertIn("DIE AWGR_MOVE=yes: the AmneziaWG container is not there. Nothing was changed: its keys and clients are in "
                          f"{self.tmp}/awg-server/data. Make it again: bash {self.tmp}/install.sh", out)
            self.untouched(log)
        # и эта команда правда делает контейнер заново, с тем же портом
        out, _ = self.mode(env_mode="container")
        self.assertIn("MODE=container MOVE= INSTALL=container", out)
        self.assertIn("same keys and clients): UDP port 4711", out)

    def test_kept_under_another_name(self):
        for kind in ("prev", "app", "old", "moved"):
            shutil.rmtree(os.path.join(self.state, "all"))
            os.makedirs(os.path.join(self.state, "all"))
            open(os.path.join(self.state, "all", f"amnezia-awg-{kind}-20261218-101010"), "w").close()
            out, log = self.mode(env_mode="container", **self.CMD)
            self.assertIn(f"docker rename amnezia-awg-{kind}-20261218-101010 amnezia-awg && docker start amnezia-awg\n", out)
            self.assertIn("DIE AWGR_MOVE=yes: there is no AmneziaWG container to move. Nothing was changed", out)
            self.untouched(log)

    def test_host_mode_without_its_server(self):
        """Файлы контейнера в папке панели — со дня переноса: «сделать заново» поставило бы новый, поэтому эту команду не советуем."""
        self.keys()
        out, _ = self.mode(env_mode="host", **self.CMD)
        self.assertIn("DIE AWGR_MOVE=yes: there is no AmneziaWG container to move", out)
        self.assertNotIn("Make it again", out)

    def test_a_new_one_when_it_is_said(self):
        out, _ = self.mode(env_mode="container", AWGR_INSTALL="host", **self.CMD)
        self.assertIn("MODE=host MOVE= INSTALL=host", out)

    def test_a_clean_server(self):
        out, _ = self.mode(**self.CMD)
        self.assertIn("MODE=host MOVE= INSTALL=host", out)


# ======================================================================= обрывы
class Replaced(cb.without_tests(type("_R", (cb.ReplaceOnTheHostTest,), {}))):
    pass


class OldServerBackTest(Replaced):
    """Ш1.04: второе окно — обрыв внутри самого возврата, когда конфиг уже на месте, а служба ещё выключена. Первое (остановлен, а
    папка на месте) — в ReplaceOnTheHostTest.test_cut_at_every_step."""

    def line3(self, on="on"):
        self.away = self.etc + ".removed-20261218-100000"
        cb.write(self.mode_from, f"container\n{NAME} always\naside {self.away} {on}\n")

    def back(self, pre=""):
        return self.run_sh(self.vars() + pre + sh_fn("host_server_back") + "host_server_back\n")

    def test_cut_before_it_is_on_again(self):
        for step in ("rmdir", "systemctl"):
            with self.subTest(step=step):
                shutil.rmtree(self.etc, ignore_errors=True)
                self.begin()
                self.line3()
                cb.write(os.path.join(self.away, "awg0.conf"), p6.HOST_CONF)
                self.back(f"{step}() {{ kill -9 $$; }}\n")
                self.assertTrue(os.path.exists(self.conf))
                r, ls = self.back()
                self.assertIn("systemctl enable --now awg-quick@awg0", ls)
                self.assertIn("is back", r.stdout)
                self.assertEqual(self.aside("removed"), [])

    def test_switched_off_stays_off(self):
        self.line3("off")
        _, ls = self.back()
        self.assertEqual([x for x in ls if x.startswith("systemctl")], [])

    def test_another_server_there_is_not_touched(self):
        self.line3()
        cb.write(os.path.join(self.away, "awg0.conf"), "old")
        r, ls = self.back()
        self.assertEqual((r.stdout, ls), ("", []))

    def test_nothing_was_replaced(self):
        cb.write(self.mode_from, f"container\n{NAME} always\n")
        r, ls = self.back()
        self.assertEqual((r.stdout, ls), ("", []))


class MarkOfAnEarlierMoveTest(cb.without_tests(type("_M", (c3.RecoverMoveTest,), {}))):
    """Ш1.07, Ш1.09: отметка «хост → контейнер» пережила свой перенос — и следующий запуск называл работающий сервер хоста пустым."""

    def setUp(self):
        super().setUp()
        self.away = os.path.join(self.tmp, "etc.moved-20261218-101010")

    def first_cut(self):
        """Первый перенос оборван после точки невозврата: сервер в своём контейнере, папка хоста отложена, отметка лежит."""
        cb.write(os.path.join(self.away, "awg0.conf"), p6.HOST_CONF)
        cb.write(self.mark, f"1\n{self.away}\n")
        cb.write(self.env_file, "PANEL_PORT=1\nAWG_MODE=container\n")
        self.set_state({NAME: self.own(), "awg-router-net": {"status": "running"}}, {NAME: {"awg0.conf": p5.CONF}})

    def back_to_the_host(self, cut):
        """Вторая команда: обратно на хост — и снова обрыв. cut — оболочка, которая его делает."""
        body = (self.vars() + "IMAGE=awg-router:latest\n" + p5.UFW + sh_fn("conf_port") + sh_fn("link_mine") + sh_fn("has_1270") + sh_fn("recover_move") + p6.RECOVER
                + f'AWG_MODE=host; MOVE_FROM={NAME}\n' + p6.MODE_BLOCK + 'sed -i "s/^AWG_MODE=.*/AWG_MODE=host/" "$ENV_FILE"\n'
                + sh_fn("hooks_note") + p5.BACK + p5.DNS + sh_fn("move_server") + cut + f"move_server {NAME}; echo DONE\n")
        r, _ = self.run_sh(body)
        self.assertNotIn("DONE", r.stdout, r.stdout + r.stderr)

    def test_two_cuts_server_on_the_host(self):
        """Второй перенос дошёл до включённой службы: сервер на хосте — настоящий, с клиентами; обновление доводит, а не заменяет."""
        self.first_cut()
        conf = os.path.join(self.etc, "awg0.conf")
        cb.write(os.path.join(self.tmp, "new.conf"), p6.HOST_CONF)
        self.back_to_the_host('own_session() { "$@"; }\n'
                              f'docker() {{ case "$*" in *"movehost install"*) mkdir -p "{self.etc}"; cp "$DIR/new.conf" "{conf}"; kill -9 $$ ;; esac; '
                              'command docker "$@"; }\n')
        r, ls = self.recover()
        self.assertIn("MODE=host PREV=host", r.stdout, r.stdout + r.stderr)
        self.assertEqual(rd(conf), p6.HOST_CONF)
        self.assertEqual(self.aside("removed"), [])
        self.assertIn("systemctl enable --now awg-quick@awg0", ls)
        self.assertFalse(os.path.exists(self.mark))

    def test_two_cuts_server_in_the_container(self):
        """Второй оборван раньше: сервер снова в контейнере, режим — контейнер, а правила режима хоста с хоста ещё снимать."""
        for cut in ('docker() { command docker "$@"; [ "$1" != rename ] || kill -9 $$; }\n',
                    f'docker() {{ command docker "$@"; [ "$1 ${{@: -1}}" != "stop {NAME}" ] || kill -9 $$; }}\n'):
            self.first_cut()
            self.back_to_the_host(cut)
            r, _ = self.recover()
            self.assertIn("MOVED=1 MODE=container PREV=host", r.stdout, r.stdout + r.stderr)
            c = self.get_state()[NAME]
            self.assertEqual((c["status"], c["policy"]), ("running", "always"))
            self.assertEqual(self.env_mode(), "container")

    def test_stopped_before_its_first_change(self):
        """Вторая команда остановилась до переноса («нет образа»): .env уже говорит «хост», а сервер — в контейнере."""
        self.first_cut()
        cb.write(self.env_file, "PANEL_PORT=1\nAWG_MODE=host\n")
        cb.write(self.mode_from, "host\n")
        r, _ = self.recover()
        self.assertIn("MOVED=1 MODE=container PREV=host", r.stdout, r.stdout + r.stderr)
        self.assertEqual(self.env_mode(), "container")

    def test_the_server_stayed_on_the_host(self):
        """Переход с хоста в контейнер остановился до переноса, а рядом лежит прежний наш контейнер: сервер клиентов — на хосте, режим — хост."""
        cb.write(os.path.join(self.etc, "awg0.conf"), p6.HOST_CONF)
        cb.write(self.env_file, "PANEL_PORT=1\nAWG_MODE=container\n")
        cb.write(self.mode_from, "host\n")
        self.set_state({NAME: {**self.own(), "status": "exited"}}, {NAME: {"awg0.conf": p5.CONF}})
        r, _ = self.recover()
        self.assertIn("MODE=host PREV=host", r.stdout, r.stdout + r.stderr)
        self.assertNotIn("MOVED=1", r.stdout)
        self.assertEqual(self.env_mode(), "host")

    def test_a_server_with_clients_is_not_empty(self):
        """На хосте тем временем появился сервер с клиентами: остановиться и сказать; какой из двух остаётся, решает человек."""
        peer = "[Peer]\nPublicKey = x\nAllowedIPs = 10.8.1.2/32\n"
        for text in (EMPTY + peer, EMPTY + "#awgr:disabled\n#[Peer]\n#PublicKey = x\n", EMPTY + " [peer]\n"):
            self.first_cut()
            cb.write(os.path.join(self.etc, "awg0.conf"), text)
            before = (self.get_state(), self.env_mode(), rd(self.mark))
            r, ls = self.recover()
            self.assertEqual(r.returncode, 1)
            self.assertIn(f"DIE Nothing was changed. To keep the server on the host: rm {self.mark}; to set it aside: ", r.stdout)
            self.assertEqual(rd(os.path.join(self.etc, "awg0.conf")), text)
            self.assertEqual((self.get_state(), self.env_mode(), rd(self.mark)), before)
            self.assertFalse([x for x in ls if x.startswith(("systemctl", "docker update", "docker compose"))], ls)

    def test_an_empty_one_still_goes_aside(self):
        self.first_cut()
        cb.write(os.path.join(self.etc, "awg0.conf"), EMPTY)
        r, _ = self.recover()
        self.assertIn("a new, empty AmneziaWG server on the host meanwhile", r.stdout, r.stdout + r.stderr)
        self.assertEqual(len(self.aside("removed")), 1)


class UninstallMarkTest(c3.FlowBase):
    """Ш1.07: папка панели после удаления может остаться, а отметка оборванного переноса в ней — нет: следующая установка, хоть через
    месяц, принимала сервер, который человек поставил на хост сам, за «пустой сервер панели»."""

    def left(self, answers, sh="", **kw):
        mark = self.touch("opt", "awg-router", "data", "host-move", text="1\n/x\n")
        r, log = self.go(answers, sh=f'HOST_MOVE_MARK="{mark}"; HOST_MOVED=1\n' + sh, **kw)
        return os.path.exists(mark), r, log

    def test_gone_with_the_panel(self):
        there, r, log = self.left("yes,1")                       # сервер «оставить»: папка остаётся
        self.assertTrue(os.path.isdir(self.panel))
        self.assertFalse(there, r.stdout + r.stderr)
        self.assertTrue([x for x in log if "app.leave --host" in x], log)

    def test_without_the_image_too(self):
        self.S["no_image"] = True
        there, r, _ = self.left("yes,1")
        self.assertIn("There is no panel image", r.stdout)
        self.assertFalse(there)

    def test_an_unfinished_removal_keeps_it(self):
        """Модуль удаления не отработал — «ещё раз та же команда»: ей правила режима хоста ещё снимать."""
        self.S["run_rc"] = [1, 1]
        there, r, _ = self.left("yes,1")
        self.assertIn("DIE The panel's rules could not be taken off the server", r.stdout)
        self.assertTrue(there)

    def test_the_rules_that_stayed_are_said(self):
        _, r, _ = self.left("yes,1", sh='docker() { case "$*" in *"app.leave --host"*) return 1 ;; esac; command docker "$@"; }\n')
        self.assertIn("WARN The panel's rules of host mode may be left on the host until a reboot", r.stdout)


class OnTheDiskTest(p6._HostBase):
    """Ш1.10: питание пропало в первые полминуты смены режима — записка о прежнем режиме на диске пуста, а .env новый: следующий запуск
    ставил второй, пустой сервер, а прежний с клиентами оставался без панели."""

    SYNC = 'sync() { echo "SYNC $* [$(cat "$1")] env=$(sed -n "s/^AWG_MODE=//p" "$ENV_FILE")"; }\n'

    def test_the_note_before_the_new_mode(self):
        body = between("# A switch of the mode (Н8)", "# ------------------------------------------------------------------ Docker")
        pre = "".join(f'{v}="x"; ' for v in re.findall(r"^[A-Z_]+=\$\{?([A-Za-z_]+)", between('cat > "$ENV_NEW" <<EOF', "\nEOF\n"), re.M))
        r, _ = self.run_sh(self.vars() + self.SYNC + pre + "\nPREV_AWG_MODE=container; AWG_MODE=host; MOVE_FROM=\n" + body)
        self.assertIn(f"SYNC {self.mode_from} [container] env=container\n", r.stdout, r.stdout + r.stderr)
        self.assertEqual(self.env_mode(), "host")

    def test_the_mark_of_the_host_server(self):
        r, ls = self.run_sh(self.vars() + self.SYNC + 'AMN=""; AMN_STOPPED=""; AWG_MODE=container\n' + p6.MOVE
                            + 'systemctl() { :; }; panel_pause() { echo PAUSE; }\nmove_host\n')
        self.assertRegex(r.stdout, rf"SYNC {re.escape(self.mark)} \[\d+\] env=container\nPAUSE")

    def test_the_mark_between_the_two_names(self):
        """Обновление выключенного: по этой записке панель возвращает контейнеру имя (recover_renamed) — она на диске раньше, чем имён нет."""
        fn = sh_fn("refresh_off_server")
        self.assertLess(fn.index('sync "$DIR/data/port-change.json"'), fn.index('docker rename "$1" "$prev"'))
        fn = sh_fn("refresh_own_server")
        self.assertLess(fn.index('sync "$DIR/data/port-change.json"'), fn.index('docker update --restart no "$AMN"'))

    def test_what_was_before_the_panel(self):
        r, _ = self.run_sh(self.vars() + self.SYNC + 'BEFORE="$DIR/data/before-panel"; APT_SRC_DIR=/nonexistent; AMN_PPA=x; MODLOAD=/nonexistent\n'
                           'dpkg() { echo "Status: install ok installed"; }; modinfo() { return 1; }\n' + sh_fn("before_panel") + "before_panel\n")
        self.assertIn(f"SYNC {self.data}/before-panel [module] ", r.stdout, r.stdout + r.stderr)


# ======================================================================= прежний сервер хоста и его правила
SYSTEMCTL = r"""#!/bin/bash
echo "systemctl $*" >>"$DOCKER_LOG"
S="$HOSTSTATE"
case "$1" in
  is-active) cat "$S/state" ;;
  is-enabled) [ -e "$S/enabled" ] ;;
  kill) echo failed >"$S/state" ;;
  disable) rm -f "$S/enabled"; [ "$2" = --now ] || exit 0; "$0" stop x; exit $? ;;
  enable) touch "$S/enabled"; [ "$2" != --now ] || { touch "$S/up"; echo active >"$S/state"; } ;;
  start) touch "$S/up"; echo active >"$S/state" ;;
  stop) case "${STOP:-}" in
          fail) echo failed >"$S/state"; exit 1 ;;
          hang) echo deactivating >"$S/state"; exec SLEEP 20 ;;
          hangdown) rm -f "$S/up"; echo deactivating >"$S/state"; exec SLEEP 20 ;;
        esac
        rm -f "$S/up"; echo inactive >"$S/state" ;;
esac
""".replace("SLEEP", shutil.which("sleep") or "sleep")          # «sleep» в подделках тестов не ждёт
IP = r"""#!/bin/bash
echo "ip $*" >>"$DOCKER_LOG"
case "$*" in "link show"*) [ -e "$HOSTSTATE/up" ] ;; "link del"*) rm -f "$HOSTSTATE/up" ;; esac
"""
IPTABLES = r"""#!/bin/bash
[ "$1" = -t ] && shift 2
op="$1"; shift
case "$op" in -S) grep -E -- "^-[AP] $1" "$RULES" ;;
  -D) awk -v r="-A $*" '!d && $0 == r {d = 1; next} {print}' "$RULES" >"$RULES.n" && mv "$RULES.n" "$RULES" ;; esac
"""


@unittest.skipUnless(shutil.which("timeout"), "needs timeout")
class HostServerStopsTest(p6._HostBase):
    """Ш1.12: служба прежнего сервера не остановилась (ошибка, зависла) — на модуле ядра интерфейс оставался поднятым с портом и NAT, а
    написано было «остановлен»; перенос «хост → контейнер» отказывал каждый раз: «порт занят» — им самим.
    Ш1.08: программа сервера погибла — её PostDown не выполнял никто, наборы её правил копились до перезагрузки."""

    KEEP = ["-P FORWARD DROP", "-A FORWARD -i docker0 -j ACCEPT", "-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE"]

    def setUp(self):
        super().setUp()
        self.hs = os.path.join(self.tmp, "hoststate")
        for n in ("up", "enabled"):
            cb.write(os.path.join(self.hs, n), "")
        cb.write(os.path.join(self.hs, "state"), "active\n")
        self.rules = os.path.join(self.tmp, "rules")
        one = ["-A FORWARD -i awg0 -j ACCEPT", "-A FORWARD -o awg0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
               "-A POSTROUTING -s 10.8.1.0/24 -o eth0 -j MASQUERADE"]
        cb.write(self.rules, "\n".join(self.KEEP + one * 3) + "\n")
        cb.write(os.path.join(self.etc, "awg0.conf"), p6.HOST_CONF.replace("PostUp = iptables -t nat -A POSTROUTING -s 10.8.1.0/24 -j MASQUERADE",
                                                                         "PostUp = " + awgserver.nat_hooks("10.8.1.0/24")[0]))
        for n, text in (("systemctl", SYSTEMCTL), ("ip", IP), ("iptables", IPTABLES),
                        ("timeout", f'#!/bin/bash\nshift\nexec {shutil.which("timeout")} 1 "$@"\n')):
            cb.write(os.path.join(self.bin, n), text, 0o755)
        self.env.update(HOSTSTATE=self.hs, RULES=self.rules)

    def has(self, name):
        return os.path.exists(os.path.join(self.hs, name))

    def rules_now(self):
        return rd(self.rules).splitlines()

    def retire(self, **env):
        fns = "".join(sh_fn(n) for n in ("host_server_files", "host_server_aside", "host_unit_off", "module_version", "module_new_enough", "retire_host_server"))
        return self.run_sh(fns + "retire_host_server\n", **env)

    def test_stopped_says_the_truth(self):
        for how in ("", "fail", "hang"):
            with self.subTest(stop=how):
                self.setUp()
                t = time.monotonic()
                r, ls = self.retire(STOP=how)
                self.assertLess(time.monotonic() - t, 10)
                self.assertIn("OK The old AmneziaWG server is stopped", r.stdout, r.stdout + r.stderr)
                self.assertFalse(self.has("up"))
                self.assertEqual(self.rules_now(), self.KEEP)
                # при загрузке — выключен только после того, как его папка отложена
                self.assertNotIn("systemctl disable --now awg-quick@awg0", ls)
                self.assertFalse(self.has("enabled"))
                self.assertEqual("systemctl kill --signal=SIGKILL awg-quick@awg0" in ls, how == "hang")   # иначе её не запустить снова
                self.assertEqual(len(self.aside("removed")), 1)

    def test_cut_before_its_folder_goes_it_is_still_on_at_boot(self):
        self.run_sh("".join(sh_fn(n) for n in ("host_unit_off", "retire_host_server")) + "host_server_aside() { kill -9 $$; }\nretire_host_server\n")
        self.assertFalse(self.has("up"))
        self.assertTrue(self.has("enabled"))

    def test_move_into_the_container(self):
        for how in ("fail", "hang"):
            with self.subTest(stop=how):
                self.setUp()
                # порт держит сам сервер, пока его интерфейс есть
                cb.write(os.path.join(self.bin, "ss"), '#!/bin/bash\n[ ! -e "$HOSTSTATE/up" ] || echo "udp UNCONN 0 0 0.0.0.0:51820 0.0.0.0:*"\n', 0o755)
                r, _ = self.run_sh(self.vars() + 'AMN=""; AMN_STOPPED=""; AWG_MODE=container\n' + p6.MOVE + 'move_host; echo "rc=$?"\n', STOP=how)
                self.assertIn("rc=0", r.stdout, r.stdout + r.stderr)
                self.assertEqual(self.get_state()[NAME]["status"], "running")
                self.assertEqual(self.rules_now(), self.KEEP)

    def off(self, mode="", **env):
        return self.run_sh(sh_fn("host_unit_off") + f'host_unit_off awg-quick@awg0 awg0 "$HOSTCONF" {mode}; echo "rc=$?"\n', **env)

    def test_rules_of_a_program_that_died(self):
        """Интерфейс пропал сам, служба «active»: все наборы правил — прочь, чужие целы."""
        os.remove(os.path.join(self.hs, "up"))
        for how, rc in (("", "0"), ("fail", "1")):
            cb.write(self.rules, "\n".join(self.KEEP + ["-A FORWARD -i awg0 -j ACCEPT"] * 2) + "\n")
            r, ls = self.off(STOP=how)
            self.assertIn(f"rc={rc}", r.stdout)
            self.assertEqual(self.rules_now(), self.KEEP)
            self.assertNotIn("ip link del awg0", ls)

    def test_a_postdown_at_work_is_left_to_finish(self):
        r, ls = self.off(STOP="hangdown")
        self.assertIn("rc=1", r.stdout)
        self.assertGreater(len(self.rules_now()), len(self.KEEP))
        self.assertFalse([x for x in ls if "kill" in x or "link del" in x], ls)


class LostRulesTest(unittest.TestCase):
    """Ш1.08 в панели: программа сервера на хосте погибла (нет памяти) — интерфейса нет, а набор правил PostUp лежит; каждый подъём добавлял
    ещё один, и остановка их не снимала."""

    def target(self, h, cls=system.HostTarget):
        t = cls("awg0") if cls is system.HostTarget else cls("/opt/x/awg-server/wg")
        t.exists, t.native, t.read_file = True, h, lambda p: ta2.HOST_CONF
        return t

    def test_removed_before_the_server_starts_again(self):
        for cls in (system.HostTarget, system.WgHostTarget):
            for verb in ("restart", "start"):
                with self.subTest(cls=cls.__name__, verb=verb):
                    h = c8.Host(up=False)
                    t = self.target(h, cls)
                    getattr(t, verb)()
                    self.assertEqual(len(h.drops()), 1, h.log)
                    self.assertLess(h.log.index(h.drops()[0]), h.log.index(h.has("systemctl", verb)[0]))
                    h = c8.Host(up=True)
                    getattr(self.target(h, cls), verb)()
                    self.assertEqual(h.drops(), [])                          # работающему — не за что

    def test_removed_when_it_is_switched_on(self):
        h = c8.Host(up=False, state="inactive")
        system.unit_ready(h, c8.UNIT, "awg0", c8.SC)
        self.assertEqual((len(h.drops()), h.has("ip", "link", "del")), (1, []))
        h = c8.Host(up=True, state="active")
        system.unit_ready(h, c8.UNIT, "awg0", c8.SC)
        self.assertEqual(h.drops(), [])

    def test_removed_when_it_stops_for_good(self):
        h = c8.Host(up=False)
        self.assertTrue(system.unit_off(h, c8.UNIT, "awg0", c8.SC))
        self.assertEqual(len(h.drops()), 1)
        h = c8.Host(up=True)                                                # остановилась сама: её PostDown снял один набор из нескольких
        self.assertTrue(system.unit_off(h, c8.UNIT, "awg0", c8.SC))
        self.assertEqual(len(h.drops()), 1)
        h = c8.Host(up=False, refuse=True, state="failed")
        self.assertFalse(system.unit_off(h, c8.UNIT, "awg0", c8.SC))
        self.assertEqual(len(h.drops()), 1)
        h = c8.Host(up=False, refuse=True, state="deactivating")            # интерфейс ушёл, PostDown ещё выполняется: его дело
        self.assertFalse(system.unit_off(h, c8.UNIT, "awg0", c8.SC))
        self.assertEqual(h.drops(), [])


# ======================================================================= удаление, образы
class OldContainerTest(c3.FlowBase):
    """Ш1.06: «убрать всё» оставляло контейнер amnezia-awg2-old-… (прежний, вместо которого поставили новый) с ключами, а из-за него —
    модуль ядра и источник пакетов: «другой AmneziaWG»."""

    OLD = NAME + "-old-20261216-100000"

    def test_goes_with_everything(self):
        self.S["containers"][self.OLD] = {"image": "sha256:old"}
        r, _ = self.go("yes,2,2")
        self.assertNotIn(self.OLD, self.now()["containers"], r.stdout)
        self.assertTrue(self.module_gone(), r.stdout)

    def test_stays_with_the_server(self):
        self.S["containers"][self.OLD] = {"image": "sha256:old"}
        self.go("yes,1")
        self.assertIn(self.OLD, self.now()["containers"])

    def test_named_when_it_is_the_only_one(self):
        """Смена порта в панели, оборванная до нового контейнера, оставляет прежний под этим же именем: без слова его клиенты без VPN."""
        self.S["containers"][self.OLD] = {"image": "sha256:old"}
        r, _ = self.go("yes,1", ours=False)
        self.assertIn(f"An AmneziaWG container is kept stopped: {self.OLD}. To run it: docker rename {self.OLD} {NAME}", r.stdout)


class ImageNameTest(oi.Shell):
    """Ш1.11: после переноса на хост имя amnezia-awg2 с прежнего образа не снимал никто — без -f Docker такой образ не удаляет, и 126 МБ
    оставались до «убрать всё»."""

    def gone(self, imgs, containers=None):
        self.set_state(imgs, containers or {})
        cb.write(os.path.join(self.tmp, "data", "old-images"), "sha256:" + "b" * 64 + "\n")
        self.run_sh('SRV_NAME=amnezia-awg2; ROUTER=awg-router-net\n' + sh_fn("listed_images_gone") + "listed_images_gone\n")

    def test_our_names_go_first(self):
        for names in (["amnezia-awg2:latest"], ["awg-router-net:latest"], ["amnezia-awg2:latest", "awg-router-net:latest"]):
            self.gone({"b": [oi.OLD_PANEL, *names], "a": [oi.NEW, "awg-router:latest"]})
            self.assertIsNone(self.refs_of(oi.OLD_PANEL), names)

    def test_a_name_on_another_image_stays(self):
        self.gone({"b": [oi.OLD_PANEL], "a": [oi.NEW, "awg-router:latest", "awg-router-net:latest"], "e": ["amnezia-awg2:latest"]})
        self.assertIsNone(self.refs_of(oi.OLD_PANEL))
        self.assertIsNotNone(self.refs_of("amnezia-awg2:latest"))
        self.assertIn("awg-router-net:latest", self.refs_of(oi.NEW))

    def test_an_image_in_use_keeps_its_names(self):
        self.gone({"b": [oi.OLD_PANEL, "amnezia-awg2:latest"], "a": [oi.NEW, "awg-router:latest"]},
                  {MOVED: {"status": "exited", "image": "sha256:" + "b" * 64}})
        self.assertIn("amnezia-awg2:latest", self.refs_of(oi.OLD_PANEL))


# ======================================================================= выпуск
GH = r"""#!/usr/bin/env python3
import json, os, sys
p = os.environ["GHSTATE"]
S = json.load(open(p))
a = sys.argv[1:]
S["log"].append(a)
rc = 0
if a[0] == "api":
    if S.get("down"):
        rc = 1
        print("error connecting to api.github.com", file=sys.stderr)
    else:
        print(S["head"])
elif a[:2] == ["release", "view"]:
    if S.get("silent"):
        print("HTTP 502: Bad Gateway", file=sys.stderr)
        rc = 1
    elif not S["rel"]:
        print("release not found", file=sys.stderr)
        rc = 1
    else:
        print("draft" if S["rel"][0]["draft"] else "published")
elif a[:2] == ["release", "create"]:
    S["rel"].append({"draft": "--draft" in a, "files": [], "sha": a[a.index("--target") + 1]})      # без --draft — сразу опубликован
    if S.get("upload_fails"):
        rc = 1
    else:
        S["rel"][-1]["files"] = [x for x in a if "tar.gz" in x]
elif a[:2] == ["release", "edit"]:
    S["rel"][0]["sha"] = a[a.index("--target") + 1]
    S["rel"][0]["draft"] = S["rel"][0]["draft"] and "--draft=false" not in a
elif a[:2] == ["release", "upload"]:
    new = [x for x in a if "tar.gz" in x]
    if "--clobber" not in a and set(new) & set(S["rel"][0]["files"]):
        rc = 1
        print("asset under the same name already exists: " + new[0], file=sys.stderr)
    else:
        S["rel"][0]["files"] = new
json.dump(S, open(p, "w"))
sys.exit(rc)
"""


class DraftStepTest(unittest.TestCase):
    """Ш1.05: шаг «Create or refresh the draft» из release.yml как есть, с поддельным gh. Есть ли черновик, спрашивалось за час до него:
    загрузка не прошла, «Re-run failed jobs» — и черновиков два, один без архива."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        cb.write(os.path.join(self.tmp, "bin", "gh"), GH, 0o755)
        cb.write(os.path.join(self.tmp, "release-notes", "v1.27.0.md"), "notes\n")
        cb.write(os.path.join(self.tmp, "awg-router.tar.gz"), "x")
        subprocess.run("sha256sum awg-router.tar.gz >awg-router.tar.gz.sha256", shell=True, cwd=self.tmp, check=True)
        job = cb.job(cb.read(".github", "workflows", "release.yml"), "ready")
        run = job[job.index("        run: |\n", job.index("- name: Create or refresh the draft")) + len("        run: |\n"):]
        self.step = "\n".join(x[10:] for x in run.split("\n"))
        self.S = {"head": "new", "rel": [], "log": []}

    def go(self, sha="new", **kw):
        """→ (код, сделал ли черновик этот прогон, черновики)"""
        st, out = os.path.join(self.tmp, "gh.json"), os.path.join(self.tmp, "out")
        self.S.update(kw, log=[])
        with open(st, "w") as f:
            json.dump(self.S, f)
        cb.write(out, "")
        r = subprocess.run(["bash", "-e", "-c", self.step], cwd=self.tmp, capture_output=True, text=True, timeout=30, env={
            **os.environ, "PATH": os.path.join(self.tmp, "bin") + ":" + os.environ["PATH"], "GHSTATE": st, "GITHUB_SHA": sha, "TAG": "v1.27.0",
            "GH_REPO": "o/r", "GITHUB_OUTPUT": out, "GITHUB_STEP_SUMMARY": os.path.join(self.tmp, "sum")})
        with open(st) as f:
            self.S = json.load(f)
        self.said = r.stdout + r.stderr
        return r.returncode, "made=1\n" in rd(out), self.S["rel"]

    def test_the_failed_job_again(self):
        rc, made, rel = self.go(upload_fails=True)
        self.assertEqual((rc, made, len(rel)), (1, False, 1))
        rc, made, rel = self.go(upload_fails=False)
        self.assertEqual((rc, made, len(rel)), (0, True, 1), self.said)
        self.assertEqual(rel[0], {"draft": True, "files": ["awg-router.tar.gz", "awg-router.tar.gz.sha256"], "sha": "new"})
        rc, made, rel = self.go(head="next", sha="next")                   # следующий пуш: файлы в черновике уже есть
        self.assertEqual((rc, made, len(rel)), (0, True, 1), self.said)
        self.assertEqual(rel[0], {"draft": True, "files": ["awg-router.tar.gz", "awg-router.tar.gz.sha256"], "sha": "next"})

    def test_a_draft_never_a_release(self):
        """Публикует только владелец: новый — черновиком, и правка его им оставляет (Я13б.08: поддельный gh любой выпуск звал черновиком)."""
        _, made, rel = self.go()
        self.assertEqual((made, rel[0]["draft"]), (True, True))
        _, made, rel = self.go()
        self.assertEqual((made, rel[0]["draft"]), (True, True))

    def test_an_old_run_again(self):
        """Черновик уже сделал следующий прогон: повтор старого не меняет в нём ничего и списка состава к нему не прикладывает."""
        self.S["rel"] = [{"draft": True, "files": ["fresh"], "sha": "new"}]
        rc, made, rel = self.go(sha="old")
        self.assertEqual((rc, made, rel), (0, False, [{"draft": True, "files": ["fresh"], "sha": "new"}]), self.said)
        self.assertIn("main has a newer commit", self.said)

    def test_released_meanwhile(self):
        self.S["rel"] = [{"draft": False, "files": ["fresh"], "sha": "x"}]
        rc, made, rel = self.go()
        self.assertEqual((rc, made, rel[0]["files"]), (1, False, ["fresh"]))

    def test_no_answer_is_not_no_draft(self):
        for kw in ({"silent": True}, {"down": True}):
            self.S = {"head": "new", "rel": [], "log": []}
            rc, made, rel = self.go(**kw)
            self.assertEqual((rc, made, rel), (1, False, []), self.said)

    def test_the_list_only_to_its_own_draft(self):
        wf = cb.read(".github", "workflows", "release.yml")
        self.assertIn("made: ${{ steps.make.outputs.made }}", cb.job(wf, "ready"))
        self.assertIn("needs.ready.outputs.made == '1'", cb.job(wf, "sbom-sign"))


# ======================================================================= три защиты без теста (Ш1.13)
class OnTheDiskBeforeTheRenamesTest(cb.without_tests(type("_P", (c4.PutCodeTest,), {}))):
    def test_sync_before_the_first_rename(self):
        """put_code: новые файлы — на диск раньше переименований: иначе после пропажи питания install.sh пуст."""
        self.mv("")
        cb.write(os.path.join(self.bin, "sync"), '#!/bin/bash\necho "sync $*" >>"$T/mv.log"\n', 0o755)
        self.run_it("--update")
        log = rd(os.path.join(self.t, "mv.log")).splitlines()
        first = next(i for i, x in enumerate(log) if x.startswith("mv "))
        self.assertRegex(log[first - 1], r"^sync -f .*/\.new-\d+")           # раньше него — свой sync у образов (Я8а.39)


class LatestCopyTest(cb.without_tests(type("_L", (c3.RecoverMoveTest,), {}))):
    def test_the_last_of_two(self):
        """recover_move: рядом лежит контейнер давнего переноса — вернуть последний: у давнего ключи и клиенты того дня."""
        old = NAME + "-moved-20251101-235959"
        self.cut({MOVED: self.own(), old: self.own()})
        self.recover()
        c = self.get_state()
        self.assertIn(old, c)
        self.assertNotIn(MOVED, c)
        self.assertEqual(c[NAME]["status"], "running")


class NoStartAtBootTest(cb.without_tests(type("_B", (p5.ReverseBlockTest,), {}))):
    def test_link_goes_when_systemd_refuses(self):
        """«Хост → контейнер», модуль панели не отработал и служба не остановилась: ссылка автозапуска — прочь, иначе после загрузки
        сервер хоста пробовал бы встать рядом с контейнером."""
        wants = os.path.join(self.tmp, "wants")
        blk = self.BLK.replace("/etc/systemd/system/multi-user.target.wants", wants)
        self.assertNotEqual(blk, self.BLK)
        for refuse, left in (("disable --now", False), ("@@none", True)):
            cb.write(os.path.join(wants, "awg-quick@awg0.service"), "")
            cb.write(os.path.join(self.tmp, "etc", "awg0.conf"), EMPTY)
            r, _ = self.run_sh("wg_subnet_clash() { :; }\n" + sh_fn("host_unit_off") + "AWG_MODE=container; PREV_AWG_MODE=host\n" + blk,
                               LEAVE_RC="1", SYSTEMCTL_REFUSE=refuse)
            self.assertEqual(os.path.exists(os.path.join(wants, "awg-quick@awg0.service")), left, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()

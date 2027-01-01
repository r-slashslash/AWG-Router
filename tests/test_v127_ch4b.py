"""1.27.0, решения по проверке Ч, часть 4б — установка одной командой: Ч4б.06, Ч4б.07, Ч4б.11, Ч4б.13; обновление до выпуска: Ч4а.10, Ч0.03.

Главное — чужой работающий сервер не останавливается без «да», а слово, которого установщик не понял, — отказ до первого изменения, а не
установка «как получилось». Куски install.sh здесь настоящие, Docker — поддельный (test_movehost.DOCKER, fake_docker_p5.py).
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import test_movehost as tm  # noqa: E402
import test_v120 as v120  # noqa: E402
import test_v127_p5 as p5  # noqa: E402
import test_v127_p6 as p6  # noqa: E402
from test_v127_p5 import SH, between, sh_fn  # noqa: E402

WORDS = between("check_words() {", "# Started from a pipe (curl | bash)")


def write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


def without_tests(cls):
    """Подделки и помощники чужого набора — без его тестов: они уже идут в своём файле."""
    for n in [n for n in dir(cls) if n.startswith("test_")]:
        setattr(cls, n, None)
    return cls


# ======================================================================= слова в переменных
class WordsTest(unittest.TestCase):
    """Ч4б.07: AWGR_ACCESS=SSH открывал панель всему интернету, AWGR_MODE=Docker ставил панель без сервера — и оба «готово»."""

    NAMES = ("AWGR_MODE", "AWGR_INSTALL", "AWGR_ACCESS", "AWGR_ENGINE", "AWGR_APP", "AWGR_MOVE", "AWGR_REPLACE", "AWGR_CLIENT_DOMAIN",
             "AWGR_WEB", "AWGR_BUILD", "AWGR_YES")

    def words(self, *args, **env):
        show = "".join(f'echo "{n}=${{{n}-unset}}"\n' for n in self.NAMES)
        r = subprocess.run(["bash", "--norc", "-uo", "pipefail", "-c", WORDS + "\n" + show + "env | grep ^AWGR_ | sort | sed 's/^/env /'", "install.sh", *args],
                           env={"PATH": "/usr/bin:/bin", "HOME": "/", "SHLVL": "2", **env}, capture_output=True,
                           text=True, timeout=30, stdin=subprocess.DEVNULL)
        return r

    def test_words_in_any_case(self):
        for name, value, want in (
                ("AWGR_ACCESS", "SSH", "ssh"), ("AWGR_ACCESS", " Public ", "public"), ("AWGR_ACCESS", "ssh\r", "ssh"),
                ("AWGR_MODE", "Host", "host"), ("AWGR_MODE", "CONTAINER", "container"), ("AWGR_INSTALL", "Container", "container"),
                ("AWGR_ENGINE", "Kernel", "kernel"), ("AWGR_ENGINE", "GO", "go"), ("AWGR_APP", "Keep", "keep"), ("AWGR_APP", "MOVE", "move"),
                *((n, v, "yes") for n in ("AWGR_REPLACE", "AWGR_CLIENT_DOMAIN", "AWGR_WEB") for v in ("yes", "Y", "true", "TRUE", "1", "on")),
                *((n, v, "no") for n in ("AWGR_REPLACE", "AWGR_MOVE", "AWGR_CLIENT_DOMAIN", "AWGR_WEB") for v in ("no", "N", "False", "0", "off")),
                ("AWGR_BUILD", "1", "1"), ("AWGR_BUILD", "yes", "1"), ("AWGR_BUILD", "0", "no")):
            with self.subTest(name=name, value=value):
                r = self.words(**{name: value})
                self.assertEqual((r.returncode, r.stderr), (0, ""))
                self.assertIn(f"\n{name}={want}\n", "\n" + r.stdout)
                self.assertIn(f"env {name}={want}\n", r.stdout)                # и скачанному установщику (exec) — уже так

    def test_move_in_any_word(self):
        for v in ("yes", "true", "1", "Y"):
            r = self.words(AWGR_MODE="host", AWGR_MOVE=v)
            self.assertIn("AWGR_MOVE=yes\n", r.stdout, r.stderr)

    def test_unknown_word_stops(self):
        for name, value, want in (
                ("AWGR_ACCESS", "tunnel", "public or ssh"), ("AWGR_ACCESS", "https", "public or ssh"), ("AWGR_MODE", "Docker", "container or host"),
                ("AWGR_INSTALL", "docker", "container or host"), ("AWGR_MODE", "auto", "container or host"),
                ("AWGR_MODE", "container|host", "container or host"), ("AWGR_MODE", "hosts", "container or host"), ("AWGR_ENGINE", "module", "kernel or go"),
                ("AWGR_APP", "yes", "move or keep"), ("AWGR_REPLACE", "да", "yes or no"), ("AWGR_BUILD", "2", "yes or no")):
            with self.subTest(name=name, value=value):
                r = self.words(**{name: value})
                self.assertEqual((r.returncode, r.stdout), (1, ""))
                self.assertEqual(r.stderr, f"{name}={value}: {want} is expected. Nothing was changed.\n")

    def test_not_set_stays_not_set(self):
        r = self.words(AWGR_ACCESS="")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("AWGR_MODE=unset\n", r.stdout)
        self.assertIn("AWGR_ACCESS=\n", r.stdout)

    def test_move_needs_the_host_mode(self):
        """AWGR_MOVE=yes без AWGR_MODE=host пропускался молча: контейнер оставался, а на экране — «готово»."""
        for env in ({}, {"AWGR_MODE": "container"}):
            r = self.words(AWGR_MOVE="yes", **env)
            self.assertEqual(r.returncode, 1)
            self.assertIn("AWGR_MODE=host is needed with it. Nothing was changed.", r.stderr)

    def test_other_commands(self):
        """Удаление и --info этих слов не читают; модуль ядра — только AWGR_YES."""
        for a in ("--info", "--uninstall", "--install-kernel"):
            self.assertEqual(self.words(a, AWGR_ACCESS="tunnel").returncode, 0, a)
        self.assertIn("AWGR_YES=yes\n", self.words("--install-kernel", AWGR_YES="TRUE").stdout)
        self.assertEqual(self.words("--install-kernel", AWGR_YES="sure").returncode, 1)
        for a in ("--update", "--reconfigure"):
            self.assertEqual(self.words(a, AWGR_ACCESS="tunnel").returncode, 1, a)

    def test_before_anything_is_downloaded(self):
        """Настоящий install.sh целиком, из файла и из curl | bash: отказ раньше замка, скачивания и проверки на root."""
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        for n in ("curl", "docker", "flock", "apt-get", "id"):
            write(os.path.join(tmp, "bin", n), f'#!/bin/bash\necho {n} >>"{tmp}/calls"\necho 0\n', 0o755)
        env = {"PATH": f"{tmp}/bin:/usr/bin:/bin", "AWGR_DIR": f"{tmp}/opt", "AWGR_LOCK": f"{tmp}/lock", "AWGR_ACCESS": "tunnel",
               "HOME": tmp}
        path = os.path.join(ROOT, "install.sh")
        for kw in ({"args": ["bash", path], "stdin": subprocess.DEVNULL}, {"args": ["bash", "-s"], "input": SH}):
            r = subprocess.run(env=env, capture_output=True, text=True, timeout=60, **kw)
            self.assertEqual((r.returncode, r.stdout), (1, ""))
            self.assertIn("AWGR_ACCESS=tunnel: public or ssh is expected", r.stderr)
        self.assertEqual(sorted(os.listdir(tmp)), ["bin"])

    def test_every_word_is_checked(self):
        """Новая переменная со словом — сразу в список: в шапке install.sh она описана, а проверки нет."""
        head = SH[:SH.index("set -uo pipefail")]
        named = {m.group(1) for m in re.finditer(r"(AWGR_[A-Z_]+)=([a-z]+(?:\|[a-z]+)+|yes\b|1\b)", head)}
        self.assertGreaterEqual(len(named), 8)
        for n in named:
            self.assertRegex(WORDS, rf'check_words "[a-z|]+"[ A-Z_]* {n}\b')


# ======================================================================= что ведёт панель
class _Mode(without_tests(type("_M", (tm.InstallerMoveTest,), {}))):
    """Настоящий раздел «AmneziaWG server» install.sh с поддельным Docker; ответы — из ANSWERS, TTY=1 — человек за терминалом."""

    def mode(self, answers="", tty=False, env_mode=None, **env):
        if env_mode is not None:
            write(os.path.join(self.tmp, ".env"), f"AWG_MODE={env_mode}\n")
        body = (f"have_tty() {{ return {0 if tty else 1}; }}\n" + self.mode_block()
                + 'echo "REPLACE=${REPLACE_HOST:-0} ENV=$(envget AWG_MODE)"\n')
        if not tty:
            answers = ""
        return self.run_sh(body, answers=answers, SRV_NAME="amnezia-awg2", **env)

    def host(self):
        write(os.path.join(self.tmp, "etc/amnezia/amneziawg/awg0.conf"), "[Interface]\nListenPort = 41234\n")

    def untouched(self, log):
        """Ни один контейнер не остановлен, не переименован и не лишён автозапуска; служба хоста — тоже."""
        self.changed_nothing(log)
        for cmd in ("docker rm", "docker create", "systemctl"):
            self.assertNotIn(cmd, log)


class HostAskedForTest(_Mode):
    """Ч4б.06: AWGR_MODE=host, а сервер — в контейнере. Было: «not found», новый сервер в контейнере, а прежний остановлен без вопроса."""

    def test_refused_without_a_terminal(self):
        for ours in (False, True):
            for kw in ({}, {"env_mode": "container"}, {"env_mode": "container", "RECONF": "1"}, {"AWGR_MOVE": "no"}, {"AWGR_INSTALL": "container"}):
                with self.subTest(ours=ours, kw=kw):
                    self.container("amnezia-awg2", ours=ours)
                    out, log = self.mode(AWGR_MODE="host", **kw)
                    self.assertIn("DIE AWGR_MODE=host: the AmneziaWG server is in container amnezia-awg2. Nothing was changed: "
                                  "AWGR_MOVE=yes moves it to the host", out)
                    self.assertIn("AWGR_INSTALL=host makes a new one", out)
                    self.assertNotIn("MODE=", out.split("DIE")[0])
                    self.assertNotIn("Where should the tunnels run", out)
                    self.untouched(log)

    def test_asked_in_a_terminal(self):
        self.container("amnezia-awg2")
        out, log = self.mode(tty=True, AWGR_MODE="host")                  # Enter — то, о чём просили, и без потери клиентов
        self.assertIn("The AmneziaWG server is in the Docker container amnezia-awg2, not on the host", out)
        self.assertIn("MODE=host MOVE=amnezia-awg2 INSTALL=\nREPLACE=0", out)
        self.untouched(log)
        out, log = self.mode("2", tty=True, AWGR_MODE="host")
        self.assertIn("goes on without the panel: its clients go straight out, past exits and rules", out)
        self.assertIn("MODE=host MOVE= INSTALL=host\nREPLACE=0", out)
        self.untouched(log)
        out, log = self.mode("3", tty=True, AWGR_MODE="host")
        self.assertIn("DIE Cancelled: nothing was changed.", out)
        self.untouched(log)

    def test_said_ahead(self):
        self.container("amnezia-awg2")
        out, log = self.mode(AWGR_MODE="host", AWGR_MOVE="yes")
        self.assertIn("MODE=host MOVE=amnezia-awg2 INSTALL=\nREPLACE=0", out)
        out, log = self.mode(AWGR_MODE="host", AWGR_INSTALL="host")
        self.assertIn("MODE=host MOVE= INSTALL=host\nREPLACE=0", out)      # рядом: контейнер работает дальше
        self.untouched(log)

    def test_the_mode_answers_where(self):
        """Серверов нет: AWGR_MODE — уже ответ. Без терминала AWGR_MODE=host ставил сервер в контейнер."""
        for m in ("host", "container"):
            out, _ = self.mode(AWGR_MODE=m)
            self.assertIn(f"MODE={m} MOVE= INSTALL={m}\n", out)
            self.assertNotIn("Where should the tunnels run", out)
        out, _ = self.mode()
        self.assertIn("Where should the tunnels run", out)
        self.assertIn("MODE=container MOVE= INSTALL=container\n", out)

    def test_container_left_is_said(self):
        """Контейнер, который вела панель, остаётся без неё: его клиенты идут мимо выходов — этого не видно нигде."""
        line = "WARN Container amnezia-awg2 goes on without the panel: its clients go straight out, past exits and rules"
        self.container("amnezia-awg2")
        out, _ = self.mode(env_mode="container", AWGR_MODE="host", AWGR_INSTALL="host")
        self.assertIn(line, out)
        out, _ = self.mode(env_mode="container", AWGR_MODE="host", AWGR_MOVE="yes")
        self.assertNotIn(line, out)                                          # переехал — никого не осталось
        self.host()
        out, _ = self.mode(env_mode="container", AWGR_MODE="host")
        self.assertIn("MODE=host MOVE= INSTALL=\n", out)
        self.assertIn(line, out)
        out, _ = self.mode(env_mode="container")
        self.assertNotIn(line, out)
        os.unlink(os.path.join(self.tmp, "etc/amnezia/amneziawg/awg0.conf"))
        out, _ = self.mode("4", tty=True, env_mode="container", RECONF="1")    # ответ «новый на хосте» сам об этом не говорит
        self.assertIn("MODE=host MOVE= INSTALL=host\n", out)
        self.assertIn(line, out)
        self.host()
        out, _ = self.mode(env_mode="", AWGR_MODE="host")                  # панель его не вела
        self.assertNotIn(line, out)


class ForeignNameTest(_Mode):
    """Новый контейнер занимает имя amnezia-awg2: чужой под этим именем — только с «да», каким бы путём сюда ни пришли."""

    ASK = "AmneziaWG container amnezia-awg2 (not made by this installer) has the name the new one needs"

    def test_host_config_lost(self):
        self.container("amnezia-awg2")
        out, log = self.mode(env_mode="host")
        self.assertIn("DIE Container amnezia-awg2 has the name the new one needs: nothing was changed", out)
        self.untouched(log)
        out, log = self.mode("1,2", tty=True, env_mode="host")
        self.assertIn(self.ASK, out)
        self.assertIn("MODE=container MOVE= INSTALL=container\n", out)
        out, _ = self.mode(env_mode="host", AWGR_REPLACE="yes")
        self.assertIn("MODE=container MOVE= INSTALL=container\n", out)
        self.assertNotIn(self.ASK, out)

    def test_on_the_host_is_free(self):
        self.container("amnezia-awg2")
        out, _ = self.mode(env_mode="host", AWGR_INSTALL="host")
        self.assertIn("MODE=host MOVE= INSTALL=host\n", out)
        self.assertNotIn(self.ASK, out)

    def test_asked_once(self):
        """Чужой контейнер без конфига: «да» уже сказано — второй раз о нём же не спрашивают."""
        self.container("amnezia-awg2", conf=False)
        out, _ = self.mode("2,1", tty=True, env_mode="container")
        self.assertIn("MODE=container MOVE= INSTALL=container\n", out)
        self.assertEqual(out.count("What should happen?"), 1)

    def test_other_name_is_not_in_the_way(self):
        self.container("amnezia-awg")
        out, _ = self.mode(env_mode="host")
        self.assertIn("MODE=container MOVE= INSTALL=container\n", out)

    def test_our_own_with_the_config_lost(self):
        """Режим хоста по .env, сервера на хосте нет, а свой контейнер с клиентами здесь: ведёт его, нового пустого не делает."""
        self.container("amnezia-awg2", ours=True)
        out, log = self.mode(env_mode="host")
        self.assertIn("WARN The AmneziaWG server on the host was not found: the panel takes the one in container amnezia-awg2", out)
        self.assertIn("MODE=container MOVE= INSTALL=\n", out)
        self.untouched(log)


class HostTakenTest(_Mode):
    """Ч4б.11: перенести контейнер на хост просят, а там лежит прежний сервер. Было: молча брался прежний, клиенты контейнера — мимо."""

    def setUp(self):
        super().setUp()
        self.container("amnezia-awg2")
        self.host()

    def test_refused(self):
        for kw in ({}, {"env_mode": "container"}, {"env_mode": "container", "RECONF": "1"}, {"env_mode": "host", "RECONF": "1"}):
            for tty in (False, True):
                out, log = self.mode(tty=tty, AWGR_MODE="host", AWGR_MOVE="yes", **kw)
                self.assertIn("DIE AWGR_MOVE=yes: the host has an AmneziaWG server already (", out)
                self.assertIn("Nothing was changed: AWGR_REPLACE=yes sets it aside, its config kept, and moves the one in amnezia-awg2", out)
                self.untouched(log)

    def test_replaced_when_said(self):
        out, log = self.mode(env_mode="container", RECONF="1", AWGR_MODE="host", AWGR_MOVE="yes", AWGR_REPLACE="yes")
        self.assertIn("MODE=host MOVE=amnezia-awg2 INSTALL=\nREPLACE=1", out)
        self.assertNotIn("goes on without the panel", out)
        self.untouched(log)                                                   # уходит внутри переноса, после проверок

    def test_same_command_after_the_move(self):
        """Переехал: контейнер лежит под другим именем. Та же команда ничего не заменяет — на хосте уже наш сервер."""
        for d in ("all", "run"):
            os.rename(os.path.join(self.state, d, "amnezia-awg2"), os.path.join(self.state, d, "amnezia-awg2-moved-20261216-100000"))
        for kw in ({"env_mode": "host"}, {"env_mode": "host", "RECONF": "1"}, {}):
            for rep in ({}, {"AWGR_REPLACE": "yes"}):
                out, log = self.mode(AWGR_MODE="host", AWGR_MOVE="yes", **kw, **rep)
                self.assertIn("MODE=host MOVE= INSTALL=\nREPLACE=0", out)
                self.untouched(log)

    def test_questions(self):
        q = {}
        for ours, last in ((False, "4"), (True, "3")):
            shutil.rmtree(self.state)
            for d in ("all", "run"):
                os.makedirs(os.path.join(self.state, d))
            self.container("amnezia-awg2", ours=ours)
            out, _ = self.mode(last, tty=True, env_mode="container", RECONF="1")
            self.assertIn(f"  {last}) Move container amnezia-awg2's server to the host: client configs keep working; "
                          "the server there now is stopped, its config kept", out)
            self.assertIn("MODE=host MOVE=amnezia-awg2 INSTALL=\nREPLACE=1", out)
            out, _ = self.mode(str(int(last) - 1), tty=True, env_mode="container", RECONF="1")
            self.assertRegex(out, rf"  {int(last) - 1}\) The AmneziaWG server on the host \(.*\); container amnezia-awg2 goes on without the panel: "
                                  "its clients go straight out, past exits and rules")
            self.assertIn("MODE=host MOVE= INSTALL=\nREPLACE=0", out)
            self.assertEqual(out.count("goes on without the panel"), 1)              # сказано в ответе — второй раз незачем
            out, _ = self.mode("1", tty=True, env_mode="container", RECONF="1")
            self.assertIn("MODE=container MOVE= INSTALL=\nREPLACE=0", out)
            q[ours] = out
        self.assertIn("Move its server into the panel's own container", q[False])

    def test_replace_with_the_mode_named(self):
        """AWGR_MODE=host AWGR_REPLACE=yes: сервер на хосте заменяется новым, а не остаётся молча. Обновление ничего не заменяет."""
        out, _ = self.mode(AWGR_MODE="host", AWGR_REPLACE="yes")
        self.assertIn("MODE=host MOVE= INSTALL=host\nREPLACE=1", out)
        out, _ = self.mode(env_mode="host", RECONF="1", AWGR_MODE="host", AWGR_REPLACE="yes")
        self.assertIn("MODE=host MOVE= INSTALL=host\nREPLACE=1", out)
        write(os.path.join(self.tmp, "data", "state.json"), "{}")             # панель здесь уже работала — это обновление
        out, _ = self.mode(env_mode="host", AWGR_MODE="host", AWGR_REPLACE="yes")
        self.assertIn("MODE=host MOVE= INSTALL=\nREPLACE=0", out)


# ======================================================================= перенос на место прежнего сервера хоста
class ReplaceOnTheHostTest(p6._HostBase):
    """Прежний сервер хоста уходит внутри переноса, после его проверок; не вышло или оборвано — возвращается, как был."""

    NAME = "amnezia-awg2"
    FNS = (p5.UFW + sh_fn("conf_port") + sh_fn("module_version") + sh_fn("module_new_enough") + sh_fn("host_server_files") + sh_fn("host_server_aside")
           + sh_fn("host_unit_off") + sh_fn("retire_host_server") + sh_fn("host_server_back") + sh_fn("hooks_note") + p5.BACK + p5.DNS + sh_fn("move_server") + 'AMN_STOPPED=""\n')

    def setUp(self):
        super().setUp()
        write(os.path.join(self.etc, "wireguard_server_private_key.key"), "old-key")
        write(self.env_file, "PANEL_PORT=1\nAWG_MODE=host\n")
        self.conf = os.path.join(self.etc, "awg0.conf")

    def begin(self, first="container"):
        write(self.mode_from, first + "\n")
        self.set_state({self.NAME: {"status": "running", "policy": "always", "mounts": ["/lib/modules", "/x"]}},
                       files={self.NAME: {"awg0.conf": "[Interface]\nListenPort = 4711\n"}})

    def go(self, pre="", replace=1, **env):
        return self.run_sh(self.vars() + self.FNS + f"REPLACE_HOST={replace}\n" + pre
                           + f'move_server {self.NAME}; echo "rc=$? REPLACE=$REPLACE_HOST"\n', **env)

    def old_is_back(self):
        with open(self.conf) as f:
            self.assertEqual(f.read(), p6.HOST_CONF)
        self.assertTrue(os.path.exists(os.path.join(self.etc, "wireguard_server_private_key.key")))
        self.assertEqual(self.aside("removed"), [])

    def container_is_back(self):
        c = self.get_state()
        self.assertEqual([n for n in c if "moved" in n], [])
        self.assertEqual((c[self.NAME]["status"], c[self.NAME]["policy"]), ("running", "always"))

    def test_moved(self):
        self.begin()
        r, ls = self.go()
        self.assertIn("rc=0 REPLACE=0", r.stdout, r.stdout + r.stderr)
        (a,) = self.aside("removed")
        with open(os.path.join(self.tmp, a, "awg0.conf")) as f:
            self.assertEqual(f.read(), p6.HOST_CONF)                          # прежний — целиком в стороне, не удалён
        with open(self.mode_from) as f:
            self.assertEqual(f.read(), f"container\n{self.NAME} always\naside {self.tmp}/{a} on\n")
        i = [p5.at(ls, lambda x, p=p: p in x) for p in
             ("app.movehost check /move own", "docker compose stop", "systemctl stop awg-quick@awg0", "systemctl disable awg-quick@awg0",
              f"docker update --restart no {self.NAME}", "app.movehost install")]
        self.assertEqual(i, sorted(i), ls)

    def test_without_a_server_there_nothing_new(self):
        self.begin()
        shutil.rmtree(self.etc)
        _, ls = self.go(replace=0)
        self.assertFalse([x for x in ls if x.startswith("systemctl") or "check /move own" in x], ls)
        with open(self.mode_from) as f:
            self.assertEqual(f.read(), f"container\n{self.NAME} always\n")

    def test_refused_by_the_check(self):
        """Сервер контейнера перенести нельзя — на хосте не тронуто ничего."""
        self.begin()
        r, ls = self.go(CHECK_RC="1")
        self.assertIn("rc=1 REPLACE=1", r.stdout)
        self.old_is_back()
        self.assertFalse([x for x in ls if x.startswith("systemctl")], ls)

    def test_did_not_come_up(self):
        for on in (True, False):
            with self.subTest(on=on):
                self.begin()
                r, ls = self.go(**{"INSTALL_RC": "1", **({} if on else {"SYSTEMCTL_REFUSE": "is-enabled"})})
                self.assertIn("rc=1", r.stdout)
                self.assertIn("OK The AmneziaWG server that was on the host is back", r.stdout, r.stdout + r.stderr)
                self.old_is_back()
                self.container_is_back()
                self.assertEqual("systemctl enable --now awg-quick@awg0" in ls, on)      # выключенный так и стоит

    def test_could_not_rename(self):
        self.begin()
        r, _ = self.go(RENAME_FAILS=self.NAME)
        self.assertIn("rc=1", r.stdout)
        self.old_is_back()
        self.container_is_back()

    def recover(self, **env):
        return self.run_sh(self.vars() + "IMAGE=awg-router:latest\n" + p5.UFW + sh_fn("conf_port") + sh_fn("link_mine") + sh_fn("has_1270") + sh_fn("recover_move")
                           + sh_fn("host_server_back") + p6.RECOVER + 'echo "MODE=$AWG_MODE PREV=$PREV_AWG_MODE"\n', **env)

    def test_cut_at_every_step(self):
        """Питание пропало на любом шаге до включённой службы: следующий запуск возвращает и контейнер, и прежний сервер хоста."""
        kill = 'kill -9 $$'
        own = 'timeout() { shift; "$@"; }; '                              # остановка идёт под timeout: он зовёт программу, а не функцию
        cuts = {"before the stop": own + f'systemctl() {{ [ "$1" != stop ] || {kill}; command systemctl "$@"; }}\n',
                "stopped, not set aside": own + f'systemctl() {{ command systemctl "$@"; [ "$1" != stop ] || {kill}; }}\n',
                "set aside, not disabled": f'systemctl() {{ [ "$1" != disable ] || {kill}; command systemctl "$@"; }}\n',
                "the container not stopped": f'docker() {{ [ "$1 ${{@: -1}}" != "update {self.NAME}" ] || {kill}; command docker "$@"; }}\n',
                "renamed": f'mover() {{ :; }}; docker() {{ command docker "$@"; local r=$?; [ "$1" != rename ] || {kill}; return $r; }}\n'}
        for first, mode in (("container", "container"), ("host", "host"), ("new", "")):
            for name, pre in cuts.items():
                with self.subTest(cut=name, first=first):
                    shutil.rmtree(self.etc)
                    write(self.conf, p6.HOST_CONF)
                    write(os.path.join(self.etc, "wireguard_server_private_key.key"), "old-key")
                    write(self.env_file, "PANEL_PORT=1\nAWG_MODE=host\n")
                    self.begin(first)
                    r, _ = self.go(pre)
                    self.assertNotIn("rc=", r.stdout, r.stdout + r.stderr)
                    r, ls = self.recover(SYSTEMCTL_REFUSE="is-enabled")
                    self.old_is_back()
                    self.container_is_back()
                    self.assertIn("systemctl enable --now awg-quick@awg0", ls)       # и работает: остановленный стоял до перезагрузки (Ш1.04)
                    self.assertEqual(self.env_mode(), mode, r.stdout + r.stderr)
                    self.assertFalse(os.path.exists(self.mode_from))

    def test_cut_while_it_comes_back(self):
        """Возврат прежнего тоже оборвался: конфиг — последним, и следующий запуск доводит."""
        aside = self.etc + ".removed-20261216-100000"
        self.begin()
        write(self.mode_from, f"container\n{self.NAME} always\naside {aside} on\n")
        os.rename(self.etc, aside)
        self.run_sh(self.vars() + 'mv() { command mv "$@"; kill -9 $$; }\n' + sh_fn("host_server_back") + "host_server_back\n")
        self.assertFalse(os.path.exists(self.conf))
        self.recover()
        self.old_is_back()

    def test_cut_after_the_service_is_on(self):
        """Служба нового сервера включена — перенос состоялся: прежний остаётся в стороне."""
        self.begin()
        self.go()
        write(self.conf, "[Interface]\nListenPort = 4711\n")                # его написал app.movehost install
        write(self.env_file, "PANEL_PORT=1\nAWG_MODE=host\n")
        r, _ = self.recover()
        self.assertIn("it is finished now", r.stdout)
        self.assertEqual(len(self.aside("removed")), 1)
        self.assertIn("MODE=host", r.stdout)

    def test_a_server_already_there_is_not_overwritten(self):
        """Прежний возвращается, только когда на хосте сервера нет."""
        aside = self.etc + ".removed-20261216-100000"
        write(os.path.join(aside, "awg0.conf"), "old")
        write(self.conf, "new")
        write(self.mode_from, f"container\n{self.NAME} always\naside {aside} on\n")
        _, ls = self.run_sh(self.vars() + sh_fn("host_server_back") + "host_server_back\n")
        with open(self.conf) as f:
            self.assertEqual(f.read(), "new")
        self.assertTrue(os.path.exists(os.path.join(aside, "awg0.conf")))
        self.assertFalse([x for x in ls if x.startswith("systemctl")], ls)

    def test_goes_inside_the_move_not_before(self):
        """Прежний сервер хоста не останавливается раньше переноса: проверка контейнера может и отказать."""
        line = re.search(r"(?m)^\[ \"\$INSTALL_AWG\" = host \].* replaced_gone\b.*$", SH).group(0)
        for move, install, gone in ((self.NAME, "", False), ("", "", True), ("", "container", True), ("", "host", False)):
            r, _ = self.run_sh(f'replaced_gone() {{ echo GONE; }}\nMOVE_FROM="{move}"; INSTALL_AWG="{install}"\n{line}\n')
            self.assertEqual("GONE" in r.stdout, gone, (move, install, r.stderr))

    def test_only_its_own_folder(self):
        """Третья строка отметки — путь: чужой папки по ней не берут."""
        other = os.path.join(self.tmp, "other")
        write(os.path.join(other, "awg0.conf"), "x")
        shutil.rmtree(self.etc)
        write(self.mode_from, f"container\n{self.NAME} always\naside {other} on\n")
        self.run_sh(self.vars() + sh_fn("host_server_back") + "host_server_back\n")
        self.assertTrue(os.path.exists(os.path.join(other, "awg0.conf")))
        self.assertFalse(os.path.exists(self.etc))

    def test_failed_move_keeps_the_mode(self):
        """Не вышло: режим — какой был; сервер хоста, который вела панель, так и ведёт."""
        blk = between('if [ -n "$MOVE_FROM" ]; then\n  step "Moving', "# Host mode (a move to the host, --reconfigure)")
        for prev, conf, mode in (("host", True, "host"), ("host", False, "container"), ("container", True, "container"), ("", False, "container")):
            with self.subTest(prev=prev, conf=conf):
                write(self.env_file, "AWG_MODE=host\n")
                write(self.mode_from, "x\n")
                shutil.rmtree(self.etc, ignore_errors=True)
                if conf:
                    write(self.conf, "x")
                r, _ = self.run_sh(self.vars() + f'AWG_MODE=host; PREV_AWG_MODE="{prev}"; MOVE_FROM={self.NAME}; router_up() {{ echo ROUTER; }}\n'
                                   "move_server() { return 1; }\n" + blk + 'echo "MODE=$AWG_MODE"\n')
                self.assertIn(f"MODE={mode}\n", r.stdout)
                self.assertEqual(self.env_mode(), mode)
                self.assertEqual("ROUTER" in r.stdout, mode == "container")
                self.assertFalse(os.path.exists(self.mode_from))


# ======================================================================= модуль ядра и сбойный источник
class KernelSourcesTest(without_tests(type("_K", (v120.KernelInstallTest,), {}))):
    """Ч4б.13: один чужой источник пакетов не отвечает — apt-get update отвечает ошибкой, а всё нужное для модуля есть."""

    def setUp(self):
        super().setUp()
        self.src = os.path.join(self.tmp, "sources.list.d")
        os.makedirs(self.src)
        write(os.path.join(self.bin, "sleep"), '#!/bin/bash\necho "sleep $*" >>"$LOG"\n', 0o755)
        # UPDATE_RC — код apt-get update; MISSING — чего нет, пока списки не прочитались столько-то раз (N)
        write(os.path.join(self.bin, "apt-get"), """#!/bin/bash
echo "apt-get $*" >>"$LOG"
n=$(grep -c '^apt-get update' "$LOG")
case "$*" in
  update*) [ "$n" -gt "${UPDATE_OK_AFTER:-99}" ] && exit 0
           [ "${UPDATE_RC:-0}" = 0 ] || printf "W: a warning first\\nE: The repository 'https://old.example/ubuntu noble Release' does not have a Release file.\\nE: more\\n" >&2
           exit "${UPDATE_RC:-0}" ;;
  install*) for a in "$@"; do case "$a" in -*) ;; *) [[ " ${MISSING:-} " == *" $a "* ]] && [ "$n" -le "${MISSING_UNTIL:-99}" ] && exit 100 ;; esac; done ;;
esac
[[ "$*" == *"install -y -qq amneziawg-dkms"* ]] && touch "$AWGR_SYS/dkms"
exit 0
""", 0o755)
        write(os.path.join(self.bin, "apt-cache"), """#!/bin/bash
[[ " ${MISSING:-} " == *" ${@: -1} "* ]] && [ "$(grep -c '^apt-get update' "$LOG")" -le "${MISSING_UNTIL:-99}" ] && exit 100
exit 0
""", 0o755)
        write(os.path.join(self.bin, "add-apt-repository"), """#!/bin/bash
echo "add-apt-repository $*" >>"$LOG"
[ -z "${ADDS:-}" ] || echo "deb https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu noble main" >"$AWGR_APT_SRC/amnezia.list"
exit "${ADD_RC:-0}"
""", 0o755)

    def go(self, **env):
        return self.run_sh(AWGR_APT_SRC=self.src, **env)

    def test_dead_source_does_not_matter(self):
        rc, out, calls = self.go(UPDATE_RC="100", ADD_RC="1", ADDS="1")
        self.assertEqual(rc, 0, out)
        self.assertIn("OK Kernel module loaded: version 3.1.20260812", out)
        self.assertEqual(calls.count("add-apt-repository"), 1)               # источник Amnezia появился — кода возврата мало
        self.assertNotIn("sleep", calls)                                      # ждать нечего: всё нужное есть

    def test_packages_come_at_the_second_try(self):
        """«Mirror sync in progress»: через полминуты зеркало уже отвечает."""
        head = "linux-headers-6.8.0-45-generic"
        rc, out, calls = self.go(UPDATE_RC="100", UPDATE_OK_AFTER="1", MISSING=head, MISSING_UNTIL="1")
        self.assertEqual(rc, 0, out)
        self.assertEqual(calls.count("sleep 30"), 1)

    def test_no_headers(self):
        # самодельное ядро: ни заголовков, ни мета-пакетов его вида (устаревшее и ждущее перезагрузки — test_v127_kold)
        head = "linux-headers-6.8.0-45-generic linux-image-generic linux-headers-generic"
        rc, out, calls = self.go(MISSING=head)                                # списки свежие — второй раз просить незачем
        self.assertEqual(rc, 1)
        self.assertIn("Could not install the kernel headers for 6.8.0-45-generic (a custom kernel?)", out)
        self.assertNotIn("sleep", calls)
        rc, out, _ = self.go(MISSING=head, UPDATE_RC="100")
        self.assertEqual(rc, 1)
        self.assertIn("(apt-get update: The repository 'https://old.example/ubuntu noble Release' does not have a Release file.)", out)

    def test_no_amnezia_source(self):
        rc, out, calls = self.go(ADD_RC="1")
        self.assertEqual(rc, 1)
        self.assertIn("Could not add ppa:amnezia/ppa (Launchpad unreachable?)", out)
        self.assertEqual(calls.count("add-apt-repository"), 3)
        self.assertNotIn("amneziawg-dkms", calls)

    def test_module_not_downloaded_is_not_a_kernel_problem(self):
        """Launchpad не отдаёт пакет — причина названа верно, а не «the PPA may not support this kernel»."""
        for kw in ({"MISSING": "amneziawg-dkms amneziawg"}, {"MISSING": "amneziawg-dkms amneziawg", "UPDATE_RC": "100"}):
            open(self.log, "w").close()
            rc, out, calls = self.go(**kw)
            self.assertEqual(rc, 1)
            self.assertIn("DIE Could not download the module from the Amnezia PPA", out)
            self.assertEqual("(apt-get update: The repository 'https://old.example/" in out, "UPDATE_RC" in kw)     # какой источник не отвечает
            self.assertNotIn("did not build", out)
            self.assertEqual(calls.count("sleep 30"), 1)
            self.assertNotIn("remove", calls)

    def test_downloaded_at_the_second_try(self):
        rc, out, calls = self.go(MISSING="amneziawg-dkms amneziawg", MISSING_UNTIL="2")
        self.assertEqual(rc, 0, out)
        self.assertEqual(calls.count("sleep 30"), 1)
        self.assertIn("apt-get install -y -qq -d amneziawg-dkms", calls)

    def test_the_older_package_name(self):
        """В источнике нет amneziawg-dkms — берётся amneziawg."""
        _, _, calls = self.go(MISSING="amneziawg-dkms")
        self.assertIn("apt-get install -y -qq -d amneziawg -o", calls)
        self.assertNotIn("amneziawg-dkms -o", calls)

    def test_soft_in_an_install(self):
        """При установке отказ — предупреждение, установка идёт дальше на amneziawg-go."""
        rc, out, _ = self.go(MISSING="amneziawg-dkms amneziawg", KERNEL_SOFT="1")
        self.assertEqual(rc, 1)
        self.assertIn("WARN Could not download the module", out)
        self.assertNotIn("DIE", out)


# ======================================================================= обновление, откат и удаление — до выпуска
def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


def job(text, name):
    """Задание workflow — от его имени до следующего (PyYAML в тестах нет)."""
    m = re.search(rf"(?ms)^  {name}:\n.*?(?=^  \S|\Z)", text)
    assert m, name
    return m.group(0)


class BeforeReleaseTest(unittest.TestCase):
    """Ч4а.10, Ч0.03: E2E на ветке обновлял 1.25.0 → 1.26.0 — два опубликованных выпуска; новый впервые ставили люди."""

    UP = read("tests", "e2e", "upgrade.sh")

    def previous(self, frm, to=""):
        """Откуда и куда обновляет upgrade.sh, когда опубликованы 1.26.0 и 1.25.0."""
        piece = self.UP[self.UP.index('TO_SRC="${E2E_TO_SRC:-}"'):self.UP.index("ver_ge() {")]
        env = {"PATH": "/usr/bin:/bin", "HOME": "/", "SHLVL": "2", "FROM": frm, **({"E2E_TO_SRC": "file:///x.tgz", "E2E_TO_VERSION": to} if to else {})}
        r = subprocess.run(["bash", "--norc", "-uo", "pipefail", "-c", 'fail() { echo "FAIL $1"; exit 1; }\nTAGS=(v1.26.0 v1.25.0); LATEST=v1.26.0\n'
                            + piece + 'echo "$FROM $LATEST"'], env=env, capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
        return r.stdout.strip() + r.stderr

    def test_people_update_from_the_latest_release(self):
        self.assertEqual(self.previous("previous", "1.27.0"), "v1.26.0 v1.27.0")
        self.assertEqual(self.previous("latest", "1.27.0"), "v1.26.0 v1.27.0")     # самого 1.27.0 в выпусках ещё нет
        self.assertEqual(self.previous("v1.24.0", "1.27.0"), "v1.24.0 v1.27.0")
        self.assertEqual(self.previous("previous", "1.26.0"), "v1.25.0 v1.26.0")   # main: код уже выпущенной версии
        self.assertEqual(self.previous("previous"), "v1.25.0 v1.26.0")             # задание github — как было
        self.assertEqual(self.previous("latest"), "v1.26.0 v1.26.0")

    def test_the_whole_round(self):
        """Круг по порядку: обновление → откат → снова вперёд → удаление, и после каждого шага — настоящий клиент."""
        back = self.UP[self.UP.index('forward "the first time"'):]
        steps = ['forward "the first time"', 'step "Back to $FROM"', 'vpn_check "the rollback to $FROM"', 'forward "after the rollback"',
                 'awg-router uninstall', "left after the uninstall"]
        self.assertEqual([back.index(x) for x in steps], sorted(back.index(x) for x in steps))
        fwd = self.UP[self.UP.index("forward() {"):self.UP.index('forward "the first time"')]
        self.assertIn('|| fail "after the update the panel says $cur, expected $LATEST"', fwd)      # «не запустилось» — красный
        self.assertIn('vpn_check "$LATEST, $1"', fwd)
        for rc in ('[ "$rc" = 0 ] || fail "the rollback: exit $rc"', '[ "$rc" = 0 ] || fail "the uninstall: exit $rc"'):
            self.assertIn(rc, back)

    def test_this_code_on_a_branch(self):
        wf = read(".github", "workflows", "e2e.yml")
        nxt = job(wf, "next")
        self.assertIn("mode: [container, host]", nxt)
        for x in ("E2E_BACK=1", 'E2E_TO_SRC="file://$RUNNER_TEMP/code.tgz"', 'E2E_TO_VERSION="$ver"', "E2E_GH_TOKEN", "git archive"):
            self.assertIn(x, nxt)
        self.assertNotIn("\n    if:", nxt.split("steps:")[0])                # идёт на каждом событии
        self.assertRegex(wf, r"(?s)\n  push:.*branches: \[\"v\[0-9\]\*\"\].*install\.sh.*Dockerfile.*app/leave\.py.*app/uninstall\.py")
        for other in ("github", "restart", "onecore", "russia"):                         # остальные от правки ветки не запускаются
            self.assertRegex(job(wf, other), r"\n    if: .*github\.event_name != 'push'")

    def test_one_core(self):
        """Новая установка на одном ядре — в каждом прогоне E2E, с настоящим клиентом, и ядра правда выключены (Щ4.08)."""
        one = job(read(".github", "workflows", "e2e.yml"), "onecore")
        self.assertIn("E2E_ONE=1", one)
        self.assertNotIn("continue-on-error", one)
        sh = read("tests", "e2e", "restart.sh")
        part = sh[sh.index('if [ "${E2E_ONE:-0}" = 1 ]'):sh.index("новая установка: протоколы выключены")]
        steps = ['late_nft && : >"$LATE" || die', 'api PUT server \'{"awg_on": true, "wg": {"on": true}}\'', 'one_check "a new install', 'one_check "round $i$how" || die',
                 '[ "$FAILS" = 0 ] || die']
        self.assertEqual([part.index(x) for x in steps], sorted(part.index(x) for x in steps))
        off = sh.index('/cpu/online)" = 0 ] || die')
        self.assertLess(off, sh.index('step "Install from '))               # одно ядро — и во время установки
        self.assertIn("nothing was checked", sh[sh.index("one_check() {"):])       # опоздания не вышло — красный, а не «всё хорошо»

    def test_the_archive_itself_before_the_draft(self):
        """Черновик — только после того, как его архив поставили, откатили и удалили на обеих архитектурах, а новая установка прошла
        (fresh — tests/test_v127_ya6e.py)."""
        wf = read(".github", "workflows", "release.yml")
        t, ready = job(wf, "try"), job(wf, "ready")
        self.assertIn("needs: draft", t)
        self.assertIn("os: [ubuntu-24.04, ubuntu-24.04-arm, ubuntu-26.04]", t)
        self.assertIn("mode: [container, host]", t)
        for x in ("E2E_BACK=1", 'E2E_TO_SRC="file://$PWD/awg-router.tar.gz"', "sha256sum -c awg-router.tar.gz.sha256"):
            self.assertIn(x, t)
        self.assertNotIn("continue-on-error", t)
        self.assertIn("needs: [draft, try, fresh]", ready)
        self.assertNotIn("always()", ready)
        self.assertIn("sha256sum -c awg-router.tar.gz.sha256", ready)
        self.assertEqual(wf.count("gh release create"), 1)
        self.assertIn("gh release create", ready)
        self.assertRegex(job(wf, "draft"), r"(?s)upload-artifact.*name: archive.*path: awg-router\.tar\.gz\*")
        self.assertIn("needs.ready.outputs.made == '1'", job(wf, "sbom-sign"))      # черновик сделал этот прогон (Ш1.05)


if __name__ == "__main__":
    unittest.main()

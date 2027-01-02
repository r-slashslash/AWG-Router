"""1.27.0, решения по проверке Ч, часть 4 — возврат на прежнюю версию и обновление: Ч4а.02–08, Ч4б.05, Ч3б.01, Ч6.14, Ч6.15,
Ч6.25, Ч6.26.

Главное — «Nothing was changed» должно быть правдой: скачанная версия распаковывается рядом с папкой панели и встаёт на место только
тогда, когда её уже ничто не остановит. Блок до exec здесь — настоящий install.sh целиком, настоящие tar, mv и curl (file://), подделаны
docker, systemctl и id; скачанный выпуск — архив с заглушкой установщика.
"""
import contextlib
import io
import json
import os
import pty
import re
import select
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, HERE)

from app import config, routernet, selfupdate, system, wginput  # noqa: E402
import test_v127_oneimage2 as oi  # noqa: E402
import test_v127_p5 as p5  # noqa: E402
from test_v127_f2 import FakeDocker, keep_hup  # noqa: E402
from test_v127_p5 import SH, between, sh_fn  # noqa: E402

DIG = "ghcr.io/r-slashslash/awg-router@sha256:"
DOCKER = r"""#!/usr/bin/env bash
echo "docker $*" >>"$DOCKER_LOG"
has() { case " ${THERE:-} " in *" $1 "*) return 0 ;; esac; return 1; }
case "$1" in
  info) [ ! -e "$T/docker-down" ] || { echo "Cannot connect to the Docker daemon" >&2; exit 1; }; echo amd64 ;;
  container) has "${@: -1}" || exit 1; case "$*" in *socks-mode*) echo "${SOCKS_MODE:-}" ;; esac ;;
  network) has "net:${@: -1}" ;;
  ps) [ -z "${PS:-}" ] || printf '%b\n' "$PS" | { case " $* " in *" -a "*) cat ;; *) grep ' running$' ;; esac; } | cut -d' ' -f1 ;;
  pull) if [ -n "${PULL_KILL:-}" ]; then kill "-$PULL_KILL" "$(cat "$AWGR_LOCK")"; sleep 0.3; fi
        [ -z "${PULL_OUT:-}" ] || echo "$PULL_OUT" >&2; exit "${PULL_RC:-0}" ;;
  image) [ "$2" != inspect ] || echo amd64 ;;
  inspect) case "$*" in *Mounts*) echo "${OWN_MOUNT:-}" ;; esac ;;
  compose) case "$*" in *app.leave*) echo "leave: $(head -n 1 install.sh), $(cat app/version.py), engine $(ls -d app/engine 2>/dev/null)" >>"$T/leave.log"
             [ -z "${LEAVE_KILL:-}" ] || kill -9 "$(cat "$AWGR_LOCK")"; exit "${LEAVE_RC:-0}" ;; esac ;;
esac
"""


def write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


def tree(d, skip=()):
    """Все файлы папки с содержимым: «папка прежняя» — сравнением целиком, а не одного файла."""
    out = {}
    for base, dirs, files in os.walk(d):
        dirs[:] = [x for x in dirs if os.path.relpath(os.path.join(base, x), d) not in skip]
        for n in files:
            p = os.path.join(base, n)
            with open(p, "rb") as f:
                out[os.path.relpath(p, d)] = f.read()
    return out


@unittest.skipUnless(shutil.which("bash") and shutil.which("curl") and shutil.which("flock"), "needs bash, curl and flock")
class BlockBase(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.t)
        self.bin = os.path.join(self.t, "bin")
        for n, body in (("docker", DOCKER), ("id", "#!/bin/sh\necho 0\n"),
                        ("systemctl", '#!/bin/sh\necho "systemctl $*" >>"$DOCKER_LOG"\n'
                                      '[ "${DOCKER_HEALS:-0}" = 0 ] || rm -f "$T/docker-down"\nexit 0\n'),
                        ("journalctl", "#!/bin/sh\necho 'docker says why'\n"),
                        ("service", "#!/bin/sh\nexit 1\n"), ("seq", "#!/bin/sh\necho 1\n")):
            write(os.path.join(self.bin, n), body, 0o755)
        self.log = os.path.join(self.t, "docker.log")
        self.panel = os.path.join(self.t, "opt", "awg-router")
        self.env = {**{k: v for k, v in os.environ.items() if not k.startswith("AWGR_")},
                    "PATH": f"{self.bin}:{os.environ['PATH']}", "T": self.t, "DOCKER_LOG": self.log, "AWGR_PULL_PAUSE": "0",
                    "AWGR_LOCK": os.path.join(self.t, "lock"), "AWGR_DIR": self.panel,
                    "THERE": "awg-router-net awg-router-wg awg-router-socks"}
        self.install_panel()

    def install_panel(self):
        """Папка панели 1.27.0: код, настройки и ключи."""
        for rel, text in (("app/version.py", 'VERSION = "1.27.0"\n'), ("app/engine/__init__.py", "# 1.27.0\n"),
                          ("app/routernet.py", "# 1.27.0\n"), ("docker-compose.yml", "# awg-router 1.27.0\n"), ("docs/new.md", "1.27.0\n"),
                          ("IMAGES", f"PANEL_IMAGE={DIG}{'7' * 64}\n"), ("install.sh", "# THIS ONE\n" + SH),
                          ("data/state.json", "{}"), (".env", "AWG_MODE=container\n"), ("awg-server/start.sh", "# 1.27.0\n"),
                          ("awg-server/data/awg0.conf", "keys\n"), ("my-notes.txt", "mine\n")):
            write(os.path.join(self.panel, rel), text)

    def release(self, version="1.26.0", images=True, extra=()):
        """Архив выпуска: engine.py вместо папки engine/ (так было до 1.21), своя заглушка установщика."""
        src = os.path.join(self.t, "src", "awg-router")
        shutil.rmtree(src, ignore_errors=True)
        files = [("app/version.py", f'VERSION = "{version}"\n'), ("app/engine.py", f"# {version}\n"),
                 ("docker-compose.yml", f"# awg-router {version}\n"), ("awg-server/start.sh", f"# {version}\n"),
                 ("docs/img/a.png", "png"), (".dockerignore", "data\n"),
                 ("install.sh", f'#!/bin/bash\n# RELEASE {version}\necho "EXEC {version} [$*] in $(dirname "$0")"\n'), *extra]
        if images:
            files.append(("IMAGES", f"PANEL_IMAGE={DIG}{'6' * 64}\nSERVER_IMAGE={DIG}{'5' * 64}\n"))
        for rel, text in files:
            write(os.path.join(src, rel), text)
        tgz = os.path.join(self.t, f"{version}.tgz")
        with tarfile.open(tgz, "w:gz") as tar:
            tar.add(src, arcname="awg-router")
        return "file://" + tgz

    def run_it(self, *args, url=None, pipe=False, timeout=60, **env):
        """`awg-router update` (args) или `curl … | bash` (pipe) — настоящий install.sh."""
        open(self.log, "w").close()
        e = {**self.env, "AWGR_SRC_URL": url or self.release(), **env}
        if pipe:
            cmd, stdin = ["bash", "-s", "--", *args], SH
        else:
            cmd, stdin = ["bash", os.path.join(self.panel, "install.sh"), *args], ""
        r = subprocess.run(cmd, input=stdin, env=e, capture_output=True, text=True, timeout=timeout, cwd="/")
        with open(self.log) as f:
            self.calls = f.read().splitlines()
        return r

    def left(self):
        return [x for x in os.listdir(self.panel) if x.startswith(".new-")]

    def leave_log(self):
        try:
            with open(os.path.join(self.t, "leave.log")) as f:
                return f.read()
        except FileNotFoundError:
            return ""

    def same_as(self, before, r):
        """Папка панели до байта прежняя (журналы в data — не её код и настройки)."""
        after = self.before()
        self.assertEqual(sorted(after), sorted(before), r.stdout + r.stderr)
        self.assertEqual([k for k in before if after[k] != before[k]], [])

    def before(self):
        return {k: v for k, v in tree(self.panel).items() if not (k.startswith("data/") and k != "data/state.json")}


class RollbackTest(BlockBase):
    """Ч4а.02: несостоявшийся откат не оставляет в папке прежнюю версию — `awg-router reconfigure` ставил её молча."""

    def test_images_did_not_come(self):
        b = self.before()
        r = self.run_it("--update", PULL_RC="1", PULL_OUT="dial tcp: connection refused")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Nothing was changed: the images of AWG Router 1.26.0 can't be downloaded now", r.stderr)
        self.assertNotIn("EXEC", r.stdout)
        self.assertEqual(self.leave_log(), "")
        self.same_as(b, r)

    def test_the_release_images_are_asked_for(self):
        """Образы — по IMAGES скачанной версии, а не той, что в папке."""
        self.run_it("--update", PULL_RC="1", PULL_OUT="manifest unknown")
        self.assertIn(f"docker pull {DIG}{'6' * 64}", self.calls)
        self.assertFalse([x for x in self.calls if "7" * 64 in x], self.calls)

    def test_cut_while_the_images_come(self):
        """Обрыв SSH (HUP) и «убит» (KILL), пока качаются образы: папка прежняя; остаток убирает следующий запуск."""
        for sig in ("HUP", "KILL"):
            with self.subTest(sig=sig):
                b = self.before()
                r = self.run_it("--update", PULL_KILL=sig)
                self.assertNotEqual(r.returncode, 0)
                self.assertNotIn("EXEC", r.stdout)
                for x in self.left():
                    shutil.move(os.path.join(self.panel, x), os.path.join(self.t, "left-" + sig))
                self.assertEqual(os.path.exists(os.path.join(self.t, "left-" + sig)), sig == "KILL")
                self.same_as(b, r)
        shutil.move(os.path.join(self.t, "left-KILL"), os.path.join(self.panel, ".new-999999"))
        write(os.path.join(self.panel, ".new-999999.app", "x.py"), "")
        r = self.run_it("--update", PULL_RC="1", PULL_OUT="refused")
        self.assertEqual(self.left(), [], r.stdout + r.stderr)

    def test_move_back_failed(self):
        b = self.before()
        r = self.run_it("--update", LEAVE_RC="1")
        self.assertEqual(r.returncode, 1)
        self.assertIn("nothing was rolled back", r.stderr)
        self.assertIn("docker start awg-router", self.calls)
        self.same_as(b, r)
        # устройство снимает этот выпуск, из своей папки: файлы прежнего ещё рядом
        self.assertIn('leave: # THIS ONE, VERSION = "1.27.0", engine app/engine', self.leave_log())

    def test_killed_mid_move_the_same_command_runs_this_installer(self):
        b = self.before()
        r = self.run_it("--update", LEAVE_KILL="1")
        self.assertNotIn("EXEC", r.stdout)
        for x in self.left():
            shutil.rmtree(os.path.join(self.panel, x))
        self.same_as(b, r)
        r = self.run_it("--update")
        self.assertEqual(self.leave_log().count("leave: # THIS ONE"), 2)
        self.assertIn("EXEC 1.26.0", r.stdout)

    def test_done(self):
        """Удался: папка — прежний выпуск целиком (папки app/engine/ от 1.27.0 нет: Python взял бы её вместо engine.py), настройки,
        ключи и чужие файлы на месте."""
        r = self.run_it("--update")
        self.assertIn(f"EXEC 1.26.0 [] in {self.panel}", r.stdout, r.stdout + r.stderr)
        got = tree(self.panel)
        self.assertEqual(sorted(k for k in got if k.startswith("app/")), ["app/engine.py", "app/version.py"])
        self.assertIn(b"RELEASE 1.26.0", got["install.sh"])
        self.assertIn(("6" * 64).encode(), got["IMAGES"])
        self.assertEqual(got["docker-compose.yml"], b"# awg-router 1.26.0\n")
        self.assertEqual(got["awg-server/start.sh"], b"# 1.26.0\n")
        for k, v in ((".env", b"AWG_MODE=container\n"), ("data/state.json", b"{}"), ("awg-server/data/awg0.conf", b"keys\n"),
                     ("my-notes.txt", b"mine\n"), ("docs/new.md", b"1.27.0\n"), ("docs/img/a.png", b"png"), (".dockerignore", b"data\n")):
            self.assertEqual(got[k], v, k)
        self.assertEqual(self.left(), [])

    def test_a_branch_has_no_images_file(self):
        r = self.run_it("--update", url=self.release("1.27.0", images=False))
        self.assertIn("EXEC 1.27.0", r.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.panel, "IMAGES")))

    def test_autostart_back_before_1260(self):
        write(os.path.join(self.panel, "data", "app-autostart.json"), '{"amnezia-awg2": "always"}')
        r = self.run_it("--update", url=self.release("1.25.0"))
        self.assertIn("EXEC 1.25.0", r.stdout)
        self.assertIn("docker update --restart=always amnezia-awg2", self.calls)
        r = self.run_it("--update", url=self.release("1.25.0"), THERE="", PULL_RC="1")
        self.assertIn("EXEC", r.stdout)                          # устройства 1.27.0 нет — снимать и скачивать нечего

    def test_a_cut_change_of_the_mode_first(self):
        """Переход режима оборван: прежняя версия искала бы сервер не там — сначала довести (сверх находок, вместе с Ч3б.01)."""
        for mark in ("mode-from", "host-move"):
            p = os.path.join(self.panel, "data", mark)
            write(p, "container\n")
            b = self.before()
            r = self.run_it("--update")
            self.assertEqual(r.returncode, 1)
            self.assertIn(f"Finish it first: bash {self.panel}/install.sh", r.stderr)
            self.assertFalse([x for x in self.calls if x.startswith(("docker pull", "docker stop"))])
            self.same_as(b, r)
            os.unlink(p)


class StoppedContainerNextToTheHostTest(BlockBase):
    """Режим хоста, рядом остановленный контейнер AmneziaWG не панели: прежний установщик его запускает, а не запустился — кончается
    там же, и панель, остановленная ради отката, так и лежит (стенд h-rb-busy). На этот запуск «docker ps» его не называет."""

    def sees(self, mode, ps, version="1.26.0", env_file=None):
        """Что видит прежний установщик: все контейнеры | работающие | остальные команды docker и их код."""
        self.install_panel()
        write(os.path.join(self.panel, ".env"), env_file or f"AWG_MODE={mode}\n")
        look = ("names() { docker ps \"$@\" --format '{{.Names}}' | tr '\\n' ' '; }\n"
                'echo "SEES $(names -a)| $(names)| $(docker info) $(docker pull x; echo $?)"\n[ -z "${STAY:-}" ] || sleep "$STAY"\n')
        r = self.run_it("--update", url=self.release(version, extra=(("install.sh", "#!/bin/bash\n" + look),)), PS=ps, PULL_RC="0")
        m = re.search(r"SEES (.*)", r.stdout)
        self.assertTrue(m, r.stdout + r.stderr)
        return m[1]

    def test_the_older_installer_does_not_see_it(self):
        ps = "awg-router running\\namnezia-awg2 exited\\namnezia-awg created\\namnezia-awg2-moved-1 exited"
        want = "awg-router amnezia-awg2-moved-1 | awg-router | amd64 0"
        self.assertEqual(self.sees("host", ps), want)
        self.assertEqual(self.sees("", ps, env_file="AWG_MODE=container\nAWG_MODE=host\n"), want)      # действует последняя строка
        self.assertFalse([x for x in self.calls if x.startswith(("docker start", "docker rename", "docker rm"))], self.calls)
        left = os.path.join(self.panel, "data", ".older")
        for _ in range(50):
            if not os.path.exists(left):
                break
            time.sleep(0.1)
        self.assertFalse(os.path.exists(left))                   # убрано вместе с установщиком

    def test_everywhere_else_as_it_is(self):
        both = "awg-router running\\namnezia-awg2 exited"
        self.assertEqual(self.sees("container", both), "awg-router amnezia-awg2 | awg-router | amd64 0")
        self.assertEqual(self.sees("host", both, version="1.27.0"), "awg-router amnezia-awg2 | awg-router | amd64 0")
        self.assertEqual(self.sees("host", "amnezia-awg2 exited\\namnezia-awg running"), "amnezia-awg2 amnezia-awg | amnezia-awg | amd64 0")
        self.assertFalse(os.path.exists(os.path.join(self.panel, "data", ".older")))


class AnyCommandTest(BlockBase):
    """Ч4а.03: установка прежнего выпуска поверх — любой командой — снимает устройство 1.27.0."""

    def test_the_install_command(self):
        r = self.run_it(pipe=True)
        self.assertIn('leave: # THIS ONE, VERSION = "1.27.0"', self.leave_log(), r.stdout + r.stderr)
        self.assertIn(f"EXEC 1.26.0 [] in {self.panel}", r.stdout)

    def test_the_install_command_stops_too(self):
        b = self.before()
        r = self.run_it(pipe=True, PULL_RC="1", PULL_OUT="refused")
        self.assertEqual(r.returncode, 1)
        self.same_as(b, r)

    def test_same_or_newer_is_an_update(self):
        for v in ("1.27.0", "1.27.1", "1.30.0"):
            for pipe in (True, False):
                r = self.run_it(*([] if pipe else ["--update"]), pipe=pipe, url=self.release(v))
                self.assertIn(f"EXEC {v}", r.stdout, r.stderr)
                self.assertFalse([x for x in self.calls if x.startswith(("docker pull", "docker stop"))], self.calls)
                self.install_panel()
        self.assertEqual(self.leave_log(), "")

    def test_no_panel_here_nothing_to_leave(self):
        shutil.rmtree(self.panel)
        r = self.run_it(pipe=True)
        self.assertEqual(self.leave_log(), "")
        self.assertIn(f"EXEC 1.26.0 [] in {self.panel}", r.stdout, r.stdout + r.stderr)
        self.assertEqual(sorted(x for x in tree(self.panel) if x.startswith("app/")), ["app/engine.py", "app/version.py"])

    def test_arguments_survive(self):
        r = self.run_it("--reconfigure", pipe=True)
        self.assertIn("EXEC 1.26.0 [--reconfigure]", r.stdout)

    def test_asked_about_the_panel_that_is_here(self):
        """`… | bash -s -- --info`: отвечает установщик стоящей панели; прежний выпуск ради этого не скачивается — иначе устройство
        1.27.0 было бы снято, а панель остановлена."""
        with open(os.path.join(self.panel, "install.sh"), "w") as f:
            f.write('echo "HERE [$*]"\n')
        b = self.before()
        for a in ("--info", "--install-kernel", "--uninstall"):
            r = self.run_it(a, pipe=True)
            self.assertIn(f"HERE [{a}]", r.stdout, r.stdout + r.stderr)
            self.same_as(b, r)
        self.assertEqual(self.calls, [])


class UnpackTest(BlockBase):
    """Ч4а.05: полный диск — папка панели цела, и сказано, что делать."""

    def tar(self, body):
        write(os.path.join(self.bin, "tar"), f'#!/bin/bash\ncase "$*" in *-xzf*) {body} ;; esac\nexec {shutil.which("tar")} "$@"\n', 0o755)

    def test_full_disk(self):
        self.tar('d="${@: -1}"; echo part >"$d/install.sh"; for i in $(/usr/bin/seq 1 99); do echo "tar: f$i: Cannot write: '
                 'No space left on device" >&2; done; exit 2')
        for pipe in (False, True):
            b = self.before()
            r = self.run_it(*([] if pipe else ["--update"]), pipe=pipe)
            self.assertEqual(r.returncode, 1)
            self.assertEqual(r.stderr.strip(), f"Nothing was changed: no room on the disk in {self.panel}. Free some space and run the "
                                               "same command again.")
            self.same_as(b, r)

    def test_other_reason(self):
        self.tar('echo "tar: Unexpected EOF" >&2; exit 2')
        b = self.before()
        r = self.run_it("--update")
        self.assertIn("Nothing was changed: the archive could not be unpacked (tar: Unexpected EOF)", r.stderr)
        self.same_as(b, r)


class PutCodeTest(BlockBase):
    """put_code: переименованиями; то, по чему живут следующие команды, — последним и одной командой."""

    def mv(self, body):
        write(os.path.join(self.bin, "mv"), f'#!/bin/bash\necho "mv $*" >>"$T/mv.log"\n{body}\nexec {shutil.which("mv")} "$@"\n', 0o755)

    def test_the_three_files_last_and_at_once(self):
        self.mv("")
        self.run_it("--update")
        with open(os.path.join(self.t, "mv.log")) as f:
            log = f.read().splitlines()
        self.assertEqual(log[-1], f"mv -f docker-compose.yml IMAGES install.sh {self.panel}/")
        self.assertFalse([x for x in log[:-1] if re.search(r"(docker-compose\.yml|/IMAGES|/install\.sh)", x)], log)
        self.assertFalse([x for x in self.calls if x.startswith("cp ")])

    def test_cut_before_them_the_folder_is_the_version_it_was(self):
        self.mv('case "$*" in *docker-compose.yml*) kill -9 $PPID "$(cat "$AWGR_LOCK")"; exit 1 ;; esac')
        r = self.run_it("--update")
        self.assertNotIn("EXEC", r.stdout)
        got = tree(self.panel)
        self.assertEqual(got["docker-compose.yml"], b"# awg-router 1.27.0\n")
        self.assertIn(("7" * 64).encode(), got["IMAGES"])
        self.assertIn(b"# THIS ONE", got["install.sh"])
        os.unlink(os.path.join(self.bin, "mv"))
        r = self.run_it("--update")                              # та же команда доводит
        self.assertIn("EXEC 1.26.0", r.stdout, r.stdout + r.stderr)
        self.assertEqual(self.left(), [])

    def test_could_not_be_moved(self):
        """Файлы не встали: панель, остановленная ради снятия устройства, запущена снова, прежняя папка app — на месте."""
        self.mv('case "$*" in "app "*) exit 1 ;; esac')
        r = self.run_it("--update")
        self.assertEqual(r.returncode, 1)
        self.assertIn("run the same command again", r.stderr)
        self.assertIn("docker start awg-router", self.calls)
        self.assertNotIn("▸", r.stdout)                          # установщик прежней папки дальше не пошёл
        self.assertEqual(tree(self.panel)["app/version.py"], b'VERSION = "1.27.0"\n')
        self.assertEqual(self.left(), [])

    def test_a_dropped_connection_does_not_stop_it(self):
        """Обновление вперёд (у отката HUP отключён раньше, на снятии устройства): обрыв связи и Ctrl+C на самой замене файлов."""
        for sig in ("HUP", "INT", "TERM"):
            with self.subTest(sig=sig):
                self.install_panel()
                self.mv(f'case "$*" in *docker-compose.yml*) kill -{sig} $PPID; sleep 0.2 ;; esac')
                r = self.run_it("--update", url=self.release("1.27.1"))
                self.assertIn("EXEC 1.27.1", r.stdout, r.stdout + r.stderr)

    def test_somebody_elses_app_folder_stays(self):
        """Папка без панели, а в ней своя app/ человека (AWGR_DIR): целиком заменяется только наша."""
        shutil.rmtree(self.panel)
        write(os.path.join(self.panel, "app", "theirs.txt"), "theirs")
        self.run_it(pipe=True)
        self.assertIn("app/theirs.txt", tree(self.panel))

    def test_leftover_goes_at_any_run(self):
        piece = between('mkdir -p "$DIR/data"; chmod 700 "$DIR/data"', "# While this runs, an open panel page")
        write(os.path.join(self.panel, ".new-12", "x"), "")
        write(os.path.join(self.panel, ".new-12.app", "x"), "")
        write(os.path.join(self.panel, ".newer", "x"), "")
        subprocess.run(["bash", "-uo", "pipefail", "-c", f'DIR="{self.panel}"\n{piece}'], check=True)
        self.assertEqual([x for x in os.listdir(self.panel) if x.startswith(".new")], [".newer"])


class DockerSilentTest(BlockBase):
    """Ч6.14: Docker не отвечает — откат останавливается до поиска контейнеров (режим хоста с одним входом SOCKS5: «ничего от 1.27.0
    нет», и его открытый порт оставался рядом с 1.26.0)."""

    def down(self):
        open(os.path.join(self.t, "docker-down"), "w").close()

    def test_does_not_start(self):
        self.down()
        b = self.before()
        r = self.run_it("--update", THERE="")                   # молчащий Docker о контейнерах отвечает «нет»
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("Nothing was changed: the Docker service does not start", r.stderr)
        self.assertIn("docker says why", r.stdout)
        self.assertFalse([x for x in self.calls if x.startswith(("docker container", "docker network"))], self.calls)
        self.same_as(b, r)

    def test_started_and_goes_on(self):
        self.down()
        r = self.run_it("--update", DOCKER_HEALS="1")
        self.assertIn("EXEC 1.26.0", r.stdout, r.stdout + r.stderr)
        self.assertIn("leave:", self.leave_log())

    def test_an_update_forward_does_not_ask(self):
        self.down()
        r = self.run_it("--update", url=self.release("1.27.1"))
        self.assertIn("EXEC 1.27.1", r.stdout)

    def test_one_check_for_all(self):
        self.assertIn("start_daemon || die", sh_fn("ensure_daemon"))
        self.assertEqual(SH.count("systemctl enable --now docker "), 1)


# ======================================================================= скачивание образа: повтор и отмена
PULL = r"""#!/usr/bin/env bash
echo "docker $*" >>"$LOG"
case "$1" in
  info|image) echo amd64 ;;
  pull) n=$(( $(cat "$T/n" 2>/dev/null || echo 0) + 1 )); echo "$n" >"$T/n"
        [ "$n" = 1 ] || [ -z "${ONCE:-}" ] || SLOW=""
        [ -z "${SLOW:-}" ] || { [ -z "${TRAP:-}" ] || trap "exit $TRAP" INT; for i in $(seq 1 "$SLOW"); do sleep 0.1; done; }
        if [ "$n" -ge 2 ] && [ -n "${WHY2:-}" ]; then WHY="$WHY2"; fi
        if [ "$n" -le "${CUTS:-0}" ]; then echo "${WHY:-failed to copy: read: connection timed out}" >&2; exit 1; fi
        echo "Status: Downloaded" ;;
esac
"""


@unittest.skipUnless(shutil.which("bash") and shutil.which("timeout"), "needs bash and timeout")
class PullTest(unittest.TestCase):
    """Ч4а.08 — один обрыв связи не кончает скачивание; Ч4а.04 — Ctrl+C отменяет откат."""

    REF = DIG + "a" * 64
    FN = "".join(sh_fn(n) for n in ("ver_ge", "image_ref", "docker_arch", "pull_image", "old_images"))

    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.t)
        write(os.path.join(self.t, "bin", "docker"), PULL, 0o755)
        self.log = os.path.join(self.t, "log")
        self.env = {**os.environ, "PATH": f"{self.t}/bin:{os.environ['PATH']}", "T": self.t, "LOG": self.log, "AWGR_PULL_PAUSE": "0"}
        self.env.pop("AWGR_PULL_TIMEOUT", None)

    def bash(self, body, **env):
        open(self.log, "w").close()
        with contextlib.suppress(FileNotFoundError):
            os.unlink(os.path.join(self.t, "n"))
        r = subprocess.run(["bash", "-uo", "pipefail", "-c", self.FN + body], env={**self.env, **env}, capture_output=True, text=True,
                           timeout=60)
        with open(self.log) as f:
            self.calls = [x for x in f.read().splitlines() if x.startswith(("docker pull", "docker tag"))]
        return r

    def pull(self, **env):
        r = self.bash(f'pull_image "{self.REF}" awg-router:latest "{self.t}/pull.log"; echo "rc=$?"\n', **env)
        return r.stdout.strip(), len([x for x in self.calls if x.startswith("docker pull")])

    def test_cut_once_or_twice_goes_on(self):
        self.assertEqual(self.pull(CUTS="1"), ("rc=0", 2))
        self.assertEqual(self.pull(CUTS="2"), ("rc=0", 3))
        self.assertEqual(self.calls[-1], f"docker tag {self.REF} awg-router:latest")
        self.assertEqual(self.pull(CUTS="3"), ("rc=1", 3))
        self.assertFalse([x for x in self.calls if x.startswith("docker tag")])

    def test_not_where_a_repeat_cannot_help(self):
        for why in ("Error response from daemon: manifest unknown", "no matching manifest for linux/arm/v7 in the manifest list",
                    "write /var/lib/docker/x: no space left on device", "error from registry: denied",
                    'failed to resolve reference "ghcr.io/x": ghcr.io/x: not found'):
            with self.subTest(why=why):
                self.assertEqual(self.pull(CUTS="9", WHY=why), ("rc=1", 1))

    def test_no_such_image_is_an_answer_only_at_once(self):
        """Тестовый VPS, 2026-12-16: связь вернулась посреди попытки — containerd уже бросил спрашивать образ (30 с), спросил тот же
        отпечаток как слой и на 404 ответил «not found»; следующая попытка образ скачала."""
        gone = 'failed to resolve reference "ghcr.io/x": ghcr.io/x: not found'
        self.assertEqual(self.pull(CUTS="1", WHY=gone, SLOW="12", AWGR_PULL_FAST="1"), ("rc=0", 2))
        self.assertEqual(self.pull(CUTS="9", WHY2=gone, SLOW="12", ONCE="1", AWGR_PULL_FAST="1"), ("rc=1", 2))      # сразу — ответ
        self.assertEqual(self.pull(CUTS="9", WHY="no space left on device", SLOW="12", AWGR_PULL_FAST="1"), ("rc=1", 1))

    def test_one_limit_for_all_the_tries(self):
        t0 = time.monotonic()
        out, n = self.pull(CUTS="9", SLOW="15", AWGR_PULL_TIMEOUT="2")
        self.assertEqual(out, "rc=1")
        self.assertLess(time.monotonic() - t0, 4.2)              # со своим сроком у каждой — три попытки по 1,5 с
        self.assertIn(n, (1, 2))
        with open(os.path.join(self.t, "pull.log")) as f:
            self.assertIn("no answer in 2 s", f.read())

    def test_no_limit_and_not_a_number(self):
        self.assertEqual(self.pull(CUTS="1", AWGR_PULL_TIMEOUT="0", AWGR_PULL_PAUSE="1.2"), ("rc=0", 2))
        self.assertEqual(self.pull(CUTS="1", AWGR_PULL_TIMEOUT="10m"), ("rc=0", 2))

    def test_timeout_key_only_where_it_is_known(self):
        """Без --foreground Ctrl+C до скачивания не доходит; timeout без GNU coreutils такого ключа не знает — с ним отказало бы
        каждое скачивание."""
        real = shutil.which("timeout")
        fake = os.path.join(self.t, "bin", "timeout")
        for known in (True, False):
            write(fake, '#!/bin/bash\necho "timeout $*" >>"$T/to"\n'
                  + ("" if known else '[ "$1" != --foreground ] || { echo "unrecognized option" >&2; exit 1; }\n') + f'exec {real} "$@"\n', 0o755)
            open(os.path.join(self.t, "to"), "w").close()
            self.assertEqual(self.pull(), ("rc=0", 1))
            with open(os.path.join(self.t, "to")) as f:
                got = [x for x in f.read().splitlines() if "docker pull" in x]
            # срок считается целыми секундами часов bash: сменилась секунда до команды — остаток 599 (Я0.08)
            self.assertIn(got, [[f"timeout {'--foreground ' if known else ''}{n} docker pull {self.REF}"] for n in (600, 599)])

    def test_the_installer_is_gone(self):
        """Ctrl+C при обновлении: установщика нет, а скачивание шло в фоне — без повторов, и образ под имя панели не встаёт (иначе
        следующий `docker compose up` поставил бы новую панель без установщика)."""
        for env, pulls in (({"CUTS": "9", "SLOW": "4"}, 1), ({"SLOW": "4"}, 1)):
            open(self.log, "w").close()
            with contextlib.suppress(FileNotFoundError):
                os.unlink(os.path.join(self.t, "n"))
            # вывод — в никуда: иначе Python ждал бы фоновую часть, а умерший установщик оставался бы «зомби» с живым номером
            subprocess.run(["bash", "-uo", "pipefail", "-c", self.FN + f'pull_image "{self.REF}" awg-router:latest "{self.t}/pull.log" &\n'
                            'sleep 0.2; exit 0\n'], env={**self.env, **env}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(1.2)
            with open(self.log) as f:
                log = f.read()
            self.assertEqual(log.count("docker pull"), pulls)
            self.assertNotIn("docker tag", log)

    def test_ctrl_c_in_a_terminal(self):
        """Настоящий терминал: docker, который от Ctrl+C умер, который вышел с 130 и который вышел с 1 — откат отменён, повтора нет."""
        os.makedirs(os.path.join(self.t, "new"))
        write(os.path.join(self.t, "new", "IMAGES"), f"PANEL_IMAGE={self.REF}\n")
        body = (self.FN + f'old_images "{self.t}/p" 1.26.0 "{self.t}/new" || {{ echo "STOPPED"; exit 7; }}\necho "GOES ON"\n')
        for trap in ("", "130", "1"):
            with self.subTest(trap=trap):
                open(self.log, "w").close()
                pid, fd = pty.fork()
                if pid == 0:
                    os.execvpe("bash", ["bash", "-uo", "pipefail", "-c", body], {**self.env, "SLOW": "50", "TRAP": trap})
                got, sent, end = b"", False, time.monotonic() + 15
                while time.monotonic() < end:
                    if select.select([fd], [], [], 0.1)[0]:
                        try:
                            x = os.read(fd, 4096)
                        except OSError:
                            break
                        if not x:
                            break
                        got += x
                    with open(self.log) as f:
                        if not sent and "docker pull" in f.read():
                            time.sleep(0.3)
                            os.write(fd, b"\x03")
                            sent = True
                os.close(fd)
                os.waitpid(pid, 0)
                self.assertTrue(sent)
                self.assertNotIn(b"GOES ON", got)
                self.assertIn(b"Cancelled: nothing was changed.", got)
                with open(self.log) as f:
                    self.assertEqual(f.read().count("docker pull"), 1)


class OldServerImageTest(oi.Shell):
    """Ч4а.07: установщик до 1.22.0 свой контейнер не пересоздаёт — образ сервера ему не нужен."""

    run_old = oi.OldImagesTest.run_old

    def test_only_since_1220(self):
        for v, want in (("1.19.4", 1), ("1.21.1", 1), ("1.22.0", 2), ("1.26.0", 2)):
            r, log = self.run_old(f"PANEL_IMAGE={oi.OLD_PANEL}\nSERVER_IMAGE={oi.OLD_SERVER}\n",
                                  {"amnezia-awg2": oi.own("c", mounts=[os.path.join(self.tmp, "old", "awg-server", "data")])}, version=v)
            self.assertIn("PULLED", r.stdout, r.stdout + r.stderr)
            self.assertEqual(len([x for x in log if x.startswith("docker pull")]), want, v)


# ======================================================================= режим хоста: свой вход SOCKS5 — не остаток
class HostLeftoverTest(p5.Shell):
    """Ч4б.05: каждое обновление в режиме хоста стирало службу WireGuard — «маршрутизатором режима контейнера» считался контейнер
    входа SOCKS5, который в режиме хоста законный."""

    def labels(self):
        """Метки контейнера подделка отдаёт, когда помнит и образы."""
        with open(self.state) as f:
            s = json.load(f)
        s["images"] = {}
        with open(self.state, "w") as f:
            json.dump(s, f)

    def step(self, containers, mode="host", link=False):
        self.set_state(containers)
        if link:
            write(os.path.join(self.data, "link.json"), "{}")
        a = SH.index("# Host mode (a move to the host, --reconfigure)")
        b = SH.index('if [ "$AWG_MODE" = host ] && has_1270', a)
        blk = SH[b:SH.index("\nfi\n", b) + 4]
        self.labels()
        r, ls = self.run_sh(f'AWG_MODE={mode}\nrouter_down() {{ echo DOWN; }}\napp_autostart_back() {{ :; }}\n'
                            + sh_fn("link_mine") + sh_fn("has_1270") + blk + 'echo END\n')
        self.assertIn("END", r.stdout, r.stderr)
        return "DOWN" in r.stdout, ls

    def test_own_socks_input(self):
        down, ls = self.step({"awg-router-socks": {"status": "running", "labels": {"awg-router.socks-mode": "host"}}})
        self.assertFalse(down)
        self.assertFalse([x for x in ls if x.startswith(("docker compose", "docker stop", "docker update"))], ls)

    def test_leftovers_of_container_mode(self):
        host = {"status": "running", "labels": {"awg-router.socks-mode": "host"}}
        for c in ({"awg-router-socks": {"status": "exited"}}, {"awg-router-net": {"status": "running"}, "awg-router-socks": host},
                  {"awg-router-wg": {"status": "exited"}, "awg-router-socks": host}):
            down, ls = self.step(c)
            self.assertTrue(down, c)
        self.assertTrue(self.step({"awg-router-socks": host}, link=True)[0])
        self.assertFalse(self.step({"awg-router-net": {"status": "running"}}, mode="container")[0])

    def test_other_questions_see_it(self):
        """Откат и «новая панель не запустилась» — видят вход SOCKS5 режима хоста, как раньше."""
        for arg in ("", " router"):
            self.set_state({"awg-router-socks": {"status": "running", "labels": {"awg-router.socks-mode": "host"}}})
            self.labels()
            r, _ = self.run_sh(sh_fn("link_mine") + sh_fn("has_1270") + f'has_1270 "$DIR"{arg} && echo YES\n')
            self.assertIn("YES", r.stdout, arg)
        self.set_state({})
        write(os.path.join(self.data, "awg-off.json"), "{}")
        r, _ = self.run_sh(sh_fn("link_mine") + sh_fn("has_1270") + 'has_1270 "$DIR" container && echo YES\nhas_1270 "$DIR" && echo ANY\n')
        self.assertEqual(r.stdout, "ANY\n")                      # запись выключателя — не остаток режима контейнера


class HostUpdateLooksForNoContainerTest(p5.Shell):
    """Ч6.15: сервер на хосте и остаётся там — контейнер AmneziaWG рядом не ищется, не запускается и не мешает обновлению."""

    PIECE = (sh_fn("find_amnezia") + sh_fn("amn_status") + sh_fn("our_container") + sh_fn("foreign_yes") + sh_fn("awg_off_name")
             + sh_fn("link_mine") + sh_fn("has_1270") + 'choose() { CHOICE=1; echo "ASK $1"; }\nAMN_STOPPED=""\n'
             + between('AMN=""; _look=1', "retire_broken() {") + 'echo "AMN=$AMN BROKEN=$BROKEN"\n')

    def go(self, c, conf=True, pre="AWG_MODE=host; RECONF=0", **env):
        if conf:
            write(os.path.join(self.tmp, "etc", "awg0.conf"), "x")
        self.set_state({"amnezia-awg2": c})
        return self.run_sh(pre + "\n" + self.PIECE, **env)

    def test_stopped_stays_stopped(self):
        for env in ({}, {"AWGR_MODE": "host"}, {"AWGR_MODE": "host", "AWGR_MOVE": "yes"}):     # повтор переноса — тоже (Ш1.02)
            r, ls = self.go({"status": "exited"}, **env)
            self.assertIn("AMN= BROKEN=", r.stdout, r.stdout + r.stderr)
            self.assertEqual([x for x in ls if x.startswith("docker start")], [])

    def test_broken_does_not_stop_the_update(self):
        r, ls = self.go({"status": "exited"}, START_FAILS="amnezia-awg2")
        self.assertIn("AMN= BROKEN=", r.stdout)
        self.assertNotIn("DIE", r.stdout)
        r, ls = self.go({"status": "running", "conf": ""})           # работает — и в него не заглядывают
        self.assertEqual([x for x in ls if x.startswith("docker exec")], [])

    def test_still_looked_for_where_it_is_asked_about(self):
        up = {"status": "running"}
        for kw in ({"conf": False}, {"pre": "AWG_MODE=host; RECONF=1"}, {"pre": "AWG_MODE=container; RECONF=0"}, {"pre": 'AWG_MODE=""; RECONF=0'},
                   {"AWGR_MODE": "container"}):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(os.path.join(self.tmp, "etc", "awg0.conf"))
            r, _ = self.go(up, **kw)
            self.assertIn("AMN=amnezia-awg2", r.stdout, (kw, r.stdout + r.stderr))


# ======================================================================= откат в режиме хоста и чужой контейнер
class LeaveHostModeTest(unittest.TestCase):
    """Ч3б.01: режим хоста, вход SOCKS5 есть, рядом контейнер AmneziaWG, который панель не ведёт, — откат его не трогает."""

    def run_main(self, argv, state, mode="host"):
        from app import leave
        keep_hup(self)
        d = FakeDocker()
        d.add("amnezia-awg2", running=state == "running")
        out = io.StringIO()
        with contextlib.ExitStack() as es:
            for p in d.patches():
                es.enter_context(p)
            es.enter_context(mock.patch.object(config, "AWG_MODE", mode))
            es.enter_context(mock.patch.object(routernet, "present", return_value=True))
            es.enter_context(mock.patch.object(wginput, "host_present", return_value=False))
            es.enter_context(mock.patch.object(wginput, "remove", return_value=[]))
            es.enter_context(mock.patch.object(leave, "dns_moved"))
            es.enter_context(mock.patch("app.socksbox.host_down", return_value=[]))
            es.enter_context(mock.patch("app.engine.sox.leave_host"))
            rm = es.enter_context(mock.patch("app.socksbox.remove", return_value=["the SOCKS5 input is removed"]))
            es.enter_context(mock.patch.object(routernet, "input_dir", return_value=None))
            st = es.enter_context(mock.patch.object(leave, "start_input", return_value=None))
            ct = es.enter_context(mock.patch.object(system, "_container_target", side_effect=lambda n: mock.Mock(iface="awg0")
                                                    if state == "running" else (_ for _ in ()).throw(system.SysError("stopped"))))
            hold = es.enter_context(mock.patch("app.engine.Engine"))
            es.enter_context(mock.patch("app.store.Store"))
            es.enter_context(mock.patch.object(system, "start_app_left", return_value=[]))
            dis = es.enter_context(mock.patch.object(routernet, "dismantle", return_value=["the router is removed"]))
            es.enter_context(contextlib.redirect_stdout(out))
            rc = leave.main(argv)
        return rc, out.getvalue(), dis, st, ct, hold, rm

    def test_not_touched(self):
        for state in ("running", "stopped"):                    # остановленный не запускался — не отказывал и откату
            rc, out, dis, st, ct, hold, rm = self.run_main([], state)
            self.assertEqual(rc, 0, out)
            st.assert_not_called()
            ct.assert_not_called()
            hold.assert_not_called()
            rm.assert_called_once_with()                         # вход SOCKS5 — уходит
            self.assertEqual(dis.call_args.args, (None, None, None))     # и остатки маршрутизатора, а контейнера нет
            self.assertTrue(dis.call_args.kwargs["strict"])
            self.assertNotIn("amnezia-awg2", out)

    def test_container_mode_and_free_still_find_it(self):
        rc, out, dis, st, *_ = self.run_main([], "running", mode="container")
        self.assertEqual(dis.call_args.args[0], "amnezia-awg2")
        rc, out, dis, st, *_ = self.run_main(["--free"], "stopped")      # переход в режим хоста: страж контейнера — прочь
        self.assertEqual(dis.call_args.args[0], "amnezia-awg2")
        st.assert_not_called()


# ======================================================================= команда awg-router
class HelperTest(unittest.TestCase):
    """Ч6.25: установщик переписывал помощника, из которого его запустили; длиннее прежнего — оболочка дочитывала хвост новой строки
    «uninstall», и команды awg-router не было. Обе половины: exec в помощнике и запись рядом с переименованием."""

    # помощник прежних выпусков (до 1.19.4 — длиннее): без exec, «удаление» — в конце файла
    OLD = ('#!/usr/bin/env bash\n# AWG Router helper\nDIR="@DIR@"\n' + "# " + "x" * 400 + '\ncase "${1:-info}" in\n'
           + "".join(f'  c{i}) echo {"y" * 40} ;;\n' for i in range(30))
           + '  update)      bash "$DIR/install.sh" --update ;;\n  uninstall)   rm -f "@BIN@"; echo TAIL ;;\nesac\nrm -f "@BIN@"; echo TAIL\n')

    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.t)
        self.bin = os.path.join(self.t, "awg-router")
        self.piece = between("HELPER=/usr/local/bin/awg-router\n", "\nprint_info").replace("/usr/local/bin/awg-router", self.bin)
        self.head = f'DIR="{self.t}"; warn() {{ echo "WARN $1"; }}\n'

    def make(self):
        subprocess.run(["bash", "-uo", "pipefail", "-c", self.head + self.piece], check=True)

    def old(self):
        return self.OLD.replace("@DIR@", self.t).replace("@BIN@", self.bin)

    def test_written_and_works(self):
        self.make()
        self.assertEqual(os.stat(self.bin).st_mode & 0o777, 0o755)
        self.assertEqual(os.listdir(self.t), ["awg-router"])
        write(os.path.join(self.t, "install.sh"), 'echo "RUN $*"\n')
        for c, want in (("update", "--update"), ("reconfigure", "--reconfigure"), ("uninstall", "--uninstall"), ("info", "--info")):
            r = subprocess.run([self.bin, c], capture_output=True, text=True, timeout=10)
            self.assertEqual(r.stdout, f"RUN {want}\n", r.stderr)

    def test_an_installer_that_writes_in_place(self):
        """Откат на выпуск, который пишет помощника поверх (все до 1.27.0)."""
        self.make()
        write(os.path.join(self.t, "old-helper"), self.old())
        write(os.path.join(self.t, "install.sh"), f'cat "{self.t}/old-helper" >"{self.bin}"; chmod 755 "{self.bin}"; echo INSTALLED\n')
        for c in ("update", "reconfigure", "uninstall"):
            r = subprocess.run([self.bin, c], capture_output=True, text=True, timeout=10)
            self.assertEqual((r.stdout, r.stderr), ("INSTALLED\n", ""), c)
            self.assertTrue(os.path.exists(self.bin))
            self.make()

    def test_a_helper_of_an_earlier_release_is_running(self):
        """Обновление с выпуска, чей помощник — без exec: этот установщик пишет рядом."""
        write(self.bin, f'#!/usr/bin/env bash\nDIR="{self.t}"\nbash "$DIR/install.sh"\necho BACK\n', 0o755)
        long = self.piece.replace("# AWG Router helper\n", "# AWG Router helper\n" + "echo TAIL\n" * 40)
        write(os.path.join(self.t, "install.sh"), self.head + long)
        r = subprocess.run([self.bin], capture_output=True, text=True, timeout=10)
        self.assertEqual((r.stdout, r.stderr), ("BACK\n", ""))

    def test_no_room_keeps_the_old_one(self):
        write(self.bin, "# mine\n", 0o755)
        os.mkdir(self.bin + ".new")                                   # записать не выйдет
        r = subprocess.run(["bash", "-uo", "pipefail", "-c", self.head + self.piece], capture_output=True, text=True)
        self.assertIn("WARN Could not write", r.stdout)
        with open(self.bin) as f:
            self.assertEqual(f.read(), "# mine\n")


# ======================================================================= выключенный свой — на новом образе
class SwitchedOffImageTest(oi.Shell):
    """Ч6.26: после новой установки AmneziaWG выключен; обновили, потом включили — работал сервер прошлого выпуска, молча."""

    PREV_ID = "sha256:" + "d" * 64

    def update(self, ports=None, extra=None, **env):
        self.set_state({"d": [oi.PREV, "awg-router:latest", "awg-router-net:latest", "amnezia-awg2:latest"]},
                       {"awg-router": {"status": "running", "image": self.PREV_ID},
                        "awg-router-net": {"status": "running", "image": self.PREV_ID},
                        "amnezia-awg2": {**oi.own("d", status="exited", policy="no", mounts=[self.srv]),
                                         **({"ports": ports} if ports else {})}, **(extra or {})})
        self.images(f"PANEL_IMAGE={oi.NEW}\n")
        with open(os.path.join(self.srv, "awgr-guard-awg0.nft"), "w") as f:
            f.write("# awgr-guard iface=awg0 off=1\n")
        body = oi.UpdateTest.UPDATE.replace('s["containers"]["awg-router"]["image"] = new\n',
                                            's["containers"]["awg-router"]["image"] = new\n'
                                            's["containers"]["awg-router-net"]["image"] = new\n')
        return self.run_sh("AMN_STOPPED=off\n" + body, **env)

    def test_new_image_still_off(self):
        r, log = self.update()
        self.assertIn("DONE", r.stdout, r.stdout + r.stderr)
        c = self.get_state()["containers"]
        self.assertEqual([n for n in c if n.startswith("amnezia")], ["amnezia-awg2"])
        # новый — рядом, имя меняется сразу: «сервера нет» работающая панель не видит (событие и Telegram)
        made = next(i for i, x in enumerate(log) if x.startswith("docker create --name amnezia-awg2-next-"))
        took = next(i for i, x in enumerate(log) if x.startswith("docker rename amnezia-awg2 amnezia-awg2-prev-"))
        self.assertLess(made, took)
        self.assertRegex(log[took + 1], r"^docker rename amnezia-awg2-next-\d{8}-\d{6} amnezia-awg2$")
        c = c["amnezia-awg2"]
        self.assertEqual((c["image"], c["policy"], c["status"]), (self.id_of(oi.NEW), "no", "created"))
        self.assertEqual((c["entrypoint"], c["cmd"], c["healthcheck"]), ("dumb-init", ["/opt/amnezia/start.sh"], "none"))
        self.assertFalse([x for x in log if x.startswith("docker start") or "--restart always" in x], log)
        self.assertIsNone(self.refs_of(self.PREV_ID))                  # прежний образ ушёл — его не держит никто
        with open(os.path.join(self.srv, "awgr-guard-awg0.nft")) as f:
            self.assertIn("off=1", f.read())                        # страж — закрытый, как был
        self.assertFalse(os.path.exists(os.path.join(self.data, "port-change.json")))

    def test_a_port_changed_while_off_waits_for_switching_on(self):
        """В конфиге уже новый порт, Docker публикует прежний: новый контейнер — с прежним, пересоздаст включение."""
        r, log = self.update(ports={"40000/udp": "40000"})
        c = self.get_state()["containers"]["amnezia-awg2"]
        self.assertEqual((c["ports"], c["image"]), ({"40000/udp": "40000"}, self.id_of(oi.NEW)), r.stdout)

    def test_not_made_stays_as_it_was(self):
        with open(os.path.join(self.bin, "docker")) as f:
            real = f.read()
        write(os.path.join(self.bin, "docker"), real.replace("#!/bin/bash\n", '#!/bin/bash\n[ "$1" != create ] || exit 1\n'), 0o755)
        self.as_it_was(*self.update())

    def as_it_was(self, r, log):
        self.assertIn("WARN Could not make container amnezia-awg2 again", r.stdout)
        c = self.get_state()["containers"]
        self.assertEqual([n for n in c if n.startswith("amnezia")], ["amnezia-awg2"])
        c = c["amnezia-awg2"]
        self.assertEqual((c["image"], c["policy"], c["status"]), (self.PREV_ID, "no", "exited"))
        self.assertFalse([x for x in log if x.startswith("docker start")], log)
        self.assertFalse(os.path.exists(os.path.join(self.data, "port-change.json")))

    def test_the_name_not_given(self):
        """Отказ на любом из двух переименований — прежний контейнер под своим именем, нового нет."""
        with open(os.path.join(self.bin, "docker")) as f:
            real = f.read()
        for pat in ('rename amnezia-awg2 "*', 'rename "*-next-*'):
            write(os.path.join(self.bin, "docker"),
                  real.replace("#!/bin/bash\n", f'#!/bin/bash\ncase "$*" in "{pat}) exit 1 ;; esac\n'), 0o755)
            self.as_it_was(*self.update())

    def test_the_mark_is_there_between_the_names(self):
        """Обрыв между двумя переименованиями: имя прежнему вернёт панель — по отметке, которая уже лежит (CutRefreshTest)."""
        with open(os.path.join(self.bin, "docker")) as f:
            real = f.read()
        seen = os.path.join(self.tmp, "seen.json")
        write(os.path.join(self.bin, "docker"), real.replace("#!/bin/bash\n", '#!/bin/bash\n[ "$1" != rename ] || cp '
                                                             f'"{self.data}/port-change.json" "{seen}"\n'), 0o755)
        r, log = self.update()
        with open(seen) as f:
            old = json.load(f)["old"]
        self.assertIn(f"docker rename amnezia-awg2 {old}", log, r.stdout)

    def test_a_cut_one_goes_with_the_next_update(self):
        """Оборвано раньше имён: «-next-» лежит рядом — его убирает следующее обновление (и удаление: spares_gone)."""
        left = "amnezia-awg2-next-20261216-101010"
        r, log = self.update(extra={left: oi.own("d", status="created", policy="no", mounts=[self.srv])})
        self.assertIn(f"docker rm -f {left}", log)
        self.assertEqual([n for n in self.get_state()["containers"] if n.startswith("amnezia")], ["amnezia-awg2"])
        self.assertRegex(sh_fn("spares_gone"), r"prev\|empty\|next\)")
        self.assertTrue(system._ASIDE.fullmatch(left))             # и панель его сервером не считает

    def test_the_next_server_starts_as_always(self):
        """Имя «рядом», политика и «не запускать» — только для этого контейнера: следующий вызов run_server_container — обычный."""
        self.set_state({"d": ["amnezia-awg2:latest"]}, {"amnezia-awg2": oi.own("d", status="exited", mounts=[self.srv])})
        r, log = self.run_sh('refresh_off_server amnezia-awg2 ""\ndocker rm -f amnezia-awg2\nrun_server_container\n')
        self.assertIn("docker start amnezia-awg2", log, r.stdout + r.stderr)
        c = self.get_state()["containers"]["amnezia-awg2"]
        self.assertEqual((c["policy"], c["status"]), ("always", "running"))


class CutRefreshTest(unittest.TestCase):
    """Обрыв между переименованием и созданием нового: контейнер выключенного — «-prev-», под своим именем никого. Панель даёт ему
    имя и не запускает; раньше это состояние бывало только у включённого."""

    PREV = "amnezia-awg2-prev-20261216-101010"

    def go(self, mark, names, start=False, installer=False):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        if mark:
            write(os.path.join(d, "port-change.json"), json.dumps({"old": mark}))
        calls = []

        def api(method, path, timeout=10, body=None):
            calls.append((method, path))
            return {}

        def get(path):
            if path.startswith("/containers/json"):
                return [{"Names": ["/" + n]} for n in names]
            return {"State": {"Status": "exited", "Running": False, "FinishedAt": "2026-12-01T00:00:00Z"},
                    "HostConfig": {"RestartPolicy": {"Name": "no"}}}
        with mock.patch.object(config, "DATA_DIR", d), mock.patch.object(config, "AWG_MODE", "container"), \
                mock.patch.object(config, "AWG_CONTAINER", ""), mock.patch.object(system, "docker_api", api), \
                mock.patch.object(system, "docker_get", get), mock.patch.object(selfupdate, "installer_running", return_value=installer):
            got = system.recover_renamed(start=start)
        return got, calls, os.path.exists(os.path.join(d, "port-change.json"))

    def test_only_its_name(self):
        got, calls, mark = self.go(self.PREV, [self.PREV, "awg-router"])
        self.assertEqual(got, "amnezia-awg2")
        self.assertEqual(calls, [("POST", f"/containers/{self.PREV}/rename?name=amnezia-awg2")])
        self.assertFalse(mark)                                       # отметка сделала своё

    def test_nothing_else_while_off(self):
        old = "amnezia-awg2-old-20261216-101010"
        for mark, names in ((None, [self.PREV]), (self.PREV, ["amnezia-awg2", self.PREV]), (self.PREV, ["awg-router"]), (old, [old])):
            self.assertEqual(self.go(mark, names)[:2], (None, []), (mark, names))
        self.assertEqual(self.go(self.PREV, [self.PREV], installer=True)[:2], (None, []))

    def test_switched_on_as_before(self):
        got, calls, _ = self.go(self.PREV, [self.PREV], start=True)
        self.assertEqual(got, "amnezia-awg2")
        self.assertIn(("POST", "/containers/amnezia-awg2/start"), calls)


# ======================================================================= образы неудавшейся сборки
class BuildLeftoversTest(oi.Shell):
    """Ч4а.06: шаги старого сборщика — образы без имени, `docker builder prune` их не видит: ~1,4 ГБ навсегда."""

    BUILD = 'buildx_ver() { echo 0.38.1; }\nbuild_image "$IMAGE" "$DIR" "$LOG"; echo "rc=$?"\n'

    def build(self, **env):
        self.set_state({"d": ["awg-router:latest"], "e": [], "f": ["nginx@sha256:" + "f" * 64]}, {"x": oi.own("f")})
        r, log = self.run_sh(self.BUILD, BUILD_LEAVES="1", **env)
        return r.stdout.strip(), self.get_state()["images"], log

    def test_failed_build_leaves_nothing(self):
        out, imgs, log = self.build(BUILD_FAILS="1")
        self.assertEqual(out, "rc=1")
        self.assertEqual(sorted(i[7] for i in imgs), ["d", "e", "f"])      # и чужой безымянный (e) — на месте
        self.assertFalse([x for x in log if "image rm -f" in x or "image prune" in x])
        prune = [i for i, x in enumerate(log) if x.startswith("docker builder prune")]
        self.assertEqual(len(prune), 1)                          # и кэш — после образов: общий с ними кусок иначе остаётся
        self.assertGreater(prune[0], max(i for i, x in enumerate(log) if x.startswith("docker image rm")))

    def test_without_buildx(self):
        """Docker без buildx: старый сборщик — с первого раза, второй раз не собирает."""
        self.BUILD = self.BUILD.replace("echo 0.38.1", ":")
        out, imgs, log = self.build(BUILD_FAILS="1", NO_BUILDX="1")
        self.assertEqual((out, len([x for x in log if x.startswith("docker build ")])), ("rc=1", 1), log)
        self.assertEqual(sorted(i[7] for i in imgs), ["d", "e", "f"])
        self.assertNotIn("failed_step", self.get_state()["containers"])

    def test_classic_build_that_worked(self):
        out, imgs, _ = self.build(BUILDKIT_FAILS="1")
        self.assertEqual(out, "rc=0")
        new = [i for i, v in imgs.items() if "awg-router:latest" in v["refs"]]
        self.assertEqual(len(new), 1)
        self.assertEqual(sorted(i for i in imgs if i not in new), sorted("sha256:" + x * 64 for x in "def"))

    def test_what_was_there_is_not_known(self):
        """Список «до» не прочитался — не убирать ничего: чужие безымянные образы выглядели бы новыми."""
        body = self.BUILD.replace("build_image", 'docker() { if [ "$1 $2 $3" = "image ls -aq" ]; then return 1; fi; command docker "$@"; }\n'
                                  'build_image', 1)
        self.set_state({"e": []}, {})
        r, log = self.run_sh(body, BUILD_LEAVES="1", BUILD_FAILS="1")
        self.assertIn("sha256:" + "e" * 64, self.get_state()["images"])
        self.assertFalse([x for x in log if x.startswith("docker image rm")], log)


class WordsTest(unittest.TestCase):
    def test_new_lines_in_plain_english(self):
        head = SH[:SH.index("# Started from a pipe")]
        for s in ("Cancelled: nothing was changed.", "Nothing was changed: an earlier change of the mode was cut off."):
            self.assertIn(s, head)

    def test_everything_the_block_needs_is_above_it(self):
        a = SH.index("# Started from a pipe (curl | bash)")
        for n in ("ver_ge", "put_code", "docker_up", "start_daemon", "link_mine", "has_1270", "leave_router", "pull_image", "hide_stopped"):
            self.assertLess(SH.index(f"\n{n}() {{"), a, n)
            self.assertEqual(len(re.findall(rf"^{n}\(\) ", SH, re.M)), 1, n)


if __name__ == "__main__":
    unittest.main()

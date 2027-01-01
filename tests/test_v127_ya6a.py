"""1.27.0, исправления проверки Я, чат 6а — установка на новый сервер: Я8а.01, 02, 10, 11, 18, 21, 23, 24, 31, 32, 34, Я5.23, Я14.09,
Р75 (Debian 11) и сторожа Я13б.09, Я8а.37 рядом с ними.

Куски — настоящий install.sh: первый блок целиком (test_v127_ch4.BlockBase), вопросы о сервере (test_v127_ch4b._Mode), настоящий iptables — в
своей сети. Подделаны docker, apt-get, dpkg, gpg и curl; отказывать они умеют, как настоящие.
"""
import hashlib
import http.server
import ipaddress
import os
import pty
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import test_client_host as tch  # noqa: E402  (ставит окружение панели до её импорта)
import test_movehost as tm  # noqa: E402
import test_v120 as v120  # noqa: E402
import test_v127_ch4 as ch4  # noqa: E402
import test_v127_ch4b as ch4b  # noqa: E402
import test_v127_rm as rm  # noqa: E402
from test_v127_ch4 import tree, write  # noqa: E402
from test_v127_p5 import SH, between, block, sh_fn  # noqa: E402

from app import selfupdate  # noqa: E402

ROOT = os.path.join(HERE, "..")
SAY = 'step() { :; }; ok() { echo "OK $1"; }; warn() { echo "WARN $1"; }; die() { echo "DIE $1"; exit 1; }\n'
FIRST = SH[:SH.index('\nDIR="$_here"\n')]          # всё, что идёт до «exec bash» новой версии
ENVGET = 'envget() { [ -f "$ENV_FILE" ] && grep -E "^$1=" "$ENV_FILE" | tail -1 | cut -d= -f2- || true; }\n'


def only(cls, name):
    """Обвязка чужого класса без его тестов: иначе они прошли бы здесь второй раз."""
    return ch4b.without_tests(type(name, (cls,), {}))


def sh(body, path=None, **env):
    """Кусок с теми же ключами, что у install.sh; имени нет — отказ теста, а не шум (Я13б.09)."""
    e = {"PATH": path or os.environ["PATH"], "HOME": "/nonexistent", "SHLVL": "2", **env}
    r = subprocess.run(["bash", "--norc", "-uo", "pipefail", "-c", SAY + body], env=e, capture_output=True, text=True, timeout=60)
    if re.search("command not found|unbound variable", r.stderr):
        raise AssertionError(r.stderr)
    return r


# ============================================================================ PATH от «su» без тире
class PathTest(only(ch4.BlockBase, "_B")):
    """Я8а.02: у root из «su» нет папок sbin — ufw «не найден», порт панели закрыт, а в конце «ready»."""
    SU = "/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games"

    def test_reaches_the_downloaded_installer(self):
        url = self.release("1.30.0", extra=[("install.sh", '#!/bin/bash\necho "PATH=$PATH"\n')])
        shutil.rmtree(self.panel)
        r = self.run_it(pipe=True, url=url, PATH=f"{self.bin}:{self.SU}")
        path = re.search("PATH=(.*)", r.stdout).group(1).split(":")
        for d in ("/usr/sbin", "/sbin", "/usr/local/sbin"):
            self.assertIn(d, path)
        self.assertEqual(path[0], self.bin)              # в конец: что было первым у человека, первым и осталось
        self.assertNotIn("", path)                       # пустое место в PATH — это нынешняя папка


# ============================================================================ «01» — это 1
class ChooseTest(unittest.TestCase):
    def test_leading_zeros(self):
        for said, want, n in (("1", "1", 2), ("01", "1", 2), ("0002", "2", 2), ("2", "2", 2), ("08,2", "2", 2), ("0,00,3,02", "2", 2),
                              ("x,1", "1", 2), ("08", "8", 9)):              # «08» — не ошибка счёта в восьмеричных
            r = sh('B=; N=; ANS="$SAID,"\nask() { REPLY="${ANS%%,*}"; ANS="${ANS#*,}"; }\n' + sh_fn("choose")
                   + 'choose Q $(seq $OPTS); echo "CHOICE=$CHOICE"\n', SAID=said, OPTS=str(n))
            self.assertEqual((r.stdout.splitlines()[-1], r.stderr), (f"CHOICE={want}", ""), said)


# ============================================================================ папка панели
class FolderTest(only(ch4.BlockBase, "_B")):
    """Я8а.31, 32, Я14.09: занятая папка и имя, с которым панель не работает, — отказ до скачивания; работающие установки не трогать."""

    def setUp(self):
        super().setUp()
        shutil.rmtree(self.panel)
        self.mine = os.path.join(self.t, "opt", "mine")

    def fill(self, *files):
        for rel, text in files:
            write(os.path.join(self.mine, rel), text)

    def refused(self, r, word):
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn(word, r.stderr)
        self.assertIn("Nothing was changed.", r.stderr)
        self.assertNotIn("Downloading", r.stdout)
        self.assertNotIn("EXEC", r.stdout)

    def test_somebodys_folder(self):
        for files in ([("notes.txt", "mine")], [("app/version.py", 'VERSION = "2.0.0"\n'), ("README.md", "# My app\n")],
                      [("docker-compose.yml", "services:\n  web:\n    image: nginx\n"), (".env", "SECRET=1\n")],
                      [("data/state.json", '{"version": 4}')]):
            self.fill(*files)
            was = tree(self.mine)
            for pipe, args in ((True, ()), (False, ())):
                r = self.run_it(*args, pipe=True, AWGR_DIR=self.mine) if pipe else self.run_saved(cwd=self.t, AWGR_DIR=self.mine)
                self.refused(r, f"{self.mine} is not empty, and what is in it is not the panel's")
                self.assertEqual(tree(self.mine), was)
            shutil.rmtree(self.mine)

    def run_saved(self, cwd="/", **env):
        """install.sh, сохранённый файлом рядом с чем угодно, — `bash install.sh`. Только первый блок: сломанный, он пошёл бы дальше —
        ставить панель на машину, где гоняют тесты."""
        p = os.path.join(self.t, "dl", "install.sh")
        write(p, FIRST)
        return subprocess.run(["bash", p], env={**self.env, "AWGR_SRC_URL": self.release(), **env}, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=60, cwd=cwd)

    def test_asked_about_a_panel_that_is_not_there(self):
        """--info и удаление с чужой папкой: отказ, а не скачивание в неё и не бесконечный запуск самих себя."""
        self.fill(("docker-compose.yml", "services: {}\n"), ("install.sh", SH))
        was = tree(self.mine)
        for a in ("--info", "--uninstall", "--install-kernel"):
            self.refused(self.run_it(a, pipe=True, AWGR_DIR=self.mine, timeout=20), "is not empty")
            self.assertEqual(tree(self.mine), was)

    def test_ours_or_empty(self):
        """Пустая, только что подключённый диск, оборванная установка, перенос панели копией data/ и .env — можно."""
        for files in ([], [("lost+found/x", "")], [(".new-4711/README.md", "x")], [("README.md", "https://github.com/r-slashslash/AWG-Router\n")],
                      [("data/state.json", '{"clients": {}, "settings": {"mtu": 1280}}')], [(".env", "# x\nAWGR_VERSION=2\n")]):
            os.makedirs(self.mine)
            self.fill(*files)
            r = self.run_it(pipe=True, AWGR_DIR=self.mine)
            self.assertIn(f"EXEC 1.26.0 [] in {self.mine}", r.stdout, (files, r.stderr))
            shutil.rmtree(self.mine)

    def test_name(self):
        for name in ("панель", "my panel", "awg+router", "awg@home", "面板", "...", "-_-"):
            d = os.path.join(self.t, "opt", name)
            self.refused(self.run_it(pipe=True, AWGR_DIR=d), "only Latin letters, digits, dots, dashes and underscores in the path")
            self.assertFalse(os.path.exists(d))
        for name in ("awg", "Awg_2.x", "a/", "7"):
            r = self.run_it(pipe=True, AWGR_DIR=os.path.join(self.t, "opt", name))
            self.assertIn("EXEC 1.26.0", r.stdout, r.stderr)

    def test_relative(self):
        """Относительный путь — по полному: плохим бывает и имя папки, из которой запустили."""
        bad, good = os.path.join(self.t, "мои файлы"), os.path.join(self.t, "files")
        for d in (bad, good):
            os.makedirs(d)
        self.refused(self.run_saved(cwd=bad, AWGR_DIR="panel"), "The panel's folder can't be " + bad)
        self.assertIn("EXEC 1.26.0", self.run_saved(cwd=good, AWGR_DIR="panel").stdout)

    def test_a_panel_that_works_there_updates(self):
        """«С пробелом» панель уже стоит (1.26.0 так и ставилась): обновление не останавливать."""
        self.panel = os.path.join(self.t, "opt", "my panel")
        self.install_panel()
        r = self.run_it("--update", url=self.release("1.30.0"), AWGR_DIR=self.panel)
        self.assertIn(f"EXEC 1.30.0 [] in {self.panel}", r.stdout, r.stderr)

    def test_saved_next_to_somebodys_project(self):
        """install.sh скачали в папку со своим docker-compose.yml: это не панель — ставится в свою папку, проект цел."""
        dl = os.path.join(self.t, "dl")
        write(os.path.join(dl, "docker-compose.yml"), "services: {}\n")
        write(os.path.join(dl, ".env"), "SECRET=1\n")
        r = self.run_saved(AWGR_DIR=self.mine)
        self.assertIn(f"EXEC 1.26.0 [] in {self.mine}", r.stdout, r.stderr)
        got = tree(dl)
        got.pop("install.sh")
        self.assertEqual(got, {"docker-compose.yml": b"services: {}\n", ".env": b"SECRET=1\n"})

    def test_the_same_rule_as_the_panels(self):
        """Имя, которое пропустил установщик, понимает и сама панель (selfupdate.DIR_RE) — иначе нет WireGuard, SOCKS5 и «Обновить»."""
        for d in ("/opt/awg-router", "/opt/my panel", "/opt/п", "/srv/a+b", "/srv/a_b.c", "/" + "a" * 200, "/" + "a" * 201, "opt/a", "/opt/a@b",
                  "/opt/a\nb"):
            r = sh(sh_fn("name_problem") + 'name_problem "$D"\n', D=d)
            self.assertEqual(r.stdout == "", bool(selfupdate.DIR_RE.match(d)), d)

    def test_unpacked_by_hand(self):
        """git clone или архив, распакованный руками: первый блок такую папку не смотрит — то же правило на первом шаге."""
        step = between('step "Checking the system"', "date +%s >")
        for name, there, ok in (("моё", False, False), ("моё", True, True), ("mine", False, True)):
            d = os.path.join(self.t, "hand", name)
            os.makedirs(d, exist_ok=True)
            if there:
                write(os.path.join(d, "data", "state.json"), "{}")
            r = sh(sh_fn("name_problem") + step + "echo GO\n", DIR=d)
            self.assertEqual(r.stdout == "GO\n", ok, r.stdout)
            self.assertEqual(os.path.isdir(os.path.join(d, "data")), ok)
            shutil.rmtree(d)


class FirstBlockTest(only(ch4.BlockBase, "_B")):
    """Я13б.09, Я8а.37: защиты первого блока, рядом с которыми правили."""

    def test_not_root(self):
        write(os.path.join(self.bin, "id"), "#!/bin/sh\necho 1000\n", 0o755)
        b = tree(self.panel)
        r = self.run_it(pipe=True)
        self.assertEqual((r.returncode, r.stdout), (1, ""))
        self.assertIn("Run as root", r.stderr)
        self.assertEqual(tree(self.panel), b)

    def test_the_pipe_is_read_to_the_end(self):
        """curl | bash: хвост сценария дочитан — иначе curl кончает «(23) Failure writing output to destination»."""
        shutil.rmtree(self.panel)
        p = subprocess.Popen(["bash", "-s"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             env={**self.env, "AWGR_SRC_URL": self.release()}, cwd="/")
        self.addCleanup(p.wait)
        p.stdin.write(SH.encode())
        p.stdin.write(b"\n# the rest\n" * 40000)          # больше запаса трубы: недочитанное даст обрыв записи
        p.stdin.close()
        self.assertEqual(p.wait(60), 0)

    def test_no_pipe_no_waiting(self):
        """Не из трубы, а командой в терминале (bash -c "…"): дочитывать нечего, и ждать, пока человек что-то наберёт, нельзя."""
        shutil.rmtree(self.panel)
        env = {**self.env, "AWGR_SRC_URL": self.release()}
        pid, fd = pty.fork()
        if pid == 0:
            os.chdir("/")
            os.execvpe("bash", ["bash", "-c", FIRST], env)
        out, end = b"", time.monotonic() + 30
        while time.monotonic() < end and b"EXEC" not in out:
            if select.select([fd], [], [], 0.5)[0]:
                try:
                    out += os.read(fd, 4096)
                except OSError:
                    break
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        os.close(fd)
        self.assertIn(b"EXEC 1.26.0", out)


# ============================================================================ какой Docker
class DockerKindTest(unittest.TestCase):
    """Я8а.21, 24: podman под именем docker и Docker из snap — отказ словами до вопросов, а не «ready» и не «read-only file system»."""
    BLOCK = sh_fn("docker_kind") + 'ensure_daemon() { echo DAEMON; }\n' + block("HAVE_DOCKER=0\nif command -v docker")

    def go(self, version="Docker version 29.1.3, build x", link="/usr/bin/docker", state=False, at="bin"):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        write(f"{d}/{at}/docker", f'#!/bin/sh\necho "Emulate Docker CLI using podman" >&2\n[ "$1" != --version ] || echo "{version}"\n', 0o755)
        write(f"{d}/bin/readlink", f'#!/bin/sh\necho "{link}"\n', 0o755)
        if state:
            write(f"{d}/data/state.json", "{}")
        return sh(f'DIR="{d}"\n' + self.BLOCK + 'echo "HAVE=$HAVE_DOCKER"\n', path=f"{d}/bin:{d}/{at}:{os.environ['PATH']}").stdout

    def test_docker_itself(self):
        self.assertEqual(self.go(), "DAEMON\nHAVE=1\n")

    def test_podman(self):
        for state in (False, True):                     # и у обновления: 1.27.0 на podman осталась бы без маршрутизатора
            out = self.go(version="podman version 4.9.3", state=state)
            self.assertIn("DIE The docker command here is podman", out)
            self.assertIn("apt remove podman-docker", out)
            self.assertNotIn("DAEMON", out)

    def test_snap(self):
        # Ubuntu 24.04 (стенд 2027-01-01): /snap/bin/docker → /usr/bin/snap → /usr/lib/snapd/snapd; прежде кончалось на /usr/bin/snap
        for link, at in (("/usr/lib/snapd/snapd", "snap/bin"), ("/usr/lib/snapd/snapd", "bin"), ("/usr/bin/snap", "bin"),
                         ("/snap/docker/2963/bin/docker", "bin"), ("/opt/x", "var/lib/snapd/snap/bin")):
            out = self.go(link=link, at=at)
            self.assertIn("snap remove docker (its containers go too)", out)
            self.assertNotIn("DAEMON", out)
            self.assertEqual(self.go(link=link, at=at, state=True), "DAEMON\nHAVE=1\n")      # уже работает — обновление не останавливать


class DebianElevenTest(unittest.TestCase):
    """Р75 (владелец 2026-12-31): Docker не поставился на чистой Debian 11 — причина и выход, только там."""
    BLOCK = block("if ! command -v docker >/dev/null; then\n  echo \"  Installing Docker")

    def go(self, os_id, ver, rc):
        with tempfile.TemporaryDirectory() as d:
            write(f"{d}/apt.log", "E: Unable to locate package docker.io\n")
            os.makedirs(f"{d}/bin")
            for n in ("tail", "cat"):
                os.symlink(shutil.which(n), f"{d}/bin/{n}")
            return subprocess.run([shutil.which("bash"), "--norc", "-uo", "pipefail", "-c", SAY + f'APT_LOG="{d}/apt.log"; OS_ID={os_id}; OS_VER={ver}\n'
                                   f'apt_install() {{ return {rc}; }}\n' + self.BLOCK + "echo GO\n"], env={"PATH": f"{d}/bin", "SHLVL": "2"},
                                  capture_output=True, text=True, timeout=30).stdout

    def test_said_only_there(self):
        out = self.go("debian", "11", 1)
        self.assertIn("Unable to locate package", out)
        self.assertIn("DIE Failed to install Docker: Debian 11 is no longer supported and its packages are gone. Update the system to "
                      "Debian 12 or newer, then run the same command again\n", out)
        for os_id, ver in (("debian", "12"), ("ubuntu", "24.04"), ("ubuntu", "11"), ("debian", "''")):
            out = self.go(os_id, ver, 1)
            self.assertRegex(out, r"DIE Failed to install Docker, see /\S+/apt.log\n")
            self.assertNotIn("no longer supported", out)
        self.assertIn("GO", self.go("debian", "11", 0))


class DockerCommandTest(unittest.TestCase):
    """Debian 13: команда docker — отдельный пакет docker-cli, docker.io его только советует. Обрыв между ними (стенд 2027-01-01) или система
    без «советуемых» — служба работает, а команды нет; повтор «apt-get install docker.io» её уже не ставит никогда."""
    BLOCK = block("if ! command -v docker >/dev/null; then\n  echo \"  Installing Docker")

    def go(self, *brings, cli=0):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(f"{d}/bin")
            for n in ("tail", "cat", "chmod"):
                os.symlink(shutil.which(n), f"{d}/bin/{n}")
            write(f"{d}/apt.log", "E: no such package\n")
            r = subprocess.run([shutil.which("bash"), "--norc", "-uo", "pipefail", "-c", SAY + f'APT_LOG="{d}/apt.log"; OS_ID=debian; OS_VER=13\n'
                                f'apt_install() {{ echo "apt $*"; [ "$*" != docker-cli ] || [ {cli} = 0 ] || return 1\n'
                                f'  case " {" ".join(brings)} " in *" $* "*) echo "#!/bin/sh" >{d}/bin/docker; chmod 755 {d}/bin/docker ;; esac; }}\n'
                                + self.BLOCK + 'echo "HAVE=$HAVE_DOCKER"\n'], env={"PATH": f"{d}/bin", "SHLVL": "2"}, capture_output=True, text=True, timeout=30)
            self.assertEqual(r.stderr, "")
            return r.stdout.splitlines()[1:]

    def test_the_command_is_brought_too(self):
        self.assertEqual(self.go("docker.io"), ["apt docker.io", "HAVE=1"])                       # Ubuntu, Debian 12 и целая установка на 13
        self.assertEqual(self.go("docker-cli"), ["apt docker.io", "apt docker-cli", "HAVE=1"])
        out = self.go(cli=1)
        self.assertEqual(out[:3], ["apt docker.io", "apt docker-cli", "E: no such package"])
        self.assertRegex(out[3], r"^DIE Failed to install Docker, see ")


# ============================================================================ оборванная установка пакетов
class DpkgTest(unittest.TestCase):
    """Я8а.34: «dpkg was interrupted» — установщик доделывает сам; раньше отказывал, сколько ни повторяй."""

    def go(self, body, audit="docker.io half-installed", **env):
        with tempfile.TemporaryDirectory() as d:
            write(f"{d}/bin/dpkg", f'#!/bin/bash\necho "dpkg $* [$DEBIAN_FRONTEND]" >>{d}/log\ncase "$*" in *--audit*) echo "$AUDIT" ;;\n'
                  f'  *--configure*) read -r x && echo "ASKED" >>{d}/log; rm -f {d}/cut; echo "Setting up docker.io"; echo oops >&2; exit "${{DPKG_RC:-0}}" ;; esac\n', 0o755)
            write(f"{d}/bin/apt-get", f'#!/bin/bash\necho "apt-get $*" >>{d}/log\n[ ! -e {d}/cut ] || {{ echo "E: dpkg was interrupted" >&2; exit 100; }}\n', 0o755)
            write(f"{d}/cut", "")
            write(f"{d}/data/x", "")
            r = sh(f'DIR="{d}"\n' + body, path=f"{d}/bin:{os.environ['PATH']}", AUDIT=audit, **env)
            with open(f"{d}/log") as f:
                log = f.read().splitlines()
            try:
                with open(f"{d}/data/apt.log") as f:
                    apt = f.read()
            except OSError:
                apt = ""
            return r.stdout, log, apt

    STEP = sh_fn("dpkg_finish") + between('APT_LOG="$DIR/data/apt.log"', "osr() {")

    def test_finished_before_the_first_package(self):
        for audit in ("docker.io half-installed", ""):               # запись наполовину: --audit молчит, а apt отказывает
            out, log, apt = self.go(self.STEP + 'apt_install docker.io; echo "rc=$?"\n', audit=audit)
            self.assertIn("rc=0", out)
            self.assertEqual("Finishing an installation of packages that was cut off earlier" in out, bool(audit))
            fix = next(i for i, x in enumerate(log) if "--configure -a" in x)
            self.assertLess(fix, next(i for i, x in enumerate(log) if x.startswith("apt-get")))
            # вопрос о файле настроек не должен остановить установку: некому ответить, да и негде
            self.assertEqual(log[fix], "dpkg --force-confdef --force-confold --configure -a [noninteractive]")
            self.assertNotIn("ASKED", log)
            self.assertIn("Setting up docker.io", apt)
            self.assertIn("oops", apt)
            self.assertNotIn("Setting up", out)

    def test_refused_goes_on(self):
        """apt занят другим — dpkg откажет сразу: дальше ждёт сам apt-get, а установка идёт."""
        out, log, _ = self.go(self.STEP + "echo GO\n", DPKG_RC="2")
        self.assertIn("GO", out)

    def test_no_folder_for_the_log(self):
        """Удаление и модуль ядра зовут её и без папки журнала: команда всё равно выполняется."""
        out, log, _ = self.go(sh_fn("dpkg_finish") + "DIR=/nonexistent\ndpkg_finish; echo GO\n")
        self.assertIn("GO", out)
        self.assertTrue([x for x in log if "--configure -a" in x])

    def test_not_a_debian(self):
        r = subprocess.run([shutil.which("bash"), "--norc", "-uc", sh_fn("dpkg_finish") + "DIR=/nonexistent; dpkg_finish; echo rc=$?"],
                           env={"PATH": "/nonexistent", "SHLVL": "2"}, capture_output=True, text=True, timeout=30)
        self.assertEqual((r.stdout, r.stderr), ("rc=0\n", ""))


class _Repo(http.server.BaseHTTPRequestHandler):
    """Хранилище пакетов на 127.0.0.1: неизменившийся файл — «304», как у настоящих зеркал."""
    FILES = {}

    def do_GET(self):
        body = self.FILES.get(self.path.rsplit("/", 1)[-1])
        code = 404 if body is None else 304 if self.headers.get("If-Modified-Since") else 200
        self.send_response(code)
        self.send_header("Last-Modified", "Fri, 01 Jan 2027 00:00:00 GMT")
        self.send_header("Content-Length", str(len(body) if code == 200 else 0))
        self.end_headers()
        if code == 200:
            self.wfile.write(body)

    def log_message(self, *a):
        pass


@unittest.skipUnless(shutil.which("apt-get"), "needs apt")
class TornListsTest(unittest.TestCase):
    """Тот же обрыв рвёт или опустошает списки пакетов (стенд 2027-01-01, Debian 13). Настоящий apt: «apt-get update» сверяет выпуск, видит
    его прежним и списков не трогает — сколько ни повторяй. Своя папка списков, своё хранилище; «install» — только примерка (-s)."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        one = "Package: {}\nVersion: 1\nArchitecture: all\nMaintainer: x\nFilename: ./x.deb\nSize: 1\nSHA256: " + "0" * 64 + "\nDescription: d\n"
        packs = (one.format("awgr-foo") + "\n" + one.format("awgr-bar")).encode()
        _Repo.FILES = {"Packages": packs, "Release": f"Date: Fri, 01 Jan 2027 00:00:00 UTC\nSHA256:\n {hashlib.sha256(packs).hexdigest()} "
                                                    f"{len(packs)} Packages\n".encode()}
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Repo)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(t.join)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        write(f"{self.d}/sources", f"deb [trusted=yes] http://127.0.0.1:{srv.server_port}/ ./\n")
        os.makedirs(f"{self.d}/cache/archives/partial")
        os.makedirs(f"{self.d}/lists")
        write(f"{self.d}/bin/apt-get", f"""#!/bin/bash
echo "$*" >>{self.d}/calls
a=("$@"); [[ "$*" != *" install "* ]] || a+=(-s)
exec {shutil.which("apt-get")} -o Dir::Etc::SourceList={self.d}/sources -o Dir::Etc::SourceParts=/dev/null -o Dir::State::Lists={self.d}/lists \
  -o Dir::Cache={self.d}/cache -o APT::Sandbox::User= -o Acquire::GzipIndexes=false -o Acquire::http::Proxy=DIRECT -o Acquire::Languages=none "${{a[@]}}"
""", 0o755)

    def go(self, body):
        env = {k: "" for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "ALL_PROXY")}
        write(f"{self.d}/calls", "")
        r = sh(sh_fn("lists_torn") + sh_fn("apt_update") + sh_fn("apt_install") + sh_fn("kernel_apt_update")
               + f'APT_LOG="{self.d}/apt.log"; APT_UPDATED=0; KERNEL_APT=\n' + body + 'echo "rc=$?"\n',
               path=f"{self.d}/bin:{os.environ['PATH']}", AWGR_APT_LISTS=f"{self.d}/lists", no_proxy="*", LC_ALL="C.UTF-8", **env)
        with open(f"{self.d}/calls") as f:
            return r.stdout, f.read()

    def spoil(self, how):
        name = next(x for x in os.listdir(f"{self.d}/lists") if x.endswith("_Packages"))
        p = os.path.join(self.d, "lists", name)
        n = os.path.getsize(p)
        with open(p, "r+b") as f:
            if how == "empty":
                f.truncate(0)
            elif how == "cut":
                f.truncate(200)
            else:
                f.seek(150)
                f.write(b"\0" * (n - 150))
        for x in os.listdir(f"{self.d}/cache"):
            if x.endswith(".bin"):
                os.unlink(f"{self.d}/cache/{x}")
        return p

    def test_downloaded_anew(self):
        self.assertEqual(self.go("apt_install awgr-bar\n")[0], "rc=0\n")
        for how in ("empty", "cut", "zeros"):
            p = self.spoil(how)
            out, calls = self.go("apt_install awgr-bar\n")
            self.assertEqual(out, "rc=0\n", how)
            with open(p, "rb") as f:
                self.assertEqual(f.read(), _Repo.FILES["Packages"])
            self.assertEqual(calls.count("update -qq"), 2, calls)

    def test_words(self):
        """Чем это кончается у apt разных версий: порван любой список; пуст один из нескольких — пакета нет или нет того, что ему нужно."""
        for said, torn in (("E: Unable to parse package file /x/lists/a_Translation-en (1)\nE: The package cache file is corrupted", True),
                           ("E: Problem with MergeList /x/lists/a_Packages\nE: The package lists or status file could not be parsed or opened.", True),
                           ("E: Unable to locate package docker.io", True), ("E: Package 'docker.io' has no installation candidate", True),
                           ("E: Unable to correct problems, you have held broken packages.", True),
                           ("E: dpkg was interrupted, you must manually run 'dpkg --configure -a' to correct the problem.", False),
                           ("E: Failed to fetch http://x/docker.io.deb  404  Not Found", False), ("W: The package lists are old", False), ("", False)):
            write(f"{self.d}/lists/a", "")
            r = sh(sh_fn("lists_torn") + 'lists_torn 100 "$SAID" && echo TORN; :\n', SAID=said, AWGR_APT_LISTS=f"{self.d}/lists")
            self.assertEqual((r.stdout == "TORN\n", os.path.exists(f"{self.d}/lists/a")), (torn, not torn), said)

    def test_apt_that_crashes(self):
        """Ubuntu 24.04 (стенд 2027-01-01): от порванного списка apt-get падает (134) и не говорит ничего."""
        self.go("apt_install awgr-bar\n")
        with open(f"{self.d}/bin/apt-get") as f:
            real = f.read()
        write(f"{self.d}/bin/apt-get", real.replace("a=(", f'[ -e {self.d}/lists/torn ] && {{ [ "$SIG" = TERM ] && exit 143; kill -$SIG $$; }}\na=('), 0o755)
        for sig, body, want in (("ABRT", "apt_install awgr-bar", "rc=0\n"), ("SEGV", "apt_install awgr-bar", "rc=0\n"), ("ABRT", "kernel_apt_update", "rc=0\n"),
                                ("TERM", "apt_install awgr-bar", "rc=1\n")):                       # остановили снаружи — списки ни при чём
            write(f"{self.d}/lists/torn", "")
            self.assertEqual(self.go(f"export SIG={sig}\n{body}\n")[0], want, (sig, body))
            self.assertEqual(os.path.exists(f"{self.d}/lists/torn"), sig == "TERM")
            shutil.rmtree(f"{self.d}/lists")
            os.makedirs(f"{self.d}/lists")

    def test_for_the_module_too(self):
        self.go("apt_install awgr-bar\n")
        for how in ("cut", "zeros"):
            self.spoil(how)
            self.assertEqual(self.go('kernel_apt_update; echo "[$KERNEL_APT]"\n')[0], "[]\nrc=0\n", how)

    def test_not_for_every_failure(self):
        """Пакета нет на самом деле — ещё одна попытка, и всё; другая беда (нет файла на зеркале, как у Debian 11) — списки не трогать."""
        self.go("apt_install awgr-bar\n")
        out, calls = self.go("apt_install awgr-none\n")
        self.assertNotIn("rc=0", out)
        self.assertEqual(calls.count(" install "), 2)
        write(f"{self.d}/bin/apt-get", f"""#!/bin/bash
echo "$*" >>{self.d}/calls
echo "E: Failed to fetch http://deb.debian.org/x.deb  404  Not Found" >&2; exit 100
""", 0o755)
        was = sorted(os.listdir(f"{self.d}/lists"))
        self.assertTrue(was)
        out, calls = self.go("apt_install awgr-bar\n")
        self.assertNotIn("rc=0", out)
        self.assertEqual(calls.count(" install "), 1)
        self.go("kernel_apt_update\n")
        self.assertEqual(sorted(os.listdir(f"{self.d}/lists")), was)


class DpkgModuleTest(only(v120.KernelInstallTest, "_K")):
    def test_before_the_modules_packages(self):
        """Docker уже стоит, оборвалась сборка модуля: apt_install здесь не зовут вовсе."""
        rc, out, calls = self.run_sh()
        self.assertEqual(rc, 0, out)
        ls = calls.splitlines()
        self.assertLess(next(i for i, x in enumerate(ls) if "--configure -a" in x), next(i for i, x in enumerate(ls) if x.startswith("apt-get")))

    def test_nothing_before_a_yes(self):
        rc, out, calls = self.run_sh(yes="n")
        self.assertIn("Cancelled: nothing was changed.", out)
        self.assertNotIn("--configure", calls)

    def test_never_reboots(self):
        for kw in ({}, {"newver": "1.0"}, {"loaded": "1.0"}):
            _, _, calls = self.run_sh(**kw)
            self.assertNotIn("reboot", calls)

    def test_a_module_that_does_not_load_goes(self):
        """Я8а.37 (k-load-rm, k-ppa-old): собран, но не грузится — пакет прочь; из источника пришёл негодный — выгружен."""
        write(os.path.join(self.bin, "modprobe"), '#!/bin/bash\necho "modprobe $*" >>"$LOG"\nexit 1\n', 0o755)
        rc, out, calls = self.run_sh()
        self.assertEqual(rc, 1)
        self.assertIn("doesn't load", out)
        self.assertRegex(calls, r"apt-get remove .*amneziawg-dkms")

    def test_an_old_module_from_the_source_is_unloaded(self):
        rc, out, calls = self.run_sh(newver="1.0.20250101")
        self.assertEqual(rc, 1)
        self.assertLess(calls.index("rmmod amneziawg"), calls.index("apt-get remove"))


class DpkgUninstallTest(only(rm.Shell, "_R")):
    def test_before_the_module_goes(self):
        self.module()
        r, log = self.run_sh(self.fns("was_before", "dpkg_finish", "ppa_gone", "module_gone") + "module_gone\n")
        self.assertLess(next(i for i, x in enumerate(log) if "--configure -a" in x), next(i for i, x in enumerate(log) if x.startswith("apt-get remove")))
        self.assertTrue(self.module_gone(), r.stdout + r.stderr)


# ============================================================================ reconfigure без терминала
class ReconfigureTest(only(ch4b._Mode, "_M")):
    """Я8а.01: спросить некого — прежние ответы; названное словом действует. Раньше на каждый вопрос брался первый ответ."""

    def env_file(self, **kw):
        write(os.path.join(self.tmp, ".env"), "".join(f"{k}={v}\n" for k, v in kw.items()))

    def go(self, answers="", tty=False, **env):
        self.assertNotIn("env_mode", env)
        out, log = self.mode(answers, tty=tty, RECONF="1", **env)
        return out, log

    def mode_block(self):
        return super().mode_block() + 'echo "APP=$APP_MOVE KEEP=$AWG_APP"\n'

    def test_kept_container_stays(self):
        self.container("amnezia-awg2")
        self.env_file(AWG_MODE="container", AWG_APP="keep")
        out, log = self.go()
        self.assertIn("MODE=container MOVE= INSTALL=\nAPP=0 KEEP=keep\n", out)
        self.assertNotIn("What should the panel manage", out)
        self.untouched(log)
        out, _ = self.go("1", tty=True)                                    # человек за терминалом — спросить снова
        self.assertIn("What should the panel manage", out)
        self.assertIn("APP=1 KEEP=\n", out)

    def test_server_on_the_host_stays_there(self):
        """Рядом чужой контейнер: первым ответом был он, и панель уходила с хоста, а служба хоста останавливалась."""
        self.container("amnezia-awg2")
        self.host()
        self.env_file(AWG_MODE="host")
        out, log = self.go()
        self.assertIn("MODE=host MOVE= INSTALL=\n", out)
        self.untouched(log)

    def test_words_act(self):
        self.container("amnezia-awg2")
        self.env_file(AWG_MODE="container", AWG_APP="keep")
        self.assertIn("APP=1 KEEP=\n", self.go(AWGR_APP="move")[0])
        self.assertIn("MODE=host MOVE=amnezia-awg2 INSTALL=\n", self.go(AWGR_MODE="host", AWGR_MOVE="yes")[0])

    def test_a_new_server_where_the_old_one_was(self):
        """AWGR_REPLACE=yes без терминала: заменить сервер хоста — новым на хосте, а не в контейнере; место названо — там."""
        self.host()
        self.env_file(AWG_MODE="host")
        out, _ = self.go(AWGR_REPLACE="yes")
        self.assertIn("MODE=host MOVE= INSTALL=host\n", out)
        self.assertIn("REPLACE=1", out)
        self.assertNotIn("Where should", out)
        self.assertIn("INSTALL=container\n", self.go(AWGR_REPLACE="yes", AWGR_INSTALL="container")[0])

    def test_a_no_is_not_asked_again(self):
        """Я8а.37 (app-keep): «оставить как есть» помнится — обновление в терминале не спрашивает; ответа ещё не было — спрашивает."""
        self.container("amnezia-awg2")
        self.env_file(AWG_MODE="container", AWG_APP="keep")
        out, _ = self.mode("1", tty=True)
        self.assertNotIn("Move it into the panel's own container?", out)
        self.assertIn("APP=0 KEEP=keep\n", out)
        self.env_file(AWG_MODE="container")
        out, _ = self.mode("2", tty=True)
        self.assertIn("Move it into the panel's own container?", out)
        self.assertIn("APP=0 KEEP=keep\n", out)


class AccessTest(unittest.TestCase):
    """Я5.23: панель, спрятанная за SSH, командой из скрипта открывалась интернету."""
    BLOCK = between("ASK_DOMAIN=0\n", "# ------------------------------------------------------------------ AmneziaWG engine")

    def go(self, was, reconf=1, tty=False, access=""):
        with tempfile.TemporaryDirectory() as d:
            write(f"{d}/.env", f"PANEL_ACCESS={was}\n" if was else "X=1\n")
            r = sh(f'ENV_FILE="{d}/.env"; RECONF={reconf}; AWGR_ACCESS="{access}"\n' + ENVGET + f"have_tty() {{ return {int(not tty)}; }}\n"
                   'choose() { echo "ASK $1"; CHOICE=1; }\nACCESS="$(envget PANEL_ACCESS)"; [ -z "$AWGR_ACCESS" ] || ACCESS="$AWGR_ACCESS"\n'
                   + self.BLOCK + 'echo "ACCESS=$ACCESS DOMAIN=$ASK_DOMAIN"\n')
            return r.stdout

    def test_stays_as_it_was(self):
        for was in ("ssh", "public"):
            self.assertEqual(self.go(was), f"ACCESS={was} DOMAIN=0\n")          # и вопроса об адресе в конфигах нет

    def test_asked_and_said(self):
        self.assertEqual(self.go("ssh", tty=True), "ASK How will you open the panel?\nACCESS=public DOMAIN=1\n")
        self.assertEqual(self.go("ssh", access="public"), "ACCESS=public DOMAIN=0\n")
        self.assertEqual(self.go("", reconf=0), "ASK How will you open the panel?\nACCESS=public DOMAIN=1\n")      # новая установка — как была


class KernelAptTest(unittest.TestCase):
    """Я8а.37 (k-apt-again): списки пакетов пришли не все (зеркало обновляется) — через полминуты ещё раз; пришли все — повторять незачем."""

    def test_second_try(self):
        for lists, rc, n in (("apt-get update: E: mirror sync in progress", 0, 2), ("", 1, 1)):
            r = sh(sh_fn("kernel_apt") + 'sleep() { :; }; kernel_apt_update() { :; }; N=0\n'
                   'apt-get() { N=$((N+1)); [ "$N" -ge 2 ]; }\nKERNEL_APT="$LISTS"; kernel_apt x; echo "rc=$? n=$N"\n', LISTS=lists)
            self.assertEqual(r.stdout, f"rc={rc} n={n}\n")


class KernelStepTest(unittest.TestCase):
    """Я13б.09: сам шаг модуля в основном ходе установки не выполнял ни один тест — его можно было выбросить."""

    def test_only_when_wanted(self):
        blk = block('if [ "${WANT_KERNEL:-0}" = 1 ]; then\n  [ -n "$INSTALL_AWG" ]')
        for want, inst, rc, words in ((1, "container", 0, "KERNEL 1 1\n"), (1, "", 0, "KERNEL 1 \n"), (0, "container", 0, ""),
                                      (1, "", 1, "KERNEL 1 \nWARN Going on with amneziawg-go.\n")):
            r = sh(f'install_kernel() {{ echo "KERNEL ${{KERNEL_SOFT:-}} ${{KERNEL_NEW_SERVER:-}}"; return {rc}; }}\n'
                   f'WANT_KERNEL={want}; INSTALL_AWG={inst}\n' + blk)
            self.assertEqual(r.stdout, words)


# ============================================================================ внешний адрес
class AddressTest(only(tch.InstallerTest, "_I")):
    """Я8а.11: внутренний адрес облака — с зелёной галочкой, и все розданные конфиги вели в никуда."""
    INNER = "10.1.0.4"

    def setUp(self):
        super().setUp()
        self.found = self.INNER
        self.part = 'public_ip() { echo "$FOUND"; }\n' + self.part

    def run_part(self, *a, **kw):
        os.environ["FOUND"] = self.found
        try:
            return super().run_part(*a, **kw)
        finally:
            del os.environ["FOUND"]

    def test_said_instead_of_a_tick(self):
        for reconf, was in ((0, ""), (1, ""), (0, self.INNER), (1, self.INNER)):          # и при обновлении: адрес уже в .env
            v, out = self.run_part(was, domain="", reconf=reconf)
            self.assertEqual(v["PUBLIC_HOST"], self.INNER)
            self.assertIn(f"WARN The public address is not known: {self.INNER} is an inner one", out)
            self.assertNotIn("OK Public address", out)
            self.assertNotIn("OK Address in client configs", out)

    def test_nothing_to_say(self):
        _, out = self.run_part(self.INNER, domain="", client_host="203.0.113.9")           # адрес выбран в панели
        self.assertNotIn("WARN", out)
        self.assertIn("OK Address in client configs: 203.0.113.9 (chosen in the panel)", out)
        self.found = "203.0.113.5"
        _, out = self.run_part("", domain="")
        self.assertIn("OK Public address: 203.0.113.5\n", out)
        self.assertIn("OK Address in client configs: 203.0.113.5\n", out)
        self.assertNotIn("WARN", out)

    def test_the_known_public_address_is_not_lost(self):
        """reconfigure, а сайты молчат: прежний внешний адрес лучше внутреннего — раньше он пропадал из .env и из конфигов."""
        v, out = self.run_part("198.51.100.7", domain="", reconf=1)
        self.assertEqual(v["PUBLIC_HOST"], "198.51.100.7")
        self.assertNotIn("WARN", out)

    def test_another_inner_address_is_taken(self):
        """Внутренний адрес сервера сменился: прежний, тоже внутренний, держать незачем."""
        v, out = self.run_part("10.9.9.9", domain="", reconf=1)
        self.assertEqual(v["PUBLIC_HOST"], self.INNER)
        self.assertIn(f"WARN The public address is not known: {self.INNER} is an inner one", out)

    def test_a_domain_is_better_than_an_inner_address(self):
        """Свой домен, адрес которого сверить не с чем: ни «указывает не туда», ни совета вписать в конфиги внутренний."""
        v, out = self.run_part("", domain="vpn.example.com", dns="198.51.100.1")
        self.assertNotIn("points to", out)
        self.assertIn("1) vpn.example.com — configs keep working if the IP changes (recommended)", out)
        self.assertEqual(v["PUBLIC_HOST"], "vpn.example.com")

    def test_which_are_inner(self):
        nets = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16")]
        ips = [str(ipaddress.ip_address(int(n[k]) + d)) for n in nets for k in (0, -1) for d in (-1, 0, 1)] + ["203.0.113.5", "1.1.1.1", "101.64.0.1"]
        r = sh(sh_fn("private_ip") + 'for i in $IPS; do private_ip "$i" && echo "$i"; done; :\n', IPS=" ".join(ips))
        self.assertEqual(r.stdout.split(), [i for i in ips if any(ipaddress.ip_address(i) in n for n in nets)])


# ============================================================================ свой файрвол сервера
ORACLE = """*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p icmp -j ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p udp --sport 123 -j ACCEPT
-A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT
-A INPUT -j REJECT --reject-with icmp-host-prohibited
-A FORWARD -j REJECT --reject-with icmp-host-prohibited
COMMIT
"""


class FirewallTest(unittest.TestCase):
    """Я8а.10: образ облака пускает только SSH — установщик говорит, что закрыто и как открыть; чужих правил не меняет и не угадывает."""

    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.t)
        write(f"{self.t}/bin/iptables", f'#!/bin/sh\necho "iptables $*" >>{self.t}/log\n[ "$*" = -S ] || exit 1\ncat {self.t}/rules\n', 0o755)
        write(f"{self.t}/bin/ufw", '#!/bin/sh\n[ -z "$UFW" ] || echo "Status: active"\n', 0o755)
        write(f"{self.t}/bin/sleep", f"#!/bin/sh\necho sleep >>{self.t}/log\n", 0o755)

    def rules(self, text):
        """Из файла iptables-save — ответ `iptables -S`."""
        ls = [re.sub(r"^:(\S+) (\S+) .*", r"-P \1 \2", x) if x.startswith(":") else x for x in text.splitlines()]
        write(f"{self.t}/rules", "\n".join(x for x in ls if x[:2] in ("-P", "-A", "-N")) + "\n")

    def closed(self, text, proto="tcp", ports="80 4821"):
        self.rules(text)
        return sh(sh_fn("input_closed") + f"input_closed {proto} {ports}\n", path=f"{self.t}/bin:{os.environ['PATH']}").stdout.split()

    def test_what_is_closed(self):
        both, none = ["80", "4821"], []
        for text, want in (
                (ORACLE, both),
                (ORACLE.replace("-A INPUT -p icmp", "-A INPUT -p tcp -m tcp --dport 80 -j ACCEPT\n-A INPUT -p icmp"), ["4821"]),
                (ORACLE.replace("COMMIT", "-A INPUT -p tcp -m tcp --dport 80 -j ACCEPT"), both),               # ниже отказа — не пускает
                ("-P INPUT DROP\n-A INPUT -p tcp -m multiport --dports 22,443,4000:5000 -j ACCEPT", ["80"]),
                ("-P INPUT DROP\n-A INPUT -s 10.0.0.0/8 -j ACCEPT", both),                                      # пускает только своих
                ("-P INPUT ACCEPT\n-A INPUT ! -i lo -m comment --comment \"no -j ACCEPT here\" -j DROP", both),
                ("-P INPUT ACCEPT\n-A INPUT -p tcp -j DROP", both),
                ("-P INPUT ACCEPT\n-A INPUT -p udp -j DROP", none),
                ("-P INPUT ACCEPT\n-A INPUT -m conntrack --ctstate INVALID -j DROP", none),
                ("-P INPUT ACCEPT\n-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd\n-A f2b-sshd -s 192.0.2.1/32 -j REJECT\n-A f2b-sshd -j RETURN", none),
                ("-P INPUT ACCEPT\n-A INPUT -s 192.0.2.0/24 -j DROP\n-A INPUT -m set --match-set bad src -j DROP", none),
                ("-P INPUT ACCEPT\n-N ufw-before-input\n-A INPUT -j ufw-before-input", none),                   # остатки выключенного ufw
                # своя цепочка: отказ в ней, разрешение в ней, выход из неё
                ("-P INPUT ACCEPT\n-A INPUT -j MY\n-A MY -p tcp -m tcp --dport 22 -j ACCEPT\n-A MY -j DROP", both),
                ("-P INPUT DROP\n-A INPUT -g MY\n-A MY -p tcp -m tcp --dport 80 -j ACCEPT", ["4821"]),
                ("-P INPUT ACCEPT\n-A INPUT -j MY\n-A MY -j RETURN\n-A MY -j DROP", none),
                # не понять, кого пускает, — молчать: ложная тревога хуже
                ("-P INPUT DROP\n-A INPUT -m limit --limit 3/min -j ACCEPT", none),
                ("-P INPUT DROP\n-A INPUT -i eth0 -j ACCEPT", none),
                ("-P INPUT DROP\n-A INPUT -m set --match-set any dst -j ACCEPT", none),
                ("-P INPUT ACCEPT\n-A INPUT -i eth1 -j DROP", none),
                ("-P INPUT DROP\n-A INPUT -m comment --comment \"it's", none),                                 # не разобралось
                ("", none)):
            self.assertEqual(self.closed(text), want, text)
        self.assertEqual(self.closed(ORACLE, "udp", "51820 443"), ["51820", "443"])                              # «--sport 123» — не «всем»

    def say(self, text=ORACLE, mode="container", access="public", tls="letsencrypt", new=1, reconf=0, port=4821, **env):
        self.rules(text)
        for n in ("log", "v4"):
            if os.path.exists(f"{self.t}/{n}"):
                os.unlink(f"{self.t}/{n}")
        if env.pop("file", False):
            write(f"{self.t}/v4", text)
        r = sh("".join(sh_fn(n) for n in ("conf_port", "input_closed", "say_closed"))
               + f'NEW_INSTALL={new}; RECONF={reconf}; ACCESS={access}; TLS_MODE={tls}; AWG_MODE={mode}; PANEL_PORT={port}\n'
                 f'HOSTCONF="{self.t}/awg0.conf"; WG_DATA="{self.t}/wg"\nsay_closed; echo "rc=$?"\n',
               path=f"{self.t}/bin:{os.environ['PATH']}", UFW="", AWGR_RULES_V4=f"{self.t}/v4", **env)
        self.assertEqual(r.stdout.splitlines()[-1], "rc=0", r.stderr)
        return r.stdout[:-5]

    def servers(self):
        write(f"{self.t}/awg0.conf", "[Interface]\nListenPort = 51820\n")
        write(f"{self.t}/wg/awgw0.conf", "[Interface]\nListenPort = 6184\n")

    def test_container_mode(self):
        self.servers()
        self.assertEqual(self.say().splitlines()[:4], [
            "WARN The server's own firewall (iptables) closes 80/tcp 4821/tcp. To open:",
            "      iptables -I INPUT -p tcp --dport 80 -j ACCEPT",
            "      iptables -I INPUT -p tcp --dport 4821 -j ACCEPT",
            "    A reboot forgets these rules: add them to the firewall's settings as well."])
        self.assertNotIn("80/tcp", self.say(tls="off").replace("4821/tcp", ""))
        self.assertIn("closes 443/tcp.", self.say(tls="selfsigned", port=443))

    def test_host_mode_names_the_servers_too(self):
        self.servers()
        self.assertIn("closes 80/tcp 4821/tcp 51820/udp 6184/udp. To open:", self.say(mode="host"))
        out = self.say(mode="host", access="ssh")
        self.assertIn("closes 51820/udp 6184/udp. To open:\n      iptables -I INPUT -p udp --dport 51820 -j ACCEPT\n", out)
        with open(f"{self.t}/log") as f:
            self.assertNotIn("sleep", f.read())

    def test_a_new_server_on_the_host_is_waited_for(self):
        """Файлы серверов панель пишет в первом проходе — подождать, но не без конца; у прежней установки ждать нечего."""
        for new, n in ((1, 10), (0, 0)):
            self.say(mode="host", access="ssh", new=new, reconf=1)
            with open(f"{self.t}/log") as f:
                self.assertEqual(f.read().count("sleep"), n)

    def test_silent(self):
        self.servers()
        self.assertEqual(self.say(new=0, reconf=0), "")                           # обновление об этом не говорит
        self.assertEqual(self.say(access="ssh"), "")                              # открывать нечего
        self.assertEqual(self.say("-P INPUT ACCEPT\n-P FORWARD DROP", mode="host"), "")
        self.assertNotEqual(self.say(new=0, reconf=1), "")
        write(f"{self.t}/bin/ufw", '#!/bin/sh\necho "Status: active"\n', 0o755)
        self.assertEqual(self.say(mode="host"), "")                               # ufw — порты открыты в нём

    def test_nothing_is_changed(self):
        self.servers()
        self.say(mode="host", file=True)
        with open(f"{self.t}/log") as f:
            self.assertEqual(set(f.read().split("\n")), {"iptables -S", ""})
        with open(f"{self.t}/v4") as f:
            self.assertEqual(f.read(), ORACLE)

    def test_the_line_for_the_next_boots(self):
        """Напечатанная команда для файла правил — выполняется, разрешение встаёт выше отказа, остальное в файле прежнее."""
        self.servers()
        out = self.say(mode="host", file=True)
        self.assertNotIn("iptables-restore", out)
        cmds = [x.strip() for x in out.splitlines() if x.strip().startswith("sed ")]
        self.assertEqual(len(cmds), 4)
        for c in cmds:
            subprocess.run(["bash", "-c", c], check=True, timeout=30)
        with open(f"{self.t}/v4") as f:
            got = f.read()
        self.assertEqual((self.closed(got), self.closed(got, "udp", "51820 6184")), ([], []))
        self.assertEqual([x for x in got.splitlines() if x in ORACLE.splitlines()], ORACLE.splitlines())
        self.assertEqual(len(got.splitlines()), len(ORACLE.splitlines()) + 4)               # каждое — один раз

    @unittest.skipUnless(os.geteuid() == 0 and shutil.which("iptables-restore") and shutil.which("unshare"), "needs root and iptables")
    def test_with_the_real_iptables(self):
        """Настоящий iptables в своей сети: правила образа, команды с экрана, и правила пересылки Docker на месте (Я8а.18)."""
        write(f"{self.t}/v4", ORACLE)
        script = (SAY + "".join(sh_fn(n) for n in ("conf_port", "input_closed", "say_closed"))
                  + f'NEW_INSTALL=1; RECONF=0; ACCESS=public; TLS_MODE=letsencrypt; AWG_MODE=container; PANEL_PORT=4821\n'
                    f'iptables-restore <"{self.t}/v4" && iptables -N DOCKER && iptables -I FORWARD -j DOCKER || exit 77\n'
                    f'say_closed >"{self.t}/said"; grep "^ *iptables -I" "{self.t}/said" | bash; say_closed; iptables -S FORWARD\n')
        r = subprocess.run(["unshare", "-n", "bash", "-uo", "pipefail", "-c", script], capture_output=True, text=True, timeout=60,
                           env={**os.environ, "AWGR_RULES_V4": f"{self.t}/v4"})
        if r.returncode == 77:
            self.skipTest("iptables does not work here: " + r.stderr[-200:])
        with open(f"{self.t}/said") as f:
            self.assertIn("closes 80/tcp 4821/tcp. To open:", f.read())
        self.assertNotIn("WARN", r.stdout)                                        # открыто — говорить не о чем
        self.assertIn("-A FORWARD -j DOCKER", r.stdout)

    def test_said_after_the_link(self):
        self.assertIn("\nprint_info\nsay_closed\n", SH)


class ReadmeTest(unittest.TestCase):
    """Я8а.18: совет README открывал порт панели и тут же отключал VPN у всех: iptables-restore стирает правила Docker."""

    def test_no_restore_over_docker(self):
        for name in ("README.md", "README.ru.md", "README.zh.md", "README.fa.md"):
            with open(os.path.join(ROOT, name)) as f:
                text = f.read()
            self.assertNotIn("iptables-restore", text, name)
            self.assertRegex(text, r"iptables -I INPUT -p tcp --dport (PORT|ПОРТ) -j ACCEPT", name)
            self.assertIn("/etc/iptables/rules.v4", text, name)


# ============================================================================ сторожа: удаление с остановленным сервером
class StoppedServerTest(only(tm.InstallerMoveTest, "_V")):
    """Я13б.09: остановленные контейнеры видны только с «docker ps -a» — без «-a» о сервере не спросят, и ключи уйдут с папкой."""

    def test_uninstall_asks_about_a_stopped_one(self):
        self.container("amnezia-awg2", ours=True)
        os.unlink(os.path.join(self.state, "run", "amnezia-awg2"))
        out, log = self.run_sh(self.uninstall_block(), answers="yes,1")
        self.assertIn("The AmneziaWG server in container amnezia-awg2", out)
        self.assertNotIn("docker rm -f amnezia-awg2", log)


class StoppedNextTest(only(ch4b._Mode, "_N")):
    """То же в вопросах о сервере и при создании своего контейнера."""

    def stopped(self, name, **kw):
        self.container(name, **kw)
        os.unlink(os.path.join(self.state, "run", name))

    def test_the_name_is_taken_by_a_stopped_one(self):
        self.stopped("amnezia-awg2")
        out, log = self.run_sh(self.mode_block()[:self.mode_block().index("# The server is on the host and stays there")]
                               + sh_fn("ask_install") + "HAVE_DOCKER=1; AWG_MODE=container; AWGR_INSTALL=container; ask_install; echo GO\n")
        self.assertIn("DIE Container amnezia-awg2 has the name the new one needs: nothing was changed", out)
        self.untouched(log)

    def test_a_stopped_old_one_is_renamed(self):
        """Имя занято остановленным: прежде чем создать новый, его убирают в сторону, а не падают на создании."""
        self.stopped("amnezia-awg2")
        out, log = self.run_sh(between("""  if docker ps -a --format '{{.Names}}' | grep -x "$SRV_NAME" """, "  # the guard closed until the router answers")
                               + "echo GO\n")
        self.assertRegex(out, r"WARN The old container was kept as amnezia-awg2-old-\d{8}-\d{6} \(stopped\)\nGO")
        self.assertIn("docker rename amnezia-awg2 amnezia-awg2-old-", log)

    def test_the_same_move_again(self):
        """Перенесли на хост, прежний контейнер остановлен и отложен, рядом второй: та же команда ещё раз ничего не переносит."""
        self.stopped("amnezia-awg2-moved-20261204-131313")
        self.container("amnezia-awg")
        self.host()
        out, log = self.mode(env_mode="host", RECONF="1", AWGR_MODE="host", AWGR_MOVE="yes")
        self.assertIn("is on the host already", out)
        self.assertIn("MODE=host MOVE= INSTALL=\n", out)
        self.untouched(log)

    def test_nothing_to_move_but_a_kept_one(self):
        self.stopped("amnezia-awg2-app-20261204-131313")
        out, _ = self.mode(env_mode="container", AWGR_MODE="host", AWGR_MOVE="yes")
        self.assertIn("An AmneziaWG container is kept stopped: amnezia-awg2-app-20261204-131313. To run it: docker rename", out)
        self.assertIn("there is no AmneziaWG container to move", out)


class StoppedDnsTest(unittest.TestCase):
    """AmneziaDNS остановлен: сеть всё равно его — без неё адрес DNS из конфигов клиентов не ответит, когда он запустится."""
    DOCKER = ('docker() { case "$*" in *Mounts*) echo "/opt/awg-router/awg-server/data" ;; inspect*) echo "bridge awgr-link dnsnet other" ;;\n'
              '  "ps -a --filter network=dnsnet "*) echo amnezia-dns ;; esac; }\nLINK_NET=awgr-link\n')

    def test_nets_are_kept(self):
        r = sh(self.DOCKER + sh_fn("dns_nets_of") + "dns_nets_of amnezia-awg2\n")
        self.assertEqual(r.stdout, "dnsnet\n")

    def test_a_rollback_names_them(self):
        r = sh(self.DOCKER + "f() {\n" + between('  local srv="${SRV_NAME:-amnezia-awg2}" n\n', "  return 0\n") + "}\nf /opt/awg-router 1.26.0\n")
        self.assertIn("After the rollback: docker network connect dnsnet amnezia-awg2", r.stdout)
        self.assertNotIn("other", r.stdout)


class StoppedCopiesTest(only(rm.Shell, "_R")):
    def test_a_stopped_copy_goes(self):
        c = "amnezia-awg2-moved-20261204-131313"
        self.S["containers"] = {c: {"image": "sha256:moved", "status": "exited"}}
        self.save()
        self.run_sh(self.fns("was_before", "hostdir_gone", "image_gone", "spares_gone") + "spares_gone\n")
        self.assertEqual(self.now()["containers"], {})
        self.assertEqual(self.now()["images_gone"], ["sha256:moved"])

    def test_an_image_of_a_stopped_one_stays(self):
        self.S["containers"] = {"other": {"image": "sha256:x", "status": "exited"}}
        self.save()
        self.run_sh(self.fns("image_gone") + "image_gone sha256:x\n")
        self.assertNotIn("images_gone", self.now())

    def test_a_stopped_server_of_somebody_keeps_the_module(self):
        self.S["containers"] = {"amnezia-awg": {"image": "sha256:app", "status": "exited"}}
        self.save()
        r, _ = self.run_sh(self.fns("other_awg") + 'other_awg && echo THERE\n')
        self.assertIn("THERE", r.stdout, r.stderr)


# ============================================================================ сторожа: ключ источника Amnezia и закрытый вход
class AmneziaKeyTest(unittest.TestCase):
    """Я8а.37 (k-ppa-fpr): ключ источника, который ставит код от root, — только с тем отпечатком, что назвал Launchpad."""
    FP = "A" * 20 + "0123456789ABCDEF0123"

    def go(self, key_fp, said=None):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        fn = sh_fn("amnezia_ppa_debian").replace("/usr/share/keyrings/", d + "/").replace("/etc/apt/sources.list.d/", d + "/")
        self.assertNotIn("/etc/apt", fn)
        write(f"{d}/bin/curl", f'#!/bin/bash\nout=""; while [ $# -gt 0 ]; do [ "$1" = -o ] && out="$2"; shift; done\n'
              f'if [ -n "$out" ]; then echo KEY >"$out"; else echo \'{{"signing_key_fingerprint": "{said or self.FP}"}}\'; fi\n', 0o755)
        write(f"{d}/bin/gpg", f'#!/bin/bash\ncase "$*" in *--dearmor*) while [ "$1" != -o ]; do shift; done; echo KEY >"$2" ;;\n'
              f'  *--show-keys*) echo "pub:-:4096:1:X:1::::::"; echo "fpr:::::::::{key_fp}:" ;; esac\n', 0o755)
        r = sh(fn + 'amnezia_ppa_debian; echo "rc=$?"\n', path=f"{d}/bin:{os.environ['PATH']}")
        return r.stdout.strip(), sorted(x for x in os.listdir(d) if x != "bin")

    def test_only_the_key_that_was_named(self):
        self.assertEqual(self.go(self.FP), ("rc=0", ["amnezia-ppa.gpg", "amnezia-ppa.list"]))
        self.assertEqual(self.go("B" * 40), ("rc=1", []))
        self.assertEqual(self.go(self.FP, said="nothing"), ("rc=1", []))


@unittest.skipUnless(os.geteuid() == 0 and shutil.which("nft") and shutil.which("unshare"), "needs root and nft")
class GuardClosedFirstTest(unittest.TestCase):
    """Я8а.37 (gd-closed-first): новая панель не запустилась, вход не панелью — сперва закрытая таблица, потом снимается страж. Не встала
    она — страж остаётся: иначе доли секунды (а без таблицы и дольше) клиенты шли бы с адреса сервера."""

    def go(self, refuse):
        with tempfile.TemporaryDirectory() as d:
            fn = sh_fn("guard_down")
            a = fn.index("--entrypoint sh \"$1\" -c '") + len("--entrypoint sh \"$1\" -c '")
            write(f"{d}/s.sh", fn[a:fn.rindex("' >>")])
            write(f"{d}/bin/ip", "#!/bin/sh\nexit 0\n", 0o755)
            # какие таблицы стоят после каждой команды: между «снят страж» и «закрыто» не должно быть ни мига
            write(f"{d}/bin/nft", f'#!/bin/sh\n[ "$1 $2" != "-f -" ] || [ -z "{refuse}" ] || {{ cat >/dev/null; exit 1; }}\n{shutil.which("nft")} "$@"; rc=$?\n'
                  f'{shutil.which("nft")} list tables ip | tr "\\n" " " >>{d}/seen; echo >>{d}/seen\nexit $rc\n', 0o755)
            tables = sh_fn("closed_table") + sh_fn("closed_table6")
            guard = 'table ip awgr_guard {\n chain f { type filter hook forward priority 0; iifname "awg0" reject with icmp type admin-prohibited; }\n}\n'
            write(f"{d}/g.nft", guard)
            r = subprocess.run(["unshare", "-n", "bash", "-c", f'{shutil.which("nft")} -f g.nft || exit 77\n' + tables
                                + 'T4="$(closed_table @IF@)" T6="$(closed_table6 @IF@)" sh s.sh; echo "rc=$?"; ' + shutil.which("nft") + " list tables ip"],
                               cwd=d, capture_output=True, text=True, timeout=60, env={**os.environ, "PATH": f"{d}/bin:{os.environ['PATH']}"})
            if r.returncode == 77:
                self.skipTest("nft does not work here")
            with open(f"{d}/seen") as f:
                return r.stdout, f.read().splitlines()

    def test_closed_before_the_guard_goes(self):
        out, seen = self.go("")
        self.assertIn("rc=0", out)
        self.assertIn("table ip awgr\n", out)
        self.assertNotIn("awgr_guard", out)
        for s in seen:
            self.assertTrue("awgr_guard" in s or re.search(r"table ip awgr\b", s), seen)

    def test_not_closed_the_guard_stays(self):
        out, _ = self.go("1")
        self.assertIn("rc=1", out)
        self.assertIn("table ip awgr_guard", out)


if __name__ == "__main__":
    unittest.main()

"""1.27.0, исправления проверки Я, чат 6б — обновление и откат: Я8а.05, 08, 09, 12, 16, 17, 22, 26, 33, 36, 39, 40, Я8б.14, Я13а.09; с ними
Я8а.03 (та же команда) и сторожа Я13б.09 у тех же мест: обрыв связи после последнего вопроса, пять минут ожидания, переименования вместо
копий, записки на диске, `password` и `2fa-off`.

Куски — настоящий install.sh с теми же ключами оболочки; Docker — подделка с памятью (fake_docker_p5, test_v127_rm), которая отказывает, как
настоящий. Полный диск — настоящий отказ ядра: /dev/full.
"""
import contextlib
import fcntl
import io
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import test_client_host  # noqa: E402,F401  (ставит окружение панели до её импорта)
import test_v127_ch4 as ch4  # noqa: E402
import test_v127_ch4b as ch4b  # noqa: E402
import test_v127_p5 as p5  # noqa: E402
import test_v127_rm as rm  # noqa: E402
from test_v127_ch4 import keep_hup, write  # noqa: E402
from test_v127_p5 import SH, between, sh_fn  # noqa: E402

from app import config, inaddr, leave, routernet, socksbox, system, wginput  # noqa: E402

ROOT = os.path.join(HERE, "..")
PREV = os.environ.get("AWGR_PREV_SRC")
SAY = 'step() { :; }; ok() { echo "OK $1"; }; warn() { echo "WARN $1"; }; die() { echo "DIE $1"; exit 1; }\n'
DOCKER = "# ------------------------------------------------------------------ Docker"
ENV_PIECE = between("# Written beside, and takes its place", DOCKER)
START = between('rm -f "$DIR/data/status.json"\n', "# The previous panel image is not used any more")
OUTPUT = between('RELAY=""\n', "relay_to() {") + sh_fn("relay_to") + sh_fn("keep_output") + sh_fn("relay_done")


def only(cls, name):
    """Обвязка чужого класса без его тестов."""
    return ch4b.without_tests(type(name, (cls,), {}))


def read(path, mode="r"):
    with open(path, mode) as f:
        return f.read()


class Tmp(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.t)
        os.makedirs(os.path.join(self.t, "data"))
        self.bin = os.path.join(self.t, "bin")
        os.makedirs(self.bin)
        self.env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": "/nonexistent", "SHLVL": "2", "T": self.t}

    def fake(self, name, body):
        write(os.path.join(self.bin, name), "#!/bin/bash\n" + body + "\n", 0o755)

    def sh(self, body, **env):
        r = subprocess.run(["bash", "--norc", "-uo", "pipefail", "-c", f'DIR="{self.t}"; NAME=awg-router\n' + SAY + body],
                           env={**self.env, **env}, capture_output=True, text=True, timeout=60)
        self.assertNotRegex(r.stderr, "command not found|unbound variable")
        return r


# ============================================================================ .env: рядом, целиком, и только потом на место
class EnvWriteTest(Tmp):
    """Я8а.09: на полном диске пропадало вписанное руками (или пароль), а в конце — «ready». Я8а.36: после пропажи питания конец файла —
    нули, и панель ставилась как новая, открытой в интернет."""

    VARS = ("PANEL_PASSWORD=pw; PANEL_PORT=4821; PANEL_HOST=127.0.0.1; PANEL_BASE_PATH=/abc; ACCESS=ssh; PUBLIC_HOST=198.51.100.5; TLS_MODE=off; "
            'TLS_DOMAIN=; ACME_EMAIL=; AWG_MODE=container; AWG_INIT_PORT=; RECONCILE_INTERVAL=10; MODE_FROM="$DIR/data/mode-from"\n'
            'ssh_user() { echo root; }; ssh_port() { :; }; sync() { echo "SYNC $*"; }\n')
    OLD = "# mine\nPANEL_PASSWORD=old\nPANEL_PORT=4821\nEXIT_ENGINE=go\nACME_HTTP_PORT=8080\n"

    def setUp(self):
        super().setUp()
        self.env_file, self.bak, self.new = (os.path.join(self.t, n) for n in (".env", ".env.bak", ".env.new"))

    def write(self, old=OLD, pre="", app=""):
        if old is not None:
            write(self.env_file, old)
        # /dev/full читается без конца: сломанная правка съела бы память машины
        return self.sh(f'ulimit -v 2000000; ENV_FILE="$DIR/.env"\n{self.VARS}AWG_APP={app}\n{pre}{ENV_PIECE}echo WRITTEN; umask >&2\n')

    def now(self):
        return dict(x.split("=", 1) for x in read(self.env_file).splitlines() if "=" in x and not x.startswith("#"))

    def refused(self, r, old=OLD):
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("DIE Could not write the settings", r.stdout)
        self.assertNotIn("WRITTEN", r.stdout)
        self.assertFalse(os.path.islink(self.env_file))
        self.assertEqual(read(self.env_file) if old is not None else os.path.exists(self.env_file), old if old is not None else False)
        self.assertFalse(os.path.lexists(self.new))

    def test_full_disk_changes_nothing(self):
        """Настоящее «нет места»: новый файл — на /dev/full. Прежний — до байта, прежняя копия — тоже, записка о смене режима — прочь."""
        write(self.bak, "EARLIER=1\n")
        write(os.path.join(self.t, "data", "mode-from"), "host\n")
        os.symlink("/dev/full", self.new)
        self.refused(self.write())
        self.assertEqual(read(self.bak), "EARLIER=1\n")
        self.assertFalse(os.path.exists(os.path.join(self.t, "data", "mode-from")))
        self.assertTrue(stat.S_ISCHR(os.stat("/dev/full").st_mode))
        os.symlink("/dev/full", self.new)                            # новая установка: файла не было — и нет
        os.unlink(self.env_file)
        self.refused(self.write(old=None), old=None)

    def test_the_disk_fills_up_halfway(self):
        """Место кончилось на вписанных руками строках или на строке об ответе «как есть»: раньше их отсутствия никто не замечал."""
        old = self.OLD + "NOTE=" + "x" * 2000 + "\n"                    # места — на килобайт: своё помещается, вписанное — нет
        self.refused(self.write(old=old, pre="trap '' XFSZ; ulimit -f 1\n"), old=old)
        os.symlink("/dev/full", self.new)
        self.refused(self.write(app="keep", pre='cat() { :; }\n'))

    def test_no_room_for_temporary_files(self):
        """Полон и /tmp, а сам .env помещается: вписанное руками остаётся. Моя первая правка шла через tac в трубе — ему нужно место в /tmp, и на
        полном диске он молча отдавал пустоту."""
        r = self.write(pre='tac() { return 1; }; mktemp() { return 1; }; sort() { return 1; }; export TMPDIR=/proc\n')
        self.assertIn("WRITTEN", r.stdout)
        self.assertEqual((self.now()["EXIT_ENGINE"], self.now()["ACME_HTTP_PORT"]), ("go", "8080"))

    def test_the_last_of_two_lines(self):
        self.write(old="EXIT_ENGINE=go\nX=1\nEXIT_ENGINE=kernel\n")
        self.assertEqual((read(self.env_file).count("EXIT_ENGINE"), self.now()["EXIT_ENGINE"]), (1, "kernel"))

    def test_not_moved_into_place(self):
        self.refused(self.write(pre="mv() { return 1; }\n"))

    def test_whole_and_on_the_disk_before_its_place(self):
        write(self.env_file, self.OLD, 0o644)
        r = self.write(pre='mv() { echo "MV $*"; command mv "$@"; }\n')
        said = r.stdout.splitlines()
        self.assertEqual(said[0], f"SYNC {self.new}")
        self.assertEqual(said[1], f"MV -f {self.new} {self.env_file}")
        self.assertRegex(said[2], "^SYNC -f ")                       # и само переименование
        self.assertEqual(said[-1], "WRITTEN")
        self.assertEqual(r.stderr, "0022\n")                          # что дальше пишет установщик — не только для root
        now = self.now()
        self.assertEqual((now["PANEL_PASSWORD"], now["EXIT_ENGINE"], now["ACME_HTTP_PORT"]), ("pw", "go", "8080"))
        self.assertEqual(read(self.bak), self.OLD)                    # копия — прежний файл
        self.assertEqual([os.stat(p).st_mode & 0o777 for p in (self.env_file, self.bak)], [0o600] * 2)
        self.assertEqual(sorted(x for x in os.listdir(self.t) if x.startswith(".env")), [".env", ".env.bak"])

    def test_sync_that_fails_is_not_a_refusal(self):
        r = self.write(pre='sync() { echo "SYNC $*"; [ $# = 0 ]; }\n')      # старая команда без файла — на диск всё сразу
        self.assertEqual(r.stdout.splitlines(), [f"SYNC {self.new}", "SYNC ", f"SYNC -f {self.env_file}", "SYNC ", "WRITTEN"])

    def test_an_earlier_copy_brings_nothing_back(self):
        """`.env` удалили нарочно: прежняя копия — не повод вернуть старые настройки."""
        write(self.bak, "EXIT_ENGINE=kernel\n")
        self.write(old=None)
        self.assertNotIn("EXIT_ENGINE", self.now())

    def test_a_last_line_without_a_newline(self):
        """Дописали в конец строку без перевода строки: она склеивалась с соседней («ACME_HTTP_PORT=8080SSH_PORT=»), и панель не запускалась."""
        self.write(old="AWGR_VERSION=2\nSSH_PORT=2222\nACME_HTTP_PORT=8080")
        self.assertEqual(self.now()["ACME_HTTP_PORT"], "8080")

    def test_zeros_at_the_end(self):
        """Хвост из нулей от установщика до 1.27.0: настройки читаются, а новый файл — без нулей."""
        write(self.env_file, self.OLD + "\0" * 9)
        r = self.sh(f'ENV_FILE="$DIR/.env"\n{sh_fn("envget")}echo "$(envget PANEL_PASSWORD) $(envget PANEL_PORT) $(envget EXIT_ENGINE)"\n')
        self.assertEqual(r.stdout, "old 4821 go\n")
        self.write(old=None)
        self.assertNotIn(b"\0", read(self.env_file, "rb"))
        self.assertEqual(self.now()["EXIT_ENGINE"], "go")

    def test_the_answer_about_the_container(self):
        """Строка AWG_APP — только со значением: 1.26.0 её не знает и дописывала вторым приёмом; прежний ответ не возвращается."""
        self.write(app="keep")
        self.assertEqual(self.now()["AWG_APP"], "keep")
        self.assertEqual(read(self.env_file).count("AWG_APP"), 1)
        self.write(old=self.OLD + "AWG_APP=keep\n")
        self.assertNotIn("AWG_APP", read(self.env_file))

    @unittest.skipUnless(PREV, "AWGR_PREV_SRC: код прошлого выпуска")
    def test_a_rollback_adds_nothing_to_its_file(self):
        """Настоящий установщик 1.26.0 на нашем .env: всё, что в нём есть, он пишет одним приёмом."""
        self.write(old=None)
        old = read(os.path.join(PREV, "install.sh"))
        piece = old[old.index("HAD_ENV=0\n"):old.index(DOCKER, old.index("HAD_ENV=0\n"))]
        self.assertIn('>> "$2"', piece)
        self.sh(f'ENV_FILE="$DIR/.env"\n{self.VARS}' + piece.replace('>> "$2"', '>> "$DIR/added"'))
        self.assertFalse(os.path.exists(os.path.join(self.t, "added")))

    def test_the_mark_is_gone_only_here(self):
        """Записки, по которым решает следующий запуск, — на диске той же строкой, что их пишет (Ш1.10; Я13б.09)."""
        marks = [x for x in SH.splitlines() if re.search(r'>>?"\$(MODE_FROM|HOST_MOVE_MARK|BEFORE|DIR/data/port-change\.json)"', x)]
        self.assertGreaterEqual(len(marks), 7)
        for x in marks:
            path = re.search(r'>>?("\$[^"]+")', x).group(1)
            self.assertIn(f"sync {path}", x)


# ============================================================================ запуск новой панели
class StartTest(p5.Shell):
    """Я8а.16: «up» отказал — прежнюю панель не возвращали. Я8а.17: остатки оборванной замены — «не запустилась» ещё дважды."""

    OLD, NEW = "sha256:" + "a" * 64, "sha256:" + "b" * 64
    SPARE = "0123456789ab_awg-router"

    def go(self, containers=None, old=OLD, paused=0, pre="", tag=NEW, **compose):
        c = {"awg-router": {"status": "running", "policy": "unless-stopped", "image": self.OLD}} if containers is None else containers
        with open(self.state, "w") as f:
            json.dump({"containers": c, "compose": compose,
                       "images": {self.OLD: {"refs": [] if tag != self.OLD else ["awg-router:latest"], "arch": "amd64"},
                                  self.NEW: {"refs": ["awg-router:latest"] if tag == self.NEW else [], "arch": "amd64"}}}, f)
        for n in ("host-move", "mode-from"):
            write(os.path.join(self.data, n), "x\n")
        r, log = self.run_sh(f'cd "$DIR"; IMAGE=awg-router:latest; OLD_IMAGE_ID={old}; PANEL_PAUSED={paused}\n'
                             'HOST_MOVE_MARK="$DIR/data/host-move"; MODE_FROM="$DIR/data/mode-from"\n'
                             'sleep() { n=$((${n:-0} + 1)); echo "$n" >"$DIR/slept"; [ "$n" != "${APPEARS:-0}" ] || : >"$DIR/data/status.json"; }\n'
                             'old_panel_router() { echo yes; }; has_1270() { return 1; }\n' + pre + START + 'echo "STARTED after ${n:-0}"\n')
        self.assertNotRegex(r.stderr, "command not found|unbound variable")
        with open(self.state) as f:
            s = json.load(f)
        return r, log, s["containers"], s["compose"].get("seen", [])

    def marks(self):
        return [os.path.exists(os.path.join(self.data, n)) for n in ("host-move", "mode-from")]

    def test_started(self):
        r, log, c, seen = self.go()
        self.assertIn("STARTED after 0", r.stdout, r.stdout + r.stderr)
        self.assertEqual(c, {"awg-router": {"status": "running", "policy": "unless-stopped", "image": self.NEW}})
        # питание пропадёт на самой замене — прежняя вернётся с загрузкой сама
        self.assertEqual(seen[0]["awg-router"]["policy"], "always")
        self.assertEqual(self.marks(), [False, False])
        self.assertIn("Waiting for start-up", r.stdout)

    def test_left_over_by_a_cut_update(self):
        """Оба случая со стенда: прежняя остановлена и ещё работает; и остаток, который работает вместо неё (Я8а.26)."""
        for was, new in (("exited", "created"), ("running", "created"), (None, "running")):
            c = {self.SPARE: {"status": new, "image": self.NEW}, "0123456789ab_awg-router-net": {"status": "running"},
                 "0123456789ab_mine": {"status": "created"}, "my_awg-router": {"status": "created"}, "awg-router-net": {"status": "running"}}
            if was:
                c["awg-router"] = {"status": was, "policy": "unless-stopped", "image": self.OLD}
            r, log, c, seen = self.go(c)
            self.assertIn("STARTED after 0", r.stdout, (was, r.stdout))
            self.assertEqual(c["awg-router"]["status"], "running")
            self.assertEqual(sorted(c), ["0123456789ab_awg-router-net", "0123456789ab_mine", "awg-router", "awg-router-net", "my_awg-router"])
            self.assertEqual(len(seen), 1)

    def test_refused_the_previous_panel_is_back(self):
        for why in ({"broken": [self.NEW]}, {"refuses": 1}):
            r, log, c, seen = self.go(**why)
            self.assertEqual(r.returncode, 1)
            self.assertIn("Error response from daemon", r.stdout)            # причина — на экране
            self.assertIn("WARN The new panel did not start: the previous one is started again", r.stdout)
            self.assertIn("DIE Failed to start", r.stdout)
            self.assertNotIn("Waiting", r.stdout)
            self.assertFalse(os.path.exists(os.path.join(os.path.dirname(self.data), "slept")))
            self.assertEqual((c["awg-router"]["image"], c["awg-router"]["status"]), (self.OLD, "running"))
            self.assertEqual(c["awg-router"]["policy"], "unless-stopped")
            self.assertEqual(len(seen), 2)
            self.assertFalse([x for x in log if x.startswith("docker logs")])
            self.assertEqual(self.marks(), [True, True])                     # переезд не кончен: его доводит следующий запуск

    def test_cut_by_ctrl_c_in_the_middle(self):
        """Ctrl+C на замене: остаток есть и перед возвратом прежней — и его убрать, иначе не встала бы и она."""
        pre = (f'docker() {{ case "$*" in *"compose up"*) [ -n "${{cut:-}}" ] || {{ cut=1; python3 - "$FAKE_STATE" <<\'P\'\n'
               'import json, sys\ns = json.load(open(sys.argv[1]))\n'
               f's["containers"]["{self.SPARE}"] = {{"status": "created"}}; s["containers"]["awg-router"]["status"] = "exited"\n'
               'json.dump(s, open(sys.argv[1], "w"))\nP\n'
               'return 130; } ;; esac; command docker "$@"; }\n')
        r, log, c, seen = self.go(pre=pre)
        self.assertEqual(sorted(c), ["awg-router"], r.stdout + r.stderr)
        self.assertEqual((c["awg-router"]["image"], c["awg-router"]["status"]), (self.OLD, "running"))
        # та же версия ещё раз: возвращать нечего — запустить ту, что стоит
        r, log, c, seen = self.go(pre=pre, tag=self.OLD)
        self.assertEqual((r.returncode, sorted(c)), (1, ["awg-router"]))
        self.assertEqual((c["awg-router"]["status"], c["awg-router"]["policy"]), ("running", "unless-stopped"))

    def test_stopped_for_a_move_keeps_always(self):
        """Панель остановили ради переезда серверов: её политика «always» — до конца переезда (Ч4б.02)."""
        r, log, c, _ = self.go(paused=1, tag=self.OLD, refuses=1, containers={"awg-router": {"status": "exited", "policy": "always", "image": self.OLD}})
        self.assertEqual((c["awg-router"]["status"], c["awg-router"]["policy"]), ("running", "always"))

    def test_five_minutes(self):
        """Ждать — пять минут, а не три секунды: на медленном сервере исправное обновление откатывалось бы (Я13б.09)."""
        for appears, ok in (("300", True), ("301", False)):
            r, log, c, _ = self.go(pre=f"APPEARS={appears}\n", silent=[self.NEW, self.OLD])
            self.assertEqual("STARTED after 300" in r.stdout, ok, r.stdout[-300:])
        self.assertIn("DIE The panel did not start", r.stdout)
        self.assertEqual(c["awg-router"]["image"], self.OLD)
        self.assertIn("docker logs --tail 30 awg-router", log)
        self.assertFalse([x for x in log if "--restart unless-stopped" in x])        # свою политику ей дал Compose


# ============================================================================ образ и код — на диск
class OnTheDiskTest(Tmp):
    """Я8а.39: имя образа есть, а файлы внутри пустые. Я8а.40: пусты файлы самой панели — и каждая команда молчит."""

    PULL = sh_fn("docker_arch") + sh_fn("pull_image")

    def log(self):
        p = os.path.join(self.t, "log")
        out = read(p).splitlines() if os.path.exists(p) else []
        if out:
            os.unlink(p)
        skip = ("docker info", "docker image inspect", "docker image ls", "docker builder", f"sync {self.t}/pulling")
        return [x for x in out if not x.startswith(skip)]

    def setUp(self):
        super().setUp()
        self.fake("docker", 'echo "docker $*" >>"$T/log"\n[ "$1" != pull ] || { [ ! -f "$T/pulling" ] || cp "$T/pulling" "$T/during"; grep -c pulling "$T/log" >"$T/synced"; } 2>/dev/null\n'
                            'case "$1" in info) echo "${ARCH:-amd64}" ;; image) echo amd64 ;; pull|build) exit "${RC:-0}" ;; esac')
        self.fake("sync", 'echo "sync $*" >>"$T/log"')

    def test_before_the_name(self):
        """И у образа отката: установщик 1.26.0 на диск ничего не отправляет."""
        for tag in ("awg-router:latest", ""):
            r = self.sh(self.PULL + f'pull_image ref "{tag}" "$T/pull.log"; echo "rc=$?"\n', AWGR_PULL_PAUSE="0")
            self.assertEqual((r.stdout, self.log()), ("rc=0\n", ["docker pull ref", "sync "] + ([f"docker tag ref {tag}"] if tag else [])))
        for env in ({"RC": "1"}, {"ARCH": "arm64"}):                              # образа нет или он чужой — и ждать диска незачем
            r = self.sh(self.PULL + 'pull_image ref x "$T/pull.log"; echo "rc=$?"\n', AWGR_PULL_PAUSE="0", **env)
            self.assertEqual(r.stdout, "rc=1\n")
            self.assertNotIn("sync ", self.log())

    def pull(self, mark=None, pre="", **env):
        """Скачивание с запиской от прежнего раза: → код, команды Docker, осталась ли записка."""
        path = os.path.join(self.t, "pulling")
        if mark is not None:
            write(path, mark)
        r = self.sh(self.PULL + pre + 'pull_image ref name "$T/pull.log"; echo "rc=$?"\n', AWGR_PULL_PAUSE="0", **env)
        return r.stdout, self.log(), os.path.exists(path)

    BOOT = read("/proc/sys/kernel/random/boot_id")
    ONCE = ["docker pull ref", "sync ", "docker tag ref name"]
    ANEW = ["docker pull ref", "docker image rm -f ref", "docker image prune -f --filter label=awg-router=none"]

    def test_cut_off_in_the_middle(self):
        """Питание пропало посреди скачивания (стенд: Debian 12 и 13, Ubuntu 22.04, 24.04, 26.04): слои есть, файлы в них пустые, и повтор берёт
        их же. Записка от другой загрузки — образ прочь вместе со слоями и заново; prune — без него Docker 29 держит их восемь часов."""
        for mark in ("11111111-2222-3333-4444-555555555555\n", ""):          # и пустая: сама записка на диск не успела
            self.assertEqual(self.pull(mark), ("rc=0\n", self.ANEW + self.ONCE, False))
            self.assertEqual(read(os.path.join(self.t, "during")), self.BOOT)
        self.assertEqual(self.pull(self.BOOT), ("rc=0\n", self.ONCE, False))  # прервали Ctrl+C, питание не пропадало: скачанное цело
        self.assertEqual(self.pull("other\n", RC="1")[::2], ("rc=1\n", True))  # сети нет: выбросить порванное ещё предстоит
        self.assertEqual(read(os.path.join(self.t, "pulling")), "other\n")
        self.assertEqual(self.pull("other\n", pre="rm() { :; }\n")[1], self.ANEW + self.ONCE)   # записку не стереть — не по кругу

    def test_marked_while_it_downloads(self):
        self.assertEqual(self.pull(), ("rc=0\n", self.ONCE, False))
        self.assertEqual(read(os.path.join(self.t, "during")), self.BOOT)
        self.assertEqual(read(os.path.join(self.t, "synced")), "1\n")           # на диске раньше первого слоя
        self.assertEqual(self.pull(RC="1")[::2], ("rc=1\n", True))             # не скачалось — записка ждёт: питание может пропасть и после

    def test_no_room_for_the_mark(self):
        os.symlink("/dev/full", os.path.join(self.t, "pulling"))
        self.assertEqual(self.pull()[:2], ("rc=0\n", self.ONCE))

    def test_built_here(self):
        fns = "".join(sh_fn(n) for n in ("image_ids", "nameless_images", "build_leftovers", "build_image")) + "buildx_ver() { echo 1; }\n"
        for rc in ("0", "1"):
            r = self.sh(fns + 'build_image awg-router:latest . "$T/build.log"; echo "rc=$?"\n', RC=rc)
            self.assertEqual(r.stdout, f"rc={rc}\n")
            self.assertEqual([x for x in self.log() if x.startswith("sync") or " build " in x][-1].startswith("sync"), rc == "0")

    def test_the_code_an_older_installer_put(self):
        """Установщик 1.26.0 распаковал поверх папки и запустил этот: первым делом — на диск, до вопросов и изменений; `info` диска не ждёт."""
        line = 'sync -f "$DIR" 2>/dev/null || sync\n'
        self.assertEqual(SH.count(line), 1)
        i = SH.index(line)
        self.assertLess(SH.index("\ninstall_lock\n"), i)
        self.assertLess(SH.index('if [ "$INFO_ONLY" = 1 ]; then print_info; exit 0; fi'), i)
        self.assertLess(i, SH.index('\nif [ "$UNINSTALL" = 1 ]'))
        self.assertLess(i, SH.index('\nstep "Checking the system"\n'))
        r = self.sh(SH[SH.rindex("\n", 0, i) + 1:i + len(line)])
        self.assertEqual((r.returncode, self.log()), (0, [f"sync -f {self.t}"]))

    def test_the_files_are_renamed(self):
        """put_code: переименования, а не копии, — полный диск не останавливает замену посередине (Ч4а.05; Я13б.09)."""
        new, panel = os.path.join(self.t, ".new-1"), os.path.join(self.t, "panel")
        for rel in ("README.md", "tools/x.py", "app/version.py", "docker-compose.yml", "IMAGES", "install.sh"):
            write(os.path.join(new, rel), "new " + rel)
            write(os.path.join(panel, rel), "old " + rel)
        was = {rel: os.stat(os.path.join(new, rel)).st_ino for rel in ("README.md", "tools/x.py", "app/version.py", "docker-compose.yml", "install.sh")}
        r = self.sh(sh_fn("put_code") + f'put_code "{new}" "{panel}"; echo "rc=$?"\n')
        self.assertEqual(r.stdout, "rc=0\n", r.stderr)
        self.assertEqual({rel: os.stat(os.path.join(panel, rel)).st_ino for rel in was}, was)


# ============================================================================ Docker завис
class DockerHangsTest(Tmp):
    """Я8а.12: зависший Docker не отвечает и не отказывает — обновление и удаление молча ждали без конца."""

    FNS = sh_fn("docker_up") + sh_fn("start_daemon")
    WAIT = "sleep() { SECONDS=$((SECONDS + ${STEP:-1})); }\n"

    def setUp(self):
        super().setUp()
        self.fake("docker", 'echo "docker $*" >>"$T/log"\ncase "$1" in info) s=$(cat "$T/state"); case "$s" in [1-9]) echo "${s/#1/up}" | tr 2-9 1-8 >"$T/state"; exit 1 ;; '
                            'late*) s=${s#late}; [ "$s" -gt 1 ] && echo "late$((s - 1))" >"$T/state" || echo up >"$T/state"; exec /bin/sleep 60 ;; up) exit 0 ;; hung) exec /bin/sleep 60 ;; *) exit 1 ;; esac ;; esac')
        self.fake("systemctl", '[ "$1" != is-active ] || { echo "${ACTIVE:-active}"; exit; }; echo "systemctl $*" >>"$T/log"\ncase "$1" in enable) [ -z "${START:-}" ] || echo "$START" >"$T/state" ;; '
                               'restart) [ -z "${RESTART:-}" ] || echo "$RESTART" >"$T/state" ;; esac')
        self.fake("service", 'echo "service $*" >>"$T/log"')
        self.fake("pgrep", 'echo "pgrep $*" >>"$T/log"; [ "${PANEL:-1}" = 1 ]')
        self.fake("journalctl", "echo why")

    def go(self, state, **env):
        write(os.path.join(self.t, "state"), state + "\n")
        t0 = time.monotonic()
        r = self.sh(self.FNS + self.WAIT + 'start_daemon; echo "rc=$?"\n', AWGR_DOCKER_WAIT="1", **env)
        log = read(os.path.join(self.t, "log")).splitlines()
        os.unlink(os.path.join(self.t, "log"))
        return r.stdout.splitlines(), [x for x in log if x != "docker info"], time.monotonic() - t0

    def test_restarted_and_said_before(self):
        """Сказано раньше перезапуска: он обрывает клиентов; панель, которая работала, — снова работает (убитый Docker её не поднимает, Щ1.04)."""
        said, log, _ = self.go("hung", RESTART="up")
        self.assertEqual(said, ["  Docker does not answer: restarting it, up to 2 minutes (clients lose the connection for a moment)…", "rc=0"])
        self.assertEqual(log, [r"pgrep -f ^python3 -m app\.main$", "systemctl restart docker", "docker start awg-router"])

    def test_late_is_not_hanging(self):
        """Ответил не сразу (сервер занят) или служба ещё запускается (сокет вопрос уже принял и держит) — Docker не перезапускать: это рвёт
        связь у всех."""
        self.assertEqual(self.go("late2")[:2], (["rc=0"], []))
        self.assertEqual(self.go("late6", ACTIVE="activating")[:2], (["rc=0"], []))
        said, log, _ = self.go("late3", RESTART="up")                          # трижды промолчал — завис
        self.assertEqual((said[0][:24], log[1]), ("  Docker does not answer", "systemctl restart docker"))
        _, log, _ = self.go("down", START="late2")                             # и после запуска — так же
        self.assertNotIn("systemctl restart docker", log)

    def test_a_panel_that_was_stopped_stays_so(self):
        _, log, _ = self.go("hung", RESTART="up", PANEL="0")
        self.assertNotIn("docker start awg-router", log)

    def test_never_answers(self):
        """Срок — по часам, а не по числу попыток: каждая сама ждёт по десять секунд."""
        said, log, took = self.go("hung", STEP="30")
        self.assertEqual(said[1:], ["    why", "rc=1"])
        self.assertLess(took, 20)
        self.assertNotIn("docker start awg-router", log)

    def test_stopped_is_started_as_before(self):
        said, log, _ = self.go("down", START="up")
        self.assertEqual(said, ["  Starting the Docker service…", "rc=0"])
        self.assertEqual(log, ["systemctl reset-failed docker", "systemctl enable --now docker"])
        said, log, _ = self.go("down")
        self.assertEqual(said, ["  Starting the Docker service…", "    why", "rc=1"])
        self.assertEqual(log[-1], "systemctl restart docker")

    def test_it_takes_a_while(self):
        """Поднимается не с первой попытки — после запуска и после перезапуска зависшего; без systemd — через service."""
        said, log, _ = self.go("down", START="7")
        self.assertEqual((said[-1], log.count("systemctl restart docker")), ("rc=0", 0))
        said, log, _ = self.go("hung", RESTART="7")
        self.assertEqual((said[-1], log[-1]), ("rc=0", "docker start awg-router"))
        self.fake("systemctl", "exit 1")
        self.assertIn("service docker start", self.go("down")[1])

    def test_started_and_hangs(self):
        """Служба запустилась и молчит: не пятнадцать попыток по десять секунд, а сразу перезапуск — и тоже сказанный."""
        said, log, took = self.go("down", START="hung", RESTART="up")
        self.assertEqual([x.split(":")[0] for x in said], ["  Starting the Docker service…", "  Docker does not answer", "rc=0"])
        self.assertLess(took, 10)

    def test_works_nothing_said(self):
        self.assertEqual(self.go("up")[:2], (["rc=0"], []))

    def test_ctrl_c_gets_through(self):
        """timeout без --foreground уводит docker в свою группу: Ctrl+C до него не дошёл бы, и установщик пошёл бы дальше."""
        write(os.path.join(self.t, "state"), "hung\n")
        p = subprocess.Popen(["bash", "--norc", "-uo", "pipefail", "-c", sh_fn("docker_up") + 'docker_up; echo "WENT ON"\n'], env=self.env,
                             stdout=subprocess.PIPE, text=True, start_new_session=True, preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
        for _ in range(200):
            if os.path.exists(os.path.join(self.t, "log")):
                break
            time.sleep(0.05)
        time.sleep(0.3)
        t0 = time.monotonic()
        os.killpg(p.pid, signal.SIGINT)
        out, _ = p.communicate(timeout=30)
        self.assertEqual((out, time.monotonic() - t0 < 5), ("", True))

    def test_a_timeout_that_does_not_know_it(self):
        """busybox: без срока, как раньше, а не «Docker не запускается»."""
        self.fake("timeout", "exit 1")
        self.assertEqual(self.go("up")[0], ["rc=0"])


# ============================================================================ вывод в трубу
class PipeTest(Tmp):
    """Я8а.08: ssh без терминала, `| tee` — читатель ушёл, и первая же строка убивала установщик на полпути, молча."""

    HEAD = OUTPUT

    def start(self, body, **kw):
        kw.setdefault("stdout", subprocess.PIPE)
        return subprocess.Popen(["bash", "--norc", "-uo", "pipefail", "-c", f'DIR="{self.t}"\n{self.HEAD}{body}'], env=self.env,
                                stdin=subprocess.DEVNULL, restore_signals=True, **kw)

    def done(self):
        return os.path.exists(os.path.join(self.t, "done"))

    WORK = 'echo one; echo err >&2; sleep 0.4; for i in 1 2 3 4 5 6; do echo "line $i"; echo "err $i" >&2; /bin/echo "child $i"; sleep 0.05; done; : >"$DIR/done"; exit 7\n'

    def test_the_reader_is_gone(self):
        for err in (subprocess.STDOUT, subprocess.PIPE):
            p = self.start("trap relay_done EXIT; keep_output\n" + self.WORK, stderr=err)
            self.assertEqual(p.stdout.readline(), b"one\n")
            p.stdout.close()
            if p.stderr:
                p.stderr.close()
            self.assertEqual((p.wait(timeout=20), self.done()), (7, True))
            os.unlink(os.path.join(self.t, "done"))
        p = self.start(self.WORK, stderr=subprocess.STDOUT)                    # прибор: без неё — убит
        p.stdout.readline()
        p.stdout.close()
        self.assertEqual((p.wait(timeout=20), self.done()), (-signal.SIGPIPE, False))

    def test_everything_is_read_in_order(self):
        """Читатель на месте: всё дошло, порядок и код прежние, а то, что вызвавший печатает следом, — после последней строки."""
        t0 = time.monotonic()
        for _ in range(12):
            r = subprocess.run(["bash", "--norc", "-c", 'bash --norc -uc "$0" 2>&1; echo "after $?"', f'{self.HEAD}trap relay_done EXIT; keep_output\n'
                                'for i in 1 2 3; do echo "out $i"; echo "err $i" >&2; done; exit 3'], env=self.env, capture_output=True, text=True, timeout=20)
            self.assertEqual(r.stdout, "out 1\nerr 1\nout 2\nerr 2\nout 3\nerr 3\nafter 3\n")
        self.assertLess(time.monotonic() - t0, 12)                     # и не ждёт своего срока (две секунды) каждый раз

    def test_ctrl_c_does_not_take_it_away(self):
        """Ctrl+C при `| tee` приходит всем: docker его понял и вышел, установщик идёт дальше — и следующая строка его не убивает."""
        p = self.start("trap relay_done EXIT; keep_output; trap : INT TERM; echo one; for i in 1 2 3 4 5 6 7 8; do /bin/sleep 0.2; done; "
                       'echo two; : >"$DIR/done"\n', stderr=subprocess.STDOUT, start_new_session=True)
        self.assertEqual(p.stdout.readline(), b"one\n")
        for s in (signal.SIGINT, signal.SIGTERM):
            os.killpg(p.pid, s)
        out = p.communicate(timeout=20)[0]                                      # перед «two» bash сам может написать «Terminated» о своём sleep
        self.assertEqual((out[-4:], self.done()), (b"two\n", True))

    def test_two_streams_stay_two(self):
        p = self.start('trap relay_done EXIT; keep_output; echo out; echo err >&2\n', stderr=subprocess.PIPE)
        self.assertEqual(p.communicate(timeout=20), (b"out\n", b"err\n"))

    def test_a_question_is_seen_at_once(self):
        """Вопрос без перевода строки (порт 80): при `| tee` в терминале человек его видит, а не ждёт молча."""
        p = self.start("keep_output; printf 'Add it automatically? [Y/n]: '; sleep 5\n")
        fcntl.fcntl(p.stdout, fcntl.F_SETFL, os.O_NONBLOCK)
        got, end = b"", time.monotonic() + 3
        while time.monotonic() < end and not got:
            got = p.stdout.read() or b""
            time.sleep(0.05)
        p.kill()
        p.stdout.close()
        p.wait()
        self.assertEqual(got, b"Add it automatically? [Y/n]: ")

    def test_a_file_has_no_go_between(self):
        """Обновление кнопкой пишет в файл и сразу дописывает «exit=код»: посредник путал бы порядок (Я8а.08, дополнение)."""
        path = os.path.join(self.t, "update.log")
        with open(path, "ab") as f:
            p = self.start('keep_output; echo "RELAY=[$RELAY]"; echo err >&2\n', stdout=f, stderr=subprocess.STDOUT)
            p.wait(timeout=20)
        self.assertEqual(read(path), "RELAY=[]\nerr\n")

    def test_the_lock_is_not_held_by_it(self):
        """Установщик кончился, а посредник жив (вывод держит чужая программа): замок свободен — следующая команда идёт."""
        lock = os.path.join(self.t, "lock")
        p = self.start(f'exec 9>>"{lock}"; flock -n 9; keep_output; sleep 8 9>&- & echo ok\n')
        self.assertEqual(p.stdout.readline(), b"ok\n")
        p.wait(timeout=20)
        with open(lock, "a") as f:
            for left in range(60, -1, -1):                                 # фоновый sleep закрывает свою копию не в тот же миг
                try:
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    self.assertTrue(left, "замок держит посредник")
                    time.sleep(0.05)
        p.stdout.close()

    def test_wherever_a_hangup_is_ignored(self):
        """Там же, где после последнего вопроса глушится обрыв связи: установка, удаление, откат — и больше этот сигнал никто не включает."""
        self.assertEqual(len(re.findall(r"^ *trap '' HUP\n *keep_output\n", SH, re.M)), 3)
        for fn in ("leave_router", "uninstall"):
            self.assertRegex(sh_fn(fn), r"(?m)^ *trap '' HUP\n *keep_output\n")
        self.assertEqual([x for x in re.findall(r"\btrap [^\n;]*HUP", SH) if not x.startswith("trap '' HUP")], [])
        ends = re.findall(r"^.*trap [^\n]*\bEXIT\b.*$", SH[SH.index('\nif [ "$UNINSTALL" = 1 ]'):], re.M)
        self.assertEqual(len(ends), 2)
        for x in ends:
            self.assertIn("relay_done", x)


# ============================================================================ удаление
class UninstallTest(only(rm.UninstallFlowTest, "_U")):
    """Я8а.22: «Yes» с телефона. Я8а.33: команда awg-router уходит последней — иначе оборванное удаление нечем доделать."""

    def go(self, answers, pre=""):
        self.helper = self.touch("usr", "local", "bin", "awg-router")
        flow, real = self.run_sh, "/usr/local/bin/awg-router"
        self.run_sh = lambda body, **env: flow(pre + re.sub(rf"(?<!\w){real}(?![\w-])", self.helper, body), **env)
        self.addCleanup(self.__dict__.pop, "run_sh", None)
        return self.flow(answers)

    def test_yes_from_a_phone(self):
        for said, goes in (("Yes", True), ("YES", True), ("yes", True), ("y", False), ("", False), ("Yess", False), ("no", False)):
            r, log = self.go(f"{said},1,1")
            self.assertEqual("DIE Cancelled: nothing was changed." not in r.stdout, goes, (said, r.stdout))
            self.assertEqual(os.path.exists(self.helper), not goes)
            self.__dict__.pop("run_sh")

    def test_cut_while_the_module_goes(self):
        """Питание пропало, пока apt снимает модуль ядра (самый долгий шаг): команда на месте, та же ещё раз доводит до конца."""
        r, log = self.go("yes,2,2", pre='apt-get() { case "$*" in *remove*) kill -9 $$ ;; esac; }\n')
        self.assertEqual(r.returncode, -signal.SIGKILL, r.stdout)
        self.assertTrue(os.path.exists(self.helper))
        self.assertTrue(os.path.exists(os.path.join(self.panel, ".env")))
        self.__dict__.pop("run_sh")
        self.S = self.now()
        r, log = self.go("yes,2,2")
        self.assertIn("rc=0", r.stdout, r.stdout + r.stderr)
        self.assertFalse(os.path.exists(self.helper))
        self.assertFalse(os.path.exists(self.panel))

    def test_gone_also_when_something_stays(self):
        for answers in ("yes,1", "yes,2,1"):                       # сервер оставлен; настройки оставлены
            r, _ = self.go(answers)
            self.assertIn("rc=0", r.stdout)
            self.assertFalse(os.path.exists(self.helper), answers)
            self.assertTrue(os.path.exists(os.path.join(self.panel, ".env")))
            self.__dict__.pop("run_sh")


# ============================================================================ команда awg-router
class HelperTest(only(ch4.HelperTest, "_H")):
    """Я8а.05: показан пароль, который панель не приняла. Я8а.26: вторая команда посреди обновления. Я8а.03: «выключено» не от root."""

    ENV = "# x\nPANEL_PASSWORD=a/b&c\nPANEL_PORT=4821\n"

    def setUp(self):
        super().setUp()
        self.make()
        self.path = os.path.join(self.t, "bin")
        for name, body in (("docker", 'echo "docker $*" >>"$T/log"\n'
                            'case "$1" in version) case "${DOCKER:-}" in hung) exec /bin/sleep 60 ;; down) echo "Cannot connect to the Docker daemon" >&2; exit 1 ;; not) echo "permission denied while trying to connect" >&2; exit 1 ;; esac ;;\n'
                            '  compose) cp "$T/.env" "$T/env.up" 2>/dev/null; [ -z "${HOLD:-}" ] || { flock -n "$AWGR_LOCK" true && echo FREE >>"$T/log"; tr "\\0" " " <"/proc/$(cat "$AWGR_LOCK")/cmdline" >>"$T/log"; }\n'
                            '           [ -z "${UP:-}" ] || { echo "first"; echo "no space left on device" >&2; exit 1; } ;; esac'),
                           ("sleep", "exit 0"), ("id", 'echo "${WHO:-0}"')):
            write(os.path.join(self.path, name), f"#!/bin/bash\n{body}\n", 0o755)
        write(os.path.join(self.t, "install.sh"), 'echo "INFO $*"\n')
        write(os.path.join(self.t, ".env"), self.ENV, 0o600)
        self.own = os.path.join(self.t, "data", "panel_password.json")
        self.lock = os.path.join(self.t, "lock")
        write(self.own, "{}")
        write(os.path.join(self.t, "data", "totp.json"), "{}")

    def go(self, *args, **env):
        r = subprocess.run([self.bin, *args], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL,
                           env={"PATH": f"{self.path}:{os.environ['PATH']}", "T": self.t, "AWGR_LOCK": self.lock, "AWGR_DOCKER_WAIT": "1", **env})
        p = os.path.join(self.t, "log")
        log = read(p).splitlines() if os.path.exists(p) else []
        if log:
            os.unlink(p)
        return r, log

    def same(self):
        self.assertEqual(read(os.path.join(self.t, ".env")), self.ENV)
        self.assertEqual(os.stat(os.path.join(self.t, ".env")).st_mode & 0o777, 0o600)
        self.assertTrue(os.path.exists(self.own))
        self.assertFalse(os.path.exists(os.path.join(self.t, ".env.was")))

    def test_a_new_password(self):
        r, log = self.go("password")
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "INFO --info\n", ""))
        self.assertEqual(log, ["docker version", "docker compose up -d"])
        new = re.search(r"^PANEL_PASSWORD=([A-Za-z0-9]{16})$", read(os.path.join(self.t, ".env")), re.M)
        self.assertTrue(new)
        self.assertIn(new.group(0), read(os.path.join(self.t, "env.up")))             # панель сделана уже с ним
        self.assertEqual(sorted(x for x in os.listdir(self.t) if x.startswith(".env")), [".env"])
        self.assertFalse(os.path.exists(self.own))
        self.assertEqual(os.stat(os.path.join(self.t, ".env")).st_mode & 0o777, 0o600)

    def test_docker_does_not_make_it(self):
        """Прежний .env — назад до байта (в пароле человека бывают «/» и «&»), свой пароль в панели действует, код — отказ."""
        for env, why, log in (({"DOCKER": "down"}, r"^The password was not changed: Docker does not answer \(Cannot connect to the Docker daemon\)", 1),
                              ({"DOCKER": "hung"}, r"^The password was not changed: Docker does not answer\. Look at", 1),
                              ({"UP": "1"}, r"^The password was not changed: no space left on device$", 2)):
            r, calls = self.go("password", **env)
            self.assertEqual((r.returncode, r.stdout, len(calls)), (1, "", log), (env, r.stderr))
            self.assertRegex(r.stderr, why)
            self.same()

    def test_no_room_and_no_settings(self):
        write(os.path.join(self.path, "cp"), '#!/bin/bash\necho "cp: No space left on device" >&2; : >"${@: -1}"; exit 1\n', 0o755)
        r, log = self.go("password")
        self.assertEqual((r.returncode, r.stdout), (1, ""))
        self.assertIn("The password was not changed", r.stderr)
        self.same()
        os.unlink(os.path.join(self.path, "cp"))
        write(os.path.join(self.path, "sed"), "#!/bin/bash\nexit 4\n", 0o755)
        self.assertEqual(self.go("password")[0].returncode, 1)
        self.same()
        os.unlink(os.path.join(self.path, "sed"))
        os.unlink(os.path.join(self.t, ".env"))
        r, log = self.go("password")
        self.assertEqual((r.returncode, log, os.path.exists(os.path.join(self.t, ".env"))), (1, ["docker version"], False))

    def test_only_root(self):
        for c, f in (("password", ".env"), ("2fa-off", "data/totp.json")):
            r, log = self.go(c, WHO="1000")
            self.assertEqual((r.returncode, r.stdout, r.stderr, log), (1, "", f"Run as root: sudo awg-router {c}\n", []))
            self.assertTrue(os.path.exists(os.path.join(self.t, f)))
        self.same()
        r, _ = self.go("2fa-off")
        self.assertIn("Two-factor sign-in is off", r.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.t, "data", "totp.json")))
        self.assertEqual(self.go("logs", WHO="1000")[1][-1], "docker logs --tail 2000 awg-router")      # журнал — и группе docker
        for c in ("logs", "restart"):                                     # не из неё: дело не в Docker
            r, _ = self.go(c, WHO="1000", DOCKER="not")
            self.assertEqual((r.returncode, r.stderr), (1, f"Run as root: sudo awg-router {c}\n"))

    def test_docker_silent_is_said(self):
        for c in ("restart", "logs"):
            for how in ("hung", "down"):
                r, log = self.go(c, DOCKER=how)
                self.assertEqual((r.returncode, r.stdout, log), (1, "", ["docker version"]), (c, how))
                self.assertIn("Docker does not answer", r.stderr)
        self.assertEqual(self.go("restart")[1], ["docker version", "docker compose restart"])

    def hold(self, exe):
        """Замок держит другой процесс: настоящий установщик (bash) или посторонний демон."""
        body = 'exec 9>>"$0"; flock -n 9; echo $$ >"$0"; echo held; ' + ("read -r _" if exe == "bash" else "exec sleep 30")
        p = subprocess.Popen(["bash", "--norc", "-c", body, self.lock], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.assertEqual(p.stdout.readline(), b"held\n")
        self.addCleanup(lambda: (p.kill(), p.wait(), p.stdin.close(), p.stdout.close()))
        time.sleep(0.1)
        return p

    def test_while_an_update_runs(self):
        self.hold("bash")
        for c in ("password", "restart"):
            r, log = self.go(c)
            self.assertEqual((r.returncode, r.stdout, log), (1, "", ["docker version"]), c)
            self.assertIn("is running: nothing was changed", r.stderr)
        self.same()
        self.assertEqual(self.go("info")[0].stdout, "INFO --info\n")                   # посмотреть — можно всегда

    def test_the_lock_held_by_something_else(self):
        """Без systemd дескриптор замка держит запущенный установщиком dockerd: пароль сменить всё равно можно."""
        self.hold("daemon")
        self.assertEqual(self.go("password")[0].returncode, 0)

    def test_an_update_waits_for_it_too(self):
        """Пока команда меняет контейнер, замок за ней и номер в нём её: обновление ответит «another … is running»."""
        for c in ("password", "restart"):
            _, log = self.go(c, HOLD="1")
            self.assertNotIn("FREE", log)
            self.assertIn(f"{self.bin} {c}", log[-1])                                   # номер в замке — этой самой команды
        fn = sh_fn("install_lock")
        self.hold("bash")
        r = subprocess.run(["bash", "--norc", "-uc", f'INSTALL_LOCK="{self.lock}"\n{fn}install_lock; echo WENT\n'], capture_output=True, text=True, timeout=20)
        self.assertEqual((r.returncode, r.stdout), (1, ""))

    def test_no_lock_to_take(self):
        self.assertEqual(self.go("password", AWGR_LOCK="/nonexistent/lock")[0].returncode, 0)


# ============================================================================ числа в .env
class ConfigTest(unittest.TestCase):
    """Я8б.14: одно неверное число — и панель не запускалась вовсе, а RECONCILE_INTERVAL=0 занимал ядро целиком."""

    NUMS = {"PANEL_PORT": 8080, "ACME_HTTP_PORT": 80, "SNI_PROXY_PORT": 10443, "RECONCILE_INTERVAL": 10, "AWG_INIT_PORT": 0}

    def load(self, **env):
        names = [*self.NUMS, "EXIT_ENGINE", "AWG_MODE", "TLS_MODE", "PANEL_BASE_PATH", "HOST_ROOT", "DRY_RUN"]
        r = subprocess.run([sys.executable, "-c", f"import json; from app import config; print(json.dumps({{n: getattr(config, n) for n in {names}}}))"],
                           cwd=ROOT, env={"PATH": os.environ["PATH"], **env}, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout), r.stderr                      # вывод модуля (его читает установщик) — без лишних строк

    def test_wrong_is_the_default_and_said(self):
        for bad in ("auto", "70000000000", "-5", "10s", "8 0", "0x50", "٣"):
            got, said = self.load(**dict.fromkeys(self.NUMS, bad))
            self.assertEqual({n: got[n] for n in self.NUMS}, self.NUMS, bad)
            for n in self.NUMS:
                self.assertIn(f"{n}={bad!r} in .env is not valid: {self.NUMS[n]} is used", said)
        got, said = self.load(PANEL_PORT="0", ACME_HTTP_PORT="65536", SNI_PROXY_PORT="0", RECONCILE_INTERVAL="0")
        self.assertEqual({n: got[n] for n in self.NUMS}, self.NUMS)
        self.assertEqual(said.count("is not valid"), 4)

    def test_empty_is_not_set(self):
        for v in ("", "  "):
            got, said = self.load(**dict.fromkeys([*self.NUMS, "EXIT_ENGINE"], v))
            self.assertEqual(({n: got[n] for n in self.NUMS}, got["EXIT_ENGINE"], said), (self.NUMS, "auto", ""))

    def test_right_ones_are_taken(self):
        want = {"PANEL_PORT": 65535, "ACME_HTTP_PORT": 8081, "SNI_PROXY_PORT": 1, "RECONCILE_INTERVAL": 1, "AWG_INIT_PORT": 5555}
        got, said = self.load(**{n: f" {v} " for n, v in want.items()})
        self.assertEqual(({n: got[n] for n in want}, said), (want, ""))
        self.assertEqual(self.load(RECONCILE_INTERVAL="86400")[0]["RECONCILE_INTERVAL"], 86400)
        self.assertEqual(self.load(AWG_INIT_PORT="0")[1], "")                     # «сервера не создавать» — не ошибка

    def test_the_engine_of_the_exits(self):
        for v, want in (("go", "go"), ("Kernel", "kernel"), ("auto", "auto")):
            got, said = self.load(EXIT_ENGINE=v)
            self.assertEqual((got["EXIT_ENGINE"], said), (want, ""))
        got, said = self.load(EXIT_ENGINE="amneziawg")
        self.assertEqual(got["EXIT_ENGINE"], "auto")
        self.assertIn("EXIT_ENGINE='amneziawg' in .env is not valid: auto is used", said)

    def test_what_else_comes_from_env(self):
        """Сторож: эти строки не держал ни один тест (поломки проверки Я у того же файла)."""
        got, _ = self.load(AWG_MODE="Host", TLS_MODE="letsencrypt", PANEL_BASE_PATH="/abc/")
        self.assertEqual([got[n] for n in ("AWG_MODE", "TLS_MODE", "PANEL_BASE_PATH", "HOST_ROOT", "DRY_RUN")],
                         ["host", "letsencrypt", "/abc", "/proc/1/root", False])
        got, _ = self.load(DRY_RUN="1")
        self.assertEqual([got[n] for n in ("AWG_MODE", "TLS_MODE", "PANEL_BASE_PATH", "HOST_ROOT", "DRY_RUN")], ["auto", "off", "", "", True])
        self.assertFalse(self.load(DRY_RUN="0")[0]["DRY_RUN"])


# ============================================================================ откат, который не состоялся
class LeaveRefusedTest(unittest.TestCase):
    """Я13а.09: режим хоста, Docker не отдал вход SOCKS5 — «ничего не откачено», а выключенный человеком AmneziaWG уже включён."""

    def go(self, argv=(), mode="host", gone=None, present=True, wg_gone=None):
        keep_hup(self)
        self.did = did = []

        def step(name, back=None, fail=None):
            def f(*a, **kw):
                did.append(name)
                if fail:
                    raise fail
                return [] if back is None else back
            return f
        out = io.StringIO()
        with contextlib.ExitStack() as es:
            for where, name, fn in ((wginput, "remove_host", step("wg service", fail=wg_gone)), (system, "awg_on_left", step("AmneziaWG on")),
                                    (leave, "_awg_setting_on", step("switch on")), (leave, "dns_moved", step("dns")), (leave, "rev_drop", step("reverse exits")),
                                    (inaddr, "drop", step("own ports")), (socksbox, "host_down", step("cable")), (socksbox, "remove", step("socks", ["gone"], gone)),
                                    (wginput, "remove", step("wg input")), (routernet, "dismantle", step("router"))):
                es.enter_context(mock.patch.object(where, name, side_effect=fn))
            es.enter_context(mock.patch("app.engine.sox.leave_host", side_effect=step("exits")))
            es.enter_context(mock.patch.object(wginput, "host_present", return_value=True))
            es.enter_context(mock.patch.object(system, "awg_off_load", return_value={"mode": "host"}))
            es.enter_context(mock.patch.object(system, "find_amnezia_any", return_value=None))
            es.enter_context(mock.patch.object(system, "start_app_left", return_value=[]))
            es.enter_context(mock.patch.object(routernet, "present", return_value=present))
            es.enter_context(mock.patch.object(config, "AWG_MODE", mode))
            es.enter_context(contextlib.redirect_stdout(out))
            rc = leave.main(list(argv))
        return rc, out.getvalue()

    def test_nothing_is_touched(self):
        for why in (system.SysError("Docker API: HTTP 500"), OSError("no answer"), subprocess.TimeoutExpired("x", 30)):
            rc, out = self.go(gone=why)
            self.assertEqual((rc, self.did), (1, ["socks"]), out)
            self.assertIn(f"The SOCKS5 input ({config.SOCKS_NAME}) can't be removed: ", out)
            self.assertIn("Nothing was rolled back", out)

    def test_done_in_this_order(self):
        rc, out = self.go()
        self.assertEqual(out.splitlines()[0], "gone")                   # что убрано — сказано
        self.assertEqual((rc, self.did), (0, ["socks", "wg service", "AmneziaWG on", "switch on", "dns", "reverse exits", "own ports", "cable", "exits",
                                              "wg input", "router"]))

    def test_nothing_of_it_in_docker(self):
        """От 1.27.0 в Docker ничего нет: его не спрашивают, а выключенный AmneziaWG включается — в 1.26.0 выключателя нет."""
        rc, out = self.go(present=False)
        self.assertEqual(rc, 0)
        self.assertNotIn("socks", self.did)
        self.assertIn("AmneziaWG on", self.did)

    def test_the_other_ways_as_before(self):
        """Контейнер и переход в режим хоста: вход — в своей очереди, один раз; --free его отказ не останавливает."""
        rc, _ = self.go(mode="container")
        self.assertEqual((rc, self.did.count("socks")), (0, 1))
        self.assertGreater(self.did.index("socks"), self.did.index("own ports"))
        rc, out = self.go(mode="container", gone=system.SysError("x"))
        self.assertEqual((rc, "router" in self.did), (1, False))
        rc, out = self.go(["--free"], gone=system.SysError("x"))
        self.assertEqual((rc, self.did[-2:]), (0, ["wg input", "router"]))
        self.assertNotIn("Nothing was rolled back", out)

    def test_the_service_that_stays(self):
        rc, out = self.go(wg_gone=system.SysError("x"))
        self.assertEqual((rc, self.did), (1, ["socks", "wg service"]))


if __name__ == "__main__":
    unittest.main()

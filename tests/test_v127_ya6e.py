"""Исправления Я, чат 6д: образ и сборка выпуска.

- Я13б.08 — сторожа выпуска держат дело, а не слова: у каждого задания своё `if:` и `needs:`, шаг с проверкой краснеет вместе с ней, черновик
  остаётся черновиком (сам шаг черновика — tests/test_v127_sh1.py, DraftStepTest);
- Я13а.06 — тесты с кодом прошлого выпуска названы в net-tests.yml все, и выпуск назван прямо;
- Я13б.28 — новая установка готового архива держит черновик (release.yml, задание fresh; tests/e2e/restart.sh, E2E_SRC);
- Я8а.38 — уборка после проверки (tests/e2e/cleanup.sh) снимает всё, что ставит панель, по образцу имени;
- Я8а.14 — wg не лежит в /usr/bin: там его ограничивает AppArmor Ubuntu 26.04;
- Я12.03 — очереди amneziawg-go короче, и сборка без этого не проходит;
- Я13а.08 — связь входов и маршрутизатора обходит подсети всех трёх серверов."""
import ast
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from app import linkup, routernet, socksbox, system, wginput
from tests import test_v127_router as tr
from tests.test_v127_ch4b import read, write
from tests.test_v127_oneimage import final_stage

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def rd(path: str) -> str:
    with open(path, encoding="utf-8") as f:
        return f.read()


WF = {n: read(".github", "workflows", f"{n}.yml") for n in ("release", "net-tests", "e2e")}


# ======================================================================= файлы workflow (PyYAML в тестах нет)
def jobs(wf: str) -> dict[str, str]:
    """Задания файла: имя → его текст."""
    body = WF[wf][WF[wf].index("\njobs:\n") + 7:]
    return {m[1]: m[0] for m in re.finditer(r"(?ms)^  ([\w-]+):\n.*?(?=^  \S|\Z)", body)}


def head(job: str) -> dict[str, str]:
    """Ключи самого задания в одну строку (if, needs, continue-on-error …), без комментариев."""
    return {m[1]: re.sub(r"\s+# .*", "", m[2]) for m in re.finditer(r"(?m)^    ([\w-]+): (\S.*)$", job.split("\n    steps:\n")[0])}


def steps(job: str) -> list[dict[str, str]]:
    """Шаги задания: ключи в одну строку и run — текст команды, как его получит оболочка."""
    if "\n    steps:\n" not in job:
        return []
    out = []
    for raw in re.split(r"(?m)^      - ", job.split("\n    steps:\n")[1])[1:]:
        raw = "        " + raw
        d = {m[1]: re.sub(r"\s+# .*", "", m[2]) for m in re.finditer(r"(?m)^        ([\w-]+): (\S.*)$", raw)}
        m = re.search(r"(?m)^        run: (\||>-)\n((?:          .*\n|\s*\n)*)", raw + "\n")      # до строки с меньшим отступом: ключ или комментарий
        if m:
            lines = [x[10:] for x in m[2].split("\n")]
            d["run"] = "\n".join(lines) if m[1] == "|" else " ".join(x.strip() for x in lines if x.strip())
        out.append(d)
    return out


def every():
    for wf in WF:
        for name, job in jobs(wf).items():
            for s in steps(job):
                yield wf, name, s


NOT_RELEASED = "github.event_name != 'release' && needs.draft.outputs.state != 'published'"


class WhenTest(unittest.TestCase):
    """Кто кого ждёт и когда идёт — целиком, а не «есть ли слово»: `if: always() && …` у черновика пропускал и красные проверки."""

    JOBS = {      # if, needs, continue-on-error
        "release": {
            "net": ("github.event_name != 'release'", None, None),
            "draft": ("github.event_name != 'release'", "net", None),
            "try": (NOT_RELEASED, "draft", None),
            "fresh": (NOT_RELEASED, "draft", None),
            "ready": (NOT_RELEASED, "[draft, try, fresh]", None),
            "sbom": (NOT_RELEASED, "draft", "true"),
            "sbom-sign": ("${{ !cancelled() && github.event_name != 'release' && needs.sbom.outputs.ok == '1' && needs.ready.outputs.made == '1' }}",
                          "[draft, sbom, ready]", "true"),
            "published": ("github.event_name == 'release'", None, None)},
        "net-tests": {"lint": (None,) * 3, "net": (None,) * 3, "veth": (None,) * 3, "host": (None,) * 3, "kernel": (None, None, "true")},
    }

    def test_jobs(self):
        for wf, want in self.JOBS.items():
            got = {n: tuple(head(j).get(k) for k in ("if", "needs", "continue-on-error")) for n, j in jobs(wf).items()}
            self.assertEqual(got, want, wf)

    def test_steps(self):
        """Своё условие — только из этих, а красный не держит лишь то, что и не должно: подпись и интернет машины GitHub."""
        fine = {"steps.v.outputs.state != 'published'", "steps.v.outputs.state != 'published' || inputs.check", "always()", "${{ !cancelled() }}", "failure()"}
        soft = {"Attest the panel image (provenance)", "Attest the archive (provenance)", "Exit check against the real internet (probe.py)"}
        for wf, job, s in every():
            at = (wf, job, s.get("name"))
            if "if" in s and job != "kernel":                   # kernel выпуск не держит (JOBS)
                self.assertIn(s["if"], fine, at)
                if s["if"] == "failure()":
                    self.assertIn(s.get("name"), ("Logs", "Service logs"), at)
            if "continue-on-error" in s and job != "kernel":
                self.assertIn(s.get("name"), soft, at)
        for s in steps(jobs("release")["draft"])[:4]:          # код, Python, тесты, версия: без условий
            self.assertNotIn("if", s)

    def test_nothing_is_forgiven(self):
        """«|| true» в команде шага — только у того, что и не проверка."""
        fine = ("sudo modprobe -r macvlan || true", "sudo journalctl -u ", "sudo cat /tmp/awgr-host-", "gh release delete-asset ")
        for wf, job, s in every():
            if job == "kernel":
                continue
            for line in s.get("run", "").split("\n"):
                if re.search(r"\|\|\s*(true|:)(\s|;|$)|;\s*true\s*$|\bset \+e\b|(?<!&)&\s*$", line):
                    self.assertTrue(line.strip().startswith(fine), (wf, job, s.get("name"), line))


# ------------------------------------------------- шаг краснеет вместе со своей проверкой
FAKE = """#!/bin/bash
n=${0##*/}
echo "$n $*" >>"$T/log"
[ "$n" != docker ] || [ "$1" != run ] || printf '%s' "$SAYS"
case "$n $*" in
  "python -c "*) ;;
  "$FAILS "*) exit 1 ;;
esac
exit 0
"""


class RedStepTest(unittest.TestCase):
    """Команда шага исполняется как есть (`bash -e`, как на GitHub), вместо программ — подделки: отказала проверка — отказал и шаг."""

    def go(self, s, fails="nothing", says="", **env):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        for n in ("sudo", "python", "python3", "ruff", "npx", "node", "git", "docker", "tar", "sha256sum"):
            write(os.path.join(tmp, "bin", n), FAKE, 0o755)
        os.symlink(os.path.join(ROOT, "app"), os.path.join(tmp, "app"))
        os.symlink(os.path.join(ROOT, "Dockerfile"), os.path.join(tmp, "Dockerfile"))
        write(os.path.join(tmp, "log"), "")
        for n in ("unit.log", "prev.log", "doh.log"):
            write(os.path.join(tmp, n), says if n == "prev.log" else "OK\n")
        run = re.sub(r"\$\{\{.*?\}\}", "x", s["run"])
        r = subprocess.run(["bash", "-e", "-c", run], cwd=tmp, capture_output=True, text=True, timeout=60, env={
            "PATH": os.path.join(tmp, "bin") + ":/usr/bin:/bin", "T": tmp, "RUNNER_TEMP": tmp, "GITHUB_OUTPUT": os.path.join(tmp, "out"),
            "FAILS": fails, "SAYS": says, "HOME": tmp, **env})
        with open(os.path.join(tmp, "log"), encoding="utf-8") as f:
            return r.returncode, f.read(), r.stdout + r.stderr

    def red(self, wf, job, s, *programs):
        rc, log, said = self.go(s)
        self.assertEqual(rc, 0, (wf, job, s.get("name"), said))
        for p in programs:
            self.assertIn(f"{p} ", log, (wf, job, s.get("name")))
            self.assertNotEqual(self.go(s, p)[0], 0, (wf, job, s.get("name"), f"{p} отказал, а шаг зелёный"))

    def test_every_script_of_ours(self):
        """Все шаги, где идут свои проверки (tests/…), и сами проверки все на месте."""
        ran, soft = {}, ("Exit check against the real internet (probe.py)",)
        for wf, job, s in every():
            if "sudo " in s.get("run", "") and re.search(r"\btests[/.]", s["run"]) and s.get("name") not in soft:
                self.red(wf, job, s, "sudo")
                ran.setdefault(wf, set()).update(re.findall(r"tests/((?:e2e/)?\w+\.(?:py|sh))", s["run"]))
        self.assertEqual(ran["release"], {"e2e/upgrade.sh", "e2e/restart.sh"})
        self.assertEqual(ran["e2e"], {"e2e/upgrade.sh", "e2e/restart.sh"})
        e2e = {f for f in os.listdir(os.path.join(ROOT, "tests")) if f.endswith("_e2e.py")} - {"addrs_docker_e2e.py"}     # тот — руками
        self.assertLessEqual(e2e, ran["net-tests"])

    def test_the_archive_is_the_one_that_was_built(self):
        for job in ("try", "fresh"):
            s = next(x for x in steps(jobs("release")[job]) if "sudo" in x.get("run", ""))
            self.red("release", job, s, "sha256sum", "sudo")
            rc, log, _ = self.go(s)
            self.assertIn("sha256sum -c awg-router.tar.gz.sha256", log)
            self.assertRegex(log, r"sudo .*file://\S+/awg-router\.tar\.gz")

    def test_lint(self):
        by = {s.get("name"): s for s in steps(jobs("net-tests")["lint"])}
        self.red("net-tests", "lint", by["Python (ruff)"], "ruff")
        self.red("net-tests", "lint", by["Interface scripts (eslint)"], "npx")
        self.red("net-tests", "lint", by["Unit tests (the image's Python)"], "python")
        self.red("net-tests", "lint", by["The previous release reads this version's backup and state"], "git", "python")
        self.red("net-tests", "lint", by["DoH over HTTP/2 and HTTP/3 (the panel image's OpenSSL)"], "docker")
        s = by["No unclosed files or sockets"]
        self.assertEqual(self.go(s)[0], 0)
        self.assertEqual(self.go(s, says="x.py:1: ResourceWarning: unclosed file\n")[0], 1)
        self.red("release", "draft", next(x for x in steps(jobs("release")["draft"]) if x.get("name") == "Tests"), "python3")

    @unittest.skipUnless(shutil.which("jq"), "needs jq")
    def test_the_list_maker_gets_nothing_of_ours(self):
        """syft — чужая программа: вся её команда, а не «нет ли слова в первой строке» — docker.sock можно было дать второй."""
        s = next(x for x in steps(jobs("release")["sbom"]) if "docker run" in x.get("run", ""))
        d = "sha256:" + "a" * 64
        rc, log, said = self.go(s, says='{"spdxVersion": "SPDX-2.3", "packages": [1]}', REPO="ghcr.io/o/r", PANEL=d, SYFT="syft@x")
        self.assertEqual(rc, 0, said)
        self.assertEqual(log.splitlines(), [f"docker run --rm --cap-drop ALL --security-opt no-new-privileges syft@x scan registry:ghcr.io/o/r@{d} -o spdx-json -q"])
        for says in ("", "{}", '{"spdxVersion": "SPDX-2.3", "packages": []}'):
            self.assertNotEqual(self.go(s, says=says, REPO="ghcr.io/o/r", PANEL=d, SYFT="x")[0], 0, says)


class PublishedStepTest(unittest.TestCase):
    """Опубликовали: архив черновика (с готовым образом) цел, свой прикладывается, только если его нет (#8) — сам шаг, а не его фильтр."""

    def go(self, have):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        for n, body in (("gh", 'echo "gh $*" >>"$T/log"; [ "$2" != view ] || echo "$HAVE"'), ("git", 'echo "git $*" >>"$T/log"; echo x >awg-router.tar.gz')):
            write(os.path.join(tmp, "bin", n), "#!/bin/bash\n" + body + "\n", 0o755)
        s = next(x for x in steps(jobs("release")["published"]) if x.get("name") == "Attach the archive if it is missing")
        r = subprocess.run(["bash", "-e", "-c", s["run"]], cwd=tmp, capture_output=True, text=True, timeout=30,
                           env={"PATH": os.path.join(tmp, "bin") + ":/usr/bin:/bin", "T": tmp, "HAVE": have, "TAG": "v1.27.0", "ASSETS_PRESENT": "x"})
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(tmp, "log"), encoding="utf-8") as f:
            return f.read().splitlines()

    def test_there(self):
        self.assertEqual(self.go("true"), ["gh release view v1.27.0 --json assets --jq x"])

    def test_not_there(self):
        self.assertEqual(self.go("false")[1:], ["git archive --format=tar.gz --prefix=awg-router/ -o awg-router.tar.gz HEAD",
                                                "gh release upload v1.27.0 awg-router.tar.gz awg-router.tar.gz.sha256 --clobber"])


class RealClientTest(unittest.TestCase):
    """upgrade.sh: «клиент ходит», «Блокировать» его останавливает, мимо выхода — ни разу. Функции — как есть, вместо сети — подделки."""

    UP = read("tests", "e2e", "upgrade.sh")

    def go(self, body, **env):
        fns = "".join(self.UP[(a := self.UP.index(f"\n{n}() {{")):self.UP.index("\n}", a) + 2] for n in ("vpn_check", "through"))
        head = """fail() { echo "FAIL $1"; exit 1; }; ok() { echo "ok $1"; }; sleep() { :; }; ip() { :; }; exit_check() { echo EXITS; }
n=0; mode=direct; BACK=1; REVEXIT=""; CLI=c; CLIW=w
api() { case "$3" in *block*) mode=block ;; *up:*) mode=exit ;; *) mode=direct ;; esac; }
site() { case "$mode:$DEAD:$LEAK" in direct:1:*|block:*:) return 1 ;; esac; }
who() { n=$((n + 1)); echo $n >/dev/null; [ "$mode" = exit ] || return 0; echo "site from $SEES"; }
"""
        return subprocess.run(["bash", "-uo", "pipefail", "-c", head + fns + "\n" + body], capture_output=True, text=True, timeout=60,
                              env={"PATH": "/usr/bin:/bin", "DEAD": "", "LEAK": "", "SEES": "1.2.3.4", **env}).stdout

    def test_client(self):
        self.assertIn("EXITS", self.go('vpn_check "after x"'))
        self.assertIn("FAIL after x: the client doesn't get through the VPN", self.go('vpn_check "after x"', DEAD="1"))
        self.assertIn("FAIL after x: Block is set in the panel, and the client still gets to the site", self.go('vpn_check "after x"', LEAK="1"))

    def test_exit(self):
        self.assertIn("ok after x: through the SOCKS5 exit", self.go('through "after x" SOCKS5 id 1.2.3.4'))
        self.assertIn("FAIL after x: the client doesn't get through the SOCKS5 exit", self.go('through "after x" SOCKS5 id 1.2.3.4', SEES="5.6.7.8"))


# ======================================================================= код прошлого выпуска (Я13а.06)
def needs_previous() -> set[str]:
    """Классы тестов, которым нужен код прошлого выпуска (AWGR_PREV_SRC): сами читают переменную или имя модуля, взятое из неё."""
    out = set()
    for f in sorted(os.listdir(os.path.join(ROOT, "tests"))):
        if not f.startswith("test_") or f == os.path.basename(__file__):
            continue
        text = read("tests", f)
        if "AWGR_PREV_SRC" not in text:
            continue
        tree = ast.parse(text)

        def asks(node, names=()):
            return any(isinstance(x, ast.Call) and any(isinstance(a, ast.Constant) and a.value == "AWGR_PREV_SRC" for a in x.args)
                       or isinstance(x, ast.Name) and x.id in names for x in ast.walk(node))
        names = {t.id for n in tree.body if isinstance(n, ast.Assign) and asks(n) for t in n.targets if isinstance(t, ast.Name)}
        out |= {f"tests.{f[:-3]}.{n.name}" for n in tree.body if isinstance(n, ast.ClassDef) and asks(n, names)}
    return out


class PreviousReleaseStepTest(unittest.TestCase):
    """Без этого кода такие тесты пропускаются молча — на GitHub их держит только список шага. Три класса в нём не было, а сам выпуск брался
    «последний, кроме этого»: после 1.27.0 шаг краснел бы сам, и срочную 1.27.1 было бы не собрать."""

    def setUp(self):
        self.run = next(s for s in steps(jobs("net-tests")["lint"]) if s.get("name", "").startswith("The previous release"))["run"]

    def test_all_of_them(self):
        want = needs_previous()
        self.assertGreaterEqual(len(want), 11)
        self.assertEqual(set(re.findall(r"tests\.\w+\.\w+", self.run)), want)
        self.assertIn("AWGR_TEST_PREV=1", self.run)                       # пропуск — ошибка

    def test_the_release_they_are_written_for(self):
        self.assertEqual(re.findall(r"\bprev=(\S+)", self.run), ["v1.26.0"])
        self.assertNotIn("ls-remote", self.run)


# ======================================================================= новая установка до выпуска (Я13б.28)
class FreshInstallTest(unittest.TestCase):
    SH = read("tests", "e2e", "restart.sh")

    def test_everywhere(self):
        f = jobs("release")["fresh"]
        self.assertIn("\n        os: [ubuntu-24.04, ubuntu-24.04-arm, ubuntu-26.04]\n        how: [container, host, onecore]\n", f)
        self.assertIn("\n        os: [ubuntu-24.04, ubuntu-24.04-arm, ubuntu-26.04]\n        mode: [container, host]\n", jobs("release")["try"])
        s = next(x for x in steps(f) if "restart.sh" in x.get("run", ""))
        self.assertIn('E2E_MODE="$MODE" E2E_ONE="$ONE" E2E_SRC="file://$PWD/awg-router.tar.gz"', s["run"])
        self.assertIn("\n          MODE: ${{ matrix.how == 'host' && 'host' || 'container' }}\n          ONE: ${{ matrix.how == 'onecore' && '1' || '0' }}\n", f)
        for job in ("next", "restart"):
            self.assertIn("\n        os: [ubuntu-24.04, ubuntu-26.04]\n", jobs("e2e")[job], job)

    def test_what_installs_it_starts_the_check(self):
        """Правка того, чем ставится новый сервер, запускает проверку сама (e2e.yml, next)."""
        paths = re.search(r"(?s)\n    paths: \[(.*?)\]", WF["e2e"])[1]
        for p in ("install.sh", "Dockerfile", '"awg-server/*.sh"', "app/system.py", "app/store.py", "app/routernet.py", "app/wginput.py", "app/socksbox.py",
                  "app/revexit.py", '"tests/e2e/**"'):
            self.assertIn(p, re.split(r",\s*", paths), p)
            self.assertTrue(os.path.exists(os.path.join(ROOT, p.strip('"').split("*")[0])), p)

    def piece(self, archive="", images=True, **env):
        """Установка в restart.sh — кусок как есть; установщик — подделка, которая пишет, как её позвали."""
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        d, logs, src = (os.path.join(tmp, x) for x in ("panel", "logs", "src"))
        os.makedirs(logs)
        write(os.path.join(src, "install.sh"), 'echo "url=${AWGR_SRC_URL:-} from=[${BASH_SOURCE[0]:-}] at=$PWD mode=$AWGR_INSTALL access=$AWGR_ACCESS"\n'
              f'mkdir -p "{d}"; echo "{env.get("SAYS", "")}"; exit {env.get("RC", 0)}\n' + "# он длиннее канала и до конца не дочитан: скачанный install.sh встаёт на его место\n" * 2000)
        if archive:
            write(os.path.join(tmp, "a", "awg-router", "install.sh"), "x")
            if images:
                write(os.path.join(tmp, "a", "awg-router", "IMAGES"), "PANEL_IMAGE=ghcr.io/o/r@sha256:abc\n")
            subprocess.run(["tar", "-czf", os.path.join(tmp, "a.tgz"), "-C", os.path.join(tmp, "a"), "awg-router"], check=True)
            archive = "file://" + os.path.join(tmp, "a.tgz")
        a, b = self.SH.index('ARCHIVE="${E2E_SRC:-}"'), self.SH.index('grep -qx "PANEL_PORT=$PP"')
        cut = self.SH[a:b]
        pp = cut[cut.index("# порт панели 443"):cut.index("export AWGR_INSTALL")]
        r = subprocess.run(["bash", "-uo", "pipefail", "-c", f"""step() {{ echo "== $1"; }}; ok() {{ echo "ok $1"; }}; bad() {{ echo "FAIL $1"; }}
die() {{ echo "DIE $1"; exit 1; }}; hide_secrets() {{ :; }}; PP=443; MODE=host; DIR={d}; LOGS={logs}; SRC={src}
docker() {{ case "$*" in *RepoDigests*) echo "$HAS" ;; *) echo sha256:img ;; esac; }}
""" + cut.replace(pp, "")], capture_output=True, text=True, timeout=60, env={"PATH": "/usr/bin:/bin", "HOME": tmp, "HAS": "ghcr.io/o/r@sha256:abc",
                                                                                "E2E_SRC": archive, **{k: v for k, v in env.items() if k == "HAS"}})
        with open(os.path.join(logs, "install.log"), encoding="utf-8") as f:
            return r.stdout + r.stderr, f.read(), d

    def test_as_a_person_does(self):
        """Команда из README: установщик приходит на вход, своей папки рядом нет, код он берёт сам — по ссылке."""
        out, log, d = self.piece("yes")
        self.assertRegex(log, r"^url=file://\S+/a\.tgz from=\[\] at=/ mode=host access=ssh\n")
        self.assertIn("ok installed", out)
        self.assertIn("ok the ready image was downloaded, nothing was built: ghcr.io/o/r@sha256:abc", out)
        self.assertNotIn("FAIL", out)

    def test_another_image(self):
        self.assertIn("FAIL the running panel is not the image from IMAGES", self.piece("yes", HAS="ghcr.io/o/r@sha256:other")[0])
        self.assertIn("FAIL the running panel is not the image from IMAGES", self.piece("yes", SAYS="▸ Building the panel (first time)")[0])
        self.assertNotIn("image", self.piece("yes", images=False)[0])                       # архив ветки: собирается на месте

    def test_refused(self):
        for arch in ("yes", ""):
            self.assertIn("DIE install.sh exit 7", self.piece(arch, RC=7)[0], arch)

    def test_this_code(self):
        out, log, d = self.piece()
        self.assertIn(f"url= from=[{d}/install.sh]", log)
        self.assertIn("ok installed", out)

    def test_a_real_client_gets_through(self):
        """Не «сервер запущен», а сайт у клиента — в обоих режимах; клиент WireGuard — к работающему серверу (Я8а.14)."""
        part = self.SH[self.SH.index("# клиент WireGuard — к уже работающему серверу"):self.SH.index('step "Panel and an exit without a connection')]
        self.assertRegex(part, r"by_vpn\(\) \{ through && .*show e2ec latest-handshakes \| awk '\$2 > 0 ")       # не мимо VPN: у клиента есть и обычная дорога
        for x in ('wait_for 60 by_vpn', '|| bad "could not add a client to the running WireGuard server"', 'client_net || die', 'client_on "$real" || die',
                  '|| bad "a new install, AmneziaWG is on, and a real client has no connection"'):
            self.assertIn(x, part)


# ======================================================================= уборка после проверки (Я8а.38)
SH = read("tests", "e2e", "cleanup.sh")
RULES = SH[SH.index("# Правила файрвола и таблицы — по образцу"):SH.index('rm -rf "$DIR" /etc/amnezia')]


def tables() -> set[str]:
    """Все таблицы nftables, которые называет код панели и установщик."""
    out = {"ip awgr", "ip awgr_dom"}
    for dp, _, fs in os.walk(os.path.join(ROOT, "app")):
        for f in fs:
            if f.endswith(".py"):
                out |= set(re.findall(r"\b((?:ip|ip6|inet|netdev) awgr[a-z0-9_]*)", read(os.path.relpath(os.path.join(dp, f), ROOT))))
                out |= {"ip " + x for x in re.findall(r'(?m)^(?:\w*TABLE|PROBE) = "(awgr\w*)"', read(os.path.relpath(os.path.join(dp, f), ROOT)))}
    return out | set(re.findall(r"\b((?:ip|ip6|inet) awgr[a-z0-9_]*)", read("install.sh")))


OURS = ["-A INPUT -p udp -m udp --dport 51900 -m comment --comment awgr-rexit-51900 -j ACCEPT",
        "-A INPUT -p tcp -m tcp --dport 1080 -m comment --comment \"awgr-socks-1080-x\" -j ACCEPT",
        "-A INPUT -i awg0 -p udp -m udp --dport 53 -j ACCEPT", "-A INPUT -i awgw0 -p tcp -m tcp --dport 53 -j ACCEPT",
        "-A INPUT -i awgs0 -p tcp -m tcp --dport 10443 -j ACCEPT", "-A INPUT -m mark --mark 0x2000/0xffffff00 -j ACCEPT"]
THEIRS = ["-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT", "-A INPUT -i awg01 -j ACCEPT", "-A INPUT -m comment --comment not-awgr -j ACCEPT"]
FORWARD = ["-A FORWARD -i awg0 -j ACCEPT", "-A FORWARD -o awgs0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"]
NAT = ["-A POSTROUTING -s 10.8.1.0/24 -o eth0 -j MASQUERADE", "-A POSTROUTING -s 10.77.0.0/16 -o eth0 -j MASQUERADE"]
NAT_THEIRS = ["-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE", "-A POSTROUTING -s 10.8.1.0/25 -o eth0 -j MASQUERADE"]


class CleanupTest(unittest.TestCase):
    """Кусок уборки о правилах — как есть (папка панели — своя); целиком её не запускать: она стирает сервер."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        write(os.path.join(self.tmp, "panel", "awg-server", "data", "awg0.conf"), "[Interface]\nAddress = 10.8.1.1/24\n[Peer]\nAllowedIPs = 172.17.0.0/16\n")
        write(os.path.join(self.tmp, "panel", "awg-server", "socks", "socks.conf"), "[Interface]\nAddress = fd00::1/64, 10.77.0.1/16\n")
        self.script = "set -u\n" + RULES.replace("/etc/amnezia", os.path.join(self.tmp, "etc"))
        self.assertNotIn("rm -rf", self.script)

    def test_everything_goes_by_its_name(self):
        """Подделки nft, iptables и ip хранят строки в файлах: своё ушло всё, чужое цело."""
        state = {"nft": [f"table {t}" for t in sorted(tables())] + ["table ip nat", "table inet filter", "table ip myawgr"],
                 "filter-INPUT": OURS + THEIRS, "filter-FORWARD": ["-A FORWARD -j DOCKER-USER", *FORWARD], "nat-POSTROUTING": NAT + NAT_THEIRS}
        self.assertGreaterEqual(len(tables()), 14)
        for k, v in state.items():
            write(os.path.join(self.tmp, k), "\n".join(v) + "\n")
        for n, body in {
            "nft": '[ "$1 $2" = "list tables" ] && exec cat "$T/nft"; [ "$1 $2" = "delete table" ] || exit 1\n'
                   'grep -qxF "table $3 $4" "$T/nft" || exit 1; grep -vxF "table $3 $4" "$T/nft" >"$T/n"; mv "$T/n" "$T/nft"',
            "iptables": '[ "$1" = -t ] || exit 2; f="$T/$2-$4"; op=$3; ch=$4; shift 4\n'
                        'case $op in -S) echo "-P $ch ACCEPT"; exec cat "$f" ;;\n'
                        ' -D) l="-A $ch $*"; grep -qxF -- "$l" "$f" || exit 1; grep -vxF -- "$l" "$f" >"$T/n"; mv "$T/n" "$f" ;; *) exit 2 ;; esac',
            "ip6tables": "exit 3", "ip": "exit 1"}.items():
            write(os.path.join(self.tmp, "bin", n), f"#!/bin/bash\n{body}\n", 0o755)
        r = subprocess.run(["bash", "-c", self.script], capture_output=True, text=True, timeout=60, env={
            "PATH": os.path.join(self.tmp, "bin") + ":" + os.environ["PATH"], "T": self.tmp, "DIR": os.path.join(self.tmp, "panel")})
        self.assertIn("unbound variable" if r.returncode else "", r.stderr)
        left = {k: rd(os.path.join(self.tmp, k)).splitlines() for k in state}
        self.assertEqual(left, {"nft": ["table ip nat", "table inet filter", "table ip myawgr"], "filter-INPUT": THEIRS,
                                "filter-FORWARD": ["-A FORWARD -j DOCKER-USER"], "nat-POSTROUTING": NAT_THEIRS})

    @unittest.skipUnless(os.geteuid() == 0 and shutil.which("nft") and shutil.which("iptables"), "от root, с nft и iptables")
    def test_in_the_kernel(self):
        """Настоящие nft и iptables в своей сети: печатают они чуть иначе, чем принимают."""
        before = "\n".join([f"nft add table {t}" for t in sorted(tables())] + ["nft add table inet filter2"]
                           + [f"iptables {r}" for r in OURS + THEIRS + FORWARD] + [f"iptables -t nat {r}" for r in NAT + NAT_THEIRS])
        r = subprocess.run(["unshare", "-n", "bash", "-c", before + "\necho BEFORE; nft list tables | grep -c awgr; iptables -S | grep -c awg\n(" + self.script
                            + "\n) >/dev/null 2>&1\necho AFTER; nft list tables; iptables -S; iptables -t nat -S POSTROUTING"],
                           capture_output=True, text=True, timeout=60, env={**os.environ, "DIR": os.path.join(self.tmp, "panel")})
        was, now = r.stdout.split("AFTER\n")
        self.assertEqual(was.split(), ["BEFORE", str(len(tables())), "9"], r.stderr)
        self.assertIn("table inet filter2", now)
        self.assertNotRegex(now, r"table \w+ awgr")
        self.assertEqual([x for x in now.splitlines() if x.startswith("-A")], THEIRS + NAT_THEIRS)

    def test_files_in_etc(self):
        """Файлы системы, которые ставят установщик и панель, — как они их называют."""
        gone = SH[SH.index('rm -rf "$DIR" /etc/amnezia'):]
        want = re.findall(r':-(/etc/(?:modules-load|modprobe|sysctl)\.d/[\w.-]+)\}', read("install.sh"))
        want += re.findall(r"/etc/sysctl\.d/[\w.-]+\.conf", read("app", "engine", "__init__.py")) + [system.RULES_MARK]
        self.assertEqual(len(want), 5, want)
        for p in want:
            self.assertRegex(gone, rf"\s{re.escape(p)}(\s|$)")


# ======================================================================= образ
class ImageTest(unittest.TestCase):
    def setUp(self):
        self.text = read("Dockerfile")
        self.stage = final_stage(self.text)

    def test_wg_is_not_where_the_system_guards_it(self):
        """Ubuntu 26.04: профиль AppArmor у /usr/bin/wg и /usr/bin/wg-quick — по пути самого файла, и контейнер панели под ним. В /usr/bin —
        ссылки: ядро смотрит, куда они ведут."""
        copies = [x.split()[1:] for x in self.stage if x.startswith("COPY ")]
        wg = [c for c in copies if any(re.search(r"/wg(-quick)?$", x) for x in c)]
        self.assertEqual(wg, [["--from=wg-tools", "/out/wg", "/out/wg-quick", "/opt/awg-router/bin/"]])
        self.assertIn("RUN ln -s /opt/awg-router/bin/wg /opt/awg-router/bin/wg-quick /usr/bin/", self.stage)

    def queues(self, text, name="queueconstants_default.go", listed=None):
        """Строка сборки об очередях — как есть, на файле text; go list — подделка: какие файлы войдут в сборку."""
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        text_of = self.text.replace("\\\n", "")
        m = re.search(r"(?m)^RUN (f=queueconstants.*)$", text_of)
        self.assertLess(m.start(), text_of.index("RUN CGO_ENABLED=0 go build"))
        write(os.path.join(tmp, "device", name), text)
        write(os.path.join(tmp, "bin", "go"), f'#!/bin/sh\necho "[a.go {listed or name} z.go]"\n', 0o755)
        r = subprocess.run(["sh", "-c", m[1]], cwd=tmp, capture_output=True, text=True, timeout=30,
                           env={"PATH": os.path.join(tmp, "bin") + ":/usr/bin:/bin"})
        with open(os.path.join(tmp, "device", name), encoding="utf-8") as f:
            return r.returncode, f.read()

    SRC = ("const (\n\tQueueStagedSize            = conn.IdealBatchSize\n\tQueueOutboundSize          = 1024\n\tQueueInboundSize           = 1024\n"
           "\tQueueHandshakeSize         = 1024\n\tPreallocatedBuffersPerPool = 0             // Disable\n)\n")

    def test_short_queues(self):
        rc, got = self.queues(self.SRC)
        self.assertEqual(rc, 0)
        self.assertEqual(got, self.SRC.replace("QueueOutboundSize          = 1024", "QueueOutboundSize          = 32")
                         .replace("QueueInboundSize           = 1024", "QueueInboundSize           = 32"))

    def test_a_new_version_written_otherwise_is_not_built(self):
        for text in (self.SRC.replace("QueueInboundSize           = 1024", "QueueInboundSize           = 2048"),
                     self.SRC.replace("QueueOutboundSize          = 1024", "QueueOutboundSize          = 1 << 10"), "package device\n"):
            self.assertNotEqual(self.queues(text)[0], 0, text)
        self.assertNotEqual(self.queues(self.SRC, "queueconstants_linux.go")[0], 0)                          # файл назвали иначе
        self.assertNotEqual(self.queues(self.SRC, listed="queueconstants_linux.go")[0], 0)                   # есть, но в сборку идёт другой


# ======================================================================= связь входов и маршрутизатора (Я13а.08)
class Stop(Exception):
    pass


class LinkPassesEveryServerTest(unittest.TestCase):
    AWG, WG, SOCKS = "10.255.255.0/24", "10.8.2.0/24", "10.255.254.0/24"

    def setUp(self):
        for obj, name, val in ((wginput, "subnet", lambda *a: self.WG), (socksbox, "subnet", lambda *a: self.SOCKS)):
            p = mock.patch.object(obj, name, val)
            p.start()
            self.addCleanup(p.stop)

    def asked(self, fn) -> list:
        got = []

        def link(busy=()):
            got.extend(busy() if callable(busy) else busy)
            raise Stop
        with mock.patch.object(routernet, "ensure_link", link), self.assertRaises(Stop):
            fn()
        return got

    def conf(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        write(os.path.join(d, "awg0.conf"), tr.CONF.replace("10.8.1.0/24", "10.255.255.1/24"))
        return d

    def test_three_places(self):
        d = self.conf()
        srv = tr.FakeSrv()
        with mock.patch.object(srv, "read_file", lambda p: rd(os.path.join(d, "awg0.conf"))):
            self.assertEqual(self.asked(lambda: system.router_target(srv)), [self.AWG, self.WG, self.SOCKS])
            with mock.patch.object(system, "find_amnezia_any", return_value="amnezia-awg"), \
                    mock.patch.object(system, "awg_off_container", lambda name: srv):                 # сервер ещё не запущен — из его файлов
                self.assertEqual(self.asked(system._router_up), [self.AWG, self.WG, self.SOCKS])
        self.assertEqual(self.asked(lambda: linkup.link_up(["--guard-dir", d])), [self.AWG, self.WG, self.SOCKS])

    def test_the_link_goes_round_them(self):
        """Первые подсети связи заняты: чужой сетью Docker и пользователями SOCKS5 — связь ложится мимо (было — внутрь 10.255.254.0/24)."""
        import ipaddress
        api = mock.Mock(return_value={})
        with mock.patch.object(routernet, "macvlan_ok", return_value=True), mock.patch.object(system, "docker_get", return_value=None), \
                mock.patch.object(system, "docker_api", api), mock.patch.object(system, "docker_nets", return_value=([self.AWG], [])), \
                mock.patch.object(routernet, "_save_mark"):
            lay = routernet.ensure_link(busy=lambda: system.client_nets(None))
        for n in (self.AWG, self.WG, self.SOCKS):
            self.assertFalse(ipaddress.ip_network(lay["subnet"]).overlaps(ipaddress.ip_network(n)), lay["subnet"])

    def test_one_of_them_cannot_be_read(self):
        """Файл одного сервера не прочитался — остальные всё равно обойдены, а проход из-за него не стоит."""
        boom = mock.Mock(side_effect=system.SysError("x"))
        with mock.patch.object(socksbox, "subnet", boom):
            self.assertEqual(system.client_nets(self.AWG), [self.AWG, self.WG])
        with mock.patch.object(wginput, "subnet", boom):
            self.assertEqual(system.client_nets(None), [self.SOCKS])
        for anyc in (boom, mock.Mock(return_value=None)):
            with mock.patch.object(system, "find_amnezia_any", anyc):
                self.assertEqual(self.asked(system._router_up), [self.WG, self.SOCKS])


# ======================================================================= слова (Я8б.13, Я8б.19)
class WordsTest(unittest.TestCase):
    JS = read("app", "static", "i18n.js")

    def test_the_question_before_an_update(self):
        """Ни в панели, ни в боте — «3–10 минут»: обновление занимает около минуты, связи нет несколько секунд."""
        from app import tgbot
        for k in ("keep", "restore", "restore_dns"):
            got = re.findall(rf'"sy\.update_confirm_{k}": "([^"]*)"', self.JS)
            self.assertEqual(len(got), 4, k)
            for lang, text, minute in zip(("ru", "en", "zh", "fa"), got, ("около минуты", "about a minute", "约需一分钟", "حدود یک دقیقه")):
                self.assertIn(minute, text)
                self.assertIn(minute, tgbot.TEXTS[lang]["up_ask"])
                self.assertIn("{setting}", text)                 # куда идёт трафик без панели — сказано
        self.assertNotIn("3–10", self.JS)

    def test_the_address_is_said_before_the_tick(self):
        """Строка о белом адресе — в самой галочке, видна и без неё; поле адреса — только с галочкой."""
        js = read("app", "static", "js", "devices.js")
        part = js[js.index("const dialFields ="):js.index("/** v — {on, to}")]
        self.assertLess(part.index('t("cl.dial_need_hint")'), part.index("</label>"))
        self.assertLess(part.index('t("cl.dial_need_hint")'), part.index("-box"))
        self.assertEqual(len(re.findall(r'"cl\.dial_need_hint": "[^"]+"', self.JS)), 4)


if __name__ == "__main__":
    unittest.main()

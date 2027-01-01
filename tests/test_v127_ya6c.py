"""1.27.0, исправления проверки Я, чат 6в — скачивание, «Обновить», команды: Я8а.04, 06, 07, 28, 29, Я10.35, Я14.23, Я8б.01, 02, 03, 04, 18.

Скачивание — настоящий fetch_code: дороги — с подделкой curl из test_v1106, обрывы и молчание — с настоящим curl и сервером на 127.0.0.1, который
рвёт ответ посередине, как сеть. Команда `info` — с поддельным Docker, чьи ответы взяты с настоящего.
"""
import hashlib
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import test_client_host  # noqa: E402,F401  (ставит окружение панели до её импорта)
import test_v19 as v19  # noqa: E402
import test_v1106 as v1106  # noqa: E402
import test_v127_ya6b as ya6b  # noqa: E402
from node_page import page  # noqa: E402
from test_v127_ch4 import write  # noqa: E402
from test_v127_p5 import SH, sh_fn  # noqa: E402

from app import hostnet, kernelmod, selfupdate, updates, version  # noqa: E402
from app.api import server as api_server, telegram  # noqa: E402
from app.i18n import Msg, to_json  # noqa: E402

CURL = re.search(r"^curl\(\) \{.*\}\n", SH, re.M).group(0)


# ============================================================================ скачивание
class RouteTest(ya6b.only(v1106.FetchCodeTest, "_F")):
    """Я8а.06: github.com не отдаёт — обновиться можно, а вернуться нельзя. Я8а.07: не отдан только файл с суммой — «архив испорчен»."""

    OLD = "https://github.com/o/r/releases/download/v1.26.0/awg-router.tar.gz"
    TAG = "https://api.github.com/repos/o/r/releases/tags/v1.26.0"

    def go(self, src_url="", codes="", sum=None, api=None, branch="main"):
        dest = os.path.join(self.tmp, "dest")
        shutil.rmtree(dest, ignore_errors=True)
        open(self.env["CURL_LOG"], "w").close()
        r = subprocess.run(["bash", "--norc", "-uo", "pipefail", "-c",
                            f'REPO=o/r; BRANCH={branch}; AWGR_SRC_URL="{src_url}"\n{self.func}\nfetch_code "{dest}"'],
                           env={**self.env, "API": api or self.API, "CODES": codes, "SUM": self.sum if sum is None else sum},
                           capture_output=True, text=True, timeout=30)
        self.assertNotRegex(r.stderr, "command not found|unbound variable")
        self.assertEqual(r.stdout, "")
        with open(self.env["CURL_LOG"]) as f:
            urls = f.read().split()
        ok = os.path.exists(os.path.join(dest, "marker"))
        self.assertEqual(ok, r.returncode == 0)
        return ok, urls, r.stderr

    def back(self, codes="", **kw):
        return self.go(self.OLD, codes, api=self.TAG, **kw)

    def test_a_rollback_goes_round_too(self):
        ok, urls, _ = self.back()
        self.assertEqual((ok, urls), (True, [self.OLD, self.OLD + ".sha256"]))
        for code in ("504", "403", "000"):
            ok, urls, said = self.back(f"{self.OLD}={code}")
            self.assertEqual((ok, urls), (True, [self.OLD, self.TAG, self.ASSET + "1", self.ASSET + "2"]), code)
            self.assertIn("github.com did not serve the release (", said)
        # имя проекта — в любом написании, как у GitHub
        self.assertTrue(self.go(self.OLD.replace("/o/r/", "/O/R/"), f"{self.OLD.replace('/o/r/', '/O/R/')}=504", api=self.TAG)[0])

    def test_a_rollback_never_becomes_something_else(self):
        """Ни нынешний выпуск, ни код ветки вместо названного; 404 — ответ, а не повод искать обход."""
        for codes, want, said in ((f"{self.OLD}=404", [self.OLD], "(HTTP 404). There is no such release. Nothing was changed."),
                                  (f"{self.OLD}=504 {self.TAG}=403", [self.OLD, self.TAG],
                                   "(HTTP 504; api.github.com: HTTP 403). Nothing was changed; try again later."),
                                  (f"{self.OLD}=504 {self.ASSET}1=404", [self.OLD, self.TAG, self.ASSET + "1"],
                                   "(HTTP 504; api.github.com: HTTP 404). Nothing was changed; try again later.")):
            ok, urls, err = self.back(codes)
            self.assertEqual((ok, urls), (False, want), codes)
            self.assertIn(f"Could not download {self.OLD} {said}", err)

    def test_a_rollback_is_checked_on_both_ways(self):
        for codes in ("", f"{self.OLD}=504", f"{self.OLD}.sha256=504"):
            for wrong in ("0" * 64, "<html>"):                                # и страница провайдера вместо суммы
                ok, _, err = self.back(codes, sum=wrong)
                self.assertFalse(ok)
                self.assertIn("The release archive failed its checksum check. Nothing was changed", err)

    def test_only_the_checksum_did_not_come(self):
        """Сумма — запасной дорогой, архив второй раз не качается; её нет нигде — так и сказать, а не «архив испорчен»."""
        for src, api in (("", self.API), (self.OLD, self.TAG)):
            url = src or self.REL
            for code in ("504", "000"):
                ok, urls, said = self.go(src, f"{url}.sha256={code}", api=api)
                self.assertEqual((ok, urls), (True, [url, url + ".sha256", api, self.ASSET + "2"]))
                self.assertIn(f"github.com did not serve the checksum of the release ({'HTTP 504' if code == '504' else 'curl: error 7'}), trying api.github.com …", said)
            for codes, want in ((f"{url}.sha256=504 {api}=403", "HTTP 504; api.github.com: HTTP 403"), (f"{url}.sha256=404", "HTTP 404"),
                                (f"{url}.sha256=504 {self.ASSET}2=502", "HTTP 504; api.github.com: HTTP 502")):
                ok, urls, said = self.go(src, codes, api=api)
                self.assertFalse(ok)
                self.assertIn(f"Could not download the checksum of the release ({want}). Nothing was changed; try again later.", said)
                self.assertNotIn("failed its", said)
            # запасной дорогой пришёл архив, а сумма к нему — нет: не ставить
            ok, urls, said = self.go(src, f"{url}=504 {self.ASSET}2=503", api=api)
            self.assertEqual((ok, urls), (False, [url, api, self.ASSET + "1", self.ASSET + "2"]))
            self.assertIn("(HTTP 504; api.github.com: HTTP 503)", said)
        self.assertNotIn(self.API, self.go("", f"{self.REL}.sha256=404")[1])          # 404 — у выпуска нет суммы: обходить нечего
        self.write_api_json(assets=("awg-router.tar.gz",))
        for codes in (f"{self.REL}=504", f"{self.REL}.sha256=504"):
            ok, urls, said = self.go("", codes)
            self.assertFalse(ok)
            self.assertIn("api.github.com: not all files of the release are there", said)
            self.assertNotIn(self.MAIN, urls)

    def test_a_checked_archive_that_is_none(self):
        with open(self.tgz, "wb") as f:
            f.write(b"<html>")
        ok, _, said = self.go(sum=hashlib.sha256(b"<html>").hexdigest())
        self.assertEqual((ok, said), (False, "The release archive failed its checksum check. Nothing was changed; try again later.\n"))

    def test_another_address_as_it_is(self):
        """Чужой адрес и чужой проект — без суммы и без обхода; причина отказа — словами."""
        for url in ("https://example.org/x.tgz", self.OLD.replace("/o/r/", "/else/r/"), self.OLD.replace("v1.26.0", "v1.26.0-rc1")):
            self.assertEqual(self.go(url)[:2], (True, [url]))
            ok, urls, said = self.go(url, f"{url}=504")
            self.assertEqual((ok, urls), (False, [url]))
            self.assertIn(f"Could not download {url} (curl: error 22)", said)             # -f: страница ошибки — не архив и не «не архив»
        with open(self.tgz, "wb") as f:
            f.write(b"<html>")
        self.assertIn("(not an archive)", self.go("https://example.org/x.tgz")[2])


class _Net(threading.Thread):
    """«GitHub» на 127.0.0.1: ROUTES — путь → ответ; ответ-функция сама решает, что делать с соединением (оборвать, замолчать)."""

    def __init__(self, routes):
        super().__init__(daemon=True)
        self.routes, self.seen = routes, []
        self.sock = socket.create_server(("127.0.0.1", 0), backlog=20)
        self.port = self.sock.getsockname()[1]
        self.open = []
        self.start()

    def run(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.open.append(c)
            threading.Thread(target=self.one, args=(c,), daemon=True).start()

    def one(self, c):
        try:
            ask = c.recv(8192).decode()
            path = ask.split()[1]
            self.seen.append(path)
            r = self.routes[path]
            if "/releases/assets/" in path and "accept: application/octet-stream" not in ask.lower():
                r = b'{"url": "the file itself is given only to who asks for it"}'        # так отвечает настоящий
            if callable(r):
                r(c)
            else:
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(r) + r)
                c.close()
        except OSError:
            pass

    def close(self):
        self.sock.close()
        for c in self.open:
            c.close()


@unittest.skipUnless(shutil.which("curl"), "нет curl")
class RealCurlTest(ya6b.only(v1106.FetchCodeTest, "_F")):
    """Что говорит и делает настоящий curl. Ответ, оборванный посередине, он отдаёт с кодом 200 — и установщик говорил «архив испорчен»."""

    LATEST = "/gh/o/r/releases/latest/download/awg-router.tar.gz"

    # адреса файлов из ответа API — тоже наш сервер
    PRINTF = 'printf() { builtin printf "$@" | command sed "s,https://api.github.com/,$API_BASE/,g"; }\n'

    def fetch(self, routes, fast=True, url=""):
        net = _Net(routes)
        self.addCleanup(net.close)
        base = f"http://127.0.0.1:{net.port}"
        fn = self.func.replace("https://github.com", base + "/gh").replace("https://api.github.com", base + "/api").replace("--retry 3", "--retry 1").replace("--retry 2", "--retry 1")
        wrap = CURL.replace("--speed-time 30", "--speed-time 1").replace("--connect-timeout 10", "--connect-timeout 1") if fast else CURL
        dest = os.path.join(self.tmp, "real")
        shutil.rmtree(dest, ignore_errors=True)
        env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
        t0 = time.monotonic()
        r = subprocess.run(["bash", "--norc", "-uo", "pipefail", "-c", f'REPO=o/r; BRANCH=main; AWGR_SRC_URL="{url}"\n{self.PRINTF}{wrap}{fn}\nfetch_code "{dest}"'],
                           env={**env, "no_proxy": "*", "API_BASE": base + "/api"}, capture_output=True, text=True, timeout=100)
        return os.path.exists(os.path.join(dest, "marker")), r.stderr, net, time.monotonic() - t0

    def routes(self, **over):
        with open(self.tgz, "rb") as f:
            tgz = f.read()
        digest = f"{self.sum}  awg-router.tar.gz\n".encode()
        rel = {"assets": [{"url": "https://api.github.com/repos/o/r/releases/assets/1", "name": "awg-router.tar.gz"},
                          {"url": "https://api.github.com/repos/o/r/releases/assets/2", "name": "awg-router.tar.gz.sha256"}]}
        return {self.LATEST: tgz, self.LATEST + ".sha256": digest, "/api/repos/o/r/releases/latest": json.dumps(rel).encode(),
                "/api/repos/o/r/releases/assets/1": tgz, "/api/repos/o/r/releases/assets/2": digest, **over}

    @staticmethod
    def cut(c):
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 50000\r\n\r\n" + b"x" * 100)
        c.close()

    @staticmethod
    def stall(c):
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 50000\r\n\r\n" + b"x" * 100)
        time.sleep(60)

    def test_something_else_in_place_of_the_checksum(self):
        ok, said, _, _ = self.fetch(self.routes(**{self.LATEST + ".sha256": b"\x1f\x8b\0\0binary"}))
        self.assertEqual((ok, said), (False, "The release archive failed its checksum check. Nothing was changed; try again later.\n"))

    def test_whole(self):
        ok, said, net, _ = self.fetch(self.routes(), fast=False)
        self.assertEqual((ok, said, net.seen), (True, "", [self.LATEST, self.LATEST + ".sha256"]))

    def test_cut_halfway_is_not_a_bad_checksum(self):
        ok, said, _, _ = self.fetch(self.routes(**{self.LATEST: self.cut}))
        self.assertTrue(ok, said)
        self.assertRegex(said, r"^github\.com did not serve the release \([^)]*bytes remaining to read\), trying api\.github\.com …\n$")

    def test_stops_halfway(self):
        """Начал и замолчал: раньше — по пять минут на попытку."""
        ok, said, _, took = self.fetch(self.routes(**{self.LATEST: self.stall}))
        self.assertTrue(ok, said)
        self.assertIn("Operation too slow", said)
        self.assertLess(took, 40)

    def test_nobody_answers_the_connection(self):
        """Пакеты пропадают (так закрывают в России и Иране): очередь соединений полна, и новое ждёт без ответа."""
        full = socket.socket()
        self.addCleanup(full.close)
        full.bind(("127.0.0.1", 0))
        full.listen(0)
        held = []
        for _ in range(4):
            s = socket.socket()
            s.setblocking(False)
            s.connect_ex(full.getsockname())
            held.append(s)
            self.addCleanup(s.close)
        time.sleep(0.2)
        self.func = self.func.replace('url="https://github.com/$REPO/releases/latest', f'url="http://127.0.0.1:{full.getsockname()[1]}/$REPO/releases/latest')
        ok, said, _, took = self.fetch(self.routes())
        self.assertTrue(ok, said)
        self.assertRegex(said, r"did not serve the release \((Connection timed out|Failed to connect|Timeout)[^)]*\), trying")
        self.assertLess(took, 30)

    def test_no_dns_is_said(self):
        """Я8а.28: «HTTP 000, try again later» — и всё; curl знал причину."""
        self.func = self.func.replace("https://github.com", "http://nosuch.invalid").replace("https://api.github.com", "http://nosuch.invalid")
        ok, said, _, _ = self.fetch({})
        self.assertFalse(ok)
        for line in ("github.com did not serve the release (Could not resolve host: nosuch.invalid)",
                     "Could not download the latest release (Could not resolve host: nosuch.invalid; api.github.com: Could not resolve host: nosuch.invalid). "
                     "Nothing was changed; try again later."):
            self.assertIn(line, said)
        self.assertNotIn("000", said)
        self.assertNotIn("curl:", said)
        self.assertEqual(said.count("Could not resolve host"), 3)                          # и про github.com, и про api.github.com

    def test_a_file_address(self):
        """file:// (так ставят ветку и стенды): кода ответа у него нет."""
        self.assertTrue(self.fetch({}, url=f"file://{self.tgz}")[0])
        ok, said, _, _ = self.fetch({}, url="file:///nonexistent/x.tgz")
        self.assertFalse(ok)
        self.assertRegex(said, r"Could not download file:///nonexistent/x\.tgz \([^)]+\)")


class EveryDownloadTest(unittest.TestCase):
    """Я8а.29: срок соединения — у каждого скачивания установщика: все идут через обёртку curl()."""

    def test_wrapper_and_the_one_past_it(self):
        self.assertIn(" --connect-timeout 10 ", CURL)
        self.assertRegex(CURL, r" --speed-limit 1 --speed-time \d+ ")
        past = [ln for ln in SH.splitlines() if "command curl" in ln and not ln.lstrip().startswith("#") and not ln.startswith("curl()")]
        self.assertEqual(len(past), 1, past)
        self.assertRegex(past[0], r"command curl -4fsS --max-time 6 ")
        self.assertLess(SH.index(CURL), SH.index("fetch_code() {"))
        # короче — и срок запасной дороги: 4 попытки по 10 с и паузы 1, 2, 4 с
        fn = sh_fn("fetch_code")
        self.assertEqual(set(re.findall(r"--retry (\d)", fn)), {"3"})
        self.assertNotRegex(fn, r"wget|command curl")


# ============================================================================ awg-router info
class InfoTest(ya6b.Tmp):
    """Я8а.04, Я10.35: «AWG Router is ready» — и над остановленной панелью, и над той, что падает по кругу."""

    GONE = "Error response from daemon: No such container: awg-router"
    DOWN = "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?"

    def setUp(self):
        super().setUp()
        write(os.path.join(self.t, ".env"), "PANEL_PASSWORD=pw123\nPANEL_ACCESS=public\nPANEL_PORT=4821\nPUBLIC_HOST=198.51.100.5\n")
        self.status = os.path.join(self.t, "data", "status.json")
        self.fake("docker", 'echo "docker $*" >>"$T/log"\n[ "${SAY:-}" != hung ] || { trap "kill \\$!; echo error during connect >&2; exit 1" TERM; /bin/sleep 60 >/dev/null 2>&1 & wait; }\n'
                            'case "$1 $2" in\n'
                            '  "container inspect") n=$(($(cat "$T/n" 2>/dev/null || echo 0) + 1)); echo $n >"$T/n"\n'
                            '    s=$(sed -n "${n}p" "$T/states"); [ -n "$s" ] || s=$(tail -n 1 "$T/states")\n'
                            '    case "$s" in E:*) echo; echo "${s#E:}" >&2; exit 1 ;; *) echo "$s" ;; esac ;;\n'
                            '  "logs --tail") cat "$T/journal" ;;\n'
                            '  *) exit 9 ;; esac')
        self.fake("sleep", '[ ! -f "$T/on-sleep" ] || . "$T/on-sleep"')
        self.fake("ss", 'cat "$T/ss" 2>/dev/null')
        self.fake("logname", "echo root")
        self.fake("sshd", "echo 'port 22'")
        write(os.path.join(self.t, "journal"), "a\n")

    def up(self):
        write(self.status, '{"url": "https://198.51.100.5:4821/secret/"}')

    def info(self, *states, only=1, lock="", **env):
        for n in ("n", "log"):
            if os.path.exists(os.path.join(self.t, n)):
                os.unlink(os.path.join(self.t, n))
        write(os.path.join(self.t, "states"), "\n".join(states) + "\n")
        body = (f'INFO_ONLY={only}; ENV_FILE="$DIR/.env"; G=; N=; B=; C=; Y=; INSTALL_LOCK="{lock or self.t + "/lock"}"\n'
                + "".join(sh_fn(n) for n in ("envget", "ssh_user", "ssh_port", "panel_problem", "print_info")) + "print_info\n")
        r = self.sh(body, **{"AWGR_DOCKER_WAIT": "1", "AWGR_INFO_WAIT": "5", **env})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.out = r.stdout
        lines = [x.strip() for x in r.stdout.splitlines()]
        return lines[2]

    def calls(self):
        p = os.path.join(self.t, "log")
        return ya6b.read(p).splitlines() if os.path.exists(p) else []

    def test_it_works(self):
        self.up()
        self.assertEqual(self.info("running"), "AWG Router is ready")
        self.assertIn("Link:     https://198.51.100.5:4821/secret/\n", self.out)
        self.assertIn("Password: pw123\n", self.out)
        self.assertEqual(self.calls(), ["docker container inspect -f {{.State.Status}} awg-router"])

    def test_the_end_of_an_install_asks_nothing(self):
        """Там панель только что ответила: ни вопросов к Docker, ни ожидания."""
        self.up()
        self.assertEqual(self.info("exited", only=0), "AWG Router is ready")
        self.assertEqual(self.calls(), [])
        self.assertIn("\nprint_info\nsay_closed\n", SH)

    def test_stopped(self):
        """Адрес и пароль — всё равно: они верны и понадобятся, как только панель запустят."""
        self.up()
        for s in ("exited", "created"):
            self.assertEqual(self.info(s), f"The panel is not running ({s}). To start it: docker start awg-router")
            self.assertIn("Link:     https://198.51.100.5:4821/secret/\n", self.out)
            self.assertIn("Password: pw123\n", self.out)
            self.assertNotIn("is ready", self.out)

    def test_docker(self):
        self.up()
        self.assertEqual(self.info("E:" + self.DOWN), f"Docker does not answer ({self.DOWN}). Look at: systemctl status docker")
        t0 = time.monotonic()
        self.assertEqual(self.info("running", SAY="hung"), "Docker does not answer. Look at: systemctl status docker")
        self.assertLess(time.monotonic() - t0, 10)
        self.assertEqual(self.info("E:" + self.GONE), "The panel's container is gone. To make it again: awg-router update")
        self.assertEqual(self.info("E:permission denied while trying to connect to the docker API at unix:///var/run/docker.sock"), "Run as root: sudo awg-router info")
        os.unlink(os.path.join(self.bin, "docker"))
        keep = self.env["PATH"]
        box = os.path.join(self.t, "box")
        os.makedirs(box)
        for n in ("bash", "grep", "tail", "cut", "python3", "awk", "sed", "seq", "cat", "timeout", "basename", "readlink", "date"):
            os.symlink(shutil.which(n), os.path.join(box, n))
        self.env["PATH"] = f"{self.bin}:{box}"
        self.assertEqual(self.info("running"), "The panel is not running: there is no Docker on this server")
        self.env["PATH"] = keep

    def test_just_started(self):
        """Сразу после `restart` адреса ещё нет: подождать, а не печатать «Link: ?»."""
        write(os.path.join(self.t, "on-sleep"), 'k=$(($(cat "$T/k" 2>/dev/null || echo 0) + 1)); echo $k >"$T/k"; '
                                                '[ $k != 3 ] || echo \'{"url": "https://198.51.100.5:4821/secret/"}\' >"$T/data/status.json"\n')
        self.assertEqual(self.info("running"), "AWG Router is ready")
        self.assertIn("Link:     https://198.51.100.5:4821/secret/\n", self.out)
        self.assertEqual(len(self.calls()), 4)

    def test_still_starting(self):
        """Ждёт сертификат — минуты: сказать об этом, и никакого «?» вместо адреса."""
        self.assertEqual(self.info("running"), "The panel is still starting. What it is doing: awg-router logs")
        self.assertEqual(len(self.calls()), 5)
        self.assertNotIn("Link", self.out)
        self.assertNotIn("?", self.out)
        self.assertIn("Password: pw123\n", self.out)

    def test_over_and_over(self):
        """Порт занят: Docker запускает панель снова и снова, и на миг она «running»."""
        write(os.path.join(self.t, "journal"), "Traceback (most recent call last):\n  File \"x\"\nOSError: [Errno 98] Address in use\n\n")
        write(os.path.join(self.t, "ss"), 'LISTEN 0 511 0.0.0.0:14821 0.0.0.0:* users:(("other",pid=5,fd=6))\n'
                                          'LISTEN 0 511 0.0.0.0:4821 0.0.0.0:* users:(("nginx",pid=7,fd=6),("nginx",pid=8,fd=6))\n')
        self.assertEqual(self.info("running", "restarting"), "The panel does not start: port 4821 is taken by nginx")
        write(os.path.join(self.t, "ss"), "LISTEN 0 511 [::]:4821 [::]:*\n")
        self.assertEqual(self.info("restarting"), "The panel does not start: port 4821 is taken")
        write(os.path.join(self.t, "journal"), "x\nOSError: [Errno 98] Address already in use\n")
        self.assertEqual(self.info("restarting"), "The panel does not start: port 4821 is taken")
        write(os.path.join(self.t, "journal"), "Traceback\nOSError: [Errno 28] No space left on device\n   \n")
        self.assertEqual(self.info("restarting"), "The panel does not start: OSError: [Errno 28] No space left on device")
        write(os.path.join(self.t, "journal"), "")
        self.assertEqual(self.info("restarting"), "The panel does not start: look at awg-router logs")

    def hold(self, exe="bash"):
        return ya6b.HelperTest.hold(self, exe)

    def test_while_an_update_runs(self):
        """Панель в эту минуту заменяют: совет «docker start» сорвал бы обновление."""
        self.lock = os.path.join(self.t, "lock")
        p = self.hold()
        for s in ("exited", "E:" + self.GONE, "created"):
            self.assertEqual(self.info(s), "An install or an update of AWG Router is running")
        self.up()
        self.assertEqual(self.info("running"), "AWG Router is ready")                   # работает — значит, работает
        p.kill()
        p.wait()
        self.assertIn("not running (exited)", self.info("exited"))                       # номер в замке остался, а установщика нет
        self.hold("daemon")
        self.assertIn("not running (exited)", self.info("exited"))                       # замок держит посторонний демон
        with subprocess.Popen(["bash", "-c", "read -r _"], stdin=subprocess.PIPE) as p:    # номер достался чужому bash, а замок свободен
            write(os.path.join(self.t, "free"), f"{p.pid}\n")
            self.assertIn("not running (exited)", self.info("exited", lock=self.t + "/free"))
            p.stdin.close()

    def test_the_command_that_called_us_is_not_an_update(self):
        """`awg-router restart` и `password` держат тот же замок и сами зовут `--info`."""
        lock = os.path.join(self.t, "lock")
        write(os.path.join(self.t, "states"), "exited\n")
        body = ('INFO_ONLY=1; NAME=awg-router; ENV_FILE="$DIR/.env"; G=; N=; B=; C=; Y=\n'
                + "".join(sh_fn(n) for n in ("envget", "ssh_user", "ssh_port", "panel_problem", "print_info")) + "print_info\n")
        write(os.path.join(self.t, "child.sh"), body)
        r = subprocess.run(["bash", "--norc", "-c", f'exec 9>>"{lock}"; flock -n 9; echo $$ >"{lock}"; DIR="{self.t}" INSTALL_LOCK="{lock}" bash --norc -u "{self.t}/child.sh"; :'],
                           env={**self.env, "AWGR_DOCKER_WAIT": "1"}, capture_output=True, text=True, timeout=30)
        self.assertIn("The panel is not running (exited). To start it: docker start awg-router", r.stdout, r.stderr)

    def test_through_ssh_and_without_settings(self):
        write(os.path.join(self.t, ".env"), "PANEL_PASSWORD=pw\nPANEL_ACCESS=ssh\nPANEL_PORT=4821\nPUBLIC_HOST=198.51.100.5\n")
        self.assertIn("still starting", self.info("running"))
        self.assertIn("ssh -N -L 4821:127.0.0.1:4821 root@198.51.100.5\n", self.out)
        self.assertNotIn("open in the browser", self.out)
        self.up()
        self.info("running")
        self.assertRegex(self.out, r"  2\) Keep it running and open in the browser:\n     https://198\.51\.100\.5:4821/secret/\n")
        os.unlink(os.path.join(self.t, ".env"))
        self.info("running")
        self.assertIn(f"Password: not in {self.t}/.env\n", self.out)


# ============================================================================ команда awg-router
class CommandTest(ya6b.only(ya6b.HelperTest, "_H")):
    def setUp(self):
        super().setUp()
        write(os.path.join(self.t, "install.sh"), 'echo "INSTALLER $*"\n')
        write(os.path.join(self.path, "sleep"), '#!/bin/bash\necho "sleep $*" >>"$T/log"\n', 0o755)

    def test_a_version_after_update(self):
        """Я14.23: `update 1.26.0` молча ставила последнюю. Сказать, как вернуться, — той самой командой из README."""
        for word in ("1.26.0", "v1.26.0"):
            r, _ = self.go("update", word)
            self.assertEqual((r.returncode, r.stdout), (1, ""))
            self.assertIn("nothing was changed", r.stderr)
            cmd = r.stderr.splitlines()[-1].strip()
            self.assertEqual(cmd, "AWGR_SRC_URL=https://github.com/r-slashslash/AWG-Router/releases/download/v1.26.0/awg-router.tar.gz awg-router update")
        with open(os.path.join(ya6b.ROOT, "README.md"), encoding="utf-8") as f:
            self.assertIn(cmd.replace("v1.26.0", "vX.Y.Z"), f.read())
        # что напечатано — то и работает
        r = subprocess.run(["bash", "--norc", "-c", cmd.replace("awg-router update", f'"{self.bin}" update')], capture_output=True, text=True, timeout=10)
        self.assertEqual(r.stdout, "INSTALLER --update\n", r.stderr)

    def test_any_other_word(self):
        for c, word in (("update", "--help"), ("update", "latest"), ("uninstall", "--help"), ("reconfigure", "1.26.0"), ("update", "1.26.0; id"), ("update", "")):
            r, _ = self.go(c, word)
            self.assertEqual((r.returncode, r.stdout, r.stderr), (1, "", f"awg-router {c} takes no other words: nothing was changed\n"), word)

    def test_without_words_and_the_rest(self):
        for c, want in (("update", "--update"), ("reconfigure", "--reconfigure"), ("uninstall", "--uninstall"), ("info", "--info")):
            self.assertEqual(self.go(c)[0].stdout, f"INSTALLER {want}\n")
        self.assertEqual(self.go("logs", "-f")[1][-1], "docker logs --tail 2000 awg-router")           # так набирают — и работает, как работало

    def test_restart_lets_the_panel_begin(self):
        """Адрес прежнего запуска лежит, пока новая панель его не сотрёт: над той, что не встанет, стояло бы «готово»."""
        r, log = self.go("restart")
        self.assertEqual(log[1:], ["docker compose restart", "sleep 3"])
        self.assertEqual(r.stdout, "INSTALLER --info\n")


# ============================================================================ кнопка «Обновить»
class Proc:
    def __init__(self, rc=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


class _Jobs(unittest.TestCase):
    """Записи и журналы — во временной папке; хост — подделка; номер загрузки — BOOT."""

    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.t)
        self.boot = "boot-1"
        self.host = []
        self.answer = lambda cmd: Proc(3) if cmd[:2] == ["systemctl", "is-active"] else Proc(0)

        def host(cmd, timeout=30):
            self.host.append(cmd)
            return self.answer(cmd)
        at = lambda n: os.path.join(self.t, n)  # noqa: E731
        for obj, name, val in ((selfupdate, "LOG", at("update.log")), (selfupdate, "STATE", at("update.json")), (selfupdate, "INSTALLING", at("installing")),
                               (selfupdate, "INSTALL_LOCK", at("lock")), (selfupdate, "_host", host), (selfupdate, "host_dir", lambda: "/opt/awg-router"),
                               (kernelmod, "LOG", at("kernel.log")), (kernelmod, "STATE", at("engine.json")), (kernelmod, "fit", lambda: {"ok": True, "why": None}),
                               (selfupdate.config, "DRY_RUN", False), (hostnet, "boot_id", lambda *a: self.boot), (selfupdate.srcnet, "source", lambda: None)):
            p = mock.patch.object(obj, name, val)
            p.start()
            self.addCleanup(p.stop)

    def record(self, log="", ago=20, **kw):
        selfupdate._write_state({"started": time.time() - ago, "from": "1.26.0", "to": "999.0.0", "boot": "boot-1", **kw})
        write(selfupdate.LOG, log)

    def installing(self):
        write(selfupdate.INSTALLING, "1")


class UpdateStateTest(_Jobs):
    V = version.VERSION

    def test_the_new_version_runs_already(self):
        """Я8б.01: установщик ещё прибирает за собой, а новая панель отвечала «идёт» — и страница перезагружалась без остановки."""
        self.record("▸ Starting\n", to=self.V)
        self.installing()
        self.assertEqual(selfupdate.status()["state"], "done")
        self.assertNotIn("cli", selfupdate.status())
        os.unlink(selfupdate.INSTALLING)
        self.assertEqual(selfupdate.status()["state"], "done")
        self.record("▸ Starting\n", to="0.9.0")                                         # потом ещё и из консоли на следующую
        self.assertEqual(selfupdate.status()["state"], "done")

    def test_the_next_one_from_the_console_is_seen(self):
        """Запись о прежнем обновлении кнопкой остаётся навсегда: она не должна прятать нынешнее из консоли."""
        for log, ago in (("exit=0\n", 60), ("exit=1\n", 60), ("▸ cut off\n", selfupdate.STALE + 60)):
            self.record(log, ago=ago, to=self.V)
            self.assertEqual(selfupdate.status()["state"], "done")
            self.installing()
            self.assertEqual(selfupdate.status(), {"state": "running", "cli": True}, log)
            os.unlink(selfupdate.INSTALLING)

    def test_an_old_failure_is_over(self):
        """Я8б.03: кнопкой не вышло, обновились из консоли — месяцы спустя «Обновление до <нынешней> не удалось»."""
        self.record("✗ Build failed\nexit=1\n", to=self.V)
        self.assertEqual(selfupdate.status()["state"], "done")
        self.record("✗ Build failed\nexit=1\n")                                          # а эта версия так и не встала
        self.assertEqual((selfupdate.status()["state"], selfupdate.status()["to"]), ("failed", "999.0.0"))
        self.record("✗ Build failed\nexit=1\n", to=None)
        self.assertEqual(selfupdate.status()["state"], "failed")

    def test_the_bot_tells_it(self):
        """С «ничего не было» вместо «готово» бот молчал бы: обновление начато из него, а чем кончилось — не сказано."""
        cls = next(c for c in vars(v19).values() if isinstance(c, type) and hasattr(c, "test_update_announced_after_restart"))
        t = cls("test_update_announced_after_restart")
        t.setUp()
        self.addCleanup(t.doCleanups)
        self.addCleanup(t.tearDown)
        for log in ("▸ Starting\n", "exit=0\n"):
            self.record(log, to=self.V)
            if not log.startswith("exit"):
                self.installing()
            elif os.path.exists(selfupdate.INSTALLING):
                os.unlink(selfupdate.INSTALLING)
            t.bot._st["update"] = {"to": self.V, "t": time.time()}
            n = len(t.tg.texts())
            self.assertIs(telegram.bot_ops.update_state, selfupdate.status)
            t.run_updates()
            self.assertEqual(len(t.tg.texts()), n + 1)
            self.assertIn(self.V, t.tg.texts()[-1])
            self.assertNotIn("update", t.bot._st)

    def test_the_server_restarted_halfway(self):
        """Я8б.02: питание пропало — панель 45 минут писала «Обновление…» и не давала нажать снова."""
        self.record("▸ Updating the AmneziaWG container\n")
        self.assertEqual(selfupdate.status()["state"], "running")
        self.boot = "boot-2"
        self.assertEqual(selfupdate.status()["state"], "failed")
        self.assertEqual(selfupdate.start("1.26.0", "999.0.0")["state"], "running")        # и нажать снова — можно
        self.record("✓ Done\nexit=0\n")                                                   # кончилось до перезагрузки — как кончилось
        self.assertEqual(selfupdate.status()["state"], "done")

    def dead(self):
        """Замок остался, а процесса с этим номером нет — как после `kill -9` или нехватки памяти."""
        p = subprocess.Popen(["true"])
        p.wait()
        write(selfupdate.INSTALL_LOCK, f"{p.pid}\n")

    def test_the_installer_is_killed_with_its_job(self):
        """Не хватило памяти — и система убила всю задачу вместе с оболочкой: `exit=` писать некому. Стенд: 45 минут «идёт», кнопка заперта."""
        old = lambda s: os.utime(selfupdate.LOG, (time.time() - s,) * 2)  # noqa: E731
        self.dead()
        self.record("▸ x\n", ago=90)
        old(60)
        self.assertEqual(selfupdate.status()["state"], "failed")
        self.record("▸ x\n", ago=90)                                                      # только что дописал — оболочка допишет и `exit=`
        self.assertEqual(selfupdate.status()["state"], "running")
        self.record("▸ x\n", ago=30)                                                      # едва начал: номер в замке — прошлого установщика
        old(20)
        self.assertEqual(selfupdate.status()["state"], "running")
        self.record("▸ x\n", ago=90)
        os.unlink(selfupdate.LOG)
        self.assertEqual(selfupdate.status()["state"], "failed")
        with subprocess.Popen(["bash", "-c", "read -r _"], stdin=subprocess.PIPE) as p:   # жив и долго молчит (сборка): идёт
            write(selfupdate.INSTALL_LOCK, f"{p.pid}\n")
            self.record("▸ Building\n", ago=900)
            old(600)
            self.assertEqual(selfupdate.status()["state"], "running")
            p.stdin.close()
        os.unlink(selfupdate.INSTALL_LOCK)                                                # замка нет (нет flock): не знаем
        self.assertEqual(selfupdate.status()["state"], "running")

    def test_no_boot_number(self):
        """Запись прежнего выпуска или /proc не прочитался: не знаем — идёт, пока не вышел срок."""
        self.record("▸ x\n", boot=None)
        self.assertEqual(selfupdate.status()["state"], "running")
        self.record("▸ x\n")
        self.boot = ""
        self.assertEqual(selfupdate.status()["state"], "running")
        self.record("▸ x\n", ago=selfupdate.STALE + 1)
        self.assertEqual(selfupdate.status()["state"], "failed")

    def test_clocks_do_not_matter(self):
        """Часы после загрузки поправил интернет: обновление, которое идёт, не «оборвалось»."""
        self.record("▸ x\n", ago=3000 - selfupdate.STALE)                                 # начато «позже», чем сейчас
        self.assertEqual(selfupdate.status()["state"], "running")
        self.record("▸ x\n", ago=600)
        with mock.patch.object(hostnet, "uptime", return_value=5):
            self.assertEqual(selfupdate.status()["state"], "running")


class BootIdTest(unittest.TestCase):
    def test_read(self):
        """Тот же номер, что писали прежние выпуски в addrs.json: без перевода строки."""
        with tempfile.TemporaryDirectory() as t:
            write(os.path.join(t, "b"), "0f1e\n")
            self.assertEqual((hostnet.boot_id(os.path.join(t, "b")), hostnet.boot_id(os.path.join(t, "none"))), ("0f1e", ""))


class StartTest(_Jobs):
    PARTS = ((selfupdate, lambda: selfupdate.start("1.26.0", "999.0.0"), "awg-router-update", "err.update_running"),
             (kernelmod, lambda: kernelmod.start(), "awg-router-kernel", "eng.inst_running"))

    def run_cmds(self):
        return [c for c in self.host if c[0] == "systemd-run"]

    def test_the_boot_is_written(self):
        for _, start, _, _ in self.PARTS:
            self.assertEqual(start()["state"], "running")
        self.assertEqual(selfupdate._read_state()["boot"], "boot-1")
        self.assertEqual(kernelmod.load()["job"]["boot"], "boot-1")
        self.assertRegex(ya6b.read("/proc/sys/kernel/random/boot_id").strip(), r"^[0-9a-f-]{36}$")

    def test_memory_ran_out(self):
        """Систему убивает одну программу, а systemd по умолчанию — всю задачу; старый systemd свойства не знает — тогда без него."""
        for _, start, unit, _ in self.PARTS:
            self.host.clear()
            start()
            cmd, = self.run_cmds()
            self.assertEqual(cmd[:5], ["systemd-run", "--unit", unit, "--collect", "--quiet"])
            self.assertIn("--property=OOMPolicy=continue", cmd[:cmd.index("/bin/bash")])
            self.assertEqual(cmd[-3:-1], ["/bin/bash", "-c"])
        for f in os.listdir(self.t):
            os.unlink(os.path.join(self.t, f))
        self.answer = lambda cmd: (Proc(3) if cmd[:2] == ["systemctl", "is-active"] else
                                   Proc(1, err="Unknown assignment: OOMPolicy=continue") if any("OOMPolicy" in x for x in cmd) else Proc(0))
        for _, start, _, _ in self.PARTS:
            self.host.clear()
            self.assertEqual(start()["state"], "running")
            first, second = self.run_cmds()
            self.assertEqual([x for x in first if "OOMPolicy" not in x], second)

    def test_another_refusal_is_said_once(self):
        self.answer = lambda cmd: Proc(3) if cmd[:2] == ["systemctl", "is-active"] else Proc(1, err="Failed to connect to bus") if cmd[0] == "systemd-run" else Proc(0)
        for _, start, _, _ in self.PARTS:
            self.host.clear()
            with self.assertRaises(selfupdate.MsgError) as cm:
                start()
            self.assertEqual((cm.exception.msg.key, cm.exception.msg.p), ("err.update_start", {"error": "Failed to connect to bus"}))
            self.assertEqual(len(self.run_cmds()), 1)
        self.assertEqual((selfupdate.status()["state"], kernelmod.status()["state"]), ("idle", "idle"))

    def test_two_presses_at_once(self):
        """Я8б.04: второй получал строку systemd, а запись о первом стиралась."""
        for _, start, unit, busy in self.PARTS:
            self.host.clear()
            began = []

            def answer(cmd):
                if cmd[:2] == ["systemctl", "is-active"]:
                    time.sleep(0.05)                     # оба успели спросить «идёт?» — и обоим «нет»
                    return Proc(3)
                if cmd[0] == "systemd-run":
                    began.append(cmd)
                    return Proc(0) if len(began) == 1 else Proc(1, err=f"Unit {unit}.service was already loaded or has a fragment file")
                return Proc(0)
            self.answer = answer
            got = []

            def press(start=start, got=got):
                try:
                    got.append(start()["state"])
                except selfupdate.MsgError as e:
                    got.append(e.msg.key)
            ts = [threading.Thread(target=press) for _ in range(3)]
            for t in ts:
                t.start()
            for t in ts:
                t.join(20)
            self.assertEqual(sorted(got), sorted(["running", busy, busy]))
            self.assertEqual(len(began), 1)
        self.assertEqual(selfupdate.status()["to"], "999.0.0")
        self.assertEqual(kernelmod.status()["state"], "running")

    def test_a_refusal_lets_the_lock_go(self):
        self.answer = lambda cmd: Proc(1)
        for _, start, _, _ in self.PARTS:
            for _ in range(2):
                with self.assertRaises(selfupdate.MsgError) as cm:
                    start()
                self.assertEqual(cm.exception.msg.key, "err.update_no_systemd")

    def test_the_module_cut_off_by_a_reboot(self):
        kernelmod.start()
        self.assertEqual(kernelmod.status()["state"], "running")
        self.boot = "boot-2"
        self.assertEqual(kernelmod.status()["state"], "failed")
        kernelmod.update(job={"started": time.time() - kernelmod.STALE - 1, "boot": "boot-2"})
        self.assertEqual(kernelmod.status()["state"], "failed")                           # срок у неё свой — полчаса
        kernelmod.update(job={"started": time.time() - kernelmod.STALE + 60, "boot": "boot-2"})
        self.assertEqual(kernelmod.status()["state"], "running")
        UpdateStateTest.dead(self)                                                        # убита — и журнал у неё свой
        os.utime(kernelmod.LOG, (time.time() - 60,) * 2)
        write(selfupdate.LOG, "x")
        self.assertEqual(kernelmod.status()["state"], "failed")
        os.utime(kernelmod.LOG)
        os.utime(selfupdate.LOG, (1, 1))
        self.assertEqual(kernelmod.status()["state"], "running")


class PageTest(unittest.TestCase):
    """Страница, открытая во время «Обновить»: перезагрузка — одна."""

    def state(self, v, **up):
        import test_v127_s32e as s32e
        s = s32e.st([s32e.row("Ka", "Анна")])
        s["version"] = {"current": v, "latest": "1.28.0", "available": v != "1.28.0", "error": None, "update": up}
        return s

    def test_one_reload(self):
        """Ответы — те, что даёт status() новой панели: «готово», пока установщик ещё прибирает, и потом."""
        code = ('let n = 0; location.reload = () => { n++; pageOf = ""; updatingTo = sessionStorage.getItem("awgr.updating") || ""; };'
                'setUpdating("1.28.0"); let k = 2; const go = async (v, u) => { STATE.version = { ...STATE.version, current: v, available: v !== "1.28.0", update: u };'
                ' STATE.tag = String(k++); await refresh(true); };'
                'await go("1.27.0", { state: "running", to: "1.28.0" }); const before = n;'
                'for (let i = 0; i < 6; i++) await go("1.28.0", { state: "done", to: "1.28.0", exit: null });'
                'await go("1.28.0", { state: "done", to: "1.28.0", exit: 0 });'
                'return [before, n, updatingTo, headerState()[0]];')
        before, after, left, _ = page(code, self.state("1.27.0", state="running", to="1.28.0"), tab="system")
        self.assertEqual((before, after, left), (0, 1, ""))

    def test_the_news_and_not_the_old_failure(self):
        """Я8б.03 на экране: «готово» о прежней — видна новость о следующей, и на «Системе», и полосой на других вкладках."""
        for lang in ("ru", "en", "zh", "fa"):
            html, line = page('return [updateNotice(), (() => { tab = "clients"; return banners(); })()];',
                              self.state("1.27.0", state="done", to="1.27.0", exit=1), lang=lang, tab="system")
            self.assertIn("1.28.0", html)
            self.assertNotIn("1.27.0", html)
            self.assertNotIn("1.27.0", line)

    def test_the_check_says_it_in_words(self):
        """Я8б.18: «<urlopen error timed out>» → словами на языке человека."""
        for lang, want in (("ru", "GitHub не отвечает с этого сервера"), ("en", "GitHub does not answer from this server"),
                           ("zh", "此服务器收不到 GitHub 的响应"), ("fa", "پاسخی از GitHub به این سرور نمی‌رسد")):
            srv = 'return m === "POST" && u === "update/check" ? { error: { $t: "err.github_silent", p: {} }, available: false } : {};'
            s = self.state("1.28.0", state="idle")
            got = page('render(); await press("#upd-check"); await wait(20); return TOASTS();', s, lang=lang, srv=srv, tab="system")
            self.assertTrue(any(want in x for x in got), (lang, got))
            self.assertFalse(any("object" in x or "$t" in x for x in got))
        # вставка в чужую строку — отдельным куском со своей стороной по первой букве: с «GitHub» впереди персидские слова шли бы слева направо
        self.assertRegex(want, r"^[\u0600-\u06ff]")
        srv = srv.replace('{ $t: "err.github_silent", p: {} }', '"HTTP Error 504: Gateway Time-out"')
        self.assertTrue(any("HTTP Error 504" in x for x in page('render(); await press("#upd-check"); await wait(20); return TOASTS();', s, srv=srv, tab="system")))


# ============================================================================ «Проверить»
class CheckTest(unittest.TestCase):
    def check(self, *errors):
        seen, left = [], list(errors)

        def urlopen(req, timeout, context=None):
            seen.append((req.full_url, timeout))
            raise left.pop(0)
        uc = updates.UpdateChecker()
        uc.latest = "1.25.0"
        with mock.patch.object(updates.srcnet, "urlopen", urlopen), self.assertLogs("awgr.updates", "INFO") as log:
            uc.check()
        self.assertEqual(uc.latest, "1.25.0")
        for e in errors:
            if isinstance(e, urllib.error.HTTPError):
                e.close()
        return uc.error, seen, log.output

    def test_silent(self):
        """Два адреса — не больше восьми секунд на каждый; строка Python — в журнале."""
        for e in (TimeoutError("timed out"), urllib.error.URLError(TimeoutError("timed out")), urllib.error.URLError(socket.gaierror(-3, "Temporary failure")),
                  ConnectionResetError(104, "reset")):
            err, seen, log = self.check(e, e)
            self.assertIsInstance(err, Msg)
            self.assertEqual((err.key, err.p), ("err.github_silent", {}))
            self.assertEqual(seen, [(updates.RELEASE_URL, 8), (updates.API_URL, 8)])
            self.assertTrue(any(str(e) in x for x in log[1:]), log)

    def test_an_answer_is_shown_as_it_is(self):
        """GitHub ответил отказом, или его сертификат «ещё не действует» (часы сервера): «не отвечает» было бы неправдой."""
        boom = lambda: urllib.error.HTTPError("u", 504, "Gateway Time-out", {}, None)  # noqa: E731
        self.assertEqual(self.check(boom(), boom())[0], "HTTP Error 504: Gateway Time-out")
        cert = ssl.SSLCertVerificationError(1, "certificate is not yet valid")
        self.assertIn("certificate is not yet valid", self.check(urllib.error.URLError(cert), urllib.error.URLError(cert))[0])
        self.assertEqual(self.check(ValueError("no release"), ValueError("no tag_name"))[0], "no tag_name")

    def test_other_branch_too(self):
        with mock.patch.object(updates, "BRANCH", "dev"):
            self.assertEqual(self.check(TimeoutError("x"))[1], [(updates.URL, 8)])

    def test_through_the_api(self):
        """Ответ «Проверить» и состояние — то, что переводит страница; «обновить» после этого — «новой версии нет»."""
        def urlopen(req, timeout, context=None):
            raise TimeoutError("timed out")
        keep = {k: getattr(api_server.updates, k) for k in ("latest", "error", "checked")}
        self.addCleanup(lambda: [setattr(api_server.updates, k, v) for k, v in keep.items()])
        api_server.updates.latest = None
        with mock.patch.object(updates.srcnet, "urlopen", urlopen), mock.patch.object(api_server, "_last_check", 0.0):
            r = to_json(api_server.update_check(None))
        self.assertEqual(r["error"], {"$t": "err.github_silent", "p": {}})
        json.dumps(to_json(api_server.updates.status()))


if __name__ == "__main__":
    unittest.main()

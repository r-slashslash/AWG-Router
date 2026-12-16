"""1.10.6: код ставится из архива последнего релиза (у него есть счётчик скачиваний),
и версия для «доступно обновление» берётся оттуда же.

python3 -m unittest discover tests
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app import updates  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")


class FakeResp:
    def __init__(self, url="", body=b""):
        self.url, self.body = url, body

    def geturl(self):
        return self.url

    def read(self, n=-1):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def opener(release=None, branch=None, api=None):
    """urlopen-заглушка: release — куда переадресует /releases/latest, branch — версия в version.py, api — tag_name
    ответа api.github.com (404 — релизов нет; None — не отвечает)."""
    calls = []

    def urlopen(req, timeout=None):
        calls.append((req.get_method(), req.full_url))
        if req.full_url == updates.RELEASE_URL:
            if release is None:
                raise OSError("unreachable")
            return FakeResp(url=release)
        if req.full_url == updates.API_URL:
            if api is None:
                raise OSError("unreachable")
            if api == 404:
                import urllib.error
                raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)
            return FakeResp(body=json.dumps({"tag_name": api, "body": "x" * 5000}).encode())
        if req.full_url == updates.URL:
            if branch is None:
                raise OSError("unreachable")
            return FakeResp(body=f'VERSION = "{branch}"\n'.encode())
        raise AssertionError(req.full_url)
    return urlopen, calls


class UpdateCheckTest(unittest.TestCase):
    def test_latest_release_wins(self):
        urlopen, calls = opener(release="https://github.com/r-slashslash/AWG-Router/releases/tag/v9.1.2",
                                branch="9.9.9")
        with mock.patch("urllib.request.urlopen", urlopen):
            self.assertEqual(updates.latest_version(), "9.1.2")
        self.assertEqual(calls, [("HEAD", updates.RELEASE_URL)])   # version.py не нужен

    def test_no_release_falls_back_to_branch(self):
        # /releases/latest без релизов переадресует на список релизов — версии в адресе нет; API отвечает 404
        for release in ("https://github.com/r-slashslash/AWG-Router/releases", None):
            urlopen, _ = opener(release=release, branch="1.2.3", api=404)
            with mock.patch("urllib.request.urlopen", urlopen):
                self.assertEqual(updates.latest_version(), "1.2.3")

    def test_github_down_asks_the_api_not_the_branch(self):
        """Л10.10: github.com не ответил — версия выпуска из api.github.com (как install.sh), а не из ветки main, где
        может лежать ещё не опубликованный выпуск: «вышла 1.26.0», а «Обновить» ставила прежний."""
        urlopen, calls = opener(release=None, branch="9.9.9", api="v1.25.0")
        with mock.patch("urllib.request.urlopen", urlopen):
            self.assertEqual(updates.latest_version(), "1.25.0")
        self.assertNotIn(updates.URL, [c[1] for c in calls])
        # не ответил и API — ошибка, версия у проверки прежняя, ветку не спрашиваем
        urlopen, calls = opener(release=None, branch="9.9.9", api=None)
        with mock.patch("urllib.request.urlopen", urlopen):
            with self.assertRaises(OSError):
                updates.latest_version()
        self.assertNotIn(updates.URL, [c[1] for c in calls])
        uc = updates.UpdateChecker()
        uc.latest = "1.25.0"
        with mock.patch("urllib.request.urlopen", urlopen):
            uc.check()
        self.assertEqual(uc.latest, "1.25.0")
        self.assertTrue(uc.error)

    def test_other_branch_reads_only_version_py(self):
        urlopen, calls = opener(release="https://github.com/x/y/releases/tag/v9.0.0", branch="2.0.0")
        with mock.patch("urllib.request.urlopen", urlopen), mock.patch.object(updates, "BRANCH", "dev"):
            self.assertEqual(updates.latest_version(), "2.0.0")
        self.assertEqual([c[0] for c in calls], ["GET"])

    def test_checker_status(self):
        urlopen, _ = opener(release="https://github.com/a/b/releases/tag/v999.0.0")
        uc = updates.UpdateChecker()
        with mock.patch("urllib.request.urlopen", urlopen):
            uc.check()
        self.assertEqual(uc.latest, "999.0.0")
        self.assertTrue(uc.available)
        self.assertIsNone(uc.error)
        urlopen, _ = opener()                                   # GitHub не отвечает вовсе
        with mock.patch("urllib.request.urlopen", urlopen):
            uc.check()
        self.assertTrue(uc.error)
        self.assertEqual(uc.latest, "999.0.0")                  # прежнее значение остаётся


@unittest.skipUnless(shutil.which("bash") and shutil.which("tar"), "needs bash and tar")
class FetchCodeTest(unittest.TestCase):
    """fetch_code из install.sh с подменённым curl: какие адреса и в каком порядке."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        src = os.path.join(self.tmp, "src", "awg-router")
        os.makedirs(src)
        for n in ("marker", "docker-compose.yml", "install.sh"):
            with open(os.path.join(src, n), "w") as f:
                f.write("ok")
        self.tgz = os.path.join(self.tmp, "good.tgz")
        with tarfile.open(self.tgz, "w:gz") as t:
            t.add(src, arcname="awg-router")
        with open(os.path.join(ROOT, "install.sh")) as f:
            m = re.search(r"^fetch_code\(\) \{.*?^\}\n", f.read(), re.S | re.M)
        self.func = m.group(0)
        bindir = os.path.join(self.tmp, "bin")
        os.makedirs(bindir)
        # curl: пишет адрес в лог; CODES — «адрес=код ответа» (по умолчанию 200, 000 — нет сети);
        # 200 отдаёт архив (или его .sha256 = SUM, или ответ API о релизе = API_JSON),
        # -w печатает код, -f при ошибке — выход 22
        with open(os.path.join(bindir, "curl"), "w") as f:
            f.write(textwrap.dedent("""\
                #!/usr/bin/env bash
                out=""; url=""; w=""; fail=0
                while [ $# -gt 0 ]; do
                  case "$1" in
                    -o) out="$2"; shift 2 ;; -w) w="$2"; shift 2 ;; -H|--retry|--max-time) shift 2 ;;
                    --*) shift ;; -*) [[ "$1" == *f* ]] && fail=1; shift ;; *) url="$1"; shift ;;
                  esac
                done
                echo "$url" >> "$CURL_LOG"
                code=200
                for p in $CODES; do [ "${p%%=*}" = "$url" ] && code="${p#*=}"; done
                [ -n "$w" ] && printf '%s' "$code"
                [ "$code" = 000 ] && exit 7
                if [ "$code" != 200 ]; then [ "$fail" = 1 ] && exit 22; [ -n "$out" ] && echo "Not Found" > "$out"; exit 0; fi
                if [ "$url" = "$API" ]; then
                  if [ -n "$out" ]; then cp "$API_JSON" "$out"; else cat "$API_JSON"; fi
                elif [[ "$url" == *.sha256 || "$url" == "$API_SUM" ]]; then
                  if [ -n "$out" ]; then echo "$SUM  awg-router.tar.gz" > "$out"; else echo "$SUM  awg-router.tar.gz"; fi
                else cp "$GOOD_TGZ" "$out"; fi
                """))
        os.chmod(os.path.join(bindir, "curl"), 0o755)
        with open(self.tgz, "rb") as f:
            self.sum = hashlib.sha256(f.read()).hexdigest()
        self.api_json = os.path.join(self.tmp, "release.json")
        self.write_api_json()
        self.env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "GOOD_TGZ": self.tgz,
                    "CURL_LOG": os.path.join(self.tmp, "curl.log"), "API": self.API,
                    "API_SUM": self.ASSET + "2", "API_JSON": self.api_json}

    def write_api_json(self, indent=2, assets=("awg-router.tar.gz", "awg-router.tar.gz.sha256")):
        """Ответ api.github.com о релизе: поля в том же порядке, что у настоящего (1.19.2)."""
        user = {"login": "github-actions[bot]", "url": "https://api.github.com/users/github-actions%5Bbot%5D"}
        rel = {"url": "https://api.github.com/repos/o/r/releases/9",
               "assets_url": "https://api.github.com/repos/o/r/releases/9/assets",
               "author": user, "tag_name": "v1.0.0", "name": "v1.0.0",
               "assets": [{"url": f"{self.ASSET}{i}", "id": i, "name": n, "label": "", "uploader": user,
                           "browser_download_url": f"https://github.com/o/r/releases/download/v1.0.0/{n}"}
                          for i, n in enumerate(assets + ("sbom-panel.spdx.json",), 1)],
               "body": 'notes with "url": "https://api.github.com/repos/o/r/releases/assets/7"'}
        with open(self.api_json, "w") as f:
            json.dump(rel, f, indent=indent, separators=None if indent else (",", ":"))

    def run_fetch(self, branch="main", src_url="", codes="", sum=None):
        dest = os.path.join(self.tmp, "dest")
        shutil.rmtree(dest, ignore_errors=True)
        open(self.env["CURL_LOG"], "w").close()
        script = (f'REPO=o/r; BRANCH={branch}; AWGR_SRC_URL="{src_url}"\n{self.func}\n'
                  f'fetch_code "{dest}"')
        r = subprocess.run(["bash", "-uo", "pipefail", "-c", script],
                           env={**self.env, "CODES": codes, "SUM": self.sum if sum is None else sum},
                           capture_output=True, text=True)
        with open(self.env["CURL_LOG"]) as f:
            urls = f.read().split()
        ok = os.path.exists(os.path.join(dest, "marker"))
        return r.returncode, urls, ok

    REL = "https://github.com/o/r/releases/latest/download/awg-router.tar.gz"
    MAIN = "https://codeload.github.com/o/r/tar.gz/refs/heads/main"
    API = "https://api.github.com/repos/o/r/releases/latest"
    ASSET = "https://api.github.com/repos/o/r/releases/assets/"

    def test_release_first(self):
        rc, urls, ok = self.run_fetch()
        self.assertEqual((rc, urls, ok), (0, [self.REL, self.REL + ".sha256"], True))

    def test_branch_only_when_no_release(self):
        rc, urls, ok = self.run_fetch(codes=f"{self.REL}=404")
        self.assertEqual((rc, urls, ok), (0, [self.REL, self.MAIN], True))

    def test_network_error_never_falls_back_to_branch(self):
        """1.12.2: сбой сети при скачивании релиза — ошибка, а не неопубликованный код из main."""
        for code in ("000", "503", "403"):
            rc, urls, ok = self.run_fetch(codes=f"{self.REL}={code} {self.API}={code}")
            self.assertEqual((urls, ok), ([self.REL, self.API], False), code)
            self.assertNotEqual(rc, 0, code)

    def test_api_fallback(self):
        """1.19.3: github.com отвечает 504 на /releases/download/ — те же файлы через api.github.com."""
        for indent in (2, None):                                # как сейчас и JSON одной строкой
            self.write_api_json(indent)
            rc, urls, ok = self.run_fetch(codes=f"{self.REL}=504")
            self.assertEqual((rc, urls, ok), (0, [self.REL, self.API, self.ASSET + "1", self.ASSET + "2"], True),
                             indent)

    def test_api_fallback_checks_sum(self):
        rc, urls, ok = self.run_fetch(codes=f"{self.REL}=504", sum="0" * 64)
        self.assertEqual((urls, ok), ([self.REL, self.API, self.ASSET + "1", self.ASSET + "2"], False))
        self.assertNotEqual(rc, 0)

    def test_api_fallback_never_installs_branch(self):
        """Ни 404 файла через API, ни релиз без файла суммы не превращаются в «релиза нет»."""
        rc, urls, ok = self.run_fetch(codes=f"{self.REL}=504 {self.ASSET}1=404")
        self.assertEqual((urls, ok), ([self.REL, self.API, self.ASSET + "1"], False))
        self.assertNotEqual(rc, 0)
        self.write_api_json(assets=("awg-router.tar.gz",))
        rc, urls, ok = self.run_fetch(codes=f"{self.REL}=504")
        self.assertEqual((urls, ok), ([self.REL, self.API], False))
        self.assertNotEqual(rc, 0)

    def test_checksum_mismatch(self):
        rc, urls, ok = self.run_fetch(sum="0" * 64)
        self.assertEqual((urls, ok), ([self.REL, self.REL + ".sha256"], False))
        self.assertNotEqual(rc, 0)
        rc, urls, ok = self.run_fetch(codes=f"{self.REL}.sha256=404")      # без файла суммы — тоже нет
        self.assertFalse(ok)
        self.assertNotEqual(rc, 0)

    def test_both_missing(self):
        rc, urls, ok = self.run_fetch(codes=f"{self.REL}=404 {self.MAIN}=404")
        self.assertNotEqual(rc, 0)
        self.assertFalse(ok)

    def test_other_branch_and_override(self):
        rc, urls, _ = self.run_fetch(branch="dev")
        self.assertEqual(urls, ["https://codeload.github.com/o/r/tar.gz/refs/heads/dev"])
        rc, urls, _ = self.run_fetch(src_url="https://example.org/x.tgz")
        self.assertEqual(urls, ["https://example.org/x.tgz"])

    def test_broken_archive_is_refused(self):
        with open(self.tgz, "wb") as f:                         # не архив — например, страница ошибки
            f.write(b"<html>")
        with open(self.tgz, "rb") as f:
            self.sum = hashlib.sha256(f.read()).hexdigest()
        rc, urls, ok = self.run_fetch()
        self.assertEqual(urls, [self.REL, self.REL + ".sha256"])
        self.assertNotEqual(rc, 0)
        rc, urls, ok = self.run_fetch(codes=f"{self.REL}=404")            # архив ветки тоже проверяется
        self.assertEqual(urls, [self.REL, self.MAIN])
        self.assertNotEqual(rc, 0)



class WorkflowTest(unittest.TestCase):
    def test_archive_layout_matches_installer(self):
        """Архив релиза распаковывается так же, как архив ветки: один каталог верхнего уровня."""
        with open(os.path.join(ROOT, ".github", "workflows", "release.yml")) as f:
            wf = f.read()
        self.assertIn("--prefix=awg-router/", wf)
        self.assertIn("awg-router.tar.gz", wf)
        with open(os.path.join(ROOT, "install.sh")) as f:
            self.assertIn("releases/latest/download/awg-router.tar.gz", f.read())


if __name__ == "__main__":
    unittest.main()

"""Проверка новой версии на GitHub (раз в 6 часов).

Ветка main: версия — тег последнего релиза (github.com/…/releases/latest переадресует на
/releases/tag/vX.Y.Z), потому что install.sh ставит архив этого релиза. github.com не ответил — тот же
вопрос к api.github.com (как install.sh с 1.19.3, fetch_code); app/version.py из ветки — только когда
релизов нет совсем (404), как install.sh, который тогда берёт архив ветки. Не ответил и API — версия
прежняя: иначе панель объявляла код ветки, ещё не выпущенный, а «Обновить» ставила прежний релиз (Л10.10).
Другая ветка (AWGR_BRANCH): только app/version.py из неё.
"""
from __future__ import annotations

import json
import logging
import os
import re
import ssl
import threading
import time
import urllib.error
import urllib.request

from . import srcnet
from .i18n import Msg
from .version import VERSION

log = logging.getLogger("awgr.updates")

REPO = os.environ.get("AWGR_REPO", "r-slashslash/AWG-Router")
BRANCH = os.environ.get("AWGR_BRANCH", "main")
URL = f"https://raw.githubusercontent.com/{REPO}/{BRANCH}/app/version.py"
RELEASE_URL = f"https://github.com/{REPO}/releases/latest"
API_URL = f"https://api.github.com/repos/{REPO}/releases/latest"
INTERVAL = 6 * 3600
TIMEOUT = 8          # с, на каждый адрес: GitHub молчит — «Проверить» ждала 40 секунд (Я8б.18); из России он отвечает за 0,4–1,2 с


def release_version() -> str:
    """Версия последнего релиза по адресу, на который переадресует /releases/latest."""
    req = urllib.request.Request(RELEASE_URL, method="HEAD")
    with srcnet.urlopen(req, TIMEOUT) as r:
        final = r.geturl()
    m = re.search(r"/releases/tag/v?(\d+(?:\.\d+)+)/?\Z", final)
    if not m:
        raise ValueError("no release")
    return m.group(1)


class NoRelease(Exception):
    """У репозитория нет ни одного опубликованного релиза (API ответил 404)."""


def api_release_version() -> str:
    """Версия последнего релиза по api.github.com (поле tag_name); 404 — релизов нет (NoRelease)."""
    req = urllib.request.Request(API_URL, headers={"Accept": "application/vnd.github+json"})
    try:
        with srcnet.urlopen(req, TIMEOUT) as r:
            data = json.loads(r.read(2 << 20).decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        e.close()
        if e.code == 404:
            raise NoRelease() from None
        raise
    m = re.fullmatch(r"v?(\d+(?:\.\d+)+)", str((data or {}).get("tag_name") or "") if isinstance(data, dict) else "")
    if not m:
        raise ValueError("no tag_name")
    return m.group(1)


def branch_version() -> str:
    req = urllib.request.Request(URL, headers={"Cache-Control": "no-cache"})
    with srcnet.urlopen(req, TIMEOUT) as r:
        text = r.read(4096).decode("utf-8", "replace")
    m = re.search(r'VERSION\s*=\s*"([\d.]+)"', text)
    if not m:
        raise ValueError("no VERSION")
    return m.group(1)


def latest_version() -> str:
    if BRANCH == "main":
        try:
            return release_version()
        except Exception as e:  # noqa: BLE001
            log.info("latest release: %s", str(e)[:200])
        try:
            return api_release_version()
        except NoRelease:
            pass                        # релизов нет — install.sh берёт архив ветки, и версия — из неё
    return branch_version()


def parse(v: str) -> tuple[int, ...]:
    try:
        return tuple(int(x) for x in v.strip().split("."))
    except ValueError:
        return (0,)


class UpdateChecker:
    def __init__(self, on_new=None):
        self.latest: str | None = None
        self.checked: float | None = None
        self.error: Msg | str | None = None
        self.on_new = on_new          # вызов(версия) — один раз на каждую новую версию
        self._announced: str | None = None

    @property
    def available(self) -> bool:
        return bool(self.latest) and parse(self.latest) > parse(VERSION)

    def status(self) -> dict:
        return {"current": VERSION, "latest": self.latest, "available": self.available,
                "checked": self.checked, "error": self.error}

    def check(self) -> None:
        try:
            self.latest = latest_version()
            self.error = None
        except Exception as e:  # noqa: BLE001
            # не ответил вовсе — словами (Я8б.18), строка Python — только в журнал. Ответил отказом или не сошёлся его сертификат
            # (часы сервера) — причина в самой строке
            silent = isinstance(e, OSError) and not isinstance(e, urllib.error.HTTPError) \
                and not isinstance(getattr(e, "reason", e), ssl.SSLCertVerificationError)
            self.error = Msg("err.github_silent") if silent else str(e)[:200]
            log.info("update check: %s", str(e)[:200])
        self.checked = time.time()
        if self.available and self._announced != self.latest and self.on_new:
            self._announced = self.latest
            try:
                self.on_new(self.latest)
            except Exception:  # noqa: BLE001
                log.exception("on_new")

    def start(self, stop_ev: threading.Event) -> None:
        def loop():
            stop_ev.wait(60)            # не мешаем запуску
            while not stop_ev.is_set():
                self.check()
                stop_ev.wait(INTERVAL)
        threading.Thread(target=loop, name="updates", daemon=True).start()

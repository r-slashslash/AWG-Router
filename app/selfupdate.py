"""Обновление панели из браузера.

Панель живёт в контейнере, а обновление пересоздаёт этот контейнер. Поэтому `install.sh --update`
запускается на хосте отдельной задачей systemd (`systemd-run`, через nsenter в пространства
имён PID 1): задача не входит в cgroup контейнера и переживает его перезапуск. Вывод пишется
в data/update.log (на хосте <каталог установки>/data — это /data внутри контейнера), последняя
строка — `exit=<код>`. Новая панель после запуска видит этот журнал, браузер — новую версию.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import shlex
import threading
import time

from . import config, hostnet, srcnet, system, updates
from .i18n import Msg, MsgError
from .version import VERSION

log = logging.getLogger("awgr.selfupdate")

UNIT = "awg-router-update"
CONTAINER = "awg-router"
LOG = os.path.join(config.DATA_DIR, "update.log")
STATE = os.path.join(config.DATA_DIR, "update.json")
STALE = 45 * 60                 # дольше этого обновление не идёт — считаем, что оно оборвалось
# install.sh пишет этот файл, пока работает (и из консоли: `awg-router update`, повторная установка): открытая
# страница панели показывает «Обновление…», а не «Нет связи», когда панель заменяют
INSTALLING = os.path.join(config.DATA_DIR, "installing")
DIR_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,200}\Z")
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
CMD = "awg-router update"


class UpdateError(MsgError):
    pass


def _host(cmd: list[str], timeout: int = 30):
    """Команда на хосте: все пространства имён PID 1 (у контейнера pid: host)."""
    return system.run(["nsenter", "-t", "1", "-m", "-u", "-i", "-n", "-p", "--"] + cmd,
                      timeout=timeout, check=False)


_dir: str | None = None          # папка установки по ответу Docker: у работающей панели она не меняется (host_dir)


def host_dir() -> str:
    """Каталог установки на хосте: из метки Compose или из источника тома /data. Удачный ответ помнится: другая папка — другой
    контейнер панели. Иначе Docker, который молчит (а контейнеры живут), каждый проход отнимал у правил подсети WireGuard и
    SOCKS5 — их файлы лежат в этой папке: WireGuard закрывался, а пользователи SOCKS5 шли мимо выходов (Ч6.01)."""
    global _dir
    if _dir:
        return _dir
    try:
        c = system.docker_get(f"/containers/{CONTAINER}/json") or {}
    except OSError:
        c = {}
    d = ((c.get("Config") or {}).get("Labels") or {}).get("com.docker.compose.project.working_dir")
    if not d:
        for m in c.get("Mounts") or []:
            if m.get("Destination") in ("/data", config.DATA_DIR) and m.get("Source"):
                d = os.path.dirname(m["Source"].rstrip("/"))
    if not d or not DIR_RE.match(d) or ".." in d:
        raise UpdateError(Msg("err.update_dir"))
    _dir = d
    return d


def _read_state() -> dict:
    try:
        with open(STATE) as f:
            s = json.load(f)
        return s if isinstance(s, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_state(s: dict) -> None:
    with open(STATE + ".tmp", "w") as f:
        json.dump(s, f)
    os.replace(STATE + ".tmp", STATE)


def log_lines(n: int = 30, path: str | None = None) -> list[str]:
    """Последние строки журнала (по умолчанию — обновления) без цветов и строк с паролем (их печатает итоговая
    сводка)."""
    try:
        with open(path or LOG, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - 64 * 1024))
            text = f.read().decode("utf-8", "replace")
    except OSError:
        return []
    out = []
    for ln in text.replace("\r", "\n").split("\n"):
        ln = ANSI.sub("", ln).rstrip()
        if not ln.strip() or re.match(r"^\s*[|/\\-]\s*\Z", ln) or "Password:" in ln:
            continue
        out.append(ln[:300])
    return out[-n:]


# замок установщика на хосте (install.sh, install_lock): номер его процесса. Через корень PID 1 — у панели pid: host
INSTALL_LOCK = "/proc/1/root/run/awg-router-install.lock"


def _installer_alive() -> bool | None:
    """Жив ли установщик по замку: номер процесса в замке — работающий bash (как install_lock в install.sh). Замка нет или
    он не читается — None (не знаем: решает отметка, как раньше)."""
    try:
        with open(INSTALL_LOCK) as f:
            pid = f.read().strip()
    except OSError:
        return None
    if not pid.isdigit():
        return None
    try:
        return os.path.basename(os.readlink(f"/proc/{pid}/exe")) == "bash"
    except OSError:
        return False                      # процесса нет (или уже не прочитать): установщика нет


def installer_running() -> bool:
    try:
        age = time.time() - os.path.getmtime(INSTALLING)
    except OSError:
        return False
    if age < 0:
        # часы с тех пор перевели назад: возраст ничего не говорит, и отметка оборванного установщика держала бы отложенный сервер, пока часы
        # не догонят, — верить только живому процессу (Я8б.12)
        return _installer_alive() is True
    up = hostnet.uptime()                 # отметка старше загрузки системы — установщик оборвался выключением
    if not (age < STALE and (up is None or age < up)):
        return False
    # отметка свежая, а установщика нет (убит: нехватка памяти, kill) — не ждать 45 минут: панель возвращает вход,
    # оставленный оборванным обновлением, сразу (проверка Ф, Ф2-09)
    return _installer_alive() is not False


def status() -> dict:
    """{state: idle|running|failed|done, to, started, exit}. Без журнала — он большой. Установщик запущен не из
    панели (консоль) — {"state": "running", "cli": True}."""
    st = _status()
    if st["state"] == "running" or not installer_running():
        return st
    # новая панель уже отвечает, а установщик, которого запустила кнопка, ещё прибирает за собой: это не второе обновление
    if st["state"] == "done" and st["exit"] is None and job_age(_read_state()) < STALE:
        return st
    return {"state": "running", "cli": True}


def _status() -> dict:
    s = _read_state()
    if not s.get("started"):
        return {"state": "idle"}
    code = None
    for ln in reversed(log_lines(5)):
        m = re.match(r"^exit=(\d+)\Z", ln.strip())
        if m:
            code = int(m.group(1))
            break
    if s.get("to") and updates.parse(s["to"]) <= updates.parse(VERSION):
        # эта версия уже работает, что бы ни говорил журнал. «Идёт» — и открытая страница перезагружалась двадцать раз в секунду, пока
        # установщик не допишет последнюю строку (Я8б.01); «не удалось» — и через месяц это стояло вместо новости о следующей версии,
        # хотя обновились из консоли (Я8б.03). «Ничего не было» тоже нельзя: бот не сказал бы, что обновление кончилось
        state = "done"
    elif code is None:
        state = "failed" if cut_off(s) else "running"
    else:
        state = "done" if code == 0 else "failed"
    return {"state": state, "to": s.get("to"), "from": s.get("from"),
            "started": s["started"], "exit": code}


def job_now() -> dict:
    """Запись о задаче, которую начинает кнопка: когда и при какой загрузке системы."""
    return {"started": time.time(), "boot": hostnet.boot_id(), "up": hostnet.uptime()}


def job_age(job: dict) -> float:
    """Сколько секунд назад началась задача: по времени работы системы, пока она та же, — часы переводят, и «идёт» стояло бы, пока они не
    догонят (Я8б.12). Записи прежней версии — по часам; ушли назад — «минуту»: решит, жив ли установщик."""
    up = hostnet.uptime()
    if up is not None and isinstance(job.get("up"), (int, float)) and job.get("boot") and job["boot"] == hostnet.boot_id():
        return up - job["up"]
    age = time.time() - job["started"]
    return age if age >= 0 else 60


def cut_off(job: dict, stale: float = STALE, journal: str | None = None) -> bool:
    """Задача без строки `exit=` оборвалась? Писать конец больше некому, а кнопка ждала его 45 минут (Я8б.02):
    * сервер с тех пор загрузился заново — по номеру загрузки, а не по часам: их переводят (номера нет — запись прежней версии: не знаем);
    * установщика нет — убит вместе со всей задачей (не хватило памяти, `systemctl stop`). Он берёт замок первым делом, но не мгновенно, а `exit=`
      оболочка пишет сразу после него: минута на начало и молчащий журнал на конец;
    * вышел срок."""
    boot, age = hostnet.boot_id(), job_age(job)
    if age >= stale or job.get("boot") and boot and job["boot"] != boot:
        return True
    if age < 60 or _installer_alive() is not False:
        return False
    try:
        return not 0 <= time.time() - os.path.getmtime(journal or LOG) <= 5
    except OSError:
        return True


def run_unit(unit: str, text: str, script: str):
    """Строка оболочки отдельной задачей systemd на хосте. OOMPolicy=continue: не хватило памяти и система убила одну программу — systemd по
    умолчанию останавливает всю задачу, посреди замены контейнеров, и `exit=` писать некому; так установщик видит отказ и возвращает
    прежнее сам (Я8б.02). Свойство есть с systemd 243; прежний его не знает и не запускает ничего — тогда без него."""
    cmd = ["systemd-run", "--unit", unit, "--collect", "--quiet"]
    tail = ["--description", text, "/bin/bash", "-c", script]
    p = _host(cmd + ["--property=OOMPolicy=continue"] + tail)
    return _host(cmd + tail) if p.returncode != 0 and "OOMPolicy" in (p.stderr or "") else p


def _ipv4(s) -> bool:
    if not isinstance(s, str) or not re.fullmatch(r"[0-9.]{7,15}", s):
        return False
    try:
        ipaddress.IPv4Address(s)
    except ValueError:
        return False
    return True


_start_lock = threading.Lock()


def start(current: str, target: str | None) -> dict:
    with _start_lock:                # два нажатия в одну секунду: второе видит «уже идёт», а не отказ systemd, и записи первого не стирает (Я8б.04)
        return _start(current, target)


def _start(current: str, target: str | None) -> dict:
    if status()["state"] == "running":
        raise UpdateError(Msg("err.update_running"))
    s = {**job_now(), "from": current, "to": target}
    if config.DRY_RUN:
        _write_state(s)
        _demo_run()
        return status()
    d = host_dir()
    if _host(["sh", "-c", "command -v systemd-run"]).returncode != 0:
        raise UpdateError(Msg("err.update_no_systemd", cmd=CMD))
    if _host(["test", "-f", f"{d}/install.sh"]).returncode != 0:
        raise UpdateError(Msg("err.update_dir"))
    if _host(["systemctl", "is-active", "--quiet", UNIT]).returncode == 0:
        raise UpdateError(Msg("err.update_running"))
    _write_state(s)
    with open(LOG, "w") as f:
        f.write(f"Update from the panel: {current} -> {target or '?'}\n")
    # «С какого адреса выходит сам сервер» (1.25.0): install.sh качает с него (curl --interface, AWGR_FROM)
    src = srcnet.source()
    # строка выполняется от root на хосте: в неё попадает только адрес IPv4, и тот — в кавычках (Л5.08)
    pre = f"AWGR_FROM={shlex.quote(src)} " if _ipv4(src) else ""
    script = (f'cd "{d}" && {pre}bash "{d}/install.sh" --update >>"{d}/data/update.log" 2>&1; '
              f'echo "exit=$?" >>"{d}/data/update.log"')
    p = run_unit(UNIT, "AWG Router update", script)
    if p.returncode != 0:
        _write_state({})
        raise UpdateError(Msg("err.update_start", error=(p.stderr or p.stdout).strip()[:300]))
    log.info("Update started on the host (%s): %s -> %s", d, current, target)
    return status()


def _demo_run() -> None:
    """DRY_RUN: журнал как у настоящего обновления, без сборки."""
    def run():
        steps = ["Downloading AWG Router from github.com/r-slashslash/AWG-Router …",
                 "▸ Checking the system", "  ✓ Ubuntu 24.04 LTS", "▸ Docker",
                 "  ✓ Docker 29.9.2, Compose 5.6.1, buildx 0.38.1",
                 "▸ Downloading the panel", "  ✓ Done", "▸ Starting"]
        with open(LOG, "w") as f:
            f.write("Update from the panel (demo)\n")
        for ln in steps:
            time.sleep(1.5)
            with open(LOG, "a") as f:
                f.write(ln + "\n")
        with open(LOG, "a") as f:
            f.write("exit=0\n")
    threading.Thread(target=run, name="demo-update", daemon=True).start()

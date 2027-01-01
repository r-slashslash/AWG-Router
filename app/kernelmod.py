"""Модуль ядра AmneziaWG из панели (рекомендуемый движок: в разы меньше системных ресурсов, чем amneziawg-go).

* `fit()` — подходит ли сервер (те же условия, что `kernel_fit` в install.sh): не контейнер OpenVZ/LXC,
  x86_64/aarch64, Ubuntu 22.04+ или Debian 12+.
* Кнопка «Установить модуль» — `start()`: `install.sh --install-kernel` на хосте отдельной задачей systemd
  (как обновление в selfupdate.py), журнал — data/kernel.log, последняя строка — `exit=<код>`; перед отказом — `why=…`, если
  установщик знает причину (заголовков ядра нет: новое ядро ждёт перезагрузки или ядро устарело).
* Своё состояние — data/engine.json, а не state.json: модуль принадлежит этому серверу, в резервную копию и
  восстановление он не входит. Поля: `seen` — версия модуля, на котором сервер работал (чтобы заметить, что
  модуль пропал, например после обновления ядра); `lost` — когда заметили; `disabled` — панель сама перевела
  сервер на amneziawg-go, потому что он не поднимался на модуле (`block`); `hidden` — какое оповещение скрыли.
* `block()` — запрет модуля на хосте (MODBLOCK) и выгрузка: без запрета следующий `ip link add … type amneziawg`
  загрузил бы модуль снова, и сервер опять не поднялся бы. `install.sh --install-kernel` запрет снимает.
"""
from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import threading
import time

from . import config, selfupdate, webfront
from .i18n import Msg, MsgError, msg_of

log = logging.getLogger("awgr.kernelmod")

UNIT = "awg-router-kernel"
STATE = os.path.join(config.DATA_DIR, "engine.json")
LOG = os.path.join(config.DATA_DIR, "kernel.log")
STALE = 30 * 60               # дольше сборка не идёт — считаем, что она оборвалась
MODBLOCK = "/etc/modprobe.d/awg-router-amneziawg.conf"     # те же пути, что в install.sh
MODLOAD = "/etc/modules-load.d/amneziawg.conf"
BLOCK_TEXT = ("# AWG Router: the AmneziaWG server did not come up on this kernel module, so the panel switched it\n"
              "# to amneziawg-go. `awg-router install-kernel` (or the panel's button) removes this file.\n"
              "blacklist amneziawg\ninstall amneziawg /bin/false\n")
_lock = threading.Lock()
_fit: dict | None = None
_fit_late: tuple[float, dict] | None = None      # система не ответила: (когда спросить снова, что говорить до того)
FIT_WAIT, FIT_AGAIN = 5, 300


class KernelError(MsgError):
    pass


# ------------------------------------------------------------------ своё состояние
def load() -> dict:
    try:
        with open(STATE) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def update(**kw) -> dict:
    """Поля engine.json (None — убрать); → новое состояние."""
    with _lock:
        d = load()
        for k, v in kw.items():
            if v is None:
                d.pop(k, None)
            else:
                d[k] = v
        tmp = STATE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(d, f)
        os.replace(tmp, STATE)
        return d


# ------------------------------------------------------------------ подходит ли сервер
def _os_release() -> dict:
    out = {}
    for p in ("/etc/os-release", "/usr/lib/os-release"):
        try:
            with open(webfront.host_path(p)) as f:
                for ln in f:
                    k, _, v = ln.strip().partition("=")
                    if k:
                        out[k] = v.strip().strip('"\'')
            return out
        except OSError:
            continue
    return out


def fit() -> dict:
    """{"ok": bool, "why": Msg | str | None} — один раз на запуск панели: ни система, ни процессор не меняются. Система не ответила
    за FIT_WAIT (диск завис, сервер задыхается) — «не узнать», и до следующей попытки её не спрашивать: вопрос стоит в каждом запросе страницы, и
    панель, запущенная в такую минуту, не открывалась вовсе (Я8б.06)."""
    global _fit, _fit_late
    if _fit is not None:
        return _fit
    if _fit_late is not None and time.monotonic() < _fit_late[0]:
        return _fit_late[1]
    if config.DRY_RUN:
        _fit = {"ok": True, "why": None}
        return _fit
    try:
        p = selfupdate._host(["systemd-detect-virt", "-c"], timeout=FIT_WAIT)
    except (OSError, subprocess.SubprocessError) as e:
        log.warning("is this server a container: %s", msg_of(e))
        _fit_late = (time.monotonic() + FIT_AGAIN, {"ok": False, "why": msg_of(e)})
        return _fit_late[1]
    virt = (p.stdout or "").strip()
    arch = os.uname().machine
    rel = _os_release()
    os_id, ver = rel.get("ID", ""), rel.get("VERSION_ID", "0")
    try:
        major = int(ver.split(".", 1)[0])
    except ValueError:
        major = 0
    if virt and virt != "none":
        why = Msg("eng.fit_container", virt=virt)
    elif arch not in ("x86_64", "aarch64"):
        why = Msg("eng.fit_arch", arch=arch)
    elif not ((os_id == "ubuntu" and major >= 22) or (os_id == "debian" and major >= 12)):
        why = Msg("eng.fit_os", os=(rel.get("PRETTY_NAME") or f"{os_id} {ver}").strip() or "?")
    else:
        why = None
    _fit = {"ok": why is None, "why": why}
    return _fit


# ------------------------------------------------------------------ установка кнопкой
SERVICE = re.compile(r"^(?:exit=\d+|why=.*)\Z")
# почему не нашлось заголовков ядра (install.sh, kernel_stale; доп. задача владельца 2026-12-21 05:07): новое ядро ждёт
# перезагрузки или ядро устарело — тогда и команда, которой его обновить. Команда — только такого вида: её показывают человеку
WHY_OLD = re.compile(r"why=old (apt-get update && apt-get install -y linux-image-((?:[0-9]+\.[0-9]+-)?[a-z][a-z0-9.+-]*) linux-headers-\2 && reboot)\Z")


def status() -> dict:
    """{state: idle|running|done|failed, started, exit, why?, cmd?} — как у обновления (selfupdate.status). why — почему модуль
    не встал, когда установщик это знает: "reboot" (новое ядро ждёт перезагрузки) или "old" (ядро устарело), cmd — команда."""
    s = load().get("job") or {}
    if not s.get("started"):
        return {"state": "idle"}
    code, why = None, None
    lines = selfupdate.log_lines(12, LOG)
    for ln in reversed(lines):
        m = re.match(r"^exit=(\d+)\Z", ln.strip())
        if m:
            code = int(m.group(1))
            break
    if code is None:
        state = "failed" if selfupdate.cut_off(s, STALE, LOG) else "running"
    else:
        state = "done" if code == 0 else "failed"
    out = {"state": state, "started": s["started"], "exit": code}
    if state == "failed":
        for ln in reversed(lines):
            ln = ln.strip()
            if ln == "why=reboot":
                why = {"why": "reboot", "cmd": "reboot"}
            elif m := WHY_OLD.match(ln):
                why = {"why": "old", "cmd": m.group(1)}
            if why or ln.startswith("why="):
                break
        out.update(why or {})
    return out


def log_lines(n: int = 40) -> list[str]:
    """Журнал установки для браузера — без служебных строк `exit=<код>` и `why=…`."""
    return [ln for ln in selfupdate.log_lines(n + 12, LOG) if not SERVICE.match(ln.strip())][-n:]


_start_lock = threading.Lock()            # свой: внутри start() пишет update(), а та берёт _lock


def start() -> dict:
    with _start_lock:                     # два нажатия в одну секунду (Я8б.04)
        return _start()


def _start() -> dict:
    if status()["state"] == "running":
        raise KernelError(Msg("eng.inst_running"))
    f = fit()
    if not f["ok"]:
        raise KernelError(f["why"] if isinstance(f["why"], Msg) else Msg("err.update_start", error=f["why"]))
    job = selfupdate.job_now()
    if config.DRY_RUN:
        update(job=job)
        _demo_run()
        return status()
    try:
        d = selfupdate.host_dir()
    except MsgError as e:
        raise KernelError(e.msg) from None
    if selfupdate._host(["sh", "-c", "command -v systemd-run"]).returncode != 0:
        raise KernelError(Msg("err.update_no_systemd", cmd="awg-router install-kernel"))
    if selfupdate._host(["test", "-f", f"{d}/install.sh"]).returncode != 0:
        raise KernelError(Msg("err.update_dir"))
    if selfupdate._host(["systemctl", "is-active", "--quiet", UNIT]).returncode == 0:
        raise KernelError(Msg("eng.inst_running"))
    update(job=job)
    with open(LOG, "w") as f:
        f.write("Kernel module from the panel\n")
    script = (f'cd "{d}" && AWGR_YES=y AWGR_WHY=1 bash "{d}/install.sh" --install-kernel >>"{d}/data/kernel.log" 2>&1; '
              f'echo "exit=$?" >>"{d}/data/kernel.log"')
    p = selfupdate.run_unit(UNIT, "AWG Router kernel module", script)
    if p.returncode != 0:
        update(job=None)
        raise KernelError(Msg("err.update_start", error=(p.stderr or p.stdout).strip()[:300]))
    log.info("Kernel module install started on the host (%s)", d)
    return status()


def _demo_run() -> None:
    """DRY_RUN: журнал как у настоящей установки, без сборки."""
    def run():
        steps = ["▸ AmneziaWG kernel module", "  The module is built for kernel 6.8.0-45-generic from the Amnezia PPA; "
                 "this takes a few minutes.", "  Building the module (amneziawg-dkms) …",
                 "  ✓ Kernel module loaded: version 3.1.20261113",
                 "  ✓ Loaded at boot too (/etc/modules-load.d/amneziawg.conf)"]
        with open(LOG, "w") as f:
            f.write("Kernel module from the panel (demo)\n")
        for ln in steps:
            time.sleep(1.0)
            with open(LOG, "a") as f:
                f.write(ln + "\n")
        with open(LOG, "a") as f:
            f.write("exit=0\n")
    threading.Thread(target=run, name="demo-kernel", daemon=True).start()


# ------------------------------------------------------------------ отключение после сбоя
def block() -> str | None:
    """Запретить модуль на хосте, убрать его автозагрузку и выгрузить. → ошибка выгрузки (None — выгружен).
    Не выгрузился (его ещё держит интерфейс) — запрет всё равно действует со следующей загрузки системы."""
    path = webfront.host_path(MODBLOCK)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(BLOCK_TEXT)
    try:
        os.remove(webfront.host_path(MODLOAD))
    except FileNotFoundError:
        pass
    try:
        p = selfupdate._host(["rmmod", "amneziawg"], timeout=30)
    except subprocess.TimeoutExpired:
        return "rmmod: no answer in 30 s"       # зависла — тоже «не выгрузился»: сервер надо поднять, а не ронять проход каждый раз (Я13б.03)
    if p.returncode != 0:
        return (p.stderr or p.stdout or "rmmod").strip()[:200]
    return None

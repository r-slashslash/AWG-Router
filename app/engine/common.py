"""Общее для частей движка: каталоги, журнал, состояние запущенного туннеля и помощника."""
from __future__ import annotations

import hashlib
import logging
import os
import re
import subprocess
import time

from .. import config

log = logging.getLogger("awgr.engine")

APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))     # app/: там лежат sniproxy.py и др.
RUN_DIR = "/run/awgr" if not config.DRY_RUN else os.path.join(config.DATA_DIR, "run")
LOG_DIR = os.path.join(config.DATA_DIR, "logs")
DNS_PORT = 53
# выход правила по доменам, который сейчас в блоке, хотя правило — не «Блокировать»: лимит правила с «Блокировать»,
# балансировка без рабочих выходов. Трафику — тот же блок (RoutesMixin.resolve не знает такого выхода), а DNS отличает: имена
# такого правила — отказ, а не путём клиента мимо выхода (engine/dns.dns_domains, Ч6.23)
HELD = "held"
KERNEL_MIN = 3           # старший номер версии модуля ядра, с которой он понимает AWG 3.1


def clock() -> float:
    """Часы для «сколько прошло»: назад не ходят. Настенные (time.time) переводят синхронизация времени и руки — пауза перед
    запуском программы растягивалась на весь сдвиг, а зависшая не замечалась, пока часы не догонят (Ш3.04). Бывают меньше минуты
    (сервер только загрузился): «не запускали» — отдельно (0.0), а не «давно»."""
    return time.monotonic()


def link_kind(text: str) -> str | None:
    """По `ip -d link show <интерфейс>`: kernel — модуль ядра (amneziawg или wireguard), go — amneziawg-go (tun); иначе — None."""
    return ("kernel" if re.search(r"^\s+(amneziawg|wireguard)\b", text, re.M) else
            "go" if re.search(r"^\s+tun\b", text, re.M) else None)


def _sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()[:16]


LOG_MAX, LOG_KEEP = 5 * 2**20, 2**20     # журнал помощника больше LOG_MAX — при запуске остаётся его хвост LOG_KEEP


def _trim_log(path: str) -> None:
    """Журналы sniproxy.py и dnsproxy.py дописываются при каждом запуске, и их никто не чистил: на сервере,
    где помощник часто перезапускается или пишет ошибки, файл рос бы без предела. Последнее остаётся."""
    try:
        if os.path.getsize(path) <= LOG_MAX:
            return
        with open(path, "rb") as f:
            f.seek(-LOG_KEEP, os.SEEK_END)
            tail = f.read()
        tail = tail[tail.find(b"\n") + 1:]
        with open(path, "wb") as f:
            f.write(tail)
    except OSError:
        pass


class UpRT:
    """Состояние запущенного туннеля."""

    def __init__(self, num: int, conf_hash: str, target_key: str, kind: str = "awg"):
        self.num = num
        self.kind = kind                        # awg — свой туннель awgrN | socks5 — в общей программе (engine/sox.py), туннеля нет
        self.iface = f"{config.IFACE_PREFIX}{num}"
        self.conf_hash = conf_hash
        self.target_key = target_key
        self.proc: subprocess.Popen | None = None
        self.started = time.time()
        self.socks_ip: str | None = None        # адрес прокси SOCKS5 (имя разрешает панель)
        self.engine = "go"                      # go (amneziawg-go) | kernel (модуль ядра amneziawg) | wg (WireGuard ядра)
        self.plain = False                      # обычный WireGuard (awgconf.UpstreamConf.plain)
        self.reresolved = 0.0                   # когда последний раз заново разбирали имя из Endpoint
        self.silent: float | None = None        # с какого времени не отвечает или когда сменили порт (clock; roads._fresh_port)
        self.port_said = False                  # про новый порт в этот простой уже сказано
        self.road = None                        # присмотр за запасным адресом (spare.Road)
        self.mark = 0                           # метка внешних пакетов (подключение с исходящего адреса, 1.25.0)
        self.burst: bool | None = None          # SOCKS5: прокси понимает рукопожатие одной отправкой (socks.burst_check)
        self.burst_odd = 0                      # подряд: по шагам прокси ответил, а на пачку — сброс или ни слова
        self.sox_lost: float | None = None      # SOCKS5: с какого времени программа выход не держит (clock)
        self.sox_back = 0                       # сколько раз этот срок начат заново с запуском программы, которая ещё не проработала SOX_PAUSE
        self.rev = False                        # обратный выход: ждёт звонка своего сервера (ListenPort, без Endpoint; PR #71)
        self.port = 0                           # …на этом порту хоста
        self.ruled = False                      # правила nftables с этим туннелем стоят (конец прохода, который его запустил)


class HelperRT:
    """Запущенный вспомогательный процесс (sniproxy.py, dnsproxy.py). started — по clock()."""

    def __init__(self, proc: subprocess.Popen, key: str, cfg_hash: str):
        self.proc, self.key, self.cfg_hash = proc, key, cfg_hash
        self.started = clock()
        self._beat: tuple = (None, self.started)     # пульс (mtime файла) и с какого времени он такой

    def _still(self, path: str, secs: float) -> bool:
        """Пульс не меняется дольше secs (ни одного ещё не было — secs × 4: программа разбирает списки). Время файла — только
        «тот же или новый»: сравнивать его с часами нельзя, их переводят."""
        try:
            m = os.stat(path).st_mtime_ns
        except OSError:
            m = None
        now = clock()
        if m != self._beat[0]:
            self._beat = (m, now)
        return now - self._beat[1] > (secs if m is not None else secs * 4)

    def hung(self, path: str, secs: float) -> bool:
        """Процесс жив, но его цикл событий стоит: пульс path (программа обновляет его раз в секунду) прежний дольше secs.
        Смотрим дважды: после паузы всей машины (перенос VPS на другой сервер, `docker pause`) он прежний и у живой программы —
        но только первую секунду."""
        if not self._still(path, secs):
            return False
        time.sleep(1.5)
        return self.proc.poll() is None and self._still(path, secs)

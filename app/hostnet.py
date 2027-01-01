"""Адреса хоста без внешних запросов. Панель работает в сети хоста (network_mode: host),
поэтому /proc/net здесь показывает сетевые интерфейсы и сокеты самого сервера."""
import ipaddress
import logging
import os
import threading
import time

log = logging.getLogger("awgr.hostnet")

# флаги адреса в /proc/net/if_inet6: временный, ошибка DAD, устаревший, ещё проверяется
_SKIP_FLAGS = 0x01 | 0x08 | 0x20 | 0x40
# туннели, мосты Docker и виртуальные пары — не внешние адреса сервера
_SKIP_IFACES = ("lo", "docker", "br-", "veth", "awg", "wg", "tun", "tap")


def global_ipv6(path: str = "/proc/net/if_inet6", limit: int = 4) -> list[str]:
    """Публичные IPv6-адреса сервера (глобальные, постоянные; без ULA и служебных)."""
    out = []
    try:
        with open(path) as f:
            lines = f.read().splitlines()
    except OSError:
        return out
    for line in lines:
        p = line.split()
        if len(p) < 6 or p[3] != "00":          # 00 — глобальная область
            continue
        try:
            flags = int(p[4], 16)
            ip = ipaddress.IPv6Address(int(p[0], 16))
        except ValueError:
            continue
        if flags & _SKIP_FLAGS or p[5].startswith(_SKIP_IFACES) or not ip.is_global:
            continue
        s = str(ip)
        if s not in out:
            out.append(s)
    return out[:limit]


def udp6_listening(port: int, path: str = "/proc/net/udp6") -> bool:
    """Есть ли на хосте UDP-сокет IPv6 на этом порту (AWG в режиме хоста или docker-proxy)."""
    try:
        with open(path) as f:
            lines = f.read().splitlines()[1:]
    except OSError:
        return False
    for line in lines:
        p = line.split()
        if len(p) < 2 or ":" not in p[1]:
            continue
        try:
            if int(p[1].rsplit(":", 1)[1], 16) == port:
                return True
        except ValueError:
            continue
    return False


CT_MIN = 65536            # записей в таблице соединений ядра — не меньше (Ч1а.11)


def conntrack_room(need: int = CT_MIN, base: str = "/proc/sys/net/netfilter") -> bool:
    """Таблица соединений ядра — не меньше need записей (Ч1а.11). Размер ядро выбирает по памяти: на сервере с 1 ГБ — 8192 на
    всех, а открытое соединение держит место до 5 суток; десятки активных устройств — и новые соединения не открываются ни у
    кого, даже SSH к самому серверу. Предел один на машину, панель живёт в сети хоста и пишет его сама: файл в sysctl.d при
    загрузке читается раньше, чем Docker загрузит модуль, и молча пропускается. Больше, чем need, — чьё-то решение, не
    трогать. Память занимают только записи, которые есть (~0,3 КБ). Корзины — вместе: на 65 536 записей их 8192, и поиск
    стал бы длинным. → True — сделано (или нельзя: LXC, только чтение); False — таблицы ещё нет (модуль не загружен)."""
    path = os.path.join(base, "nf_conntrack_max")
    try:
        with open(path) as f:
            now = int(f.read())
    except (OSError, ValueError):
        return False
    if now >= need:
        return True
    for name in ("nf_conntrack_max", "nf_conntrack_buckets"):
        p = os.path.join(base, name)
        try:
            with open(p) as f:
                was = int(f.read())
            if was < need:
                with open(p, "w") as f:
                    f.write(str(need))
                log.info("%s: %s -> %s", name, was, need)
        except (OSError, ValueError) as e:
            log.info("%s: %s", name, e)
    return True


FORWARD = "/proc/sys/net/ipv4/ip_forward"


def forwarding(path: str | None = None) -> str | None:
    """Пересылка чужих пакетов (net.ipv4.ip_forward) в сети хоста, где живёт и панель: без неё VPN подключён, а не открывается ничего, в
    обоих режимах (Я1б.05). Её выключают правила «усиления безопасности» в sysctl.d и чужие скрипты настройки. → None — включена
    (или файла не прочитать); "" — была выключена, теперь снова включена; иначе — почему включить нельзя."""
    path = path or FORWARD
    try:
        with open(path) as f:
            if f.read().strip() != "0":
                return None
    except OSError:
        return None
    try:
        with open(path, "w") as f:
            f.write("1")
    except OSError as e:
        return str(e)[:200] or "?"
    return ""


def uptime(path: str = "/proc/uptime") -> int | None:
    """Сколько секунд работает сервер (pid: host — /proc общий с хостом)."""
    try:
        with open(path) as f:
            return int(float(f.read().split()[0]))
    except (OSError, ValueError, IndexError):
        return None


def boot_id(path: str = "/proc/sys/kernel/random/boot_id") -> str:
    """Номер загрузки сервера (pid: host — /proc общий с хостом): другой — сервер с тех пор загружался заново. Не прочитался — ""."""
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return ""


def memory(path: str = "/proc/meminfo") -> tuple[int, int] | None:
    """Память сервера в байтах: (занято, всего). Занято — всего минус MemAvailable."""
    vals = {}
    try:
        with open(path) as f:
            for line in f:
                k, _, v = line.partition(":")
                if k in ("MemTotal", "MemAvailable"):
                    vals[k] = int(v.split()[0]) * 1024
    except (OSError, ValueError, IndexError):
        return None
    if "MemTotal" not in vals or "MemAvailable" not in vals:
        return None
    return vals["MemTotal"] - vals["MemAvailable"], vals["MemTotal"]


class CpuMeter:
    """Загрузка процессоров сервера в процентах между двумя чтениями /proc/stat (не делится по
    контейнерам — это весь хост). Чаще MIN_GAP не пересчитывает: опрос /api/state идёт с каждой вкладки."""
    MIN_GAP = 1.0

    def __init__(self, path: str = "/proc/stat"):
        self.path = path
        self._lock = threading.Lock()
        self._prev = self._read()
        self._at = time.monotonic()
        self._pct: float | None = None

    def _read(self) -> tuple[int, int] | None:
        """(всего, простой) в тиках по строке «cpu»: простой — idle + iowait."""
        try:
            with open(self.path) as f:
                v = [int(x) for x in f.readline().split()[1:]]
        except (OSError, ValueError):
            return None
        if len(v) < 5:
            return None
        return sum(v[:8]), v[3] + v[4]          # guest уже входит в user — дальше 8 полей не считаем

    def percent(self) -> float | None:
        with self._lock:
            now = time.monotonic()
            if now - self._at < self.MIN_GAP and self._pct is not None:
                return self._pct
            cur = self._read()
            if cur and self._prev and cur[0] > self._prev[0]:
                total, idle = cur[0] - self._prev[0], cur[1] - self._prev[1]
                self._pct = round(max(0.0, min(100.0, 100.0 * (total - idle) / total)), 1)
            if cur:
                self._prev, self._at = cur, now
            return self._pct


def loadavg(path: str = "/proc/loadavg") -> list[float] | None:
    try:
        with open(path) as f:
            return [float(x) for x in f.read().split()[:3]]
    except (OSError, ValueError):
        return None


cpu = CpuMeter()


def system_view() -> dict:
    """Шапка панели: процессор и память сервера. Маленький словарь — уходит в каждый /api/state."""
    mem = memory()
    return {"cpu": cpu.percent(), "cores": os.cpu_count(), "load": loadavg(),
            "mem": list(mem) if mem else None}


def awg_module(sys_root: str = "/sys") -> dict:
    """Модуль ядра amneziawg: загружен ли и какой версии (/sys/module общий для всех контейнеров)."""
    d = os.path.join(sys_root, "module", "amneziawg")
    if not os.path.isdir(d):
        return {"loaded": False, "version": None}
    try:
        with open(os.path.join(d, "version")) as f:
            v = f.read().strip() or None
    except OSError:
        v = None
    return {"loaded": True, "version": v}


def module_major(version: str | None) -> int:
    """«3.1.20260812» → 3; неизвестная версия — 0 (считается старой: AWG 3.1 с ней не проверить)."""
    try:
        return int(str(version).split(".", 1)[0])
    except (TypeError, ValueError):
        return 0

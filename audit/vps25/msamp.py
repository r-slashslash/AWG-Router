"""Стенд этапа 2.5, часть 5: память, подкачка, место на диске и байты, пришедшие на сетевую карту, раз в 0,5 с, пока идёт
сборка или скачивание (на 1 vCPU — дёшево: только чтение /proc и statvfs). Сторож места: свободного на / меньше <предел> МБ —
строка WATCHDOG и SIGTERM процессу из <файл pid> (клиент docker build: BuildKit отменяет сборку, когда клиент ушёл) — чтобы
стенд не заполнил диск тестового VPS (на нём раннер GitHub и плановый E2E).
    msamp.py <журнал> <интерфейс> <предел МБ> <файл pid> <секунд>
Строка: <время> avail=<МБ> used=<МБ> swap=<МБ> free=<МБ> rx=<байт>"""
import os
import signal
import sys
import time

LOG, IFACE, LIMIT, PIDF, DUR = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], float(sys.argv[5])


def mem():
    d = {}
    with open("/proc/meminfo") as f:
        for ln in f:
            k, _, v = ln.partition(":")
            d[k] = int(v.split()[0]) // 1024
    return d["MemAvailable"], d["MemTotal"] - d["MemAvailable"], d.get("SwapTotal", 0) - d.get("SwapFree", 0)


def free_mb():
    s = os.statvfs("/")
    return s.f_bavail * s.f_frsize // 1048576


def rx():
    try:
        with open(f"/sys/class/net/{IFACE}/statistics/rx_bytes") as f:
            return int(f.read())
    except (OSError, ValueError):
        return 0


fired = False
end = time.time() + DUR
with open(LOG, "a") as out:
    while time.time() < end:
        a, u, sw = mem()
        fr = free_mb()
        out.write(f"{time.time():.2f} avail={a} used={u} swap={sw} free={fr} rx={rx()}\n")
        out.flush()
        if fr < LIMIT and not fired:
            fired = True
            try:
                pid = int(open(PIDF).read().strip())
                os.kill(pid, signal.SIGTERM)
                out.write(f"{time.time():.2f} WATCHDOG free {fr} MB < {LIMIT} MB - SIGTERM to {pid}\n")
            except (OSError, ValueError) as e:
                out.write(f"{time.time():.2f} WATCHDOG free {fr} MB < {LIMIT} MB - no process to stop ({e})\n")
            out.flush()
        time.sleep(0.5)

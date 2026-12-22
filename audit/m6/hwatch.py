"""Стенд части 3в (режим хоста): по времени — когда на хосте появился awgw0 и стояли ли тогда правила панели с ним, есть
ли файл службы WireGuard, awg0. Раз в ~0,05 с; печатает перемены со временем (секунды с 1970, как журнал ядра).
    hwatch.py <секунд>"""
import os
import subprocess
import sys
import time

END = time.time() + float(sys.argv[1])
UNIT = "/etc/systemd/system/awg-router-wg.service"


def table():
    try:
        p = subprocess.run(["nft", "list", "table", "ip", "awgr"], capture_output=True, text=True, timeout=3)
    except (OSError, subprocess.SubprocessError):
        return "?"
    if p.returncode:
        return "none"
    return "with-awgw0" if "awgw0" in p.stdout else "without-awgw0"


last = {}
while time.time() < END:
    now = time.time()
    cur = {
        "awgw0": "up" if os.path.isdir("/sys/class/net/awgw0") else "none",
        "awg0": "up" if os.path.isdir("/sys/class/net/awg0") else "none",
        "unit": "file" if os.path.exists(UNIT) else "nofile",
        "table": table(),
    }
    for k, v in cur.items():
        if last.get(k) != v:
            print(f"hw {now:.3f} {k}={v} table_now={cur['table']}", flush=True)
    last = cur
    time.sleep(0.05)

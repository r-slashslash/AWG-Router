"""Стенд части 5б этапа 2.3 («режим хоста → контейнер», app.leave --host): раз в ~0,02 с — есть ли на хосте awg0, таблица
панели ip awgr, туннели выходов (интерфейсы awg… кроме awg0 и awgw0), служба awg-quick@awg0 (файл ссылки автозапуска).
Печатает перемены со временем (секунды с 1970, как журнал ядра). Порядок, который нельзя сломать: awg0 пропал раньше, чем
пропала таблица (иначе клиенты сервера на хосте на миг шли бы его NAT из PostUp мимо выходов).
    hcwatch.py <секунд>"""
import os
import subprocess
import sys
import time

END = time.time() + float(sys.argv[1])
WANTS = "/etc/systemd/system/multi-user.target.wants/awg-quick@awg0.service"


def tables():
    try:
        p = subprocess.run(["nft", "list", "tables"], capture_output=True, text=True, timeout=3)
    except (OSError, subprocess.SubprocessError):
        return "?"
    return "yes" if "table ip awgr\n" in p.stdout else "no"


def exits():
    try:
        return ",".join(sorted(n for n in os.listdir("/sys/class/net") if n.startswith("awg") and n not in ("awg0", "awgw0")))
    except OSError:
        return "?"


last = {}
while time.time() < END:
    now = time.time()
    cur = {"awg0": "up" if os.path.isdir("/sys/class/net/awg0") else "none", "awgr": tables(), "exits": exits() or "-",
           "autostart": "on" if os.path.lexists(WANTS) else "off"}
    for k, v in cur.items():
        if last.get(k) != v:
            print(f"hc {now:.3f} {k}={v} awg0_now={cur['awg0']} awgr_now={cur['awgr']}", flush=True)
    last = cur
    time.sleep(0.02)

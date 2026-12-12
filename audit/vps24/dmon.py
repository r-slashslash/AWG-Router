"""Стенд части 6в: взгляд за программой DNS раз в 0,5 с — её pid, на скольких адресах :53 она слушает (UDP), есть ли awg0, awgw0,
awgs0. Строка — при смене: «время pid=… udp53=N awg0=… awgw0=… awgs0=…».   dmon.py <секунд>"""
import os
import subprocess
import sys
import time

SECS = float(sys.argv[1])
end = time.time() + SECS
last = None


def prog():
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            a = open(f"/proc/{pid}/cmdline", "rb").read().split(b"\0")
        except OSError:
            continue
        c = b" ".join(a)
        if b"dnsproxy.py" in c and b"--probe" not in c and not a[0].endswith(b"nsenter"):
            return pid
    return "-"


while time.time() < end:
    p = prog()
    n = "?"
    if p != "-":
        try:
            r = subprocess.run(["nsenter", "-t", p, "-n", "ss", "-Hlun", "sport = :53"], capture_output=True, text=True, timeout=3)
            n = len([x for x in r.stdout.splitlines() if x.strip()])
        except (OSError, subprocess.SubprocessError):
            n = "?"
    links = " ".join(f"{i}={'up' if os.path.isdir('/sys/class/net/' + i) else '-'}" for i in ("awg0", "awgw0", "awgs0"))
    cur = f"pid={p} udp53={n} {links}"
    if cur != last:
        print(f"{time.time():.2f} {cur}", flush=True)
        last = cur
    time.sleep(0.5)

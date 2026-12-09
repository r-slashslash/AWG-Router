"""Стенд части 6в2 этапа 2.3: что `ss` (его читает udp_busy установщика) видит на порту сервера AmneziaWG хоста, пока
awg0 на модуле ядра поднят, и сразу после того, как перенос остановил службу хоста (awg0 пропал): сокет ядра модуля — без
процесса. Опрос раз в 5 мс; печатает строки со временем.
    ssw.py <порт> <секунд>"""
import os
import subprocess
import sys
import time

PORT, END = sys.argv[1], time.time() + float(sys.argv[2])


def udp():
    out = subprocess.run(["ss", "-Hltnup"], capture_output=True, text=True).stdout
    got = []
    for ln in out.splitlines():
        p = ln.split()
        if len(p) >= 5 and p[0] == "udp" and p[4].endswith(":" + PORT):
            proc = " ".join(p[6:]) if len(p) > 6 else "-"
            got.append(f"{p[4].rsplit(':', 1)[0]}:{PORT} proc={proc or '-'}")
    return f"n={len(got)} {got}"


def up():
    return os.path.isdir("/sys/class/net/awg0")


print(f"ssw start awg0={'up' if up() else 'none'} udp={udp()}", flush=True)
while time.time() < END and up():
    time.sleep(0.005)
if up():
    print("ssw awg0 still up at the end", flush=True)
    sys.exit()
gone = time.time()
print("ssw awg0 gone", flush=True)
for d in (0, 0.05, 0.2, 1, 3, 10):
    while time.time() < gone + d:
        time.sleep(0.005)
    print(f"ssw +{time.time() - gone:.2f}s awg0={'up' if up() else 'none'} udp={udp()}", flush=True)

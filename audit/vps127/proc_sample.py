"""Стенд части 8 проверки Л (часть 3 этапа 2.1 берёт как есть; клиент стенда из /opt/awgr127 не считается): процессор и память процессов за отрезок времени (на хосте; панель с pid: host видна отсюда).

    python3 proc_sample.py <секунд> <метка>
Процессы: панель (app.main), dnsproxy.py, sniproxy.py, amneziawg-go, hev-socks5-tunnel. Процессор — utime+stime и
cutime+cstime (дочерние: nsenter → nft, awg, ip), в процентах одного ядра за отрезок; RSS — в начале и в конце.
"""
import os
import sys
import time

SECS, LABEL = float(sys.argv[1]), sys.argv[2]
NAMES = {"panel": "app.main", "dnsproxy": "dnsproxy.py", "sniproxy": "sniproxy.py", "awg-go": "amneziawg-go",
         "hev": "hev-socks5-tunnel"}
HZ = os.sysconf("SC_CLK_TCK")


def find():
    out = {}
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            cmd = open(f"/proc/{pid}/cmdline", "rb").read().replace(b"\0", b" ").decode(errors="replace")
        except OSError:
            continue
        for k, pat in NAMES.items():
            if pat in cmd and "nsenter" not in cmd.split(" ")[0] and "proc_sample" not in cmd \
                    and "/opt/awgr127" not in cmd:
                out.setdefault(k, []).append(int(pid))
    return out


def stat(pid):
    try:
        p = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
        rss = next(int(l.split()[1]) for l in open(f"/proc/{pid}/status") if l.startswith("VmRSS"))
        return (int(p[11]) + int(p[12])) / HZ, (int(p[13]) + int(p[14])) / HZ, rss
    except (OSError, StopIteration):
        return None


def cpu_total():
    v = [int(x) for x in open("/proc/stat").readline().split()[1:]]
    return sum(v[:8]), v[3] + v[4]


procs = find()
a = {k: {p: stat(p) for p in ps} for k, ps in procs.items()}
c0 = cpu_total()
time.sleep(SECS)
c1 = cpu_total()
b = {k: {p: stat(p) for p in ps} for k, ps in procs.items()}
busy = 100 * (1 - (c1[1] - c0[1]) / max(1, c1[0] - c0[0]))
print(f"RESULT {LABEL}: {SECS:.0f}s, whole machine busy {busy:.1f}%", flush=True)
for k in procs:
    for p in procs[k]:
        x, y = a[k][p], b[k].get(p)
        if not x or not y:
            print(f"RESULT {LABEL}: {k} pid gone")
            continue
        own, kids = y[0] - x[0], y[1] - x[1]
        print(f"RESULT {LABEL}: {k} cpu {100 * own / SECS:.2f}% + children {100 * kids / SECS:.2f}% of one core; "
              f"RSS {x[2] // 1024} → {y[2] // 1024} MB", flush=True)

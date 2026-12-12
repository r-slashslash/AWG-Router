"""Стенд части 6а этапа 2.3 (часть 6в этапа 2.4 — тем же): память (VmRSS) и процессор программ панели раз в <шаг> с за отрезок — у каждой программы DNS
отдельно (по имени её файла настроек: dns.json — первая, AmneziaWG; dns-wg.json — WireGuard), посредник, панель.

    memwatch.py <секунд> <шаг> <метка>
Строки: RESULT <метка>: <программа> RSS в начале → макс. (когда) → в конце, МБ; процессор за отрезок, % одного ядра."""
import os
import sys
import time

if sys.argv[1:2] != ["pids"]:
    SECS, STEP, LABEL = float(sys.argv[1]), float(sys.argv[2]), sys.argv[3]
HZ = os.sysconf("SC_CLK_TCK")


def find():
    out = {}
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            argv = open(f"/proc/{pid}/cmdline", "rb").read().split(b"\0")
        except OSError:
            continue
        a = [x.decode(errors="replace") for x in argv if x]
        if not a or a[0].endswith("nsenter") or any("/opt/awgr" in x for x in a):
            continue
        cmd = " ".join(a)
        if "dnsproxy.py" in cmd and "--probe" not in cmd:
            conf = os.path.basename(a[-1]) if a[-1].endswith(".json") else "?"
            out[f"dnsproxy[{conf}]"] = int(pid)
        elif "sniproxy.py" in cmd:
            out["sniproxy"] = int(pid)
        elif "app.main" in cmd and "python" in a[0]:
            out["panel"] = int(pid)
    return out


def stat(pid):
    try:
        p = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
        rss = next(int(x.split()[1]) for x in open(f"/proc/{pid}/status") if x.startswith("VmRSS"))
        return (int(p[11]) + int(p[12])) / HZ, rss / 1024
    except (OSError, StopIteration, IndexError):
        return None


if sys.argv[1:2] == ["pids"]:           # часть 6в: какие программы DNS есть сейчас (одна на все протоколы — одна строка)
    print(" ".join(f"{k}={v}" for k, v in sorted(find().items()) if k.startswith("dnsproxy")) or "none")
    sys.exit(0)
procs = find()
t0 = time.time()
first = {k: stat(p) for k, p in procs.items()}
peak = {k: (v[1], 0.0) if v else (0, 0.0) for k, v in first.items()}
last = dict(first)
while time.time() - t0 < SECS:
    time.sleep(STEP)
    for k, p in procs.items():
        v = stat(p)
        if v:
            last[k] = v
            if v[1] > peak[k][0]:
                peak[k] = (v[1], time.time() - t0)
dt = time.time() - t0
for k in sorted(procs):
    a, b = first.get(k), last.get(k)
    if not a or not b:
        print(f"RESULT {LABEL}: {k} gone", flush=True)
        continue
    print(f"RESULT {LABEL}: {k} RSS {a[1]:.1f} → max {peak[k][0]:.1f} (at +{peak[k][1]:.1f}s) → {b[1]:.1f} MB; "
          f"cpu {100 * (b[0] - a[0]) / dt:.1f}% of one core over {dt:.0f}s", flush=True)

"""ВРЕМЕННЫЙ (этап 3.1, «перед передачей»): куда уходит процессор. Снимки /proc до и после — по процессам (и детям, которых
они дождались: короткие команды панели), по потокам app.main, /proc/stat (user, system, softirq), /proc/softirqs, число fork.
    cpudiag.py <режим> <метка> <секунд> [команда …]   — без команды ждёт <секунд>; с командой — меряет на время команды
Печатает строки RESULT; адреса IPv4 прячет вызывающий (noip)."""
import glob
import os
import subprocess
import sys
import time

HZ = os.sysconf("SC_CLK_TCK")


def _stat(path):
    st = open(path).read()
    r = st.rfind(")")
    f = st[r + 2:].split()
    return st[st.find("(") + 1:r], int(f[11]) + int(f[12]), int(f[13]) + int(f[14])


def procs():
    out = {}
    for d in glob.glob("/proc/[0-9]*"):
        try:
            name, own, kids = _stat(d + "/stat")
            cmd = open(d + "/cmdline", "rb").read().split(b"\0")
        except (OSError, ValueError, IndexError):
            continue
        c = " ".join(x.decode("latin1") for x in cmd if x)
        c = (c[:90] if c else f"[{name}]")
        out[int(d[6:])] = (own, kids, c)
    return out


def threads(pids):
    out = {}
    for p in pids:
        for d in glob.glob(f"/proc/{p}/task/[0-9]*"):
            try:
                name, own, _ = _stat(d + "/stat")
            except (OSError, ValueError, IndexError):
                continue
            out[(p, int(d.rsplit("/", 1)[1]))] = (own, name)
    return out


def total():
    d = {}
    for line in open("/proc/stat"):
        k, *v = line.split()
        if k == "cpu":
            d["cpu"] = list(map(int, v))
        elif k in ("processes", "ctxt", "intr"):
            d[k] = int(v[0])
    return d


def softirqs():
    out = {}
    for line in open("/proc/softirqs").read().splitlines()[1:]:
        k, *v = line.split()
        out[k.rstrip(":")] = sum(map(int, v))
    return out


def panel_pids(ps):
    return [p for p, (_, _, c) in ps.items() if "-m app.main" in c or c.endswith("app.main")]


def main():
    mode, label, secs = sys.argv[1], sys.argv[2], float(sys.argv[3])
    cmd = sys.argv[4:]
    p0, t0, s0, w0 = procs(), total(), softirqs(), time.monotonic()
    th0 = threads(panel_pids(p0))
    out = ""
    if cmd:
        r = subprocess.run(cmd, capture_output=True, text=True)
        out = (r.stdout.strip().splitlines() or [""])[-1]
    else:
        time.sleep(secs)
    p1, t1, s1, w1 = procs(), total(), softirqs(), time.monotonic()
    th1 = threads(panel_pids(p1))
    wall = w1 - w0
    cpu0, cpu1 = t0["cpu"], t1["cpu"]
    dc = [b - a for a, b in zip(cpu0, cpu1)]
    alltk = sum(dc[:8]) or 1
    names = ("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal")
    pct = {n: 100 * dc[i] / alltk for i, n in enumerate(names)}
    pre = f"RESULT {mode} {label}:"
    if out:
        print(f"{pre} diag load {out}")
    print(f"{pre} diag cpu {wall:.1f}s busy {100 - pct['idle'] - pct['iowait']:.1f}% = "
          + " ".join(f"{n} {pct[n]:.1f}" for n in names if n not in ("idle",))
          + f"; forks {t1['processes'] - t0['processes']} ({(t1['processes'] - t0['processes']) / wall:.1f}/s),"
          f" ctxt {(t1['ctxt'] - t0['ctxt']) / wall:.0f}/s, intr {(t1['intr'] - t0['intr']) / wall:.0f}/s")
    ds = {k: s1.get(k, 0) - s0.get(k, 0) for k in s1}
    print(f"{pre} diag softirqs/s " + " ".join(f"{k} {v / wall:.0f}" for k, v in sorted(ds.items(), key=lambda x: -x[1]) if v))
    rows = []
    for p, (own, kids, c) in p1.items():
        a = p0.get(p)
        d_own = own - (a[0] if a else 0)
        d_kids = kids - (a[1] if a else 0)
        if d_own + d_kids > 0:
            rows.append((d_own + d_kids, d_own, d_kids, p, c))
    rows.sort(reverse=True)
    seen = sum(r[0] for r in rows)
    print(f"{pre} diag processes: ticks seen {seen} of {alltk - dc[3] - dc[4]} busy (HZ {HZ}); short-lived not waited for are missing")
    for tot, own, kids, p, c in rows[:18]:
        print(f"{pre} diag   {100 * tot / alltk:5.1f}% own {100 * own / alltk:4.1f} kids {100 * kids / alltk:4.1f}  {c}")
    trows = []
    for k, (own, name) in th1.items():
        a = th0.get(k)
        d = own - (a[0] if a else 0)
        if d > 0:
            trows.append((d, name, k[1]))
    trows.sort(reverse=True)
    if trows:
        print(f"{pre} diag app.main threads: " + ", ".join(f"{n}={100 * d / alltk:.1f}%" for d, n, _ in trows[:14]))


if __name__ == "__main__":
    main()

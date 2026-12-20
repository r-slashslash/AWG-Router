"""Итог окна по журналу sxprobe.py: «время вид …» с t0 (и до t1).  sxwin.py <журнал> <t0> <адрес прокси> [<t1>]
Печатает: по видам — сколько раз каким адресом видел сайт (PROXY, SERVER — другой адрес), отказы, самый долгий перерыв без ответа."""
import collections
import sys
import time

f, t0, proxy = sys.argv[1], float(sys.argv[2]), sys.argv[3]
t1 = float(sys.argv[4]) if len(sys.argv) > 4 else time.time()
kinds = collections.defaultdict(collections.Counter)
last = {}
gap = collections.defaultdict(float)
at = {}
bulk, misses, uok = [], 0, None
try:
    rows = [ln.split() for ln in open(f)]
except OSError:
    rows = []
for x in rows:
    if len(x) < 3 or not t0 <= float(x[0]) <= t1:
        continue
    t, k, r = float(x[0]), x[1], x[2]
    if k in "TN":
        who = ("PROXY" if x[3] == proxy else "SERVER") if r == "OK" else r
        kinds[k][who] += 1
        if r == "OK":
            g = t - last.get(k, t0)
            if g > gap[k]:
                gap[k], at[k] = g, last.get(k, t0)
            last[k] = t
    elif k in "LM":
        kinds[k][("NEW-" + ("PROXY" if x[3] == proxy else "SERVER")) if r == "NEW" else r] += 1
    elif k == "U":
        if r == "OK":
            kinds[k]["PROXY" if x[3] == proxy else "SERVER"] += 1
            misses = max(misses, int(x[5]))
        else:
            misses = max(misses, int(x[3]))
        uok = r if r == "OK" else f"MISS{x[3]}"
    elif k == "B":
        if r == "END":
            kinds[k]["END-" + x[3]] += 1
        else:
            bulk.append(float(r))
out = []
for k in "TNLMUB":
    if k in kinds:
        out.append(k + "{" + " ".join(f"{a}={b}" for a, b in sorted(kinds[k].items())) + "}")
for k in "TN":
    if k in kinds:
        tail = t1 - last.get(k, t0)
        out.append(f"{k}_max_gap={max(gap[k], tail):.1f}s@+{(at.get(k, t0) if gap[k] >= tail else last.get(k, t0)) - t0:.0f}s")
if uok:
    out.append(f"udp_max_lost_in_row={misses} udp_now={uok}")
if bulk:
    s = sorted(bulk)
    out.append(f"bulk_mbit min={s[0]:.0f} mid={s[len(s) // 2]:.0f} max={s[-1]:.0f} n={len(s)}")
print(" ".join(out) or "no probes")

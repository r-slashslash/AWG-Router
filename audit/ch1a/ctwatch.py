"""Таблица соединений ядра машины раз в секунду: сколько записей, предел, выброшено (drop, early_drop, insert_failed — /proc/net/stat/nf_conntrack).
    ctwatch.py <секунд> <метка>"""
import sys
import time

SECS, LABEL = float(sys.argv[1]), sys.argv[2]


def one(p):
    with open(p) as f:
        return f.read()


def st():
    try:
        ls = one("/proc/net/stat/nf_conntrack").splitlines()
    except OSError:                        # ядро без CONFIG_NF_CONNTRACK_PROCFS (Ubuntu 24.04)
        return {}
    k = ls[0].split()
    v = [[int(x, 16) for x in ln.split()] for ln in ls[1:]]
    return {n: sum(r[k.index(n)] for r in v) for n in ("drop", "early_drop", "insert_failed") if n in k}


mx = int(one("/proc/sys/net/netfilter/nf_conntrack_max"))
t0, b, first, top, line = time.time(), st(), None, 0, []
while time.time() - t0 < SECS:
    c = int(one("/proc/sys/net/netfilter/nf_conntrack_count"))
    s = st()
    top = max(top, c)
    if first is None and s.get("drop", 0) > b.get("drop", 0):
        first = round(time.time() - t0, 1)
    line.append(c)
    time.sleep(1)
e = st()
print(f"{LABEL}: records at the start {line[0]}, the most {top} of {mx}; dropped {({k: e[k] - b[k] for k in e})}, the first at +{first} s; every 5 s {line[::5]}")

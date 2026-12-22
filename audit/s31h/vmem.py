"""Память при нагрузке: раз в 0,5 с — PSS программ панели, буферы TCP ядра (хост и маршрутизатор), свободно.  vmem.py <секунд>"""
import glob, re, sys, time
NAMES = ("app.main", "sniproxy.py", "dnsproxy.py", "socksout.py", "hev-socks5-tunnel", "amneziawg-go")
def pids():
    out = {}
    for d in glob.glob("/proc/[0-9]*"):
        try:
            a = open(d + "/cmdline", "rb").read().split(b"\0")
        except OSError:
            continue
        if any(b"vmem" in x or b"nsenter" in x for x in a): continue
        for n in NAMES:
            if any(x.decode("latin1").endswith(n) for x in a[:4]): out.setdefault(n, []).append(int(d[6:]))
    return out
def pss(p):
    try: return int(re.search(r"^Pss:\s+(\d+)", open(f"/proc/{p}/smaps_rollup").read(), re.M)[1]) / 1024
    except (OSError, TypeError): return 0
peak, tcp, low, tot = {}, 0, 1e9, 0
end = time.time() + float(sys.argv[1])
limit = open("/proc/sys/net/ipv4/tcp_mem").read().split()
while time.time() < end:
    s = 0
    for n, ps in pids().items():
        v = sum(map(pss, ps)); s += v
        peak[n] = max(peak.get(n, 0), v)
    tot = max(tot, s)
    m = int(re.search(r"^TCP:.* mem (\d+)", open("/proc/net/sockstat").read(), re.M)[1]) * 4 / 1024
    tcp = max(tcp, m)
    low = min(low, int(re.search(r"MemAvailable:\s+(\d+)", open("/proc/meminfo").read())[1]) / 1024)
    time.sleep(0.5)
print("peak MB:", " ".join(f"{k}={v:.1f}" for k, v in peak.items()), f"together={tot:.1f}; kernel TCP {tcp:.0f} MB (tcp_mem {'/'.join(str(int(x) * 4 // 1024) for x in limit)} MB); least available {low:.0f} MB")

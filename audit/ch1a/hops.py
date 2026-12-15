"""Часть 1а, Н30: где теряются запросы DNS между клиентом и программой — счётчики каждого участка раз в 0,25 с.
    hops.py <секунд> <файл JSONL> — запускать в сети хоста; сеть клиента — ucli. Режим хоста (сервер AmneziaWG — awg0).
Участки: cli — запросы вышли в туннель клиента (nft output в сети ucli); raw — пришли с awg0 на сервер (prerouting raw); inp — после
перенаправления дошли до входа (input, порт 53); srv — /proc/net/snmp Udp (InDatagrams, RcvbufErrors, InErrors); sock — «drops» сокетов :53;
ans — ответы ушли в awg0 (output, sport 53); cans — ответы вернулись клиенту. Плюс отбросы интерфейсов и очередь softnet."""
import json
import os
import subprocess
import sys
import time

SECS, OUT = float(sys.argv[1]), sys.argv[2]
T = """table inet %s
delete table inet %s
table inet %s {
%s}
"""


def nft(text, ns=None):
    subprocess.run((["ip", "netns", "exec", ns] if ns else []) + ["nft", "-f", "-"], input=text, text=True, check=True)


H = ("  counter raw {}\n  counter inp {}\n  counter ans {}\n"
     "  chain r { type filter hook prerouting priority raw - 5; policy accept; iifname \"awg0\" udp dport 53 counter name raw; }\n"
     "  chain i { type filter hook input priority 50; policy accept; iifname \"awg0\" udp dport 53 counter name inp; }\n"
     "  chain o { type filter hook output priority -200; policy accept; oifname \"awg0\" udp sport 53 counter name ans; }\n")
K = ("  counter cli {}\n  counter cans {}\n"
     "  chain o { type filter hook output priority 50; policy accept; oifname \"ucli0\" udp dport 53 counter name cli; }\n"
     "  chain i { type filter hook input priority -200; policy accept; iifname \"ucli0\" udp sport 53 counter name cans; }\n")
nft(T % ("ch1ah", "ch1ah", "ch1ah", H))
nft(T % ("ch1ah", "ch1ah", "ch1ah", K), "ucli")


def counters(ns=None):
    p = subprocess.run((["ip", "netns", "exec", ns] if ns else []) + ["nft", "-j", "list", "counters", "table", "inet", "ch1ah"], capture_output=True, text=True)
    try:
        return {x["counter"]["name"]: x["counter"]["packets"] for x in json.loads(p.stdout)["nftables"] if "counter" in x}
    except (ValueError, KeyError):
        return {}


def snmp(path):
    ls = [x.split() for x in open(path) if x.startswith("Udp:")]
    d = dict(zip(ls[0][1:], map(int, ls[1][1:])))
    return {k: d[k] for k in ("InDatagrams", "InErrors", "RcvbufErrors", "NoPorts")}


def socks():
    out = []
    for ln in open("/proc/net/udp"):
        p = ln.split()
        if p[0] != "sl" and p[1].endswith(":0035"):
            out.append([p[1][:8], int(p[4].split(":")[1], 16), int(p[-1])])       # адрес, очередь приёма (байты), отброшено
    return out


def dev(d):
    r = {}
    for k in ("rx_packets", "rx_dropped", "rx_errors", "tx_dropped", "tx_errors"):
        try:
            r[k] = int(open(f"/sys/class/net/{d}/statistics/{k}").read())
        except OSError:
            pass
    return r


NS = subprocess.Popen(["ip", "netns", "exec", "ucli", sys.executable, "-u", "-c", """
import sys
for _ in sys.stdin:
    u=[x.split() for x in open('/proc/net/snmp') if x.startswith('Udp:')]
    d=dict(zip(u[0][1:],u[1][1:]))
    n=[x.split() for x in open('/proc/net/dev') if 'ucli0:' in x or 'uc1:' in x]
    print(d['InDatagrams'],d['RcvbufErrors'],d['SndbufErrors'],*[f"{x[0]}{x[2]}/{x[4]}/{x[10]}/{x[12]}" for x in n],flush=True)
"""], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
end = time.time() + SECS
with open(OUT, "w", buffering=1) as f:
    while time.time() < end:
        t = time.time()
        NS.stdin.write("x\n")
        NS.stdin.flush()
        soft = [x.split()[:3] for x in open("/proc/net/softnet_stat")]
        rec = {"t": round(t, 3), **counters(), **counters("ucli"), "snmp": snmp("/proc/net/snmp"), "sock": socks(), "awg0": dev("awg0"), "uc0": dev("uc0"),
               "ns": NS.stdout.readline().strip(), "soft": [[int(a, 16) for a in x] for x in soft], "load": os.getloadavg()[0],
               "st": [int(x) for x in open("/proc/stat").readline().split()[1:9]]}
        f.write(json.dumps(rec) + "\n")
        time.sleep(max(0, 0.25 - (time.time() - t)))
NS.kill()
for n in ([], ["ip", "netns", "exec", "ucli"]):
    subprocess.run([*n, "nft", "delete", "table", "inet", "ch1ah"], check=False)

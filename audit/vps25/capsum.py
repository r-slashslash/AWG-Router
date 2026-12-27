"""ВРЕМЕННЫЙ стенд этапа 2.5, часть 5б: разбор записи cap.py — каждое соединение к порту SOCKS5 извне: дошло ли приветствие
клиента, ответил ли сервер, были ли повторы (адреса не печатаются).
    capsum.py <файл записи>"""
import sys
import time

flows = {}
for ln in open(sys.argv[1]):
    p = ln.split()
    if len(p) < 6:
        continue
    t, d, ip, port, fl, pl = float(p[0]), p[1], p[2], p[3], int(p[4], 16), int(p[5])
    if ip.startswith(("192.0.2.", "2001:db8", "127.")):
        continue
    f = flows.setdefault((ip, port), {"t": t, "cin": [], "sout": [], "syn": 0, "fin_in": 0, "rst_in": 0, "fin_out": 0,
                                      "rst_out": 0, "ack_out": 0})
    if d == "in":
        if fl & 0x02 and not fl & 0x10:
            f["syn"] += 1
        if pl > 0:
            f["cin"].append(t)
        f["fin_in"] += bool(fl & 0x01)
        f["rst_in"] += bool(fl & 0x04)
    else:
        if pl > 0:
            f["sout"].append(t)
        elif f["cin"]:
            f["ack_out"] += 1
        f["fin_out"] += bool(fl & 0x01)
        f["rst_out"] += bool(fl & 0x04)


def hm(t):
    return time.strftime("%H:%M:%S", time.gmtime(t)) + f".{int(t % 1 * 1000):03d}"


ok = [f for f in flows.values() if f["cin"] and f["sout"] and f["sout"][0] >= f["cin"][0]]
noreply = [f for f in flows.values() if f["cin"] and not f["sout"]]
nopay = [f for f in flows.values() if not f["cin"]]
retr = [f for f in ok if len([x for x in f["cin"] if x < f["sout"][0]]) > 1]
lat = sorted((f["sout"][0] - f["cin"][0]) * 1000 for f in ok)
print(f"RESULT cap: connections from outside to the SOCKS5 port {len(flows)}: the greeting answered {len(ok)}, the greeting got "
      f"no answer {len(noreply)}, no data from the client {len(nopay)}; the client's first data sent again before the answer: "
      f"{len(retr)}; the server's first answer after the client's first data, ms: median {round(lat[len(lat) // 2]) if lat else 0}, "
      f"max {round(lat[-1]) if lat else 0}")
for f in sorted(noreply + nopay + retr, key=lambda f: f["t"])[:20]:
    first = (f["cin"][0] - f["t"]) * 1000 if f["cin"] else 0
    print(f"RESULT cap: {hm(f['t'])} syn={f['syn']} client data x{len(f['cin'])} (first +{first:.0f} ms) server data "
          f"x{len(f['sout'])} server acks {f['ack_out']} fin/rst in {f['fin_in']}/{f['rst_in']} out {f['fin_out']}/{f['rst_out']}")

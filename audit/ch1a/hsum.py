"""Разбор hops.py: для круга [t0, t0+сек] — сколько запросов на каждом участке и где разница; вокруг потерь — строки по 0,25 с.
    hsum.py <JSONL> <t0> <секунд> <метка>"""
import json
import sys

rows = [json.loads(x) for x in open(sys.argv[1]) if x.strip()]
t0, secs, lab = float(sys.argv[2]), float(sys.argv[3]), sys.argv[4]
rows = [r for r in rows if t0 - 1 <= r["t"] <= t0 + secs + 6]
if len(rows) < 3:
    print(f"HSUM {lab}: no records")
    sys.exit()
a, b = rows[0], rows[-1]


def d(k, x=a, y=b):
    return y.get(k, 0) - x.get(k, 0)


def drops(r):
    return sum(x[2] for x in r["sock"])


print(f"HSUM {lab}: queries left the client {d('cli')} -> came from awg0 {d('raw')} -> input after the redirect {d('inp')} -> sockets' drops {drops(b) - drops(a)}; "
      f"answers sent {d('ans')} -> at the client {d('cans')}; server Udp {({k: b['snmp'][k] - a['snmp'][k] for k in a['snmp']})}; awg0 {({k: b['awg0'][k] - a['awg0'][k] for k in a['awg0']})}; "
      f"uc0 {({k: b['uc0'][k] - a['uc0'][k] for k in a['uc0']})}; softnet dropped {[y[1] - x[1] for x, y in zip(a['soft'], b['soft'])]} squeezed {[y[2] - x[2] for x, y in zip(a['soft'], b['soft'])]}; "
      f"client ns first/last [{a['ns']}] [{b['ns']}]; the longest receive queue {max(max([x[1] for x in r['sock']] or [0]) for r in rows)} bytes")
for x, y in zip(rows, rows[1:]):
    lost = {"cli-raw": d("cli", x, y) - d("raw", x, y), "raw-inp": d("raw", x, y) - d("inp", x, y), "sock": drops(y) - drops(x)}
    cpu = [q - p for p, q in zip(x["st"], y["st"])]
    if abs(lost["cli-raw"]) > 6 or lost["raw-inp"] or lost["sock"]:
        print(f"HSUM {lab}:   +{y['t'] - t0:.2f}s cli {d('cli', x, y)} raw {d('raw', x, y)} inp {d('inp', x, y)} ans {d('ans', x, y)} cans {d('cans', x, y)} sockdrops {lost['sock']} "
              f"queue {[s[1] for s in y['sock']]} cpu(us,ni,sy,id,io,irq,sirq,st) {cpu} ns [{y['ns']}]")

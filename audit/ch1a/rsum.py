"""Разбор одного прогона: имена без ответа у клиента против записи программы.   rsum.py <папка записи> <DUMP> <метка>"""
import collections
import glob
import json
import sys

D, DUMP, LAB = sys.argv[1:4]
d = json.load(open(DUMP))
t0 = d["start"]
ev = []
for f in sorted(glob.glob(f"{D}/rec-*.jsonl")):
    m = int(f.rsplit("-", 1)[1][:-6]) * 60
    if t0 - 90 < m < t0 + 200:
        for ln in open(f):
            try:
                ev.append(json.loads(ln))
            except ValueError:
                pass
SRV = {"1.1.1.1": "Cloudflare", "9.9.9.9": "Quad9", "77.88.8.8": "Yandex", "8.8.8.8": "Google"}
for e in ev:
    if "s" in e:
        e["s"] = SRV.get(e["s"], e["s"])
    if "last" in e:
        e["last"] = [SRV.get(x, x) for x in e["last"]]
ev = [e for e in ev if t0 - 3 <= e["t"] <= t0 + 130]
names = {e["n"].rstrip("."): e for e in ev if e["e"] == "n"}
none = [x for x in d["bad"] if x[1] is None]
sf = [x for x in d["bad"] if x[1] is not None]
cat = collections.Counter()
ex = {}
for x in none:
    e = names.get(x[3])
    if e is None:
        k = "the program never got the query"
    elif e["rc"] is None:
        k = "got it, no answer (cancelled)"
    elif e["ms"] > 4900:
        k = f"answered late rc={e['rc']}"
    else:
        k = f"answered in time rc={e['rc']} - the answer lost on the way to the client"
    cat[k] += 1
    ex.setdefault(k, []).append(round(x[0] - t0, 3))
print(f"RSUM {LAB}: names seen by the program {len(names)}; none {len(none)}, other codes {collections.Counter(x[2] for x in sf)}")
for k, n in cat.most_common():
    s = sorted(ex[k])
    print(f"RSUM {LAB}:   {n} x {k}: sent +{s[0]}..+{s[-1]} s {s[:6]}")
c = collections.Counter(e["e"] for e in ev)
print(f"RSUM {LAB}: events {dict(c)}")
tk = [e for e in ev if e["e"] == "tick"]
if tk:
    print(f"RSUM {LAB}: loop late max {max(e['late'] for e in tk)} ms; in flight max {max(e['inf'] for e in tk)}; pool queue max "
          f"{max([max(e['w'] or [0]) for e in tk])}; silent servers {sorted({s for e in tk for s in e['last']})}; live max {max(e['live'] for e in tk)}")
print(f"RSUM {LAB}: closed {dict(collections.Counter(('by the server' if e['eof'] else 'by us') + (' busy' if e['busy'] else ' idle') for e in ev if e['e'] == 'close'))}; "
      f"errors on connections {collections.Counter((e['x'].split(':')[0], e['k'], 'nth=1' if e['nth'] == 1 else 'reused') for e in ev if e['e'] == 'qx').most_common(6)}; "
      f"open failed {collections.Counter(e['x'] for e in ev if e['e'] == 'open_fail').most_common(3)}; checks {[(e['s'], e['ok'], e['ms'], round(e['t'] - t0, 1)) for e in ev if e['e'] == 'check'][:8]}; "
      f"asks without an answer {dict(collections.Counter(e['s'] for e in ev if e['e'] == 'ask' and e['rc'] is None))}; "
      f"reads {[(e['full'], e['ms'], round(e['t'] - t0, 1)) for e in ev if e['e'] == 'load'][:6]}")
bad, at = [], -9
for e in ev:                        # зависшие соединения — не чаще раза в секунду
    if e["e"] == "tick" and e["stuck"] and e["t"] - at >= 1:
        at = e["t"]
        bad.append(e)
    elif e["e"] in ("qx", "open_fail", "check"):
        bad.append(e)
for e in bad[:14]:
    e = dict(e)
    e["t"] = round(e["t"] - t0, 2)
    if "stuck" in e:
        e["stuck"] = [len(e["stuck"]), *e["stuck"][:3]]
    print(f"RSUM {LAB}:   {json.dumps(e, separators=(',', ':'))[:420]}")

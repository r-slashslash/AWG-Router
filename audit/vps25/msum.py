"""Стенд этапа 2.5, часть 5: итог журнала msamp.py между t0 и t1 одной строкой — память в начале и её пик (сколько добавила
сборка или обновление), меньше всего «доступно», подкачка, место: свободно в начале и меньше всего (пик того, что заняли),
байты на сетевой карте.
    msum.py <журнал> <t0> <t1>"""
import sys

LOG, T0, T1 = sys.argv[1], float(sys.argv[2]), float(sys.argv[3])
rows = []
try:
    for ln in open(LOG):
        p = ln.split()
        if len(p) < 6 or "=" not in p[1]:
            continue
        try:
            t = float(p[0])
            d = {k: int(v) for k, v in (x.split("=", 1) for x in p[1:])}
        except ValueError:
            continue
        if T0 - 1 <= t <= T1 + 1:
            rows.append((t, d))
except OSError:
    pass
if not rows:
    print("no samples")
    sys.exit(0)
a0, u0, f0, r0 = rows[0][1]["avail"], rows[0][1]["used"], rows[0][1]["free"], rows[0][1]["rx"]
mina = min(r[1]["avail"] for r in rows)
maxu = max(r[1]["used"] for r in rows)
maxs = max(r[1]["swap"] for r in rows)
minf = min(r[1]["free"] for r in rows)
rx = rows[-1][1]["rx"] - r0
tmin = min(rows, key=lambda r: r[1]["avail"])[0] - rows[0][0]
tf = min(rows, key=lambda r: r[1]["free"])[0] - rows[0][0]
print(f"memory used {u0} -> peak {maxu} MB (+{maxu - u0}), available {a0} -> lowest {mina} MB at +{tmin:.0f}s, swap peak {maxs} MB; "
      f"disk free {f0} -> lowest {minf} MB at +{tf:.0f}s (took up to {f0 - minf} MB), now {rows[-1][1]['free']} MB; "
      f"rx {rx / 1048576:.1f} MB; {len(rows)} samples")

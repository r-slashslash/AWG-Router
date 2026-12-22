"""Настоящий app.balance.Balancer (38b8460), проход раз в 5 с. Трафик клиента целиком идёт туда, куда он назначен (все соединения новые:
лучший для балансировки случай — старых потоков на прежнем выходе нет). Считаем переносы и загрузку прежнего выхода в миг переноса."""
import sys
sys.path.insert(0, sys.argv[1])
from app import balance
STEP = 5.0
def run(widths, rates, secs=3600, start="n", follow=1.0):
    b = balance.Balancer()
    ms = [{"id": i, "num": k, "up": None, "down": None, "width_up": w, "width_down": w} for k, (i, w) in enumerate(widths.items())]
    pks = list(rates)
    b.assign = {pk: start for pk in pks}
    t, moves, real = 0.0, [], dict.fromkeys(pks, start)
    while t < secs:
        d = {}
        for pk, r in rates.items():
            d[(b.assign[pk], pk)] = [int(r * 1e6 / 8 * STEP), 0]
        b.feed(d, t)
        load = {i: sum(r for pk, r in rates.items() if b.assign[pk] == i) for i in widths}
        b.plan(ms, pks, t)
        if b.last_move:
            m, b.last_move = b.last_move, None
            after = {i: sum(r for pk, r in rates.items() if b.assign[pk] == i) for i in widths}
            moves.append((int(t), m["pk"], f"{m['from']}: {load[m['from']]:.1f}/{widths[m['from']]} = {load[m['from']]/widths[m['from']]:.0%} really",
                          f"believed {balance.Balancer._load(b.exits.load(m['from']), b.capacities(ms)[m['from']]):.0%}"))
        t += STEP
    return moves, {i: sum(1 for x in b.assign.values() if x == i) for i in widths}
for name, w, r in (("2 clients x 4 Mbit/s on 10, beside 100", {"n": 10, "w": 100}, {"a": 4, "b": 4}),
                   ("6 clients x 1 Mbit/s on 10, beside 100", {"n": 10, "w": 100}, {c: 1 for c in "abcdef"}),
                   ("12 clients x 0.6 Mbit/s on 10, beside 20", {"n": 10, "w": 20}, {c: .6 for c in "abcdefghijkl"}),
                   ("6 clients x 1 Mbit/s on 10, beside 10", {"n": 10, "w": 10}, {c: 1 for c in "abcdef"})):
    moves, end = run(w, r)
    print(f"== {name}: {len(moves)} moves, clients at the end {end}")
    for m in moves: print("  ", *m)
print("== extra moves: how many the panel made and how many were needed for the exit to be under 50 %")
import math
for n, r, w in ((2, 4, 10), (3, 2, 10), (4, 2, 10), (5, 1.6, 10), (6, 1, 10), (8, 1, 10), (10, .8, 10), (20, .4, 10), (4, 20, 100), (10, 8, 100)):
    pks = {f"c{i}": r for i in range(n)}
    moves, end = run({"n": w, "w": 10 * w}, pks, 7200)
    need = max(0, math.ceil((n * r - 0.5 * w) / r - 1e-9))
    late = [m for m in moves if int(m[2].split("= ")[1].split("%")[0]) <= 50]
    print(f"  {n} x {r} Mbit/s on {w}: moves {len(moves)}, needed {need}, made when the exit was already at or under 50 %: {len(late)}")

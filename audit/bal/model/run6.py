import sys
sys.path[:0] = ["/home/claude/work/model"]
import run4
from run4 import N, O, sim, New, Old
from concurrent.futures import ProcessPoolExecutor
SETS = {**run4.SETS, "равные 200/200/200": {"a": 200, "b": 200, "c": 200}}
run4.SETS.update(SETS)
class NoMove(N.Balancer):
    def _rebalance(self, members, now): pass
class Avg(N.Balancer):                     # без ширины — по среднему за 5 минут
    def _rebalance(self, members, now):
        self.client_rate, r = self.client_avg, self.client_rate
        self.exit_rate, e = self.exits.avg, self.exit_rate
        super()._rebalance(members, now)
        self.client_rate, self.exit_rate = r, e
class Avg20(Avg): F = 2_500_000
class Avg50(Avg): F = 6_250_000
def mk(base, f):
    class X(base):
        def _rebalance(self, members, now):
            old, N.BUSY_BPS = N.BUSY_BPS, f
            try: super()._rebalance(members, now)
            finally: N.BUSY_BPS = old
    return X
A20, A50 = mk(Avg, 2_500_000), mk(Avg, 6_250_000)
run4.G = {"3": {"сейчас": (New, False, {}), "без переносов вовсе": (NoMove, False, {}), "среднее за 5 мин": (Avg, False, {}),
                "среднее 5 мин, занят от 20 Мбит/с": (A20, False, {}), "среднее 5 мин, занят от 50 Мбит/с": (A50, False, {})}}
if __name__ == "__main__":
    for it in (0.3, 1.0):
        jobs = [("3", v, cs, sd, it) for v in run4.G["3"] for cs in SETS for sd in range(16)]
        res = {}
        with ProcessPoolExecutor(2) as ex:
            for (_, v, cs, sd, _), m in ex.map(run4.one, jobs, chunksize=4):
                res.setdefault((cs, v), []).append(m)
        for cs in SETS:
            print(f"\n{cs}, {it} — ширина не указана ни у кого")
            for v in run4.G["3"]:
                r = res[cs, v]; f = lambda k: sum(x[k] for x in r) / len(r)
                print(f"  {v:36s} переносов {f('moves'):6.1f}  забит {f('clog'):6.1f}  хуже, чел-мин {f('bad_client_min'):7.1f}  недодано {100*(1-f('got')/f('want')):.3f}%", flush=True)

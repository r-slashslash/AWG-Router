import sys
sys.path[:0] = ["/home/claude/work/model"]
import run4
from run4 import N, sim, New, Old, SETS
from concurrent.futures import ProcessPoolExecutor
def side(m, k): return min((x for x in (m.get("width"), m.get(k)) if x), default=None)
class Narrow(N.Balancer):
    @staticmethod
    def capacities(members):
        c = {m["id"]: m.get("width") or m.get("down") for m in members}
        top = min((x for x in c.values() if x), default=N.NOMINAL)
        return {i: (N._bps(x or top),) * 3 for i, x in c.items()}
run4.G = {"3": {f"у {n} нет: {w}": (c, True, {"unknown": (e,)}) for n, e in (("узкого", "a"), ("среднего", "b"), ("широкого", "c"))
                for w, c in (("сейчас", Old), ("новая, как у широкого", New), ("новая, как у узкого", Narrow))}}
if __name__ == "__main__":
    for it in (1.0,):
        jobs = [("3", v, cs, sd, it) for v in run4.G["3"] for cs in SETS for sd in range(24)]
        res = {}
        with ProcessPoolExecutor(2) as ex:
            for (_, v, cs, sd, _), m in ex.map(run4.one, jobs, chunksize=4):
                res.setdefault((cs, v), []).append(m)
        for cs in SETS:
            print("\n" + cs)
            for v in run4.G["3"]:
                r = res[cs, v]; f = lambda k: sum(x[k] for x in r) / len(r)
                print(f"  {v:36s} переносов {f('moves'):6.1f}  забит {f('clog'):6.1f}  хуже, чел-мин {f('bad_client_min'):7.1f}  недодано {100*(1-f('got')/f('want')):.3f}%", flush=True)

import importlib.util, sys
sys.path[:0] = ["/home/claude/work/mock", "/home/claude/work/model"]
import sim
from app import balance as N
spec = importlib.util.spec_from_file_location("oldbal", "/home/claude/awg-router/app/balance.py")
O = importlib.util.module_from_spec(spec); spec.loader.exec_module(O)
from concurrent.futures import ProcessPoolExecutor
import random
class Old(O.Balancer): pass
class New(N.Balancer): SAVE = False
class NewSave(N.Balancer): SAVE = True
SETS = {"равные 200/200/200": {"a": 200, "b": 200, "c": 200}, "просторно 100/300/1000": {"a": 100, "b": 300, "c": 1000}, "тесно 60/120/250": {"a": 60, "b": 120, "c": 250}}
G = {
 "1. Сутки": {"сейчас, ничего не указано": (Old, False, {}), "новая, ничего не указано": (New, False, {}),
              "сейчас, ограничение = ширина": (Old, True, {}), "новая, ширина указана": (New, True, {})},
 "2. Перезагрузка в 20:30, три часа после": {"сейчас, ничего не указано": (Old, False, "r"), "новая, ничего не указано": (NewSave, False, "r"),
              "сейчас, ограничение = ширина": (Old, True, "r"), "новая, ширина указана": (NewSave, True, "r")},
}
def one(a):
    g, v, cs, seed, inten = a
    cls, width, kw = G[g][v]
    if kw == "r":
        kw = {"restart": 20.5, "win": (20.5 * 3600, 23.5 * 3600), "cls": cls}
    R = random.Random(seed + 999)
    s = [x for x in sim.schedule(seed) if R.random() < inten]
    return a, sim.run(cls(), SETS[cs], s, width=width, **kw)
if __name__ == "__main__":
    seeds = range(int(sys.argv[1]))
    for g in G:
        for it in (0.3, 1.0):
            jobs = [(g, v, cs, sd, it) for v in G[g] for cs in SETS for sd in seeds]
            res = {}
            with ProcessPoolExecutor(2) as ex:
                for (_, v, cs, sd, _), m in ex.map(one, jobs, chunksize=4):
                    res.setdefault((cs, v), []).append(m)
            for cs in SETS:
                print(f"\n{g} — {cs}, {'~0,3' if it < 1 else '~1'} ТБ в сутки")
                for v in G[g]:
                    r = res[cs, v]; f = lambda k: sum(x[k] for x in r) / len(r)
                    print(f"  {v:34s} переносов {f('moves'):6.1f}  забит, мин {f('clog'):6.1f}  хуже, чел-мин {f('bad_client_min'):6.1f}  недодано {100*(1-f('got')/f('want')):.3f}%", flush=True)

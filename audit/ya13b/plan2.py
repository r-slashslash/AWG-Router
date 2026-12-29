"""plan2.py <папка opens> <m.json> <plan.json.gz> <код> — кому гонять поломку страницы или установщика: всем тестам, чей модуль, класс или сам
тест открывал этот файл; сперва классам, в исходнике которых стоит имя функции."""
import ast
import glob
import gzip
import json
import re
import sys
from pathlib import Path

od, mj, outp, root = sys.argv[1], Path(sys.argv[2]), sys.argv[3], Path(sys.argv[4])
who, dur, T, bad = {}, {}, set(), set()
for p in sorted(glob.glob(od + "/*.json")):
    j = json.loads(Path(p).read_text())
    bad |= set(j["bad"])
    for t, (fs, s) in j["t"].items():
        T.add(t)
        dur[t] = max(s, 0.005)
        for f in {*fs, *j["imp"], *j["cls"].get(t.rsplit(".", 1)[0], [])}:
            who.setdefault(f, set()).add(t)
T = sorted(T - bad)
ix = {t: i for i, t in enumerate(T)}
src = {}
for p in (root / "tests").glob("test_*.py"):
    text = p.read_text(encoding="utf-8")
    for n in ast.parse(text).body:
        if isinstance(n, ast.ClassDef):
            src[f"tests.{p.stem}.{n.name}"] = ast.get_source_segment(text, n)
M = json.loads(mj.read_text())
res, cache = [], {}
for m in M:
    # страницы собираются из index.html и частей: кто открыл часть — тот её и проверяет
    s = who.get(m["f"], set()) - bad
    if m["f"] == "awg-server/start.sh" or m["f"] == "awg-server/router.sh":
        s = s or who.get(m["f"], set())
    names = tuple(x for x in m["fn"].split(".") if re.fullmatch(r"[\w$]{4,}", x))
    k = (m["f"], names)
    if k not in cache:
        cl = {}
        for t in s:
            cl.setdefault(t.rsplit(".", 1)[0], []).append(t)
        def key(c):
            hit = sum(bool(re.search(r"\b" + re.escape(x) + r"\b", src.get(c, ""))) for x in names)
            return (-hit, sum(dur[t] for t in cl[c]) / len(cl[c]))
        o = sorted(cl, key=key)
        nh = [c for c in o if key(c)[0] < 0]
        rest = [c for c in o if key(c)[0] == 0]
        seq = []
        for c in nh:
            seq += sorted(cl[c], key=lambda t: dur[t])
        for c in rest:
            seq += sorted(cl[c], key=lambda t: dur[t])
        cache[k] = [ix[t] for t in seq if t in ix]
    res.append({"id": m["id"], "t": cache[k]})
with gzip.open(outp, "wt") as f:
    json.dump({"T": T, "dur": [dur[t] for t in T], "size": [1] * len(T), "m": res, "bad": sorted(bad), "skip": []}, f)
from collections import Counter
for f in sorted({m["f"] for m in M}):
    s = who.get(f, set())
    print(f, "тестов", len(s), "секунд", round(sum(dur[t] for t in s)), "поломок", sum(m["f"] == f for m in M))
print("красные при сборе", sorted(bad)[:20])

"""surv.py <папка итогов> <код> <выход> — незамеченные поломки app/ — по функциям, одной строкой на строку кода: какие виды правок прошли."""
import collections, gzip, json, sys
from pathlib import Path
D, S, O = map(Path, sys.argv[1:4])
M = {m["id"]: m for m in json.load(gzip.open(D / "m.json.gz"))}
R = {}
for l in gzip.open(D / "mut.jsonl.gz", "rt"):
    r = json.loads(l); R[r["id"]] = r
P = json.load(gzip.open(D / "plan.json.gz"))
nt = {r["id"] for r in P["m"] if not r["t"]}
O.mkdir(parents=True, exist_ok=True)
src = {}
by = collections.defaultdict(lambda: collections.defaultdict(list))
tot = collections.Counter(); grn = collections.Counter()
for i, m in M.items():
    r = R.get(i)
    if r and r["v"] == "bad":
        continue
    v = "нет теста" if i in nt else r["v"] if r else "?"
    k = (m["f"], m["fn"])
    tot[k] += 1
    if v in ("green", "нет теста"):
        grn[k] += 1
        by[k][m["l"]].append((m, v))
def show(m, v):
    s = " ".join(m["old"].split())[:110]
    n = " ".join(m["new"].split())[:40]
    t = {"cond+": "всегда да", "cond-": "всегда нет", "and": "без части «и»", "or": "без части «или»", "del": "не сделано", "ret": f"вернуть {n}", "cmp": f"«{' '.join(m['old'].split())}» → «{n}»",
         "kw": "без аргумента", "elem": "без элемента", "const": f"→ {n}", "raise": "не отказано"}[m["k"]]
    return f"{t}{' (НЕТ ТЕСТА)' if v != 'green' else ''}: `{s}`" if m["k"] != "cmp" else t
for k, ls in sorted(by.items()):
    f, fn = k
    if f not in src: src[f] = (S / f).read_text(encoding="utf-8").split("\n")
    with open(O / (f.replace("/", "__") + ".md"), "a", encoding="utf-8") as o:
        o.write(f"\n### {fn} — не замечено {grn[k]} из {tot[k]}\n")
        for l, xs in sorted(ls.items()):
            o.write(f"- {l}: `{src[f][l - 1].strip()[:170]}`\n")
            for m, v in xs: o.write(f"    - #{m['id']} {show(m, v)}\n")
print(sum(grn.values()), "из", sum(tot.values()), "функций", len(by))

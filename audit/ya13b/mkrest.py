"""mkrest.py — список поломок на весь набор: важные (К ≥ 7) из разбора, зелёные помощников, случайные 150 из остальных незамеченных; dns2 — программа DNS."""
import glob, gzip, json, random, re
R = "/home/claude/stand/res/"
M = {m["id"]: m for m in json.load(gzip.open(R + "m.json.gz"))}
rows, used = [], set()
for p in sorted(glob.glob("/home/claude/work/s/S*.tsv")):
    for l in open(p, encoding="utf-8"):
        c = l.rstrip("\n").split("\t")
        if len(c) < 5: continue
        ids = [int(x) for x in re.findall(r"\d+", c[0])]
        k = int(re.findall(r"\d+", c[3])[0])
        rows.append({"s": p[-7:-4], "ids": ids, "at": c[1], "fn": c[2], "k": k, "harm": c[4], "known": c[5].strip() if len(c) > 5 else "—", "test": c[6] if len(c) > 6 else ""})
        used |= set(ids)
json.dump(rows, open(R + "rows.json", "w"), ensure_ascii=False)
G = {}
for l in gzip.open(R + "mut.jsonl.gz", "rt"):
    r = json.loads(l); G[r["id"]] = r["v"]
P = json.load(gzip.open(R + "plan.json.gz"))
nt = {r["id"] for r in P["m"] if not r["t"]}
green = [i for i in M if G.get(i) == "green" or i in nt]
out = []
def add(m, tag): out.append({"id": m["id"], "f": m["f"], "l": m["l"], "a": m["a"], "b": m["b"], "new": m["new"], "tag": tag})
for r in sorted(rows, key=lambda r: -r["k"]):
    if r["k"] >= 7: add(M[r["ids"][0]], f"К{r['k']}")
rep = json.load(open("/w/out/rep.json"))
for m in rep: add({**m, "new": m["newmid"]}, "рука")
rest = [i for i in green if i not in used]
for i in random.Random(13).sample(rest, 150): add(M[i], "проба")
json.dump(out, gzip.open("/home/claude/stand/ya13b/plan2/rest.json.gz", "wt"), ensure_ascii=False)
dn = [i for i in green if M[i]["f"] in ("app/dnsproxy.py", "app/dohttp.py") and M[i]["infn"]]
o2 = []
for i in dn: m = M[i]; o2.append({"id": i, "f": m["f"], "l": m["l"], "a": m["a"], "b": m["b"], "new": m["new"], "tag": "dns"})
json.dump(o2, gzip.open("/home/claude/stand/ya13b/plan2/dns2.json.gz", "wt"), ensure_ascii=False)
from collections import Counter
print(len(rows), len(out), Counter(x["tag"] for x in out), len(o2), "всего незамеченных", len(green))

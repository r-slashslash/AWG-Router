import json,sys,collections
rows=[json.loads(x) for x in open(f"logs/{sys.argv[1]}.jsonl")]
d=collections.OrderedDict()
P=[]
for r in rows:
    if not r["scn"].startswith("cap "): continue
    d.setdefault((str(r["road"]),r["cap"],r["scn"]),{})[r["prog"]]=r
    if r["prog"] not in P: P.append(r["prog"])
print(f"{'road':14}{'cap':>6} {'scn':10}"+"".join(f"{p:>26}" for p in P)); print(" "*31+"   Мбит/с мин-макс / пинг p50 p95")
for (road,cap,s),v in d.items():
    print(f"{road:14}{cap:6.0f} {s[4:]:10}"+"".join(("%26s"%("%.1f %.1f-%.1f /%.0f %.0f"%(v[p].get('mbps',-1),v[p].get('lo',0),v[p].get('hi',0),v[p]['ping'].get('p50',-1),v[p]['ping'].get('p95',-1)) if p in v else "")) for p in P))

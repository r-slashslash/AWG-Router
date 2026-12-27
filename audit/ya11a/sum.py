import json,sys,collections
rep=json.load(open(sys.argv[1])); skip=set((sys.argv[2] if len(sys.argv)>2 else "").split(","))
agg=collections.OrderedDict()
for k,v in rep.items():
    for kind,a,b in v:
        if kind in skip: continue
        agg.setdefault((kind,a[:110],b[:150]),[]).append(k)
for (kind,a,b),ks in sorted(agg.items()):
    print(f"{kind:12} {a} | {b} | {len(ks)}: {', '.join(ks[:3])}")

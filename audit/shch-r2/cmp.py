import sys,re,json
for f in sys.argv[1:]:
    cur="?"; d={}; m0=""
    for l in open(f,errors="replace"):
        if "Model name" in l and not m0: m0=l.split("name:")[1].strip()
        if "CODEDIR /" in l and "echo" not in l: cur="old" if "old127" in l else "new"
        m=re.search(r"RESULT (\{.*\})",l)
        if m:
            x=json.loads(m[1]); d.setdefault((x["scn"],x.get("crowd"),(x.get("road") or ["-"])[0]),{}).setdefault(cur,[]).append(int(x.get("mbps") or 0))
    print(f.split("/")[-1],m0)
    for k,v in d.items(): print("  ",*k,v)

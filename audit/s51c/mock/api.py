import importlib.util, json, sys
def api(name):
    sp = importlib.util.spec_from_file_location("mk", "/home/claude/awg-router/tools/screenshots/make.py"); mk = importlib.util.module_from_spec(sp); sp.loader.exec_module(mk)
    D = json.load(open(f"/home/claude/mock/{name}.json")); a = mk.Api(D["url"]); a("POST", "login", {"password": D["pw"]}); return a, D
def show(a):
    s = a("GET", "state"); L = {l["id"]: l for l in s["lists"]}
    for i, r in enumerate(s["routing"]["rules"]): print(" ", i + 1, r["comment"], [(L[x]["name"] or x, L[x]["count"] if "count" in L[x] else None, L[x].get("error")) for x in r["lists"]], "→", r["outbound"], r.get("dns"), r["enabled"], r.get("protos"), r.get("quota"))
    print("  lists", len(L), "panel_dns", s["settings"].get("panel_dns")); return s

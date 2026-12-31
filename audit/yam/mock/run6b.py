from shot6 import *
os.makedirs("/tmp/bk", exist_ok=True)
NEW = ("Аня", "Борис")
for w in ("base", "proto"):
    a, D, mk = api(w); f = f"/tmp/bk/{w}.json"
    cur = [c["name"] for c in a("GET", "state")["clients"]]
    if not os.path.exists(f) or NEW[0] not in cur:
        json.dump(a("GET", "backup"), open(f, "w"))
        for n in NEW: a("POST", "users", {"name": n}); time.sleep(1)
        for _ in range(30):
            if NEW[1] in [c["name"] for c in a("GET", "state")["clients"]]: break
            time.sleep(1)
with sync_playwright() as pw:
    def go(f):
        try: f()
        except Exception as e: print("ERR", str(e)[:500])
    for wh in ("base", "proto"):
        go(lambda: restore(pw, wh, "ru", 1280, f"bk-{wh}-1280", f"/tmp/bk/{wh}.json", ", ".join(NEW)))
        for stop, dns, n in (("keep", True, "keep"), ("restore", False, "rest"), ("restore", True, "restdns")): go(lambda: upd(pw, wh, "ru", 1280, f"upd-{wh}-{n}", stop, dns))
        go(lambda: rule(pw, wh, "ru", 1280, f"site-{wh}", "https://www.netflix.com/", True))
    for l in ("ru", "en", "zh", "fa"):
        go(lambda: restore(pw, "proto", l, 375, f"bk-proto-375-{l}", "/tmp/bk/proto.json", ", ".join(NEW)))
        for stop, dns, n in (("keep", True, "keep"), ("restore", False, "rest"), ("restore", True, "restdns")): go(lambda: upd(pw, "proto", l, 375, f"upd-proto-375-{l}-{n}", stop, dns))
        go(lambda: rule(pw, "proto", l, 375, f"rule-proto-375-{l}", LIST)); go(lambda: exitw(pw, "proto", l, 375, f"proto-375-{l}"))
        go(lambda: dial(pw, "proto", l, 375, f"dial-proto-375-{l}")); go(lambda: accept(pw, "proto", l, 375, f"acc-proto-375-{l}", "s-acc-local")); go(lambda: cl(pw, "proto", l, 375, f"cloud-proto-375-{l}"))

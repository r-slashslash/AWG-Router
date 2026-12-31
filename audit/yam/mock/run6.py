from shot6 import *
with sync_playwright() as pw:
    for wh in ("base", "proto"):
        for f in (lambda: rule(pw, wh, "ru", 1280, f"rule-{wh}", LIST), lambda: exitw(pw, wh, "ru", 1280, f"{wh}"), lambda: dial(pw, wh, "ru", 1280, f"dial-{wh}"),
                  lambda: cl(pw, wh, "ru", 1280, f"cloud-{wh}"), lambda: accept(pw, wh, "ru", 1280, f"acc-{wh}", "s-acc-local"),
                  lambda: rule(pw, wh, "ru", 1280, f"site-{wh}", "https://www.netflix.com/\nwww.hulu.com", True)):
            try: f()
            except Exception as e: print("ERR", wh, str(e)[:400])

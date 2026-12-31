from shot6 import *
with sync_playwright() as pw:
    for l in ("ru", "en", "zh", "fa"):
        accept(pw, "proto", l, 375, f"acc-proto-375-{l}", "s-acc-local"); cl(pw, "proto", l, 375, f"cloud-proto-375-{l}"); exitw(pw, "proto", l, 375, f"proto-375-{l}")
    for wh in ("base", "proto"): exitw(pw, wh, "ru", 1280, wh); accept(pw, wh, "ru", 1280, f"acc-{wh}", "s-acc-local"); cl(pw, wh, "ru", 1280, f"cloud-{wh}"); rule(pw, wh, "ru", 1280, f"rule-{wh}", LIST)
    # длинное имя на узком экране
    u = UI(pw, "proto", "ru", 320, login=False, h=900); t = json.load(open("tok.json"))["proto"]["url"]
    def long(route):
        r = route.fetch(); d = r.json(); d["devices"][0]["name"] = "Очень длинное название телефона бабушки"; d["devices"][2]["name"] = "Телефон-с-одним-длинным-словом-без-пробелов"; route.fulfill(response=r, body=json.dumps(d))
    u.p.route("**/s/api/**", long); u.p.goto(u.D["url"].rsplit("/p", 1)[0] + "/s/" + t.rsplit("/", 1)[-1]); u.p.wait_for_selector(".dev-chip"); u.p.wait_for_timeout(400)
    u.p.locator("#share-devs").screenshot(path="/tmp/long.png"); u.done("long320")

from ui import *
SEC = "#main .section"; NT = "() => document.querySelectorAll('.toast').forEach((x) => x.remove())"
def settle(u):
    for _ in range(14):
        u.p.wait_for_timeout(500)
        if not u.p.evaluate("() => S.lists.some((l) => l.busy)"): break
        u.p.evaluate("() => refresh()")
    u.p.wait_for_timeout(300)
def press(u, cc): u.p.click(f"#modal2 [data-cc={cc}]"); u.p.wait_for_function if False else None; u.p.wait_for_timeout(900)
with sync_playwright() as pw:
    reset("base", False); reset("proto", False)
    for which in ("base", "proto"):
        u = UI(pw, which, "ru", 1280); u.clip(f"ov-{which}-1280", ".ov-h2", ".ov-c2 > .panel:first-child", 12); u.tab("routing"); u.clip(f"rt0-{which}-1280", SEC, [SEC, ".default-row"], 12); u.b.close()
    # балансировка: «По умолчанию» — «Напрямую», выбрали «Балансировка»
    for which in ("base", "proto"):
        a, D = mkapi(which); a("PUT", "routing", {"default": "direct", "balance": {"on": False, "skip": []}, "rules": []})
        u = UI(pw, which, "ru", 1280); u.tab("routing"); u.p.select_option("#g-default-awg", "balance"); u.p.wait_for_timeout(300); print(which, "fallback", u.p.eval_on_selector("#g-bal-fb-awg", "(e) => e.value"))
        u.p.evaluate("() => { document.querySelector('#savebar').style.position = 'static'; scrollTo(0, 0); }"); u.clip(f"bal-{which}", "[data-field=default_awg]", "#g-bal-awg", 0)
        r = u.p.evaluate("() => { const a = document.querySelector('#g-default-awg').closest('.default-row').getBoundingClientRect(), b = document.querySelector('#g-bal-awg').getBoundingClientRect(); return [a.left, a.top + scrollY, a.right, b.bottom + scrollY]; }")
        u.p.screenshot(path=f"{OUT}/bal-{which}.png", full_page=True, clip={"x": r[0] - 10, "y": r[1] - 10, "width": r[2] - r[0] + 20, "height": r[3] - r[1] + 20}); u.b.close()
    for lang in ("ru", "en", "zh", "fa"):
        for w in (1280, 375):
            reset("proto", lang == "ru"); u = UI(pw, "proto", lang, w, h=900 if w > 600 else 1000); u.tab("routing" if lang == "ru" else "overview"); ws = [u.wide()]
            u.p.click("[data-ready]"); u.p.wait_for_timeout(300); u.p.mouse.move(2, 2); u.p.wait_for_timeout(150); u.p.locator("#modal2").screenshot(path=f"{OUT}/win-{lang}-{w}.png")
            over = u.p.evaluate("() => { const m = document.querySelector('#modal2'); return [m.scrollWidth - m.clientWidth, [...m.querySelectorAll('.btn')].filter((b) => b.scrollWidth > b.clientWidth).length]; }")
            press(u, {"zh": "cn", "fa": "ir"}.get(lang, "ru"))
            if lang == "ru": u.p.screenshot(path=f"{OUT}/done1-{w}.png")
            u.p.evaluate(NT); press(u, "ip"); u.p.evaluate(NT); u.p.mouse.move(2, 2); u.p.wait_for_timeout(150); u.p.locator("#modal2").screenshot(path=f"{OUT}/done-{lang}-{w}.png"); u.p.click("#modal2 .modal-foot [data-close]"); settle(u); u.p.evaluate(NT); u.tab("overview")
            u.clip(f"ov1-{lang}-{w}", ".ov-h2", ".ov-c2 > .panel:first-child", 12); ws.append(u.wide()); u.tab("routing"); u.clip(f"rt1-{lang}-{w}", SEC, [SEC, ".default-row"], 12); ws.append(u.wide()); print(lang, w, "wide", ws, over, u.errs); u.b.close()
    open("/home/claude/mock/offline", "w").close(); reset("proto"); u = UI(pw, "proto", "ru", 1280); u.tab("routing"); u.p.click("[data-ready]"); press(u, "ip"); u.p.click("#modal2 .modal-foot [data-close]"); settle(u); u.p.evaluate(NT); u.clip("fail-ru", SEC, "#g-rules", 12); u.b.close(); os.remove("/home/claude/mock/offline")
    reset("proto"); u = UI(pw, "proto", "ru", 1280); u.tab("routing"); u.p.route("**/api/country-preset", lambda r: r.fulfill(status=200, content_type="application/json", body=json.dumps({"confirm": {"dns_enc": [{"server": "62.76.76.62", "mode": "doh", "cert": False}], "dns_rest": False}})))
    u.p.click("[data-ready]"); press(u, "ru"); u.p.locator("#modal2").screenshot(path=f"{OUT}/dns-ru.png"); print("dns", u.errs); u.b.close()

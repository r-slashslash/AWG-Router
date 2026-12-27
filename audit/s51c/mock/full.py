from ui import *
import re
SEC = "#main .section"
def press(u, cc):
    u.p.click("[data-ready]"); u.p.wait_for_timeout(250); u.p.click(f"#modal2 [data-cc={cc}]"); u.p.wait_for_selector("#modal2:not([open])", state="attached"); 
def settle(u):
    for _ in range(14):
        u.p.wait_for_timeout(500)
        if not u.p.evaluate("() => S.lists.some((l) => l.busy)"): break
        u.p.evaluate("() => refresh()")
    u.p.wait_for_timeout(400)
with sync_playwright() as pw:
    # пусто: сейчас и будет
    reset("base", False); reset("proto", False)
    for which in ("base", "proto"):
        for w in (1280, 375):
            u = UI(pw, which, "ru", w); u.clip(f"ov-{which}-{w}", ".ov-h2" if w < 600 else ".ov-h2", ".ov-c2 > .panel:first-child", 12); u.tab("routing"); u.clip(f"rt0-{which}-{w}", SEC, "#g-rules", 12); u.b.close()
    for lang in ("ru", "en", "zh", "fa"):
        for w in (1280, 375):
            reset("proto", lang == "ru"); u = UI(pw, "proto", lang, w); u.tab("routing"); ws = [u.wide()]
            u.p.click("[data-ready]"); u.p.wait_for_timeout(300); u.p.locator("#modal2").screenshot(path=f"{OUT}/win-{lang}-{w}.png")
            over = u.p.evaluate("() => { const m = document.querySelector('#modal2'); return [m.scrollWidth - m.clientWidth, [...m.querySelectorAll('.btn')].filter((b) => b.scrollWidth > b.clientWidth).length]; }")
            u.p.click(f"#modal2 [data-cc={'cn' if lang == 'zh' else 'ir' if lang == 'fa' else 'ru'}]"); u.p.wait_for_timeout(900)
            u.p.screenshot(path=f"{OUT}/toast-{lang}-{w}.png"); print(lang, w, [x.strip() for x in u.p.locator("#toasts .toast").all_text_contents()])
            settle(u); u.p.evaluate("() => document.querySelectorAll('.toast').forEach((x) => x.remove())"); ws.append(u.wide()); u.p.evaluate("() => scrollTo(0, 0)"); u.clip(f"rt1-{lang}-{w}", SEC, [SEC, ".default-row"], 12); u.tab("overview"); ws.append(u.wide()); u.clip(f"ov1-{lang}-{w}", ".ov-h2", ".ov-c2 > .panel:first-child", 12); print("  wide", ws, over, u.errs); u.b.close()
    # окно правила «Сайты проверки IP»
    reset("proto"); u = UI(pw, "proto", "ru", 1280, h=1250); u.tab("routing"); press(u, "ru"); settle(u); u.p.locator("#g-rules [data-open]").first.click(); u.p.wait_for_timeout(400); u.p.locator("#modal2").screenshot(path=f"{OUT}/rule-ru.png")
    u.p.click("#modal2 [data-edit]"); u.p.wait_for_timeout(700); u.p.locator("#modal2").screenshot(path=f"{OUT}/rule-edit-ru.png"); u.b.close()
    # список не скачался ни разу
    open("/home/claude/mock/offline", "w").close(); reset("proto"); u = UI(pw, "proto", "ru", 1280); u.tab("routing"); press(u, "ru"); settle(u); u.p.evaluate("() => document.querySelectorAll('.toast').forEach((x) => x.remove())"); u.clip("fail-ru", SEC, "#g-rules", 12); u.b.close(); os.remove("/home/claude/mock/offline")
    # серверы DNS молчат по DoH
    reset("proto"); u = UI(pw, "proto", "ru", 1280); u.tab("routing"); u.p.route("**/api/country-preset", lambda r: r.fulfill(status=200, content_type="application/json", body=json.dumps({"confirm": {"dns_enc": [{"server": "62.76.76.62", "mode": "doh", "cert": False}], "dns_rest": False}})))
    u.p.click("[data-ready]"); u.p.click("#modal2 [data-cc=ru]"); u.p.wait_for_timeout(500); u.p.locator("#modal2").screenshot(path=f"{OUT}/dns-ru.png"); print("dns", u.errs); u.b.close()

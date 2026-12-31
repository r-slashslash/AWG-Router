import sys; from playwright.sync_api import sync_playwright
with sync_playwright() as pw:
    b = pw.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
    for w, th in ((1280, "light"), (375, "dark")):
        c = b.new_context(viewport={"width": w, "height": 900}, color_scheme=th, device_scale_factor=1); p = c.new_page(); p.goto("file:///home/claude/mock/out/index.html"); p.wait_for_timeout(500)
        p.evaluate("document.querySelectorAll('img').forEach((i) => { i.loading = 'eager'; })"); p.wait_for_timeout(2500)
        print(w, p.evaluate("[document.documentElement.scrollWidth, document.documentElement.scrollHeight, [...document.images].filter((i) => !i.naturalWidth).length]")); p.screenshot(path=f"/tmp/page-{w}.png", full_page=True)

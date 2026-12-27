"""ВРЕМЕННЫЙ стенд части 11б: те же страницы github.com листами, чтобы просмотреть глазами.  sheets.py <папка>"""
import io, sys, time
from PIL import Image
from playwright.sync_api import sync_playwright
OUT, B = sys.argv[1], "https://github.com/r-slashslash/AWG-Router/blob/v1.27.0/"
JOBS = [("README.fa.md", 375, "light"), ("README.ru.md", 375, "dark"), ("README.md", 1280, "light"), ("README.fa.md", 1280, "dark"), ("README.zh.md", 375, "light"), ("SECURITY.md", 375, "light")]
with sync_playwright() as p:
    b = p.chromium.launch(channel="chrome", args=["--no-sandbox"])
    for f, W, sch in JOBS:
        mob = W < 500; H = 1500 if mob else 1300
        ctx = b.new_context(viewport={"width": W, "height": H}, is_mobile=mob, has_touch=mob, color_scheme=sch); pg = ctx.new_page()
        for _ in range(4):
            r = pg.goto(B + f, timeout=90000)
            if r and r.status == 200: break
            time.sleep(15)
        pg.wait_for_selector("article.markdown-body", timeout=30000); pg.wait_for_timeout(2500)
        if f == "SECURITY.md": pg.evaluate("document.querySelectorAll('article details').forEach((d) => d.open = true)")
        h = pg.evaluate("document.documentElement.scrollHeight"); y, ims = 0, []
        while y < h:
            pg.evaluate("(y) => scrollTo(0, y)", y); pg.wait_for_timeout(250); ims.append(Image.open(io.BytesIO(pg.screenshot(type="png"))).convert("RGB")); y += H - 70
        per = 5 if mob else 2
        for k in range(0, len(ims), per):
            part = ims[k:k + per]; S = Image.new("RGB", (sum(m.width for m in part) + 12 * (len(part) - 1), H), (255, 0, 255)); x = 0
            for m in part: S.paste(m, (x, 0)); x += m.width + 12
            S.save(f"{OUT}/{W}-{sch}-{f.replace('/', '_')[:-3]}-{k // per:02d}.jpg", quality=62)
        print(f, W, sch, "высота", h, "кадров", len(ims), flush=True); ctx.close()
    b.close()

"""ВРЕМЕННЫЙ стенд части 11б: страницы документов на самом github.com глазами браузера — 1280 и 375, светлая и тёмная. Картинки загрузились,
ничего не шире экрана, код в персидском тексте читается слева направо, якоря ведут куда надо.  pages.py <папка>"""
import re, sys, time
from playwright.sync_api import sync_playwright
OUT, B = sys.argv[1], "https://github.com/r-slashslash/AWG-Router/blob/v1.27.0/"
FILES = ["README.md", "README.ru.md", "README.zh.md", "README.fa.md", "CHANGELOG.md", "SECURITY.md", "CONTRIBUTING.md", "docs/ARCHITECTURE.md"]
JS = r"""() => { const a = document.querySelector('article.markdown-body'); if (!a) return { none: document.title }; const W = innerWidth, over = [];
  a.querySelectorAll('p, li, h1, h2, h3, table, pre, img, code').forEach((e) => { const r = e.getBoundingClientRect(); if (r.width && (r.right > W + 2 || r.left < -2) && !e.closest('table, pre, markdown-accessiblity-table')) over.push(e.tagName + ' ' + Math.round(r.width) + ' ' + (e.textContent || e.alt || '').slice(0, 60)); });
  const bad = []; a.querySelectorAll('code').forEach((e) => { const n = e.firstChild; if (!n || n.nodeType !== 3 || e.closest('pre')) return; const s = n.textContent, p = (i) => { const r = document.createRange(); r.setStart(n, i); r.setEnd(n, i + 1); return r.getBoundingClientRect(); };
    let last = null; for (let i = 0; i < s.length; i++) { const r = p(i); if (!r.width) continue; if (last && Math.abs(r.top - last.top) < 3 && r.left < last.left - 1) { bad.push(s); break; } last = r; } });
  const imgs = [...a.querySelectorAll('img')]; return { doc: document.documentElement.scrollWidth, W, over: over.slice(0, 12), n_over: over.length, bad: bad.slice(0, 30), n_bad: bad.length, imgs: imgs.length, dead: imgs.filter((x) => x.complete && !x.naturalWidth).map((x) => x.src.slice(0, 120)), h: a.scrollHeight }; }"""
with sync_playwright() as p:
    b = p.chromium.launch(channel="chrome", args=["--no-sandbox"])
    for W, H, mob, scheme in ((1280, 900, False, "light"), (375, 800, True, "dark"), (375, 800, True, "light"), (1280, 900, False, "dark")):
        ctx = b.new_context(viewport={"width": W, "height": H}, is_mobile=mob, has_touch=mob, color_scheme=scheme, device_scale_factor=2 if mob else 1); pg = ctx.new_page()
        for f in FILES:
            if scheme == ("dark" if W == 1280 else "light") and not f.startswith("README"): continue
            for i in range(4):
                r = pg.goto(B + f, timeout=90000)
                if r and r.status == 200: break
                time.sleep(20)
            try: pg.wait_for_selector("article.markdown-body", timeout=30000)
            except Exception: print("NONE", W, scheme, f, r and r.status, pg.title()); continue
            for y in range(0, 60000, 1500):
                pg.evaluate("(y) => scrollTo(0, y)", y); pg.wait_for_timeout(60)
                if y > pg.evaluate("document.documentElement.scrollHeight"): break
            pg.wait_for_timeout(2500); d = pg.evaluate(JS); print(W, scheme, f, d, flush=True)
            n = f"{W}-{scheme}-{f.replace('/', '_')}"; h = pg.evaluate("document.documentElement.scrollHeight"); k = 0
            step = H - 60
            for y in range(0, min(h, step * (60 if mob else 40)), step):
                if not f.startswith("README") and k > 6: break
                pg.evaluate("(y) => scrollTo(0, y)", y); pg.wait_for_timeout(120); pg.screenshot(path=f"{OUT}/{n}-{k:02d}.jpg", type="jpeg", quality=60); k += 1
            if W == 1280 and scheme == "light":           # якоря: нажать каждую внутреннюю ссылку — место на странице есть
                hrefs = pg.evaluate("[...new Set([...document.querySelectorAll('article.markdown-body a[href^=\"#\"]')].map((a) => a.getAttribute('href')))]"); miss = []
                for x in hrefs:
                    ok = pg.evaluate("(h) => { const id = decodeURIComponent(h.slice(1)); return !!(document.getElementById('user-content-' + id) || document.getElementById(id) || document.getElementById('user-content-' + h.slice(1)) || document.querySelector('a[name=\"user-content-' + CSS.escape(id) + '\"]')); }", x)
                    if not ok: miss.append(x)
                print("  якорей", len(hrefs), "без места", miss)
        ctx.close()
    b.close()

"""Г1: телефон, панель открыта по адресу #system и т. п. — видна ли открытая вкладка в строке вкладок."""
import sys
from playwright.sync_api import sync_playwright
U=sys.argv[1]
JS="""() => { const row=document.querySelector('#tabs'), b=row.querySelector('[aria-selected="true"]'); const r=row.getBoundingClientRect(), x=b.getBoundingClientRect(); return {tab:b.dataset.tab, x:[Math.round(x.left),Math.round(x.right)], row:[r.left,r.right], scroll:row.scrollLeft, fade:row.className, seen:x.left>=r.left-1&&x.right<=r.right+1}; }"""
with sync_playwright() as p:
    b=p.chromium.launch(executable_path="/usr/bin/google-chrome",args=["--no-sandbox"])
    for lang in ("ru-RU","en-US","zh-CN","fa-IR"):
        for w in (375,320):
            ctx=b.new_context(viewport={"width":w,"height":740},is_mobile=True,has_touch=True,locale=lang)
            pg=ctx.new_page(); pg.goto(U+"/#system"); pg.fill("#login-pass","demo-password"); pg.click("#login-form button[type=submit]"); pg.wait_for_selector("#brand-traffic b"); pg.wait_for_timeout(700)
            a=pg.evaluate(JS); pg.wait_for_timeout(11000); a2=pg.evaluate(JS)
            pg.reload(); pg.wait_for_selector("#brand-traffic b"); pg.wait_for_timeout(700); c=pg.evaluate(JS)
            print(lang,w,"после входа",a,"| через 11 с seen",a2["seen"],a2["fade"],"| после перезагрузки страницы",c["seen"],c["x"],c["fade"])
            if lang=="ru-RU" and w==375: pg.screenshot(path="/home/claude/ya/lab/g1-ru-375.png")
            pg.goto(U+"/#overview"); pg.reload(); pg.wait_for_selector("#brand-traffic b"); pg.wait_for_timeout(500); d=pg.evaluate(JS); print("    #overview: затухание",repr(d["fade"]))
            ctx.close()
    b.close()

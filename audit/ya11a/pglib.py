from playwright.sync_api import sync_playwright
import contextlib
@contextlib.contextmanager
def panel(url="http://127.0.0.1:18082/p", w=1280, h=900, lang="ru-RU", scheme="light", init=None, hash="", login=True, mobile=None):
    with sync_playwright() as p:
        b=p.chromium.launch(executable_path="/usr/bin/google-chrome",args=["--no-sandbox"])
        mob = w<700 if mobile is None else mobile
        ctx=b.new_context(viewport={"width":w,"height":h},is_mobile=mob,has_touch=mob,locale=lang,color_scheme=scheme,timezone_id="Asia/Singapore",accept_downloads=True)
        if init: ctx.add_init_script(init)
        pg=ctx.new_page(); pg.errs=[]
        pg.on("console",lambda m: pg.errs.append(m.text[:200]) if m.type=="error" else None); pg.on("pageerror",lambda e: pg.errs.append("PAGEERROR "+str(e)[:300]))
        pg.dialogs=[]; pg.on("dialog",lambda d:(pg.dialogs.append((d.type,d.message)),d.dismiss()))
        pg.goto(url+"/"+hash)
        if login:
            pg.fill("#login-pass","demo-password"); pg.click("#login-form button[type=submit]"); pg.wait_for_selector("#brand-traffic b"); pg.wait_for_timeout(500)
        try: yield pg
        finally: b.close()
def tab(pg,n): pg.click(f"#tabs [data-tab={n}]"); pg.wait_for_timeout(1200 if n=="server" else 500)
def toasts(pg): return pg.evaluate("()=>[...document.querySelectorAll('.toast')].map(x=>x.textContent)")
def ev(pg,js,*a): return pg.evaluate(js,*a)

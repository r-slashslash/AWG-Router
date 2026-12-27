# «Установить на телефон», 320 точек, восстановление копии, SSH/самоподписанный
from pglib import *
U="http://127.0.0.1:18080/p"
A="Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36"
I="Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    b=p.chromium.launch(executable_path="/usr/bin/google-chrome",args=["--no-sandbox"])
    for nm,ua,w in (("android",A,375),("iphone",I,375),("desktop",None,1280)):
        ctx=b.new_context(viewport={"width":w,"height":800},user_agent=ua,is_mobile=w<700,has_touch=w<700,locale="ru-RU"); pg=ctx.new_page(); pg.goto(U+"/#system")
        pg.fill("#login-pass","demo-password"); pg.click("#login-form button[type=submit]"); pg.wait_for_selector("#brand-traffic b"); pg.wait_for_timeout(500)
        t=pg.evaluate("()=>{const x=[...document.querySelectorAll('#main button')].find(b=>/телефон/.test(b.textContent)); if(!x) return 'кнопки нет'; x.click(); return x.textContent}"); pg.wait_for_timeout(500)
        print(nm,"|",t.strip(),"|",pg.evaluate("()=>{const m=document.querySelector('#modal'); return m.open?m.innerText.replace(/\\s+/g,' ').slice(0,700):'окна нет; '+[...document.querySelectorAll('.toast')].map(x=>x.textContent)}"))
        pg.screenshot(path=f"app-{nm}.png"); ctx.close()
    # 320
    ctx=b.new_context(viewport={"width":320,"height":640},is_mobile=True,has_touch=True,locale="ru-RU"); pg=ctx.new_page(); pg.goto(U)
    pg.fill("#login-pass","demo-password"); pg.click("#login-form button[type=submit]"); pg.wait_for_selector("#brand-traffic b")
    for l in ("ru","en","zh","fa"):
        pg.select_option("#lang-top",l); pg.wait_for_timeout(200)
        for t in ("overview","clients","exits","routing","server","system"):
            pg.evaluate("(t)=>document.querySelector('#tabs [data-tab='+t+']').click()",t); pg.wait_for_timeout(900 if t=="server" else 250); w=pg.evaluate("()=>document.scrollingElement.scrollWidth")
            if w>320: print("320:",l,t,w,pg.evaluate("()=>[...document.querySelectorAll('#main *, header *')].filter(e=>e.getBoundingClientRect().right>322||e.getBoundingClientRect().left<-2).slice(-2).map(e=>e.tagName+'.'+e.className+'|'+(e.innerText||'').slice(0,60))"))
    print("320 — готово"); b.close()

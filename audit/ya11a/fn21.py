# утверждения DEVELOPMENT «Interface»: столбцы, строки правил, полоса, оранжевые строки, десятичные, «+N»
from pglib import *
import time,json
U="http://127.0.0.1:18080/p"
with panel(U) as pg:
    tab(pg,"clients")
    X="()=>[...document.querySelectorAll('#main thead th, #main tr:first-child th')].map(x=>Math.round(x.getBoundingClientRect().left))"
    xs=set()
    for i in range(14): xs.add(tuple(ev(pg,X))); pg.wait_for_timeout(900)
    print("столбцы «Клиентов» за 13 с:",xs)
    # десятичная запятая и персидский разделитель
    pg.click("#main tr.click"); pg.wait_for_timeout(500)
    ev(pg,"()=>[...document.querySelectorAll('#modal .seg button,#modal .tabs button,#modal [role=tab]')].find(b=>/Управление/.test(b.textContent)).click()")
    for v in ("1,5","1٫5","1e","-3","1.5.2","0"):
        pg.fill("#c-quota",""); pg.type("#c-quota",v); print("лимит",v,"→",ev(pg,"()=>document.querySelector('#c-quota').value"),end="; ")
    print(); pg.keyboard.press("Escape"); pg.wait_for_timeout(200); 
    # правила: два настоящих нажатия выключателя при медленной связи
    tab(pg,"routing"); calls=[]
    def slow(r):
        if r.request.method!="GET": calls.append(json.loads(r.request.post_data or "{}")); time.sleep(1.2)
        r.continue_()
    pg.route("**/api/routing*",slow)
    en="()=>S.routing.rules.map(r=>r.enabled!==false?1:0).join('')"
    print("правила до:",ev(pg,en))
    s=pg.locator("#main .rule-item .switch").nth(1); b=s.bounding_box(); s2=pg.locator("#main .rule-item .switch").nth(2).bounding_box()
    pg.mouse.click(b["x"]+15,b["y"]+10); pg.mouse.click(s2["x"]+15,s2["y"]+10); pg.wait_for_timeout(100); print("inert:",ev(pg,"()=>!!document.querySelector('#main .rule-item').closest('[inert]')"))
    pg.wait_for_timeout(4500); print("правила после двух нажатий по разным:",ev(pg,en),"запросов:",len(calls))
    for k in (1,2):
        if ev(pg,"(k)=>S.routing.rules[k].enabled===false",k): pg.locator("#main .rule-item .switch").nth(k).click(); pg.wait_for_timeout(3000)
    print("вернул:",ev(pg,en))
    pg.unroute("**/api/routing*")
    # оранжевые строки
    tab(pg,"server"); C="(s)=>{const e=document.querySelector(s); const c=getComputedStyle(e); return [e.hidden,c.color,c.fontSize,c.fontWeight,e.textContent.slice(0,60)]}"
    pg.fill("#s-mtu","1300"); pg.wait_for_timeout(200); print("MTU:",ev(pg,C,"#w-mtu"))
    pg.fill("#s-ka","30"); pg.wait_for_timeout(200); print("keepalive:",ev(pg,C,"#w-ka"))
    print("полоса при прокрутке вниз:",ev(pg,"()=>{scrollTo(0,1500);const r=document.querySelector('#s-bar').getBoundingClientRect(),t=document.querySelector('#tabs').getBoundingClientRect();return [Math.round(r.top),Math.round(t.bottom),r.height>0]}"))
    pg.click("#tabs [data-tab=clients]"); pg.wait_for_timeout(300); print("уход с несохранённым: вкладка",ev(pg,"()=>tab"),"|",ev(pg,"()=>document.querySelector('#s-bar').innerText.replace(/\\s+/g,' ')"))
    ev(pg,"()=>[...document.querySelectorAll('#s-bar button')].find(b=>/Отменить/.test(b.textContent)).click()"); pg.wait_for_timeout(1500); print("«Отменить»:",ev(pg,"()=>[document.querySelector('#s-mtu').value,document.querySelector('#s-bar').hidden]"))
    print("ошибки:",[e for e in pg.errs if '401' not in e][:3])

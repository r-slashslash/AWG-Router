# две вкладки браузера; числа «Обзора» и «Клиентов»; формы числа; «Назад»; один пропавший опрос; ЦП/ОЗУ; оба режима
from pglib import *
import json,re
U="http://127.0.0.1:18080/p"
with panel(U) as pg:
    p2=pg.context.new_page(); p2.goto(U+"/#exits"); p2.wait_for_selector("#brand-traffic b"); p2.wait_for_timeout(500)
    # 1. в одной вкладке выключили выход — вторая видит; открыто окно во второй
    p2.evaluate("()=>[...document.querySelectorAll('#main button')].find(b=>/Изменить/.test(b.textContent)).click()"); p2.wait_for_timeout(400); p2.fill("#u-name","Моё имя")
    uid=ev(pg,"()=>S.upstreams[0].id"); ev(pg,"async()=>{await api('PUT','upstreams/'+S.upstreams[0].id,{enabled:false}).catch(e=>console.log(e.message))}"); p2.wait_for_timeout(7000)
    print("вторая вкладка: окно открыто, имя цело:",p2.evaluate("()=>[document.querySelector('#modal').open,document.querySelector('#u-name').value]"))
    p2.keyboard.press("Escape"); p2.wait_for_timeout(500); print("после закрытия окна видно выключение:",p2.evaluate("()=>S.upstreams[0].enabled"))
    ev(pg,"async()=>{await api('PUT','upstreams/'+S.upstreams[0].id,{enabled:true}).catch(e=>console.log(e.message))}")
    # удалили клиента в одной, во второй открыто его окно
    ev(pg,"async()=>{window.__n=(await api('POST','users',{name:'На удаление'}))}"); pg.wait_for_timeout(300); ev(pg,"()=>refresh()"); p2.evaluate("()=>{document.querySelector('#tabs [data-tab=clients]').click();return refresh()}"); p2.wait_for_timeout(600)
    p2.click("#main tr:has-text('На удаление')"); p2.wait_for_timeout(600); pk=p2.evaluate("()=>S.clients.find(c=>/На удаление/.test(c.name)).public_key")
    ev(pg,"async(k)=>{await api('DELETE','users/'+encodeURIComponent(k))}",pk); p2.wait_for_timeout(300)
    p2.evaluate("()=>[...document.querySelectorAll('#modal .seg button,#modal .tabs button,#modal [role=tab]')].find(b=>/Управление/.test(b.textContent)).click()"); p2.fill("#c-name","Другое"); p2.click("#c-save"); p2.wait_for_timeout(1500)
    print("сохранить удалённого в другой вкладке:",toasts(p2),"окно:",p2.evaluate("()=>document.querySelector('#modal').open")); p2.close()
    # 2. числа
    print("«Обзор» против «Клиентов»:",ev(pg,"()=>{document.querySelector('#tabs [data-tab=overview]').click(); const o=[...document.querySelectorAll('#main .track')].map(x=>x.querySelector('.track-title').innerText.split('\\n')[0].trim()+'='+x.querySelector('.track-count').firstChild.textContent); const c={}; for(const x of people()) for(const e of new Set(x.devs.map(d=>d.effective))) c[e]=(c[e]||0)+1; return JSON.stringify([o,c])}"))
    # 3. формы числа
    I=json.load(open("i18n.json")); bad=[]
    for lang in ("ru","en"):
        ev(pg,"(l)=>setLang(l)",lang)
        for k,v in I[lang].items():
            if isinstance(v,dict): 
                r=ev(pg,"(k)=>[0,1,2,5,11,21,22,101].map(n=>t(k,new Proxy({n},{has:(o,p)=>true,get:(o,p)=>p in o?o[p]:p==='nText'?undefined:'X'})))",k); 
                if lang=="ru" and len(bad)<60: bad.append(k+": "+" | ".join(r))
    ev(pg,"()=>setLang('ru')"); open("plural_ru.txt","w").write("\n".join(bad)); print("форм числа ru:",len(bad))
    # 4. «Назад»
    tab(pg,"clients"); tab(pg,"exits"); pg.go_back(); pg.wait_for_timeout(500); print("«Назад» браузера →",pg.url[-30:])
with panel(U) as pg:
    n=[0]
    def one(r):
        n[0]+=1
        if n[0]==1: r.abort()
        else: r.continue_()
    pg.route("**/api/state*",one); h="()=>document.querySelector('header .state, header [class*=stat] b, #status b').innerText"
    seen=set()
    for _ in range(24): seen.add(ev(pg,"()=>headerState()[1]")); pg.wait_for_timeout(500)
    print("пропал один опрос:",seen); pg.unroute("**/api/state*")
    for cpu,used in ((0,0),(89.4,.894),(89.5,.895),(90,.9),(100,1)):
        print(cpu,ev(pg,"([c,u])=>{const m=S.system; S.system={...m,cpu:c,mem:[u*m.mem[1],m.mem[1]]}; renderStatus(); const r=[...document.querySelectorAll('header [title]')].map(x=>x.innerText.trim()+'/'+(x.querySelector('b')?getComputedStyle(x.querySelector('b')).color:'')).filter(x=>/%/.test(x)); S.system=m; return r}",[cpu,used]))
    for mode in ("host","container"):
        print(mode,ev(pg,"(m)=>{S.panel.mode=m; S.target.kind=m; document.querySelector('#tabs [data-tab=system]').click(); const s=[...document.querySelectorAll('#main section')].find(x=>/Подключение к сервер/.test(x.innerText)); return s?s.innerText.replace(/\\n+/g,' · ').slice(0,400):''}",mode))

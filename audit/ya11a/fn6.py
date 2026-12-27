from pglib import *
import json,time,datetime
def mk(k): return lambda r: r.fulfill(**k)
# F11 персидские цифры
with panel(lang="fa-IR") as pg:
    tab(pg,"clients"); pg.locator("tr[data-pk]:has-text('My phone')").first.click(); pg.wait_for_timeout(500); pg.click("#c-view [data-v=manage]")
    pg.fill("#c-quota","۲۰٫۵"); pg.fill("#c-rd","۱۰"); print("поле после ввода:",ev(pg,"()=>[document.querySelector('#c-quota').value,document.querySelector('#c-rd').value]")); pg.click("#c-save"); pg.wait_for_timeout(1200)
    print("лимит персидскими цифрами:",toasts(pg),ev(pg,"()=>S.clients.find(c=>c.name==='My phone').limits")); ev(pg,"()=>closeModal()")
    tab(pg,"exits"); pg.locator("[data-edit]").first.click(); pg.wait_for_timeout(500); pg.fill("#u-quota","۵۰۰"); pg.fill("#u-rd","۱۲٫۵"); pg.click("#u-save"); pg.wait_for_timeout(1200); print("выход:",toasts(pg),ev(pg,"()=>[S.upstreams[0].quota/1024**3,S.upstreams[0].rate_down]")); ev(pg,"()=>closeModal()")
    tab(pg,"exits"); pg.click("#add-up"); pg.click("#u-kind [data-v=socks5]"); pg.fill("#u-sh","192.0.2.99"); pg.locator("#u-sp").press_sequentially("۱۰۸۰"); print("порт прокси персидскими:",repr(ev(pg,"()=>document.querySelector('#u-sp').value"))); ev(pg,"()=>closeModal()")
    tab(pg,"server"); pg.wait_for_timeout(1200); print("типы полей:",ev(pg,"()=>['s-port','s-mtu','sh-down','s-ka'].map(i=>{const e=document.getElementById(i);return e?i+':'+e.type+'/'+e.inputMode:i+' нет'})"))
    tab(pg,"routing"); print("часы списков:",ev(pg,"()=>{const e=document.getElementById('ls-hours');return e.type+'/'+e.inputMode}"))
# F12 срок через год с лишним
with panel() as pg:
    exp=int(time.time())+430*86400
    print(ev(pg,"async e=>{const c=S.clients.find(c=>c.name==='Office router'); const r=await api('PUT','limits/'+encodeURIComponent(c.public_key),{expires:e}); await refresh(); return 'ok'}",exp), datetime.datetime.fromtimestamp(exp))
    tab(pg,"clients"); print("список:",ev(pg,"()=>document.querySelector('tr[data-pk]:nth-child(3)').innerText.replace(/\\s+/g,' ')"), "| скоро:",ev(pg,"()=>(document.querySelector('#client-soon')||{}).textContent"))
    print("cl.tag_until где:",ev(pg,"()=>[...document.querySelectorAll('.tag')].map(x=>x.textContent).filter(x=>/до /.test(x))"))
    share=ev(pg,"async()=>{const c=S.clients.find(c=>c.name==='Office router'); if(!c.share_url) await api('POST','share/'+encodeURIComponent(c.public_key)).catch(()=>{}); await refresh(); return (S.clients.find(c=>c.name==='Office router')||{}).share_url}"); print("ссылка",share)

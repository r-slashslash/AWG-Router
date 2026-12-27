from pglib import *
import json,time
# F8 обновление: подмена версии
def patch(pg,fn):
    def h(route):
        hd={k:v for k,v in route.request.headers.items() if k.lower()!='x-state-tag'}
        r=route.fetch(headers=hd); d=r.json(); fn(d); d['tag']='m'+str(time.time()); route.fulfill(status=200,content_type='application/json',body=json.dumps(d))
    pg.unroute_all(); pg.route("**/api/state",h)
HS="()=>[document.querySelector('#state').innerText,(document.querySelector('#upd-chip')||{}).textContent,[...document.querySelectorAll('.banner')].map(x=>x.innerText.replace(/\\s+/g,' '))]"
U=lambda **k:(lambda d:d['version'].update(latest='1.28.0',available=True,update=k))
with panel() as pg:
    patch(pg,U(state='idle')); pg.wait_for_timeout(5600); print("есть новая:",ev(pg,HS)); pg.click("#upd-chip"); pg.wait_for_timeout(500); print(" вкладка",ev(pg,"()=>tab"), ev(pg,"()=>document.querySelector('.notice').innerText.replace(/\\s+/g,' ')"))
    pg.click("[data-update]"); pg.wait_for_timeout(300); print(" вопрос:",ev(pg,"()=>document.querySelector('#askbar').innerText")); pg.click("#askbar [data-ask='0']")
    pg.fill("#s-name","Набрано"); 
    pg.route("**/api/update/status",lambda r:r.fulfill(status=200,content_type='application/json',body=json.dumps({"log":["Update from the panel","Downloading the image…","exit="]})))
    patch(pg,U(state='running',to='1.28.0')); pg.wait_for_timeout(5600); print("идёт:",ev(pg,HS),"набранное:",ev(pg,"()=>document.querySelector('#s-name').value"))
    pg.unroute_all(); pg.route("**/api/**",lambda r:r.abort()); pg.wait_for_timeout(11500); print("панель перезапускается:",ev(pg,HS))
    pg.unroute_all(); pg.dialogs.clear()
    def done(d): d['version'].update(current='1.28.0',available=False,update={'state':'done','to':'1.28.0'})
    patch(pg,done); pg.wait_for_timeout(6500); print("кончилось: диалоги браузера",pg.dialogs,"страница перезагружена:",ev(pg,"()=>performance.getEntriesByType('navigation')[0].type"),"набранное:",ev(pg,"()=>(document.querySelector('#s-name')||{}).value"),toasts(pg))
    pg.wait_for_timeout(12000); print("  через 12 с:",ev(pg,HS),"диалоги",len(pg.dialogs))
with panel() as pg:
    patch(pg,U(state='failed',to='1.28.0')); pg.wait_for_timeout(5600); print("упало (Обзор):",ev(pg,HS)); tab(pg,"system"); pg.wait_for_timeout(500); print("  Система:",ev(pg,HS)[2],ev(pg,"()=>document.querySelector('.notice.warn').innerText.replace(/\\s+/g,' ')"))
    patch(pg,lambda d:d['version'].update(update={'state':'running','cli':True})); pg.wait_for_timeout(5600); print("из консоли:",ev(pg,HS))
    patch(pg,lambda d:d['version'].update(update={'state':'idle'})); pg.wait_for_timeout(7000); print("  кончилось:",ev(pg,HS),ev(pg,"()=>performance.getEntriesByType('navigation')[0].type"))

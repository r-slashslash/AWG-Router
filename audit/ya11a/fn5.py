from pglib import *
import json,time
LS="()=>({lang:document.documentElement.lang,dir:document.documentElement.dir,theme:document.documentElement.dataset.theme,saved:(()=>{try{return localStorage.getItem('awgr.lang')}catch{return 'x'}})()})"
# F7 языки
for loc in ("pt-BR","zh-TW","fa-AF","uk-UA"):
    with panel(lang=loc) as pg: print("браузер",loc,ev(pg,LS))
with panel(init="localStorage.setItem('awgr.lang','xx');localStorage.setItem('awgr-theme','rainbow')") as pg: print("испорченный выбор",ev(pg,LS),pg.errs)
with panel(init="Object.defineProperty(window,'localStorage',{get(){throw new DOMException('denied','SecurityError')}});Object.defineProperty(window,'sessionStorage',{get(){throw new DOMException('denied','SecurityError')}})") as pg:
    print("хранилище запрещено",ev(pg,LS)); pg.click("#theme-btn"); print("  тема кнопкой:",ev(pg,LS)['theme']); pg.select_option("#lang-top","fa"); pg.wait_for_timeout(300); print("  язык:",ev(pg,LS)); print("  ошибки",[e for e in pg.errs if '401' not in e])
with panel() as pg:
    # F6 вопрос в полосе + смена языка
    tab(pg,"server"); pg.wait_for_timeout(1200); ev(pg,"()=>{srvProto='awg';render()}"); pg.wait_for_timeout(300); pg.click("#s-restart"); pg.wait_for_timeout(300)
    a=ev(pg,"()=>document.querySelector('#askbar').innerText"); pg.select_option("#lang-top","en"); pg.wait_for_timeout(600); b=ev(pg,"()=>document.querySelector('#askbar').innerText"); print("вопрос до/после смены языка:",repr(a),"→",repr(b))
    pg.keyboard.press("Escape"); pg.wait_for_timeout(200); print("  Esc закрыл:",ev(pg,"()=>document.querySelector('#askbar').hidden")); pg.select_option("#lang-top","ru")
    # F5 двойное нажатие
    tab(pg,"clients"); n=ev(pg,"()=>S.clients.length"); pg.click("#add-client"); pg.fill("#n-name","Двойной"); pg.dblclick("#n-save"); pg.wait_for_timeout(1500); print("двойной «Создать»: +",ev(pg,"()=>S.clients.length")-n); ev(pg,"()=>closeModal()")
    tab(pg,"routing"); r=ev(pg,"()=>S.routing.rules.length"); pg.click("#g-add"); pg.select_option("#rw-add",ev(pg,"()=>S.lists[0].id")); pg.wait_for_timeout(200); pg.dblclick("#rw-ok"); pg.wait_for_timeout(1500); print("двойной «Сохранить» правила: +",ev(pg,"()=>S.routing.rules.length")-r)
    tab(pg,"exits"); u=ev(pg,"()=>S.upstreams.length"); pg.click("#add-up"); pg.click("#u-kind [data-v=socks5]"); pg.fill("#u-name","Двойной"); pg.fill("#u-sh","192.0.2.99"); pg.fill("#u-sp","1080"); pg.dblclick("#u-save"); pg.wait_for_timeout(1500); print("двойной «Добавить» выхода: +",ev(pg,"()=>S.upstreams.length")-u,toasts(pg))
    ev(pg,"()=>{closeModal()}"); pg.wait_for_timeout(200); d=pg.locator(".exit:has-text('Двойной') [data-del]").first; d.click(); pg.wait_for_timeout(200); pg.dblclick("#askbar [data-ask='1']"); pg.wait_for_timeout(1200); print("двойной «Удалить» выхода: осталось",ev(pg,"()=>S.upstreams.length"),toasts(pg))
    print("ошибки",[e for e in pg.errs if '401' not in e][:5])

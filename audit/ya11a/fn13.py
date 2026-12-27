# тема «как в системе» после кнопки; подсказка лимита в своём правиле; движок
from pglib import *
U="http://127.0.0.1:18080/p"
T="()=>[document.documentElement.dataset.theme,localStorage.getItem('awgr-theme')]"
with panel(U) as pg:
    print("система светлая:",ev(pg,T)); pg.emulate_media(color_scheme="dark"); pg.wait_for_timeout(200); print("система стала тёмной:",ev(pg,T))
    pg.click("#theme-btn"); pg.click("#theme-btn"); print("кнопка дважды (опять тёмная):",ev(pg,T))
    pg.emulate_media(color_scheme="light"); pg.wait_for_timeout(300); print("система стала светлой:",ev(pg,T))
    pg.reload(); pg.wait_for_selector("#brand-traffic b"); print("после перезагрузки:",ev(pg,T))
    # подсказка в своём правиле
    pk=ev(pg,"()=>S.clients.find(c=>c.proto!=='socks').public_key"); 
    ev(pg,"()=>{localStorage.removeItem('awgr-theme')}")
    tab(pg,"system"); print("движок:",ev(pg,"()=>[...document.querySelectorAll('#main .panel')].map(x=>x.innerText).filter(x=>/ядра/.test(x)).map(x=>x.slice(0,200))"))

# «Сервер» после «Сохранить»: поля на время записи, уход посреди сохранения, ошибка сохранения, Esc закрывает только вопрос
from pglib import *
U="http://127.0.0.1:18080/p"
import time
with panel(U) as pg:
    tab(pg,"server")
    calls=[]
    def slow(r):
        if r.request.method in("POST","PUT","PATCH"):
            calls.append((r.request.method,r.request.url.split('/p/')[1])); time.sleep(3)
        r.continue_()
    pg.route("**/api/server*",slow); pg.route("**/api/server/**",slow)
    old=ev(pg,"()=>document.querySelector('#s-dns').value"); print("DNS было:",old)
    pg.fill("#s-dns","9.9.9.9, 1.1.1.1"); pg.wait_for_timeout(200)
    print("полоса:",ev(pg,"()=>[...document.querySelectorAll('#s-bar button')].map(b=>b.textContent+(b.disabled?'(выкл)':''))"), "видна",ev(pg,"()=>!document.querySelector('#s-bar').hidden"))
    ev(pg,"()=>{window.__c=0;const b=[...document.querySelectorAll('#s-bar button')].find(b=>/primary/.test(b.className)); b.click(); b.click(); setTimeout(()=>b.click(),200)}")
    pg.wait_for_timeout(700)
    print("во время записи: вопрос:",ev(pg,"()=>[...document.querySelectorAll('[class*=ask] , .confirm')].filter(x=>x.offsetParent).map(x=>x.innerText.slice(0,160))"),"полоса:",ev(pg,"()=>document.querySelector('#s-bar').innerText"),"поле:",ev(pg,"()=>[document.querySelector('#s-dns').disabled,!!document.querySelector('#s-dns').closest('[inert]')]"))
    pg.wait_for_timeout(400)
    ev(pg,"()=>document.querySelector('#tabs [data-tab=clients]').click()"); pg.wait_for_timeout(500)
    print("ушёл посреди записи → вкладка:",ev(pg,"()=>tab"),"вопросы:",pg.dialogs, ev(pg,"()=>[...document.querySelectorAll('.ask,.bar')].filter(x=>x.offsetParent).map(x=>x.innerText.slice(0,120))"))
    pg.wait_for_timeout(9000); print("запросы:",calls,"| сообщения:",toasts(pg),"| вкладка:",ev(pg,"()=>tab"))
    tab(pg,"server"); pg.wait_for_timeout(1500); print("DNS стало:",ev(pg,"()=>document.querySelector('#s-dns').value"))
    pg.unroute("**/api/server*"); pg.unroute("**/api/server/**")
    # отказ сервера на сохранение: набранное на месте?
    pg.fill("#s-dns","999.1.1.1"); ev(pg,"()=>[...document.querySelectorAll('#s-bar button')].find(b=>/primary/.test(b.className)).click()"); pg.wait_for_timeout(1500)
    print("неверный DNS:",toasts(pg),"поле:",ev(pg,"()=>document.querySelector('#s-dns').value"),"полоса видна:",ev(pg,"()=>!document.querySelector('#s-bar').hidden"))
    pg.fill("#s-dns",old); ev(pg,"()=>[...document.querySelectorAll('#s-bar button')].find(b=>/primary/.test(b.className)).click()"); pg.wait_for_timeout(2500); print("вернул:",toasts(pg)[-1:])
    # Esc: вопрос над окном
    tab(pg,"clients"); pg.click("#main tr.click"); pg.wait_for_timeout(600)
    ev(pg,"()=>[...document.querySelectorAll('#modal [role=tab],#modal .tabs button,#modal .seg button')].find(b=>/Управление/.test(b.textContent)).click()"); pg.wait_for_timeout(300)
    pg.click("#c-delete"); pg.wait_for_timeout(400)
    vis="()=>({окно:document.querySelector('#modal').open, вопрос:[...document.querySelectorAll('.ask,[class*=ask]')].some(x=>x.offsetParent||x.open)})"
    print("вопрос открыт:",ev(pg,vis)); pg.keyboard.press("Escape"); pg.wait_for_timeout(300); print("Esc:",ev(pg,vis)); pg.keyboard.press("Escape"); pg.wait_for_timeout(300); print("Esc ещё раз:",ev(pg,vis))
    print("ошибки консоли:",[e for e in pg.errs if '401' not in e and '400' not in e])

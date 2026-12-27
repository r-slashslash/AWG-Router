from pglib import *
HS="()=>[document.querySelector('#state').innerText, document.querySelector('#state .dot').className, document.querySelector('#state').title]"
with panel() as pg:
    # F3: связь
    pg.route("**/api/**",lambda r:r.abort())
    for i in range(4): pg.wait_for_timeout(5200); print("нет связи, опрос",i+1,ev(pg,HS))
    tab(pg,"system"); pg.fill("#s-name","Имя без связи"); pg.click("#s-save"); pg.wait_for_timeout(500); print("«Сохранить» без связи:",toasts(pg),"поле:",ev(pg,"()=>document.querySelector('#s-name').value"))
    for nm,sel in (("Проверить обновления","#upd-check"),("Показать","#load-debug"),("Выйти","#logout"),("Применить заново","#reapply"),("Сменить пароль — окно","#pw-btn")):
        ev(pg,"()=>document.querySelectorAll('.toast').forEach(x=>x.remove())"); pg.click(sel); pg.wait_for_timeout(500); print("  ",nm,toasts(pg),"окно:",ev(pg,"()=>document.querySelector('#modal').open")); ev(pg,"()=>closeModal()")
    pg.unroute("**/api/**"); pg.wait_for_timeout(5500); print("вернулась:",ev(pg,HS))
    # F4: ответы прокси
    for nm,kw in (("502 html",dict(status=502,content_type="text/html",body="<html>Bad Gateway</html>")),("200 не JSON",dict(status=200,content_type="text/html",body="<html>captive portal</html>")),("200 пусто",dict(status=200,body="")),("200 {}",dict(status=200,content_type="application/json",body="{}")),("504",dict(status=504,body=""))):
        pg.route("**/api/state",(lambda k: (lambda r: r.fulfill(**k)))(kw)); pg.errs.clear()
        pg.wait_for_timeout(11500); print(nm,ev(pg,HS),[e for e in pg.errs if 'PAGEERROR' in e or 'TypeError' in e][:2])
        ev(pg,"()=>document.querySelectorAll('.toast').forEach(x=>x.remove())"); ev(pg,"()=>refresh()"); pg.wait_for_timeout(600); print("     после действия:",toasts(pg))
        pg.unroute("**/api/state"); pg.wait_for_timeout(5600); print("     вернулась:",ev(pg,HS))
with panel() as pg:
    # Г4: 401 посреди окна
    tab(pg,"exits"); pg.click("#add-up"); pg.fill("#u-name","Долго набранный выход"); pg.fill("#u-conf","[Interface]\nAddress = 1")
    pg.context.clear_cookies(); pg.wait_for_timeout(6500)
    print("401 посреди окна: вход показан:",ev(pg,"()=>!document.querySelector('#login').hidden"),"окно:",ev(pg,"()=>document.querySelector('#modal').open"),"сообщения:",toasts(pg),"ошибка на экране входа:",ev(pg,"()=>document.querySelector('#login-err').hidden?null:document.querySelector('#login-err').textContent"))
    pg.fill("#login-pass","demo-password"); pg.click("#login-form button[type=submit]"); pg.wait_for_timeout(1500)
    print("  после входа: вкладка",ev(pg,"()=>tab"),"окно:",ev(pg,"()=>document.querySelector('#modal').open"))
    # то же с набранным на вкладке
    tab(pg,"system"); pg.fill("#s-name","Набрано"); pg.context.clear_cookies(); pg.wait_for_timeout(6500); pg.fill("#login-pass","demo-password"); pg.click("#login-form button[type=submit]"); pg.wait_for_timeout(1500)
    print("  набранное на вкладке после входа:",ev(pg,"()=>[tab,document.querySelector('#s-name').value]"))

from pglib import *
import time
U="http://127.0.0.1:18080/p"
with panel(U) as pg:
    tab(pg,"server"); calls=[]
    def slow(r):
        if r.request.method!="GET": calls.append(r.request.method); time.sleep(2)
        r.continue_()
    pg.route("**/api/server*",slow)
    old=ev(pg,"()=>document.querySelector('#s-dns').value")
    pg.fill("#s-dns","9.9.9.9, 1.1.1.1"); pg.wait_for_timeout(200)
    b=pg.locator("#s-bar button.primary"); bx=b.bounding_box(); x,y=bx["x"]+20,bx["y"]+10
    pg.mouse.dblclick(x,y); pg.wait_for_timeout(150); pg.mouse.click(x,y); pg.wait_for_timeout(200)
    print("на время записи (сразу):",ev(pg,"()=>[...document.querySelectorAll('[inert]')].map(x=>x.id||x.className)"))
    seen=[]
    for i in range(16):
        pg.wait_for_timeout(500); s=toasts(pg); 
        if s and s!=seen: print(round(i*.5,1),"с:",s); seen=s
    print("настоящих нажатий 3 → запросов:",len(calls)); calls.clear()
    pg.fill("#s-dns","999.1.1.1"); pg.locator("#s-bar button.primary").click()
    seen=None
    for i in range(12):
        s=(toasts(pg),ev(pg,"()=>[...document.querySelectorAll('.err,.field-err,.field-warn,.bad')].filter(x=>x.offsetParent).map(x=>x.innerText.slice(0,120))"))
        if s!=seen: print(i*.5,"с:",s); seen=s
        pg.wait_for_timeout(500)
    pg.locator("#s-dns").fill(old); pg.locator("#s-bar button.primary").click(); pg.wait_for_timeout(3500); print("вернул:",toasts(pg))

from pglib import *
with panel() as pg:
    for t,sel in (("exits",".exit .kv b"),("overview",".track-meta span")):
        tab(pg,t); ev(pg,"(s)=>{const e=document.querySelector(s); const r=document.createRange(); r.selectNodeContents(e); getSelection().removeAllRanges(); getSelection().addRange(r)}",sel)
        a=ev(pg,"()=>getSelection().toString()"); hist=[]
        for i in range(5): pg.wait_for_timeout(3000); hist.append(ev(pg,"()=>getSelection().toString()"))
        print(t,"выделено",repr(a),"→ каждые 3 с:",hist)
    # нажатие, посреди которого пришёл опрос
    tab(pg,"exits"); b=pg.locator("[data-edit]").first.bounding_box(); pg.mouse.move(b['x']+5,b['y']+5); pg.mouse.down(); ev(pg,"()=>render()"); pg.mouse.up(); pg.wait_for_timeout(500); print("нажали «Изменить», перерисовка между нажатием и отпусканием: окно",ev(pg,"()=>document.querySelector('#modal').open"))
    # как часто перерисовывается
    ev(pg,"()=>{window.__r=0; const o=render; render=function(...a){window.__r++; return o(...a)}}"); pg.wait_for_timeout(30000); print("перерисовок «Выходов» за 30 с:",ev(pg,"()=>window.__r"))
with panel(w=375,h=812) as pg:
    ev(pg,"()=>{const e=[]; for(let i=0;i<30;i++) e.push({t:Date.now()/1000-i*600,level:'info',msg:{$t:'ev.tunnel_up',p:{iface:'awgr1',name:'Netherlands '+i,endpoint:'203.0.113.10:47823'}}}); S.events=e; render()}"); print("телефон, журнал: высота содержимого/окна",ev(pg,"()=>{const l=document.querySelector('.ov-log');return [l.scrollHeight,l.clientHeight,l.querySelectorAll('li').length]}"))

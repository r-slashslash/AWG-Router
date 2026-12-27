from pglib import *
with panel("http://127.0.0.1:18080/p") as pg:
    tab(pg,"clients"); pg.fill("#client-search","нетакого"); pg.wait_for_timeout(600); pg.screenshot(path="z3.png",clip={"x":0,"y":0,"width":1280,"height":600})
    print(ev(pg,"()=>document.querySelector('#main').innerText.slice(0,500)"))

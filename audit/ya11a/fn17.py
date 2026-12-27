from pglib import *
with panel("http://127.0.0.1:18080/p") as pg:
    tab(pg,"clients"); n="()=>[...document.querySelectorAll('#main tr.click')].filter(x=>x.offsetParent).map(x=>x.innerText.split('\\n')[0].slice(0,24))"
    print("всего:",len(ev(pg,n)))
    for q in ("anna","ANNA","10.8.1.4"," office ","нетакого","۱۰٫۸","<img"):
        pg.fill("#client-search",q); pg.wait_for_timeout(500); print(repr(q),ev(pg,n), ev(pg,"()=>[...document.querySelectorAll('#main .empty')].filter(x=>x.offsetParent).map(x=>x.innerText)"))
    pg.fill("#client-search","office"); pg.wait_for_timeout(11000); print("поиск пережил 2 опроса:",ev(pg,"()=>document.querySelector('#client-search').value"),ev(pg,n))
    tab(pg,"exits"); tab(pg,"clients"); print("после ухода с вкладки:",repr(ev(pg,"()=>document.querySelector('#client-search').value")),len(ev(pg,n)))

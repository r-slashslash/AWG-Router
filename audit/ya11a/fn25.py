from pglib import *
with panel("http://127.0.0.1:18080/p") as pg:
    tab(pg,"clients"); pg.wait_for_timeout(11000)
    print(ev(pg,"()=>JSON.stringify({speeds:S.speeds, rows:S.clients.map(c=>[c.name||c.client_name,c.proto||'awg',c.public_key.slice(0,4),!!(S.speeds||{})[c.public_key]])})")); print(ev(pg,"()=>[...document.querySelectorAll('[data-speed]')].map(x=>x.closest('tr').innerText.slice(0,12).replace(/\\s+/g,' ')+' → '+(x.innerText||'пусто'))"))

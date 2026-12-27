from pglib import *
with panel("http://127.0.0.1:18080/p",w=375,h=800) as pg:
    tab(pg,"routing"); print(ev(pg,"""()=>{S.upstreams[1].name='VeryLongExitNameWithoutAnySpacesAtAll4040'; render(); const o=[...document.querySelectorAll('#main *')].filter(e=>e.getBoundingClientRect().right>376); return o.slice(-6).map(e=>e.tagName+'.'+e.className+'|'+(e.innerText||'').slice(0,70)+'|'+Math.round(e.getBoundingClientRect().right)+'|'+(e.closest('section')||{}).id)}"""))

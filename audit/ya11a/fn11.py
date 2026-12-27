from pglib import *
import json
with panel("http://127.0.0.1:18080/p") as pg:
    tab(pg,"server"); pg.wait_for_timeout(1500)
    print(ev(pg,"()=>JSON.stringify({awg:{h:SRV.client_host,c:SRV.host_choices,a:SRV.host_auto},wg:SRV.wg&&{h:SRV.wg.client_host,c:SRV.wg.host_choices},socks:SRV.socks&&Object.fromEntries(Object.entries(SRV.socks).filter(([k])=>/host|addr/.test(k)))})"))
    for p in ("awg","wg","socks"): ev(pg,"(p)=>{srvProto=p;render()}",p); pg.wait_for_timeout(300); print(p,ev(pg,"()=>{const s=document.querySelector('#s-in');return [s.value,[...s.options].map(o=>o.value+'|'+o.textContent),s.dataset.orig]}"))

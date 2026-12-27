import sys; sys.argv=['x']
from pglib import *
import mocks,json
# «Получить сертификат сейчас» при выбранном «Свой сертификат» и при набранном токене
with panel("http://127.0.0.1:18080/p") as pg:
    ev(pg,"()=>{S.panel.tls={...S.panel.tls,enabled:true,source:'letsencrypt',host:'panel.example.com',domain:'panel.example.com',port80:null,challenge:'http'}; window.__t=S.panel.tls}")
    calls=[]; pg.route("**/api/tls*",lambda r:(calls.append((r.request.method,r.request.url.split('/api/')[1],r.request.post_data)),r.fulfill(status=200,body='{"ok":true,"tls":{}}',content_type='application/json'))[1]); pg.route("**/api/tls/**",lambda r:(calls.append((r.request.method,r.request.url.split('/api/')[1],r.request.post_data)),r.fulfill(status=200,body='{"ok":true,"tls":{}}',content_type='application/json'))[1])
    ev(pg,"()=>{S.panel.tls=window.__t; tlsModal()}"); pg.wait_for_timeout(300)
    v="()=>{const b=document.querySelector('#tls-renew');return b?!!b.offsetParent:null}"
    pg.click("#tls-src [data-v=custom]"); print("свой сертификат — кнопка видна:",ev(pg,v))
    pg.click("#tls-src [data-v=letsencrypt]"); 
    if ev(pg,"()=>!!document.querySelector('#tls-ch [data-v=cloudflare]').offsetParent"):
        pg.click("#tls-ch [data-v=cloudflare]"); pg.fill("#tls-cf","tok_набрано"); print("Cloudflare набран — кнопка видна:",ev(pg,v))
    pg.click("#tls-renew"); pg.wait_for_timeout(600); print("ушло на сервер:",calls,"|",toasts(pg))

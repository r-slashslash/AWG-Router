from pglib import *
import json
EVIL='<img src=x onerror="window.__x=1">'
RTL='שלום عالم'
# F10: странные имена всюду
with panel() as pg:
    r=ev(pg,"""async (E)=>{ const o={}; const f=async(n,p)=>{try{o[n]=await p();}catch(e){o[n]='ОШИБКА '+e.message}};
      await f('client',()=>api('POST','users',{name:E+' 😀'})); await f('panel',()=>api('PUT','settings',{panel_name:E.slice(0,40)}));
      await f('list',()=>api('POST','lists',{kind:'manual',name:E,source:'198.18.0.0/24'}));
      const L=o.list.id; await f('rule',()=>api('PUT','routing',{...S.routing,rules:[...S.routing.rules,{lists:[L],outbound:'direct',comment:E}]}));
      const c=await api('GET','state'); const pk=c.clients.find(x=>x.name.includes('onerror')); o.name=pk&&pk.name;
      await f('note',()=>api('PUT','clients/'+encodeURIComponent(pk.public_key),{...pk.policy,note:E,rules_mode:'custom',rules:[{lists:[L],outbound:'block',comment:E}]}));
      await f('dev',()=>api('POST','devices/'+encodeURIComponent(pk.public_key),{name:E+'2',proto:'socks'}));
      return o; }""",EVIL)
    print({k:(v if isinstance(v,str) else 'ok') for k,v in r.items()})
    up=ev(pg,"()=>S.upstreams[0].id"); print("выход:",ev(pg,"async([id,E])=>{const c=await api('GET','upstreams/'+id+'/config'); try{await api('PUT','upstreams/'+id,{name:E.slice(0,40),config:c.config});return 'ok'}catch(e){return e.message}}",[up,EVIL]))
    ev(pg,"()=>refresh()"); pg.wait_for_timeout(900)
    for t in ("overview","clients","exits","routing","server","system"): tab(pg,t); print(t,"img в main:",ev(pg,"()=>document.querySelectorAll('#main img[src=\"x\"]').length"),"сработал:",ev(pg,"()=>window.__x||0"),end="; ")
    print(); tab(pg,"clients"); pg.locator("tr[data-pk]:has-text('onerror')").first.click(); pg.wait_for_timeout(700)
    for v in ("connect","route","manage"): pg.click(f"#c-view [data-v={v}]"); pg.wait_for_timeout(500); print(v,ev(pg,"()=>[document.querySelectorAll('dialog img[src=\"x\"]').length,window.__x||0]"),end="; ")
    pg.click("#c-delete"); pg.wait_for_timeout(200); print("вопрос:",ev(pg,"()=>document.querySelector('.ask-text').textContent")); ev(pg,"()=>closeModal()")
    print("заголовок вкладки браузера:",pg.title()); tab(pg,"clients")
    print("поиск по <img:",end=" "); pg.fill("#client-search","<img"); pg.wait_for_timeout(300); print(ev(pg,"()=>[...document.querySelectorAll('#cl-rows tr, tr[data-pk]')].filter(x=>!x.hidden&&x.getClientRects().length).length"))
    print("ошибки",[e for e in pg.errs if '401' not in e][:4])

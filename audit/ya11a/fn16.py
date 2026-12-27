# 1000 клиентов, 20 выходов, 60 правил: время отрисовки, поиск, память за 60 опросов
from pglib import *
import json,copy,time
U="http://127.0.0.1:18080/p"
with panel(U) as pg:
    st=ev(pg,"async()=>{const r=await fetch(location.pathname.replace(/[^/]*$/,'')+'api/state',{headers:{'X-Requested-With':'x'}});return r.ok?r.json():null}") or ev(pg,"()=>S")
    one=[c for c in st["clients"] if not c.get("group")]
    cl=[]
    for i in range(1000):
        c=copy.deepcopy(one[i%len(one)]); c["public_key"]=f"K{i:04d}"+c["public_key"][5:]; c["client"]=c["public_key"] if "client" in c else c.get("client"); 
        for k in ("name","client_name"):
            if c.get(k) is not None: c[k]=f"Клиент {i}"
        c["ip"]=f"10.8.{i//250}.{i%250+1}"; cl.append(c)
    st["clients"]=cl; st.pop("groups",None)
    for i in range(20):
        if i>=len(st["upstreams"]): u=copy.deepcopy(st["upstreams"][i%3]); u["id"]=f"u{i:02d}xx"; u["name"]=f"Выход {i}"; st["upstreams"].append(u)
    key="rules" if "rules" in st else None
    n=0; print("ключи с правилами:",[k for k in st if "rule" in k], "размер ответа, КБ:",len(json.dumps(st,ensure_ascii=False).encode())//1024)
    tick=[0]
    def h(r):
        tick[0]+=1; s=copy.copy(st); s["clients"]=[dict(c) for c in cl]
        for c in s["clients"][:200]:
            l=dict(c.get("live") or {}); l["rx"]=(l.get("rx") or 0)+tick[0]*1000; c["live"]=l
        r.fulfill(status=200,body=json.dumps(s,ensure_ascii=False),content_type="application/json",headers={"X-State-Tag":f"t{tick[0]}"})
    pg.route("**/api/state*",h)
    cdp=pg.context.new_cdp_session(pg)
    def heap():
        cdp.send("HeapProfiler.collectGarbage"); m=cdp.send("Runtime.getHeapUsage"); d=cdp.send("Memory.getDOMCounters"); return round(m["usedSize"]/1e6,1),d["nodes"],d["jsEventListeners"]
    ev(pg,"()=>refresh()"); pg.wait_for_timeout(1500)
    for n in ("overview","clients","exits","routing"):
        t=ev(pg,"(n)=>{const t0=performance.now();document.querySelector('#tabs [data-tab='+n+']').click();document.body.offsetHeight;return Math.round(performance.now()-t0)}",n); print(n,"отрисовка, мс:",t,"строк:",ev(pg,"()=>document.querySelectorAll('#main tr').length"))
    tab(pg,"clients"); print("опрос со сменой 200 строк, мс:",[ev(pg,"async()=>{const t0=performance.now();await refresh();document.body.offsetHeight;return Math.round(performance.now()-t0)}") for _ in range(4)])
    t0=time.time(); pg.type("#client-search","Клиент 99",delay=0); print("поиск 9 знаков, мс:",round((time.time()-t0)*1000),"строк:",ev(pg,"()=>document.querySelectorAll('#main tr.click').length")); pg.fill("#client-search",""); pg.wait_for_timeout(500)
    print("память до:",heap()); 
    for n in ("clients","overview","exits","routing"):
        tab(pg,n); a=heap(); ev(pg,"async()=>{for(let i=0;i<30;i++)await refresh()}"); print(n,"30 опросов:",a,"→",heap())
    pg.set_viewport_size({"width":1280,"height":900}); tab(pg,"exits"); pg.screenshot(path="big-exits.png"); tab(pg,"overview"); pg.screenshot(path="big-ov.png",full_page=True)
    print("ошибки:",[e for e in pg.errs if '401' not in e][:3])

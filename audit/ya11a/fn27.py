from pglib import *
import json,copy
for W in (1280,375):
  with panel("http://127.0.0.1:18080/p",w=W) as pg:
    st=ev(pg,"()=>S"); base=st["routing"]["rules"]; R=[]
    for i in range(60):
        r=copy.deepcopy(base[i%len(base)]); r["id"]=f"r{i:03d}"; r["comment"]=f"Правило номер {i+1}" if i%3 else ""; R.append(r)
    st["routing"]["rules"]=R
    pg.route("**/api/state*",lambda r:r.fulfill(status=200,body=json.dumps(st,ensure_ascii=False),content_type="application/json")); ev(pg,"()=>refresh()"); pg.wait_for_timeout(300)
    for n in ("overview","routing"):
        t=ev(pg,"(n)=>{const t0=performance.now();document.querySelector('#tabs [data-tab='+n+']').click();document.body.offsetHeight;return Math.round(performance.now()-t0)}",n); print(W,n,t,"мс, ширина",ev(pg,"()=>document.scrollingElement.scrollWidth"),"высота",ev(pg,"()=>document.scrollingElement.scrollHeight"),"строк",ev(pg,"()=>document.querySelectorAll('#main .rule-item').length"))
    print("  номер из списка: вариантов",ev(pg,"()=>document.querySelector('.rule-pos').options.length"),"опрос, мс",ev(pg,"async()=>{const t0=performance.now();for(let i=0;i<5;i++)await refresh(true);return Math.round((performance.now()-t0)/5)}"),[e for e in pg.errs if '401' not in e][:2])

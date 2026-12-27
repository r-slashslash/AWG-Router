from pglib import *
import json,time
EVIL='<img src=x onerror="window.__x=1">"\'&{n}'
# F1: набранное на всех вкладках переживает опрос, чужое сохранение, окно, язык, тему
FILL="""()=>{ const out=[]; for (const el of document.querySelectorAll('#main input[id]:not([type=file]):not([disabled]), #main select[id], #main textarea[id]')) {
  if (!el.getClientRects().length && el.type!=='text') continue; if (el.hidden || el.id.startsWith('lang-') || el.id==='client-search'||el.id==='client-sort') continue;
  if (el.type==='checkbox'||el.type==='radio') { el.checked=!el.checked; el.dispatchEvent(new Event('input',{bubbles:true})); el.dispatchEvent(new Event('change',{bubbles:true})); out.push([el.id,el.checked]); }
  else if (el.tagName==='SELECT') { const o=[...el.options].filter(x=>!x.disabled&&x.value!==el.value); if (!o.length) continue; el.value=o[o.length-1].value; el.dispatchEvent(new Event('change',{bubbles:true})); out.push([el.id,el.value]); }
  else { el.value= el.inputMode==='decimal'||el.inputMode==='numeric' ? '77' : 'zz77'; el.dispatchEvent(new Event('input',{bubbles:true})); out.push([el.id,el.value]); } } return out; }"""
READ="(l)=>l.map(([id,v])=>{const e=document.getElementById(id); return [id,v,e?(e.type==='checkbox'?e.checked:e.value):null]}).filter(x=>x[1]!==x[2])"
with panel() as pg:
    for tb in ("system","server","routing"):
        tab(pg,tb); 
        if tb=="server": pg.wait_for_timeout(1500)
        f=ev(pg,FILL); now=ev(pg,READ,f)
        f=[x for x in f if x[0] not in [n[0] for n in now]]
        steps=[("опрос 12 с",lambda: pg.wait_for_timeout(12000)),
               ("refresh() другого блока",lambda: (ev(pg,"()=>refresh()"),pg.wait_for_timeout(900))),
               ("тема",lambda: (pg.click("#theme-btn"),pg.wait_for_timeout(300))),
               ("язык",lambda: (pg.select_option("#lang-top","en"),pg.wait_for_timeout(500),pg.select_option("#lang-top","ru"),pg.wait_for_timeout(500)))]
        if tb=="system": steps.append(("окно открыли и закрыли",lambda:(pg.click("#pw-btn"),pg.wait_for_timeout(300),pg.keyboard.press("Escape"),pg.wait_for_timeout(600))))
        if tb=="routing": steps.append(("окно правила открыли и закрыли",lambda:(pg.locator("#g-rules .rule-open").first.click(),pg.wait_for_timeout(400),pg.keyboard.press("Escape"),pg.wait_for_timeout(600))))
        print("==",tb,"полей:",len(f),"не удержали сразу:",now)
        for nm,s in steps:
            s(); print("  ",nm,"→ пропало:",ev(pg,READ,f))
        pg.click("#tabs [data-tab=overview]"); pg.wait_for_timeout(300)
        print("   уход: вкладка",ev(pg,"()=>tab"),"полоса:",ev(pg,"()=>[...document.querySelectorAll('.savebar:not([hidden])')].map(x=>x.innerText.replace(/\\s+/g,' '))"))
        ev(pg,"()=>{ if(tab==='server'){SRV=null;srvDraft=null;} routingDraft=null; tab='overview'; render(); }")
    print("диалоги браузера",pg.dialogs,"ошибки",[e for e in pg.errs if '401' not in e])

from pglib import *
with panel() as pg:
    print("копия:",ev(pg,"()=>{const x=Date.now()/1000-3*86400; return t('tg.backup_last',{time:fmtDay(x)+dtSep()+fmtTime(x)})}"),"| сегодня:",ev(pg,"()=>{const x=Date.now()/1000-600; return t('tg.backup_last',{time:fmtDay(x)+dtSep()+fmtTime(x)})}"))
    print("сертификат на 15 лет:",ev(pg,"()=>t('sy.tls_custom',{date:fmtTime(Date.now()/1000+15*365*86400)})"),"| через год с месяцем:",ev(pg,"()=>t('sy.tls_custom',{date:fmtTime(Date.now()/1000+395*86400)})"))
    for l in ("en","zh","fa"): print(l,ev(pg,"(l)=>{setLang(l);const x=Date.now()/1000-3*86400; return t('tg.backup_last',{time:fmtDay(x)+dtSep()+fmtTime(x)})}",l))
    print("байты:",ev(pg,"()=>{setLang('ru');return [0,1,1023,1023.9*1024**2,1024**3*1023.97,5e15,-5].map(fmtBytes)}"))
    print("возраст:",ev(pg,"()=>[0,0.4,59.6,3599,86399,86400*400,null,-5].map(fmtAge)"))
    print("Мбит/с:",ev(pg,"()=>[0,100,1000,12000,1.25e6,1.2499e8,1.25e9].map(fmtMbps)"))
with panel(lang="fa-IR") as pg:
    tab(pg,"server"); pg.wait_for_timeout(1300); ev(pg,"()=>{srvProto='awg';render()}"); pg.wait_for_timeout(300)
    pg.fill("#s-port",""); pg.locator("#s-port").press_sequentially("۴۴۳"); print("порт сервера, набор ۴۴۳:",repr(ev(pg,"()=>document.querySelector('#s-port').value"))); pg.locator("#s-port").press_sequentially("443"); print("  и 443:",repr(ev(pg,"()=>document.querySelector('#s-port').value")))
    pg.fill("#s-ka",""); pg.locator("#s-ka").press_sequentially("۲۵"); print("keepalive:",repr(ev(pg,"()=>document.querySelector('#s-ka').value")))
    pg.fill("#s-ka","۲۵"); pg.click("#s-save"); pg.wait_for_timeout(1500); print("  сохранить keepalive ۲۵:",toasts(pg),ev(pg,"()=>SRV.keepalive||SRV.persistent_keepalive"))

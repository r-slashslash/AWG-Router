from pglib import *
with panel("http://127.0.0.1:18080/p") as pg:
    # что стоит в ссылке прокси и что показано на «Сервере»
    print("в ссылке клиента:",ev(pg,"async()=>{const c=S.clients.find(c=>c.proto==='socks'); return (await api('GET','users/'+encodeURIComponent(c.public_key)+'/config')).at}"))
    tab(pg,"server"); pg.wait_for_timeout(1300); ev(pg,"()=>{srvProto='socks';render()}"); pg.wait_for_timeout(300)
    print("на «Сервере» → SOCKS5:",ev(pg,"()=>document.querySelector('#s-in').value"),"| кто выбран в AmneziaWG:",ev(pg,"()=>SRV.client_host"))
    # выбрать показанный нельзя: он уже «выбран»
    print("полоса «Сохранить» после выбора того же:",ev(pg,"()=>{const s=document.querySelector('#s-in'); s.dispatchEvent(new Event('change',{bubbles:true})); return !document.querySelector('#s-bar').hidden}"))

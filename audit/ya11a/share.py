"""Личная страница клиента: состояния × 4 языка × 1280/375 (и 320) × темы. share.py <url панели без /p> <папка> [темы]"""
import sys, os, json, re, copy, time
from playwright.sync_api import sync_playwright
from pglib import panel, ev
src=open('crawl.py').read(); CHECK=re.search(r'CHECK = r"""(.*?)"""',src,re.S).group(1)
base,out=sys.argv[1],sys.argv[2]; themes=(sys.argv[3] if len(sys.argv)>3 else "light").split(","); os.makedirs(out,exist_ok=True)
GB=1024**3; NOW=time.time()
with panel(base+"/p") as pg:
    cl=ev(pg,"()=>S.clients.map(c=>({n:c.name||c.client_name,pk:c.public_key,cid:c.cid||c.client,p:c.proto,u:c.share_url}))")
    urls=[c for c in cl if c["u"]]
    print("ссылок:",len(urls),"из",len(cl))
    cfgs={}
    for c in cl:
        k=c["p"] or "awg"
        if k not in cfgs:
            try: cfgs[k]=ev(pg,"async(k)=>api('GET','users/'+encodeURIComponent(k)+'/config')",c["pk"])
            except Exception as e: print(k,str(e)[:100])
print("конфиги:",{k:sorted(v) for k,v in cfgs.items()})
tok=re.search(r'/s/([^/]+)$',urls[0]["u"]).group(1) if urls else "nope"
def D(cfg,**k):
    d={"enabled":True,"now":NOW,"handshake":NOW-40,"config":cfg,"traffic":{"month_rx":12.4*GB,"month_tx":1.1*GB,"total_rx":88*GB,"total_tx":9*GB},"limits":{},"has_config":bool(cfg),"proto":(cfg or {}).get("proto") or "awg"}
    d.update(k); return d
a,w,s=cfgs.get("awg"),cfgs.get("wg"),cfgs.get("socks")
dev=lambda i,n,p,hs=None,off=False: {"id":i,"proto":p,"off":off,"has_config":not off,"name":n,"handshake":hs}
three=[dev("d1","AmneziaWG","awg",NOW-20),dev("d2","WireGuard","wg"),dev("d3","SOCKS5","socks",None)]
ten=[dev(f"d{i}",n,"awg",NOW-30 if i%3==0 else None) for i,n in enumerate(["Телефон Анны","Ноутбук","iPad","Телевизор в гостиной","روتر خانه","客厅电视","Очень длинное название устройства сорок бук","PC","TV","Router"],1)]
ST={"awg":D(a),"wg":D(w),"socks":D(s),
 "quota":D(a,limits={"quota":20*GB,"period":"month"}),"quota-total":D(a,limits={"quota":100*GB,"period":"total"}),
 "exp":D(a,limits={"expires":NOW+3*86400}),"off-exp":D(a,enabled=False,limits={"expires":NOW-86400,"auto_off":"exp"}),
 "off-quota":D(a,enabled=False,limits={"quota":10*GB,"period":"month","auto_off":"quota:2026-12"}),"off-admin":D(a,enabled=False),
 "never":D(a,handshake=None,traffic={}),"noconf":D(None),
 "dev3-awg":D(a,device="d1",devices=three),"dev3-socks":D(s,device="d3",devices=three),"dev10":D(a,device="d7",devices=ten),
 "dev-off":D(None,device="d2",devices=[three[0],dev("d2","WireGuard","wg",None,True)]),
 "gone":404,"err":500,"offline":"abort"}
rep={}
with sync_playwright() as p:
    b=p.chromium.launch(executable_path="/usr/bin/google-chrome",args=["--no-sandbox"])
    for th in themes:
      for lang in ("ru","en","zh","fa"):
        for W in (1280,375,320):
            ctx=b.new_context(viewport={"width":W,"height":900},is_mobile=W<700,has_touch=W<700,locale=lang,color_scheme=th,timezone_id="Asia/Singapore",device_scale_factor=2 if W<700 else 1)
            for n,d in ST.items():
                pg=ctx.new_page(); errs=[]
                pg.on("console",lambda m,e=errs: e.append(m.text[:160]) if m.type=="error" else None); pg.on("pageerror",lambda x,e=errs: e.append("PAGEERROR "+str(x)[:200]))
                def mk(d):
                  def h(r):
                    if d=="abort": r.abort()
                    elif isinstance(d,int): r.fulfill(status=d,body="{}",content_type="application/json")
                    else: r.fulfill(status=200,body=json.dumps(d),content_type="application/json")
                  return h
                pg.route("**/s/api/**",mk(d)); pg.goto(f"{base}/s/{tok}"); pg.wait_for_timeout(260)
                res=pg.evaluate(CHECK,{"touch":W<700}); 
                if errs and n not in("gone","err","offline"): res+= [["console",e,""] for e in errs]
                rep[f"{th}/{n}/{lang}/{W}"]=res
                if W!=320 and (lang in("ru","fa") or n in("awg","socks","dev3-awg","off-quota")): pg.screenshot(path=f"{out}/{n}-{lang}-{W}-{th}.png",full_page=True)
                pg.close()
            ctx.close()
    b.close()
json.dump(rep,open(out+"/report.json","w"),ensure_ascii=False)
seen={}
for k,v in rep.items():
    for x in v:
        if x[0] in ("lat",): continue
        seen.setdefault((x[0],x[1][:60],x[2][:90] if x[0]!='contrast' else x[2][:60]),[]).append(k)
print(len(rep),"экранов")
for x,l in sorted(seen.items()): print(*x,len(l),l[:3])

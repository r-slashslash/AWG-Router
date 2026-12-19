import sys, os, json, re, base64, importlib.util, time
from playwright.sync_api import sync_playwright
spec=importlib.util.spec_from_file_location('mk','/home/claude/w/demo/tools/screenshots/make.py'); mk=importlib.util.module_from_spec(spec); spec.loader.exec_module(mk)
OUT='/home/claude/w/shots/'
import tempfile
D=tempfile.mkdtemp(prefix='awgmock')
p=mk.Panel(D, mk.free_port()); p.start()
try:
    api=mk.Api(p.url); ids=mk.build(api)
    # убрать « (demo)» нельзя через API — чистится в странице
    pk=ids['pk']['My phone']
    base=api("GET", f"users/{mk.urllib.parse.quote(pk,safe='')}/config")["conf"]
    keep=[]
    for l in base.splitlines():
        k=l.split('=')[0].strip()
        if not k or l.startswith('[') or k in ('PrivateKey','Address','DNS','MTU','PublicKey','PresharedKey','AllowedIPs','Endpoint','PersistentKeepalive'): keep.append(l)
    c='\n'.join(keep)
    c=re.sub(r"(?m)^PublicKey\s*=.*$", "PublicKey = "+base64.b64encode(os.urandom(32)).decode(), c)
    c=re.sub(r"(?m)^Address\s*=.*$", "Address = 10.8.8.2/32", c); c=re.sub(r"(?m)^Endpoint\s*=.*$", "Endpoint = 203.0.113.77:51820", c)
    fi=api("POST","upstreams",{"name":"Finland WG","config":c,"fallback":"block"})["id"]
    p.stop(); mk.write_traffic(D, ids)
    tr=json.load(open(D+'/traffic.json')); m=list(tr['rules']['_default']['months'])[0]; G=1024**3
    json.dump(tr,open(D+'/traffic.json','w')); p.start(); api=mk.Api(p.url); api("POST","login",{"password":mk.PASSWORD}); time.sleep(6)
    us,nl,de=ids['us'],ids['nl'],ids['de']
    def inject(mode):
        def h(route, req):
            r=route.fetch(); j=r.json()
            if 'routing' in j:
                R=j['routing']; rt=j['rule_traffic']['rules']
                for u in j['upstreams']:
                    u['name']=u['name'].replace(' (demo)','')
                    u['health']={**(u.get('health') or {}),'healthy':u['name']!='Germany','state':'up' if u['name']!='Germany' else 'down'}
                for x in j['clients']: x['name']=(x.get('name') or '').replace(' (demo)','')
                j['balance']['members']=[nl,us,fi]
                cnt={nl:2,us:1,fi:1}
                for u in j['upstreams']: u['bal_clients']=cnt.get(u['id'],0)
                rt['_default_wg']=[int(1.3*G),int(12.4*G)]; rt['_default_socks']=[int(.4*G),int(3.1*G)]
                if mode!='one':
                    R['rules'][3]['protos']=['wg']
                if mode=='three':
                    R['rules'][0]['protos']=['awg','socks']
                    j['protos_on']=['awg','wg','socks']; R['protos']={'wg':{'default':'up:'+fi},'socks':{'default':'direct'}}
                elif mode=='three_bal':
                    j['protos_on']=['awg','wg','socks']; R['default']='up:'+nl; R['balance']={'on':False,'skip':[]}
                    R['protos']={'wg':{'default':'block','balance':{'on':True,'skip':[us,de]}},'socks':{'default':'up:'+us}}
                elif mode=='upd':
                    j['protos_on']=['awg','wg']; R['default']='up:'+nl; R['balance']={'on':False,'skip':[]}; R['rules'][3].pop('protos')
                elif mode=='one':
                    j['protos_on']=['awg']; R['default']='up:'+nl; R['balance']={'on':False,'skip':[]}
                names={'ru':{'Finland WG':'Через него идут: по умолчанию — клиенты WireGuard','USA proxy':'Через него идут: правило «USA proxy» (AmneziaWG, SOCKS5), балансировка клиентов AmneziaWG','Netherlands':'Через него идут: балансировка клиентов AmneziaWG. Резерв у «USA proxy»'}}
                if mode=='three': j['mock_refs']=names['ru']
                j['events']=[]
            route.fulfill(response=r, json=j)
        return h
    with sync_playwright() as pw:
        b=pw.chromium.launch(executable_path="/usr/bin/google-chrome",args=["--no-sandbox"])
        def page(mode,w,h,scale,lang='ru',theme='dark'):
            ctx=b.new_context(viewport={"width":w,"height":h},device_scale_factor=scale,bypass_csp=True,timezone_id="Asia/Singapore")
            ctx.add_init_script(f"localStorage.setItem('awgr.lang','{lang}');localStorage.setItem('awgr-theme','{theme}')")
            pg=ctx.new_page(); errs=[]
            pg.on('console',lambda m: errs.append(m.text) if m.type=='error' else None); pg.on('pageerror',lambda e: errs.append('PE '+str(e)))
            pg.route("**/api/state",inject(mode))
            pg.goto(p.url+"/"); pg.fill("#login-pass",mk.PASSWORD); pg.click("#login-form button[type=submit]")
            pg.wait_for_selector("#brand-traffic b",timeout=15000); pg.wait_for_timeout(1500); pg.errs=errs
            return pg
        def tab(pg,n):
            pg.click(f"#tabs [data-tab={n}]"); pg.wait_for_timeout(700); pg.evaluate("document.querySelectorAll('.banner').forEach(b=>b.remove());window.scrollTo(0,0)"); pg.evaluate(mk.CLEAN)
        def clip(pg,sel,name,pad=10):
            b_=pg.evaluate("""(s)=>{const e=document.querySelector(s);const r=e.getBoundingClientRect();return {x:r.x,y:r.y+scrollY,width:r.width,height:r.height}}""",sel)
            w=pg.viewport_size['width']
            x=max(0,b_['x']-pad); pg.screenshot(path=OUT+name+'.png',full_page=True,clip={'x':x,'y':max(0,b_['y']-pad),'width':min(w-x,b_['width']+2*pad),'height':b_['height']+2*pad})
        def hs(pg): return pg.evaluate("document.documentElement.scrollWidth-innerWidth")
        for mode in ('three','three_bal','upd','one'):
            for w,sc,tag in ((1100,1.3,'d'),(375,2,'m')):
                pg=page(mode,w,900,sc); tab(pg,'routing'); clip(pg,'#main section.section',f'rt_{mode}_{tag}',10 if tag=='d' else 0); print(mode,tag,'hscroll',hs(pg),pg.errs[:3])
                pg.context.close()
        for lang in ('en','zh','fa'):
            for w,sc,tag in ((1100,1.2,'d'),(375,2,'m')):
                pg=page('three',w,900,sc,lang,'light'); tab(pg,'routing'); clip(pg,'#main section.section',f'rt_{lang}_{tag}',10 if tag=='d' else 0); print(lang,tag,'hscroll',hs(pg),pg.errs[:3]); pg.context.close()
        for w,sc,tag in ((900,1.4,'d'),(375,2,'m')):
            pg=page('three',w,1500 if tag=='d' else 1700,sc); tab(pg,'routing')
            pg.click('#g-rules .rule-item[data-i="0"] [data-open]'); pg.wait_for_timeout(500); pg.locator('#modal2').screenshot(path=OUT+f'win_rule_{tag}.png')
            pg.evaluate("closeModal2()"); pg.wait_for_timeout(200)
            pg.click('#g-rules .rule-item[data-i="3"] [data-open]'); pg.wait_for_timeout(500)
            pg.evaluate("document.querySelectorAll('#rw-for input').forEach(i=>i.checked=false)"); pg.click('#rw-ok'); pg.wait_for_timeout(400); pg.locator('#modal2').screenshot(path=OUT+f'win_need_{tag}.png')
            print('win',tag,pg.errs[:3]); pg.evaluate("closeModal2()"); pg.wait_for_timeout(200)
            pg.evaluate("document.querySelector('#toasts').innerHTML=''"); tab(pg,'exits'); clip(pg,'#main','exits_'+tag,0)
            pg.click(f'[data-edit="{fi}"]'); pg.wait_for_timeout(700); pg.locator('#modal').screenshot(path=OUT+f'win_exit_{tag}.png'); pg.evaluate("$('#modal').close()"); pg.wait_for_timeout(200)
            tab(pg,'overview'); clip(pg,'.ov-c2','ov_'+tag,6)
            print('exits',tag,hs(pg),pg.errs[:3]); pg.context.close()
        pg=page('three',1100,900,1.3); tab(pg,'routing'); clip(pg,'#trace-form','trace_d'); pg.context.close()
finally:
    p.stop()

import sys, tempfile, base64, os, re, json
sys.path.insert(0,"/home/claude/awg-router/tools/screenshots")
import make
from playwright.sync_api import sync_playwright
OUT="/home/claude/work31i/shots"
d=tempfile.mkdtemp(); p=make.Panel(d, make.free_port()); p.start()
try:
    api=make.Api(p.url); api("POST","login",{"password":make.PASSWORD})
    k=lambda: base64.b64encode(bytes([0x40|x if i==31 else x for i,x in enumerate(os.urandom(32))])).decode()
    WG=lambda a,e: f"[Interface]\nPrivateKey = {k()}\nAddress = {a}/32\nMTU = 1280\n\n[Peer]\nPublicKey = {k()}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {e}\n"
    AWG=lambda a,e: WG(a,e).replace("MTU = 1280","MTU = 1280\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 50\nS2 = 60\nH1 = 11\nH2 = 22\nH3 = 33\nH4 = 44")
    import time
    for _ in range(40):
        st=api("GET","state")
        if st.get("target") and st["target"].get("exists"): break
        time.sleep(.5)
    api("PUT","server",{"awg_on":True}) if api("GET","server").get("awg_on") is False else None
    api("POST","upstreams",{"name":"Germany","config":AWG("10.7.0.5","198.51.100.44:47823")})
    with sync_playwright() as pw:
        b=pw.chromium.launch(executable_path="/usr/bin/google-chrome")
        def shots(tag, langs):
            for lang in langs:
                for w,h in ((1280,900),(375,800)):
                    cx=b.new_context(viewport={"width":w,"height":h}); pg=cx.new_page(); errs=[]
                    pg.on("console",lambda m: errs.append(m.text) if m.type=="error" else None); pg.on("pageerror",lambda e: errs.append(str(e)))
                    pg.goto(p.url+"/"); pg.evaluate(f"localStorage.setItem('awgr.lang','{lang}')")
                    pg.reload(); pg.fill("#login-form input[type=password]",make.PASSWORD); pg.click("#login-form button[type=submit]")
                    pg.wait_for_selector("#tabs [data-tab=server]"); pg.click("#tabs [data-tab=server]"); pg.wait_for_timeout(700)
                    # блок движка
                    sec=pg.locator("#engine")
                    sec.scroll_into_view_if_needed(); sec.screenshot(path=f"{OUT}/{tag}-{lang}-{w}.png")
                    wide=pg.evaluate("()=>document.documentElement.scrollWidth-innerWidth")
                    print(tag,lang,w,"overflow",wide,"errors",errs[:2], re.sub(r"\s+"," ",sec.inner_text())[:260]); cx.close()
        shots("one",["ru"])
        api("POST","upstreams",{"name":"WARP","config":WG("172.16.0.2","162.159.192.1:2408")}); time.sleep(4)
        print(json.dumps({k:v for k,v in api("GET","state")["awg_engine"].items() if k.startswith("exits")}))
        shots("two",["ru","en","zh","fa"])
        b.close()
finally: p.stop()

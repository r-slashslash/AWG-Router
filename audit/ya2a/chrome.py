import asyncio, json, sys, tempfile, time
from playwright.async_api import async_playwright
J = json.loads(sys.argv[1])
ARGS = ["--no-sandbox", "--no-proxy-server", "--enable-quic", f"--ignore-certificate-errors-spki-list={J['spki']}"] + ([] if J.get("real") else [f"--host-resolver-rules={J['map']}"]) + ([] if J.get("h3", True) else ["--disable-quic"])
WHO = "async u => { const t = performance.now(); const r = await fetch(u, {cache: 'no-store'}); const j = await r.json(); j.ms = Math.round(performance.now() - t); return j; }"
async def main():
    out = {}
    async with async_playwright() as p:
        if J.get("real"):
            b = await (p.firefox.launch(headless=True) if J["browser"] == "firefox" else p.chromium.launch(channel="chrome", headless=True, args=ARGS)); res = {}
            for s in J["real"]:
                c = await b.new_context(); pg = await c.new_page(); seen = []
                try:
                    for k in range(3):
                        t = time.time(); await pg.goto(f"https://{s}/", timeout=20000, wait_until="domcontentloaded"); pr = await pg.evaluate("performance.getEntriesByType('navigation')[0].nextHopProtocol"); seen.append(f"{pr} {time.time()-t:.1f}с")
                except Exception as e: seen.append("ERR " + str(e).split("\n")[0][:80])
                res[s] = seen; await c.close()
            out["real"] = res; await b.close(); print(json.dumps(out, ensure_ascii=False)); return
        if "fresh" in J:
            b = await p.chromium.launch(channel="chrome", headless=True, args=ARGS); v = []
            for i in range(J["fresh"]):                                 # своя память браузера каждый раз: сперва узнать об HTTP/3, закрыть соединения, потом измерить
                c = await b.new_context(); pg = await c.new_page(); h = J["host"]
                try:
                    await pg.goto(f"https://{h}/", timeout=25000); await pg.goto("about:blank"); s = await c.new_cdp_session(pg)
                    t = time.time(); await pg.goto(f"https://{h}/who", timeout=25000); d = json.loads(await pg.inner_text("body")); d["ms"] = round((time.time() - t) * 1000)
                    if d["http"] != "3":
                        await asyncio.sleep(.2); t = time.time(); await pg.goto(f"https://{h}/who", timeout=25000); d = json.loads(await pg.inner_text("body")); d["ms"] = round((time.time() - t) * 1000)
                    v.append(d)
                except Exception as e: v.append({"error": str(e).split("\n")[0][:100]})
                await c.close()
            out["fresh"] = v; await b.close(); print(json.dumps(out)); return
        c = await p.chromium.launch_persistent_context(tempfile.mkdtemp(), channel="chrome", headless=True, args=ARGS); pg = await c.new_page()
        if J.get("cross"):
            for k in range(4):
                try:
                    await pg.goto("https://b.test/", timeout=15000)
                    out[f"заход {k}"] = [await pg.evaluate(WHO, "https://b.test/who"), await pg.evaluate(WHO, "https://a.test/who")]
                except Exception as e: out[f"заход {k}"] = str(e)[:200]
                await asyncio.sleep(1)
        for h, n in J.get("visits", []):
            v = out[h] = []
            for k in range(n):
                try: await pg.goto(f"https://{h}/who", timeout=12000); v.append(json.loads(await pg.inner_text("body")))
                except Exception as e: v.append(str(e).split("\n")[0][:120])
                await asyncio.sleep(.5)
        await c.close()
    print(json.dumps(out))
asyncio.run(main())

import asyncio, json, os, sys, tempfile, time
from playwright.async_api import async_playwright
J = json.loads(sys.argv[1])
ARGS = ["--no-sandbox", "--no-proxy-server", "--enable-quic", f"--ignore-certificate-errors-spki-list={J['spki']}"] + ([] if J.get("real") or J.get("firsts") or J.get("dwell") or J.get("pool") or J.get("order") or J.get("conns") else [f"--host-resolver-rules={J['map']}"]) + ([] if J.get("h3", True) else ["--disable-quic"]) + (["--origin-to-force-quic-on=a.test:443,b.test:443,c.test:443,www.a.test:443"] if J.get("force") else [])
WHO = "async u => { const t = performance.now(); const r = await fetch(u, {cache: 'no-store'}); const j = await r.json(); j.ms = Math.round(performance.now() - t); return j; }"
async def main():
    out = {}
    async with async_playwright() as p:
        if J.get("real"):
            b = await (p.firefox.launch(headless=True, env={k: v for k, v in os.environ.items() if k != "XDG_RUNTIME_DIR"}) if J["browser"] == "firefox" else p.chromium.launch(channel="chrome", headless=True, args=ARGS)); res = {}
            for s in J["real"]:
                c = await b.new_context(); pg = await c.new_page(); seen = []
                try:
                    for k in range(3):
                        t = time.time(); await pg.goto(f"https://{s}/", timeout=20000, wait_until="domcontentloaded"); pr = await pg.evaluate("performance.getEntriesByType('navigation')[0].nextHopProtocol"); seen.append(f"{pr} {time.time()-t:.1f}с")
                except Exception as e: seen.append("ERR " + str(e).split("\n")[0][:80])
                res[s] = seen; await c.close()
            out["real"] = res; await b.close(); print(json.dumps(out, ensure_ascii=False)); return
        if "conns" in J:
            b = await p.chromium.launch(channel="chrome", headless=True, args=ARGS); c = await b.new_context(); pg = await c.new_page(); s = await c.new_cdp_session(pg); await s.send("Network.enable"); meta, resp, pages = {}, [], []
            from urllib.parse import urlsplit
            s.on("Network.responseReceived", lambda e: meta.__setitem__(e["requestId"], (urlsplit(e["response"]["url"]).hostname, e["response"].get("remoteIPAddress"), e["response"].get("protocol"))) if e["response"]["url"].startswith("https") and not e["response"].get("fromDiskCache") else None)
            s.on("Network.loadingFinished", lambda e: resp.append([*meta[e["requestId"]], int(e.get("encodedDataLength", 0))]) if e["requestId"] in meta else None)
            for u in J["conns"]:
                try: await pg.goto(f"https://{u}", timeout=25000, wait_until="domcontentloaded"); await asyncio.sleep(5); pages.append((await pg.title())[:20])
                except Exception as e: pages.append(str(e)[:40])
            print(json.dumps({"resp": resp, "pages": pages}, ensure_ascii=False)); await b.close(); return
        if "order" in J:
            b = await (p.firefox.launch(headless=True, env={k: v for k, v in os.environ.items() if k != "XDG_RUNTIME_DIR"}) if J["browser"] == "firefox" else p.chromium.launch(channel="chrome", headless=True, args=ARGS)); c = await b.new_context(); res = []
            pg = await c.new_page()
            for s in J["order"]:
                if "youtube" in s: open(J["mark"], "a").write("YT")
                try:
                    await pg.goto(f"https://{s}/", timeout=20000, wait_until="domcontentloaded"); await asyncio.sleep(4); res.append([s, await pg.evaluate("performance.getEntriesByType('navigation')[0].nextHopProtocol")] + ([(await pg.title())[:30], await pg.evaluate("performance.getEntriesByType('resource').filter(e => e.name.includes('youtube') && e.transferSize > 0).length")] if J.get("title") else []))
                except Exception as e: res.append([s, str(e)[:60]])
            print(json.dumps(res)); await b.close(); return
        if "pool" in J:
            c = await p.chromium.launch_persistent_context(tempfile.mkdtemp(), channel="chrome", headless=True, args=ARGS + [f"--log-net-log={J['net']}", "--net-log-capture-mode=Everything"]); err = 0
            for s in J["pool"]:
                pg = await c.new_page()
                try: await pg.goto(f"https://{s}/", timeout=20000, wait_until="domcontentloaded"); await asyncio.sleep(4)
                except Exception: err += 1
                await pg.close()
            await c.close(); await asyncio.sleep(1); t = open(J["net"]).read()
            try: d = json.loads(t)
            except ValueError: d = json.loads(t.rstrip().rstrip(",") + "]}")
            ty = {v: k for k, v in d["constants"]["logEventTypes"].items()}; host, seen, jobs = {}, {}, {}
            for e in d["events"]:                                              # сеанс → чьё имя в нём назвали; запрос → к какому сеансу привязан
                n, i, pr = ty.get(e["type"], ""), e["source"]["id"], e.get("params") or {}
                if n in ("HTTP2_SESSION", "QUIC_SESSION") and pr.get("host"): host[i] = pr["host"].split(":")[0]
                if n in ("HTTP2_SESSION_POOL_FOUND_EXISTING_SESSION_FROM_IP_POOL", "HTTP2_SESSION_POOL_FOUND_EXISTING_SESSION", "QUIC_SESSION_POOL_USE_EXISTING_SESSION", "HTTP_STREAM_JOB_BOUND_TO_QUIC_SESSION", "HTTP2_STREAM_BOUND"): seen[n] = seen.get(n, 0) + 1
                a = pr.get(":authority") or next((h.split(": ", 1)[1] for h in pr.get("headers", []) if isinstance(h, str) and h.startswith(":authority: ")), None) if n in ("HTTP2_SESSION_SEND_HEADERS", "HTTP_TRANSACTION_QUIC_SEND_REQUEST_HEADERS", "QUIC_SESSION_CREATED_OUTGOING_STREAM") else None
                if n == "HTTP2_SESSION_SEND_HEADERS" and a: k = (host.get(i), a); jobs[k] = jobs.get(k, 0) + 1
                if n == "QUIC_CHROMIUM_CLIENT_STREAM_SEND_REQUEST_HEADERS" or (n.startswith("QUIC") and "headers" in pr and any(isinstance(h, str) and h.startswith(":authority: ") for h in pr["headers"])):
                    a = next(h.split(": ", 1)[1] for h in pr["headers"] if h.startswith(":authority: ")); q = pr.get("source_dependency", {}).get("id", i); k = ("quic " + str(host.get(i) or host.get(q)), a); jobs[k] = jobs.get(k, 0) + 1
            cross = {f"{k[0]} ← {k[1]}": v for k, v in jobs.items() if k[0] and k[0].replace("quic ", "") != k[1]}
            print(json.dumps({"errors": err, "sessions": len(host), "события": seen, "чужое имя в сеансе": dict(sorted(cross.items(), key=lambda x: -x[1])[:40]), "пар всего": len(jobs)}, ensure_ascii=False)); return
        if "dwell" in J:                                                     # один браузер, как у человека: сайты по кругу, пауза, ещё страница того же сайта, возврат
            b = await (p.firefox.launch(headless=True, env={k: v for k, v in os.environ.items() if k != "XDG_RUNTIME_DIR"}) if J["browser"] == "firefox" else p.chromium.launch(channel="chrome", headless=True, args=ARGS))
            c = await b.new_context(); err = 0
            for rnd in range(2):
                for s in J["dwell"]:
                    pg = await c.new_page()
                    try:
                        await pg.goto(f"https://{s}/", timeout=15000, wait_until="domcontentloaded"); await asyncio.sleep(5)
                        ls = await pg.evaluate("h => [...document.links].map(a => a.href).filter(u => u.startsWith('https://' + h)).slice(3, 8)", s)
                        if ls: await pg.goto(ls[rnd % len(ls)], timeout=15000, wait_until="domcontentloaded"); await asyncio.sleep(4)
                    except Exception: err += 1
                    await pg.close()
            await b.close(); print(json.dumps({"errors": err})); return
        if "firsts" in J:
            b = await p.chromium.launch(channel="chrome", headless=True, args=ARGS); out["firsts"] = {h: [] for h in J["firsts"]}
            for i in range(J["n"]):
                for h in J["firsts"]:                                    # своя память о сайте каждый раз: «HTTP/3 сломан» не переносится
                    c = await b.new_context(); pg = await c.new_page(); t = time.time()
                    try:
                        await pg.goto(f"https://{h}/", timeout=20000, wait_until="commit"); ms = round((time.time() - t) * 1000)
                        out["firsts"][h].append([await pg.evaluate("performance.getEntriesByType('navigation')[0].nextHopProtocol"), ms])
                    except Exception as e: out["firsts"][h].append(["ERR", round((time.time() - t) * 1000), str(e)[:60]])
                    await c.close()
            await b.close(); print(json.dumps(out)); return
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

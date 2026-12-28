"""Ф7.1–Ф7.4 вид 8: вкладка «Сервер» → SOCKS5, окно клиента и устройства, личная страница — в настоящем Chrome на demo7.py (порт 18177)."""
import socket, sys, time; sys.path.insert(0, "/tmp")
from dapi import *
from playwright.sync_api import sync_playwright
import glob; EXE = glob.glob("/opt/pw-browsers/chromium_headless_shell-*/chrome-headless-shell-linux64/chrome-headless-shell")[0]
U = "http://127.0.0.1:18177"; q = lambda x: urllib.parse.quote(x, safe="")
def login(port, l, p):
    s = socket.create_connection(("127.0.0.1", port), 3); s.settimeout(3); s.sendall(b"\5\1\2"); s.recv(2); s.sendall(bytes([1, len(l)]) + l.encode() + bytes([len(p)]) + p.encode()); r = s.recv(2); return r == b"\1\0", s
for c in api("GET", "state")["clients"]:
    if c["proto"] == "socks": api("DELETE", "users/" + q(c["public_key"]))
r = api("POST", "users", {"name": "Анна", "proto": "socks"}); pk = r["public_key"]; port = r["port"]
share = api("POST", "users/" + q(pk) + "/share", {}); 
with sync_playwright() as pw:
    br = pw.chromium.launch(executable_path=EXE, args=["--no-sandbox"])
    def page(lang="ru", w=1280):
        ctx = br.new_context(viewport={"width": w, "height": 900}); pg = ctx.new_page(); pg.errs = []; pg.sent = []
        pg.add_init_script(f"localStorage.setItem('awgr.lang','{lang}')"); pg.on("pageerror", lambda e: pg.errs.append(str(e))); pg.on("request", lambda r: pg.sent.append((r.method, r.url.split("/api/")[-1], r.post_data)) if r.method != "GET" else None)
        pg.goto(U + "/#server"); pg.fill("input[type=password]", "demo"); pg.keyboard.press("Enter"); pg.wait_for_selector("#tabs", state="attached"); time.sleep(0.8); return pg
    def go(pg, h):
        pg.goto(U + "/#" + h); pg.reload(); time.sleep(1.2)
    def tab(pg):
        go(pg, "server")
        pg.click("#s-proto [data-proto=socks]"); time.sleep(0.4)
    over = lambda pg: pg.evaluate("document.documentElement.scrollWidth > innerWidth + 1")
    text = lambda pg, s="#main": pg.evaluate(f"document.querySelector('{s}').innerText").replace("\n", " · ")
    for lang in (sys.argv[1].split(",") if len(sys.argv) > 1 and sys.argv[1] else ()):
        for w in (1280, 375):
            pg = page(lang, w); tab(pg); t = text(pg)
            if w == 1280: print(f"[{lang}] «Сервер» → SOCKS5:", t[:1250], "\n")
            pg.screenshot(path=f"/tmp/ui7-server-{lang}-{w}.png", full_page=True); print(lang, w, "вылезло:", over(pg), "ошибки:", pg.errs)
            go(pg, "clients"); pg.get_by_text("Анна").first.click(); time.sleep(1); pg.screenshot(path=f"/tmp/ui7-client-{lang}-{w}.png")
            if w == 1280: print(f"[{lang}] окно клиента:", text(pg, "#modal")[:700], "\n")
            print("   окно вылезло:", pg.evaluate("document.querySelector('#modal').scrollWidth > innerWidth + 1"), pg.errs); pg.context.close()
    pg = page(); tab(pg)
    # обе галочки сняты; одна «Из локальной сети»
    pg.uncheck("#s-acc-net"); time.sleep(0.2); print("снята «Из интернета»:", pg.is_visible("#w-acc-local"), text(pg, "#s-accept"))
    pg.uncheck("#s-acc-local"); time.sleep(0.2); print("сняты обе:", pg.is_visible("#w-acc-none"), text(pg, "#s-accept")); pg.sent.clear()
    b = pg.locator("button:visible", has_text="Сохранить").first
    if b.count(): b.click(); time.sleep(0.6); print("«Сохранить» при снятых обеих:", pg.sent, text(pg, "body")[-120:])
    pg.check("#s-acc-net"); pg.check("#s-acc-local"); time.sleep(0.2)
    # порт: чужой, занятый; верный
    for v in ("53", "0", "70000", str(port + 1), ""):
        pg.fill("#s-port", v); pg.sent.clear(); b = pg.locator("button:visible", has_text="Сохранить").first
        if not b.count(): print("порт", v, "— «Сохранить» нет"); continue
        b.click(); time.sleep(1.2); print("порт", repr(v), "→", [x[2] for x in pg.sent][:1], "|", pg.evaluate("[...document.querySelectorAll('.toast,.field-err,.err,.bad')].map(e=>e.innerText).filter(Boolean).slice(-2)")); tab(pg)
    print("порт сейчас:", api("GET", "server")["socks"]["port"])
    # подбор: восемь неверных — что в окне
    now = api("GET", "server")["socks"]["port"]; c = api("GET", "users/" + q(pk) + "/config")
    for i in range(8): login(now, c["login"], f"wrong-{i}-pass")[1].close()
    print("верный пароль после восьми неверных входит:", login(now, c["login"], c["password"])[0]); tab(pg); time.sleep(6); print("шапка:", text(pg, "#s-kv")); print("строка о порте:", text(pg, "#s-port-hint"))
    # «Новый пароль»
    go(pg, "clients"); pg.get_by_text("Анна").first.click(); time.sleep(1); pg.sent.clear(); pg.click("#c-pass"); time.sleep(0.4); print("вопрос:", text(pg, "body")[-160:]); pg.locator("button:visible", has_text="Новый пароль").last.click(); time.sleep(1); print("отправлено:", [(m, u[:20]) for m, u, _ in pg.sent]); c2 = api("GET", "users/" + q(pk) + "/config"); print("пароль сменился:", c2["password"] != c["password"], "| новый входит (адрес закрыт):", login(now, c2["login"], c2["password"])[0])
    pg.context.close()
    # личная страница
    tok = share.get("url") or share.get("token") or share; print("личная ссылка:", str(tok)[:60].replace(str(tok)[-20:], "…"))
    path = str(tok).split("203.0.113.7:18177")[-1] if isinstance(tok, str) and "/s/" in tok else f"/s/{tok}"
    for lang in ("ru", "fa"):
        for w in (1280, 375):
            ctx = br.new_context(viewport={"width": w, "height": 900}); pg = ctx.new_page(); errs = []; pg.on("pageerror", lambda e: errs.append(str(e))); pg.add_init_script(f"localStorage.setItem('awgr.lang','{lang}')"); pg.goto(U + path); time.sleep(1.2)
            print(f"[{lang} {w}] личная страница:", text(pg)[:520] if w == 1280 else "", "вылезло:", over(pg), errs); pg.screenshot(path=f"/tmp/ui7-share-{lang}-{w}.png", full_page=True); ctx.close()

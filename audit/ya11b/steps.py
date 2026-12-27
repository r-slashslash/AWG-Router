"""«Первые шаги» и «Другие способы подключения» README на пустой новой панели (демо), четыре языка: каждое жирное слово шага — на экране
там, где README его называет, и нажимается.  steps.py <репозиторий> [языки]"""
import os, re, sys, tempfile
ROOT = sys.argv[1]; LANGS = (sys.argv[2] if len(sys.argv) > 2 else "en,ru,zh,fa").split(",")
sys.path.insert(0, os.path.join(ROOT, "tools", "screenshots")); sys.argv = sys.argv[:1]
import gif, make
from playwright.sync_api import sync_playwright
FILES = {"en": "README.md", "ru": "README.ru.md", "zh": "README.zh.md", "fa": "README.fa.md"}
make.PASSWORD, make.BASE_PATH = gif.PASSWORD, "/" + gif.SECRET
LOC = {"en": "en-US", "ru": "ru-RU", "zh": "zh-CN", "fa": "fa-IR"}
JS = r"""([w, kind]) => { const vis = (e) => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== 'hidden'; };
  const d = [...document.querySelectorAll('dialog[open]')].pop(), root = d || document.body;
  const nz = (s) => s.replace(/[\u200c\u200e\u200f\u2066-\u2069]/g, '').replace(/^[^\p{L}\p{N}]+/u, '').replace(/[»”"]+$/, '').replace(/\s+/g, ' ').trim().toLowerCase(); w = nz(w);
  const e = [...root.querySelectorAll(kind)].filter((x) => vis(x) && (d || !x.closest('dialog'))).find((x) => nz(x.textContent || '') === w); if (!e) return null; e.scrollIntoView({ block: 'center' });
  const q = e.matches('label') ? e.querySelector('input') || e : e, b = q.getBoundingClientRect(); return [b.x + b.width / 2, b.y + b.height / 2, !!q.checked, e.tagName]; }"""
bad = []
def bold(s): return [x.strip("«» ") for x in re.findall(r"\*\*([^*]+)\*\*", s)]
def split(p): return [x.strip("«» ") for x in re.split(" [→←] ", p)]
def main():
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
        for lang in LANGS:
            t = open(os.path.join(ROOT, FILES[lang]), encoding="utf-8").read().split("\n")
            steps = {}; at = next(i for i, l in enumerate(t) if l.startswith("1. ") and "awg-router info" in l)
            for l in t[at:at + 5]: steps[int(l[0])] = l
            other = [i for i, l in enumerate(t) if "awg-router-wg`" in l and l.startswith("- ")][0]
            intro = next(l for l in t[at:other][::-1] if len(bold(l)) >= 3)                 # «Рядом с AmneziaWG в панели…»
            acc = next(l for l in t[other:other + 14] if "SOCKS5" in l and re.search(r"SOCKS5 [→←]", l)); dial = next(l for l in t if "ListenPort" in l and "**" in l and not l.startswith("- "))
            d = tempfile.mkdtemp(); pn = make.Panel(d, make.free_port() if hasattr(make, "free_port") else 18555 + LANGS.index(lang)); pn.start(); api = make.Api(pn.url); conf = gif.fresh(api)
            ctx = b.new_context(viewport={"width": 1280, "height": 900}, locale=LOC[lang]); pg = ctx.new_page(); pg.goto(pn.url + "/")
            pg.fill("#login-pass", make.PASSWORD); pg.click("#login-form button[type=submit]"); pg.wait_for_selector("#tabs"); pg.wait_for_timeout(1500)
            def go(w, kind="button, a", click=True, want=None, n=""):
                r = None
                for _ in range(20):
                    r = pg.evaluate(JS, [w, kind])
                    if r: break
                    pg.wait_for_timeout(250)
                ok = bool(r) and (want is None or r[2] == want)
                print(f"  {'ok ' if ok else 'НЕТ'} {lang} {n} «{w}»" + ("" if ok else f" на экране: {pg.inner_text('dialog[open]' if pg.locator('dialog[open]').count() else '#main')[:240]!r}"), flush=True)
                if not ok: bad.append((lang, n, w)); return False
                if click: pg.wait_for_timeout(120); x, y, *_ = pg.evaluate(JS, [w, kind]); pg.mouse.click(x, y); pg.wait_for_timeout(700)
                return True
            # 2. Сервер
            bs = bold(steps[2]); a, c, s = split(next(x for x in bs if len(split(x)) == 3)); go(a, n="шаг 2"); go(c, "label", want=False, n="шаг 2"); go(s, n="шаг 2"); pg.wait_for_timeout(1500)
            go(c, "label", click=False, want=True, n="шаг 2 включён"); turn = bs[-1]; add = bs[-2]
            # 3. Выход
            a, c = split(next(x for x in bold(steps[3]) if len(split(x)) == 2)); go(a, n="шаг 3"); go(c, n="шаг 3"); pg.fill("#u-name", "X"); pg.fill("#u-conf", conf); pg.locator("dialog[open] .btn.primary").first.click(); pg.wait_for_timeout(1500)
            # 4. Готовые правила
            bs = bold(steps[4]); a, c, e = split(next(x for x in bs if len(split(x)) == 3)); go(a, n="шаг 4"); go(c, n="шаг 4"); go(e, n="шаг 4"); pg.wait_for_timeout(1500); go(bs[2], n="шаг 4"); pg.wait_for_timeout(1500); pg.keyboard.press("Escape"); pg.wait_for_timeout(500)
            print("     правил:", len(api("GET", "state")["routing"]["rules"]))
            # 5. Клиенты: снова выключим сервер — «там уже отмечено «Включить AmneziaWG»»
            a5, c5 = split(next(x for x in bold(steps[5]) if len(split(x)) == 2)); a, c, s = split(next(x for x in bold(steps[2]) if len(split(x)) == 3)); go(a, n="выключить"); go(c, "label", want=True, n="выключить"); go(s, n="выключить"); pg.wait_for_timeout(900)
            if pg.locator("dialog[open]").count(): pg.locator("dialog[open] .btn.primary, dialog[open] .btn.danger").first.click(); pg.wait_for_timeout(1500)
            go(a5, n="шаг 5"); go(c5, n="шаг 5"); assert split(c5)[0] == split(add)[0], (c5, add); go(turn, "label", click=False, want=True, n="шаг 2: отмечено"); pg.fill("#n-name", "Phone"); pg.click("#n-save"); pg.wait_for_selector("img.qr", timeout=20000); print("     QR есть")
            tabs = pg.locator("dialog[open]").inner_text(); pg.keyboard.press("Escape"); pg.wait_for_timeout(500)
            # Другие способы: WireGuard и SOCKS5 вместе с первым клиентом
            print("     вступление:", bold(intro))
            on = [x for x in bold(intro) if "WireGuard" in x or "SOCKS5" in x]
            for proto, w in (("wg", next((x for x in on if "WireGuard" in x and x != "WireGuard"), None)), ("socks", next((x for x in on if "SOCKS5" in x and x != "SOCKS5"), None))):
                go(a5, n=proto); go(c5, n=proto); pg.fill("#n-name", proto); pg.select_option("#n-p0", proto)
                if w: go(w, "label", click=False, want=True, n=proto + ": отмечено")
                pg.click("#n-save"); pg.wait_for_selector("#c-conn img.qr", timeout=20000); pg.wait_for_timeout(400); pg.keyboard.press("Escape"); pg.wait_for_timeout(500)
            srv, w2, w3 = split(next(x for x in bold(t[other - 1]) if len(split(x)) == 3)); go(srv, n="WireGuard"); go(w2, n="WireGuard"); go(w3, "label", click=False, want=True, n="WireGuard включён")
            srv, s5, acpt = split(next(x for x in bold(acc) if len(split(x)) == 3)); go(s5, n="SOCKS5"); go(acpt, "span", click=False, n="SOCKS5"); fr = [x for x in bold(acc) if len(split(x)) == 1]; go(fr[0], "label", click=False, want=True, n="SOCKS5"); go(fr[1], "label", click=False, want=True, n="SOCKS5")
            # Сервер сам подключается к клиенту
            bd = [x for x in bold(dial)]; bd[:2] = sorted(bd[:2], key=len); go(a5, n="обратный"); pg.locator("tr[data-pk]:has-text('Phone')").first.click(); pg.wait_for_timeout(1200); go(bd[0], n="обратный"); go(bd[1], "label", want=False, n="обратный"); print("     подсказки полей:", pg.locator("#c-dial-box").inner_text()[:160].replace("\n", " | "))
            pg.is_checked("#c-dial-on") or (print("     галочка после нажатия снята:", pg.inner_text("#c-dial-row")[:200]), pg.click("#c-dial-on")); pg.fill("#c-dial", "203.0.113.77:51820"); pg.locator("dialog[open] .btn.primary").first.click(); pg.wait_for_timeout(1800); cf = pg.locator("#c-conn pre.code"); print("     ListenPort в конфиге:", "ListenPort" in (cf.first.text_content() if cf.count() else ""), "Endpoint:", "Endpoint" in (cf.first.text_content() if cf.count() else ""))
            pg.keyboard.press("Escape"); pg.wait_for_timeout(400); print("     дальше:", bold(dial)[2:]); ctx.close(); pn.stop()
        b.close()
    print("итог: не сошлось", len(bad), bad)
main()

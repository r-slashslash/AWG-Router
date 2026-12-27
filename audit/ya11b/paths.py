"""Дорога по вкладкам, названная в README, — на самой панели: каждая дорога каждого языка проходится нажатиями по словам текста.
paths.py <репозиторий> <адрес демо> [языки]. Слово ищется на экране буквально; первое слово — вкладка (или место, названное фразой до дороги)."""
import importlib.util, json, os, re, sys, time
from playwright.sync_api import sync_playwright
ROOT, URL = sys.argv[1], sys.argv[2]
LANGS = (sys.argv[3] if len(sys.argv) > 3 else "en,ru,zh,fa").split(",")
FILES = {"en": "README.md", "ru": "README.ru.md", "zh": "README.zh.md", "fa": "README.fa.md"}
LOC = {"en": "en-US", "ru": "ru-RU", "zh": "zh-CN", "fa": "fa-IR"}
SEE = r"""() => { const vis = (e) => { const r = e.getBoundingClientRect(), s = getComputedStyle(e); return r.width > 0 && r.height > 0 && s.visibility !== 'hidden'; };
  const d = [...document.querySelectorAll('dialog[open]')].pop(), root = d || document.body, out = [];
  for (const e of root.querySelectorAll('*')) { if (e.closest('script,style')) continue; if (e.tagName === 'OPTION') { if (vis(e.closest('select'))) out.push([e.textContent.trim(), 'option']); continue; }
    if (!vis(e) || (!d && e.closest('dialog'))) continue;
    const own = [...e.childNodes].filter((n) => n.nodeType === 3).map((n) => n.nodeValue).join('').trim(); if (own) out.push([own, e.tagName.toLowerCase()]);
    const all = (e.textContent || '').trim(); if (all && all.length < 120 && all !== own) out.push([all, e.tagName.toLowerCase()]); if (e.title) out.push([e.title, 'title']); }
  return out; }"""
HERE = os.path.dirname(os.path.abspath(__file__))
def mod(name, path):
    sp = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m); return m
def norm(s):
    s = re.sub(r"^[^\w«»+]+", "", s)
    return re.sub(r"\s+", " ", re.sub(r"[‎‏⁦⁩⁨\u200c]", "", s)).strip("«»「」“”\" ‹›+").strip().casefold()
def pathlist(lang):
    t = open(os.path.join(ROOT, FILES[lang]), encoding="utf-8").read(); out = []
    for n, l in enumerate(t.split("\n"), 1):
        for p in re.findall(r"\*\*([^*\n]+)\*\*", l):
            if re.search(" [→←] ", p): out.append((n, [x.strip() for x in re.split(" [→←] ", p)]))
    return out
SKIP = {"Zone", "My Profile", "Network"}
D = mod("words", os.path.join(HERE, "words.py")); D.ROOT = ROOT; DICT = D.dicts()
back = {l: {norm(v): DICT["en"][k] for k, v in DICT[l].items() if isinstance(v, str) and isinstance(DICT["en"][k], str)} for l in DICT}
for l in back: back[l].update({norm(DICT[l][k]): DICT["en"][k] for k in ("tab.clients", "tab.exits", "tab.routing", "tab.server", "tab.system") if k in DICT[l]}); back[l].update({"правило": "rule", "规则": "rule", "قانون": "rule", "rule": "rule"})
MK = mod("mk", os.path.join(HERE, "..", "ya11a", "mocks.py"))
JSCLICK = r"""(w) => { const vis = (e) => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; }; const d = [...document.querySelectorAll('dialog[open]')].pop(), root = d || document.querySelector('#main');
  const nz = (s) => s.replace(/[\u200c\u200e\u200f\u2066-\u2069]/g, '').replace(/^[^\p{L}\p{N}«»+]+/u, '').replace(/\s+/g, ' ').trim().toLowerCase();
  const all = [...root.querySelectorAll('*')].filter((e) => vis(e) && nz(e.textContent || '') === w); const b = all.find((e) => e.matches('button, a, label, summary, [role=button]')) || all[all.length - 1]; if (!b) return false; b.click(); return true; }"""
def main():
    fails = 0
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
        for lang in LANGS:
            ctx = b.new_context(viewport={"width": 1280, "height": 900}, locale=LOC[lang]); pg = ctx.new_page()
            def st(route):
                r = route.fetch(); j = r.json()
                if isinstance(j, dict) and "panel" in j: MK.tls80(j)
                route.fulfill(status=r.status, headers={k: v for k, v in r.headers.items() if k.lower() not in ("content-length", "content-encoding")}, body=json.dumps(j))
            pg.route("**/api/state*", st)
            pg.goto(URL + "/"); pg.fill("#login-pass", "demo-password"); pg.click("#login-form button[type=submit]"); pg.wait_for_selector("#brand-traffic b"); pg.wait_for_timeout(800)
            def see(): return {norm(a): k for a, k in pg.evaluate(SEE)}
            tabs = {norm(x): i for i, x in enumerate(pg.locator("#tabs [data-tab]").all_inner_texts())}
            mine = pathlist(lang)
            for n, path in mine:
                pe = [back[lang].get(norm(x), x) for x in path]          # слово → то же по-английски (через ключ словаря)
                if pe[0] in SKIP or path[0] in SKIP: continue
                pg.on("dialog", lambda d: d.accept()) if (n, path) == mine[0] else None; pg.goto("about:blank"); pg.goto(URL + "/"); pg.wait_for_selector("#brand-traffic b"); pg.wait_for_timeout(700)
                k = norm(path[0]); trail = []
                if k in tabs: pg.locator("#tabs [data-tab]").nth(tabs[k]).click(); pg.wait_for_timeout(900); trail.append("вкладка"); rest = path[1:]
                elif pe[0] in ("Manage", "Route"):
                    pg.click("#tabs [data-tab=clients]"); pg.wait_for_timeout(400); pg.locator("tr[data-pk]:has-text('My phone')").first.click(); pg.wait_for_selector("#modal[open]"); pg.wait_for_timeout(500); trail.append("окно клиента"); rest = path
                elif pe[0].startswith("When the panel"): pg.click("#tabs [data-tab=system]"); pg.wait_for_timeout(700); trail.append("«Система»"); rest = path
                else: print(f"  {lang}:{n} пропущена (место не с вкладки): {' → '.join(path)}"); continue
                ok = True
                for i, w in enumerate(rest):
                    s = see(); k = norm(w)
                    if pe[-1] and norm(pe[len(pe) - len(rest) + i]) in ("rule",):
                        pg.locator("#main").get_by_text(re.compile(r"\.ru \.su")).first.click(); pg.wait_for_timeout(700); trail.append("правило"); continue
                    if k not in s: ok = False; trail.append(f"НЕТ «{w}»"); break
                    trail.append(f"{s[k]}")
                    nxt = rest[i + 1] if i + 1 < len(rest) else None
                    if nxt and norm(nxt) not in s:           # следующего ещё не видно — нажать это
                        if not pg.evaluate(JSCLICK, k): trail.append("не нажимается")
                        pg.wait_for_timeout(1300)
                fails += not ok
                print(f"{'ok ' if ok else 'НЕТ'} {lang}:{n} {' → '.join(path)}   [{', '.join(trail)}]")
            ctx.close()
        b.close()
    print("не прошло:", fails)
main()

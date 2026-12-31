"""Страница макетов: build.py — текст ниже, слова берутся из словаря прототипа и нынешнего кода"""
import html, os, re, sys
from PIL import Image
sys.path.insert(0, "/home/claude/awg-router/tests")
import test_v127_texts as T
SH, OUT = "/home/claude/mock/page/shots", "/home/claude/mock/out"
os.makedirs(OUT + "/shots", exist_ok=True)
for f in os.listdir(OUT + "/shots"): os.remove(f"{OUT}/shots/{f}")
rd = lambda r: T.dicts(open(r + "/app/static/i18n.js", encoding="utf-8").read())
OLD, NEW = rd("/home/claude/base"), rd("/home/claude/awg-router")
used = set()
def img(name, cap, alt, w=None):
    i = Image.open(f"{SH}/{name}.png").convert("RGB")
    if i.width > 1300: i = i.resize((1300, round(i.height * 1300 / i.width)), Image.LANCZOS)
    i.save(f"{OUT}/shots/{name}.webp", quality=90, method=6); used.add(name)
    st = f' style="max-width:{w}px"' if w else ""
    return f'<figure{st}><img src="shots/{name}.webp" loading="lazy" width="{i.width}" height="{i.height}" alt="{html.escape(alt)}"><figcaption>{cap}</figcaption></figure>'
def words(title, keys, note=""):
    """слова ×4: было (зачёркнуто, если менялось) и стало"""
    out = []
    for lang, name in (("ru", "Русский"), ("en", "English"), ("zh", "中文"), ("fa", "فارسی")):
        lines = []
        for k in keys:
            a, b = OLD[lang].get(k), NEW[lang][k]
            lines.append((f'<s>{html.escape(a)}</s> ' if a and a != b else "") + f'<span>{html.escape(b)}</span>')
        out.append(f'<div lang="{lang}"{" dir=rtl" if lang == "fa" else ""}><i>{name}</i>' + "".join(f"<p>{x}</p>" for x in lines) + "</div>")
    return f'<div class="w"><h3>{title}</h3>{"<p class=where>" + note + "</p>" if note else ""}<div class="w4">{"".join(out)}</div></div>'
page = open("/home/claude/mock/page.tpl.html", encoding="utf-8").read()
page = re.sub(r"\{\{(.*?)\}\}", lambda m: str(eval(m.group(1), {"img": img, "words": words, "OLD": OLD, "NEW": NEW})), page, flags=re.S)
open(OUT + "/index.html", "w", encoding="utf-8").write(page)
print(len(page), len(used), sum(os.path.getsize(f"{OUT}/shots/{f}") for f in os.listdir(OUT + "/shots")))

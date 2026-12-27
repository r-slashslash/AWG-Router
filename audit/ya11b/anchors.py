"""Внутренние ссылки на странице, как её отдал GitHub: у каждой «#…» есть цель. Файлы — html из API contents."""
import glob, html, re, sys, urllib.parse
for f in sorted(glob.glob(sys.argv[1] + "/*.html")):
    t = open(f, encoding="utf-8").read()
    ids = {html.unescape(x) for x in re.findall(r'(?:id|name)="(?:user-content-)?([^"]+)"', t)}
    links = [urllib.parse.unquote(html.unescape(x)) for x in re.findall(r'href="#([^"]*)"', t)]
    bad = sorted({x for x in links if x and x not in ids and x.removeprefix("user-content-") not in ids})
    print(f.split("/")[-1], "ссылок", len(links), "целей", len(ids), "без цели:", bad)

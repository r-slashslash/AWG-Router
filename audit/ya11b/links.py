"""Внешние ссылки документов: каждую — один раз, с кодом ответа. links.py <репозиторий> <файл…>"""
import concurrent.futures as cf, os, re, subprocess, sys, time
ROOT = sys.argv[1]
where = {}
for f in sys.argv[2:]:
    t = open(os.path.join(ROOT, f), encoding="utf-8").read()
    for u in re.findall(r'https?://[^\s)"\'<>`\\]+', t):
        u = u.rstrip(".,;:*»」")
        where.setdefault(u, set()).add(f)
skip = re.compile(r"example\.com|203\.0\.113|127\.0\.0\.1|vX\.Y\.Z|<|…|PORT|ПОРТ|SERVER|name/path|\{")
def code(u):
    for i in range(3):
        r = subprocess.run(["curl", "-sSL", "-m", "30", "-o", "/dev/null", "-w", "%{http_code} %{url_effective}", "-A", "Mozilla/5.0", u], capture_output=True, text=True)
        c = r.stdout.split(" ")[0]
        if c not in ("000", "429", "502", "503"): break
        time.sleep(3 * (i + 1))
    return u, r.stdout.strip() or r.stderr.strip()[:120]
todo = [u for u in where if not skip.search(u)]
print("ссылок", len(where), "проверяю", len(todo), "пропущено примеров", len(where) - len(todo))
with cf.ThreadPoolExecutor(6) as ex:
    for u, r in ex.map(code, sorted(todo)):
        if not r.startswith("200"): print(r[:160], "|", u, "|", ",".join(sorted(where[u]))[:120])
print("готово")

import sys, os, tempfile, urllib.parse; R = sys.argv[1]; sys.path.insert(0, R); os.environ.update(DATA_DIR=tempfile.mkdtemp(), DRY_RUN="1", PANEL_PASSWORD="x")
from app import lists
D = "/home/claude/ext/dlc/data/"
lists._fetch = lambda url, timeout=30, **k: open(D + urllib.parse.unquote(url.rsplit("/", 1)[-1]), encoding="utf-8").read()
B = "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/"
for n in ("category-ads-all", "google", "telegram", "openai", "category-ai-!cn", "category-games", "category-ru", "category-gov-ru", "meta", "microsoft", "category-porn", "category-media", "category-ip-geo-detect"):
    if not os.path.exists(D + n): print(n, "-"); continue
    try: r = len(lists.fetch_domains({"source": B + n})[0])
    except Exception as e: r = "ERR " + str(e)[:80]
    print(n, r)

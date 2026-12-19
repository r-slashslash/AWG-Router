#!/usr/bin/env python3
"""tab.py <прогон>.jsonl [подстрока scn] — таблица: сценарий × программа, выбранные поля."""
import json, sys, collections
rows = [json.loads(x) for x in open(f"/home/claude/work31/logs/{sys.argv[1]}.jsonl")]
f = sys.argv[2] if len(sys.argv) > 2 else ""
skip = {"tag", "prog", "scn", "err", "n", "last_p50"}
g = collections.OrderedDict()
for r in rows:
    if f and f not in r["scn"] and f not in r["tag"]: continue
    k = (r["tag"], r["scn"], json.dumps({x: r[x] for x in ("road", "cap", "loss", "auth", "proxy_ms") if x in r}))
    g.setdefault(k, []).append(r)
for (t, s, x), rs in g.items():
    print(f"## {t} {s} {x if x != '{}' else ''}")
    for r in rs:
        print(f"   {r['prog']:12}", " ".join(f"{k}={v}" for k, v in r.items() if k not in skip and k not in ("road", "cap", "loss", "auth", "proxy_ms")))

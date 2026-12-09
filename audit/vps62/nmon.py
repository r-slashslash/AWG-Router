"""Стенд части 4б этапа 2.2: что загружало таблицу панели при загрузке в режиме хоста — `nft monitor` с первых секунд.
Каждое поколение набора правил: кто его записал (процесс), что было с таблицей ip awgr (создана, удалена), сколько правил в
неё добавлено и сколько из них с awgw0. Строки: время, поколение, процесс, итог по ip awgr (только поколения, где она
менялась, и первые 3 остальных подряд — для темпа).
    nmon.py <секунд>"""
import re
import subprocess
import sys
import time

END = time.time() + float(sys.argv[1])
p = subprocess.Popen(["timeout", sys.argv[1], "nft", "monitor"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
print(f"{time.time():.3f} monitor started", flush=True)
cur = {"tab": [], "rules": 0, "wg": 0, "other": 0}
quiet = 0
for ln in p.stdout:
    if time.time() > END:
        break
    s = ln.strip()
    m = re.match(r"# new generation (\d+) by process (\d+) \((.*)\)", s)
    if m:
        if cur["tab"] or cur["rules"]:
            print(f"{time.time():.3f} gen {m[1]} by {m[3]}[{m[2]}]: ip awgr {' '.join(cur['tab']) or '-'}; rules added "
                  f"{cur['rules']}, with awgw0 {cur['wg']}", flush=True)
            quiet = 0
        elif quiet < 3:
            print(f"{time.time():.3f} gen {m[1]} by {m[3]}[{m[2]}]: not ip awgr ({cur['other']} events)", flush=True)
            quiet += 1
        cur = {"tab": [], "rules": 0, "wg": 0, "other": 0}
        continue
    if re.match(r"(add|delete) table ip awgr$", s) or re.match(r"(add|delete) table ip awgr \{", s):
        cur["tab"].append(s.split()[0])
    elif s.startswith("add rule ip awgr "):
        cur["rules"] += 1
        cur["wg"] += "awgw0" in s
    else:
        cur["other"] += 1
p.kill()
print(f"{time.time():.3f} monitor end", flush=True)

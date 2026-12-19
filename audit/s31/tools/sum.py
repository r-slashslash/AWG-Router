#!/usr/bin/env python3
"""sum.py <прогон> — скачать журналы заданий, сложить строки RESULT в logs/<прогон>.jsonl; печатает состояние заданий."""
import json, re, subprocess, sys
R = "repos/r-slashslash/AWG-Router"
run = sys.argv[1]
def api(p): return subprocess.run(["gh", "api", p], capture_output=True, text=True)
jobs = json.loads(api(f"{R}/actions/runs/{run}/jobs?per_page=100").stdout)["jobs"]
out = open(f"/home/claude/work31/logs/{run}.jsonl", "w"); n = 0
for j in jobs:
    print(j["name"], j["status"], j["conclusion"], j["id"])
    if j["status"] != "completed" or j["name"] == "image": continue
    t = api(f"{R}/actions/jobs/{j['id']}/logs").stdout
    open(f"/home/claude/work31/logs/{run}-{j['name'].replace('/', '_')}.log", "w").write(t)
    for ln in t.splitlines():
        m = re.search(r"RESULT (\{.*\})", ln)
        if m: out.write(m.group(1) + "\n"); n += 1
print("rows", n)

"""ВРЕМЕННЫЙ стенд: задания из run.txt — «имя | машина | переменные»."""
import json
import os
out = []
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "run.txt")) as f:
    for ln in f:
        p = [x.strip() for x in ln.split("|")]
        if len(p) == 3 and not ln.startswith("#"):
            out.append({"name": p[0], "os": p[1], "env": p[2]})
print(json.dumps(out))

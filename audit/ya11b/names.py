"""Имена в обратных кавычках из ARCHITECTURE, CONTRIBUTING, SECURITY и README — есть ли они в коде (слово целиком). Печатает те, которых нет."""
import os, re, subprocess, sys
ROOT = sys.argv[1]
code = []
for base in ("app", "awg-server", "tests", "tools", ".github", "install.sh", "Dockerfile", "docker-compose.yml", ".env.example", "ruff.toml", "eslint.config.mjs"):
    p = os.path.join(ROOT, base)
    for dp, _, fs in ([(os.path.dirname(p), [], [os.path.basename(p)])] if os.path.isfile(p) else os.walk(p)):
        for f in fs:
            code.append(f)
            if f.endswith((".py", ".js", ".sh", ".yml", ".mjs", ".toml", ".html", ".css", ".example", ".webmanifest")) or "." not in f:
                try: code.append(open(os.path.join(dp, f), encoding="utf-8").read())
                except UnicodeDecodeError: pass
blob = "\n".join(code)
words = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", blob))
for doc in sys.argv[2:]:
    text = open(os.path.join(ROOT, doc), encoding="utf-8").read()
    text = re.sub(r"(?s)```.*?```", "", text)
    miss = {}
    for m in re.finditer(r"`([^`\n]+)`", text):
        c = m.group(1)
        if c in blob: continue
        lost = [w for w in re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", c) if w not in words]
        n = text.count("\n", 0, m.start()) + 1
        if lost: miss.setdefault(c, (n, lost))
    print(f"== {doc}: {len(miss)}")
    for c, (n, lost) in miss.items(): print(f"  ~{n}: {c}  →  {lost}")

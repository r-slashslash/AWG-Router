"""gensh.py <папка кода> <выход.json> — поломки оболочки (install.sh, start.sh, router.sh): условие всегда верно / неверно, команда не сделана,
часть «A && B» / «A || B» выброшена, другой код возврата. Каждая проверена `bash -n`."""
import json
import re
import subprocess
import sys
from pathlib import Path

root, out = Path(sys.argv[1]), []
KEY = r"(?:then|do|else|fi|done|esac|\{|\}|;;|\)|local|declare|in)\b"
for rel in ("install.sh", "awg-server/start.sh", "awg-server/router.sh"):
    text = (root / rel).read_text(encoding="utf-8")
    lines = text.split("\n")
    off, pos = [], 0
    for ln in lines:
        off.append(pos)
        pos += len(ln.encode()) + 1
    fn, heredoc = "<файл>", None
    cont = False
    for i, ln in enumerate(lines):
        s = ln.strip()
        if heredoc:
            if s == heredoc:
                heredoc = None
            continue
        h = re.search(r"<<-?\s*['\"]?(\w+)['\"]?", ln)
        m = re.match(r"^(\w+)\s*\(\)\s*\{", ln)
        if m:
            fn = m.group(1)
        if ln.startswith("}"):
            fn2, fn = fn, "<файл>"
        was, cont = cont, ln.rstrip().endswith(("\\", "|", "&&", "||", "$(", "("))
        body = re.sub(r"\s+#\s.*$", "", ln)
        ind = len(ln) - len(ln.lstrip())
        if h:
            heredoc = h.group(1)
        if not s or s.startswith("#"):
            continue

        def add(kind, a, b, new, _i=i, _ln=ln, _fn=fn):
            x = off[_i] + len(_ln[:a].encode())
            y = off[_i] + len(_ln[:b].encode())
            if _ln[a:b] != new:
                out.append({"f": rel, "l": _i + 1, "l2": _i + 1, "k": "sh-" + kind, "a": x, "b": y, "new": new, "old": _ln[a:b][:200], "fn": _fn})
        c = re.match(r"^(\s*)(if|elif|while|until)\s+(.*?)(;\s*(?:then|do)\b.*)$", body)
        if c:
            a, b = c.start(3), c.end(3)
            if c.group(2) in ("while", "until"):
                add("cond-", a, b, "false" if c.group(2) == "while" else "true")
            else:
                add("cond+", a, b, "true")
                add("cond-", a, b, "false")
        if not was and not cont and not h and not c and not re.match(r"^" + KEY, s) and not m and not re.search(r"(\bthen|\bdo|\belse|\{|\(|;;|\bin)\s*$", body.rstrip()) \
                and not re.match(r"^[\w*|\"' $./:-]+\)\s", s) and s not in ("}", "fi", "done", "esac"):
            add("del", ind, len(body.rstrip()), ":")
        if m and body.rstrip().endswith("}"):
            q = body.index("{") + 1
            add("body", q, len(body.rstrip()) - 1, " :; ")
        parts = [(x.start(), x.end(), x.group(1)) for x in re.finditer(r"\s(&&|\|\|)\s", body)]
        if not was and not cont and len(parts) >= 1 and not c and "[[" not in body[parts[0][0]:parts[0][0] + 2]:
            a, b, op = parts[-1]
            add("tail", a, len(body.rstrip()), "")
            a, b, op = parts[0]
            add("head", ind, b, "")
        if c and len(parts) >= 1:
            for (a, b, op) in parts:
                if a > c.start(3) and b < c.end(3):
                    add("ctail", a, c.end(3), "")
                    add("chead", c.start(3), b, "")
        r = re.search(r"\breturn ([01])\b", body)
        if r:
            add("ret", r.start(1), r.end(1), "1" if r.group(1) == "0" else "0")
        if re.search(r"^\s*return\s*$", body):
            add("del", ind, len(body.rstrip()), ":")
good, seen = [], set()
from concurrent.futures import ThreadPoolExecutor


def ok(m):
    raw = (root / m["f"]).read_bytes()
    new = raw[:m["a"]] + m["new"].encode() + raw[m["b"]:]
    return subprocess.run(["bash", "-n"], input=new, capture_output=True).returncode == 0


for m in out:
    k = (m["f"], m["a"], m["b"], m["new"])
    if k not in seen:
        seen.add(k)
        good.append(m)
with ThreadPoolExecutor(8) as ex:
    good = [m for m, y in zip(good, ex.map(ok, good)) if y]
for i, m in enumerate(good):
    m["id"] = 200000 + i
Path(sys.argv[2]).write_text(json.dumps(good, ensure_ascii=False), encoding="utf-8")
from collections import Counter
print(len(good), "из", len(out), Counter(m["f"] for m in good), Counter(m["k"] for m in good))

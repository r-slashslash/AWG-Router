"""replay.py <код> <папка h> <выход.json> — зелёные поломки помощников: из журнала прибора (пробелы сжаты) — обратно в точные места файлов."""
import ast, glob, json, os, re, subprocess, sys
from pathlib import Path
S, H, OUT = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
res, bad, seen = [], [], set()
norm = lambda s: re.sub(r"\s+", " ", s)
def okay(f, t):
    try:
        if f.endswith(".py"): compile(t, f, "exec"); return True
        if f.endswith(".sh"): return subprocess.run(["bash", "-n"], input=t.encode(), capture_output=True).returncode == 0
        if f.endswith(".js"): return subprocess.run(["node", "--check", "-"], input=t.encode(), capture_output=True).returncode == 0
    except (SyntaxError, ValueError): return False
    return True
full = {}
for p in glob.glob(H + "/full-*.jsonl"):
    for l in open(p, encoding="utf-8"):
        d = json.loads(l); full[(d["f"], d["l"], norm(d["old"])[:160], norm(d["new"])[:160])] = d
rows = []
for p in sorted(glob.glob(H + "/mut-T*.tsv")):
    who = os.path.basename(p)[4:7]
    for l in open(p, encoding="utf-8"):
        c = l.rstrip("\n").split("\t")
        if len(c) >= 5: rows.append((who, *c[:5]))
red = {(r[1], r[2], r[3]) for r in rows if r[5] == "КРАСНЫЙ"}
for who, loc, old, new, tests, v in rows:
    f, _, ln = loc.rpartition(":"); ln = int(ln)
    k = (loc, old, new)
    if v != "ЗЕЛЁНЫЙ" or k in seen: continue
    seen.add(k)
    raw = (S / f).read_text(encoding="utf-8")
    d = full.get((f, ln, old, new))
    note = "красный на другом наборе" if k in red else ""
    if d and raw.count(d["old"]) == 1:
        t = raw.replace(d["old"], d["new"])
        res.append({"who": who, "f": f, "l": ln, "old": d["old"], "new": d["new"], "note": note}); continue
    # место: старый текст со сжатыми пробелами, начиная со строки ln
    pos = [0]
    for x in raw.split("\n"): pos.append(pos[-1] + len(x) + 1)
    seg = raw[pos[ln - 1]:pos[min(len(pos) - 1, ln + 60)]]
    nm, mp, prev = [], [], False
    for i, ch in enumerate(seg):
        if ch.isspace():
            if not prev: nm.append(" "); mp.append(i)
            prev = True
        else: nm.append(ch); mp.append(i); prev = False
    nm = "".join(nm); at = nm.find(old)
    if at < 0: bad.append((who, loc, "место не нашлось", old[:80])); continue
    a = 0
    while a < min(len(old), len(new)) and old[a] == new[a]: a += 1
    if len(old) == 160 or len(new) == 160:
        # обрезано: правка видна целиком, только если дальше тексты снова совпали
        best = None
        for m in range(12, 60):
            tail_o, tail_n = old[-m:], new[-m:]
        import difflib
        sm = difflib.SequenceMatcher(None, old, new, autojunk=False).get_opcodes()
        ch = [x for x in sm if x[0] != "equal"]
        if not ch or len(sm) < 3 and sm[-1][0] != "equal" or sm[-1][0] != "equal" and not (len(sm) >= 2 and sm[-2][2] - sm[-2][1] > 25):
            bad.append((who, loc, "обрезано", old[:80] + " → " + new[:80])); continue
        i1, i2, j1, j2 = ch[0][1], ch[0][2], ch[0][3], ch[0][4]
        for x in ch[1:]:
            if x is sm[-1] and sm[-2][2] - sm[-2][1] > 25: continue
            i2, j2 = x[2], x[4]
    else:
        b = 0
        while b < min(len(old), len(new)) - a and old[-1 - b] == new[-1 - b]: b += 1
        i1, i2, j1, j2 = a, len(old) - b, a, len(new) - b
    base = pos[ln - 1]
    ra = base + mp[at + i1] if at + i1 < len(mp) else base + len(seg)
    rb = base + mp[at + i2] if at + i2 < len(mp) else base + len(seg)
    t = raw[:ra] + new[j1:j2] + raw[rb:]
    if not okay(f, t): bad.append((who, loc, "не разбирается", old[:90] + " → " + new[:90])); continue
    # как единственная правка: старый кусок целой строкой
    la, lb = raw.rfind("\n", 0, ra) + 1, raw.find("\n", rb)
    lb = len(raw) if lb < 0 else lb
    res.append({"who": who, "f": f, "l": ln, "a": len(raw[:ra].encode()), "b": len(raw[:rb].encode()), "newmid": new[j1:j2], "note": note,
                "old": raw[la:lb][:300], "new": (raw[la:ra] + new[j1:j2] + raw[rb:lb])[:300]})
for i, m in enumerate(res):
    m["id"] = 300000 + i
    if "a" not in m:
        raw = (S / m["f"]).read_text(encoding="utf-8"); i0 = raw.index(m["old"])
        m["a"], m["b"], m["newmid"] = len(raw[:i0].encode()), len(raw[:i0 + len(m["old"])].encode()), m["new"]
json.dump(res, open(OUT, "w"), ensure_ascii=False)
print("взято", len(res), "не восстановлено", len(bad))
for b in bad: print(*b, sep=" | ")

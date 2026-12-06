"""Стенд части 4б: разбор hobs.log с начала загрузки — у awgw0 в миг появления таблица панели того поколения должна быть
with (с awgw0), у awg0 — хоть какая-то (with | without). Аргументы: журнал, время запуска boot.sh."""
import re
import sys

f, t0 = sys.argv[1], float(sys.argv[2])
cls, ups, lines = {}, [], []
for ln in open(f):
    p = ln.split()
    try:
        t = float(p[0])
    except (ValueError, IndexError):
        continue
    if t < t0 - 5:
        continue
    rest = " ".join(p[1:])
    if rest.startswith("beat ") and not (t - t0 < 25):
        continue                                   # такт наблюдателя — только первые 25 с загрузки
    lines.append(f"  {t - t0:+8.3f} {rest}")
    m = re.match(r"gen (\d+) is (\w+)", rest)
    if m:
        cls[int(m[1])] = m[2]
    m = re.match(r"(awg0|awgw0) UP at gen=(\d+|None)", rest)
    if m:
        ups.append((t, m[1], m[2]))
print("\n".join(lines[:90]))
bad = []
for t, i, g in ups:
    c = cls.get(int(g)) if g.isdigit() else None
    ok = (c == "with") if i == "awgw0" else (c in ("with", "without"))
    print(f"RESULT hobs: {i} came up {t - t0:+.3f}s after boot.sh at generation {g}: the panel's table of that generation "
          f"- {c} -> {'ok' if ok else 'VIOLATION'}")
    if not ok:
        bad.append(i)
if not ups:
    print("RESULT hobs: no interface came up in this boot (the observer saw nothing)")
    bad.append("none")
print("RESULT hobs: " + ("PASS" if not bad else "FAIL " + " ".join(bad)))

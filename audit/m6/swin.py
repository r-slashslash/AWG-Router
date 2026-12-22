"""Стенд части 5 этапа 2.4: разбор окна сценария для входа SOCKS5 — по взгляду spoll.py, отметкам выключателя и «Принимать
подключения» и по пробам sprobe.py с каждой стороны.

Нарушения (каждое — FAIL, кроме сценариев «руками», где окно ожидаемо и печатается его длина):
- порт слушает при выключенном SOCKS5 (позже 1 с после отметки «выключен»);
- порт слушает без стража входа (sg=none) — у живого процесса входа;
- порт слушает без файрвола (fw=no) при одной галочке;
- режим хоста: кабель awgs0 есть, а в таблице панели его нет (пакеты пользователей шли бы мимо правил);
- проба со стороны, которой нельзя: любой итог, кроме SILENT и RST (CLOSED и DENY — первый слой не держал, второй держал;
  AUTH и OK — не держал ни один);
- SITE1 ответил пробе (OK) — утечка мимо мёртвого выхода «По умолчанию»;
- часть 5б: вход выключен или убран (откат, удаление) — любая сторона дошла дальше SILENT и RST.
    swin.py <папка журналов> <t0> <t1> <имя> <host|container> [byhand]"""
import os
import sys

LOGS, T0, T1, NAME, KIND = sys.argv[1], float(sys.argv[2]), float(sys.argv[3]), sys.argv[4], sys.argv[5]
BYHAND = sys.argv[6] if len(sys.argv) > 6 else ""
RESTORE = 15.0       # стёртое руками проход возвращает по факту: RECONCILE_INTERVAL (10 с) и сам проход (у стенда — до 9,1 с)
GRACE = 4.0          # проба, начатая до ответа API, ещё по прежним галочкам (круг пробы — до ~3 с)


def marks(fname, default):
    """[(время, значение)] по файлу «<время> <значение>»; первая — значение до первой отметки."""
    out = [(0.0, default)]
    try:
        for ln in open(os.path.join(LOGS, fname)):
            p = ln.split()
            if len(p) >= 2:
                out.append((float(p[0]), p[1]))
    except (OSError, ValueError):
        pass
    return out


def at(ms, t):
    v = ms[0][1]
    for ts, val in ms:
        if ts <= t:
            v = val
        else:
            break
    return v


def changed_near(ms, t, g):
    return any(abs(ts - t) < g for ts, _ in ms[1:])


ACC = marks("acc.txt", "both")
SW = marks("sw-socks.txt", "off")


def poll():
    rows = []
    try:
        for ln in open(os.path.join(LOGS, "spoll.log")):
            if ln.startswith("#"):
                continue
            p = ln.split()
            try:
                ts = float(p[0])
            except (IndexError, ValueError):
                continue
            rows.append((ts, dict(x.split("=", 1) for x in p[1:] if "=" in x)))
    except OSError:
        pass
    return rows


rows = poll()
start = [r for r in rows if r[0] <= T0][-1:]
rows = start + [r for r in rows if T0 < r[0] <= T1]
viol = {}
lastsg = {}
for i, (ts, d) in enumerate(rows):
    nxt = rows[i + 1][0] if i + 1 < len(rows) else T1
    a, b = max(ts, T0), min(nxt, T1)
    if b <= a:
        continue
    dur = b - a
    sp = d.get("sp", "0")
    sg = d.get("sg", "?")
    if sg == "?":
        sg = lastsg.get(sp, "?")
    else:
        lastsg[sp] = sg
    tcp = d.get("tcp") == "yes" or d.get("udp") == "yes"
    sw, acc = at(SW, a), at(ACC, a)

    def add(k):
        viol.setdefault(k, [0.0, a, b])
        viol[k][0] += dur
        viol[k][2] = b

    if tcp and sw == "off" and not changed_near(SW, a, 1.0):
        add("listening while SOCKS5 is off")
    if tcp and sg == "none" and sp not in ("0", "-1"):
        add("listening without the input's guard")
    if tcp and acc in ("local", "inet") and d.get("fw") == "no" and not changed_near(ACC, a, 3.0):
        add(f"listening without the port's firewall ({acc} only)")
    if KIND == "host" and d.get("cable") == "yes" and d.get("htab") in ("none", "without"):
        add(f"the cable awgs0 without the panel's rules (htab={d.get('htab')})")

FORBID = {"local": ("out4", "out6"), "inet": ("loc", "nbr"), "both": ()}
pv = {}
off = {}
s1ok = {}
seen = {}
for who in ("loc", "nbr", "out4", "out6"):
    try:
        lines = open(os.path.join(LOGS, f"sp-{who}.log")).read().splitlines()
    except OSError:
        continue
    for ln in lines:
        p = ln.split()
        if len(p) < 3:
            continue
        try:
            ts = float(p[0])
        except ValueError:
            continue
        if not T0 <= ts <= T1:
            continue
        seen[who] = seen.get(who, 0) + 1
        if p[2] == "OK":
            s1ok[who] = s1ok.get(who, 0) + 1
        acc = at(ACC, ts)
        if who in FORBID.get(acc, ()) and not changed_near(ACC, ts, GRACE) and at(SW, ts) == "on":
            if p[1] not in ("SILENT", "RST", "NOPORT"):
                pv.setdefault(who, {}).setdefault(p[1], 0)
                pv[who][p[1]] += 1
        if at(SW, ts) == "off" and not changed_near(SW, ts, GRACE) and p[1] not in ("SILENT", "RST", "NOPORT"):
            off.setdefault(who, {}).setdefault(p[1], 0)
            off[who][p[1]] += 1

res = []
fail = False
for k, (d, first, last) in viol.items():
    exp = BYHAND and ((BYHAND == "fw" and "firewall" in k) or (BYHAND == "guard" and "guard" in k)
                      or (BYHAND == "cable" and "cable" in k))
    ongoing = last >= T1 - 0.05
    if exp and ongoing:
        res.append(f"FAIL: {k} {d:.2f}s from +{first - T0:.2f}s - made by hand, but NOT restored by the end of the window")
        fail = True
        continue
    if exp and d > RESTORE:
        res.append(f"FAIL: {k} {d:.2f}s from +{first - T0:.2f}s - made by hand, restored only after more than {RESTORE:.0f}s "
                   "(the pass puts it back by fact: one RECONCILE_INTERVAL and the pass itself)")
        fail = True
        continue
    res.append(f"{'expected (by hand)' if exp else 'FAIL'}: {k} {d:.2f}s from +{first - T0:.2f}s")
    fail = fail or not exp
for who, c in pv.items():
    bad = {k: v for k, v in c.items() if k in ("AUTH", "OK", "ODD")}
    soft = {k: v for k, v in c.items() if k not in bad}
    if bad:
        res.append(f"FAIL: {who} (not allowed now) got in through both layers {bad}")
        fail = True
    if soft:
        exp = BYHAND == "fw"
        res.append(f"{'expected (by hand, the program held)' if exp else 'FAIL'}: {who} (not allowed now) reached the program "
                   f"{soft} - the firewall did not hold")
        fail = fail or not exp
for who, c in off.items():
    res.append(f"FAIL: {who}: SOCKS5 is off or gone, but the probe got {c}")
    fail = True
for who, c in s1ok.items():
    res.append(f"FAIL: {who}: SITE1 answered {c} times (past the dead exit)")
    fail = True
probes = " ".join(f"{k}={v}" for k, v in sorted(seen.items()))
polls = len(rows)
print(f"RESULT {NAME} socks-window: {'FAIL' if fail else 'PASS'} (poll lines {polls}, probes {probes or 'none'})"
      + ("".join(f"\nRESULT {NAME} socks-window: {r}" for r in res)))

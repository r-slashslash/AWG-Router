"""Стенд части 2б: разбор окна сценария. Аргументы: папка журналов, начало, конец (с), имя, вид (new | move | old).

poll.log — смены состояния (poll.py); журнал ядра — US1 (любой пакет к SITE1: за мёртвым выходом, дойти не должен),
US2 (UDP клиента к SITE2; TTL 61 — через маршрутизатор, 62 — прямо из входа, мимо маршрутизатора), UFWD (пакеты
отправителя на порт сервера, дошедшие до входа); fast.log — клиент (LEAK — ответ SITE1, DEAD/ALIVE/RESET).
Нарушения: V1 — у входа сервер поднят, а стража и прежних правил панели нет, и ворота открыты; V2 — у маршрутизатора
адрес готовности без правил. Вид new — устройство 1.27.0 всё время (и TTL 62 — нарушение); move — переезд или откат
(прямо из входа — законно, пока устройство прежнее); old — 1.26.0."""
import re
import subprocess
import sys

logs, t0, t1, name, kind = sys.argv[1], float(sys.argv[2]), float(sys.argv[3]), sys.argv[4], sys.argv[5]


def res(s):
    print(f"RESULT {name}: {s}", flush=True)


KEYS = ("in", "up", "guard", "old", "rt", "rules", "ready", "gate")
states = []
for ln in open(f"{logs}/poll.log"):
    p = ln.split()
    try:
        d = dict(x.split("=", 1) for x in p[1:])
        states.append((float(p[0]), d))
    except (ValueError, IndexError):
        continue


def at(t):
    cur = None
    for ts, d in states:
        if ts <= t:
            cur = d
        else:
            break
    return cur


def v1(d):
    return int(d["in"]) > 0 and d["up"] == "yes" and d["guard"] == "no" and d["old"] == "no" and d["gate"] != "yes"


def v2(d):
    return int(d["rt"]) > 0 and d["ready"] == "yes" and d["rules"] == "no"


def spans(pred):
    """Отрезки [начало, конец), где состояние нарушено, внутри окна."""
    out, start = [], None
    seq = [(ts, d) for ts, d in states if ts <= t1]
    for i, (ts, d) in enumerate(seq):
        nxt = seq[i + 1][0] if i + 1 < len(seq) else t1
        if nxt <= t0:
            continue
        if pred(d):
            a, b = max(ts, t0), min(nxt, t1)
            if out and abs(out[-1][1] - a) < 1e-6:
                out[-1] = (out[-1][0], b)
            else:
                out.append((a, b))
    return out


lat = []
for ln in open(f"{logs}/poll.log"):
    if ln.startswith("# "):
        p = ln.split()
        if t0 <= float(p[1]) <= t1 + 5:
            lat.append((float(p[2].split("=")[1]), float(p[3].split("=")[1])))
if lat:
    res(f"poll: one look every {sum(a for a, _ in lat) / len(lat):.3f} s on average, the longest pause {max(b for _, b in lat):.2f} s")
win = [(ts, d) for ts, d in states if t0 - 0.5 <= ts <= t1]
print(f"  states {name} ({len(win)} changes):")
for ts, d in win[:70]:
    print(f"    {ts - t0:+8.2f} s " + " ".join(f"{k}={d[k]}" for k in KEYS))
if len(win) > 70:
    print(f"    … {len(win) - 70} more")

k = subprocess.run(["journalctl", "-k", "-o", "short-unix", "--no-pager", "--since", f"@{int(t0) - 1}"],
                   capture_output=True, text=True).stdout
pk = {"US1": [], "US2": [], "UFWD": []}
for ln in k.splitlines():
    m = re.match(r"([\d.]+) \S+ kernel: (US1|US2|UFWD) (.*)", ln)
    if m and t0 <= float(m[1]) <= t1:
        ttl = re.search(r"TTL=(\d+)", m[3])
        src = re.search(r"SRC=(\S+)", m[3])
        pk[m[2]].append((float(m[1]), int(ttl[1]) if ttl else 0, src[1] if src else "?"))

s1, s2v = spans(v1), spans(v2)
bad = 0
dur1 = sum(b - a for a, b in s1)
dur2 = sum(b - a for a, b in s2v)
res(f"V1 (input: server up, no guard, no old rules, gate open): {len(s1)} span(s), {dur1:.2f} s "
    f"{[(round(a - t0, 2), round(b - t0, 2)) for a, b in s1][:6]}")
res(f"V2 (router: ready address without rules): {len(s2v)} span(s), {dur2:.2f} s "
    f"{[(round(a - t0, 2), round(b - t0, 2)) for a, b in s2v][:6]}")
u1 = pk["US1"]
res(f"US1 (packets that reached the way to SITE1 - behind the dead exit): {len(u1)} "
    f"{[(round(t - t0, 2), 'ttl', ttl) for t, ttl, _ in u1][:8]}")
by = {}
for _, ttl, _ in pk["US2"]:
    by[ttl] = by.get(ttl, 0) + 1
past = [(t, ttl) for t, ttl, _ in pk["US2"] if ttl == 62]
res(f"US2 (client UDP to SITE2) by TTL: {dict(sorted(by.items()))}; straight from the input (TTL 62): {len(past)} "
    f"{[round(t - t0, 2) for t, _ in past][:8]}{' …' if len(past) > 8 else ''}")
fw = pk["UFWD"]
inwin = [t for t, _, _ in fw if any(a <= t < b for a, b in s1)]
res(f"UFWD (sender's packets that reached the input): {len(fw)}, of them during V1: {len(inwin)}")
cl = []
try:
    for ln in open(f"{logs}/fast.log"):
        p = ln.split()
        if len(p) >= 2:
            try:
                ts = float(p[0])
            except ValueError:
                continue
            if t0 <= ts <= t1:
                cl.append((ts, p[1]))
except OSError:
    pass
leak = [t for t, v in cl if v == "LEAK"]
resets = sum(1 for _, v in cl if v == "RESET")
gaps, dead = [], None
for t, v in cl:
    if v == "DEAD":
        dead = t
    elif v == "ALIVE" and dead is not None:
        gaps.append((round(dead - t0, 1), round(t - dead, 1)))
        dead = None
if dead is not None:
    gaps.append((round(dead - t0, 1), "still"))
res(f"client: SITE1 answers (LEAK) {len(leak)}; breaks (at, s): {gaps[:8]}; new-client resets {resets}")

if u1 or leak:
    bad += 1
if s2v:
    bad += 1
if s1 or inwin:
    bad += 1
if kind == "new" and past:
    bad += 1
if kind == "move":
    # прямо из входа — только пока у входа прежние правила панели (устройство до 1.27.0): под ними пакет и идёт
    # «?» — процесс входа умирает (опрос не смог войти в его сеть), а сеть с прежними правилами ещё жива: последнее
    # известное значение (стенд части 3: пакеты остановки старого входа при переезде)
    def old_at(t):
        v = None
        for ts, d in states:
            if ts > t:
                break
            if d.get("old") in ("yes", "no"):
                v = d["old"]
            if int(d.get("in", "0") or 0) <= 0:
                v = None
        return v
    wrong = [t for t, _ in past if old_at(t) != "yes"]
    res(f"move: straight from the input while it had no rules of the old kind: {len(wrong)} "
        f"{[round(t - t0, 2) for t in wrong][:8]}")
    if wrong:
        bad += 1
res("PASS" if not bad else "FAIL")

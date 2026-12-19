"""Модель балансировки (#89): сутки жизни сервера, проход раз в 10 с, соединение до конца живёт на выходе, где открыто.
Расписание запросов клиентов одно и то же у всех вариантов; алгоритм — настоящий код (app/balance.py или его новая версия)."""
import math
import random
import sys

DT = 10.0
MB = 1_000_000 / 8


def schedule(seed, n=30, days=1.0, heavy=0.15):
    """[(время, клиент, вид, размер|длительность, предел Мбит/с)] по времени. Виды: web, video, call, load."""
    R = random.Random(seed)
    out = []
    for c in range(n):
        kind = R.random()
        lam = 1.0 if kind > heavy else 2.5                  # тяжёлый — роутер с несколькими устройствами
        mile = R.choice([30, 50, 100, 100, 200, 300])        # последняя миля клиента, Мбит/с
        evening = R.gauss(20.5, 2.0)
        t = R.uniform(0, 1800)
        while t < days * 86400:
            h = (t / 3600) % 24
            d = min(abs(h - evening), 24 - abs(h - evening))
            act = 0.12 + 0.9 * math.exp(-(d / 2.8) ** 2) + (0.25 if 9 <= h <= 18 else 0)
            t += R.expovariate(act * lam / 1500.0)           # сеанс: в пик раз в ~25 минут
            x = R.random()
            if x < 0.55:                                     # веб: 3–15 минут страниц
                end = t + R.uniform(180, 900)
                s = t
                while s < end:
                    out.append((s, c, "web", R.lognormvariate(14.3, 0.9), mile))   # ~2–4 МБ
                    s += R.expovariate(1 / 25.0)
            elif x < 0.85:                                   # видео: соединение меняется раз в ~4 минуты
                end, s = t + R.uniform(600, 5400), t
                q = R.choice([3, 5, 8, 8, 16])
                while s < end:
                    d1 = min(end - s, R.expovariate(1 / 240.0) + 30)
                    out.append((s, c, "video", d1, q))
                    s += d1
            elif x < 0.93:
                out.append((t, c, "call", R.uniform(300, 3000), 2.5))
            else:                                            # закачка одним соединением: 0,3–20 ГБ
                out.append((t, c, "load", min(2.5e10, R.lognormvariate(21.3, 1.1)), mile))
    out.sort()
    return out


def fair(flows, cap):
    """Поделить канал cap (байт/с) между соединениями поровну с пределом у каждого (водоналив)."""
    left, res = cap, {}
    todo = sorted(flows, key=lambda f: f[4])
    k = len(todo)
    for f in todo:
        r = min(f[4], left / k)
        res[id(f)] = r
        left -= r
        k -= 1
    return res


def run(bal, caps, sched, n=30, days=1.0, width=True, warm=0.0, restart=None, seen_new=False, limit=None, outage=None, win=None, unknown=(), cls=None):
    """caps — {выход: настоящая ширина Мбит/с}; width — известна ли она балансировке; limit — {выход: Мбит/с} (неверная ширина)."""
    ids = list(caps)
    w = limit or caps
    members = [{"id": i, "up": w[i] if width else None, "down": w[i] if width else None,
                **({"width": w[i]} if width else {})} for i in ids]
    for x in members:
        if x["id"] in unknown:
            x["up"] = x["down"] = None
            x.pop("width", None)
    allm = members
    clients = [f"c{i:02d}" for i in range(n)]
    cap = {i: caps[i] * MB for i in ids}
    flows, p, moves, log = [], 0, 0, []
    m = {"clog": 0, "avoid": 0, "hurt": 0, "want": 0.0, "got": 0.0, "bad_client_min": 0, "slow_load": 0.0, "loads": 0.0}
    last = None
    deltas, newd, opened = {}, {}, {}
    steps = int(days * 86400 / DT)
    for k in range(steps):
        now = 1_000_000 + k * DT
        bal.feed(deltas, now)
        if hasattr(bal, "feed_new"):
            bal.feed_new(newd, now)
        dead = {o[2] for o in outage or () if o[0] <= k * DT < o[1]}
        members = [x for x in allm if x["id"] not in dead]
        if restart is not None and k == int(restart * 3600 / DT):      # панель перезапущена: выходы отвечают по одному
            old, bal = bal, cls()
            if getattr(cls, "SAVE", False):
                bal.assign = old.home()
            if hasattr(bal, "exits"):
                bal.plan([], clients, now, set(ids))
                bal.plan(members[:1], clients, now, set(ids[1:]))
                bal.plan(members[:2], clients, now, set(ids[2:]))
            else:
                bal.plan(members[:1], clients, now)
            last = None
        plan = bal.plan(members, clients, now)
        for f in flows:
            if f[1] in dead:                # соединения упавшего выхода открываются заново на новом
                f[1] = plan[f[0]]
        mv = bal.last_move
        if mv and mv is not last:
            last = mv
            moves += 1
            log.append((k * DT / 3600, mv))
        t = k * DT
        while p < len(sched) and sched[p][0] < t + DT:
            _, c, kind, size, mile = sched[p]
            p += 1
            pk = clients[c]
            # [клиент, выход, вид, осталось (байт или с), предел байт/с, когда открыто]
            flows.append([pk, plan[pk], kind, size, mile * MB, t])
            opened[pk] = opened.get(pk, 0) + (12 if kind == "web" else 1)
        deltas, newd = {}, {}
        sat, free = [], []
        if hasattr(bal, "feed_count"):
            bal.feed_count(opened, now)
            opened = {}
        by = {i: [] for i in ids}
        for f in flows:
            by[f[1]].append(f)
        done = False
        hurt = set()
        for i in ids:
            fl = by[i]
            if not fl:
                free.append(i)
                continue
            want = sum(min(f[4], f[3] / DT) if f[2] in ("web", "load") else f[4] for f in fl)
            r = fair(fl, cap[i])
            used = sum(r.values())
            if want > cap[i] * 1.02:
                sat.append(i)
                big = max((min(f[4], f[3] / DT) for f in fl if f[2] == "load"), default=0)
                m["one"] = m.get("one", 0) + (want - big <= cap[i] * 1.02)
                m["sat"] = m.get("sat", 0) + 1
            elif want < cap[i] * 0.6:
                free.append(i)
            for f in fl:
                x = r[id(f)]
                if f[2] in ("web", "load"):
                    b = min(f[3], x * DT)
                    f[3] -= b
                else:
                    b = x * DT
                    m["want"] += f[4] * DT
                    m["got"] += b
                    if x < 0.85 * f[4]:
                        hurt.add(f[0])
                    f[3] -= DT
                d = deltas.setdefault((i, f[0]), [0, 0])
                d[0] += b * 0.06
                d[1] += b
                if (t - f[5] < 60) if not getattr(bal, "ORACLE", False) else (f[3] < 600 if f[2] in ("video", "call") else f[3] / max(x, 1) < 600):
                    e = newd.setdefault((i, f[0]), [0, 0])
                    e[0] += b * 0.06
                    e[1] += b
                if f[3] <= 0:
                    done = True
        if done:
            flows = [f for f in flows if f[3] > 0]
        if win and not win[0] <= t < win[1]:
            continue
        if sat:
            m["clog"] += DT / 60
            if free:
                m["avoid"] += DT / 60
        m["bad_client_min"] += len(hurt) * DT / 60
    m["moves"] = moves
    m["log"] = log
    return m

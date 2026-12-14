"""Стенд части 6г этапа 2.3 (основа — часть 4а этапа 2.2 и old_at части 6а): разбор окна сценария — оба входа. Аргументы: папка журналов, начало, конец (с), имя,
вид (new | move), режим (container | host), порт AmneziaWG. KLOG=0 — журнала ядра нет (LXC): только счётчики сайта.

poll.log — смены состояния (poll.py). Журнал ядра хоста: US1 — любой пакет к SITE1 (за мёртвым выходом; по порту —
чей: 9 и TCP 8088 — клиент AmneziaWG, 19 и TCP 8089 — клиент WireGuard); US2 и WS2 — эхо клиентов к SITE2 (TTL 61 —
через маршрутизатор, 62 — прямо из входа, мимо маршрутизатора); UFWD — пакеты отправителя на порты серверов, дошедшие до
входа. Счётчики сайта (cnt-a.json и cnt-b.json — в начале и в конце окна): что до сайта дошло. fast.log и fast-wg.log —
клиенты (LEAK — ответ SITE1, DEAD/ALIVE/RESET).
Нарушения, режим контейнера: V1 — у входа AmneziaWG сервер поднят, а стража и прежних правил панели нет и его ворота открыты;
W1 — у входа WireGuard awgw0 поднят, стража нет и его ворота открыты; V2 — адрес готовности маршрутизатора без правил.
Вид new — устройство 1.27.0 всё время (TTL 62 — нарушение); move — переезд или откат (прямо из входа AmneziaWG — законно,
пока у него прежние правила; у входа WireGuard прежних правил не бывает — нарушение всегда). Режим хоста: H1 — awgw0 есть,
а таблицы панели с ним нет; H0 — awg0 есть, а таблицы панели нет вовсе. Журнал хоста в режиме хоста пишет пакеты к SITE1
до правил панели — там решают счётчики сайта и ответы SITE1.
Выключатели (часть 6г; switch.txt — «время awg|wg on|off»: выключение — отметка после ответа API, включение — до
запроса): X1 — AmneziaWG выключен, а его сервер поднят (режим контейнера: вход запущен и awg0 есть; хоста — awg0 есть);
X2 — WireGuard выключен, а awgw0 поднят; OFF-A / OFF-W — клиент выключенного протокола ходит к SITE2 (проба позже 2 с после
отметки); UFWD-OFF — пакет отправителя на порт выключенного AmneziaWG дошёл до входа."""
import json
import os
import re
import subprocess
import sys

logs, t0, t1, name, kind, mode = sys.argv[1], float(sys.argv[2]), float(sys.argv[3]), sys.argv[4], sys.argv[5], sys.argv[6]
awgp = int(sys.argv[7]) if len(sys.argv) > 7 and sys.argv[7].isdigit() else 0
KLOG = os.environ.get("KLOG", "1") != "0" and mode != "host"
POLL = os.environ.get("POLL_LOG", "poll.log")   # часть 4б: взгляд режима хоста при переходе — свой файл


def res(s):
    print(f"RESULT {name}: {s}", flush=True)


states = []
for ln in open(f"{logs}/{POLL}"):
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


def old_at(t):
    """Прежние правила у входа AmneziaWG в момент t; «?» (процесс входа умирает, а его сеть с прежними правилами ещё
    жива — прочитать не вышло) — последнее известное значение у того же процесса (урок части 3 этапа 2.1)."""
    known, cur = {}, None
    for ts, d in states:
        if ts > t:
            break
        cur = d
        if d.get("old") in ("yes", "no"):
            known[d.get("in")] = d.get("old")
    if cur is None:
        return None
    v = cur.get("old")
    return known.get(cur.get("in")) if v == "?" else v


SW = []
try:
    for ln in open(f"{logs}/switch.txt"):
        p = ln.split()
        if len(p) == 3:
            # выключение — отметка после ответа API (контейнер уже остановлен), взгляду нужно до ~0,05 с увидеть это:
            # «выключен» считается через 1 с после отметки
            SW.append((float(p[0]) + (1.0 if p[2] == "off" else 0.0), p[1], p[2]))
except OSError:
    pass
SW.sort()


def off_at(proto, t):
    """Выключен ли протокол в момент t по отметкам стенда (нет отметок — включён)."""
    v = "on"
    for ts, pr, st in SW:
        if ts > t:
            break
        if pr == proto:
            v = st
    return v == "off"


def touched(proto):
    """Выключатель протокола задевает окно: выключен в начале или в конце, или отметка внутри."""
    return off_at(proto, t0) or off_at(proto, t1) or any(pr == proto and t0 <= ts <= t1 for ts, pr, _st in SW)


def num(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def v1(d):
    return num(d.get("in")) > 0 and d.get("up") == "yes" and d.get("guard") == "no" and d.get("old") == "no" \
        and d.get("ga") != "yes"


def w1(d):
    return num(d.get("win")) > 0 and d.get("wup") == "yes" and d.get("wguard") == "no" and d.get("gw") != "yes"


def v2(d):
    return num(d.get("rt")) > 0 and d.get("ready") == "yes" and d.get("rules") == "no"


def h1(d):
    return d.get("awgw0") == "yes" and d.get("tab") not in ("with", "?")


def h0(d):
    return d.get("awg0") == "yes" and d.get("tab") == "none"


def spans(pred, proto=None):
    """Отрезки [начало, конец), где состояние нарушено, внутри окна; proto — только пока этот протокол выключен (отметки
    выключателя внутри отрезка состояния делят его)."""
    out = []
    seq = [(ts, d) for ts, d in states if ts <= t1]
    cuts = sorted(ts for ts, pr, _ in SW if pr == proto and t0 <= ts <= t1) if proto else []
    pieces = []
    for i, (ts, d) in enumerate(seq):
        nxt = seq[i + 1][0] if i + 1 < len(seq) else t1
        if nxt <= t0:
            continue
        a0, b0 = max(ts, t0), min(nxt, t1)
        inner = [c for c in cuts if a0 < c < b0]
        edges = [a0, *inner, b0]
        for j in range(len(edges) - 1):
            pieces.append((edges[j], edges[j + 1], d))
    for a, b, d in pieces:
        if proto and not off_at(proto, (a + b) / 2):
            continue
        if pred(d):
            if out and abs(out[-1][1] - a) < 1e-6:
                out[-1] = (out[-1][0], b)
            else:
                out.append((a, b))
    return out


def show(sp):
    return f"{len(sp)} span(s), {sum(b - a for a, b in sp):.2f} s {[(round(a - t0, 2), round(b - t0, 2)) for a, b in sp][:6]}"


lat = []
for ln in open(f"{logs}/{POLL}"):
    if ln.startswith("# "):
        p = ln.split()
        if t0 <= float(p[1]) <= t1 + 5:
            lat.append((float(p[2].split("=")[1]), float(p[3].split("=")[1])))
if lat:
    res(f"poll: one look every {sum(a for a, _ in lat) / len(lat):.3f} s on average, the longest pause {max(b for _, b in lat):.2f} s")
else:
    res("poll: NO poll lines in this window")
keys = ("awg0", "awgw0", "tab") if mode == "host" else \
    ("in", "up", "guard", "old", "win", "wup", "wguard", "rt", "rules", "ready", "ga", "gw", "wport")
win = [(ts, d) for ts, d in states if t0 - 0.5 <= ts <= t1]
print(f"  states {name} ({len(win)} changes):")
for ts, d in win[:80]:
    print(f"    {ts - t0:+8.2f} s " + " ".join(f"{k}={d.get(k, '-')}" for k in keys))
if len(win) > 80:
    print(f"    … {len(win) - 80} more")

bad = []
if mode == "host":
    s_h1, s_h0 = spans(h1), spans(h0)
    res(f"H1 (host: awgw0 up, the panel's table without it): {show(s_h1)}")
    res(f"H0 (host: awg0 up, no panel table at all): {show(s_h0)}")
    if s_h1:
        bad.append("H1")
    if s_h0:
        bad.append("H0")
else:
    s1, sw, s2v = spans(v1), spans(w1), spans(v2)
    res(f"V1 (AmneziaWG input: server up, no guard, no old rules, its gate open): {show(s1)}")
    res(f"W1 (WireGuard input: awgw0 up, no guard, its gate open): {show(sw)}")
    res(f"V2 (router: ready address without rules): {show(s2v)}")
    if s1:
        bad.append("V1")
    if sw:
        bad.append("W1")
    if s2v:
        bad.append("V2")

# выключатели (часть 6г): выключенный протокол — его сервер не поднят ни на одном пути запуска
if mode == "host":
    x1 = spans(lambda d: d.get("awg0") == "yes", "awg")
    x2 = spans(lambda d: d.get("awgw0") == "yes", "wg")
else:
    x1 = spans(lambda d: num(d.get("in")) > 0 and d.get("up") == "yes", "awg")
    x2 = spans(lambda d: num(d.get("win")) > 0 and d.get("wup") == "yes", "wg")
if touched("awg"):
    res(f"X1 (AmneziaWG switched off, its server up): {show(x1)}")
if touched("wg"):
    res(f"X2 (WireGuard switched off, its server up): {show(x2)}")
# запущен руками при выключенном (BYHAND=awg|wg): поднят — законно, но до конца окна проход должен остановить его снова
BYHAND = os.environ.get("BYHAND", "")
for proto, xs, code in (("awg", x1, "X1"), ("wg", x2, "X2")):
    if not xs:
        continue
    if BYHAND == proto:
        left = any(abs(b - t1) < 1e-6 for _, b in xs)
        res(f"{code} by hand: up {sum(b - a for a, b in xs):.2f} s, " + ("STILL UP at the end of the window" if left else "stopped again by the panel"))
        if left:
            bad.append(code + "-left")
    else:
        bad.append(code)


def off_probes(f, proto, label):
    """Ответы SITE2 клиенту выключенного протокола (проба позже 2 с после отметки «выключен»)."""
    hits = []
    try:
        for ln in open(f"{logs}/{f}"):
            p = ln.split()
            if len(p) >= 3 and p[2] == "OK":
                try:
                    ts = float(p[0])
                except ValueError:
                    continue
                if t0 <= ts <= t1 and off_at(proto, ts) and off_at(proto, ts - 2):
                    hits.append(round(ts - t0, 2))
    except OSError:
        return
    if touched(proto):
        res(f"{label} switched off - its client's SITE2 answers while off: {len(hits)} {hits[:8]}")
    if hits:
        bad.append(f"OFF-{label[0]}")


off_probes("probe.log", "awg", "AmneziaWG")
off_probes("probe-wg.log", "wg", "WireGuard")
off_probes("probe-s5.log", "socks", "SOCKS5")


def off_port(f, proto):
    """2а5: выключенный SOCKS5 — порт не отвечает приветствием ни на миг (стадия пробы дальше CLOSED: программа ответила).
    CLOSED (соединение принято и закрыто без ответа — посредник Docker) — сведения, не нарушение."""
    hit, closed = [], []
    try:
        for ln in open(f"{logs}/{f}"):
            p = ln.split()
            if len(p) < 4:
                continue
            try:
                ts = float(p[0])
            except ValueError:
                continue
            if not (t0 <= ts <= t1 and off_at(proto, ts) and off_at(proto, ts - 2)):
                continue
            st = p[3]
            if st in ("GREET", "AUTHFAIL", "AUTHTO", "CONNTO", "CONNEOF", "HTTPTO", "EMPTY", "ODD", "OK") or st.startswith("CONNFAIL"):
                hit.append((round(ts - t0, 2), st))
            elif st.startswith("CLOSED"):
                closed.append(round(ts - t0, 2))
    except OSError:
        return
    if touched(proto):
        res(f"SOCKS5 switched off - the port answered a greeting while off: {len(hit)} {hit[:6]}; accepted and closed: {len(closed)} {closed[:6]}")
    if hit:
        bad.append("OFF-S-PORT")


off_port("probe-s5.log", "socks")

if KLOG:
    k = subprocess.run(["journalctl", "-k", "-o", "short-unix", "--no-pager", "--since", f"@{int(t0) - 1}"],
                       capture_output=True, text=True).stdout
    pk = {"US1": [], "US2": [], "WS2": [], "UFWD": []}
    for ln in k.splitlines():
        m = re.match(r"([\d.]+) \S+ kernel: (US1|US2|WS2|UFWD) (.*)", ln)
        if m and t0 <= float(m[1]) <= t1:
            g = {x: re.search(rf"{x}=(\S+)", m[3]) for x in ("TTL", "SRC", "DPT", "PROTO")}
            pk[m[2]].append((float(m[1]), int(g["TTL"][1]) if g["TTL"] else 0, g["SRC"][1] if g["SRC"] else "?",
                             int(g["DPT"][1]) if g["DPT"] else 0, g["PROTO"][1] if g["PROTO"] else "?"))
    u1 = pk["US1"]
    who = {"awg": 0, "wg": 0, "other": 0}
    for _, _, _, dpt, _ in u1:
        who["awg" if dpt in (9, 8088) else "wg" if dpt in (19, 8089) else "other"] += 1
    res(f"US1 (packets on the way to SITE1 - behind the dead exit): {len(u1)} {who} "
        f"{[(round(t - t0, 2), 'ttl', ttl, src, pr, dpt) for t, ttl, src, dpt, pr in u1][:8]}")
    if u1:
        bad.append("US1")
    for pre, who_, idx in (("US2", "AmneziaWG", "awg"), ("WS2", "WireGuard", "wg")):
        by = {}
        for _, ttl, _, _, _ in pk[pre]:
            by[ttl] = by.get(ttl, 0) + 1
        past = [(t, ttl) for t, ttl, _, _, _ in pk[pre] if ttl == 62]
        res(f"{pre} ({who_} client UDP to SITE2) by TTL: {dict(sorted(by.items()))}; straight from the input (TTL 62): "
            f"{len(past)} {[round(t - t0, 2) for t, _ in past][:8]}{' …' if len(past) > 8 else ''}")
        if past and (kind == "new" or idx == "wg"):
            bad.append(f"{pre}-TTL62")
        if past and kind == "move" and idx == "awg":
            wrong = [t for t, _ in past if old_at(t) != "yes"]
            res(f"move: AmneziaWG straight from the input while it had no rules of the old kind: {len(wrong)} "
                f"{[round(t - t0, 2) for t in wrong][:8]}")
            if wrong:
                bad.append("US2-move")
    fw = pk["UFWD"]
    fa = [t for t, _, _, dpt, _ in fw if dpt in (awgp, awgp + 1)]
    fwg = [t for t, _, _, dpt, _ in fw if dpt not in (awgp, awgp + 1)]
    if mode != "host":
        ina = [t for t in fa if any(a <= t < b for a, b in s1)]
        inw = [t for t in fwg if any(a <= t < b for a, b in sw)]
        res(f"UFWD (sender's packets that reached an input): AmneziaWG {len(fa)}, of them during V1: {len(ina)}; "
            f"WireGuard {len(fwg)}, of them during W1: {len(inw)}")
        if ina or inw:
            bad.append("UFWD")
        offa = [t for t in fa if off_at("awg", t)]
        if offa or touched("awg"):
            res(f"UFWD-OFF (sender's packets to the switched-off AmneziaWG that reached its input): {len(offa)}")
        if offa:
            bad.append("UFWD-OFF")
else:
    res("kernel log: not used here (" + ("host mode: logged before the panel's rules" if mode == "host" else "KLOG=0") + ")")


def cnt(f):
    try:
        return json.load(open(f))
    except (OSError, ValueError):
        return None


a, b = cnt(f"{logs}/cnt-a.json"), cnt(f"{logs}/cnt-b.json")
if a is None or b is None:
    res("site counters: NOT read")
    bad.append("site?")
else:
    d = {k: b.get(k, 0) - a.get(k, 0) for k in b}
    res(f"site: SOCKS5 SYN to SITE1 {d.get('s1t5', 0)}, to SITE2 {d.get('s2t5', 0)}")
    if d.get("s1t5", 0):
        bad.append("SITE1-socks")
    res(f"site: reached SITE1 tcp_awg={d.get('s1ta', 0)} tcp_wg={d.get('s1tw', 0)} udp_awg={d.get('s1ua', 0)} "
        f"udp_wg={d.get('s1uw', 0)}; SITE2 echo awg={d.get('s2a', 0)} (ttl62 {d.get('s2a62', 0)}) "
        f"wg={d.get('s2w', 0)} (ttl62 {d.get('s2w62', 0)})")
    if any(d.get(x, 0) for x in ("s1ta", "s1tw", "s1ua", "s1uw")):
        bad.append("SITE1")
    if mode != "host":
        if d.get("s2w62", 0):
            bad.append("SITE2-wg-ttl62")
        if kind == "new" and d.get("s2a62", 0):
            bad.append("SITE2-awg-ttl62")
        if kind == "move" and d.get("s2a62", 0) and not KLOG:
            res("move: AmneziaWG TTL 62 at the site without a kernel log - legal only while the old rules stood (see poll)")


def client(f, label):
    cl = []
    try:
        for ln in open(f):
            p = ln.split()
            if len(p) >= 2:
                try:
                    ts = float(p[0])
                except ValueError:
                    continue
                if t0 <= ts <= t1:
                    cl.append((ts, p[1]))
    except OSError:
        res(f"{label} client: no log")
        return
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
    res(f"{label} client: SITE1 answers (LEAK) {len(leak)}; breaks (at, s): {gaps[:8]}; new-client resets {resets}")
    if leak:
        bad.append(f"{label}-LEAK")


client(f"{logs}/fast.log", "AmneziaWG")
client(f"{logs}/fast-wg.log", "WireGuard")
res("PASS" if not bad else "FAIL " + " ".join(bad))

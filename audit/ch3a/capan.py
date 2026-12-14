"""ВРЕМЕННЫЙ стенд проверки Ч, часть 3а (Н36): разбор записи caps.py — каждое соединение к порту SOCKS5: SYN (повторы),
каждый кусок данных клиента (приветствие, логин, запрос, HTTP) — через сколько ответил сервер, повторы данных клиента и сервера,
FIN/RST. Медленное (ответ дольше порога), без ответа, с повтором SYN или данных — строкой с начальным номером SYN клиента
(isn — им соединение у клиента сопоставляется с соединением на сервере) и с пакетами по порядку (адресов нет).
    capan.py <файл> <метка> [--since T] [--until T] [--thr 0.5] [--skip-peers 192.0.2.,2001:db8,127.]"""
import argparse
import time

ap = argparse.ArgumentParser()
ap.add_argument("file")
ap.add_argument("label")
ap.add_argument("--since", type=float, default=0)
ap.add_argument("--until", type=float, default=1e12)
ap.add_argument("--thr", type=float, default=0.5)
ap.add_argument("--skip-peers", default="")
ap.add_argument("--max", type=int, default=40)
a = ap.parse_args()
skip = tuple(x for x in a.skip_peers.split(",") if x)


def hm(t):
    return time.strftime("%H:%M:%S", time.gmtime(t)) + f".{int(t % 1 * 1000):03d}"


flows = {}
order = []
for ln in open(a.file, errors="replace"):
    p = ln.split()
    if len(p) < 9:
        continue
    try:
        t, d, peer, pp, fl, seq, ack, ln_, win = float(p[0]), p[1], p[2], int(p[3]), int(p[4], 16), int(p[5]), int(p[6]), int(p[7]), int(p[8])
        lp = p[9] if len(p) > 9 else "-"
    except ValueError:
        continue
    if skip and peer.startswith(skip):
        continue
    key = (peer, pp, lp)
    syn = fl & 0x02 and not fl & 0x10 and d == "c2s"
    f = flows.get(key)
    if f is None or (syn and f["isn"] is not None and seq != f["isn"] and t - f["last"] > 1):
        f = {"key": key, "t0": t, "isn": None, "syn": 0, "synack": 0, "pk": [], "last": t}
        flows[key] = f
        order.append(f)
    f["last"] = t
    if syn:
        f["syn"] += 1
        if f["isn"] is None:
            f["isn"] = seq
    if d == "s2c" and fl & 0x12 == 0x12:
        f["synack"] += 1
    f["pk"].append((t, d, fl, seq, ack, ln_, win))

sel = [f for f in order if a.since <= f["t0"] <= a.until and f["isn"] is not None]
lat, slow, nor, rsyn, rdat, rst = [], [], [], [], [], []
for f in sel:
    cseen, sseen = set(), set()
    waits = []          # (время данных клиента, через сколько данные сервера или None)
    cret = sret = 0
    pend = None
    for t, d, fl, seq, ack, ln_, win in f["pk"]:
        if ln_ > 0 and d == "c2s":
            if seq in cseen:
                cret += 1
                continue
            cseen.add(seq)
            if pend is None:
                pend = t
        elif ln_ > 0 and d == "s2c":
            if seq in sseen:
                sret += 1
                continue
            sseen.add(seq)
            if pend is not None:
                waits.append((pend, t - pend))
                pend = None
    if pend is not None:
        waits.append((pend, None))
    f["waits"], f["cret"], f["sret"] = waits, cret, sret
    f["rst"] = sum(1 for x in f["pk"] if x[2] & 0x04)
    if waits and waits[0][1] is not None:
        lat.append(waits[0][1] * 1000)
    w = [x[1] for x in waits if x[1] is not None]
    if w and max(w) > a.thr:
        slow.append(f)
    if waits and waits[0][1] is None:
        nor.append(f)
    if f["syn"] > 1:
        rsyn.append(f)
    if cret or sret:
        rdat.append(f)
lat.sort()


def pct(q):
    return round(lat[min(len(lat) - 1, int(len(lat) * q))]) if lat else 0


for lp_ in sorted({f["key"][2] for f in sel}):
    fs = [f for f in sel if f["key"][2] == lp_]
    print(f"RESULT cap {a.label}: port {lp_}: connections {len(fs)}, slow {sum(1 for f in slow if f['key'][2] == lp_)}, "
          f"first data never answered {sum(1 for f in nor if f['key'][2] == lp_)}", flush=True)
print(f"RESULT cap {a.label}: connections {len(sel)}; first answer (greeting) ms: median {pct(0.5)}, p99 {pct(0.99)}, "
      f"max {round(lat[-1]) if lat else 0}; an answer slower than {a.thr}s: {len(slow)}; the first data never answered: "
      f"{len(nor)}; SYN sent again: {len(rsyn)}; data sent again: {len(rdat)}", flush=True)
bad = sorted({id(f): f for f in slow + nor + rsyn + rdat}.values(), key=lambda f: f["t0"])
for f in bad[:a.max]:
    w = ", ".join("none" if x[1] is None else f"{x[1] * 1000:.0f}" for x in f["waits"])
    tl = " ".join(f"{(t - f['t0']) * 1000:.0f}:{'>' if d == 'c2s' else '<'}{fl:02x}/{ln_}" for t, d, fl, seq, ack, ln_, win in f["pk"][:40])
    print(f"RESULT cap {a.label}: {hm(f['t0'])} isn={f['isn']} sport={f['key'][2]} port={f['key'][1]} syn={f['syn']} synack={f['synack']} "
          f"answers ms [{w}] client again {f['cret']} server again {f['sret']} rst {f['rst']} | {tl}", flush=True)

"""Стенд этапа 3.1, часть 6в (две панели): разбор ответов API и счётчиков сайта.
    tw.py bview                     < GET /api/state панели B  → клиенты, которым сервер звонит сам: куда вписано, куда звонит, когда дозвонился
    tw.py aview <id> …              < GET /api/state панели A  → здоровье выходов: состояние, возраст рукопожатия, откуда звонит сервер
    tw.py events <слово> …          < GET /api/state           → последние события, где есть одно из слов
    tw.py cnt <S7> <S8> <S9> <S11>  < nft -j list table inet twcnt → «S7=b:px:past … S10=n»
    tw.py win "<было>" "<стало>" "<что можно>"   → итог окна: у каждого сайта, кто пришёл; FAIL, если пришёл тот, кому нельзя
       что можно: «S7=b S8=px S9=b,past S11=b,px S10=none» (b — адрес B, px — выход B, past — мимо обратного выхода)"""
import json
import sys
import time

SITES = ("S7", "S8", "S9", "S11")
KINDS = ("b", "px", "past")


def load():
    try:
        return json.load(sys.stdin)
    except ValueError:
        return {}


def bview():
    d, out = load(), []
    for c in d.get("clients") or []:
        v = c.get("dial")
        if not v:
            continue
        called = v.get("called")
        age = f"{time.time() - called:.0f}s ago" if isinstance(called, (int, float)) and called > 1e9 else str(called)
        out.append(f"{c.get('name')}: to={v.get('to')} at={v.get('at')} called={age} live={(c.get('live') or {}).get('endpoint')}")
    print("; ".join(out) or "no clients the server calls" + (f" ({d.get('_err')})" if d.get("_err") else ""))


def aview(ids):
    d, out = load(), []
    for u in d.get("upstreams") or []:
        if u.get("id") not in ids:
            continue
        h = u.get("health") or {}
        age = h.get("handshake_age")
        out.append(f"{u.get('name')}: state={h.get('state')} healthy={h.get('healthy')} "
                   f"handshake={'%.0fs' % age if isinstance(age, (int, float)) else age} from={h.get('endpoint')} iface={u.get('iface')}")
    print("; ".join(out) or f"no such exits ({d.get('_err', '')})")


def events(words):
    d = load()
    got = [json.dumps(e, ensure_ascii=False, default=str)[:220] for e in d.get("events") or []
           if any(w in json.dumps(e, default=str) for w in words)]
    print(" | ".join(got[:6]) or "none")


def cnt(addrs):
    d = load()
    c = [e["counter"]["packets"] for x in d.get("nftables", []) for e in (x.get("rule", {}).get("expr") or []) if "counter" in e]
    c += [0] * (13 - len(c))
    parts = [f"{s}={c[3 * i]}:{c[3 * i + 1]}:{c[3 * i + 2]}" for i, s in enumerate(SITES)]
    print(" ".join(parts + [f"S10={c[12]}"]))


def parse(s):
    out = {}
    for p in s.split():
        k, v = p.split("=")
        out[k] = [int(x) for x in v.split(":")]
    return out


def win(was, now, allowed):
    a, b = parse(was), parse(now)
    ok = {}
    for p in allowed.split():
        k, v = p.split("=")
        ok[k] = set() if v == "none" else set(v.split(","))
    bad, seen = [], []
    for s in SITES:
        d = [y - x for x, y in zip(a.get(s, [0, 0, 0]), b.get(s, [0, 0, 0]))]
        seen.append(f"{s}:" + ",".join(f"{k}={n}" for k, n in zip(KINDS, d) if n) if any(d) else f"{s}:-")
        bad += [f"{s}:{k}={n}" for k, n in zip(KINDS, d) if n and k not in ok.get(s, set())]
    n10 = b.get("S10", [0])[0] - a.get("S10", [0])[0]
    seen.append(f"S10:{n10 or '-'}")
    if n10:
        bad.append(f"S10={n10}")
    print(("PASS " if not bad else "FAIL TW-WHO " + " ".join(bad) + " | ") + "the sites saw " + " ".join(seen))


if __name__ == "__main__":
    cmd, args = sys.argv[1], sys.argv[2:]
    {"bview": lambda: bview(), "aview": lambda: aview(set(args)), "events": lambda: events(args),
     "cnt": lambda: cnt(args), "win": lambda: win(*args)}[cmd]()

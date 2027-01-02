"""Модель части 1а: случайные настройки -> настоящий Engine (политики, балансировка) -> настоящий набор правил в ядре -> пакеты.
Сверка трёх: ядро, моё понимание (expect — написано по README и словам окон, не по routes.py) и «Проверка маршрута» (Engine.trace).
unshare -n python3 -I model.py <код> router|host <состояний> <зерно> [поломка]"""
import copy, ipaddress, os, random, re, socket, struct, sys, tempfile, collections, time
os.environ.update(DATA_DIR=tempfile.mkdtemp(), DRY_RUN="1", PANEL_PASSWORD="x")
CODE, MODE, N, SEED = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
BREAK = sys.argv[5] if len(sys.argv) > 5 else ""
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), CODE, CODE + "/tests"]
import netlab as L
import test_v127_s31b as T
from app import config, nftgen, protos, routernet, system, checks
from app.engine import routes as R
import logging; logging.disable(logging.CRITICAL)
host = MODE == "host"
rnd = random.Random(SEED)
NETS = T.NETS
CL = {"a5": "10.8.1.5", "a6": "10.8.1.6", "w5": "10.8.2.5", "w6": "10.8.2.6", "s5": "10.8.3.5", "a9": "10.8.1.99", "w9": "10.8.2.99", "s9": "10.8.3.99"}
PR = {"a": "awg", "w": "wg", "s": "socks"}
KNOWN = ("a5", "a6", "w5", "w6", "s5")
E = 5
L.lo_up()
for k, v in (("net.ipv4.ip_forward", 1), ("net.ipv4.conf.all.src_valid_mark", 1), ("net.ipv4.conf.all.rp_filter", 2), ("net.ipv4.conf.default.rp_filter", 2),
             ("net.netfilter.nf_conntrack_tcp_timeout_syn_sent", 1), ("net.netfilter.nf_conntrack_tcp_timeout_close", 1), ("net.netfilter.nf_conntrack_udp_timeout", 1),
             ("net.netfilter.nf_conntrack_icmp_timeout", 1), ("net.ipv4.icmp_ratelimit", 0), ("net.ipv4.icmp_msgs_per_sec", 1000000), ("net.ipv4.icmp_msgs_burst", 1000000)):
    try: L.sysctl(k, v)
    except OSError: pass
wan = L.Tun("eth0", 1500, "192.0.2.10/24")
IF = {"awg": "awg0", "wg": config.WG_IFACE, "socks": config.SOCKS_IFACE} if host else dict.fromkeys(NETS, "link0")
tin = {}
for p, i in IF.items():
    if i not in tin: tin[i] = L.Tun(i, 1500, (NETS[p][:-4] + "1/24") if host else "10.250.0.2/28")
ex = {n: L.Tun(f"awgr{n}", 1420, f"169.254.200.{n}/32") for n in range(1, E + 1)}
L.route("0.0.0.0/0", "eth0")
if not host:
    for n in NETS.values(): L.route(n, "link0")
for n in ex:
    L.route("0.0.0.0/0", None, 2000 + n, 7, 4096); L.route("0.0.0.0/0", f"awgr{n}", 2000 + n); L.rule(0x2000 + n, 2000 + n, 20000 + n)

class Tgt:
    exists, pid, started, name, conf_path, wg_files, socks_files, off = True, 1, "x", "n", "c", None, None, {}
    def __init__(self):
        self.kind, self.iface, self.key = MODE, IF["awg"], MODE
        self.wg_net, self.socks_net, self.wg, self.socks = NETS["wg"], NETS["socks"], None, None
        self.link = routernet.layout("10.250.0.0/28")
        self.server = self
    def client_net(self): return NETS["awg"]
    def ns(self, *a, **k): raise RuntimeError("ns")
    def is_up(self): return True
tgt = Tgt()
system.awg_is_off = lambda t: False
system._client_net = lambda t: NETS["awg"]
orig_groups = system.client_groups

STATES = ("up", "up", "up", "down", "connecting", "unknown", "off", "over")
SITES = ["203.0.113.7", "203.0.113.200", "198.18.5.5", "8.8.8.8", "77.88.8.8", "5.6.7.8"]
POOL = [["203.0.113.0/24"], ["203.0.113.0/25", "8.8.0.0/16"], ["203.0.113.128/25"], ["198.18.0.0/15", "77.88.8.8/32"], ["0.0.0.0/1"], []]

def rand_state():
    ups, health, used = [], {}, {}
    ids = [f"u{n}" for n in range(1, E + 1)]
    for n in range(1, E + 1):
        s = rnd.choice(STATES)
        u = {"id": f"u{n}", "num": n, "name": f"x{n}", "enabled": s != "off", "config": f"c{n}", "fallback": rnd.choice(["direct", "block", *("up:" + x for x in ids if x != f"u{n}")])}
        if s == "over":
            u.update(quota=100, quota_action=rnd.choice(["notify", "direct", "block", *("up:" + x for x in ids if x != f"u{n}")]))
            used[u["id"]] = rnd.choice([99, 100, 500])
        if s in ("up", "over"): health[u["id"]] = {"healthy": True, "state": "up"}
        elif s == "down": health[u["id"]] = {"healthy": False, "state": rnd.choice(["stale", "no_handshake", "error"])}
        elif s == "connecting": health[u["id"]] = {"healthy": False, "state": "connecting"}
        ups.append(u)
    for u in ups:               # круг резервов панель не сохраняет
        if checks.fallback_loops({"upstreams": ups}, u["id"], u["fallback"]): u["fallback"] = "block"
    outs = ["direct", "block", *("up:" + x for x in ids)]
    lists = {f"n{i}": rnd.choice(POOL) for i in range(4)}
    rused = {}
    def rules(k, own=False):
        out = []
        for j in range(rnd.randint(0, k)):
            dom = rnd.random() < .25
            r = {"id": f"r{len(rused)}", "lists": rnd.sample(["d1", "d2"] if dom else list(lists), rnd.choice([1, 1, 2])), "outbound": rnd.choice(outs), "enabled": rnd.random() < .85, "comment": ""}
            rused[r["id"]] = 0
            if not own and rnd.random() < .4: r["protos"] = rnd.sample(["awg", "wg", "socks"], rnd.choice([1, 2]))
            if rnd.random() < .2: r.update(balance=(b := rnd.sample(ids, rnd.randint(1, 3))), balance_fb=rnd.choice(outs), outbound="up:" + b[0])
            if rnd.random() < .2: r.update(quota=100, quota_action=rnd.choice(["notify", *outs])); rused[r["id"]] = rnd.choice([0, 100, 200])
            if rnd.random() < .1: r["rate_down"] = 1000
            out.append(r)
        return out
    def dflt():
        if rnd.random() < .3: return rnd.choice(outs), {"on": True, "skip": rnd.sample(ids, rnd.randint(0, 4))}
        return rnd.choice(outs), None
    clients = {}
    for k in KNOWN:
        x = rnd.random()
        c = {}
        if x < .5: c["outbound"] = rnd.choice(outs)
        elif x < .65: b = rnd.sample(ids, rnd.randint(1, 3)); c.update(balance=b, balance_fb=rnd.choice(outs), outbound="up:" + b[0])
        if rnd.random() < .35: c.update(rules_mode="custom", rules=rules(3, True)); c.setdefault("outbound", "inherit")
        if c: clients[k] = c
    d, b = dflt()
    st = T.state(d, rules=rules(5), clients=clients, bal=b, wg=dflt() if rnd.random() < .5 else None, socks=dflt() if rnd.random() < .5 else None)
    st["upstreams"], st["settings"]["panel_dns"] = ups, False
    st["lists"] = [{"id": x, "kind": "domains"} for x in ("d1", "d2")] + [{"id": x, "kind": "manual"} for x in lists]
    if rnd.random() < .3: st["routing"]["strict"] = True
    return st, health, used, rused, lists

# ------------------------------------------------ моё понимание правил
def expect(st, health, used, rused, lists, k, ip, sniff):
    """-> (множество допустимых исходов, «домены решают»): 'D' | 'B' | номер выхода. Исход балансировки — любой рабочий."""
    ups = {u["id"]: u for u in st["upstreams"]}
    a = ipaddress.ip_address(ip)
    proto = PR[k[0]]
    def alive(i):
        u = ups[i]
        return u["enabled"] and health.get(i, {}).get("healthy") and not (u.get("quota") and used.get(i, 0) >= u["quota"] and u.get("quota_action", "notify") != "notify")
    def pending(i): return ups[i]["enabled"] and (i not in health or health[i]["state"] == "connecting")
    def go(out, seen=()):
        if out == "direct": return "D"
        if out == "block" or out[3:] not in ups or out in seen: return "B"
        i, u = out[3:], ups[out[3:]]
        if pending(i): return "B"
        if alive(i): return u["num"]
        if u["enabled"] and health.get(i, {}).get("healthy"): return go(u["quota_action"], (*seen, out))
        return go(u["fallback"], (*seen, out))
    def group(ids, fb):
        ok = {ups[i]["num"] for i in ids if alive(i)}
        if ok: return ok
        return {"B"} if any(pending(i) for i in ids) else {go(fb)}
    def rule_out(r):
        if r.get("quota") and rused[r["id"]] >= r["quota"] and r.get("quota_action", "notify") != "notify": return {go(r["quota_action"])}
        return group(r["balance"], r.get("balance_fb", "block")) if r.get("balance") else {go(r["outbound"])}
    c = st["clients"].get(k, {}) if k in KNOWN else {}
    rs = c["rules"] if c.get("rules_mode") == "custom" else [r for r in st["routing"]["rules"] if not r.get("protos") or proto in r["protos"]]
    rs = [r for r in rs if r["enabled"]]
    dom = [r for r in rs if r["lists"][0][0] == "d"]
    ipr = [r for r in rs if r["lists"][0][0] == "n"]
    rec = st["routing"] if proto == "awg" or not isinstance(st["settings"].get(proto, {}).get("route"), dict) else st["settings"][proto]["route"]
    if c.get("balance"): d = group(c["balance"], c["balance_fb"])
    elif c.get("outbound", "inherit") != "inherit": d = {go(c["outbound"])}
    elif (rec.get("balance") or {}).get("on"): d = group([i for i in ups if i not in rec["balance"]["skip"]], rec["default"])
    else: d = {go(rec["default"])}
    hit = next((r for r in ipr if any(a in ipaddress.ip_network(n) for x in r["lists"] for n in lists[x])), None)
    out = rule_out(hit) if hit else d
    # имя ничего не меняет, только если и сайты, и все правила по адресам ведут туда же, куда «По умолчанию»
    every = [rule_out(r) for r in dom + (ipr if dom else [])]
    keep = any(r.get("quota") or r.get("rate_down") for r in dom)
    # True — посредник нужен; False — не нужен; None — зависит от того, какой выход выбрала балансировка (оба исхода верны)
    matters = True if keep or any(not (o & d) for o in every) else None if any(len(o) > 1 for o in (d, *every)) else False
    held = "B" in d and any(rule_out(r) == {"B"} and r["outbound"] != "block" for r in dom)     # имена закрытого сейчас правила — отказ (Ч6.23)
    return out, bool(dom), None if matters is False and held else matters

def norm(eff):
    return "D" if eff == "direct" else "B" if eff == "block" else int(eff)

BREAKS = {
    "": lambda t: t,
    "nofwd": lambda t: re.sub(r'\t\tmeta mark 0xb10c reject[^\n]*\n', '', t),
    "blockdirect": lambda t: t.replace("meta mark set 0xb10c accept", "accept"),
    "swap": lambda t: t.replace("meta mark set 0x2001 accept", "meta mark set 0xX accept").replace("meta mark set 0x2002 accept", "meta mark set 0x2001 accept").replace("0xX", "0x2002"),
    "nomap": lambda t: re.sub(r"\t\tip saddr vmap @clients\n", "", t),
    "noproto": lambda t: re.sub(r'\t\t(ip saddr 10\.8\.[23]\.0/24|iifname "awg[ws]\w*") goto p_\w+\n', "", t),
    "rev": lambda t: t.replace("goto p_global\n\t}", "goto o_direct\n\t}"),
}

def run():
    stats, diffs = collections.Counter(), collections.Counter()
    shown = 0
    port = 10000
    for it in range(N):
        st, health, used, rused, lists = rand_state()
        e = T.engine(KNOWN)
        e.health, e.rt = health, {u["id"]: T.mock.Mock(num=u["num"], iface=f"awgr{u['num']}") for u in st["upstreams"] if u["enabled"]}
        del e.over_quota
        e.traffic = T.mock.Mock(take_recent_rules=lambda: {}, out_used=lambda i: used.get(i, 0), rule_used=lambda i: rused.get(i, 0), clients={})
        R.groups.rules_used = lambda s, t, cid: {i: [v, 0] for i, v in rused.items()}
        e.parsed = lambda u: T.mock.Mock(kind="awg", address=f"10.99.{u['num']}.2", mtu=1420)
        e._cidrs = lambda i: lists.get(i, [])
        e.matcher = T.mock.Mock(contains=lambda i, ip: next((n for n in lists.get(i, []) if ipaddress.ip_address(ip) in ipaddress.ip_network(n)), None))
        e.store = T.mock.Mock(snapshot=lambda: st, peek=lambda: st)
        e._addr_live, e._sniff_slots, e._shared, e.sox = {}, {}, frozenset(), None
        e.__dict__["_bal_saved"] = {"default": {}, "rules": {}, "own": {}}
        e.event = lambda *a, **k: None
        e._balance(st)
        sniff = 10443 if rnd.random() < .7 else None
        wait = sniff is None and rnd.random() < .4
        text = e.build_ruleset(tgt, st, sniff, sni_wait=wait)
        L.load(BREAKS[BREAK](text))
        want, pk = {}, 0
        for k, src in CL.items():
            t = tin[IF[PR[k[0]]]]
            for ip in rnd.sample(SITES, 3) + rnd.sample(["10.77.0.1", "169.254.169.254", "168.63.129.16", "192.168.9.9"], 1):
                for how in ("udp", "tcp", "icmp", "web", "quic"):
                    port = 10000 + (port - 9999) % 50000; pk += 1
                    if how in ("udp", "quic"): t.put(L.udp(src, port, ip, 443 if how == "quic" else 4000, struct.pack("!I", pk)))
                    elif how in ("tcp", "web"): t.put(L.tcp(src, port, ip, 443 if how == "web" else 2222, 2, pk))
                    else:
                        b = struct.pack("!BBHHH", 8, 0, 0, port, pk & 65535); t.put(L.ip(src, ip, 1, b[:2] + struct.pack("!H", L.csum(b)) + b[4:]))
                    want[pk] = (k, ip, how)
        got = {}
        def take(where, tun):
            for p in tun.got(0.01):
                h, pr = (p[0] & 15) * 4, p[9]
                b = p[h:]
                if pr == 1 and b[0] == 3 and where in tin: b = b[8:]; pr = b[9]; b = b[20:]; w = "B"
                elif pr == 6 and where in tin: w = "H"; got.setdefault(struct.unpack("!I", b[8:12])[0] - 1, set()).add(w); continue
                else: w = "D" if where == "eth0" else int(where[4:]) if where.startswith("awgr") else where
                if pr == 6: i = struct.unpack("!I", b[4:8])[0]
                elif pr == 17: i = struct.unpack("!I", b[8:12])[0] if len(b) >= 12 else None
                elif pr == 1: i = struct.unpack("!H", b[6:8])[0]
                got.setdefault(i, set()).add(w)
        for n, x in {"eth0": wan, **{f"awgr{n}": x for n, x in ex.items()}, **tin}.items(): take(n, x)
        same = {}
        for i, (k, ip, how) in want.items():
            g = got.get(i, set())
            a = ipaddress.ip_address(ip)
            stats[how] += 1
            if ip.startswith(("169.254", "168.63")): exp = {"B"}; tr = None
            elif a.is_private and not ip.startswith(("203.", "198.18")): exp = {"D"}; tr = "D"
            else:
                exp, has, matters = expect(st, health, used, rused, lists, k, ip, sniff)
                n = {"B"} if sniff is None and (st["routing"].get("strict") or wait and how in ("web", "quic")) else \
                    {"H"} if sniff and how == "web" else {"B"} if sniff and how == "quic" else None
                if has and n and matters is not False: exp = n if matters else exp | n
                tr = None
            if how == "udp":
                r = e.trace(k if k in KNOWN else {"a": None, "w": "@wg", "s": "@socks"}[k[0]], ip)
                tr = norm(r["effective"])
                real = next(iter(g)) if len(g) == 1 else None
                if real is not None and tr != real:
                    why = "«Блокировать», пока правила по доменам не работают" if real == "B" and sniff is None and st["routing"].get("strict") else "новый клиент балансировки" if k not in KNOWN else "?"
                    diffs[f"«Проверка маршрута» ≠ ядро ({why})"] += 1
                    if why == "?" and shown < 6: shown += 1; print("TRACE", it, k, ip, "ядро", g, "проверка", tr, r["steps"])
            if len(g) != 1 or not g <= exp:
                diffs[f"ядро ≠ модель: {how}"] += 1
                if shown < 6:
                    shown += 1
                    print("DIFF", it, k, ip, how, "ядро", g, "ждали", exp, "sniff", sniff, "strict", st["routing"].get("strict"), "| клиент", st["clients"].get(k), "| правила", [{x: y for x, y in r.items() if x != "comment"} for r in st["routing"]["rules"]], "| lists", lists, "| def", st["routing"]["default"], st["routing"].get("balance"), "| ups", [(u["id"], u["enabled"], health.get(u["id"]), u["fallback"], u.get("quota_action"), used.get(u["id"])) for u in st["upstreams"]])
            if g and how in ("udp", "tcp", "icmp") and len(exp) > 1: same.setdefault((k, ip), set()).update(g)
        for key, v in same.items():
            if len(v) > 1: diffs["балансировка: TCP, UDP и ping клиента к одному сайту — разными выходами"] += 1
    print(f"[{MODE}] {BREAK or 'код как есть'}: состояний {N}, пакетов {sum(stats.values())}, расхождения: {dict(diffs) or 'нет'}")
if __name__ == "__main__": run()

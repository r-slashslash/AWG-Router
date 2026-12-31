"""Модель части 2б: случайные настройки -> настоящий движок (dns_servers, dns_routes, dns_domains, dns_nets, dns_selfs) -> настоящий dnsproxy.Proxy -> кого и какой дорогой он спросил.
Сверка с моим пониманием (написано по README и словам окон, не по engine/dns.py). Настройки — из model.py части 1а (там же expect для адресов).
unshare -n python3 -I dnsmodel.py <код> <папка с model.py и netlab.py> <состояний> <зерно> [поломка]"""
import asyncio, collections, ipaddress, json, os, socket, struct, sys, tempfile
CODE, LIB, N, SEED = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]); BREAK = sys.argv[5] if len(sys.argv) > 5 else ""
sys.argv = ["model.py", CODE, "router", "1", str(SEED)]; sys.path.insert(0, LIB)
import model as MM                      # своя сеть ядра здесь не нужна, но model.py заводит её при загрузке
from app import config, dnsproxy as D, domains, nftgen, lists as LL
from app.engine import dns as ED
T, rnd = MM.T, MM.rnd
os.makedirs(os.path.dirname(domains.path_for("d1")), exist_ok=True)
NAMES = {"d1": ["one.test", "both.test"], "d2": ["two.test", "both.test"]}
for k, v in NAMES.items(): open(domains.path_for(k), "w").write("\n".join(v) + "\n")
ASK = ["www.one.test", "two.test", "a.both.test", "free.test"]
SRV = ["1.1.1.1", "8.8.8.8", "77.88.8.8", "203.0.113.7", "198.18.5.5", "5.6.7.8", "10.77.0.1", "192.168.9.9", "169.254.169.254", "tls://dns.t#203.0.113.200", "https://doh.t/q#8.8.4.4", "tls://lost.t"]
OWN = [["77.88.8.8"], ["223.5.5.5", "9.9.9.9"], ["tls://9.9.9.9"]]
ED.DnsMixin.dns_lookup = lambda self, names, fresh=False: {}         # адрес имени lost.t не найден; остальные — вписаны

def q(name, typ=1):
    n = b"".join(bytes([len(x)]) + x for x in name.encode().split(b".") if x) + b"\0"
    return struct.pack("!6H", 7, 0x0100, 1, 0, 0, 0) + n + struct.pack("!HH", typ, 1)

def expect_dns(st, health, used, rused, lists, k, name, servers):
    """-> список допустимых ответов: каждый — кортеж (сервер, дорога) по порядку опроса, если все молчат; () — отказ."""
    ups = {u["id"]: u for u in st["upstreams"]}; proto = MM.PR[k[0]]
    def alive(i):
        u = ups[i]; return u["enabled"] and health.get(i, {}).get("healthy") and not (u.get("quota") and used.get(i, 0) >= u["quota"] and u.get("quota_action", "notify") != "notify")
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
        return ok or ({"B"} if any(pending(i) for i in ids) else {go(fb)})
    def rule_out(r):
        if r.get("quota") and rused[r["id"]] >= r["quota"] and r.get("quota_action", "notify") != "notify": return {go(r["quota_action"])}
        return group(r["balance"], r.get("balance_fb", "block")) if r.get("balance") else {go(r["outbound"])}
    def literal(r): return r["outbound"] == "block" and not r.get("balance")
    c = st["clients"].get(k, {}) if k in MM.KNOWN else {}
    rs = c["rules"] if c.get("rules_mode") == "custom" else [r for r in st["routing"]["rules"] if not r.get("protos") or proto in r["protos"]]
    rs = [r for r in rs if r["enabled"]]
    dom, ipr = [r for r in rs if r["lists"][0][0] == "d"], [r for r in rs if r["lists"][0][0] == "n"]
    rec = st["routing"] if proto == "awg" or not isinstance(st["settings"].get(proto, {}).get("route"), dict) else st["settings"][proto]["route"]
    lit = False
    if c.get("balance"): d = group(c["balance"], c["balance_fb"])
    elif c.get("outbound", "inherit") != "inherit": d, lit = {go(c["outbound"])}, c["outbound"] == "block"
    elif (rec.get("balance") or {}).get("on"): d = group([i for i in ups if i not in rec["balance"]["skip"]], rec["default"])
    else: d, lit = {go(rec["default"])}, rec["default"] == "block"
    addr = {s: s if "://" not in s else (s.split("#")[1] if "#" in s else None) for s in servers}
    def all_by(way, ss): return tuple((s, way) for s in ss if addr.get(s, s if "://" not in s else s.split("//")[1]))
    def client_way():
        if not lit: return [() if x == "B" else all_by(x, servers) for x in d]
        outs = [()]             # набор вариантов: балансировка в правиле может дать разные выходы
        legs = [[]]; stop = [False]
        for s in servers:
            a = addr[s]
            if not a: continue
            ip = ipaddress.ip_address(a)
            if ip in ipaddress.ip_network("169.254.0.0/16"): continue
            if any(ip in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")): ways = {"D"}
            else:
                hit = next((r for r in ipr if any(ip in ipaddress.ip_network(n) for x in r["lists"] for n in lists[x])), None)
                if hit is None: continue
                if literal(hit) : continue
                ways = rule_out(hit)
            nl, ns = [], []
            for l, z in zip(legs, stop):
                if z: nl.append(l); ns.append(True); continue
                for w in ways:
                    if w == "B": nl.append(l if l else [("!", "!")]); ns.append(True)
                    else: nl.append([*l, (s, w)]); ns.append(False)
            legs, stop = nl, ns
        res = []
        for l in legs:
            if l == [("!", "!")]: res.append(())
            elif l: res.append(tuple(l))
            elif not any(not literal(r) for r in rs): res.append(())       # не разрешено ничего — отказ
            else: res.append(all_by("D", servers))
        return res
    r = next((r for r in dom if any(name == n or name.endswith("." + n) for x in r["lists"] for n in NAMES[x])), None)
    if r is None or literal(r) and not (r.get("quota") and rused[r["id"]] >= r["quota"] and r.get("quota_action", "notify") != "notify" and r["quota_action"] != "block"): return client_way()
    return [() if w == "B" else all_by(w, r["dns"]) if r.get("dns") else all_by(w, servers) for w in rule_out(r)]

BR = {"": lambda c: c,
      "block-direct": lambda c: {**c, "routes": {k: v or {"mark": 0, "tcp": False} for k, v in c["routes"].items()}, "default": c["default"] or {"mark": 0, "tcp": False}},
      "no-nets": lambda c: {k: v for k, v in c.items() if k != "nets"},
      "no-each": lambda c: json.loads(json.dumps(c).replace('"each"', '"eachx"')),
      "dom-none": lambda c: json.loads(json.dumps(c).replace("], false", "], null"))}

async def main():
    diffs, n, kinds, shown = collections.Counter(), 0, collections.Counter(), 0
    path = tempfile.mktemp()
    for it in range(N):
        st, health, used, rused, lists = MM.rand_state()
        for rs in [st["routing"]["rules"], *(c.get("rules") or [] for c in st["clients"].values())]:
            for r in rs:
                if r["lists"][0][0] == "d" and rnd.random() < .4: r["dns"] = rnd.choice(OWN)
        servers = rnd.sample(SRV, rnd.randint(1, 4)); st["settings"].update(client_dns=servers, panel_dns=True, panel_dns_enc=rnd.choice(["doh", "dot", "plain"]))
        for p in ("wg", "socks"): st["settings"][p]["on"] = rnd.random() < .85
        e = T.engine(MM.KNOWN); e.health, e.rt = health, {u["id"]: T.mock.Mock(num=u["num"], iface=f"awgr{u['num']}") for u in st["upstreams"] if u["enabled"]}
        del e.over_quota
        e.traffic = T.mock.Mock(take_recent_rules=lambda: {}, out_used=lambda i: used.get(i, 0), rule_used=lambda i: rused.get(i, 0), clients={})
        MM.R.groups.rules_used = lambda s, t, cid: {i: [v, 0] for i, v in rused.items()}
        kind = {u["id"]: rnd.choice(["awg", "socks5"]) for u in st["upstreams"]}
        e.parsed = lambda u: T.mock.Mock(kind=kind[u["id"]], address=f"10.99.{u['num']}.2", mtu=1420)
        e.sox_ports = lambda uid: {"port": 1}
        e._cidrs = lambda i: lists.get(i, [])
        e.matcher = T.mock.Mock(contains=lambda i, ip: next((n for n in lists.get(i, []) if ipaddress.ip_address(ip) in ipaddress.ip_network(n)), None))
        e.store = T.mock.Mock(snapshot=lambda: st, peek=lambda: st); e._addr_live, e._sniff_slots, e._shared, e.sox = {}, {}, frozenset(), None
        e.__dict__["_bal_saved"] = {"default": {}, "rules": {}, "own": {}}; e.event = lambda *a, **k: None
        on = {"awg": True, "wg": st["settings"]["wg"]["on"], "socks": st["settings"]["socks"]["on"]}
        e.proto_nets = lambda t: {p: n for p, n in MM.NETS.items() if on[p]}
        e._balance(st)
        dom = e.dns_domains(st); default, routes = e.dns_routes(st); nets = e.dns_nets(MM.tgt, routes, dom)
        cfg = {"listen": ["10.250.0.2"], "port": 53, "clients": "10.8.1.0/24", "client_nets": [n for p, n in MM.NETS.items() if on[p]], "upstreams": e.dns_servers(st), "encrypt": st["settings"]["panel_dns_enc"],
               "default": default, "routes": routes, "dom": dom, **({"nets": nets} if nets else {}), "addr_marks": [nftgen.ADDR_LO, nftgen.ADDR_HI], "exits": {}, "self": ["10.8.1.1"]}
        json.dump(BR[BREAK](cfg), open(path, "w")); p = D.Proxy(path)
        seen = []
        async def udp(msg, s, m): seen.append((s, m, False)); return None
        async def tcp(msg, s, m): seen.append((s, m, True)); return None
        async def enc(msg, s, m, mode): seen.append((s, m, mode)); raise OSError("silent")
        p._udp, p._tcp, p._enc = udp, tcp, enc; p._start_check = lambda *a: None; p._server_failed = lambda *a: None
        num2kind = {u["num"]: kind[u["id"]] for u in st["upstreams"]}
        for k, src in MM.CL.items():
            if not on[MM.PR[k[0]]]: continue
            for name in ASK:
                n += 1; seen.clear(); p.cache.clear(); p.names.clear(); p.asking.clear()
                r = await p.resolve(q(name), D.parse_query(q(name)), src)
                rc = r[3] & 15
                got = tuple(dict.fromkeys((s, "D" if not m else m - 0x2000 if 0x2000 < m < 0x2010 else hex(m)) for s, m, _ in seen))
                exp = expect_dns(st, health, used, rused, lists, k, name, servers)
                bad = got not in exp or (rc == 5) != (got == () and () in exp and not (got == () and rc == 2 and all("lost" in s for s in servers)))
                # способ: цифры — «Шифрование», запись с именем — как вписана, свой DNS цифрами — без шифрования; SOCKS5 без шифрования — TCP
                for s, m, how in seen:
                    want = ("dot" if s.startswith("tls") else "doh") if "://" in s else (st["settings"]["panel_dns_enc"] if (s in servers and not any(s in (r.get("dns") or ()) for rs in [st["routing"]["rules"], *(c.get("rules") or [] for c in st["clients"].values())] for r in rs)) else None)
                    if want and want != "plain" and how != want: diffs[f"способ {s}: {how}, а не {want}"] += 1
                    if how is False and m and num2kind.get(m - 0x2000) == "socks5": diffs["SOCKS5 спрошен по UDP"] += 1
                kinds["отказ" if rc == 5 else "спрошено"] += 1
                if bad:
                    if not got and rc == 2 and any(e_ == () or all("lost" in s for s, _ in e_) for e_ in exp): continue
                    diffs["путь имени ≠ модель"] += 1
                    if shown < 5:
                        shown += 1; print("DIFF", it, k, name, "спрошены", got, "код", rc, "ждали", exp, "| серверы", servers, "| клиент", st["clients"].get(k), "| правила", [{x: y for x, y in r.items() if x != "comment"} for r in st["routing"]["rules"]], "| lists", lists, "| def", st["routing"]["default"], st["routing"].get("balance"), {x: st["settings"][x].get("route") for x in ("wg", "socks")}, "| ups", [(u["id"], u["enabled"], health.get(u["id"]), u["fallback"], u.get("quota_action"), used.get(u["id"])) for u in st["upstreams"]])
    print(f"{BREAK or 'код как есть'}: состояний {N}, имён {n}, {dict(kinds)}, расхождения: {dict(diffs) or 'нет'}")
asyncio.run(main())

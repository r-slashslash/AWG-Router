"""Г5: файл «до панели» (Engine._save_hold) переписывается, только когда меняется отпечаток набора В СИЛЕ. Ищем правки человека, после которых набор в силе — тот же
текст, а файлу «до панели» положено стать другим: тогда файл остаётся от прежних настроек. Чем это грозит — по политикам: где в старом файле «Напрямую», а в верном — блок.
python3 -I holdstale.py <код> router|host <состояний> <зерно>"""
import collections, copy, os, random, sys, tempfile, threading
os.environ.update(DATA_DIR=tempfile.mkdtemp(), DRY_RUN="1", PANEL_PASSWORD="x")
CODE, MODE, N, SEED = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
sys.path[:0] = [CODE, CODE + "/tests"]
import test_v127_s31b as T
from app import config, nftgen, protos, routernet, system, checks
from app.engine import routes as R
import logging; logging.disable(logging.CRITICAL)
host, rnd, NETS, E = MODE == "host", random.Random(SEED), T.NETS, 5
KNOWN = ("a5", "a6", "w5", "w6", "s5")
IF = {"awg": "awg0", "wg": config.WG_IFACE, "socks": config.SOCKS_IFACE} if host else dict.fromkeys(NETS, "link0")
SRC = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "1а", "stands", "model.py"), encoding="utf-8").read()
exec(SRC[SRC.index("class Tgt:"):SRC.index("tgt = Tgt()")]); tgt = Tgt()
system.awg_is_off = lambda t: False
system._client_net = lambda t: NETS["awg"]
exec(SRC[SRC.index('STATES = ('):SRC.index("# ------------------------------------------------ моё понимание правил")])

def eng(st, health, used, rused, lists):
    e = T.engine(KNOWN)
    e.health, e.rt = health, {u["id"]: T.mock.Mock(num=u["num"], iface=f"awgr{u['num']}") for u in st["upstreams"] if u["enabled"]}
    del e.over_quota
    e.traffic = T.mock.Mock(take_recent_rules=lambda: {}, out_used=lambda i: used.get(i, 0), rule_used=lambda i: rused.get(i, 0), clients={})
    R.groups.rules_used = lambda s, t, cid: {i: [v, 0] for i, v in rused.items()}
    e.parsed = lambda u: T.mock.Mock(kind="awg", address=f"10.99.{u['num']}.2", mtu=1420)
    e._cidrs = lambda i: lists.get(i, [])
    e.matcher = T.mock.Mock(contains=lambda i, ip: None)
    e.store = T.mock.Mock(snapshot=lambda: st, peek=lambda: st)
    e._addr_live, e._sniff_slots, e._shared, e.sox = {}, {}, frozenset(), None
    e.__dict__["_bal_saved"] = {"default": {}, "rules": {}, "own": {}}
    e.event = lambda *a, **k: None
    return e

def both(x):
    st, health, used, rused, lists = x
    e = eng(*x); e._balance(st)
    port = 10443 if e.domain_rules_on(st) else None
    now = e.build_ruleset(tgt, st, port)
    e2 = eng(*x); e2._balance(st)
    hold = e2.hold_ruleset(tgt, st, iface=None if host else "@LINK@")
    e2._holding = threading.get_ident()
    gp, cps = e2._policies(st, False)
    pol = {k: T.policy_of(cps, gp, k) for k in KNOWN}
    sig = {k: ([(tuple(l), str(o)) for l, o in p["rules"]], str(p["default"]), bool(p.get("domain"))) for k, p in pol.items()}
    e2._holding = None
    return now, hold, sig, (e2.strict(st),)

def edit(x):
    """Одна правка, какую делает человек: выход у клиента, «По умолчанию», правило, резерв."""
    x = copy.deepcopy(x); st = x[0]
    ids = [u["id"] for u in st["upstreams"]]
    outs = ["direct", "block", *("up:" + i for i in ids)]
    w = rnd.choice(("client", "default", "rule", "fallback", "client", "default"))
    if w == "client":
        k = rnd.choice(KNOWN); c = st["clients"].setdefault(k, {}); [c.pop(z, None) for z in ("balance", "balance_fb")]
        c["outbound"] = rnd.choice([*outs, "inherit"])
        if c["outbound"] == "inherit" and "rules" not in c: st["clients"].pop(k)
    elif w == "default": st["routing"]["default"] = rnd.choice(outs); st["routing"].pop("balance", None)
    elif w == "rule":
        if not st["routing"]["rules"]: return None
        r = rnd.choice(st["routing"]["rules"]); [r.pop(z, None) for z in ("balance", "balance_fb")]; r["outbound"] = rnd.choice(outs)
    else:
        u = rnd.choice(st["upstreams"]); u["fallback"] = rnd.choice(["direct", "block"])
    return x, w

c, shown = collections.Counter(), 0
for i in range(N):
    x = rand_state()
    y = edit(x)
    if not y: continue
    y, w = y
    if y[0] == x[0]: continue
    c["правок"] += 1
    a, b = both(x), both(y)
    if a[0] != b[0] or a[3] != b[3]: c["набор в силе сменился — файл перепишут"] += 1; continue
    c["набор в силе тот же"] += 1
    if a[1] == b[1]: c["  и файлу меняться незачем"] += 1; continue
    c["  а файлу положено смениться — он останется прежним"] += 1
    leak = [k for k in KNOWN if (a[2][k][1] == "direct" and b[2][k][1] == "block") or any(p[1] == "direct" and q[1] == "block" for p, q in zip(a[2][k][0], b[2][k][0]))]
    c["    старый файл пустит напрямую того, кому теперь — выход или блок" if leak else "    старый файл закроет лишнего (не утечка)"] += 1
    if leak and shown < 4:
        shown += 1
        k = leak[0]
        ups = {u["id"]: (u["enabled"], (y[1].get(u["id"]) or {}).get("state"), u["fallback"], u.get("quota_action")) for u in y[0]["upstreams"]}
        print("ПРИМЕР", w, k, "было", a[2][k][:2], "надо", b[2][k][:2], "| клиент", x[0]["clients"].get(k, {}).get("outbound"), "→", y[0]["clients"].get(k, {}).get("outbound"), "| по умолчанию", x[0]["routing"]["default"], "→", y[0]["routing"]["default"], "|", ups)
for k, v in c.items(): print(f"{v:7} {k}")

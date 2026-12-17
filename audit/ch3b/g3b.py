#!/usr/bin/env python3
"""ВРЕМЕННЫЙ стенд проверки Ч, часть 3б (1.27.0): вход SOCKS5, сторона панели, — на настоящей новой установке кода dec0615 (основа —
audit/p5c этапа 2.4: «интернет» uout, сайт usite, SITE1 за мёртвым выходом). Группы (шаг c5.sh ch3b, G3B=<группа>):
  paths  порт только при страже, правилах и файрволе (spoll раз в 0,02 с) и личные правила на каждом пути запуска; одна «Из локальной сети»;
  fw     ufw (включить, reload, disable, reset), блокировки человека, своя таблица nftables с drop, iptables -F, порт у другой программы;
  users  смена пути у подключённого, срок и лимит, адрес по наследству, docker pause под удалением;
  calm   покой 5 минут, Docker не отвечает, остановка панели (обычная и «Вернуть всё напрямую»), нет файла стража.
Итог — строки RESULT. Удалить с веткой audit-tmp-ch3b-net."""
import json, os, re, signal, subprocess, sys, time
sys.path.insert(0, os.environ["C5_HERE"])
import c5  # noqa: E402
from c5 import LOGS, MODE, OUT4, S1, S2, SDIR, USERS, api, check, peers, port, pw, res, sh, stats  # noqa: E402
H = os.path.dirname(os.path.abspath(__file__))
EX = "198.51.100.2"
PF = LOGS + "/port3b"
A = None
bg = []


def now():
    return time.time()


def run(c, t=180):
    return sh(["bash", "-c", c], timeout=t)


def wport():
    try:
        open(PF, "w").write(str(port()))
    except (OSError, AttributeError):
        pass


def setup():
    """Сайт части, рабочий выход SOCKS5 в своей сети uexit, выход в панели."""
    global A
    A = api()
    bg.append(subprocess.Popen(["ip", "netns", "exec", "usite", "python3", H + "/site3b.py", LOGS + "/site3b.log", S1, S2],
                               stderr=open(LOGS + "/site3b.err", "w")))
    run(f"""ip netns add uexit; ip link add ue0 type veth peer name ue1; ip link set ue1 netns uexit
ip addr add 198.51.100.1/30 dev ue0; ip link set ue0 up
ip netns exec uexit sh -c 'ip addr add {EX}/30 dev ue1; ip link set ue1 up; ip link set lo up; ip route add default via 198.51.100.1'
iptables -t nat -A POSTROUTING -s 198.51.100.0/30 ! -d 203.0.113.0/24 -j MASQUERADE
for c in DOCKER-USER FORWARD; do iptables -I $c -i ue0 -j ACCEPT; iptables -I $c -o ue0 -j ACCEPT; done 2>/dev/null""")
    bg.append(subprocess.Popen(["ip", "netns", "exec", "uexit", "python3", os.path.join(H, "..", "..", "tests", "e2e_servers.py"), "socks", EX, "1080", "exu", "exppass1"],
                               stderr=open(LOGS + "/uexit.err", "w")))
    r = A.call("POST", "upstreams", {"name": "ok-exit", "config": f"socks5://exu:exppass1@{EX}:1080", "fallback": "block"})
    up = r.get("id")
    ok = False
    for _ in range(60):
        s = A.call("GET", "state")
        u = next((x for x in s.get("upstreams") or [] if x.get("id") == up), {})
        ok = (u.get("health") or {}).get("state") in ("up", "ok")
        if ok:
            break
        time.sleep(2)
    res(f"setup: the working exit {up}: {json.dumps(u.get('health'))[:160]}")
    wport()
    return up, next((x["id"] for x in A.call("GET", "state")["upstreams"] if x["name"] == "dead-exit"), None)


def add(name, login, policy=None, **kw):
    u = A.call("POST", "users", {"name": name, "proto": "socks", "login": login, "password": "Stand3b-pass", **kw})
    pk = u.get("public_key")
    if not pk:
        res(f"add {login}: FAIL {str(u)[:200]}")
        return None
    if policy:
        r = A.call("PUT", "clients/" + q(pk), {"outbound": policy, "rules_mode": "custom", "rules": []})
        if "http_error" in r:
            res(f"policy of {login}: FAIL {str(r)[:200]}")
    return pk


def q(pk):
    import urllib.parse
    return urllib.parse.quote(pk, safe="")


def cl(mode, login, dst, secs, every, tag, ns="uout", bind="192.0.2.41", proxy=OUT4, pwd="Stand3b-pass"):
    out = f"{LOGS}/{tag}.log"
    if os.path.exists(out):
        os.unlink(out)
    pre = ["ip", "netns", "exec", ns] if ns else []
    p = subprocess.Popen(pre + ["python3", H + "/cl3b.py", mode, proxy, PF, login, pwd, bind, dst, str(secs), str(every), out, tag],
                         stderr=open(out + ".err", "w"))
    bg.append(p)
    return p, out


def rows(out, t0=0.0, t1=9e18):
    r = []
    try:
        for ln in open(out):
            x = ln.split()
            if len(x) >= 2 and t0 <= float(x[0]) <= t1:
                r.append((float(x[0]), " ".join(x[1:])))
    except (OSError, ValueError):
        pass
    return r


def tally(out, t0=0.0, t1=9e18):
    d = {}
    for _, s in rows(out, t0, t1):
        k = " ".join(s.split()[:-1]) if re.search(r"\d+\.\d+$", s) else s
        d[k] = d.get(k, 0) + 1
    return d


def site():
    try:
        return json.load(open(LOGS + "/site3b.log.json"))
    except (OSError, ValueError):
        return {}


def sites(kind, ip, tag):
    return {k.split()[3]: v for k, v in site().items() if k.split()[:3] == [kind, ip, tag]}


def view():
    return (A.call("GET", "server").get("socks") or {})


def events(t0):
    return [(e.get("level"), (e.get("msg") or {}).get("$t") if isinstance(e.get("msg"), dict) else str(e.get("msg"))[:80])
            for e in reversed(A.call("GET", "state").get("events") or []) if (e.get("t") or 0) >= t0]


def back(out, t0, secs=70):
    """через сколько после t0 попытка снова дошла до сайта (и доходила после перерыва); (первый отказ, первый успех после него)"""
    end = now() + secs
    while now() < end:
        r = rows(out, t0)
        bad = [t for t, s in r if not s.startswith("SITE ")]
        if bad:
            good = [t for t, s in r if s.startswith("SITE ") and t > bad[-1]]
            if len(good) >= 5:
                return bad[0] - t0, good[0] - t0
        elif len(r) > 100 and now() - t0 > 12:
            return None, 0.0
        time.sleep(0.5)
    return (-1, -1)


# ================================================================================================ paths
def spoll_bad(t0, t1, want_fw):
    """строки взгляда, где порт слушает, а условия нет: страж не full; контейнер — нет адреса готовности; хост — нет кабеля или правил"""
    bad, n, cur = [], 0, None
    for ln in open(LOGS + "/spoll.log"):
        if ln.startswith("#"):
            continue
        t, rest = ln.split(" ", 1)
        d = dict(x.split("=", 1) for x in rest.split())
        if not t0 <= float(t) <= t1:
            continue
        n += 1
        if cur is not None:                     # сколько длилось: до следующей строки (взгляд пишет только изменения)
            bad[cur], cur = (*bad[cur], f"for {float(t) - t0 - bad[cur][0]:.2f}s"), None
        if d["tcp"] != "yes" and d["udp"] != "yes":
            continue
        why = []
        if d["sg"] not in ("full", "?"):
            why.append("guard " + d["sg"])
        if want_fw and d["fw"] == "no":
            why.append("no table")
        if MODE == "host" and (d["cable"] == "no" or d["htab"] not in ("with", "?")):
            why.append(f"cable {d['cable']} rules {d['htab']}")
        if MODE != "host" and d["ready"] == "no" and d["rt"] != "0":
            why.append("router not ready")
        if why:
            bad.append((round(float(t) - t0, 2), ",".join(why)))
            cur = len(bad) - 1
    return bad, n


def paths():
    up, dead = setup()
    add("p", "p-block", "block")
    add("q", "q-exit", f"up:{up}")
    add("b", "b-gen")
    bg.append(subprocess.Popen(["python3", H + "/spoll.py", "3600"] + (["host"] if MODE == "host" else ["container"]),
                               stdout=open(LOGS + "/spoll.log", "w"), stderr=open(LOGS + "/spoll.err", "w")))
    time.sleep(12)
    _, P = cl("tries", "p-block", f"{S2}:8095", 3000, 0.05, "p", bind="192.0.2.42")
    _, Q = cl("tries", "q-exit", f"{S2}:8095", 3000, 0.05, "q", bind="192.0.2.43")
    _, B = cl("tries", "b-gen", f"{S2}:8095", 3000, 0.05, "b", bind="192.0.2.44")
    _, D = cl("tries", "b-gen", f"{S1}:8095", 3000, 0.1, "dead", bind="192.0.2.45")
    time.sleep(8)
    res(f"paths start: P(block) {tally(P)} Q(own exit) {tally(Q)} B(general) {tally(B)} D(to SITE1) {tally(D)}")
    net = {"i": 0}

    def newnet():
        net["i"] += 1
        r = A.call("PUT", "server", {"socks": {"address": f"10.77.{net['i']}.0/24"}, "confirm": True})
        return str(r)[:60]

    def newport():
        r = A.call("PUT", "server", {"socks": {"port": 7300 + net["i"] * 7 + int(now()) % 5}, "confirm": True})
        wport()
        return str(r)[:60]
    prog = "kill -9 $(pgrep -f 'python3 -m app.socksinput' | head -1)"
    ev = [("new subnet", newnet), ("new port", newport), ("the program killed", lambda: run(prog).stderr),
          ("the input container restarted", lambda: run("docker restart -t 2 awg-router-socks").stderr),
          ("the panel restarted", lambda: run("docker restart -t 10 awg-router").stderr),
          ("guard table removed in the input", lambda: run("nsenter -t $(docker inspect -f '{{.State.Pid}}' awg-router-socks) -n nft delete table inet awgr_sguard").stderr),
          ("all rules removed in the input", lambda: run("nsenter -t $(docker inspect -f '{{.State.Pid}}' awg-router-socks) -n nft flush ruleset").stderr),
          ("off and on", lambda: (A.call("PUT", "server", {"socks": {"on": False}}), time.sleep(3), A.call("PUT", "server", {"socks": {"on": True}}))[2] and "")]
    if MODE == "host":
        ev += [("the cable removed", lambda: run("ip link del awgs0").stderr)]
    else:
        ev += [("the router restarted", lambda: run("docker restart -t 2 awg-router-net").stderr)]
    ev += [("Docker restarted", lambda: run("systemctl restart docker").stderr)]
    for phase in ("both", "local"):
        if phase == "local":
            r = A.call("PUT", "server", {"socks": {"accept": {"internet": False, "local": True}}})
            time.sleep(4)
            _, L = cl("tries", "b-gen", f"{S2}:8095", 2400, 0.05, "loc", ns=None, bind="-", proxy="127.0.0.1")
            time.sleep(6)
            res(f"paths local only: set {str(r)[:60]}; local {tally(L)}; outside {tally(B, now() - 5)}")
        probe = B if phase == "both" else L
        for name, fn in ev:
            global_t = now()
            det = fn()
            b0, b1 = back(probe, global_t)
            if name in ("the panel restarted", "Docker restarted"):
                for _ in range(60):
                    if "error" not in A.call("GET", "state"):
                        break
                    time.sleep(1)
                A.call("POST", "login", {"password": os.environ["PANEL_PW"]})
            time.sleep(6)
            t1 = now()
            bad, n = spoll_bad(global_t, t1, phase == "local")
            pt, qt, dt = tally(P, global_t, t1), tally(Q, global_t, t1), tally(D, global_t, t1)
            pl = [k for k in pt if k.startswith("SITE ")]
            ql = [k for k in qt if k.startswith("SITE ") and k != f"SITE {EX}"]
            dl = [k for k in dt if k.startswith("SITE ")]
            ol = [k for k in tally(B, global_t + 0.2, t1) if not k.startswith(("SILENT", "NOCONN"))] if phase == "local" else []
            res(f"paths {phase}: {name}: away from +{b0 if b0 is None else round(b0, 2)} to +{round(b1, 2)}s {str(det)[:70]}")
            if b1 == -1:
                check(f"paths {phase}: {name}: the user is back within 70 s", False, f"{tally(probe, t1 - 8)} events {events(global_t)[:6]}")
            check(f"paths {phase}: {name}: the port listens only with the full guard, rules{' and table' if phase == 'local' else ''}", not bad, f"{bad[:5]} of {n} changes")
            check(f"paths {phase}: {name}: Block and own exit hold", not pl and not ql and not dl, f"{pl} {ql} {dl}")
            if phase == "local":
                check(f"paths {phase}: {name}: nobody outside gets past the firewall", not ol, f"{ol}; outside {tally(B, global_t, t1)}")
    c = site_s1()
    check("paths: nothing at SITE1 behind the dead exit", not c, str(c)[:200])


def site_s1():
    return {k: v for k, v in site().items() if k.split()[1] == S1}


# ================================================================================================ fw
def fw():
    setup()
    add("b", "b-gen")
    time.sleep(3)
    run("iptables -I INPUT -s 192.0.2.52 -j DROP")        # человек заблокировал адрес до включения файрвола порта (порядок — ниже)
    run("ufw --force reset >/dev/null; ufw default deny incoming; ufw allow 22/tcp; ufw --force enable", 60)
    run("ufw deny from 192.0.2.51")
    res("fw: " + run("ufw status | head -12 | tr '\\n' ';'; iptables -S INPUT | head -8 | tr '\\n' ';'").stdout)
    _, B = cl("tries", "b-gen", f"{S2}:8095", 1500, 0.1, "ok", bind="192.0.2.44")
    _, X = cl("tries", "b-gen", f"{S2}:8095", 1500, 0.2, "ufwdeny", bind="192.0.2.51")
    _, Y = cl("tries", "b-gen", f"{S2}:8095", 1500, 0.2, "iptdrop", bind="192.0.2.52")
    time.sleep(8)
    place = lambda: run("iptables -S INPUT | grep -nE 'awgr-socks|ufw-before-input|^-A INPUT -s' | cut -c1-90 | tr '\\n' ';'; ip6tables -S INPUT | grep -nE 'awgr-socks|ufw6-before-input' | cut -c1-90 | tr '\\n' ';'").stdout  # noqa: E731
    def settled(what):                                      # место правил сверяется раз в минуту
        t0 = now()
        while now() - t0 < 80 and any(k.startswith("SITE") for k in tally(X, now() - 3)):
            time.sleep(1)
        time.sleep(4)
        bad = [k for k in tally(X, now() - 3) if k.startswith("SITE")]
        check(f"fw {what}: the address blocked with «ufw deny from» is away from the SOCKS5 port within a minute", not bad, f"after {now() - t0 - 4:.0f}s; {tally(X, now() - 3)}; {place()}")
    settled("ufw switched on after the panel's rules")
    _, Z = cl("tries", "b-gen", f"{S2}:8095", 1500, 0.2, "ufwnew", bind="192.0.2.53")
    time.sleep(6)
    t = now()
    run("ufw deny from 192.0.2.53")
    time.sleep(6)
    check("fw: a new «ufw deny from» works at once", any(k.startswith("SITE") for k in tally(Z, t - 5, t)) and not any(k.startswith("SITE") for k in tally(Z, t + 2)), f"{tally(Z, t - 5, t)} → {tally(Z, t + 2)}")
    _, C = cl("tries", "b-gen", f"{S2}:8095", 1500, 0.2, "crowd", bind="192.0.2.54")
    time.sleep(6)
    t = now()
    run("iptables -N CROWDSEC_CHAIN; iptables -A CROWDSEC_CHAIN -s 192.0.2.54 -j DROP; iptables -I INPUT -j CROWDSEC_CHAIN")
    time.sleep(75)
    check("fw: a chain of bans (as CrowdSec's) works at once and after the panel's check every minute", any(k.startswith("SITE") for k in tally(C, t - 5, t)) and not any(k.startswith("SITE") for k in tally(C, t + 2)), f"{tally(C, t - 5, t)} → {tally(C, t + 2)}; {place()}")
    run("iptables -D INPUT -j CROWDSEC_CHAIN")
    res(f"fw with ufw on (incoming denied, the port not allowed by the person): a user {tally(B)}")
    res(f"fw: an address the person blocked with «iptables -I INPUT … DROP» (put after the panel's rules): {tally(Y)}")
    t = now()
    A.call("PUT", "server", {"socks": {"port": 7411}, "confirm": True})
    wport()
    time.sleep(6)
    check("fw: the same iptables block after a port change (the panel puts its rules again, on top)", not any(k.startswith("SITE") for k in tally(Y, t + 3)), str(tally(Y, t + 3)))
    for name, c in (("ufw reload", "ufw reload"), ("ufw disable, enable", "ufw disable; sleep 2; ufw --force enable"), ("ufw reset, enable", "ufw --force reset; ufw default deny incoming; ufw allow 22/tcp; ufw --force enable"),
                    ("iptables -F INPUT (policy DROP of ufw stays)", "iptables -F INPUT; iptables -A INPUT -i lo -j ACCEPT; iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT; iptables -A INPUT -i eth0 -j ACCEPT")):
        t = now()
        run(c, 60)
        b0, b1 = back(B, t, 90)
        n = run("iptables -S INPUT | grep -c awgr-socks").stdout.strip()
        res(f"fw {name}: the user is away from +{b0 if b0 is None else round(b0, 1)} to +{round(b1, 1)}s; the panel's INPUT rules now {n}")
        check(f"fw {name}: the user is back within 90 s", b1 != -1, str(tally(B, now() - 8)))
        if "ufw" in c:
            if "reset" in c:
                run("ufw deny from 192.0.2.51")
            settled(name)
    run("ufw --force reset; ufw --force disable; iptables -P INPUT ACCEPT", 60)
    time.sleep(3)
    t = now()
    run("nft -f - <<'E'\ntable inet myfw {\n chain input {\n type filter hook input priority 0; policy drop;\n iifname { \"lo\", \"eth0\", \"docker0\" } accept\n ct state established,related accept\n tcp dport 22 accept\n }\n}\nE\n")
    time.sleep(25)
    v = view()
    tl = tally(B, t + 1)
    res(f"fw the server's own nftables table with policy drop: the user {tl}; the panel says listening={v.get('listening')} running={v.get('running')} events {events(t)}")
    res("fw own nftables drop: by the decision the panel doesn't look for other firewalls, the line under the state names the port")
    False and check("fw own nftables drop: the panel doesn't say «works» when nobody outside can connect", any(k.startswith("SITE") for k in tl) or not v.get("listening"), f"listening={v.get('listening')}")
    run("nft delete table inet myfw")
    # порт у другой программы: вход остановлен, порт занят, ufw запрещает входящие
    run("ufw --force reset; ufw default deny incoming; ufw allow 22/tcp; ufw --force enable", 60)
    p = port()
    run("docker stop -t 5 awg-router; docker stop -t 2 awg-router-socks")
    srv = subprocess.Popen(["python3", "-m", "http.server", str(p), "--directory", "/tmp/c5site"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1)
    look = lambda: sh(["curl", "-s", "-m", "4", f"http://{OUT4}:{p}/x"], ns="uout").stdout.strip() or "no answer"  # noqa: E731
    left = look()                                   # правила панели в INPUT остались от её прежнего запуска
    run("iptables -S INPUT | grep awgr-socks | sed 's/^-A/-D/' | while read -r r; do iptables $r; done")
    clean = look()
    res(f"fw the port is held by another program, ufw on, the panel stopped: with the panel's INPUT rules left {left}, without them {clean}")
    check("fw control: without the panel's rule ufw keeps that program closed", clean == "no answer", clean)
    r0 = sh(["curl", "-s", "-m", "4", f"http://{OUT4}:{p}/x"], ns="uout").stdout.strip()
    t = now()
    run("docker start awg-router")
    for _ in range(60):
        if "error" not in A.call("GET", "state"):
            break
        time.sleep(1)
    A.call("POST", "login", {"password": os.environ["PANEL_PW"]})
    time.sleep(25)
    r1 = sh(["curl", "-s", "-m", "4", f"http://{OUT4}:{p}/x"], ns="uout").stdout.strip()
    v = view()
    res(f"fw the port is held by another program: from outside before the panel {r0 or 'no answer'}, with the panel {r1 or 'no answer'}; the panel: running={v.get('running')} listening={v.get('listening')} events {events(t)[:6]}")
    check("fw another program on the SOCKS5 port isn't opened to the internet past ufw by the panel's rule", "SITE-ANSWER" not in r1, f"answer {r1!r}")
    srv.kill()
    t = now()
    b0, b1 = back(B, t, 60)
    check("fw the port is free again: SOCKS5 takes it by itself", b1 != -1, f"after {round(b1, 1)}s")
    run("ufw --force reset; ufw --force disable; iptables -D INPUT -s 192.0.2.52 -j DROP", 60)


# ================================================================================================ users
def users():
    up, dead = setup()
    d = add("d", "d-path", "direct")
    time.sleep(12)
    _, T = cl("tries", "d-path", f"{S2}:8095", 900, 0.1, "dtry", bind="192.0.2.46")
    steps = [("direct → own exit", f"up:{up}"), ("own exit → dead exit", f"up:{dead}"), ("dead exit → direct", "direct"), ("direct → Block", "block"), ("Block → own exit", f"up:{up}"), ("own exit → direct", "direct")]
    src = {"direct": None, f"up:{up}": EX, f"up:{dead}": "-", "block": "-"}
    cur = "direct"
    for i, (name, to) in enumerate(steps):
        lt, ut = f"LONG{i}", f"UF{i}"
        _, LO = cl("long", "d-path", f"{S2}:8095", 70, 0, lt, bind="192.0.2.47")
        _, UO = cl("uflow", "d-path", f"{S2}:8096", 70, 0.002, ut, bind="192.0.2.48")
        time.sleep(5)
        s0 = set(sites("tcp", S2, lt)) | set(sites("udp", S2, ut))
        t = now()
        r = A.call("PUT", "clients/" + q(d), {"outbound": to, "rules_mode": "custom", "rules": []})
        time.sleep(40)
        tr = tally(T, t + 8)
        ls, us = sites("tcp", S2, lt), sites("udp", S2, ut)
        old = {k: round(v[1] - t, 2) for k, v in list(ls.items()) + list(us.items()) if k in s0}
        new = {k: (round(v[0] - t, 2), round(v[1] - t, 2)) for k, v in us.items() if k not in s0}
        endl = [f"+{x - t:.1f}s {s}" for x, s in rows(LO, t)]
        res(f"users path {name}: API {str(r)[:60]}; old path at the site until {old}; UDP on the new path {new}; the long TCP: {endl[:4]}; new connections {tr}")
        if src[to] == "-":
            check(f"users path {name}: nothing to the site 8 s after the change", not any(k.startswith("SITE ") for k in tr) and all(v < 8 for v in old.values()) and not new, f"{old} {new} {tr}")
        elif src[to] == EX:
            check(f"users path {name}: new connections only through the exit, the old path silent in 8 s", not any(k.startswith("SITE ") and k != f"SITE {EX}" for k in tr) and all(v < 8 for k, v in old.items() if k != EX), f"{old} {tr}")
        if src[cur] != "-":
            check(f"users path {name}: the old long connection ends (doesn't hang) within 15 s", any("END" in s and x - t < 15 for x, s in rows(LO, t)), str(endl[:4]))
        cur = to
        time.sleep(24)
    # лимит и срок посреди скачивания
    g = add("g", "g-lim", "direct")
    o = add("o", "o-other", "direct")
    time.sleep(12)
    _, G = cl("long", "g-lim", f"{S2}:8095", 90, 0, "BULKq", bind="192.0.2.49")
    _, O = cl("long", "o-other", f"{S2}:8095", 160, 0, "OTHER", bind="192.0.2.50")
    t = now()
    r = A.call("PUT", "limits/" + q(g), {"quota_gb": 0.01, "period": "total", "expires": None})
    seen = []
    for _ in range(9):
        time.sleep(5)
        c = next((c for c in A.call("GET", "state").get("clients") or [] if c.get("public_key") == g), {})
        seen.append((round(now() - t), c.get("enabled"), c.get("traffic")))
    e = [x for x in rows(G) if "END" in x[1]]
    res(f"users quota 10.7 MB during a download of 1 MB/s: API {str(r)[:120]}; {e or rows(G)}; events {events(t)[:3]}; the panel's counter {str(seen)[:700]}; the site sent {sites('tcp', S2, 'BULKq')}; limits {next((c.get('limits') for c in A.call('GET', 'state').get('clients') or [] if c.get('public_key') == g), None)}; the server's total {str(A.call('GET', 'state').get('traffic'))[:300]}")
    check("users quota: cut not later than two passes after the limit", bool(e) and e[0][0] - t < 34, f"+{e[0][0] - t:.1f}s" if e else "never")
    A.call("PUT", "limits/" + q(g), {"quota_gb": None, "period": "total", "expires": None})
    time.sleep(4)
    _, G = cl("long", "g-lim", f"{S2}:8095", 60, 0, "EXP", bind="192.0.2.49")
    time.sleep(3)
    t = now()
    A.call("PUT", "limits/" + q(g), {"quota_gb": None, "period": "total", "expires": int(t) + 8})
    time.sleep(32)
    e = [x for x in rows(G, t) if "END" in x[1]]
    check("users expiry during a connection: cut within 12 s of the time", bool(e) and 7 <= e[0][0] - t < 21, f"+{e[0][0] - t - 8:.1f}s after it" if e else "never")
    check("users limits: another user's connection never noticed", not [x for x in rows(O) if "END" in x[1] or "GAP" in x[1]], str(rows(O)[-2:]))
    # срок кончился, пока SOCKS5 выключен; включение — ни одного входа
    A.call("PUT", "limits/" + q(g), {"quota_gb": None, "period": "total", "expires": None})
    time.sleep(3)
    A.call("PUT", "limits/" + q(g), {"quota_gb": None, "period": "total", "expires": int(now()) + 6})
    A.call("PUT", "server", {"socks": {"on": False}})
    time.sleep(12)
    _, G = cl("tries", "g-lim", f"{S2}:8095", 40, 0.02, "gexp", bind="192.0.2.49")
    _, O = cl("tries", "o-other", f"{S2}:8095", 40, 0.02, "ogood", bind="192.0.2.50")
    time.sleep(3)
    A.call("PUT", "server", {"socks": {"on": True}})
    time.sleep(45)
    tg, to_ = tally(G), tally(O)
    check("users expired while SOCKS5 was off: not one login after it is on", not any(k.startswith(("SITE", "REP", "CS")) for k in tg), f"expired {tg}; another {to_}")
    # адрес по наследству
    a1 = add("heir-a", "heir-a", "direct")
    time.sleep(12)
    ipa = peers().get("heir-a")
    _, LA = cl("long", "heir-a", f"{S1}:8095", 60, 0, "HEIRA", bind="192.0.2.53")
    _, UA = cl("uflow", "heir-a", f"{S1}:8096", 60, 0.002, "HEIRAU", bind="192.0.2.53")
    time.sleep(5)
    had = bool(sites("tcp", S1, "HEIRA")) and bool(sites("udp", S1, "HEIRAU"))
    t = now()
    A.call("DELETE", "users/" + q(a1))
    b1 = A.call("POST", "users", {"name": "heir-b", "proto": "socks", "login": "heir-b", "password": "Stand3b-pass"}).get("public_key")
    t1 = now()
    ipb = peers().get("heir-b")
    _, TB = cl("tries", "heir-b", f"{S1}:8095", 30, 0.02, "HEIRB", bind="192.0.2.54")
    _, UB = cl("uflow", "heir-b", f"{S1}:8096", 30, 0.002, "HEIRBU", bind="192.0.2.54")
    time.sleep(38)
    la = {k: round(v[1] - t, 2) for k, v in list(sites("tcp", S1, "HEIRA").items()) + list(sites("udp", S1, "HEIRAU").items())}
    res(f"users heir: A {ipa} (Direct, reached SITE1: {had}) deleted and B added in {t1 - t:.2f}s with {ipb}; A's last packet at the site {la}; B (general rules: SITE1 is behind the dead exit) {tally(TB)}")
    check("users heir: the new user with the same address goes only by his own rules", ipa == ipb and had and not any(k.startswith("SITE ") for k in tally(TB)) and not sites("udp", S1, "HEIRBU"), f"{tally(TB)} udp {sites('udp', S1, 'HEIRBU')}")
    check("users heir: the deleted user's connections die at once", all(v < 1.5 for v in la.values()), str(la))
    # docker pause под удалением
    z = add("z", "z-pause", "direct")
    time.sleep(12)
    _, LZ = cl("long", "z-pause", f"{S2}:8095", 70, 0, "PAUSE", bind="192.0.2.55")
    time.sleep(4)
    run("docker pause awg-router-socks")
    t = now()
    time.sleep(1)
    r = A.call("DELETE", "users/" + q(z))
    dt = now() - t - 1
    tv = now()
    v = view()
    res(f"users paused input: DELETE answered {str(r)[:80]} in {dt:.1f}s; «Server» in {now() - tv:.1f}s: running={v.get('running')} listening={v.get('listening')}")
    time.sleep(22)
    v = view()
    res(f"users paused input for 25 s: running={v.get('running')} listening={v.get('listening')} events {events(t)}")
    run("docker unpause awg-router-socks")
    t2 = now()
    time.sleep(6)
    _, TZ = cl("tries", "z-pause", f"{S2}:8095", 3, 0.2, "ztry", bind="192.0.2.55")
    time.sleep(10)
    lz = {k: round(x[1] - t2, 2) for k, x in sites("tcp", S2, "PAUSE").items()}
    check("users paused input: after it wakes up the deleted user has nothing", all(x < 0.5 for x in lz.values()) and not any(k.startswith(("SITE", "REP")) for k in tally(TZ)), f"last bytes +{lz}s; old login {tally(TZ)}")


# ================================================================================================ calm
def calm():
    setup()
    add("b", "b-gen")
    time.sleep(5)
    _, B = cl("tries", "b-gen", f"{S2}:8095", 1500, 0.1, "b", bind="192.0.2.44")
    _, LO = cl("long", "b-gen", f"{S2}:8095", 1500, 0, "CALM", bind="192.0.2.47")
    r = A.call("PUT", "server", {"socks": {"extra_hosts": ["one.one.one.one"], "client_host": "one.one.one.one"}, "confirm": True})
    time.sleep(75)
    f = SDIR + "/run/input.json"
    look = lambda: (os.stat(f).st_mtime, stats().get("reloads"), run("iptables -S INPUT | grep -c awgr-socks").stdout.strip())  # noqa: E731
    x0, t = look(), now()
    time.sleep(300)
    x1 = look()
    check("calm: 5 minutes without changes (an incoming address by name with several A): the program's file, reloads and rules stay", x0 == x1, f"{x0} → {x1}; events {events(t)}; input.json public {json.load(open(f)).get('public')}; set {str(r)[:60]}")
    # Docker не отвечает 45 с
    t = now()
    run("kill -STOP $(pidof dockerd)")
    time.sleep(120)
    v = view()
    mid = tally(B, t + 1)
    run("kill -CONT $(pidof dockerd)")
    time.sleep(25)
    check("calm Docker silent: the journal doesn't say that SOCKS5 doesn't work", not any("socks" in str(e) for e in events(t)), str(events(t)))
    res(f"calm Docker silent for 120 s: the user {mid}; the panel then running={v.get('running')} listening={v.get('listening')}; events {events(t)}")
    check("calm Docker silent: users go on, the long connection lives", all(k.startswith("SITE ") for k in mid) and not [s for _, s in rows(LO) if "END" in s], f"{tally(B, t)} {rows(LO)[-2:]}")
    # нет файла стража, панель остановлена, вход перезапущен
    run("docker stop -t 12 awg-router")
    t = now()
    time.sleep(5)
    res(f"calm the panel stopped (the usual way): the user {tally(B, t)}")
    check("calm the panel stopped: users go on", all(k.startswith("SITE ") for k in tally(B, t)), str(tally(B, t)))
    run("docker start awg-router")
    for _ in range(60):
        if "error" not in A.call("GET", "state"):
            break
        time.sleep(1)
    A.call("POST", "login", {"password": os.environ["PANEL_PW"]})
    # «Вернуть всё напрямую» с «DNS на сервере»: имена у программы входа
    r = A.call("PUT", "server", {"panel_dns": True, "panel_dns_enc": "plain", "client_dns": [c5.SDNS], "confirm": True})
    res(f"calm DNS on the server: {str(r)[:200]}")
    A.call("PUT", "settings", {"on_stop": "restore"})
    time.sleep(25)
    _, N = cl("tries", "b-gen", "site2.p5c:8095", 200, 0.2, "names", bind="192.0.2.56")
    _, LR = cl("long", "b-gen", f"{S2}:8095", 200, 0, "REST", bind="192.0.2.57")
    time.sleep(8)
    res(f"calm DNS on the server: by name {tally(N)}")
    t = now()
    run("docker stop -t 15 awg-router")
    t2 = now()
    time.sleep(20)
    res(f"calm «send everything direct»: the stop took {t2 - t:.1f}s; by address {tally(B, t)}; by name {tally(N, t2 + 1)}; the long connection {rows(LR, t)[:3]}")
    check("calm «send everything direct»: users go on, by name too", all(k.startswith("SITE ") for k in tally(B, t2 + 8)) and all(k.startswith("SITE ") for k in tally(N, t2 + 8)), f"{tally(B, t2 + 8)} {tally(N, t2 + 8)}")
    run("docker update --restart no awg-router; systemctl restart docker", 120)
    time.sleep(20)
    last = tally(B, now() - 8)
    check("calm Docker restarted without the panel: the port is closed", all(k.startswith(("NOCONN", "SILENT")) for k in last), str(last))
    res("calm containers without the panel: " + run("docker ps -a --format '{{.Names}} {{.Status}}' | tr '\\n' ';'").stdout)
    run("docker update --restart unless-stopped awg-router")
    run("docker start awg-router")
    for _ in range(60):
        if "error" not in A.call("GET", "state"):
            break
        time.sleep(1)
    A.call("POST", "login", {"password": os.environ["PANEL_PW"]})
    b0, b1 = back(B, now() - 1, 60)
    res(f"calm the panel started again: the user {tally(B, now() - 4)}")
    # с новым адресом по имени и без файла стража: панель работает, вход перезапущен
    run("docker stop -t 12 awg-router")
    g = SDIR + "/run/guard.nft"
    os.rename(g, g + ".off")
    run("docker restart -t 2 awg-router-socks")
    time.sleep(8)
    pid = run("pgrep -f 'python3 -m app.socksinput'").stdout.split()
    check("calm no guard file: the program isn't started, the port is closed", not pid and all(k.startswith("NOCONN") for k in tally(B, now() - 4)), f"pid {pid} {tally(B, now() - 4)}")
    os.unlink(g + ".off")
    t = now()
    run("docker start awg-router")
    b0, b1 = back(B, t, 120)
    res(f"calm no guard file: the panel is back — the user after {round(b1, 1)}s")
    check("calm no guard file: the panel brings the input back by itself", b1 != -1, f"{tally(B, now() - 5)} pids {run('docker ps --format {{.Names}}').stdout.split()}")
    for _ in range(60):
        if "error" not in A.call("GET", "state"):
            break
        time.sleep(1)
    A.call("POST", "login", {"password": os.environ["PANEL_PW"]})
    res(f"calm no guard file: «Server» {({k: view().get(k) for k in ('running', 'listening')})}; events {events(t)}; the guard file is back: {os.path.exists(g)}; the panel's log: {run('tail -400 /opt/awg-router/data/*.log 2>/dev/null | grep -i socks5 | tail -4').stdout!r}")
    A.call("PUT", "server", {"socks": {"on": False}})
    time.sleep(3)
    t = now()
    A.call("PUT", "server", {"socks": {"on": True}})
    b0, b1 = back(B, t, 60)
    res(f"calm no guard file: after «off» and «on» the user is back after {round(b1, 1)}s")


# ================================================================================================ away: только «Вернуть всё напрямую» с «DNS на сервере»
def away():
    setup()
    res(f"calm everything direct (the DNS of the server takes the default way): {str(A.call('PUT', 'routing', {'default': 'direct', 'rules': []}))[:80]}")
    add("b", "b-gen")
    time.sleep(5)
    _, B = cl("tries", "b-gen", f"{S2}:8095", 600, 0.1, "b", bind="192.0.2.44")
    # «Вернуть всё напрямую» с «DNS на сервере»: имена у программы входа
    r = A.call("PUT", "server", {"panel_dns": True, "panel_dns_enc": "plain", "client_dns": [c5.SDNS], "confirm": True})
    res(f"calm DNS on the server: {str(r)[:200]}")
    A.call("PUT", "settings", {"on_stop": "restore"})
    time.sleep(25)
    _, N = cl("tries", "b-gen", "site2.p5c:8095", 200, 0.2, "names", bind="192.0.2.56")
    _, LR = cl("long", "b-gen", f"{S2}:8095", 200, 0, "REST", bind="192.0.2.57")
    time.sleep(8)
    res(f"calm DNS on the server: by name {tally(N)}")
    t = now()
    run("docker stop -t 15 awg-router")
    t2 = now()
    time.sleep(20)
    res(f"calm «send everything direct»: the stop took {t2 - t:.1f}s; by address {tally(B, t)}; by name {tally(N, t2 + 1)}; the long connection {rows(LR, t)[:3]}")
    check("calm «send everything direct»: users go on, by name too", all(k.startswith("SITE ") for k in tally(B, t2 + 8)) and all(k.startswith("SITE ") for k in tally(N, t2 + 8)), f"{tally(B, t2 + 8)} {tally(N, t2 + 8)}")
    run("docker update --restart no awg-router; systemctl restart docker", 120)
    time.sleep(20)
    last = tally(B, now() - 8)
    check("calm Docker restarted without the panel: the port is closed", all(k.startswith(("NOCONN", "SILENT")) for k in last), str(last))
    res("calm containers without the panel: " + run("docker ps -a --format '{{.Names}} {{.Status}}' | tr '\\n' ';'").stdout)


# ================================================================================================ hang: открытое соединение после смены пути
def hang():
    """С решений Ч, части 5 (Ч6.27): обрыв сразу и у приложения, которое только читает; соединение того же пользователя, чей путь
    не менялся (своё правило к SITE1 — «Напрямую»), его поток UDP и соединение другого пользователя живут через все смены."""
    up, dead = setup()
    # сайт — за подменой адреса сервера, пакет с внутренним адресом до него не доходит (как в hang2): его сброс прямо на
    # 10.8.… закрывал соединение раньше, чем панель, и обрыв панелью в режиме хоста было не видно
    run("""iptables -t nat -I POSTROUTING -s 10.8.0.0/16 -o usite0 -j MASQUERADE
ip netns exec usite nft insert rule inet cnt i ip saddr { 10.8.0.0/16, 10.255.255.0/24 } counter drop
command -v conntrack || apt-get install -y -qq conntrack""")
    net = "nsenter -t $(docker inspect -f '{{.State.Pid}}' awg-router-net) -n" if MODE == "container" else ""

    def look(when):
        sip = peers().get("d-path")
        ct = run(f"{net} conntrack -L -p tcp --dport 8095 2>/dev/null; {net} conntrack -L -p tcp --sport 8095 2>/dev/null").stdout.splitlines()
        res(f"hang look {when}: {[re.sub(chr(92) + 's+', ' ', x)[:210] for x in ct if f'={sip} ' in x]}")
    d, e2 = add("d", "d-path", "direct"), add("e", "e-path", "direct")
    lid = A.call("POST", "lists", {"kind": "manual", "source": f"{S1}/32", "name": "hang-s1"}).get("id")
    keep = [{"lists": [lid], "outbound": "direct"}]
    A.call("PUT", "clients/" + q(d), {"outbound": "direct", "rules_mode": "custom", "rules": keep})
    time.sleep(12)
    cur = "direct"
    KEEP = cl("long", "d-path", f"{S1}:8095", 460, 0, "KEEP", bind="192.0.2.51")[1]
    OTHER = cl("long", "e-path", f"{S2}:8095", 460, 0, "OTHER", bind="192.0.2.52")[1]
    UDP = cl("uflow", "d-path", f"{S1}:8096", 460, 0.1, "UDPK", bind="192.0.2.53")[1]
    for i, (name, to) in enumerate([("direct → own exit", f"up:{up}"), ("own exit → direct", "direct"),
                                       ("direct → own exit again", f"up:{up}"), ("own exit → direct again", "direct"), ("direct → Block", "block")]):
        logs = {k: cl("long", "d-path", f"{S2}:8095", 70, ev, f"{k}{i}", bind="192.0.2.4%d" % (6 + j))[1]
                for j, (k, ev) in enumerate((("READ", 0), ("SEND", 2)))}                    # SEND — приложение само шлёт раз в 2 с (мессенджер)
        time.sleep(5)
        look(name + ", before")
        t = now()
        A.call("PUT", "clients/" + q(d), {"outbound": to, "rules_mode": "custom", "rules": keep})
        time.sleep(1.5)
        look(name + ", +1.5 s")
        time.sleep(43)
        r = run("docker logs --since 60s awg-router 2>&1 | grep 'new path' | tail -4")
        res(f"hang {name}: the panel's log: {r.stdout.strip()!r}")
        for k, f in logs.items():
            r = [(round(x - t, 1), s.split(" last")[0]) for x, s in rows(f, t)]
            e0 = [x for x, s in r if s.startswith("END")]
            check(f"hang {name}, the app {'only reads' if k == 'READ' else 'sends every 2 s'}: cut at once, not left hanging", bool(e0) and e0[0] < 15 and bool(rows(f)), str(r[:3]))
            e = [x for x, s in r if s.startswith("END")]
            res(f"hang {name}, the app {'only reads' if k == 'READ' else 'sends every 2 s'}: {'ended at +%ss' % e[0] if e else 'hangs for 45 s'}; {r[:3]}")
        for nm, f in (("of the same user whose path did not change", KEEP), ("of another user", OTHER)):
            end = [s for _, s in rows(f) if s.startswith("END") or s.startswith("NOSTART")]
            check(f"hang {name}: the connection {nm} lives", bool(rows(f)) and not end, str(rows(f)[-2:]))
        rp = [int(s.split()[1]) for x, s in rows(UDP, t) if s.startswith("REPLIES")]
        res(f"hang {name}: the same user's UDP flow after the change, replies a second: {rp[:12]}")
        st_ = stats()
        res(f"hang {name}: the program: cut {st_.get('cut')} dropped {st_.get('dropped')}")
        time.sleep(28)
        cur = to
    res(f"hang: the last path {cur != 'direct'}")


# ================================================================================================ np: смена порта сразу после того, как программа получила порт
def knock(p, secs, out, stop):
    """Снаружи, раз в 10 мс: отвечает ли порт (соединение установлено) — при одной «Из локальной сети» не должен ни разу."""
    code = ("import socket,sys,time,threading\n"
            "h,p,e=sys.argv[1],int(sys.argv[2]),time.time()+float(sys.argv[3])\n"
            "def k():\n"
            "    t=time.time(); s=socket.socket(socket.AF_INET); s.settimeout(0.25)\n"
            "    try:\n"
            "        s.bind(('192.0.2.58',0)); s.connect((h,p)); r='OPEN'\n"
            "    except ConnectionRefusedError: r='REFUSED'\n"
            "    except OSError: r='SILENT'\n"
            "    s.close(); print('%.3f %s'%(t,r),flush=True)\n"
            "while time.time()<e:\n"
            "    threading.Thread(target=k,daemon=True).start(); time.sleep(0.01)\n"
            "time.sleep(0.4)\n")
    x = subprocess.Popen(["ip", "netns", "exec", "uout", "python3", "-c", code, OUT4, str(p), str(secs)], stdout=open(out, "w"), stderr=subprocess.DEVNULL)
    bg.append(x)
    return x


def np():
    setup()
    add("b", "b-gen")
    r = A.call("PUT", "server", {"socks": {"accept": {"internet": False, "local": True}}})
    time.sleep(25)
    res(f"np only the local network: {str(r)[:60]}")
    bad_all = []
    plan = [("no change for 25 s (control)", None), ("the program restarted", 0), ("the program restarted", 2), ("the port changed a moment ago", 0), ("the port changed a moment ago", 2), ("the port changed 25 s ago (control)", 25)] * 2
    for i, (name, wait) in enumerate(plan):
        if "restarted" in name:
            old = port()
            run("kill -9 $(pgrep -f 'python3 -m app.socksinput' | head -1)")
        elif "ago" in name:
            A.call("PUT", "server", {"socks": {"port": 21000 + i * 10}, "confirm": True})
            old = port()
        else:
            old = port()
        for _ in range(400):                        # порт снова у программы
            st = stats()
            if old in (st.get("tcp") or []):
                break
            time.sleep(0.05)
        time.sleep(wait or 0)
        fn = f"{LOGS}/knock{i}.log"
        x = knock(old, 8, fn, None)
        time.sleep(1)
        t = now()
        A.call("PUT", "server", {"socks": {"port": 22000 + i * 10}, "confirm": True})
        x.wait(20)
        rw = rows(fn)
        op = [round(a - t, 2) for a, s in rw if s == "OPEN"]
        bad_all += op
        res(f"np port {'in use'}: {name}{'' if not wait else ', +%ss' % wait}: the old port from the internet {({k: len([1 for _, s in rw if s == k]) for k in ('SILENT', 'REFUSED', 'OPEN')})}{'; open from +%.2f to +%.2fs' % (op[0], op[-1]) if op else ''}")
        time.sleep(25)
    check("np: the old port never answers the internet while only the local network is allowed", not bad_all, f"{len(bad_all)} answers")


# ================================================================================================ hang2: то же у клиента WireGuard рядом и почему висит
def wg_client():
    """Клиент WireGuard панели в сети uapp (amneziawg-go из образа панели). → ключ"""
    r = A.call("PUT", "server", {"wg": {"on": True}, "confirm": True})
    res(f"hang2 WireGuard on: {str(r)[:120]}")
    time.sleep(25)
    u = A.call("POST", "users", {"name": "wgc", "proto": "wg"})
    pk = u.get("public_key")
    conf = str(A.call("GET", "users/" + q(pk) + "/config").get("conf") or "")
    addr = re.search(r"^Address *= *([0-9.]+)", conf, re.M)[1]
    prt = re.search(r"^Endpoint *= *.*:([0-9]+) *$", conf, re.M)[1]
    keep = [x for x in conf.splitlines() if not re.match(r"(Address|DNS|MTU|AllowedIPs|Endpoint|PersistentKeepalive)", x)]
    open(LOGS + "/wgc.conf", "w").write("\n".join(keep) + f"\nAllowedIPs = 0.0.0.0/0\nEndpoint = 10.252.0.1:{prt}\nPersistentKeepalive = 5\n")
    x = run(f"""docker cp awg-router:/usr/bin/awg /usr/local/bin/f-awg; docker cp awg-router:/usr/bin/amneziawg-go /usr/local/bin/f-awg-go
ip netns add uapp; ip link add ua0 type veth peer name ua1; ip link set ua1 netns uapp; ip addr add 10.252.0.1/30 dev ua0; ip link set ua0 up
ip netns exec uapp sh -c 'ip addr add 10.252.0.2/30 dev ua1; ip link set ua1 up; ip link set lo up'
iptables -t nat -A POSTROUTING -s 10.252.0.0/30 -j MASQUERADE
for c in DOCKER-USER FORWARD; do iptables -I $c -i ua0 -j ACCEPT; iptables -I $c -o ua0 -j ACCEPT; done 2>/dev/null
ip netns exec uapp /usr/local/bin/f-awg-go uapp0 >/dev/null 2>&1; sleep 1; ip netns exec uapp /usr/local/bin/f-awg setconf uapp0 {LOGS}/wgc.conf
ip netns exec uapp sh -c 'ip addr add {addr}/32 dev uapp0; ip link set uapp0 up; ip route add {S1}/32 dev uapp0; ip route add {S2}/32 dev uapp0'
sleep 4; ip netns exec uapp curl -s -m 6 http://{S2}:8090/x""")
    res(f"hang2 the WireGuard client reaches the site: {x.stdout[-60:]!r} {x.stderr[-160:]!r}")
    return pk, addr


def wg_exit():
    """Решения Ч, часть 2: выход AmneziaWG — сервер amneziawg-go в своей сети uex2 (198.51.100.6), за ним подмена адреса к сайту."""
    run(f"""docker cp awg-router:/usr/bin/awg /usr/local/bin/f-awg; docker cp awg-router:/usr/bin/amneziawg-go /usr/local/bin/f-awg-go
ip netns add uex2; ip link add ux0 type veth peer name ux1; ip link set ux1 netns uex2; ip addr add 198.51.100.5/30 dev ux0; ip link set ux0 up
ip netns exec uex2 sh -c 'ip addr add 198.51.100.6/30 dev ux1; ip link set ux1 up; ip link set lo up; ip route add default via 198.51.100.5; sysctl -qw net.ipv4.ip_forward=1'
ip netns exec uex2 iptables -t nat -A POSTROUTING -o ux1 -j MASQUERADE
for c in DOCKER-USER FORWARD; do iptables -I $c -i ux0 -j ACCEPT; iptables -I $c -o ux0 -j ACCEPT; done 2>/dev/null""")
    key = lambda: run("/usr/local/bin/f-awg genkey").stdout.strip()  # noqa: E731
    pub = lambda k: run(f"echo {k} | /usr/local/bin/f-awg pubkey").stdout.strip()  # noqa: E731
    sk, ck = key(), key()
    obf = "Jc = 4\nJmin = 40\nJmax = 70\nS1 = 33\nS2 = 66\nH1 = 1234561\nH2 = 1234562\nH3 = 1234563\nH4 = 1234564\n"
    open(LOGS + "/ex2.conf", "w").write(f"[Interface]\nPrivateKey = {sk}\nListenPort = 5555\n{obf}[Peer]\nPublicKey = {pub(ck)}\nAllowedIPs = 10.66.0.2/32\n")
    x = run(f"""ip netns exec uex2 /usr/local/bin/f-awg-go uex20 >/dev/null 2>&1; sleep 1; ip netns exec uex2 /usr/local/bin/f-awg setconf uex20 {LOGS}/ex2.conf
ip netns exec uex2 sh -c 'ip addr add 10.66.0.1/24 dev uex20; ip link set uex20 up'; rm -f {LOGS}/ex2.conf""")
    conf = f"[Interface]\nPrivateKey = {ck}\nAddress = 10.66.0.2/32\n{obf}\n[Peer]\nPublicKey = {pub(sk)}\nEndpoint = 198.51.100.6:5555\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 5\n"
    r = A.call("POST", "upstreams", {"name": "awg-exit", "config": conf, "fallback": "block"})
    up2, u = r.get("id"), {}
    for _ in range(45):
        u = next((x for x in A.call("GET", "state").get("upstreams") or [] if x.get("id") == up2), {})
        if (u.get("health") or {}).get("state") in ("up", "ok"):
            break
        time.sleep(2)
    res(f"setup: the AmneziaWG exit {up2}: {json.dumps(u.get('health'))[:160]} {x.stderr[-100:]!r} {str(r)[:80] if not up2 else ''}")
    return up2


def hang2():
    up, dead = setup()
    # сайт — «в интернете»: сервер подменяет адрес к нему (как на настоящем выходе в сеть), а пакет с внутренним адресом клиента
    # до него не доходит (иначе сайт ответил бы сбросом прямо на 10.8.…, чего в интернете не бывает)
    run("""iptables -t nat -I POSTROUTING -s 10.8.0.0/16 -o usite0 -j MASQUERADE
ip netns exec usite nft insert rule inet cnt i ip saddr { 10.8.0.0/16, 10.255.255.0/24 } counter drop""")
    up2 = wg_exit()
    d = add("d", "d-path", "direct")
    w, wip = wg_client()
    sip = peers().get("d-path")
    net = "nsenter -t $(docker inspect -f '{{.State.Pid}}' awg-router-net) -n" if MODE == "container" else ""
    run("command -v conntrack || apt-get install -y -qq conntrack")

    def both(to):
        for pk in (d, w):
            A.call("PUT", "clients/" + q(pk), {"outbound": to, "rules_mode": "custom", "rules": []})

    def look():
        ct = run(f"{net} conntrack -L -p tcp --dport 8095 2>/dev/null; {net} conntrack -L -p tcp --sport 8095 2>/dev/null").stdout.splitlines()
        ct = [re.sub(r"\s+", " ", x)[:230] for x in ct if f"={sip} " in x or f"={wip} " in x]
        dr = run("nft list table inet awgr_out 2>/dev/null | grep -o 'packets [0-9]*'; ip netns exec usite nft list chain inet cnt i | grep -o 'packets [0-9]* bytes [0-9]* drop'").stdout.split()
        return ct[:8], dr
    for i, (name, frm, to) in enumerate([("own exit → direct", f"up:{up}", "direct"), ("own exit → AmneziaWG exit", f"up:{up}", f"up:{up2}"),
                                           ("AmneziaWG exit → direct", f"up:{up2}", "direct"), ("own exit → direct", f"up:{up}", "direct")]):
        both(frm)
        time.sleep(20)
        logs = {}
        for j, (who, ev) in enumerate((("SOCKS5 reads", 0), ("SOCKS5 sends", 2), ("WireGuard reads", 0), ("WireGuard sends", 2))):
            tag = f"H{i}{j}"
            logs[who] = (cl("long", "d-path", f"{S2}:8095", 200, ev, tag, bind="192.0.2.4%d" % (5 + j)) if who[0] == "S" else
                         cl("long", "-", f"{S2}:8095", 200, ev, tag, ns="uapp", bind="-", proxy="-"))[1]
        time.sleep(6)
        c0, d0 = look()
        t = now()
        both(to)
        time.sleep(20)
        c1, d1 = look()
        time.sleep(150)
        for who, f in logs.items():
            r = [(round(x - t, 1), s.split(" last")[0]) for x, s in rows(f, t)]
            e = [x for x, s in r if s.startswith("END") and not s.startswith("END time")]
            res(f"hang2 #{i} {name}, {who}: {'ended at +%ss' % e[0] if e else 'hangs for 170 s'}; {r[:4]}{'' if rows(f) else ' NO START'}")
        res(f"hang2 #{i} {name}: conntrack of the router before {c0}")
        res(f"hang2 #{i} {name}: conntrack of the router 20 s after {c1}; dropped by awgr_out: {d0} → {d1}")
        time.sleep(30)


# ================================================================================================ acct: считает ли таблица учёта трафик пользователя SOCKS5
def acct():
    up, dead = setup()
    g = add("g", "g-lim", "direct")
    h = add("h", "h-exit", f"up:{up}")
    time.sleep(14)
    cl("long", "g-lim", f"{S2}:8095", 40, 0, "BULKg", bind="192.0.2.49")
    cl("long", "h-exit", f"{S2}:8095", 40, 0, "BULKh", bind="192.0.2.50")
    time.sleep(60)
    net = "nsenter -t $(docker inspect -f '{{.State.Pid}}' awg-router-net) -n" if MODE == "container" else ""
    for who, pk in (("g-lim", g), ("h-exit", h)):
        ip = peers().get(who)
        rw = run(f"{net} nft list table ip awgr_acct | tr ',' '\\n' | grep -F '{ip} ' | tr -s ' \\t'").stdout.split("\n")
        c = next((c for c in A.call("GET", "state").get("clients") or [] if c.get("public_key") == pk), {})
        res(f"acct {who} {ip}: the site sent {[v[2] for k, v in site().items() if k.split()[2] == 'BULK' + who[0]]}; the accounting table {rw[:4]}; the panel's record {c.get('traffic')}")
    res(f"acct the exit's own total: {[(u.get('name'), u.get('traffic')) for u in A.call('GET', 'state')['upstreams']]}"[:500])


# ================================================================================================ odd: пароли, страж, который не встаёт
def odd():
    setup()
    pk = add("b", "b-gen")
    add("p", "p-block", "block")
    W = "Stand3b-pass"
    socks_clients = lambda: [c for c in A.call("GET", "state").get("clients") or [] if c.get("proto") == "socks"]  # noqa: E731
    f = SDIR + "/run/input.json"
    time.sleep(12)
    _, B = cl("tries", "b-gen", f"{S2}:8095", 1500, 0.1, "b", bind="192.0.2.44")
    cl("tries", "p-block", f"{S1}:8095", 1500, 0.1, "p", bind="192.0.2.42")
    cl("tries", "b-gen", f"{S2}:8095", 20, 0.5, "wrong", bind="192.0.2.45", pwd="Wrong-pass-3b")
    time.sleep(25)
    # 3б.05: где лежит пароль открыто
    A.call("PUT", "users/" + q(pk), {"name": "b2"})
    run("docker exec awg-router-socks env > %s/pw-env; docker exec awg-router env >> %s/pw-env" % (LOGS, LOGS))
    places = {
        "docker inspect": "docker inspect $(docker ps -aq)", "docker logs": "for c in $(docker ps -aq); do docker logs $c 2>&1; done",
        "ps": "ps axwwe -o args | grep -v cl3b.py | grep -v 'grep -cE'", "environ": f"cat {LOGS}/pw-env; for c in awg-router awg-router-socks awg-router-net; do cat /proc/$(docker inspect -f '{{{{.State.Pid}}}}' $c)/environ; done",
        "journal": "journalctl -b --no-pager | grep -v cl3b.py | grep -v sudo", "events": f"cat {LOGS}/pw-events", "state and server": f"cat {LOGS}/pw-state"}
    open(LOGS + "/pw-events", "w").write(json.dumps(A.call("GET", "state").get("events"), ensure_ascii=False))
    open(LOGS + "/pw-state", "w").write(json.dumps([A.call("GET", "state"), A.call("GET", "server")], ensure_ascii=False))
    n = {k: int(run(f"({c}) 2>/dev/null | tr '\\0' '\\n' | grep -cE -- '{W}|Wrong-pass-3b'").stdout.strip() or -1) for k, c in places.items()}
    check("odd passwords: none in Docker's description, logs, processes, environment, the journal, events, the state", not any(n.values()), str(n))
    files = run(f"grep -rlsaE -- '{W}|Wrong-pass-3b' /opt/awg-router /var/log /tmp /run /var/lib/docker/containers /etc 2>/dev/null | xargs -r -d '\\n' stat -c '%a %U %n'").stdout.split("\n")
    files = [x for x in files if x and "c5" not in x]
    check("odd passwords: in plain only in the panel's own file, root only", files == ["600 root " + SDIR + "/socks.conf"], str(files))
    res(f"odd passwords: folders {run(f'stat -c %a:%U:%n {SDIR} {SDIR}/run {f} {SDIR}/run/socks.log {SDIR}/clientsTable; getfacl -p {SDIR}/run/socks.log 2>/dev/null | grep -v ^#').stdout.split()}; a wrong login in socks.log: {run(f'tail -3 {SDIR}/run/socks.log').stdout[-400:]!r}")
    one = next((c for c in socks_clients() if c.get("public_key") == pk), {})
    res(f"odd passwords: the state gives for a SOCKS5 user the fields {sorted(one)}")
    # обрыв записи: файлы с паролем после kill -9 панели посреди правок
    for i in range(6):
        ps = [subprocess.Popen(["bash", "-c", "true"])]
        import threading
        th = [threading.Thread(target=lambda k=k: A.call("POST", "users", {"name": f"k{i}-{k}", "proto": "socks", "login": f"k{i}{k}-user", "password": W})) for k in range(8)]
        for x in th:
            x.start()
        time.sleep(0.05 + 0.07 * i)
        run("docker kill -s KILL awg-router")
        for x in th:
            x.join(20)
        run("docker start awg-router")
        for _ in range(60):
            if "http_error" not in A.call("GET", "state") and "error" not in A.call("GET", "state"):
                break
            time.sleep(1)
        ps[0].wait()
    time.sleep(15)
    left = run(f"find /opt/awg-router -name '*.awgr-*' -printf '%m %u %p %s\\n'; find /opt/awg-router -name '*.tmp' -printf '%m %u %p\\n'").stdout.split("\n")[:-1]
    conf = open(SDIR + "/socks.conf").read()
    api_n = len(socks_clients())
    inp = len(json.load(open(f)).get("users") or [])
    check("odd the panel killed in the middle of a write (6 times, 48 users being added): the files and the program agree", conf.count("Password") == api_n == inp, f"conf {conf.count('Password')} API {api_n} program {inp}")
    res(f"odd temporary files left after the kills: {left}")
    # 3б.07: файл стража испорчен; nft во входе не работает
    for name, brk in (("the guard file is garbage", f"printf '# awgr-guard kind=socks input=x ready=x subnet=10.0.0.0/24\\ngarbage {{\\n' > {SDIR}/run/guard.nft"),
                      ("nft in the input doesn't work", "docker exec -u 0 awg-router-socks sh -c 'f=$(command -v nft); mv $f $f.off; printf \"#!/bin/sh\\nexit 1\\n\" > $f; chmod 755 $f'")):
        t = now()
        r = run(brk)
        run("docker restart -t 2 awg-router-socks")
        t1 = now()
        time.sleep(1)
        b0, b1 = back(B, t, 60)
        v = view()
        pid = run("pgrep -f 'python3 -m app.socksinput'").stdout.split()
        end = tally(B, now() - 3)
        res(f"odd {name} and the input restarted: {(r.stdout + r.stderr)[-100:]!r} the user is back after {b1 if b1 == -1 else round(b1, 1)}s; the program runs: {bool(pid)}; «Server»: running={v.get('running')} listening={v.get('listening')}; events {events(t)}; now {end}; logs {run('docker logs --since 70s awg-router-socks 2>&1 | tail -3').stdout!r}; the restart took {t1 - t:.1f}s")
        ok = any(k.startswith("SITE ") for k in end)
        check(f"odd {name}: what the panel says is true", bool(v.get("listening")) == ok, f"listening={v.get('listening')} users {end}")
        res(f"odd {name}: the guard in the input now: {run('nsenter -t $(docker inspect -f {{.State.Pid}} awg-router-socks) -n nft list table inet awgr_sguard 2>&1 | grep -c .').stdout.strip()} lines")
    check("odd: nothing of the blocked user reached a site", not any(k.startswith("SITE ") for k in tally(LOGS + "/p.log")), str(tally(LOGS + "/p.log")))
    # вид из панели, когда программа висит
    t = now()
    run("kill -STOP $(pgrep -f 'python3 -m app.socksinput' | head -1)")
    time.sleep(50)
    v = view()
    check("odd the program hangs: an event, once", [k for _, k in events(t)].count("ev.socks_input_failed") == 1, str(events(t)))
    res(f"odd the program hangs for 50 s: «Server» running={v.get('running')} listening={v.get('listening')} events {events(t)}")
    check("odd the program hangs: the panel doesn't say it works", not v.get("listening"), str({k: v.get(k) for k in ("running", "listening", "note")}))
    run("kill -CONT $(pgrep -f 'python3 -m app.socksinput' | head -1)")
    time.sleep(15)
    run("docker stop -t 2 awg-router-socks")
    t = now()
    time.sleep(3)
    v = view()
    b0, b1 = back(B, t, 60)
    res(f"odd the input stopped by docker stop: «Server» 3 s later running={v.get('running')} listening={v.get('listening')}; back after {round(b1, 1)}s; events {events(t)}")


if __name__ == "__main__":
    grp = os.environ.get("G3B", "paths")
    try:
        {"paths": paths, "fw": fw, "users": users, "calm": calm, "odd": odd, "hang": hang, "np": np, "away": away, "hang2": hang2, "acct": acct}[grp]()
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        check(f"{grp}: the scenario reached its end", False, repr(e)[:300])
    finally:
        for p in bg:
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)

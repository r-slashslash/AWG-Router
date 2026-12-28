"""Проверка Ч, часть 1а — DNS на сервере, программа: сценарии режима контейнера на обвязке container_e2e.py router (ce.py).
Помощники — стендов частей 2а2–2а4. Свой «интернет»: D1 и D2 — два сервера DNS (DoT и обычный, ответы разные: DoT D1 — .101, D2 — .102,
обычный 53 D1 — .111, D2 — .112, сам SITE_IP:53 — .120): по адресу в ответе видно, кто ответил; журнал серверов — откуда спрошено
(«exit» — через выход, «direct» — мимо него). Группы: sw, full, path, silent, kill, ports, who. Итог — строки RESULT."""
import json
import os
import random
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

import s2c
import s3c
from s2c import res

C = None
ONLY = os.environ.get("CH1A_ONLY", "")
HERE = os.path.dirname(os.path.abspath(__file__))
D1, D2 = "198.51.100.53", "198.51.100.54"
WHO = {"203.0.113.101": "D1", "203.0.113.102": "D2", "203.0.113.111": "D1:53", "203.0.113.112": "D2:53", "203.0.113.120": "SITE:53"}
THS: list = []
W = tempfile.mkdtemp(prefix="ch1a-")


def sh(*cmd, **kw):
    kw.setdefault("check", False)
    return C.sh(*cmd, **kw)


ASK = r"""
import random,socket,struct,sys,time
name,srv,n,gap,wait,port,proto=sys.argv[1],sys.argv[2],int(sys.argv[3]),float(sys.argv[4]),float(sys.argv[5]),int(sys.argv[6]),sys.argv[7]
keep=None
for k in range(n):
    nm=name.replace("*","x%d%05d"%(k,random.randrange(99999)))
    qid=random.randrange(65536)
    q=struct.pack("!6H",qid,0x0100,1,0,0,0)+b"".join(bytes([len(p)])+p.encode() for p in nm.split("."))+b"\0"+struct.pack("!HH",1,1)
    t=time.time()
    try:
        if proto=="tcp":
            s=socket.create_connection((srv,53),wait); s.settimeout(wait); s.sendall(struct.pack("!H",len(q))+q); r=s.recv(4096)[2:]
        else:
            if port and keep: s=keep
            else:
                s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
                if port: s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("0.0.0.0",port)); keep=s
            s.settimeout(wait); s.sendto(q,(srv,53))
            while True:
                r=s.recv(4096)
                if r[:2]==q[:2]: break
        rc=r[3]&15; an=struct.unpack("!H",r[6:8])[0]
        print("%.3f"%t, "%d"%((time.time()-t)*1000), rc, socket.inet_ntoa(r[-4:]) if an else "-", nm, flush=True)
    except OSError as e:
        print("%.3f"%t, "%d"%((time.time()-t)*1000), "none", "-", nm, flush=True)
    time.sleep(gap)
"""


def askp(ns, name="*.q.test", n=1, gap=0.0, wait=12.0, srv=None, port=0, proto="udp"):
    return subprocess.Popen(s2c.ns_cmd(ns, "python3", "-c", ASK, name, srv or C.SITE_IP, str(n), str(gap), str(wait), str(port), proto),
                            stdout=subprocess.PIPE, text=True)


def rows(p):
    out = []
    for ln in p.communicate(timeout=300)[0].splitlines():
        t, ms, rc, a, nm = ln.split()
        out.append((float(t), int(ms), rc if rc == "none" else int(rc), WHO.get(a, a), nm))
    return out


def summ(rs):
    c = {}
    for _, _, rc, who, _ in rs:
        k = who if rc == 0 else {"none": "none", 5: "REFUSED", 2: "SERVFAIL", 3: "NXDOMAIN"}.get(rc, f"RC{rc}")
        c[k] = c.get(k, 0) + 1
    ms = sorted(x[1] for x in rs if x[2] != "none")
    return f"{c} ms med {ms[len(ms) // 2] if ms else '-'} max {ms[-1] if ms else '-'}"


def ask(ns, **kw):
    return summ(rows(askp(ns, **kw)))


def srvlog(k, t0, t1=None):
    """Журнал сервера k с t0: {(вид, откуда): сколько}; откуда — exit (адрес самого сайта: выход SOCKS5 стенда) | direct | страна."""
    out = {}
    for ln in open(f"{W}/d{k}.log"):
        t, kind, peer, name = ln.split()
        if float(t) < t0 or t1 and float(t) > t1 or name == ".":
            continue
        frm = "exit" if peer in (D1, D2, C.SITE_IP, "127.0.0.1", "198.51.100.80") else "direct"
        out[f"{kind}/{frm}"] = out.get(f"{kind}/{frm}", 0) + 1
    return out


def mode(k, text):
    with open(f"{W}/m{k}.tmp", "w") as f:
        f.write(text)
    os.replace(f"{W}/m{k}.tmp", f"{W}/m{k}")


def servers(eng):
    crt, key = f"{W}/c.pem", f"{W}/k.pem"
    sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2", "-subj", "/CN=d",
       "-addext", f"subjectAltName=IP:{D1},IP:{D2}", "-keyout", key, "-out", crt)
    ps = []
    for k, ip, a1, a2 in ((1, D1, "203.0.113.101", "203.0.113.111"), (2, D2, "203.0.113.102", "203.0.113.112")):
        sh("ip", "netns", "exec", C.SITE_NS, "ip", "addr", "add", f"{ip}/32", "dev", "lo")
        sh("ip", "route", "replace", f"{ip}/32", "via", C.SITE_IP)
        for ns, dev in ((C.WCLI_NS, "wgc"), (C.CLI_NS, "awgc")):
            sh(*s2c.ns_cmd(ns, "ip", "route", "replace", f"{ip}/32", "dev", dev))
        mode(k, "ok")
        open(f"{W}/d{k}.log", "w").close()
        ps.append(subprocess.Popen(["ip", "netns", "exec", C.SITE_NS, sys.executable, f"{HERE}/dsrv.py", ip, crt, key, a1, a2,
                                    f"{W}/m{k}", f"{W}/d{k}.log"]))
    # сам SITE_IP:53 — сюда приходят только запросы мимо перехвата
    open(f"{W}/d9.log", "w").close()
    ps.append(subprocess.Popen(["ip", "netns", "exec", C.SITE_NS, sys.executable, "-c", (
        "import sys,asyncio\nsys.argv=['x','%s','%s','%s','203.0.113.120','203.0.113.120','/nonexistent','%s']\n"
        "src=open('%s').read().replace('(IP, 853)','(IP, 8530)')\nexec(compile(src,'dsrv','exec'))") % (
        C.SITE_IP, crt, key, f"{W}/d9.log", f"{HERE}/dsrv.py")]))
    sh("ip", "netns", "exec", C.SITE_NS, "nft", "-f", "-", input=(
        f"table inet ch1a {{\n chain i {{\n  type filter hook input priority -10; policy accept;\n"
        f"  ip daddr {D1} tcp dport 853 tcp flags & (syn|ack) == syn counter\n  ip daddr {D2} tcp dport 853 tcp flags & (syn|ack) == syn counter\n"
        f" }}\n chain d {{\n  type filter hook input priority -9; policy accept;\n }}\n}}\n"))
    real = eng._run_dns
    eng._run_dns = lambda t, cfg, mt, state: real(t, {**cfg, "ca_file": crt}, mt, state)
    time.sleep(1.5)
    return ps


def syns():
    p = sh("ip", "netns", "exec", C.SITE_NS, "nft", "-j", "list", "chain", "inet", "ch1a", "i")
    return [e["counter"]["packets"] for x in json.loads(p.stdout)["nftables"] if "rule" in x for e in x["rule"]["expr"] if "counter" in e]


def silent(*ips):
    sh("ip", "netns", "exec", C.SITE_NS, "nft", "flush", "chain", "inet", "ch1a", "d")
    for ip in ips:
        sh("ip", "netns", "exec", C.SITE_NS, "nft", "add", "rule", "inet", "ch1a", "d", "ip", "daddr", ip, "meta", "l4proto", "{", "tcp,", "udp", "}",
           "th", "dport", "{", "53,", "853", "}", "drop")


def load(ns, rate, secs, label, wait=6, repeat=0):
    return subprocess.Popen(s2c.ns_cmd(ns, "env", f"DUMP={W}/dump-{label}.json", f"REPEAT={repeat}", sys.executable, f"{HERE}/dnsload.py", C.SITE_IP,
                                       str(rate), str(secs), "q.test", label, str(wait)), stdout=subprocess.PIPE, text=True)


def done(p):
    out = [x for x in p.communicate(timeout=300)[0].splitlines()]
    r = next((x[7:] for x in out if x.startswith("RESULT")), "no result")
    bad = [x.split("+", 1)[1] for x in out if x.startswith("T ") and not x.endswith("none 0")]
    return r + (f" | lost in seconds: {bad[:8]}" if bad else "")


def settle(eng, secs=6):
    eng.wake.set()
    time.sleep(secs)


def policy(eng, pk, **kw):
    """Выход и правила клиента — тем же путём, что окно клиента (checks.client_policy)."""
    from app import checks

    def f(s):
        nm = (s["clients"].get(pk) or {}).get("name") or "x"
        s["clients"][pk] = {**checks.client_policy(s, kw), "name": nm}
    eng.store.mutate(f)
    settle(eng)


def view(eng):
    v = eng.dns_view() or {}
    return {k: v.get(k) for k in ("state", "queries", "errors", "refused", "upstream_error", "direct_down", "dns_last") if v.get(k)}


def upst(eng, uid, **kw):
    eng.store.mutate(lambda s: [u.update(kw) for u in s["upstreams"] if u["id"] == uid])


# ------------------------------------------------------------------ sw: 1а.01, 1а.18
def sw(eng, ctx):
    wpk, apk, spk = ctx["wpk"], ctx["apk"], ctx["spk"]
    for label, setup in (("WireGuard Block, SOCKS5 the exit, AmneziaWG Direct: WireGuard's switch moves the number of SOCKS5's policy", lambda: (
                             policy(eng, wpk, outbound="block"), policy(eng, apk, outbound="direct"), policy(eng, spk, outbound="up:" + s2c.UID))),):
        if setup:
            setup()
        settle(eng, 8)
        for step, off, on in (("WireGuard", lambda: eng.srv.update_wg({"on": False}), lambda: eng.srv.update_wg({"on": True})),
                              ("SOCKS5", lambda: eng.srv.update_socks({"on": False}), lambda: eng.srv.update_socks({"on": True})),
                              ("AmneziaWG", lambda: eng.srv.update_server({"awg_on": False}), lambda: eng.srv.update_server({"awg_on": True}))):
            ns = C.WCLI_NS if step == "AmneziaWG" else C.CLI_NS
            pid = eng.dns.proc.pid if eng.dns else None
            bp = s3c.Bypass(24)
            p = load(ns, 50, 24, f"sw-{step}")
            time.sleep(4)
            s0 = syns()
            off()
            time.sleep(8)
            s1 = syns()
            from app.engine import dns as dm
            pols = json.load(open(dm.DNS_CONF))["dom"]["clients"]
            on()
            time.sleep(8)
            s2 = syns()
            got = done(p)
            pols = (pols, json.load(open(dm.DNS_CONF))["dom"]["clients"])
            res(f"SW [{label}] {step}: policies of clients in dns.json while off -> on: {pols}")
            res(f"SW [{label}] {step} off-on under the other's 50 names/s: {got}; new connections to D1/D2: off {[b - a for a, b in zip(s0, s1)]}, "
                f"on {[b - a for a, b in zip(s1, s2)]}; the same program {pid is not None and eng.dns is not None and eng.dns.proc.pid == pid}; {bp.done()}")
            C.reconnect(C.WCLI_NS)
            end = time.time() + 60
            while time.time() < end and not (ask(C.WCLI_NS, wait=2).startswith("{'D1'") and ask(C.CLI_NS, wait=2).startswith("{'D1'")):
                C.reconnect(C.WCLI_NS)
                time.sleep(2)
            res(f"SW [{label}] after {step}: WireGuard {ask(C.WCLI_NS, n=3)}, AmneziaWG {ask(C.CLI_NS, n=3)}")


# ------------------------------------------------------------------ full: 1а.02, 1а.26 (конфиг)
def full(eng, ctx):
    acts = (("servers order D2, D1", {"client_dns": f"{D2}, {D1}"}), ("servers back", {"client_dns": f"{D1}, {D2}"}),
            ("encryption plain", {"panel_dns_enc": "plain"}), ("encryption DoT", {"panel_dns_enc": "dot"}),
            ("DNS on the server off", {"panel_dns": False}), ("DNS on the server on", {"panel_dns": True}))
    for label, body in acts:
        t0 = time.time()
        s0, pid = syns(), eng.dns.proc.pid if eng.dns else None
        pa, pw = load(C.CLI_NS, 50, 14, "full-a"), load(C.WCLI_NS, 20, 14, "full-w")
        one = askp(C.CLI_NS, n=60, gap=0.2, wait=1.0, port=41000 + random.randrange(999))
        time.sleep(4)
        eng.srv.update_server(body)
        eng.wake.set()
        a, w, o = done(pa), done(pw), rows(one)
        res(f"FULL {label}: AmneziaWG {a}; WireGuard {w}; new connections {[y - x for x, y in zip(s0, syns())]}; the same program "
            f"{pid is not None and eng.dns is not None and eng.dns.proc.pid == pid}; D1 {srvlog(1, t0)} D2 {srvlog(2, t0)} SITE {srvlog(9, t0)}")
        res(f"FULL {label}: one socket all the way: first 4 s {summ([x for x in o if x[0] < t0 + 4])}; last 4 s {summ([x for x in o if x[0] > o[-1][0] - 4])}")


# ------------------------------------------------------------------ path: 1а.03, 1а.04, 1а.10, 1а.15
def path(eng, ctx):
    apk, up, dead = ctx["apk"], "up:" + s2c.UID, "up:" + s3c.DEAD

    def look(label, want, n=12, gap=0.25, secs=None):
        t0 = time.time()
        rs = rows(askp(C.CLI_NS, n=n, gap=gap, wait=6))
        a, b, s = srvlog(1, t0), srvlog(2, t0), srvlog(9, t0)
        bad = any("direct" in k for x in (a, b) for k in x) and "direct" not in want or s
        ok = all((x[2] == 0) if "answer" in want else (x[2] == 5) if "refused" in want else (x[2] in (2, "none")) for x in rs)
        res(f"PATH {label}: {summ(rs)}; asked at D1 {a} D2 {b} SITE {s} — want {want}: {'ok' if ok and not bad else 'FAIL PATH'}")
    policy(eng, apk, outbound=up)
    look("exit works", "answer via exit")
    policy(eng, apk, outbound="direct")
    look("Direct", "answer direct")
    policy(eng, apk, outbound="block")
    look("Block, no rules (#65: every server in the block - Direct from the server)", "answer direct")
    policy(eng, apk, outbound=dead)
    look("dead exit, fallback Block", "refused")
    upst(eng, s3c.DEAD, fallback=up)
    settle(eng)
    look("dead exit, fallback - the working exit", "answer via exit")
    upst(eng, s3c.DEAD, fallback="block")
    # правило «весь D1 — через мёртвый выход», по умолчанию — блок: временный блок у первого сервера — отказ, не второй сервер
    eng.store.mutate(lambda s: s["lists"].extend([{"id": "ch1d1", "name": "d1", "kind": "manual", "source": f"{D1}/32"},
                                                  {"id": "ch1d2", "name": "d2", "kind": "manual", "source": f"{D2}/32"}]))
    eng.refresh_lists(False, ["ch1d1", "ch1d2"])
    R = lambda i, lid, out: {"id": i, "lists": [lid], "outbound": out, "enabled": True, "comment": ""}  # noqa: E731
    for label, rules, want in (
            ("Block + D1 through the dead exit + D2 Direct: the first server in a temporary block", [("ch1d1", dead), ("ch1d2", "direct")], "refused"),
            ("Block + D1 through the exit, D2 Direct", [("ch1d1", up), ("ch1d2", "direct")], "answer via exit"),
            ("Block + D1 Block + D2 through the exit", [("ch1d1", "block"), ("ch1d2", up)], "answer via exit")):
        policy(eng, apk, outbound="block", rules_mode="custom", rules=[R(f"r{i}", lid, o) for i, (lid, o) in enumerate(rules)])
        look(label, want)
    policy(eng, apk, outbound="block", rules_mode="custom", rules=[R("r0", "ch1d1", "direct"), R("r1", "ch1d2", dead)])
    silent(D1)
    look("Block + D1 Direct (silent) + D2 through the dead exit: after the silent first - refusal of the name, never D2", "no answer, direct D1 only", n=3)
    silent()
    # выход умирает под запросами: ни одного имени напрямую (1а.10)
    policy(eng, apk, outbound=up)
    t0 = time.time()
    p = askp(C.CLI_NS, n=200, gap=0.1, wait=3)
    time.sleep(4)
    upst(eng, s2c.UID, config=f"socks5://u:p@{C.SITE_IP}:1082")        # выход правят на мёртвый сервер
    eng.wake.set()
    time.sleep(22)
    upst(eng, s2c.UID, config=f"socks5://{s2c.EU}:{s2c.EP}@{C.SITE_IP}:1080")
    eng.wake.set()
    rs = rows(p)
    a, b = srvlog(1, t0), srvlog(2, t0)
    res(f"PATH the exit's server replaced with a dead one under 10 names/s and back: {summ(rs)}; D1 {a} D2 {b} SITE {srvlog(9, t0)} — "
        f"{'ok' if not any('direct' in k for x in (a, b) for k in x) else 'FAIL PATH names past the exit'}")
    # выход только что добавлен (подключается) с резервом «Напрямую»: имён напрямую быть не должно до резерва
    policy(eng, apk, outbound=dead)
    upst(eng, s3c.DEAD, fallback="direct", config=f"socks5://u:p@{C.SITE_IP}:1083")
    t0 = time.time()
    eng.wake.set()
    rs = rows(askp(C.CLI_NS, n=120, gap=0.4, wait=3))
    first = next((round(x[0] - t0, 1) for x in rs if x[2] == 0), None)
    res(f"PATH an exit just changed, fallback Direct: {summ(rs)}; first answer +{first} s; D1 {srvlog(1, t0)}; panel {view(eng)}")
    upst(eng, s3c.DEAD, fallback="block", config=f"socks5://u:p@{C.SITE_IP}:1081")
    policy(eng, apk, outbound=up)


# ------------------------------------------------------------------ silent: 1а.05, 1а.13
def silence(eng, ctx):
    policy(eng, ctx["apk"], outbound="direct")
    for label, on, off in (("packets dropped", lambda: silent(D1), lambda: silent()),
                           ("TCP accepted, no TLS", lambda: (mode(1, "notls"), kick(eng)), lambda: mode(1, "ok")),
                           ("TLS, no answer", lambda: mode(1, "hang"), lambda: mode(1, "ok")),
                           ("connection reset instead of an answer", lambda: mode(1, "reset"), lambda: mode(1, "ok")),
                           ("SERVFAIL", lambda: mode(1, "sf"), lambda: mode(1, "ok")),
                           ("3 s late", lambda: mode(1, "ok 3000"), lambda: mode(1, "ok"))):
        t0 = time.time()
        p = load(C.CLI_NS, 10, 95, "silent", wait=10)
        q = askp(C.CLI_NS, n=160, gap=0.5, wait=10)
        time.sleep(5)
        on()
        t1 = time.time()
        time.sleep(72)
        v = view(eng)
        off()
        t2 = time.time()
        rs = rows(q)
        a = [x for x in rs if t1 <= x[0] < t2]
        slow = [x for x in a if x[1] > 1000 or x[2] != 0]
        back = next((round(x[0] - t2, 1) for x in rs if x[0] > t2 and x[3] == "D1"), None)
        res(f"SILENT D1 {label}: load {done(p)}")
        res(f"SILENT D1 {label}: one by one {summ(a)}; slow or lost {len(slow)} of {len(a)}, the last +{round(slow[-1][0] - t1, 1) if slow else '-'} s; D1 back "
            f"+{back} s after it answers; the panel after 72 s: {v}; D1 {srvlog(1, t1, t2)} D2 {srvlog(2, t1, t2)}")
        _ = t0
        time.sleep(8)


def kick(eng):
    """Закрыть открытые соединения программы к D1 — новые встретят «TLS молчит»."""
    sh("ip", "netns", "exec", C.SITE_NS, "ss", "-K", "src", D1, "sport", "=", ":853")


# ------------------------------------------------------------------ own: 1а.04 — свой DNS правила по доменам
def own(eng, ctx):
    from app import domains
    apk, up = ctx["apk"], "up:" + s2c.UID
    eng.store.mutate(lambda s: s["lists"].append({"id": "ch1dom", "name": "dom", "kind": "domains", "source": "http://127.0.0.1:1/x"}))
    os.makedirs(os.path.dirname(domains.path_for("ch1dom")), exist_ok=True)
    open(domains.path_for("ch1dom"), "w").write("rule.test\n")
    for label, dns, out, sil in (("tls://D1 then D2 plain, rule through the exit", [f"tls://{D1}", D2], up, ()),
                                 ("the same, D1 silent", [f"tls://{D1}", D2], up, (D1,)),
                                 ("only tls://D1, silent", [f"tls://{D1}"], up, (D1,)),
                                 ("tls://D2, rule Direct, client through the exit", [f"tls://{D2}"], "direct", ()),
                                 ("tls://D2, rule's exit is down (fallback Block)", [f"tls://{D2}"], "up:" + s3c.DEAD, ()),
                                 ("tls://D2, rule Block", [f"tls://{D2}"], "block", ())):
        policy(eng, apk, outbound=up, rules_mode="custom", rules=[{"id": "rd", "lists": ["ch1dom"], "outbound": out, "enabled": True, "comment": "", "dns": dns}])
        silent(*sil)
        time.sleep(2)
        t0 = time.time()
        rs = rows(askp(C.CLI_NS, "*.rule.test", n=8, gap=0.1, wait=14))
        a, b = srvlog(1, t0), srvlog(2, t0)
        other = ask(C.CLI_NS, n=2)
        res(f"OWN {label}: {summ(rs)}; D1 {a} D2 {b} SITE {srvlog(9, t0)}; other names {other}; panel {view(eng)}")
        silent()


# ------------------------------------------------------------------ kill: 1а.12, 1а.26
def twice(eng):
    """Часть 6 решений: упала, поднята и тут же упала снова — пауза, и вкладка говорит о ней."""
    pid = eng.dns.proc.pid
    os.kill(pid, 9)
    end = time.time() + 30
    while time.time() < end and not (eng.dns and eng.dns.proc.pid != pid):
        time.sleep(0.05)
    os.kill(eng.dns.proc.pid, 9)


def kill(eng, ctx):
    from app import config
    time.sleep(62)                      # программа работает дольше минуты: пауза «после падения» не действует
    for label, fn in (("kill -9 of the DNS program running over a minute", lambda: os.kill(eng.dns.proc.pid, 9)),
                      ("kill -9 of the DNS program", lambda: os.kill(eng.dns.proc.pid, 9)),
                      ("kill -9 again within a minute", lambda: eng.dns and os.kill(eng.dns.proc.pid, 9)),
                      ("kill -9 twice: the second right after the restart (the pause)", lambda: twice(eng)),
                      ("kill -STOP: alive and hung", lambda: os.kill(eng.dns.proc.pid, 19)),
                      ("docker kill of the router", lambda: sh("docker", "kill", config.ROUTER_NAME))):
        bp = s3c.Bypass(90)
        t0 = time.time()
        q = askp(C.CLI_NS, n=240, gap=0.25, wait=0.6)
        w = askp(C.WCLI_NS, n=240, gap=0.25, wait=0.6)
        time.sleep(3)
        fn()
        t1 = time.time()
        seen = []
        while time.time() < t1 + 80:
            st = eng.dns_state
            cur = (st or {}).get("state"), bool(eng.dns and eng.dns.proc.poll() is None), eng.dns_addr("awg"), \
                getattr((st or {}).get("error"), "key", None)
            if not seen or seen[-1][1] != cur:
                seen.append((round(time.time() - t1, 1), cur))
                sv = eng.srv.server_view()
                seen[-1] += ({k: sv.get(k) for k in ("panel_dns", "panel_dns_state", "panel_dns_addr", "panel_dns_addrs")},) if len(seen) in (2, 3) else ()
                if cur[0] is None:
                    seen[-1] += (("DNS in configs", sv.get("dns_configs")),)
            if q.poll() is not None and w.poll() is not None:
                break
            time.sleep(0.1)
        for who, p in (("AmneziaWG", q), ("WireGuard", w)):
            rs = [x for x in rows(p) if x[0] >= t1]
            lost = [x for x in rs if x[2] != 0]
            res(f"KILL {label}: {who} without a name {len(lost)} of {len(rs)}, the last +{round(lost[-1][0] - t1, 1) if lost else '-'} s")
        res(f"KILL {label}: the panel saw (state, alive, address in configs) {str(seen[:8])[:1500]}; events {[str(e['msg'])[:80] for e in eng.events[-3:]]}; "
            f"SITE {srvlog(9, t0)}; {bp.done()}")
        time.sleep(3)


# ------------------------------------------------------------------ ports: 1а.09
PORTS = r"""
import socket,struct,sys
for ip in sys.argv[1:]:
    for port in (853,):
        s=socket.socket(); s.settimeout(3)
        try: s.connect((ip,port)); print(ip,"tcp853 OPEN")
        except OSError as e: print(ip,"tcp853",type(e).__name__)
        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(2)
        try:
            s.connect((ip,port)); s.send(b"x"*40)
            try: s.recv(100); print(ip,"udp853 ANSWER")
            except socket.timeout: print(ip,"udp853 silent")
        except OSError as e: print(ip,"udp853",type(e).__name__)
"""
SX = r"""
import socket,struct,sys
h,p,u,w=sys.argv[1],int(sys.argv[2]),sys.argv[3],sys.argv[4]
for dst,port in [x.rsplit(":",1) for x in sys.argv[5:]]:
    try:
        s=socket.create_connection((h,p),8); s.settimeout(12); s.sendall(b"\x05\x01\x02"); s.recv(2)
        s.sendall(bytes([1,len(u)])+u.encode()+bytes([len(w)])+w.encode()); a=s.recv(2)
        try: at=b"\x01"+socket.inet_aton(dst)
        except OSError: at=b"\x03"+bytes([len(dst)])+dst.encode()
        s.sendall(b"\x05\x01\x00"+at+struct.pack("!H",int(port))); r=s.recv(10)
        print(dst+":"+port,"REP%02x"%r[1] if len(r)>1 else "CLOSED")
    except OSError as e: print(dst+":"+port,"ERR",type(e).__name__)
"""


def ports(eng, ctx):
    wpk, apk, spk = ctx["wpk"], ctx["apk"], ctx["spk"]
    port, login, pw = ctx["socks"]
    for label, out in (("exit", "up:" + s2c.UID), ("Direct", "direct")):
        for pk in (wpk, apk, spk):
            policy(eng, pk, outbound=out)
        t0 = time.time()
        for who, ns in (("AmneziaWG", C.CLI_NS), ("WireGuard", C.WCLI_NS)):
            got = sh(*s2c.ns_cmd(ns, "python3", "-c", PORTS, D1, C.SITE_IP), timeout=60).stdout.split("\n")
            res(f"PORTS {label}: {who}: {[x for x in got if x]}")
        got = sh(*s2c.ns_cmd(C.CLI_NS, "python3", "-c", SX, C.CLI_HOST, str(port), login, pw, f"{D1}:853", f"{D1}:53", "a.q.test:853", f"{s2c.S2}:80"),
                 timeout=60).stdout.split("\n")
        res(f"PORTS {label}: SOCKS5 user CONNECT: {[x for x in got if x]} (853 must be closed; :53 over TCP - the panel's program)")
        conn = [ln for ln in open(f"{W}/d1.log") if float(ln.split()[0]) > t0]
        res(f"PORTS {label}: at D1 since: {srvlog(1, t0)} ({len(conn)} lines); DNS over TCP from a client: {ask(C.CLI_NS, n=3, proto='tcp')} / "
            f"{ask(C.WCLI_NS, n=3, proto='tcp')}")
    # «до панели»: те же порты, пока вместо правил панели стоит файл «до панели» маршрутизатора
    from app import config
    s2c.loop_stop(eng, THS)
    hold = sh("sh", "-c", f"ls {config.DATA_DIR}/router/ 2>/dev/null; docker exec {config.ROUTER_NAME} sh -c 'ls -d /etc/awgr*/* /opt/amnezia/*/* 2>/dev/null' | head -20").stdout
    sh("docker", "restart", "-t", "1", config.ROUTER_NAME)
    time.sleep(6)
    for who, ns in (("AmneziaWG", C.CLI_NS), ("WireGuard", C.WCLI_NS)):
        got = sh(*s2c.ns_cmd(ns, "python3", "-c", PORTS, D1), timeout=60).stdout.split("\n")
        res(f"PORTS before the panel (the router restarted, no pass): {who}: {[x for x in got if x]}; names {ask(ns, n=3, wait=1)}")
    res(f"PORTS before the panel: files {hold.split()[:12]}; SITE {srvlog(9, time.time() - 30)}")
    THS[:] = s2c.loop_start(eng)


# ------------------------------------------------------------------ who: 1а.08, 1а.29
def who(eng, ctx):
    policy(eng, ctx["apk"], outbound="direct")
    # доказательство дороги: запись conntrack, открытая до включения «DNS на сервере», ведёт тот же порт мимо программы
    eng.srv.update_server({"panel_dns": False})
    settle(eng, 8)
    prt = 42000 + random.randrange(900)
    a = ask(C.CLI_NS, n=3, gap=0.2, wait=2, port=prt)
    eng.srv.update_server({"panel_dns": True})
    settle(eng, 8)
    b = ask(C.CLI_NS, n=5, gap=0.2, wait=2, port=prt)
    c = ask(C.CLI_NS, n=5, gap=0.2, wait=2)
    res(f"WHO the same source port before DNS on the server [{a}], after it is on [{b}], a new port [{c}] — "
        f"{'the old record of the connection leads past the program' if 'SITE:53' in b else 'the program'}")
    time.sleep(35)
    res(f"WHO the same port 35 s later [{ask(C.CLI_NS, n=2, wait=2, port=prt)}]")
    # круги выключателя WireGuard под двумя наблюдателями имён «в пути» (1 с)
    tot = {}
    t00 = time.time()
    for k in range(14):
        ps = [askp(C.CLI_NS, "*.slow.test", n=16, gap=0.05, wait=4) for _ in range(4)]
        eng.srv.update_wg({"on": False})
        settle(eng, 5)
        eng.srv.update_wg({"on": True})
        settle(eng, 5)
        for p in ps:
            for t, ms, rc, w, nm in rows(p):
                key = f"{rc}/{w}"
                tot[key] = tot.get(key, 0) + 1
                if rc != 0 or w not in ("D1", "D2"):
                    res(f"WHO round {k}: odd answer rc={rc} from {w} after {ms} ms, name {nm}; SITE log {[x for x in open(f'{W}/d9.log') if nm in x][:2]}")
    res(f"WHO WireGuard's switch x14 under 4 watchers of 1 s names: {tot}; SITE {srvlog(9, t00)}")


# ------------------------------------------------------------------ rst: перезапуск входа AmneziaWG под клиентом, который шлёт без перерыва
def rst(eng, ctx):
    """Случай задания 152300402814 (full, macvlan): после docker restart входа клиент AmneziaWG не вернулся за 2 минуты. Сколько раз из N и
    что в это время в conntrack хоста (запись без перенаправления в контейнер — клиент шлёт и держит её живой)."""
    policy(eng, ctx["apk"], outbound="direct")
    bad = 0
    port = None
    for k in range(int(os.environ.get("CH1A_N", "30"))):
        p = subprocess.Popen(s2c.ns_cmd(C.CLI_NS, "python3", "-c", s2c.STREAM, s2c.S2, "40"), stdout=subprocess.PIPE, text=True)
        time.sleep(1)
        t0 = time.time()
        sh("docker", "restart", "-t", "1", C.NAME)
        t1 = time.time()
        back = None
        while time.time() < t1 + 45:
            if C.visit(C.CLI_NS, s2c.S2).startswith("SITE"):
                back = round(time.time() - t1, 1)
                break
            time.sleep(0.3)
        if port is None:
            port = str(eng.srv.server_view().get("port"))
        if back is None:
            bad += 1
            ct = sh("sh", "-c", f"conntrack -L -p udp 2>/dev/null | grep 'dport={port}' | head -4").stdout.strip().replace("\n", " || ")
            nat = sh("sh", "-c", f"nft list ruleset 2>/dev/null | grep -E 'udp dport {port}' | head -3; iptables -t nat -S 2>/dev/null | grep 'dport {port}'").stdout.strip().replace("\n", " || ")
            hs = sh("docker", "exec", C.NAME, "sh", "-c", "awg show all latest-handshakes 2>/dev/null; awg show all transfer 2>/dev/null").stdout.split()[-6:]
            res(f"RST round {k}: NOT back in 45 s (restart took {round(t1 - t0, 1)} s); conntrack [{ct}]; nat [{nat}]; server handshakes/transfer {hs}")
            p.kill()
            time.sleep(35)
            res(f"RST round {k}: after 35 s without a packet from the client: {C.visit(C.CLI_NS, s2c.S2)[:40]}")
            C.reconnect(C.CLI_NS)
            time.sleep(3)
            res(f"RST round {k}: after the client's reconnect: {C.visit(C.CLI_NS, s2c.S2)[:40]}")
        else:
            res(f"RST round {k}: back +{back} s after the restart ({round(t1 - t0, 1)} s)")
            p.kill()
        time.sleep(2)
    res(f"RST total: not back {bad}")


# ------------------------------------------------------------------ held: проверка Ш, часть 3 — имена правила, чей выход сейчас закрыт
def held(eng, ctx):
    """Правило «*.rule.test — через выход» при разных «По умолчанию» клиента; выход работает, лежит (резерв «Блокировать»), подключается (правка
    выхода). Кого и откуда спросили об именах правила — журналы серверов; «direct» при закрытом выходе — имена мимо выхода."""
    from app import domains
    apk, up, dead = ctx["apk"], "up:" + s2c.UID, "up:" + s3c.DEAD
    eng.store.mutate(lambda s: s["lists"].append({"id": "ch1dom", "name": "dom", "kind": "domains", "source": "http://127.0.0.1:1/x"}))
    os.makedirs(os.path.dirname(domains.path_for("ch1dom")), exist_ok=True)
    open(domains.path_for("ch1dom"), "w").write("rule.test\n")

    def asked(t0, what):
        out = {}
        for k in (1, 2, 9):
            for ln in open(f"{W}/d{k}.log"):
                t, kind, peer, name = ln.split()
                if float(t) >= t0 and what in name:
                    frm = "exit" if peer in (D1, D2, C.SITE_IP, "127.0.0.1", "198.51.100.80") else "direct"
                    out[f"D{k}/{frm}"] = out.get(f"D{k}/{frm}", 0) + 1
        return out
    R = lambda out, **k: {"id": "rd", "lists": ["ch1dom"], "outbound": out, "enabled": True, "comment": "", **k}  # noqa: E731
    for dflt in ("block", "direct", up):
        for label, out in (("the exit works", up), ("the exit is down, its fallback Block", dead)):
            policy(eng, apk, outbound=dflt, rules_mode="custom", rules=[R(out)])
            time.sleep(2)
            t0 = time.time()
            rs = rows(askp(C.CLI_NS, "*.rule.test", n=12, gap=0.1, wait=6))
            a = asked(t0, "rule.test")
            past = out == dead and bool(a) or out == up and any("direct" in k for k in a)
            res(f"HELD default {dflt}, {label}: {summ(rs)}; asked about the rule's names: {a or 'nobody'} — {'FAIL HELD names past the exit' if past else 'ok'}")
    # панель перезапущена (новый Engine на тех же файлах) и выход правят: сколько секунд имена правила идут прямо с сервера
    policy(eng, apk, outbound="block", rules_mode="custom", rules=[R(up)])
    t0 = time.time()
    p = askp(C.CLI_NS, "*.rule.test", n=150, gap=0.1, wait=3)
    time.sleep(3)
    t1 = time.time()
    upst(eng, s2c.UID, config=f"socks5://u:p@{C.SITE_IP}:1082")
    eng.wake.set()
    time.sleep(8)
    upst(eng, s2c.UID, config=f"socks5://{s2c.EU}:{s2c.EP}@{C.SITE_IP}:1080")
    eng.wake.set()
    rs = rows(p)
    a = asked(t1, "rule.test")
    res(f"HELD default block, the exit is edited to a dead proxy for 8 s: {summ(rs)}; asked since the edit: {a} — "
        f"{'FAIL HELD names past the exit' if any('direct' in k for k in a) else 'ok'}")


def main(c, results, eng, passes, pid_of, in_ns, kind, wg, run_input, data) -> None:
    global C
    import s4c
    for m in (s2c, s3c, s4c):
        m.C = c
    C = c
    if not wg.get("on"):
        res("container: WireGuard input is not on — scenarios not run")
        return
    procs = []
    try:
        procs, wpk, apk, port, login, pw = s2c.setup(eng, passes, wg)
        s3c.setup3(eng)
        THS[:] = s2c.loop_start(eng)
        procs += s4c.fix_site3(eng)
        procs += servers(eng)
        eng.srv.update_server({"panel_dns": True, "panel_dns_enc": "dot", "client_dns": f"{D1}, {D2}"})
        settle(eng, 8)
        spk = next((x["public_key"] for x in eng.clients if x.get("proto") == "socks"), None)
        res(f"C setup: link {kind}, kernel {os.uname().release}, python {sys.version.split()[0]}, group {ONLY}; AmneziaWG {ask(c.CLI_NS, n=3)}; "
            f"WireGuard {ask(c.WCLI_NS, n=3)}; D1 {srvlog(1, 0)}")
        {"sw": sw, "full": full, "path": path, "silent": silence, "kill": kill, "ports": ports, "who": who, "own": own, "rst": rst, "held": held}[ONLY](
            eng, {"wpk": wpk, "apk": apk, "spk": spk, "socks": (port, login, pw)})
    except Exception as e:  # noqa: BLE001
        import traceback
        res(f"FAIL STAND {type(e).__name__}: {e} {traceback.format_exc()[-1500:]}")
    finally:
        s2c.loop_stop(eng, THS)
        for p in procs:
            p.kill()
        logp = os.path.join(data, "logs", "dnsproxy.log") if isinstance(data, str) else ""
        try:
            res(f"LOG dnsproxy: {open(logp).read()[-1500:]}")
        except OSError:
            pass
    _ = (socket, struct, threading)

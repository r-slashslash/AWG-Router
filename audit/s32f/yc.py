# TEMPORARY stand of check Ya, part 3: other people's lists on a real panel. Runs at the end of dv.py (exec) and sees all of it. Goes with the branch audit-tmp-ya-3.
SELF = "198.51.100.1"
GONE = "192.0.2.77"


def gh_block(on):
    """The panel can't reach GitHub (as in China): its names lead to an address that never answers. Only for the panel's container: the first try dropped GitHub's
    addresses for the whole machine, the runner lost GitHub too and the machine was gone. The way through an exit asks the names itself (tgreq.py), past this file."""
    if on:
        sh("iptables", "-w", "-I", "OUTPUT", "-d", GONE, "-j", "DROP")
        sh("docker", "exec", "awg-router", "sh", "-c", f"cp /etc/hosts /tmp/hosts.ya3; echo '{GONE} raw.githubusercontent.com github.com objects.githubusercontent.com release-assets.githubusercontent.com' >>/etc/hosts")
    else:
        sh("docker", "exec", "awg-router", "sh", "-c", "cat /tmp/hosts.ya3 >/etc/hosts", check=False)
        sh("iptables", "-w", "-D", "OUTPUT", "-d", GONE, "-j", "DROP", check=False)


def nat(on=True):
    sh("iptables", "-w", "-t", "nat", "-I" if on else "-D", "POSTROUTING", "-s", "198.51.101.0/24", "!", "-d", "198.51.100.0/23", "-j", "MASQUERADE", check=False)


def lst_(lid):
    return next((x for x in state()["lists"] if x["id"] == lid), {})


def ready_(lids, secs=600):
    t0 = time.time()
    while time.time() - t0 < secs:
        ls = [lst_(x) for x in lids]
        if ls and not any(x.get("busy") for x in ls):
            return round(time.time() - t0, 1)
        time.sleep(0.5)
    return None


def about(l):
    return f"{l.get('name') or l.get('id')}: {l.get('count')} entries, error {mask(json.dumps(l.get('error'), ensure_ascii=False))[:260]}"


def lists_(kind, source, name):
    lid = api("POST", "lists", {"kind": kind, "source": source, "name": name})["id"]
    return lid, ready_([lid])


def github():
    nat()
    gh_block(True)
    raw = "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/"
    code = "import urllib.request,sys;sys.stdout.write(str(len(urllib.request.urlopen(sys.argv[1],timeout=8).read())))"
    a = sh("docker", "exec", "awg-router", "python3", "-c", code, raw + "netflix", check=False)
    b = nx("de", sys.executable, "-c", code, raw + "netflix", check=False)
    res(a.returncode != 0 and b.returncode == 0, "control: the panel can't reach GitHub directly, the exit's server can", f"panel rc {a.returncode}, exit {b.stdout or b.stderr[-200:]}")
    t0 = time.time()
    old = {x["id"] for x in state()["lists"]}
    t = time.time()
    for cc in ("ru", "ip"):
        r = api("POST", "country-preset", {"cc": cc, "name": "IP checkers", "confirm": True})
        note(f"pressed {cc}: {r}, answer {time.time() - t:.1f}s")
    new = [x["id"] for x in state()["lists"] if x["id"] not in old]
    took = ready_(new)
    ls = [lst_(x) for x in new]
    res(all(x.get("count") and not x.get("error") for x in ls), "GitHub is closed: the ready-made rules' lists came through an exit", f"{took}s; " + " | ".join(map(about, ls)))
    for what, kind, src in (("a list of v2fly with 211 files next to it", "domains", raw + "category-ads-all"), ("an address list by ASN", "asn", "AS13238 AS47541"),
                            ("a link of github.com itself (it answers 302)", "domains", "https://github.com/v2fly/domain-list-community/raw/master/data/netflix"),
                            ("a file of a release (302 too)", "domains", "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/apple-cn.txt")):
        lid, took = lists_(kind, src, what[:38])
        x = lst_(lid)
        res(bool(x.get("count")) and not x.get("error"), f"GitHub is closed: {what}", f"{took}s; {about(x)}")
        api("DELETE", f"lists/{lid}", quiet=True)
    T.e1.link(False)
    T.e2.link(False)
    time.sleep(45)
    lid, took = lists_("domains", raw + "category-ru", "no exit works")
    x = lst_(lid)
    res(not x.get("count") and bool(x.get("error")), "no exit works either: the list says so", f"{took}s; {about(x)}")
    T.e1.link(True)
    T.e2.link(True)
    settle(T.iv, E1, 90)
    api("POST", f"lists/{lid}/refresh")
    took = ready_([lid])
    res(bool(lst_(lid).get("count")), "the exits are back: Refresh brings the list", f"{took}s; {about(lst_(lid))}")
    api("DELETE", f"lists/{lid}", quiet=True)
    gh_block(False)
    quiet("all that time nothing past the exits (own exit)", T.iv, W_("E1", "D"), t0)
    quiet("all that time nothing past Block", T.bo, NONE, t0)


SRV_LISTS = r"""
import http.server, sys, time
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        p = self.path
        if p == "/silent": time.sleep(600)
        d = {"/evil": "good.com\n" + "a.com" + " @a" * 100000 + " ,\n", "/top": "a.com\ninclude:silent\n", "/ok": "ok.com\n"}.get(p, "x.com\n").encode()
        self.send_response(200); self.send_header("Content-Length", str(len(d))); self.end_headers(); self.wfile.write(d)
http.server.ThreadingHTTPServer((sys.argv[1], 8099), H).serve_forever()
"""


def lsrv():
    p = subprocess.Popen([sys.executable, "-c", SRV_LISTS, SELF], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append(p)
    time.sleep(1)
    return p


def alive_(secs=5):
    try:
        t = time.time()
        with urllib.request.urlopen(f"http://127.0.0.1:{env('PANEL_PORT')}{env('PANEL_BASE_PATH')}/", timeout=secs) as f:
            f.read()
        return round(time.time() - t, 2)
    except OSError as e:
        return f"no answer in {secs}s ({type(e).__name__})"


def stopt3():
    """How long the panel stops: idle, and while a list with include waits for a silent site."""
    lsrv()
    for what, src in (("idle", None), ("a list whose site is silent", "silent"), ("a list with include, the file next to it is silent", "top")):
        lid = None
        if src:
            lid = api("POST", "lists", {"kind": "domains", "source": f"http://{SELF}:8099/{src}", "name": "stop"})["id"]
            time.sleep(3)
        t = time.time()
        sh("docker", "stop", "awg-router", timeout=120)
        took = round(time.time() - t, 1)
        code = sh("docker", "inspect", "-f", "{{.State.ExitCode}}", "awg-router").stdout.strip()
        res(took < 8 and code == "0", f"docker stop of the panel: {what}", f"{took}s, exit code {code}")
        sh("docker", "start", "awg-router")
        time.sleep(12)
        if lid:
            api("DELETE", f"lists/{lid}", quiet=True)
            time.sleep(1)


def evil():
    """One line of 300 KB in somebody's list: is the panel alive, do the exits' fallbacks work, does a restart help."""
    lsrv()
    note(f"before: the page answers in {alive_()}s")
    t0 = time.time()
    lid = api("POST", "lists", {"kind": "domains", "source": f"http://{SELF}:8099/evil", "name": "evil"})["id"]
    time.sleep(3)
    a = [alive_() for _ in range(3)]
    res(all(isinstance(x, float) for x in a), "the panel answers while it reads the list", a)
    T.e1.link(False)                    # Ivan's exit goes down: its fallback is «Direct»
    ok = settle(T.iv, D, 120)
    res(ok is not None, "the exit went down: its clients are on its fallback", f"{ok}s; last 5 s: {tally(seen.of({d.tag for d in T.iv}, time.time() - 5))[:200] or 'nothing arrives'}")
    note(f"the container: {sh('docker', 'inspect', '-f', '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}} restarts {{.RestartCount}}', 'awg-router', check=False).stdout.strip()}")
    t = time.time()
    sh("docker", "restart", "awg-router", timeout=120)
    note(f"docker restart awg-router took {time.time() - t:.1f}s")
    time.sleep(20)
    a = [alive_() for _ in range(3)]
    res(all(isinstance(x, float) for x in a), "the panel answers after a restart", a)
    ok = settle(T.iv, D, 60)
    res(ok is not None, "after a restart the clients of the dead exit are on its fallback", f"{ok}s")
    quiet("nothing past Block all that time", T.bo, NONE, t0)
    T.e1.link(True)
    # out of it by hand: the list out of state.json
    sh("docker", "stop", "awg-router", timeout=120)
    p = f"{DIR}/data/state.json"
    s = json.load(open(p))
    s["lists"] = [x for x in s["lists"] if x["id"] != lid]
    json.dump(s, open(p, "w"))
    sh("docker", "start", "awg-router")
    time.sleep(15)
    note(f"the list taken out of state.json by hand: the page answers in {alive_()}s")


SETS = (("category-games", "category-companies", "category-entertainment", "cn"), ("category-ads-all", "category-dev", "category-ecommerce", "geolocation-cn"))


def busyx():
    """Is GitHub's 503 a matter of the way? Big lists nobody has asked for yet: half directly, half through the exits; the other mode's machine — the other way round."""
    nat()
    raw = "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/"
    a, b = SETS if CONT else SETS[::-1]
    for way, names in (("directly", a), ("through an exit", b), ("directly after that, the same as through the exit", b)):
        if way.startswith("through"):
            gh_block(True)
        elif "after" in way:
            gh_block(False)
            sh("docker", "restart", "awg-router", timeout=120)          # the panel remembers for ten minutes that the site opens through an exit
            time.sleep(20)
        for n in names:
            lid, took = lists_("domains", raw + n, n[:30])
            x = lst_(lid)
            err = json.dumps(x.get("error"), ensure_ascii=False)
            note(f"{way}: {n}: {took}s, {x.get('count')} sites, files that failed {err.count('.com: ') if x.get('error') else 0}: {mask(err)[:330]}")
            api("DELETE", f"lists/{lid}", quiet=True)


def ipsvc():
    """Я0.05: a live cascade — a client, this server, an exit with the internet behind it — and the real IP-check services, before and after the button. Answers aren't printed: they hold an address."""
    nat()
    svc = ("api.ipify.org", "ifconfig.me", "ipinfo.io", "icanhazip.com", "checkip.amazonaws.com", "ip-api.com", "2ip.io", "api.myip.com", "httpbin.org")
    lost = ("geoiptool.com", "geoiplookup.io")            # Я3.06: the panel drops them while reading the list
    other = ("www.example.com", "github.com", "www.wikipedia.org")
    at = {}
    for n in svc + lost + other:
        try:
            at[n] = socket.gethostbyname(n)
        except OSError as e:
            note(f"{n}: no address here ({e})")
    for d in T.iv:
        if d.proto != "socks":
            for a in at.values():
                nx(d.ns, "ip", "route", "replace", f"{a}/32", "dev", d.dev)
    c = api("GET", f"users/{q(T.iv[2].key)}/config", tries=5)

    def ask(d, n):
        way = ["--proxy", f"socks5h://{T.iv[2].host}:{c['port']}", "--proxy-user", f"{c['login']}:{c['password']}"] if d.proto == "socks" else ["--resolve", f"{n}:443:{at[n]}", "--resolve", f"{n}:80:{at[n]}"]
        out = []
        for u in (f"https://{n}/", f"http://{n}/"):
            r = nx(d.ns, "curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "10", *way, u, check=False)
            out.append(r.stdout.strip() if r.returncode == 0 else f"closed({r.returncode})")
        return out
    api("PUT", "server", {"client_dns": ["8.8.8.8"], "panel_dns": True, "panel_dns_enc": "plain", "confirm": True})      # the stand's own DNS doesn't know real names, and a SOCKS5 client's names are resolved here
    time.sleep(12)
    was = {d.tag: {n: ask(d, n) for n in at} for d in T.iv}
    for t, v in was.items():
        note(f"before the button, {t}: {v}")
    api("POST", "country-preset", {"cc": "ip", "name": "IP checkers", "confirm": True})
    lid = next(x["id"] for x in state()["lists"] if x["name"] == "IP checkers")
    note(f"the list: {ready_([lid])}s, {about(lst_(lid))}")
    time.sleep(12)
    for d in T.iv:
        now = {n: ask(d, n) for n in at}
        shut = lambda n, now=now: all(x.startswith("closed") for x in now[n])  # noqa: E731
        good = [n for n in svc if n in at and not was[d.tag][n][0].startswith("closed")]
        res(good and all(map(shut, good)), f"{d.tag}: the services that answered before don't open", {n: now[n] for n in good})
        res(all(now[n][0] == was[d.tag][n][0] for n in other if n in at), f"{d.tag}: other sites open as before", {n: now[n] for n in other if n in at})
        note(f"{d.tag}: IP-check sites the list has and the panel lost: { {n: now[n] for n in lost if n in at} }")

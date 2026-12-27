"""Стенд HTTP/3 части 2а (машина GitHub, root): клиент (Chrome) — правила панели, очередь ядра и sniproxy.py — «интернет» (DIRECT) и выход (EXIT).
python3 lab.py <сценарий>…   Код панели — корень репозитория."""
import collections, json, os, random, socket, subprocess, sys, tempfile, threading, time
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")); HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, ROOT)
from app import config, nftgen
T = tempfile.mkdtemp(); os.chmod(T, 0o755); S1, S2 = "198.51.100.80", "198.51.100.81"; PY = sys.executable
def sh(*c, check=True, ns=None, **kw):
    r = subprocess.run((["ip", "netns", "exec", ns] if ns else []) + [str(x) for x in c], capture_output=True, text=True, **kw)
    if check and r.returncode: raise RuntimeError(f"{c}: {r.stderr[-400:]}")
    return r
def bg(ns, *c, env=None, log="x"): return subprocess.Popen(["ip", "netns", "exec", ns, *map(str, c)], stdout=open(f"{T}/{log}.log", "a"), stderr=subprocess.STDOUT, env={**os.environ, **(env or {})})
def say(*a): print(*a, flush=True)
procs = {}
PROBE = False
PATCH = """
import time
from app import quic, nfqueue
D = {}; real = s.Sniffer.on_packet
def on_packet(self, pid, pkt, block, passm):
    u = nfqueue.udp_of(pkt)
    if u:
        five, d = u[:4], u[4]; done = self.qdone.get(five); done = done and done[1] > time.monotonic(); init = quic.kind(d) == "initial"; cid = d[6:6 + d[5]] if init else b""
        if done and init and D.get(five) != cid:                    # в том же потоке — первый пакет другого соединения: имя уже решено по чужому — отказ
            self._quic_count("quic_decoy"); self.remember(five, block); self.queue.verdict(pid, True, block); return
        if not done: D[five] = cid
    real(self, pid, pkt, block, passm)
s.Sniffer.on_packet = on_packet
"""
def net():
    for n in ("cli", "amz", "inet", "ex"): sh("ip", "netns", "add", n); sh("ip", "link", "set", "lo", "up", ns=n)
    for a, na, b, nb, ia, ib in (("c0", "cli", "awg0", "amz", "10.8.1.2/24", "10.8.1.1/24"), ("eth0", "amz", "i0", "inet", "172.20.0.1/24", "172.20.0.2/24"), ("awgr2", "amz", "x0", "ex", "10.66.0.2/24", "10.66.0.1/24")):
        sh("ip", "link", "add", "t_a", "type", "veth", "peer", "name", "t_b")               # старый ip (22.04) не умеет завести сразу в двух сетях
        sh("ip", "link", "set", "t_a", "netns", na, "name", a); sh("ip", "link", "set", "t_b", "netns", nb, "name", b)
        for d, n, i in ((a, na, ia), (b, nb, ib)):
            sh("ip", "addr", "add", i, "dev", d, ns=n); sh("ip", "link", "set", d, "up", ns=n)
            for k in ("tx", "gso", "tso", "gro"): sh("ethtool", "-K", d, k, "off", ns=n, check=False)
    for n in ("amz", "inet", "ex"): sh("sysctl", "-qw", "net.ipv4.ip_forward=1", ns=n)
    for k in ("all", "default"): sh("sysctl", "-qw", f"net.ipv4.conf.{k}.rp_filter=2", ns="amz")
    sh("sysctl", "-qw", "net.ipv4.conf.all.src_valid_mark=1", ns="amz")
    sh("ip", "route", "add", "default", "via", "10.8.1.1", ns="cli"); sh("ip", "route", "add", "default", "via", "172.20.0.2", ns="amz")
    sh("ip", "route", "add", "default", "via", "10.66.0.1", "table", "2002", ns="amz"); sh("ip", "rule", "add", "fwmark", hex(nftgen.mark_for(2)), "lookup", "2002", "priority", "20002", ns="amz")
    sh("nft", "-f", "-", ns="amz", input="table ip srv {\nchain p {\ntype nat hook postrouting priority 100;\noifname \"eth0\" ip saddr 10.8.1.0/24 masquerade\n}\n}\n")
    # настоящий интернет — у обоих концов: через машину GitHub
    for n, d, k in (("inet", "h1", 1), ("ex", "h2", 2)):
        sh("ip", "link", "add", d, "type", "veth", "peer", "name", "t_b"); sh("ip", "link", "set", "t_b", "netns", n, "name", "up0"); sh("ip", "addr", "add", f"10.77.{k}.1/24", "dev", d); sh("ip", "link", "set", d, "up")
        sh("ip", "addr", "add", f"10.77.{k}.2/24", "dev", "up0", ns=n); sh("ip", "link", "set", "up0", "up", ns=n); sh("ip", "route", "add", "default", "via", f"10.77.{k}.1", ns=n)
        sh("nft", "-f", "-", ns=n, input="table ip m {\nchain p {\ntype nat hook postrouting priority 100;\noifname \"up0\" masquerade\n}\n}\n")
        sh("iptables", "-I", "FORWARD", "-i", d, "-j", "ACCEPT"); sh("iptables", "-I", "FORWARD", "-o", d, "-j", "ACCEPT"); sh("iptables", "-t", "nat", "-A", "POSTROUTING", "-s", f"10.77.{k}.0/24", "-j", "MASQUERADE")
    sh("sysctl", "-qw", "net.ipv4.ip_forward=1"); os.makedirs("/etc/netns/cli", exist_ok=True); open("/etc/netns/cli/resolv.conf", "w").write("nameserver 8.8.8.8\n")
    names = "DNS:a.test,DNS:b.test,DNS:c.test,DNS:www.a.test"
    sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", f"{T}/k.pem", "-out", f"{T}/c.pem", "-days", "10", "-subj", "/CN=a.test", "-addext", f"subjectAltName={names}")
    global SPKI
    p = subprocess.run(f"openssl x509 -in {T}/c.pem -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64", shell=True, capture_output=True, text=True).stdout.strip(); SPKI = p
    for n, lab in (("inet", "DIRECT"), ("ex", "EXIT")):
        for ip in (S1, S2):
            sh("ip", "addr", "add", ip + "/32", "dev", "lo", ns=n)
            procs[lab + ip] = bg(n, PY, "-m", "hypercorn", "-b", f"{ip}:443", "--quic-bind", f"{ip}:443", "--certfile", f"{T}/c.pem", "--keyfile", f"{T}/k.pem", "app_who:app", env={"LABEL": lab, "PYTHONPATH": HERE}, log="site-" + lab)
    time.sleep(3)
def rules(dom=2, default="direct", names=("a.test",), quic=True, sniff=True, drop=None, hold=None, start=True, block_q=False, fam=()):
    """dom — выход правила: 2 | direct | block"""
    pol = {"rules": [], "default": default, "domain": [(["dl"], dom)] if sniff else []}
    ups = [{"num": 2, "snat": "10.66.0.2", "mtu": 1420}]
    open(f"{T}/dl", "w").write("\n".join(names) + "\n")
    policies, cmap = nftgen.layout(pol, {}, {2}); marks = nftgen.sniff_marks(policies)
    to = {"block": True} if dom == "block" else {"mark": 0, "acct": "direct"} if dom == "direct" else {"mark": nftgen.mark_for(2), "acct": "u2"}
    qm = config.MARK_BLOCK if dom == "block" or block_q else config.QUIC_DIRECT_MARK if dom == "direct" else nftgen.mark_for(2)
    cfg = {"listen": "10.8.1.1", "port": config.SNI_PROXY_PORT, "clients": "10.8.1.0/24", "stats": f"{T}/st.json", "beat": f"{T}/beat", "lists": {"dl": f"{T}/dl"}, "client_policy": cmap,
           "quic": {"queue": config.QUIC_QUEUE, "pass": config.QUIC_PASS_MARK, "block": config.MARK_BLOCK}, "drop": drop or [],
           "policies": {n: {"mark": m, "acct": {"rules": [], "default": "direct"}, "rules": [{"lists": l, "to": to, "qmark": qm} for l, _ in policies[n]["domain"]]} for n, m in marks.items()}}
    if fam:                                                                     # проба исправления: этим именам — только TCP, путь прежний («Напрямую»)
        open(f"{T}/fam", "w").write("\n".join(fam) + "\n"); cfg["lists"]["fam"] = f"{T}/fam"
        for p_ in cfg["policies"].values(): p_["rules"].append({"lists": ["fam"], "to": {"mark": 0, "acct": "direct"}, "qmark": config.MARK_BLOCK})
    json.dump(cfg, open(f"{T}/sni.json", "w"))
    p = procs.get("sni")
    if marks and start:
        if p and p.poll() is None and hold is None: sh("pkill", "-HUP", "-f", "[a]pp/sniproxy.py", check=False); time.sleep(.4)
        else: sni(hold)
    text = nftgen.generate("awg0", {}, ups, pol, {}, config.SNI_PROXY_PORT if marks else None, quic=quic and bool(marks))
    if PROBE and "chain c_quic" in text:                                        # решение из записи соединения — только после ответа сайта; до него каждый пакет — посреднику
        i = text.index("chain c_quic"); j = text.index("\t\tct mark {", i); text = text[:j] + "\t\tct state != new " + text[j + 2:]
    r = sh("nft", "-f", "-", ns="amz", check=False, input=text); assert not r.returncode, r.stderr
def sni(hold=None):
    p = procs.get("sni")
    if p and p.poll() is None: sh("pkill", "-f", "[a]pp/sniproxy.py", check=False); p.wait()
    src = f"import sys; sys.path.insert(0, {ROOT!r}); from app import sniproxy as s; s.QUIC_HOLD = {hold or 0.1}; s.STATS_EVERY = 1\n{PATCH if PROBE else ''}\nsys.argv = ['app/sniproxy.py', {T + '/sni.json'!r}]; s.main()"
    open(f"{T}/run.py", "w").write(src); procs["sni"] = bg("amz", PY, f"{T}/run.py", "app/sniproxy.py", log="sni"); time.sleep(1.2)
def stats():
    time.sleep(2.2)
    try: return {k: v for k, v in json.load(open(f"{T}/st.json")).items() if k.startswith("quic") or k in ("conns", "matched", "partial", "no_name")}
    except (OSError, ValueError): return {}
def flushq(): sh(PY, f"{ROOT}/app/ctflush.py", ns="amz", input=json.dumps({"quic": ["10.8.1.2"]}))
JS = os.path.join(HERE, "chrome.py")
def chrome(job, timeout=600, ns="cli", **kw):
    r = sh(PY, JS, json.dumps({"spki": SPKI, "map": f"MAP a.test {S1},MAP www.a.test {S1},MAP b.test {kw.pop('bip', S2)},MAP c.test {S2}", **job}), ns=ns, check=False, timeout=timeout)
    try: return json.loads(r.stdout.strip().split("\n")[-1])
    except (ValueError, IndexError): return {"err": (r.stdout + r.stderr)[-1500:]}
def tally(v): return dict(collections.Counter(f"{x.get('label')} h{x.get('http')}" if isinstance(x, dict) and "label" in x else "не открылось" for x in v))

def who():
    "Chrome: сайт из правила и чужой, по каждому виду выхода; второе посещение — HTTP/3"
    for title, kw in (("правила по сайту нет", {"sniff": False}), ("a.test → выход AWG", {}), ("a.test → «Напрямую», остальное → выход", {"dom": "direct", "default": 2}), ("a.test → блок", {"dom": "block"}), ("a.test → выход без HTTP/3", {"block_q": True}),
                      ("ядро без очереди", {"quic": False}), ("КОНТРОЛЬ: c_quic вырезана, прибор видит беду", {})):
        rules(**kw); flushq()
        if title.startswith("КОНТРОЛЬ"):
            t = sh("nft", "list", "table", "ip", config.NFT_TABLE, ns="amz").stdout
            sh("nft", "flush", "chain", "ip", config.NFT_TABLE, "c_quic", ns="amz"); sh("nft", "insert", "rule", "ip", config.NFT_TABLE, "p_global", "udp", "dport", "443", "accept", ns="amz")
        r = chrome({"visits": [["a.test", 3], ["b.test", 3]], "force": title != "a.test → выход без HTTP/3"})
        say(f"  {title}: a.test {tally(r.get('a.test', []))}; b.test {tally(r.get('b.test', []))}", r.get("err", ""), stats() if kw.get("sniff", True) else "")
def merge():
    "Г7: одна страница, два имени на одном сертификате и адресе: a.test из правила открыта со страницы b.test"
    for v3 in (True, False):
        rules(quic=v3); flushq(); r = chrome({"cross": True, "h3": v3, "force": v3}, bip=S1); say(f"  HTTP/3 {'есть' if v3 else 'нет'}: ", json.dumps(r, ensure_ascii=False)[:900])
REAL = ("cloudflare-quic.com", "www.google.com")
def probe(n, title):
    r = chrome({"firsts": REAL, "n": n}, timeout=1500); flushq()
    for h, v in (r.get("firsts") or {}).items():
        c = collections.Counter(x[0] for x in v); ms = sorted(x[1] for x in v if x[0] != "ERR"); say(f"  {title}, {h}: {dict(c)}; медиана {ms[len(ms)//2] if ms else '-'} мс, 90 % — до {ms[int(len(ms)*.9)] if ms else '-'} мс")
    if "err" in r: say("   ", r["err"][-600:])
def loss():
    "Первый заход на настоящий сайт с потерями у клиента: остался ли на HTTP/3 — без правила, с правилом, и если ждать ClientHello не 0,1 с, а 1 с"
    n = int(os.environ.get("N", 25))
    for title, kw in (("без правила", {"sniff": False}), ("правило, ждать 0,1 с", {"hold": 0.1}), ("правило, ждать 1 с", {"hold": 1.0})):
        rules(names=[".".join(x.split(".")[-2:]) for x in REAL], **kw)
        for p in (0, 3, 8):
            sh("tc", "qdisc", "replace", "dev", "c0", "root", "netem", "delay", "40ms", *(["loss", f"{p}%"] if p else []), ns="cli"); s0 = stats()
            probe(n, f"{title}, потери {p} %"); s1 = stats(); say("    посредник:", {k: s1[k] - (s0.get(k) or 0) for k in s1 if k.startswith("quic_")})
        sh("tc", "qdisc", "del", "dev", "c0", "root", ns="cli", check=False)
def slow():
    "Г8: медленная отдача клиента — первый заход на настоящий сайт"
    for title, kw in (("без правила", {"sniff": False}), ("правило", {})):
        rules(names=[".".join(x.split(".")[-2:]) for x in REAL], **kw)
        for rate in ("2mbit", "256kbit", "128kbit"):
            sh("tc", "qdisc", "replace", "dev", "c0", "root", "netem", "delay", "40ms", "rate", rate, ns="cli"); s0 = stats(); probe(10, f"{title}, отдача {rate}"); s1 = stats(); say("    посредник:", {k: s1[k] - (s0.get(k) or 0) for k in s1 if k.startswith("quic_")})
        sh("tc", "qdisc", "del", "dev", "c0", "root", ns="cli", check=False)
def path():
    "Смена выхода правила при идущей загрузке HTTP/3 (как панель: настройки посреднику, правила, ctflush); посредник убит; список сменился"
    def dl(tag, act):
        rules(); flushq(); time.sleep(.3)
        p = subprocess.Popen(["ip", "netns", "exec", "cli", PY, os.path.join(HERE, "h3dl.py"), "a.test", S1, "9"], stdout=subprocess.PIPE, text=True); time.sleep(3); t = time.time(); act(); out = p.communicate(timeout=40)[0].strip().split("\n")
        say(f"  {tag}: (смена на {t % 1000:.1f})"); [say("     ", x) for x in out[-9:]]
    way = lambda out: {"drules": [[["dl"], out]], "rules": [], "default": "direct"}
    def new():                                                                  # «drop» — как Engine._sni_drops
        rules(dom="direct", names=("a.test",), drop=[{"gen": 1, "clients": {"10.8.1.2": {"old": way("up:u2"), "new": way("direct")}}, "exits": []}]); flushq()
    def relist():                                                               # сайт убрали из списка: посредник видит сам (relist), решения ядра убирает панель
        rules(names=("z.test",)); flushq()
    dl("контроль, ничего", lambda: None); dl("правило: выход → «Напрямую»", new); dl("сайт убрали из списка правила", relist); dl("то же, но без ctflush (контроль: старый путь виден)", lambda: rules(dom="direct"))
    dl("посредник убит", lambda: (sh("pkill", "-9", "-f", "[a]pp/sniproxy.py", check=False), time.sleep(1))); r = chrome({"visits": [["a.test", 3], ["b.test", 3]], "force": True}); say("   новые, пока посредника нет:", {k: tally(v) for k, v in r.items() if k != "err"}, r.get("err", "")[:200]); procs["sni"].wait(); sni()
def flood():
    "Г15: один клиент шлёт первые пакеты QUIC потоком — что у другого (тот же посредник)"
    rules(); sh("ip", "addr", "add", "10.8.1.3/24", "dev", "c0", ns="cli")
    base = chrome({"fresh": 10, "host": "a.test"}); say("  покой:", tally(base.get("fresh", [])), sorted(x.get("ms", 0) for x in base.get("fresh", []))[-3:])
    for rate in (200, 2000, 10000):
        p = subprocess.Popen(["ip", "netns", "exec", "cli", PY, os.path.join(HERE, "qflood.py"), "10.8.1.3", S2, str(rate), "25", f"{ROOT}/tests/fixtures/quic-chromium153-v1.hex"], stdout=subprocess.PIPE, text=True); time.sleep(1)
        pid = sh("pgrep", "-f", "[a]pp/sniproxy.py").stdout.split()[-1]; c0 = sum(map(int, open(f"/proc/{pid}/stat").read().split()[13:15])); t0 = time.time()
        r = chrome({"fresh": 8, "host": "a.test"}); c1 = sum(map(int, open(f"/proc/{pid}/stat").read().split()[13:15])); say(f"  {rate} новых в секунду: {tally(r.get('fresh', []))}, мс {sorted(x.get('ms', 0) for x in r.get('fresh', []))[-3:]}, процессор посредника {(c1-c0)/(time.time()-t0):.0f} %", p.communicate()[0].strip(), {k: x for k, x in stats().items() if k.startswith("quic")})
def real():
    "Настоящие сайты настоящим Chrome и Firefox: всё, что из правила, — через выход; каким протоколом открылось"
    sites = ["www.google.com", "www.youtube.com", "www.cloudflare.com", "cloudflare-quic.com", "www.facebook.com", "www.instagram.com", "www.microsoft.com", "discord.com", "www.wikipedia.org", "quic.nginx.org", "www.litespeedtech.com", "fonts.googleapis.com"]
    rows = {}
    for title, kw in (("без правила", {"sniff": False}), ("правило на все", {"names": [".".join(s.split(".")[-2:]) for s in sites]}), ("правило на чужой сайт", {"names": ["nothing.test"]})):
        for br in os.environ.get("BR", "chrome,firefox").split(","):
            rules(**kw); flushq()
            sh("nft", "-f", "-", ns="amz", input="table ip cnt {\n}\ndelete table ip cnt\ntable ip cnt {\nchain p {\ntype filter hook postrouting priority 200;\noifname \"eth0\" tcp dport 443 ct state new counter\noifname \"eth0\" udp dport 443 ct state new counter\noifname \"awgr2\" tcp dport 443 ct state new counter\noifname \"awgr2\" udp dport 443 ct state new counter\n}\n}\n")
            r = chrome({"real": sites, "browser": br}, timeout=600); c = [e["counter"]["packets"] for x in json.loads(sh("nft", "-j", "list", "table", "ip", "cnt", ns="amz").stdout)["nftables"] for e in x.get("rule", {}).get("expr", []) if "counter" in e]
            say(f"  {title}, {br}: напрямую TCP {c[0]} / UDP {c[1]}, через выход TCP {c[2]} / UDP {c[3]};", json.dumps(r.get("real", r), ensure_ascii=False)[:1500], stats() if kw.get("sniff", True) else "")
def pool():
    "Г7 вживую: Chrome берёт уже открытое соединение одного сайта для другого (общий сертификат и адрес) — чьё имя видел посредник, а чьё поехало"
    rules(names=["youtube.com", "ytimg.com", "googlevideo.com", "instagram.com", "whatsapp.com"]); flushq()
    r = chrome({"pool": ["www.google.com", "www.youtube.com", "www.gstatic.com", "maps.google.com", "www.youtube.com", "news.google.com", "www.facebook.com", "www.instagram.com", "www.threads.net", "www.instagram.com", "docs.google.com", "www.youtube.com"], "net": f"{T}/net.json"}, timeout=900)
    say("  ", json.dumps(r, ensure_ascii=False)[:3500])
def devrx():
    v = {l.split(":")[0].strip(): int(l.split(":")[1].split()[0]) for l in sh("cat", "/proc/net/dev", ns="amz").stdout.split("\n")[2:] if ":" in l}; return v["eth0"], v["awgr2"]
def pool2():
    "Г7: правило «youtube.com → выход»; YouTube открыт сразу или после Google — сколько мегабайт YouTube пришло мимо выхода (по карте сервера)"
    ip = lambda h: sorted({a[4][0] for a in socket.getaddrinfo(h, 443, socket.AF_INET, socket.SOCK_STREAM)})
    say("  адреса сейчас:", {h: ip(h) for h in ("www.google.com", "www.youtube.com", "i.ytimg.com", "www.gstatic.com", "accounts.google.com")})
    for br, h3 in (("chrome", True), ("chrome", False), ("firefox", True)):
        for title, first in (("YouTube сразу", []), ("сперва Google", ["www.google.com"]), ("сперва Gmail и Карты", ["mail.google.com", "maps.google.com"])):
            rules(names=["youtube.com", "youtu.be", "ytimg.com", "ggpht.com", "googlevideo.com", "youtube-nocookie.com", "youtubei.googleapis.com"]); flushq()
            open(f"{T}/mark", "w").close(); os.chmod(f"{T}/mark", 0o666)
            p = subprocess.Popen(["ip", "netns", "exec", "cli", PY, JS, json.dumps({"spki": SPKI, "map": "", "order": first + ["www.youtube.com"], "browser": br, "h3": h3, "mark": f"{T}/mark"})], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            a = None
            while p.poll() is None:
                if a is None and "YT" in open(f"{T}/mark").read(): a = devrx()
                time.sleep(.05)
            b, o = devrx(), p.communicate(); a = a or b
            say(f"  {br}, HTTP/3 {'есть' if h3 else 'нет'}, {title}: пока открыт YouTube — через выход {(b[1]-a[1])/1e6:.2f} МБ, мимо {(b[0]-a[0])/1e6:.2f} МБ;", (o[0].strip().split(chr(10))[-1] or o[1][-300:])[:300])
YT = ["youtube.com", "youtu.be", "ytimg.com", "ggpht.com", "googlevideo.com", "youtube-nocookie.com", "youtubei.googleapis.com"]
def pool3():
    "Г7 наглядно: YouTube в «Блокировать», остальное «Напрямую»: открывается ли он в браузере, где уже открыт Google; и проба исправления"
    GO = ["google.com", "gstatic.com", "googleapis.com", "googleusercontent.com", "doubleclick.net", "google-analytics.com", "googletagmanager.com", "gvt1.com", "gvt2.com", "ggpht.cn"]
    for fam, tt in (((), "как сейчас"), (GO, "ПРОБА: соседям Google — только TCP")):
        for br, h3 in (("chrome", True), ("chrome", False), ("firefox", True)):
            if fam and (br, h3) != ("chrome", True): continue
            for order in (["www.youtube.com"], ["www.google.com", "www.youtube.com"], ["www.google.com", "www.youtube.com", "www.google.com", "www.youtube.com"]):
                rules(dom="block", names=YT, fam=fam); flushq(); open(f"{T}/mark", "w").close(); os.chmod(f"{T}/mark", 0o666)
                r = sh(PY, JS, json.dumps({"spki": SPKI, "map": "", "order": order, "browser": br, "h3": h3, "mark": f"{T}/mark", "title": True}), ns="cli", check=False, timeout=200)
                say(f"  {tt}; {br}, HTTP/3 {'есть' if h3 else 'нет'}: {(r.stdout.strip().split(chr(10))[-1] or r.stderr[-300:])[:420]}")
def pool4():
    "Г7 по каждому ответу: в каком соединении (адрес) пришёл ответ сайта из правила и куда ядро вело это соединение"
    import re
    from app.sniproxy import match
    for br, h3, order in (("chrome", True, ["www.youtube.com", "www.youtube.com/feed/trending", "www.youtube.com/@Google"]), ("chrome", True, ["www.google.com", "www.youtube.com", "www.youtube.com/@Google", "www.youtube.com/feed/trending"]),
                          ("chrome", False, ["www.google.com", "www.youtube.com", "www.youtube.com/@Google"]), ("chrome", True, ["www.facebook.com", "www.instagram.com", "www.instagram.com/instagram/"])):
        doms = YT if "youtube" in order[-1] else ["instagram.com", "cdninstagram.com"]
        rules(names=doms); sh("conntrack", "-F", ns="amz", check=False)
        r = sh(PY, JS, json.dumps({"spki": SPKI, "map": "", "conns": order, "browser": br, "h3": h3}), ns="cli", check=False, timeout=300)
        ct = {}
        for l in sh("conntrack", "-L", ns="amz", check=False).stdout.split("\n"):
            m = re.search(r"(tcp|udp) .*?src=(\S+) dst=(\S+) sport=\d+ dport=443 .*?mark=(\d+)", l)
            if m: ct.setdefault((m[1], m[3]), set()).add((m[2], hex(int(m[4]))))
        try: v = json.loads(r.stdout.strip().split("\n")[-1])
        except (ValueError, IndexError): say("  ", r.stderr[-400:]); continue
        way = lambda proto, ip: "+".join(sorted({"ВЫХОД" if int(mk, 16) & 0xFFFF == 0x2002 else "мимо" for src, mk in ct.get(("udp" if proto == "h3" else "tcp", ip), ()) if proto == "h3" or not src.startswith("10.8.")})) or "?"
        rows = collections.Counter(); kb = collections.Counter(); own = {}
        for h, ip, proto, n in v["resp"]:
            k = (h, proto, ip, way(proto, ip)); rows[k] += 1; kb[k] += n
        bad = {k: (rows[k], kb[k] // 1024) for k in rows if match(k[0], set(doms)) and "ВЫХОД" not in k[3]}
        good = sum(rows[k] for k in rows if match(k[0], set(doms)) and k[3] == "ВЫХОД"); gkb = sum(kb[k] for k in rows if match(k[0], set(doms)) and k[3] == "ВЫХОД") // 1024
        say(f"  {br}, HTTP/3 {'есть' if h3 else 'нет'}, {' → '.join(order)}: ответов сайтов из правила через выход {good} ({gkb} КБ), НЕ через выход {sum(x[0] for x in bad.values())} ({sum(x[1] for x in bad.values())} КБ); страницы {v.get('pages')}")
        for k, x in sorted(bad.items(), key=lambda z: -z[1][0])[:10]: say("      ", *k, f"ответов {x[0]}, {x[1]} КБ; тем же адресом пришли:", sorted({q[0] for q in rows if q[2] == k[2]})[:6])
def pool5():
    "Проба исправления Г7: соседям Google — только TCP: сколько мегабайт YouTube приходит мимо выхода"
    GO = ["google.com", "gstatic.com", "googleapis.com", "googleusercontent.com", "doubleclick.net", "google-analytics.com", "googletagmanager.com"]
    for fam, tt in (((), "как сейчас"), (GO, "соседям Google — только TCP"), ((), "как сейчас"), (GO, "соседям Google — только TCP")):
        rules(names=YT, fam=fam); flushq(); open(f"{T}/mark", "w").close(); os.chmod(f"{T}/mark", 0o666); a = devrx()
        r = sh(PY, JS, json.dumps({"spki": SPKI, "map": "", "conns": ["www.youtube.com", "www.youtube.com/feed/trending", "www.youtube.com/@Google"], "browser": "chrome", "h3": True}), ns="cli", check=False, timeout=300); b = devrx()
        v = json.loads(r.stdout.strip().split("\n")[-1]); goog = {ip for h, ip, p, n in v["resp"] if h in ("www.google.com", "www.gstatic.com")}
        mixed = [(h, n) for h, ip, p, n in v["resp"] if h == "www.youtube.com" and ip in goog]; pr = collections.Counter(p for h, ip, p, n in v["resp"] if h == "www.youtube.com")
        say(f"  {tt}: через выход {(b[1]-a[1])/1e6:.2f} МБ, мимо {(b[0]-a[0])/1e6:.2f} МБ; ответов www.youtube.com из соединения с Google: {len(mixed)} ({sum(n for _, n in mixed)//1024} КБ); протоколы www.youtube.com {dict(pr)}")
def silent():
    "Г1/П19 вживую: открывает ли браузер соединения, которые молчат дольше 3 с, а потом называют сайт из правила"
    sites = ["www.google.com", "www.youtube.com", "www.facebook.com", "www.instagram.com", "www.bbc.com", "www.reddit.com", "www.amazon.com", "www.wikipedia.org", "www.microsoft.com", "discord.com", "www.nytimes.com", "www.booking.com", "vk.com", "www.ozon.ru", "habr.com"]
    for br in os.environ.get("BR", "chrome,firefox").split(","):
        for title, extra in (("задержка 40 мс", ()), ("задержка 150 мс, потери 2 %", ("loss", "2%"))):
            rules(names=[".".join(x.split(".")[-2:]) for x in sites] + ["gstatic.com", "googleapis.com", "ytimg.com", "fbcdn.net", "cdninstagram.com", "redditstatic.com", "media-amazon.com", "wikimedia.org", "nyt.com", "bstatic.com", "bbci.co.uk"]); flushq()
            sh("tc", "qdisc", "replace", "dev", "c0", "root", "netem", "delay", "150ms" if extra else "40ms", *extra, ns="cli"); s0 = stats()
            p = subprocess.Popen(["ip", "netns", "exec", "amz", PY, os.path.join(HERE, "sniff.py"), "awg0", ROOT], stdout=subprocess.PIPE, text=True); time.sleep(1)
            r = chrome({"dwell": sites, "browser": br}, timeout=1500); s1 = stats(); p.terminate(); v = json.loads(p.communicate()[0].strip().split("\n")[-1])
            doms = set(open(f"{T}/dl").read().split()); from app.sniproxy import match
            late = [x for x in v if x["sent"] and x["wait"] > 2.9]; past = [x for x in late if x["sni"] and match(x["sni"], doms)]; mute = [x for x in v if not x["sent"]]
            say(f"  {br}, {title}: соединений {len(v)}, так и не заговорили {len(mute)}, заговорили позже 2,9 с: {len(late)}, из них к сайтам из правила (ушли мимо него): {len(past)}; посредник {({k: s1.get(k, 0) - (s0.get(k) or 0) for k in ('conns', 'no_name', 'partial', 'matched')})}", r.get("err", "")[-300:])
            for x in past[:12]: say("      МИМО:", x["sni"], x["port"], "молчало", x["wait"], "с")
            say("      прочие поздние:", [(x["sni"], x["wait"]) for x in late if x not in past][:8])
            sh("tc", "qdisc", "del", "dev", "c0", "root", ns="cli", check=False)
def fake():
    "На устройстве клиента — программа обхода блокировок (nfqws, winws): перед первым пакетом HTTP/3 она шлёт поддельные с того же порта. Куда поедет сайт из правила"
    for title, kw in (("a.test → выход", {}), ("a.test → блок", {"dom": "block"}), ("a.test → «Напрямую», остальное → выход", {"dom": "direct", "default": 2})):
        rules(**kw)
        for k, t in (("none", "без подделок"), ("zeros16", "подделка — 16 нулей"), ("zeros620", "подделка — 620 нулей"), ("hello", "подделка — первый пакет с именем b.test")):
            out = []
            for _ in range(5): flushq(); out.append(sh(PY, os.path.join(HERE, "h3fake.py"), "a.test", S1, k, ns="cli", check=False).stdout.strip()[:110])
            say(f"  {title}; {t}: {dict(collections.Counter(out))}")
def fakefix():
    "Проба исправления к «fake»: до ответа сайта каждый пакет — посреднику, первый пакет другого соединения в том же потоке — отказ"
    global PROBE
    PROBE = True; fake(); say("  посредник:", stats())
if __name__ == "__main__":
    net(); say("ядро", os.uname().release, "| nft", sh("nft", "--version").stdout.strip())
    for n in sys.argv[1:]:
        say(f"== {n}: {globals()[n].__doc__}"); t = time.time()
        try: globals()[n]()
        except Exception as e: say("  СЦЕНАРИЙ УПАЛ:", repr(e)[:800])
        say(f"   ({time.time()-t:.0f} с)")
    for f in ("sni", "site-DIRECT"): say("-- журнал", f, open(f"{T}/{f}.log").read()[-700:] if os.path.exists(f"{T}/{f}.log") else "")
    for p in procs.values(): p.kill()

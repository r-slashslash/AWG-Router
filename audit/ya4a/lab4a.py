"""ВРЕМЕННЫЙ стенд проверки Я, часть 4а: настоящие wg, awg и amneziawg-go образа панели. lab4a.py conf,v6,keep"""
import ipaddress, os, random, subprocess, sys, tempfile, time
os.environ.setdefault("DATA_DIR", tempfile.mkdtemp()); sys.path.insert(0, os.environ.get("YA_SRC", "/w"))
from app import awgconf, cps
def sh(*c, inp=None, t=20):
    try: return subprocess.run(c, input=inp, capture_output=True, text=True, timeout=t)
    except subprocess.TimeoutExpired: return subprocess.CompletedProcess(c, 124, "", "timeout")
K = sh("wg", "genkey").stdout.strip(); P = sh("wg", "pubkey", inp=sh("wg", "genkey").stdout).stdout.strip()
def conf(iface="", peer="", ep="Endpoint = 203.0.113.7:51820", key=None, addr="Address = 10.8.1.2/32"):
    return f"[Interface]\nPrivateKey = {key or K}\n{addr}\n{iface}\n[Peer]\nPublicKey = {P}\nAllowedIPs = 0.0.0.0/0\n{ep}\n{peer}\n"
A = "Jc = 4\nJmin = 40\nJmax = 70\nS1 = 50\nS2 = 60\nH1 = 11\nH2 = 22\nH3 = 33\nH4 = 44\n"
def go(name):
    os.makedirs("/var/run/amneziawg", exist_ok=True)
    p = subprocess.Popen(["amneziawg-go", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(60):
        if os.path.exists(f"/var/run/amneziawg/{name}.sock"): break
        time.sleep(0.05)
    return p
def lab_conf():
    a = lambda **kw: A + "".join(f"{k} = {v}\n" for k, v in kw.items())
    r = lambda k, v: "\n".join(f"{k} = {v}" if x.startswith(k + " =") else x for x in A.split("\n"))
    cases = {"обычный": conf(), "порт 0": conf(ep="Endpoint = 203.0.113.7:0"), "порт 99999": conf(ep="Endpoint = 203.0.113.7:99999"), "порт abc": conf(ep="Endpoint = 203.0.113.7:abc"), "порт пуст": conf(ep="Endpoint = 203.0.113.7:"),
             "IPv6 без порта": conf(ep="Endpoint = 2001:db8::1"), "порт с комментарием": conf(ep="Endpoint = 203.0.113.7:51820 # home"), "keepalive 70000": conf(peer="PersistentKeepalive = 70000"), "keepalive x": conf(peer="PersistentKeepalive = x"),
             "PresharedKey плохой": conf(peer="PresharedKey = abc"), "два ListenPort": conf(iface="ListenPort = 1\nListenPort = 2"), "комментарий PSK": conf(peer="PresharedKey = " + K + " # x"),
             "AWG обычный": conf(A), "Jc 0": conf(r("Jc", 0)), "Jc 200": conf(r("Jc", 200)), "Jc -1": conf(r("Jc", -1)), "Jc x": conf(r("Jc", "x")), "Jmin > Jmax": conf(r("Jmin", 900)), "Jmax 9000": conf(r("Jmax", 9000)), "S1 5000": conf(r("S1", 5000)), "S1 = S2+56": conf(r("S1", 116)),
             "H1 = H2": conf(r("H1", 22)), "H1 диапазон": conf(r("H1", "100-200")), "H1 наоборот": conf(r("H1", "200-100")), "H1 большое": conf(r("H1", 4294967296)), "H1 = 1..4": conf(A.replace("11", "1").replace("22", "2").replace("33", "3").replace("44", "4")),
             "I1 верный": conf(a(I1="<b 0x01><r 10>")), "I1 мусор": conf(a(I1="hello")), "I1 огромный": conf(a(I1="<b 0x" + "ab" * 3000 + ">")), "RekeyAfterTime 5": conf(a(RekeyAfterTime=5)), "RekeyAfterTime x": conf(a(RekeyAfterTime="x")),
             "HeaderProtectionKey плохой": conf(a(HeaderProtectionKey="zzz")), "AdvancedSecurity": conf(A, peer="AdvancedSecurity = on"), "DisableCookies x": conf(a(DisableCookies="maybe")), "S3, S4": conf(a(S3=10, S4=20))}
    for name, text in cases.items():
        try: pc = awgconf.parse_upstream(text, strict=True)
        except awgconf.ConfigError as e: print(f"RESULT conf {name:28} панель: отказ {getattr(e.msg, 'key', e.msg)}"); continue
        try: ip = awgconf.resolve_host(awgconf.split_endpoint(pc.endpoint)[0], 4)
        except awgconf.ConfigError as e: print(f"RESULT conf {name:28} панель: ПРИНЯТ, выход: имя не нашлось {awgconf.split_endpoint(pc.endpoint)}"); continue
        text = awgconf.setconf_for(pc, ip)
        with open("/tmp/c.conf", "w") as f: f.write(text)
        tool = "wg" if pc.plain else "awg"; dev = "lab0"; p = None; sh("ip", "link", "del", dev)
        if tool == "wg": sh("ip", "link", "add", dev, "type", "wireguard")
        else: p = go(dev)
        q = sh(tool, "setconf", dev, "/tmp/c.conf"); up = sh("ip", "link", "set", dev, "up")
        print(f"RESULT conf {name:28} панель: ПРИНЯТ, {tool} setconf код {q.returncode} {(q.stderr or q.stdout).strip()[:160]!r}{'' if up.returncode == 0 else ' не поднялся'}")
        sh("ip", "link", "del", dev)
        if p: p.kill(); p.wait()
def lab_v6():
    """Г12: так ли `wg` и `awg` пишут IPv6, как Python (сравнение строк в _reresolve и _spare_holds)."""
    rnd = random.Random(7); odd = []; n = 0
    sh("ip", "link", "add", "lab6", "type", "wireguard"); p = go("lab7")
    for i in range(400):
        g = [rnd.choice([0, 0, 1, rnd.randrange(65536)]) for _ in range(8)]; g[0] = rnd.choice([0x2001, 0x2a01, 0xfd00])
        ip = str(ipaddress.IPv6Address(":".join(f"{x:x}" for x in g))); want = awgconf.hostport(ip, "51820")
        for tool, dev in (("wg", "lab6"), ("awg", "lab7")):
            sh(tool, "set", dev, "peer", P, "endpoint", want); got = sh(tool, "show", dev, "endpoints").stdout.split()
            n += 1
            if not got or got[-1] != want: odd.append((tool, want, got[-1:] and got[-1]))
    print(f"RESULT v6 {n} сравнений, разошлось {len(odd)}: {odd[:4]}"); p.kill(); sh("ip", "link", "del", "lab6")
def lab_keep():
    """Г9: путь пропал на 4 минуты и вернулся — через сколько рукопожатие при keepalive 25 и 3600 (клиенты всё это время на резерве, через туннель не шлёт никто)."""
    sk = sh("wg", "genkey").stdout.strip(); sp = sh("wg", "pubkey", inp=sk).stdout.strip(); peers = []
    sh("ip", "netns", "add", "srv"); sh("ip", "link", "add", "v0", "type", "veth", "peer", "name", "v1", "netns", "srv"); sh("ip", "addr", "add", "192.0.2.1/24", "dev", "v0"); sh("ip", "link", "set", "v0", "up")
    n = lambda *c, **k: sh("ip", "netns", "exec", "srv", *c, **k)
    n("ip", "addr", "add", "192.0.2.2/24", "dev", "v1"); n("ip", "link", "set", "v1", "up"); n("ip", "link", "add", "s0", "type", "wireguard"); text = f"[Interface]\nPrivateKey = {sk}\nListenPort = 51820\n"
    for i, ka in enumerate((25, 180, 600, 3600)):
        k = sh("wg", "genkey").stdout.strip(); text += f"[Peer]\nPublicKey = {sh('wg', 'pubkey', inp=k).stdout.strip()}\nAllowedIPs = 10.5.0.{i + 2}/32\n"; peers.append((ka, k, f"k{i}"))
    open("/tmp/s.conf", "w").write(text); print(n("wg", "setconf", "s0", "/tmp/s.conf").stderr); n("ip", "link", "set", "s0", "up")
    for ka, k, dev in peers:
        pc = awgconf.parse_upstream(f"[Interface]\nPrivateKey = {k}\nAddress = 10.5.0.9/32\n[Peer]\nPublicKey = {sp}\nEndpoint = 192.0.2.2:51820\nPersistentKeepalive = {ka}\n", strict=True)
        open("/tmp/p.conf", "w").write(pc.setconf); sh("ip", "link", "add", dev, "type", "wireguard"); sh("wg", "setconf", dev, "/tmp/p.conf"); sh("ip", "link", "set", dev, "up")
    hs = lambda dev: int((sh("wg", "show", dev, "latest-handshakes").stdout.split() or [0, 0])[1])
    time.sleep(5); print("RESULT keep рукопожатие сразу:", {ka: hs(d) > 0 for ka, _, d in peers})
    sh("ip", "link", "set", "v0", "down"); time.sleep(240); sh("ip", "link", "set", "v0", "up"); t0 = time.time(); back = {}
    while time.time() - t0 < 900 and len(back) < len(peers):
        time.sleep(1)
        for ka, _, d in peers:
            if ka not in back and hs(d) > t0: back[ka] = round(time.time() - t0)
    print(f"RESULT keep путь пропал на 240 с и вернулся; рукопожатие через, с: {back}; ждали {round(time.time() - t0)} с, не вернулись: {[ka for ka, _, _ in peers if ka not in back]}")
for x in sys.argv[1].split(","): globals()["lab_" + x]()

"""ВРЕМЕННЫЙ стенд исправлений Я, чат 4а: что берут настоящие awg и wg образа панели (amneziawg-go, модуль ядра, WireGuard ядра) и что говорит окно выхода.
lab.py conf — таблица значений; отказ окна там, где берёт хоть один движок, — FALSE-REFUSAL, молчание там, где не берёт никто, — MISSED."""
import concurrent.futures, contextlib, os, subprocess, sys, tempfile, time
os.environ.setdefault("DATA_DIR", tempfile.mkdtemp()); sys.path.insert(0, os.environ.get("YA_SRC", "/w"))
from app import awgconf


def sh(*c, inp=None, t=10):
    try:
        return subprocess.run(c, input=inp, capture_output=True, text=True, timeout=t)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(c, 124, "", "timeout")


K = sh("wg", "genkey").stdout.strip()
P = sh("wg", "pubkey", inp=sh("wg", "genkey").stdout).stdout.strip()
H = sh("wg", "genkey").stdout.strip()
BASE = {"Jc": "4", "Jmin": "40", "Jmax": "70", "S1": "50", "S2": "60", "H1": "11", "H2": "22", "H3": "33", "H4": "44"}
S4 = {"S1": "15", "S2": "20", "S3": "25", "S4": "30"}
NONE = dict.fromkeys(BASE)


def conf(iface=None, peer=None, ep="203.0.113.7:51820", tail="", ih="[Interface]", ph="[Peer]"):
    out = [ih, f"PrivateKey = {K}{tail}", f"Address = 10.8.1.2/32{tail}", f"MTU = 1400{tail}"]
    out += [f"{k} = {v}{tail}" for k, v in (iface or {}).items() if v is not None]
    out += ["", ph, f"PublicKey = {P}{tail}", f"AllowedIPs = 0.0.0.0/0{tail}", f"Endpoint = {ep}{tail}"]
    return "\n".join(out + [f"{k} = {v}{tail}" for k, v in (peer or {}).items()]) + "\n"


a = lambda **kw: conf({**BASE, **kw})
p = lambda **kw: conf({}, kw)
ap = lambda **kw: conf(BASE, kw)
CASES = {"plain": conf(), "awg": a()}
for port in ("0", "1", "65535", "65536", "99999", "051820", "abc", "", "51820x", "https", "-1"):
    CASES[f"port {port!r}"] = conf(ep=f"203.0.113.7:{port}")
CASES.update({"v6 no port": conf(ep="2001:db8::1"), "v6 no brackets": conf(ep="2001:db8::1:51820"), "v6": conf(ep="[2001:db8::1]:51820"), "v6 no port in brackets": conf(ep="[2001:db8::1]"),
              "spaces in endpoint": conf(ep="203.0.113.7 : 51820"), "no host": conf(ep=":51820")})
for v in ("25", "0", "off", "OFF", "60", "3600", "65535", "65536", "70000", "x", "-5", "22-30", "(22-30)", "22 - 30", "30-22", "22-3000", "25s"):
    CASES[f"keepalive {v!r}"] = p(PersistentKeepalive=v)
    CASES[f"awg keepalive {v!r}"] = ap(PersistentKeepalive=v)
for v in (H, "abc", H[:-1], "A" * 42 + "B=", "A" * 43 + "="):
    CASES[f"psk {v[:6]}…{v[-3:]}"] = p(PresharedKey=v)
for v in ("0", "1", "126", "127", "128", "129", "200", "65535", "-1", "x", "4.5", "0x4"):
    CASES[f"Jc {v}"] = a(Jc=v)
for jn, jx in ((None, "70"), ("40", None), (None, None), ("70", "70"), ("71", "70"), ("1280", "1280"), ("1281", "1281"), ("40", "1281"), ("40", "9000"), ("2000", "9000"), ("40", "65535"), ("40", "65536"), ("0", "0"), ("0", None)):
    CASES[f"Jmin {jn} Jmax {jx}"] = a(Jmin=jn, Jmax=jx)
for k in ("S1", "S2", "S3", "S4"):
    for v in ("0", "1", "1280", "5000", "65000", "65001", "65535", "65536", "x"):
        CASES[f"{k} {v}"] = a(**{k: v})
CASES.update({"S1+56=S2": a(S1="20", S2="76"), "S1=S2": a(S1="20", S2="20")})
for v in ("0", "1", "5", "4294967295", "4294967296", "100-200", "200-100", "100-100", "100 - 200", "(100-200)", "11-33", "x", "-3"):
    CASES[f"H1 {v}"] = a(H1=v)
CASES.update({"H1=H2": a(H2="11"), "H1=H4": a(H4="11"), "H2 in H1": a(H1="10-20", H2="15"), "only H1=2": conf({"Jc": "4", "Jmin": "40", "Jmax": "70", "H1": "2"}), "only H1=5": conf({"Jc": "4", "Jmin": "40", "Jmax": "70", "H1": "5"}),
              "H1..H4 1 2 3 4": a(H1="1", H2="2", H3="3", H4="4"), "H 2 1 4 3": a(H1="2", H2="1", H3="4", H4="3"), "only Jc": conf({"Jc": "4"})})
CASES.update({"HPK": a(HeaderProtectionKey=H, **S4), "HPK no S": conf({**BASE, "S1": None, "S2": None, "HeaderProtectionKey": H}), "HPK alone": conf({"HeaderProtectionKey": H}), "HPK S4=11": a(HeaderProtectionKey=H, **{**S4, "S4": "11"}),
              "HPK S4=12": a(HeaderProtectionKey=H, **{**S4, "S4": "12"}), "HPK bad": a(HeaderProtectionKey="zzz", **S4), "HPK odd": a(HeaderProtectionKey="A" * 42 + "B=", **S4)})
for k in ("RekeyAfterTime", "RekeyTimeout", "RejectAfterTime", "KeepaliveTimeout", "MaxHandshakeAttempts", "ContentPaddingAddition"):
    for v in ("0", "1", "5", "120", "100-200", "200-100", "65535", "65536", "86400", "4294967295", "4294967296", "x"):
        CASES[f"{k} {v}"] = a(**{k: v})
for k in ("RandomTrailers", "DisableCookies"):
    for v in ("on", "off", "1", "0", "true", "false", "ON", "yes"):
        CASES[f"{k} {v}"] = a(**{k: v})
for v in ("<b 0x01><r 10>", "hello", "<c>", "<c><t>", "<R 10>", "<r 0>", "<rc 5><rd 5>", "<b 0xA>", "<b 0x" + "ab" * 3000 + ">", "<d>", "<ds>", "<dz 2>"):
    CASES[f"I1 {v[:20]}"] = a(I1=v)
for v in ("on", "off", "x"):
    CASES[f"AdvancedSecurity {v}"] = ap(AdvancedSecurity=v)
CASES.update({"note everywhere": conf(tail=" # дом"), "note everywhere, awg": conf({**BASE, "I1": "<b 0x01><r 10>"}, {"PresharedKey": H, "PersistentKeepalive": "25"}, tail="  # дом #2"), "note without a space": conf(BASE, tail="#x"),
              "lower headers": conf(BASE, ih="[interface]", ph="[peer]"), "upper headers": conf(ih="[INTERFACE]", ph="[PEER]"), "noted headers": conf(ih="[Interface] # мой", ph="[Peer] # он")})


def go(name):
    os.makedirs("/var/run/amneziawg", exist_ok=True)
    with contextlib.suppress(OSError):
        os.remove(f"/var/run/amneziawg/{name}.sock")            # от прошлой, убитой: «готов» раньше времени
    q = subprocess.Popen(["amneziawg-go", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        if os.path.exists(f"/var/run/amneziawg/{name}.sock") or q.poll() is not None:
            break
        time.sleep(0.05)
    return q


def take(kind, text, dev):
    """Берёт ли конфиг движок kind: «да» или причина."""
    q = None
    sh("ip", "link", "del", dev)
    if kind == "go":
        q = go(dev)
    elif sh("ip", "link", "add", dev, "type", {"wg": "wireguard", "module": "amneziawg"}[kind]).returncode:
        return None
    with open(f"/tmp/{dev}.conf", "w") as f:
        f.write(text)
    t0 = time.time()
    r = sh("wg" if kind == "wg" else "awg", "setconf", dev, f"/tmp/{dev}.conf", t=4)
    ok = r.returncode == 0
    if ok:
        ok = sh("ip", "link", "set", dev, "up").returncode == 0 and (q is None or q.poll() is None)
    why = "да" if ok else f"{r.returncode} {(r.stderr or r.stdout or 'не поднялся').strip().splitlines()[0][:90]} ({time.time() - t0:.1f}s)"
    sh("ip", "link", "del", dev)
    if q:
        q.kill()
        q.wait()
    return why


def lab_conf():
    """LAB_ENG=go — без модуля ядра, все случаи; LAB_ENG=module — только модуль, LAB_ONLY — начала имён через «|»: негодное значение вешает саму машину, и её журнал пропадает."""
    eng, only = os.environ.get("LAB_ENG", "go"), os.environ.get("LAB_ONLY", "")
    if only:
        for k in list(CASES):
            if not (k in only[1:].split("|") if only[0] == "=" else k.startswith(tuple(only.split("|")))):
                CASES.pop(k)
    mod = eng == "module" and sh("ip", "link", "add", "labm", "type", "amneziawg").returncode == 0
    sh("ip", "link", "del", "labm")
    print("module:", mod, sh("cat", "/sys/module/amneziawg/version").stdout.strip(), flush=True)
    t0 = time.time()

    def one(row):
        i, (name, text) = row
        try:
            awgconf.parse_upstream(text, strict=True)
            said = "ok"
        except awgconf.ConfigError as e:
            said = str(e.msg)
        try:
            pc = awgconf.parse_upstream(text)
            conf_ = awgconf.setconf_for(pc, awgconf.split_endpoint(pc.endpoint)[0])
        except awgconf.ConfigError as e:
            return f"RESULT {name:34} окно: {said}; проход не разобрал: {e.msg}", 0
        if mod and not pc.plain and awgconf.start_problem(pc):
            return f"RESULT {name:34} окно: {said:40} модулю не даём: {awgconf.start_problem(pc)}", said == "ok"
        got = {k: take(k, conf_, f"l{i}{k[0]}") for k in (["wg"] if pc.plain else ["module"] if mod else ["go"])}
        takes = [v == "да" for v in got.values() if v is not None]
        flag = "FALSE-REFUSAL" if said != "ok" and any(takes) else "MISSED" if said == "ok" and not any(takes) else "one-engine" if said == "ok" and not all(takes) else ""
        return f"RESULT {name:34} окно: {said:40} {got} {flag}", flag in ("FALSE-REFUSAL", "MISSED")
    bad = 0
    with concurrent.futures.ThreadPoolExecutor(1 if mod else 8) as ex:
        for line, odd in ex.map(one, enumerate(CASES.items())):
            bad += odd
            print(line, flush=True)
    print(f"TOTAL {len(CASES)} cases, {bad} to look at, {time.time() - t0:.0f} s")


for x in sys.argv[1].split(","):
    globals()["lab_" + x]()
